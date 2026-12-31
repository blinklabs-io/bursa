// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/logging"
	"github.com/blinklabs-io/bursa/internal/signer"
	"github.com/blinklabs-io/bursa/internal/signer/api"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/operation"
	"github.com/blinklabs-io/bursa/internal/signer/policy"
	"github.com/blinklabs-io/bursa/internal/signer/watermark"
	"github.com/blinklabs-io/bursa/internal/tlsreload"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
)

const signerReadTimeout = 30 * time.Second

const (
	signerReadinessInterval = 10 * time.Second
	signerReadinessTimeout  = 3 * time.Second
)

var (
	errSignerReadinessPending = errors.New("watermark readiness check pending")
	errSignerReadinessStale   = errors.New("watermark readiness result is stale")
)

type signerReadinessState struct {
	mu           sync.RWMutex
	now          func() time.Time
	err          error
	haveResult   bool
	probing      bool
	probeStarted time.Time
}

func newSignerReadinessState(now func() time.Time) *signerReadinessState {
	return &signerReadinessState{now: now}
}

func (s *signerReadinessState) run(
	ctx context.Context,
	pinger watermark.Pinger,
	ticks <-chan time.Time,
) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		s.mu.Lock()
		s.probing = true
		probeStarted := s.now()
		s.probeStarted = probeStarted
		s.mu.Unlock()

		probeCtx, cancel := context.WithTimeout(ctx, signerReadinessTimeout)
		err := pinger.Ping(probeCtx)
		cancel()
		if !s.now().Before(probeStarted.Add(signerReadinessTimeout)) {
			err = errSignerReadinessStale
		}

		s.mu.Lock()
		s.err = err
		s.haveResult = true
		s.probing = false
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-ticks:
		}
	}
}

func (s *signerReadinessState) check(context.Context) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.probing && !s.now().Before(
		s.probeStarted.Add(signerReadinessTimeout),
	) {
		return errSignerReadinessStale
	}
	if !s.haveResult {
		return errSignerReadinessPending
	}
	return s.err
}

// newSignerReadinessCheck keeps one writeability probe on a fixed cadence so
// unauthenticated readiness traffic cannot drive watermark database writes.
func newSignerReadinessCheck(
	ctx context.Context,
	pinger watermark.Pinger,
) func(context.Context) error {
	state := newSignerReadinessState(time.Now)
	ticker := time.NewTicker(signerReadinessInterval)
	go func() {
		defer ticker.Stop()
		state.run(ctx, pinger, ticker.C)
	}()
	return state.check
}

func newSignerServiceMux(
	ctx context.Context,
	signerHandler http.Handler,
	pinger watermark.Pinger,
) *http.ServeMux {
	var readyCheck func(context.Context) error
	if pinger != nil {
		readyCheck = newSignerReadinessCheck(ctx, pinger)
	}
	return newSignerMux(signerHandler, api.HealthHandler(readyCheck))
}

func shutdownSignerServers(
	ctx context.Context,
	logger *slog.Logger,
	signerServer, metricsServer *http.Server,
) error {
	if err := signerServer.Shutdown(ctx); err != nil {
		return err
	}
	// Metrics are drained after the signer and never fail the shutdown: a
	// stalled scrape must not cut off in-flight signing requests.
	if metricsServer != nil {
		if err := metricsServer.Shutdown(ctx); err != nil {
			logger.Error("metrics shutdown failed", "error", err)
		}
	}
	return nil
}

// newSignerCallerACL builds the caller ACL from signer.callers and applies
// signer.require_mldsa65_staged_key_attestation to it.
func newSignerCallerACL(sc config.SignerConfig) (*api.CallerACL, error) {
	grants, err := signer.BuildCallerACL(sc.Callers)
	if err != nil {
		return nil, err
	}
	acl := api.NewCallerACL(grants)
	acl.SetRequireMLDSA65Attestation(sc.RequireMLDSA65StagedKeyAttestation)
	return acl, nil
}

func newSignerHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// ReadTimeout covers the complete request, including the body. Without
		// it, a client can keep an accepted body read open indefinitely after
		// the headers have been received.
		ReadTimeout: signerReadTimeout,
	}
}

// TLS 1.3 is a precondition for Go's X25519MLKEM768 hybrid key exchange, which
// CurvePreferences left unset enables by default. It does not guarantee it: a
// TLS 1.3 client without ML-KEM support still negotiates a classical exchange.
// signer.require_hybrid_tls offers only the hybrid group, which refuses such a
// client.
func newSignerTLSConfig(cfg config.SignerConfig) *tls.Config {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if cfg.RequireHybridTLS {
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return tlsCfg
}

// newSignerServerTLS serves signer.tls_cert_file and tls_key_file, and
// client_ca_cert when set, from files that may be replaced while the signer
// runs: each handshake picks up a changed file, and one that fails to load is
// logged while the previous certificate or CA bundle stays in use. A file
// that fails at startup is an error. The key keeps the plain read
// tls.LoadX509KeyPair does, so a deployment whose key is a symlink or
// group-readable keeps starting. The CA bundle may hold the PEM blocks
// api.LoadClientCAPool skips, but every block must be complete and every
// certificate must parse, at startup and on reload alike, so a bundle caught
// halfway through a rewrite never replaces the pool with a subset of its CAs.
func newSignerServerTLS(
	sc config.SignerConfig,
	logger *slog.Logger,
) (*tls.Config, error) {
	base := newSignerTLSConfig(sc)
	// The per-handshake config decides ALPN, and http.Server adds h2 only to
	// its own copy of TLSConfig, so offer it here as the default server does.
	base.NextProtos = []string{"h2", "http/1.1"}
	rc := tlsreload.Config{
		CertFile:      sc.TLSCertFile,
		KeyFile:       sc.TLSKeyFile,
		Base:          base,
		ReadKey:       os.ReadFile,
		LoadClientCAs: tlsreload.LoadCertPoolSkipOther,
		Logger:        logger,
	}
	if sc.ClientCACert != "" {
		rc.ClientCAFile = sc.ClientCACert
		if sc.RequireClientCert {
			base.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			base.ClientAuth = tls.VerifyClientCertIfGiven
		}
	}
	reloader, err := tlsreload.New(rc)
	if err != nil {
		return nil, err
	}
	return reloader.TLSConfig(), nil
}

// newSignerMTLSAuthenticator maps a verified client certificate to a caller,
// applying signer.require_cn_only_subject.
func newSignerMTLSAuthenticator(sc config.SignerConfig) api.Authenticator {
	if sc.RequireCNOnlySubject {
		return api.NewMTLSAuthenticator(api.WithRequireCNOnlySubject())
	}
	return api.NewMTLSAuthenticator()
}

// validateSignerHybridTLS refuses require_hybrid_tls on a plaintext listener,
// where the setting would have nothing to enforce.
func validateSignerHybridTLS(cfg config.SignerConfig) error {
	if cfg.RequireHybridTLS && cfg.TLSCertFile == "" && cfg.TLSKeyFile == "" {
		return errors.New(
			"signer.require_hybrid_tls requires signer.tls_cert_file and signer.tls_key_file",
		)
	}
	return nil
}

func newSignerMux(signerHandler, healthHandler http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/v1/", signerHandler)
	mux.Handle("/", healthHandler)
	return mux
}

// maxRequestSignSkewSeconds bounds signer.request_sign_skew_seconds. It also
// caps the nonce cache TTL (2x skew), so a very large skew is rejected at boot
// rather than silently widening the replay window and shortening how long the
// bounded nonce cache can absorb traffic before failing closed.
const maxRequestSignSkewSeconds = 300

func signerCommand() *cobra.Command {
	var configFile string

	cmd := &cobra.Command{
		Use:   "signer",
		Short: "Run the Cardano remote signing service",
		Long: `Run the Cardano remote signing service.

Authentication (at least one mode must be configured; modes are composable and
resolve to a single caller identity fed to the signer.callers ACL):

  JWT bearer          at most one of signer.jwt_secret (HS256, dev/simple) or
                      signer.jwks_url (RS256/ES256/EdDSA via JWKS, production);
                      signer.jwt_audience is required and enforced; optional
                      signer.jwt_issuer is enforced when set. Caller is the
                      token subject.
  mTLS client cert    signer.client_ca_cert (PEM) + signer.require_client_cert.
                      Caller is derived from the verified client certificate
                      (first URI SAN, else first DNS SAN, else CN). Requires
                      server TLS. Takes precedence over the other modes.
                      signer.require_cn_only_subject refuses a CN caller
                      whose subject carries any attribute besides one CN.
  Request signing     signer.authorized_keys (caller + optional algorithm
                      ed25519|mldsa65, default ed25519, + public_key_hex; the
                      legacy ed25519_pubkey_hex field still works for Ed25519
                      keys). The client signs
                      METHOD|PATH|sha256(body)|timestamp|nonce and
                      sends X-Bursa-{Signature,Timestamp,Nonce,Key}. Rejected
                      outside signer.request_sign_skew_seconds (default 60) or on
                      a reused (key,nonce). Caller is the named key.

Without a signer.callers ACL, any authenticated caller may use any configured
key.`,
		// A non-root command with subcommands accepts stray arguments by
		// default, so a misspelled subcommand would start the service.
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			logging.ConfigureJSON()

			logger := logging.GetLogger()

			// Honor BURSA_CONFIG env if --config was not provided.
			if configFile == "" {
				configFile = os.Getenv("BURSA_CONFIG")
			}

			cfg, err := config.LoadConfigFile(configFile)
			if err != nil {
				logger.Error("failed to load config", "error", err)
				os.Exit(1)
			}
			logging.ConfigureJSON()
			logger = logging.GetLogger()

			// Cheap config validation before any expensive I/O.
			hasSecret := cfg.Signer.JWTSecret != ""
			hasJWKS := cfg.Signer.JWKSURL != ""
			if hasSecret && hasJWKS {
				logger.Error(
					"at most one of signer.jwt_secret and signer.jwks_url may be set",
				)
				os.Exit(1)
			}
			metricsServer, err := newMetricsHTTPServer(cfg.Metrics)
			if err != nil {
				logger.Error("invalid metrics listener", "error", err)
				os.Exit(1)
			}
			hasJWT := hasSecret || hasJWKS
			if hasJWT && cfg.Signer.JWTAudience == "" {
				logger.Error(
					"signer.jwt_audience is required when signer.jwt_secret or signer.jwks_url is set",
				)
				os.Exit(1)
			}
			hasMTLS := cfg.Signer.ClientCACert != ""
			hasReqSign := len(cfg.Signer.AuthorizedKeys) > 0
			if hasReqSign {
				// Reject an out-of-range skew rather than silently falling back
				// to the 60s default inside NewRequestSigningAuthenticator: an
				// operator who deliberately tightens or misconfigures this
				// value should get a boot-time error, not a quietly different
				// security posture. Checked here, alongside the other cheap
				// config checks, so it fails fast before backend/policy/JWKS
				// initialization.
				if cfg.Signer.RequestSignSkewSeconds < 0 ||
					cfg.Signer.RequestSignSkewSeconds > maxRequestSignSkewSeconds {
					logger.Error(
						"signer.request_sign_skew_seconds must be between 0 and "+strconv.Itoa(
							maxRequestSignSkewSeconds,
						),
						"value",
						cfg.Signer.RequestSignSkewSeconds,
					)
					os.Exit(1)
				}
			}
			if !hasJWT && !hasMTLS && !hasReqSign {
				logger.Error(
					"at least one auth mode must be configured (signer.jwt_secret, signer.jwks_url, signer.client_ca_cert, or signer.authorized_keys)",
				)
				os.Exit(1)
			}
			if cfg.Signer.RequireClientCert && !hasMTLS {
				logger.Error(
					"signer.require_client_cert requires signer.client_ca_cert",
				)
				os.Exit(1)
			}
			if cfg.Signer.RequireCNOnlySubject && !hasMTLS {
				logger.Error(
					"signer.require_cn_only_subject requires signer.client_ca_cert",
				)
				os.Exit(1)
			}
			authorizedKeys, err := signer.BuildAuthorizedKeys(
				cfg.Signer.AuthorizedKeys,
			)
			if err != nil {
				logger.Error("invalid signer.authorized_keys", "error", err)
				os.Exit(1)
			}
			acl, err := newSignerCallerACL(cfg.Signer)
			if err != nil {
				logger.Error("invalid signer.callers", "error", err)
				os.Exit(1)
			}
			callerPolicies, err := signer.BuildCallerPolicies(
				cfg.Signer.CallerPolicies,
			)
			if err != nil {
				logger.Error("invalid signer.caller_policies", "error", err)
				os.Exit(1)
			}
			policyHook, err := signer.BuildPolicyHook(cfg.Signer)
			if err != nil {
				logger.Error("invalid signer.policy_hook_url", "error", err)
				os.Exit(1)
			}
			if !acl.Restricted() {
				logger.Warn(
					"no signer.callers configured; any valid token may use any configured key",
				)
			}

			// Insecure-file-backend guardrail: the software/file backend loads
			// plaintext key material in-process. Refuse to start when exposed on
			// a non-loopback address unless explicitly opted in; warn loudly
			// otherwise. Run this BEFORE BuildBackends so a refused, unsafe
			// configuration is rejected before any key material is read off
			// disk or decrypted into process memory.
			if warn, gerr := signer.CheckFileBackendGuard(cfg.Signer.Backends, cfg.Signer.ListenAddress, cfg.Signer.AllowInsecureFileBackend); gerr != nil {
				logger.Error("insecure file backend refused", "error", gerr)
				os.Exit(1)
			} else if warn != "" {
				logger.Warn(warn)
			}

			// Signal-cancellable root context for graceful shutdown.
			ctx, stop := signal.NotifyContext(
				context.Background(),
				syscall.SIGINT,
				syscall.SIGTERM,
			)
			defer stop()

			if err := signer.CheckBackendWatermark(
				cfg.Signer.Backends,
				cfg.Signer.Watermark,
			); err != nil {
				logger.Error("invalid watermark for backend", "error", err)
				os.Exit(1)
			}
			backends, err := signer.BuildBackends(ctx, cfg.Signer.Backends)
			if err != nil {
				logger.Error("failed to build backends", "error", err)
				os.Exit(1)
			}
			if len(backends) == 0 {
				logger.Error("no signer backends configured")
				os.Exit(1)
			}
			resolver := backend.NewResolver(backends...)

			// Fix 5: ambiguous duplicate-hash check — a key hash in several
			// backends is a config error unless each holder has a distinct
			// profile; fail at boot rather than silently routing to whichever
			// backend happens to be first.
			if err := resolver.CheckAmbiguous(ctx); err != nil {
				logger.Error("ambiguous key configuration", "error", err)
				os.Exit(1)
			}

			pols, err := signer.BuildPolicies(cfg.Signer.Keys)
			if err != nil {
				logger.Error("failed to build policies", "error", err)
				os.Exit(1)
			}
			if err := signer.CheckPolicyBackends(pols, backends); err != nil {
				logger.Error("invalid policy backend", "error", err)
				os.Exit(1)
			}
			eng, err := policy.NewEngine(pols)
			if err != nil {
				logger.Error("invalid policy", "error", err)
				os.Exit(1)
			}
			eng.SetCallerPolicies(callerPolicies)
			wm, mode, err := signer.BuildWatermark(ctx, cfg.Signer.Watermark)
			if err != nil {
				logger.Error("failed to build watermark", "error", err)
				os.Exit(1)
			}

			m := signer.NewMetrics()
			m.Register(prometheus.DefaultRegisterer)

			coord := signer.New(signer.Deps{
				Resolver:   resolver,
				Policy:     eng,
				Watermark:  wm,
				WMMode:     mode,
				Cardano:    operation.BursaCardano{},
				Logger:     logger,
				Metrics:    m,
				PolicyHook: policyHook,
			})

			var validate api.Validator
			switch {
			case hasJWKS:
				validate, err = api.JWKSValidator(
					ctx,
					cfg.Signer.JWKSURL,
					cfg.Signer.JWTIssuer,
					cfg.Signer.JWTAudience,
				)
				if err != nil {
					logger.Error(
						"failed to initialize JWKS validator",
						"error",
						err,
					)
					os.Exit(1)
				}
			case hasSecret:
				// Require a minimum of 32 bytes so the shared secret is not
				// trivially brute-forceable.
				if len(cfg.Signer.JWTSecret) < 32 {
					logger.Error("signer.jwt_secret must be at least 32 bytes")
					os.Exit(1)
				}
				validate, err = api.HS256Validator(
					[]byte(cfg.Signer.JWTSecret),
					cfg.Signer.JWTIssuer,
					cfg.Signer.JWTAudience,
				)
				if err != nil {
					logger.Error(
						"failed to initialize HS256 validator",
						"error",
						err,
					)
					os.Exit(1)
				}
			}
			if hasJWT && cfg.Signer.JWTIssuer == "" {
				logger.Warn(
					"signer.jwt_issuer is not set; tokens from any issuer signed by a trusted key will be accepted",
				)
			}
			srv := api.NewServer(coord, resolver, eng, acl, validate)
			if hasReqSign {
				skew := time.Duration(
					cfg.Signer.RequestSignSkewSeconds,
				) * time.Second
				srv.SetRequestSigningAuthenticator(
					api.NewRequestSigningAuthenticator(
						nil,
						skew,
						api.WithVerifiers(authorizedKeys),
					),
				)
			}

			// Readiness probe: verify the process's runtime dependencies are
			// usable. Backends were validated at boot (the process exits above
			// if none are configured); the durable watermark store is the
			// dependency that can become unreachable at runtime, so probe it on
			// a fixed cadence when it has a remote/file backend.
			var readinessPinger watermark.Pinger
			if p, ok := wm.(watermark.Pinger); ok {
				readinessPinger = p
			}

			mux := newSignerServiceMux(ctx, srv.Handler(), readinessPinger)

			addr := fmt.Sprintf(
				"%s:%d",
				cfg.Signer.ListenAddress,
				cfg.Signer.ListenPort,
			)
			tlsConfigured := cfg.Signer.TLSCertFile != "" ||
				cfg.Signer.TLSKeyFile != ""
			if (cfg.Signer.TLSCertFile == "") != (cfg.Signer.TLSKeyFile == "") {
				logger.Error(
					"signer TLS requires both tls_cert_file and tls_key_file",
				)
				os.Exit(1)
			}
			if err := validateSignerHybridTLS(cfg.Signer); err != nil {
				logger.Error(err.Error())
				os.Exit(1)
			}
			// mTLS verifies client certs during the TLS handshake, so it needs
			// server TLS enabled.
			if hasMTLS && !tlsConfigured {
				logger.Error(
					"signer.client_ca_cert requires server TLS (signer.tls_cert_file and signer.tls_key_file)",
				)
				os.Exit(1)
			}
			if !tlsConfigured &&
				!signer.IsLoopbackListenAddress(cfg.Signer.ListenAddress) {
				logger.Error(
					"refusing plaintext signer listener on non-loopback address",
					"listen_address",
					cfg.Signer.ListenAddress,
					"hint",
					"configure signer.tls_cert_file and signer.tls_key_file or bind signer.listen_address to localhost/127.0.0.1",
				)
				os.Exit(1)
			}
			httpServer := newSignerHTTPServer(addr, mux)
			if tlsConfigured {
				tlsCfg, err := newSignerServerTLS(cfg.Signer, logger)
				if err != nil {
					logger.Error(
						"failed to load signer.tls_cert_file, tls_key_file or client_ca_cert",
						"error",
						err,
					)
					os.Exit(1)
				}
				if hasMTLS {
					srv.SetMTLSAuthenticator(
						newSignerMTLSAuthenticator(cfg.Signer),
					)
				}
				httpServer.TLSConfig = tlsCfg
			}
			logger.Info(
				"starting bursa signer",
				"address",
				addr,
				"tls",
				tlsConfigured,
			)

			// Serve in a goroutine so we can listen for shutdown signals.
			serveErr := make(chan error, 2)
			go func() {
				if tlsConfigured {
					// TLSConfig resolves the certificate per handshake.
					serveErr <- httpServer.ListenAndServeTLS("", "")
					return
				}
				serveErr <- httpServer.ListenAndServe()
			}()
			if metricsServer != nil {
				logger.Info(
					"starting metrics listener",
					"address",
					metricsServer.Addr,
				)
				go func() {
					serveErr <- metricsServer.ListenAndServe()
				}()
			}

			select {
			case err := <-serveErr:
				if !errors.Is(err, http.ErrServerClosed) {
					logger.Error("signer server exited", "error", err)
					os.Exit(1)
				}
			case <-ctx.Done():
				logger.Info("shutdown signal received; draining connections")
				shutdownCtx, cancel := context.WithTimeout(
					context.Background(),
					10*time.Second,
				)
				defer cancel()
				if err := shutdownSignerServers(shutdownCtx, logger, httpServer, metricsServer); err != nil {
					logger.Error("graceful shutdown failed", "error", err)
					os.Exit(1)
				}
				logger.Info("signer shutdown complete")
			}
		},
	}
	cmd.Flags().StringVar(
		&configFile, "config", "",
		"path to YAML config file (env: BURSA_CONFIG)",
	)
	cmd.AddCommand(signerCounterResetCommand())
	return cmd
}
