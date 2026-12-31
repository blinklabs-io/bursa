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
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	bursa "github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/kesagent"
	"github.com/blinklabs-io/bursa/internal/logging"
	"github.com/blinklabs-io/bursa/internal/signer"
	"github.com/blinklabs-io/bursa/internal/signer/api"
	"github.com/blinklabs-io/bursa/internal/signer/watermark"
	"github.com/blinklabs-io/bursa/internal/tlsreload"
	"github.com/blinklabs-io/bursa/internal/version"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
)

func kesAgentCommand() *cobra.Command {
	var configFile string

	cmd := &cobra.Command{
		Use:   "kes-agent",
		Short: "Run the KES agent daemon for a Cardano block producer",
		Long: `Run the KES agent daemon.

The KES agent holds the block-production KES signing key in memory with
best-effort mlock, evolves it forward-securely each KES period, and serves it
to a Go block producer (dingo) over a Unix socket. If locking is unavailable
or refused, it logs a warning and continues with potentially swappable memory.
It runs in one of two modes:

  serve-key  push the current KES signing key (with its opcert) to the producer
  sign       sign block headers on the producer's behalf; the key never leaves

The pool cold signing key never touches the agent: it only holds the cold
verification key and consumes the operational certificate the cold signer
issued. Manage keys over the control socket: gen-staged-key, install-key,
drop-key, info.`,
		// A non-root command with subcommands accepts stray arguments by
		// default, so a misspelled subcommand would start the daemon.
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			os.Exit(runKesAgent(configFile))
		},
	}
	cmd.Flags().
		StringVar(&configFile, "config", "", "path to YAML config file (env: BURSA_CONFIG)")
	cmd.AddCommand(kesAgentReadyCommand())
	cmd.AddCommand(kesAgentControlCommand())
	return cmd
}

// kesAgentReadyCommand checks a running agent's readiness for an exec probe.
// The health endpoints share the metrics listener, which binds loopback
// unless metrics.address says otherwise; the probe runs in the pod and
// queries that listener locally.
func kesAgentReadyCommand() *cobra.Command {
	var configFile string
	cmd := &cobra.Command{
		Use:   "ready",
		Short: "Exit 0 when the local KES agent reports ready",
		Long: `Query /readyz on the local KES agent's metrics listener and exit 0 when
it reports ready, 1 otherwise. It reads the same config file as the agent to
find the listener. Use it as an exec readiness probe.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			if err := checkKesAgentReady(configFile); err != nil {
				fmt.Fprintln(os.Stderr, "kes-agent not ready:", err)
				os.Exit(1)
			}
		},
	}
	cmd.Flags().
		StringVar(&configFile, "config", "", "path to YAML config file (env: BURSA_CONFIG)")
	return cmd
}

// kesAgentReadyClientTimeout bounds the ready command's request. It exceeds
// the agent's own readiness timeout so a slow store reports 503, not a
// client timeout.
const kesAgentReadyClientTimeout = 5 * time.Second

func checkKesAgentReady(configFile string) error {
	if configFile == "" {
		configFile = os.Getenv("BURSA_CONFIG")
	}
	cfg, err := config.LoadConfigFile(configFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if cfg.Metrics.ListenPort == 0 {
		return errors.New(
			"metrics.port is 0, so the agent serves no readiness endpoint",
		)
	}
	addr, err := signer.MetricsLocalAddress(
		cfg.Metrics.ListenAddress,
		cfg.Metrics.ListenPort,
	)
	if err != nil {
		return err
	}
	return getKesAgentReadyz("http://" + addr + "/readyz")
}

func getKesAgentReadyz(url string) error {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		kesAgentReadyClientTimeout,
	)
	defer cancel()
	// url is the agent's own metrics address from the local config.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // the agent's own listener, see above
	if err != nil {
		return err
	}
	// No proxy: Go skips the proxy only for loopback, and an explicit
	// metrics.address can be the pod's own IP.
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req) //nolint:gosec // the agent's own listener, see above
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz returned %s", resp.Status)
	}
	return nil
}

// kesAgentHealthMux serves the metrics handler alongside /healthz and
// /readyz. Readiness fails while the shared store does not answer or a
// profile cannot load its installed key; without a store it always passes.
func kesAgentHealthMux(
	metricsHandler http.Handler,
	store watermark.Pinger,
	agent interface{ Ready() error },
) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler)
	mux.Handle("/", api.HealthHandler(func(ctx context.Context) error {
		if store != nil {
			if err := store.Ping(ctx); err != nil {
				return fmt.Errorf("shared store: %w", err)
			}
		}
		return agent.Ready()
	}))
	return mux
}

// runKesAgent runs the KES agent daemon to completion and returns the process
// exit code. It is a plain function (rather than logic inlined in cobra's
// Run) so that every exit path -- validation failure, listener setup
// failure, or a listener error at runtime -- returns normally and lets
// deferred cleanup (agent.Close(), which wipes the secure-memory KES
// buffer, and socket removal) run. os.Exit skips deferred functions, so it
// must only be called once, by the caller, after this function returns.
func runKesAgent(configFile string) int {
	logging.ConfigureJSON()
	logger := logging.GetLogger()

	if configFile == "" {
		configFile = os.Getenv("BURSA_CONFIG")
	}
	cfg, err := config.LoadConfigFile(configFile)
	if err != nil {
		logger.Error("failed to load config", "error", err)
		return 1
	}
	metricsSrv, err := newMetricsHTTPServer(cfg.Metrics)
	if err != nil {
		logger.Error("invalid metrics listener", "error", err)
		return 1
	}
	logging.ConfigureJSON()
	logger = logging.GetLogger()

	kc := cfg.KESAgent
	if kc.Mode != kesagent.ModeServeKey && kc.Mode != kesagent.ModeSign {
		logger.Error(
			"kes_agent.mode must be \"serve-key\" or \"sign\"",
			"mode",
			kc.Mode,
		)
		return 1
	}
	stagedKeyIdentity, err := loadStagedKeyIdentity(kc)
	if err != nil {
		logger.Error("invalid kes_agent staged-key attestation key", "error", err)
		return 1
	}
	if kc.ServiceSocket == "" || kc.ControlSocket == "" {
		logger.Error(
			"kes_agent.service_socket and kes_agent.control_socket are required",
		)
		return 1
	}
	if kc.ServiceSocket == kc.ControlSocket {
		logger.Error(
			"kes_agent.service_socket and kes_agent.control_socket must be different paths",
			"path",
			kc.ServiceSocket,
		)
		return 1
	}
	profiles, err := kesAgentProfiles(kc)
	if err != nil {
		logger.Error("invalid kes_agent profile configuration", "error", err)
		return 1
	}
	serviceSocketMode, err := parseSocketMode(kc.ServiceSocketMode)
	if err != nil {
		logger.Error("invalid kes_agent.service_socket_mode", "error", err)
		return 1
	}
	if err := validateServiceSocketMode(serviceSocketMode); err != nil {
		logger.Error("invalid kes_agent.service_socket_mode", "error", err)
		return 1
	}
	controlSocketMode, err := parseSocketMode(kc.ControlSocketMode)
	if err != nil {
		logger.Error("invalid kes_agent.control_socket_mode", "error", err)
		return 1
	}
	if err := validateControlSocketMode(controlSocketMode); err != nil {
		logger.Error("invalid kes_agent.control_socket_mode", "error", err)
		return 1
	}
	evolveInterval := time.Minute
	if kc.EvolveInterval != "" {
		evolveInterval, err = time.ParseDuration(kc.EvolveInterval)
		if err != nil {
			logger.Error("invalid kes_agent.evolve_interval", "error", err)
			return 1
		}
	}

	// Refuse a guard file next to the shared store before connecting, so a
	// refused configuration does not touch the database.
	if err := validateKesAgentStoreGuards(kc.Store, profiles); err != nil {
		logger.Error("invalid kes_agent.store", "error", err)
		return 1
	}
	sealer, keyPollInterval, err := kesAgentKeySealer(kc.Store, cfg.Age.RequirePostQuantum, logger)
	if err != nil {
		logger.Error("invalid kes_agent.store", "error", err)
		return 1
	}
	var sharedGuard kesagent.SharedGuardStore
	store, err := openKesAgentStore(kc.Store)
	if err != nil {
		logger.Error("invalid kes_agent.store", "error", err)
		return 1
	}
	var keyStore kesagent.KeyStore
	if store != nil {
		// Deferred before agent.Close, so it runs after it.
		defer store.Close()
		sharedGuard = store.guard
		if sealer != nil {
			ks, err := store.openKeys()
			if err != nil {
				logger.Error("failed to open the shared KES key store", "error", err)
				return 1
			}
			keyStore = ks
		}
	}

	metrics := kesagent.NewMetrics()
	metrics.Register(prometheus.DefaultRegisterer)

	agent, err := kesagent.New(kesagent.Config{
		Mode:            kc.Mode,
		EvolveInterval:  evolveInterval,
		Version:         version.GetVersionString(),
		Profiles:        profiles,
		SharedGuard:     sharedGuard,
		KeyStore:        keyStore,
		KeySealer:       sealer,
		KeyPollInterval: keyPollInterval,
	}, logger, metrics)
	if err != nil {
		logger.Error("failed to create KES agent", "error", err)
		return 1
	}
	defer agent.Close()
	if metricsSrv != nil {
		// A nil *kesAgentStore in the interface would not compare nil.
		var pinger watermark.Pinger
		if store != nil {
			pinger = store.pinger
		}
		metricsSrv.Handler = kesAgentHealthMux(metricsSrv.Handler, pinger, agent)
	}
	if keyStore != nil {
		// Load the installed keys before the sockets open. A profile that
		// fails is logged, refuses signs, and is retried on every poll.
		syncCtx, cancel := context.WithTimeout(
			context.Background(),
			kesAgentStoreOpenTimeout,
		)
		_ = agent.SyncKeys(syncCtx)
		cancel()
	}

	serviceLn, err := kesagent.ListenUnix(kc.ServiceSocket, serviceSocketMode)
	if err != nil {
		logger.Error("failed to open service socket", "error", err)
		return 1
	}

	controlLn, err := kesagent.ListenUnix(kc.ControlSocket, controlSocketMode)
	if err != nil {
		logger.Error("failed to open control socket", "error", err)
		_ = serviceLn.Close()
		_ = os.Remove(kc.ServiceSocket)
		return 1
	}

	var attestedLn net.Listener
	var attestedCfg kesagent.AttestedServiceConfig
	var attestedTLS *tlsreload.Reloader
	if kc.AttestedListenAddress != "" {
		if kc.Mode != kesagent.ModeSign {
			logger.Error("kes_agent.attested_listen_address requires sign mode")
			_ = serviceLn.Close()
			_ = controlLn.Close()
			return 1
		}
		attestedLn, attestedTLS, err = attestedListener(kc, logger)
		if err != nil {
			logger.Error("failed to open attested KES listener", "error", err)
			_ = serviceLn.Close()
			_ = controlLn.Close()
			return 1
		}
		attestedCfg, err = attestedServiceConfig(kc)
		if err != nil {
			logger.Error("invalid attested KES configuration", "error", err)
			_ = attestedLn.Close()
			_ = serviceLn.Close()
			_ = controlLn.Close()
			return 1
		}
		if kc.AttestedPlaintext {
			logger.Info(
				"attested listener serving plain TCP",
				"address", kc.AttestedListenAddress,
			)
		} else {
			logger.Info(
				"attested KES server certificate public key",
				"server_spki_sha256", attestedTLS.Keypair().SPKISHA256,
			)
			if kc.AttestedClientCAFile == "" {
				logger.Info(
					"attested listener serving TLS without client certificates",
					"address", kc.AttestedListenAddress,
				)
			}
		}
	}

	// Set before ServeControl starts, so every gen-staged-key reply the agent
	// serves is attested.
	agent.SetStagedKeyIdentitySource(
		stagedKeyAttestationSource(stagedKeyIdentity, attestedTLS),
	)

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer stop()

	if metricsSrv != nil {
		go func() {
			if err := metricsSrv.ListenAndServe(); err != nil &&
				!errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server exited", "error", err)
			}
		}()
	}

	errCh := make(chan error, 3)
	go func() { errCh <- agent.ServeService(ctx, serviceLn) }()
	go func() { errCh <- agent.ServeControl(ctx, controlLn) }()
	if attestedLn != nil {
		go func() { errCh <- agent.ServeAttestedService(ctx, attestedLn, attestedCfg) }()
	}
	go agent.Run(ctx)

	logger.Info("starting bursa kes-agent",
		"mode", kc.Mode,
		"service_socket", kc.ServiceSocket,
		"control_socket", kc.ControlSocket,
	)
	for _, p := range profiles {
		logger.Info("serving KES agent profile",
			"profile", p.Name,
			"cold_vkey", hex.EncodeToString(p.ColdVKey),
			"guard_file", p.GuardPath,
		)
	}

	exitCode := 0
	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("kes-agent listener exited", "error", err)
			exitCode = 1
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}
	if metricsSrv != nil {
		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	_ = os.Remove(kc.ServiceSocket)
	_ = os.Remove(kc.ControlSocket)
	logger.Info("kes-agent shutdown complete")
	return exitCode
}

// attestedServiceConfig builds the attested service provider and attester.
// The none provider has no attester and rejects attester_address; every other
// provider needs the workload-local adapter at attester_address.
func attestedServiceConfig(
	kc config.KESAgentConfig,
) (kesagent.AttestedServiceConfig, error) {
	if kc.AttestationProvider == "" {
		return kesagent.AttestedServiceConfig{}, errors.New(
			"kes_agent.attestation_provider is required",
		)
	}
	transport := func(cfg kesagent.AttestedServiceConfig) kesagent.AttestedServiceConfig {
		cfg.Plaintext = kc.AttestedPlaintext
		cfg.ClientCertOptional = !kc.AttestedPlaintext &&
			kc.AttestedClientCAFile == ""
		return cfg
	}
	if kc.AttestationProvider == kesagent.NoEvidenceProvider {
		if kc.AttesterAddress != "" {
			return kesagent.AttestedServiceConfig{}, errors.New(
				"kes_agent.attester_address is not used with the none provider",
			)
		}
		return transport(kesagent.AttestedServiceConfig{
			Provider: kc.AttestationProvider,
		}), nil
	}
	attester, err := kesagent.NewHTTPAttester(kc.AttesterAddress)
	if err != nil {
		return kesagent.AttestedServiceConfig{}, err
	}
	return transport(kesagent.AttestedServiceConfig{
		Provider: kc.AttestationProvider,
		Attester: attester,
	}), nil
}

// attestedListener opens the attested KES listener. With attested_plaintext it
// serves plain TCP and the TLS files must be unset. Otherwise it requires TLS
// 1.3 with a certificate and key, and requests a client certificate only when
// a client CA is configured. For TLS it also returns the reloader serving the
// certificate, key and client CA files, which picks up a replaced file at the
// next handshake; it is nil for plain TCP. With attested_require_hybrid_tls
// the listener offers only X25519MLKEM768, so a client without it is refused.
func attestedListener(
	kc config.KESAgentConfig,
	logger *slog.Logger,
) (net.Listener, *tlsreload.Reloader, error) {
	if kc.AttestedPlaintext {
		if kc.AttestedRequireHybridTLS {
			return nil, nil, errors.New(
				"kes_agent.attested_require_hybrid_tls cannot be combined with attested_plaintext",
			)
		}
		if kc.AttestedTLSCertFile != "" || kc.AttestedTLSKeyFile != "" ||
			kc.AttestedClientCAFile != "" {
			return nil, nil, errors.New(
				"kes_agent.attested_plaintext cannot be combined with " +
					"attested_tls_cert_file, attested_tls_key_file or attested_client_ca_file",
			)
		}
		ln, err := net.Listen("tcp", kc.AttestedListenAddress)
		return ln, nil, err
	}
	if kc.AttestedTLSCertFile == "" || kc.AttestedTLSKeyFile == "" {
		return nil, nil, errors.New(
			"attested KES listener requires a TLS certificate and key, or attested_plaintext",
		)
	}
	base := &tls.Config{MinVersion: tls.VersionTLS13}
	if kc.AttestedRequireHybridTLS {
		base.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if kc.AttestedClientCAFile != "" {
		base.ClientAuth = tls.RequireAndVerifyClientCert
	}
	reloader, err := tlsreload.New(tlsreload.Config{
		CertFile:     kc.AttestedTLSCertFile,
		KeyFile:      kc.AttestedTLSKeyFile,
		ClientCAFile: kc.AttestedClientCAFile,
		Base:         base,
		// The key file keeps the secret-file checks: a regular file, not a
		// symlink, readable by its owner only.
		ReadKey:       bursa.ReadSecretKeyFile,
		LoadClientCAs: tlsreload.LoadCertPoolStrict,
		OnKeypair: func(kp tlsreload.Keypair) {
			logger.Info(
				"attested KES server certificate public key",
				"server_spki_sha256", kp.SPKISHA256,
			)
		},
		Logger: logger,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attested KES TLS: %w", err)
	}
	ln, err := net.Listen("tcp", kc.AttestedListenAddress)
	if err != nil {
		return nil, nil, err
	}
	return tls.NewListener(ln, reloader.TLSConfig()), reloader, nil
}

// stagedKeyAttestationSource picks the key that signs staged-key
// attestations: the configured ML-DSA-65 key when set, else the key the
// attested listener serves at the time of each attestation, so it follows a
// rotated TLS key without waiting for a handshake. It returns nil when there
// is neither.
func stagedKeyAttestationSource(
	configured crypto.Signer,
	attestedTLS *tlsreload.Reloader,
) func() crypto.Signer {
	if configured != nil {
		return func() crypto.Signer { return configured }
	}
	if attestedTLS == nil {
		return nil
	}
	return func() crypto.Signer { return attestedTLS.Keypair().Signer }
}

var errStagedKeySeedFormat = fmt.Errorf(
	"the key file must hold %d hex characters (a %d-byte ML-DSA-65 seed)",
	hex.EncodedLen(mldsa65.SeedSize), mldsa65.SeedSize,
)

// loadStagedKeyIdentity reads the optional ML-DSA-65 key that signs staged-key
// attestations: the hex of its 32-byte FIPS 204 seed, in a private file. It
// returns nil when none is configured, unless require_staged_key_attestation_key
// is set, which refuses a missing key rather than leaving the attestation to
// the classical TLS key.
func loadStagedKeyIdentity(kc config.KESAgentConfig) (crypto.Signer, error) {
	if kc.RequireStagedKeyAttestationKey {
		if kc.Mode != kesagent.ModeSign {
			return nil, errors.New(
				"kes_agent.require_staged_key_attestation_key requires sign mode",
			)
		}
		if kc.StagedKeyAttestationKeyFile == "" {
			return nil, errors.New(
				"kes_agent.require_staged_key_attestation_key requires kes_agent.staged_key_attestation_key_file",
			)
		}
	}
	if kc.StagedKeyAttestationKeyFile == "" {
		return nil, nil
	}
	if kc.Mode != kesagent.ModeSign {
		return nil, errors.New(
			"kes_agent.staged_key_attestation_key_file requires sign mode",
		)
	}
	raw, err := bursa.ReadSecretKeyFile(kc.StagedKeyAttestationKeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	// Decode in place from the file bytes: a string copy of the seed could
	// not be wiped.
	seedHex := bytes.TrimSpace(raw)
	var seed [mldsa65.SeedSize]byte
	defer clear(seed[:])
	if len(seedHex) != hex.EncodedLen(mldsa65.SeedSize) {
		return nil, errStagedKeySeedFormat
	}
	if _, err := hex.Decode(seed[:], seedHex); err != nil {
		return nil, errStagedKeySeedFormat
	}
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	return sk, nil
}

// kesAgentStoreOpenTimeout bounds connecting to the shared guard store and
// creating its tables at startup.
const kesAgentStoreOpenTimeout = 30 * time.Second

// kesAgentStore is an open shared guard store and what the agent needs of it.
type kesAgentStore struct {
	guard  kesagent.SharedGuardStore
	pinger watermark.Pinger
	// openKeys creates the sealed key table in the store's database and
	// returns the key store over the same connection (pool or handle).
	openKeys func() (kesagent.KeyStore, error)
	closeFn  func()
}

// Close closes the store's database.
func (s *kesAgentStore) Close() { s.closeFn() }

// openKesAgentStore opens the shared guard store sc selects. It returns nil
// for the file store, the default, where each profile keeps a guard file.
func openKesAgentStore(
	sc config.KESAgentStoreConfig,
) (*kesAgentStore, error) {
	dsn, err := kesAgentStoreDSN(sc)
	if err != nil {
		return nil, err
	}
	if sc.Type == "sqlite" {
		return openKesAgentSqliteStore(sc.Path)
	}
	if dsn == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		kesAgentStoreOpenTimeout,
	)
	defer cancel()
	// NewPostgresWatermark refuses a non-loopback host without
	// hostname-verified TLS (sslmode=verify-full).
	wm, err := watermark.NewPostgresWatermark(ctx, dsn)
	if err != nil {
		return nil, err
	}
	return &kesAgentStore{
		guard:  wm,
		pinger: wm,
		openKeys: func() (kesagent.KeyStore, error) {
			ctx, cancel := context.WithTimeout(
				context.Background(),
				kesAgentStoreOpenTimeout,
			)
			defer cancel()
			return kesagent.NewPostgresKeyStore(ctx, wm.Pool())
		},
		closeFn: wm.Close,
	}, nil
}

// openKesAgentSqliteStore opens the guard and key store in the SQLite file at
// path. The file holds the slot guard and the sealed key, so a missing file is
// created readable by its owner only and an existing one that group or other
// can access is refused, as for other secret files. SQLite gives its -wal and
// -shm files the main file's mode.
func openKesAgentSqliteStore(path string) (*kesAgentStore, error) {
	if err := ensurePrivateSecretFile(path); err != nil {
		return nil, fmt.Errorf("kes_agent.store.path: %w", err)
	}
	wm, err := watermark.NewSqliteWatermark(path)
	if err != nil {
		return nil, fmt.Errorf("kes_agent.store.path: %w", err)
	}
	return &kesAgentStore{
		guard:  wm,
		pinger: wm,
		openKeys: func() (kesagent.KeyStore, error) {
			ctx, cancel := context.WithTimeout(
				context.Background(),
				kesAgentStoreOpenTimeout,
			)
			defer cancel()
			return kesagent.NewSqliteKeyStore(ctx, wm.DB())
		},
		closeFn: func() { _ = wm.Close() },
	}, nil
}

// sqliteSideFileSuffixes name the files SQLite keeps next to a database. They
// hold database content, so an existing one is checked like the database.
var sqliteSideFileSuffixes = []string{"-wal", "-shm", "-journal"}

// ensurePrivateSecretFile creates path with owner-only access when it is
// missing. A file that exists, and any SQLite side file next to it, must be a
// regular file, not a symlink, with no group or other access.
func ensurePrivateSecretFile(path string) error {
	for _, suffix := range sqliteSideFileSuffixes {
		if err := checkExistingPrivateFile(path + suffix); err != nil &&
			!errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	err := checkExistingPrivateFile(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := bursa.CreateSecretKeyFile(path)
	if err == nil {
		return f.Close()
	}
	if errors.Is(err, fs.ErrExist) {
		// Created by someone else since the check; hold it to the same rules.
		return checkExistingPrivateFile(path)
	}
	return err
}

// checkExistingPrivateFile refuses path unless it is a regular file, not a
// symlink, that only its owner can access. It looks at the path without
// opening it, so a FIFO or device cannot block it, and returns an error
// wrapping fs.ErrNotExist when there is no such path.
func checkExistingPrivateFile(path string) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !linfo.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file (mode %s)", path, linfo.Mode())
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only handle
	finfo, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(linfo, finfo) {
		return fmt.Errorf("%q changed while it was being checked", path)
	}
	return bursa.CheckSecretFilePermissions(f)
}

// defaultKesAgentKeyPollInterval is kes_agent.store.key_poll_interval when
// unset.
const defaultKesAgentKeyPollInterval = 10 * time.Second

// kesAgentKeySealer validates the shared key settings in sc and returns the
// age sealer and poll interval, or a nil sealer when the key is not shared.
func kesAgentKeySealer(
	sc config.KESAgentStoreConfig,
	requirePostQuantum bool,
	logger *slog.Logger,
) (*kesagent.KeySealer, time.Duration, error) {
	if len(sc.AgeRecipients) == 0 && sc.AgeIdentityFile == "" {
		if sc.KeyPollInterval != "" {
			return nil, 0, errors.New(
				"kes_agent.store.key_poll_interval needs age_recipients and age_identity_file",
			)
		}
		return nil, 0, nil
	}
	if sc.Type != "postgres" && sc.Type != "sqlite" {
		return nil, 0, errors.New(
			"kes_agent.store.age_recipients and age_identity_file need kes_agent.store.type \"postgres\" or \"sqlite\"",
		)
	}
	if len(sc.AgeRecipients) == 0 || sc.AgeIdentityFile == "" {
		return nil, 0, errors.New(
			"kes_agent.store.age_recipients and age_identity_file must be set together",
		)
	}
	poll := defaultKesAgentKeyPollInterval
	if sc.KeyPollInterval != "" {
		d, err := time.ParseDuration(sc.KeyPollInterval)
		if err != nil {
			return nil, 0, fmt.Errorf("kes_agent.store.key_poll_interval: %w", err)
		}
		if d <= 0 {
			return nil, 0, errors.New(
				"kes_agent.store.key_poll_interval must be positive",
			)
		}
		poll = d
	}
	sealer, err := kesagent.NewKeySealer(
		sc.AgeRecipients,
		sc.AgeIdentityFile,
		requirePostQuantum,
		logger,
	)
	if err != nil {
		return nil, 0, err
	}
	return sealer, poll, nil
}

// validateKesAgentStoreGuards refuses a profile guard file when sc names the
// PostgreSQL or SQLite store, which replaces it. kesagent.New refuses the same
// combination; checking it here does so before the store is opened.
func validateKesAgentStoreGuards(
	sc config.KESAgentStoreConfig,
	profiles []kesagent.ProfileConfig,
) error {
	if sc.Type != "postgres" && sc.Type != "sqlite" {
		return nil
	}
	for _, p := range profiles {
		if p.GuardPath != "" {
			return fmt.Errorf(
				"kes_agent.store %q replaces guard_file; leave it unset for profile %q",
				sc.Type,
				p.Name,
			)
		}
	}
	return nil
}

// kesAgentStoreDSN validates sc and returns the PostgreSQL connection string
// it names, or "" for the file and sqlite stores, which have none.
func kesAgentStoreDSN(sc config.KESAgentStoreConfig) (string, error) {
	if sc.Path != "" && sc.Type != "sqlite" {
		return "", errors.New(
			"kes_agent.store.path is set but kes_agent.store.type is not \"sqlite\"",
		)
	}
	// The SQLite DSN is path plus "?_pragma=...", and SQLite drops everything
	// from the first "?" of such a DSN, so the file it opens would not be the
	// file named here.
	if strings.Contains(sc.Path, "?") {
		return "", fmt.Errorf(
			"kes_agent.store.path must not contain \"?\", got %q",
			sc.Path,
		)
	}
	switch sc.Type {
	case "", "file":
		if sc.DSNEnv != "" {
			return "", errors.New(
				"kes_agent.store.dsn_env is set but kes_agent.store.type is not \"postgres\"",
			)
		}
		return "", nil
	case "sqlite":
		if sc.DSNEnv != "" {
			return "", errors.New(
				"kes_agent.store.dsn_env is set but kes_agent.store.type is not \"postgres\"",
			)
		}
		if sc.Path == "" {
			return "", errors.New(
				"kes_agent.store.type \"sqlite\" requires kes_agent.store.path",
			)
		}
		// An in-memory database would lose the guard and the key on restart.
		if sc.Path == ":memory:" || strings.HasPrefix(sc.Path, "file:") {
			return "", fmt.Errorf(
				"kes_agent.store.path must be a file path, got %q",
				sc.Path,
			)
		}
		return "", nil
	case "postgres":
		if sc.DSNEnv == "" {
			return "", errors.New(
				"kes_agent.store.type \"postgres\" requires kes_agent.store.dsn_env",
			)
		}
		dsn := os.Getenv(sc.DSNEnv)
		if dsn == "" {
			return "", fmt.Errorf(
				"kes_agent.store.dsn_env %q is set but the environment variable is empty",
				sc.DSNEnv,
			)
		}
		return dsn, nil
	default:
		return "", fmt.Errorf(
			"kes_agent.store.type must be \"file\", \"postgres\" or \"sqlite\", got %q",
			sc.Type,
		)
	}
}

// kesAgentProfiles builds the agent's profiles from kc: the profiles list, or
// one profile named kesagent.DefaultProfileName from the single-pool fields.
func kesAgentProfiles(
	kc config.KESAgentConfig,
) ([]kesagent.ProfileConfig, error) {
	if err := validateRemoteClientTransport(kc); err != nil {
		return nil, err
	}
	if kc.AttestedRequireHybridTLS && kc.AttestedListenAddress == "" {
		return nil, errors.New(
			"kes_agent.attested_require_hybrid_tls requires kes_agent.attested_listen_address",
		)
	}
	if len(kc.Profiles) == 0 {
		p, err := kesAgentProfile(config.KESAgentProfileConfig{
			Name:              kesagent.DefaultProfileName,
			ColdVKeyFile:      kc.ColdVKeyFile,
			ColdVKeyHex:       kc.ColdVKeyHex,
			SystemStart:       kc.SystemStart,
			NetworkMagic:      kc.NetworkMagic,
			ShelleyStartSlot:  kc.ShelleyStartSlot,
			ShelleyStartTime:  kc.ShelleyStartTime,
			SlotLength:        kc.SlotLength,
			SlotsPerKESPeriod: kc.SlotsPerKESPeriod,
			MaxKESEvolutions:  kc.MaxKESEvolutions,
			MaxClockSkew:      kc.MaxClockSkew,
			GuardFile:         kc.GuardFile,

			ControlClientSPKISHA256:  kc.ControlClientSPKISHA256,
			SignClientSPKISHA256:     kc.SignClientSPKISHA256,
			ControlClientCommonNames: kc.ControlClientCommonNames,
			SignClientCommonNames:    kc.SignClientCommonNames,
		}, "kes_agent")
		if err != nil {
			return nil, err
		}
		return []kesagent.ProfileConfig{p}, nil
	}
	if kc.ColdVKeyFile != "" || kc.ColdVKeyHex != "" ||
		kc.SystemStart != "" || kc.NetworkMagic != 0 ||
		kc.SlotsPerKESPeriod != 0 ||
		kc.GuardFile != "" || kc.ShelleyStartTime != "" ||
		kc.ShelleyStartSlot != 0 || kc.MaxClockSkew != "" ||
		len(kc.ControlClientSPKISHA256) > 0 ||
		len(kc.SignClientSPKISHA256) > 0 ||
		len(kc.ControlClientCommonNames) > 0 ||
		len(kc.SignClientCommonNames) > 0 {
		return nil, errors.New(
			"kes_agent.profiles replaces cold_vkey_file, cold_vkey_hex, system_start, network_magic, shelley_start_slot, shelley_start_time, slots_per_kes_period, max_clock_skew, guard_file, control_client_common_names, sign_client_common_names, control_client_spki_sha256 and sign_client_spki_sha256; set them in each profile",
		)
	}
	// slot_length and max_kes_evolutions carry config defaults, so only a
	// value other than the default (or unset) can have been set by the
	// operator; it would otherwise be ignored in favour of each profile's
	// own setting.
	if (kc.SlotLength != 0 && kc.SlotLength != 1) ||
		(kc.MaxKESEvolutions != 0 && kc.MaxKESEvolutions != 62) {
		return nil, errors.New(
			"kes_agent.profiles replaces slot_length and max_kes_evolutions; set them in each profile",
		)
	}
	out := make([]kesagent.ProfileConfig, 0, len(kc.Profiles))
	for i, pc := range kc.Profiles {
		if pc.SlotLength == 0 {
			pc.SlotLength = 1
		}
		p, err := kesAgentProfile(
			pc,
			fmt.Sprintf("kes_agent.profiles[%d]", i),
		)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// kesAgentProfile validates one profile's settings; field names errors with
// the config path the setting came from.
func kesAgentProfile(
	pc config.KESAgentProfileConfig,
	field string,
) (kesagent.ProfileConfig, error) {
	if pc.SlotsPerKESPeriod == 0 {
		return kesagent.ProfileConfig{}, fmt.Errorf(
			"%s.slots_per_kes_period must be set",
			field,
		)
	}
	if pc.SlotLength <= 0 {
		return kesagent.ProfileConfig{}, fmt.Errorf(
			"%s.slot_length must be positive, got %v",
			field,
			pc.SlotLength,
		)
	}
	systemStart, err := time.Parse(time.RFC3339, pc.SystemStart)
	if err != nil {
		return kesagent.ProfileConfig{}, fmt.Errorf(
			"%s.system_start must be RFC3339: %w",
			field,
			err,
		)
	}
	var shelleyStart time.Time
	if pc.ShelleyStartTime != "" {
		shelleyStart, err = time.Parse(time.RFC3339, pc.ShelleyStartTime)
		if err != nil {
			return kesagent.ProfileConfig{}, fmt.Errorf(
				"%s.shelley_start_time must be RFC3339: %w",
				field,
				err,
			)
		}
	}
	var maxClockSkew time.Duration
	if pc.MaxClockSkew != "" {
		maxClockSkew, err = time.ParseDuration(pc.MaxClockSkew)
		if err != nil || maxClockSkew <= 0 {
			return kesagent.ProfileConfig{}, fmt.Errorf(
				"%s.max_clock_skew must be a positive duration, got %q",
				field,
				pc.MaxClockSkew,
			)
		}
	}
	coldVKey, err := loadColdVKey(pc.ColdVKeyHex, pc.ColdVKeyFile)
	if err != nil {
		return kesagent.ProfileConfig{}, fmt.Errorf(
			"%s: load cold verification key: %w",
			field,
			err,
		)
	}
	control, err := parseSPKIList(
		field+".control_client_spki_sha256",
		pc.ControlClientSPKISHA256,
	)
	if err != nil {
		return kesagent.ProfileConfig{}, err
	}
	sign, err := parseSPKIList(
		field+".sign_client_spki_sha256",
		pc.SignClientSPKISHA256,
	)
	if err != nil {
		return kesagent.ProfileConfig{}, err
	}
	controlNames, err := parseCommonNameList(
		field+".control_client_common_names",
		pc.ControlClientCommonNames,
	)
	if err != nil {
		return kesagent.ProfileConfig{}, err
	}
	signNames, err := parseCommonNameList(
		field+".sign_client_common_names",
		pc.SignClientCommonNames,
	)
	if err != nil {
		return kesagent.ProfileConfig{}, err
	}
	return kesagent.ProfileConfig{
		Name:              pc.Name,
		ControlClientSPKI: control,
		SignClientSPKI:    sign,
		SystemStart:       systemStart,
		NetworkMagic:      pc.NetworkMagic,
		ShelleyStartSlot:  pc.ShelleyStartSlot,
		ShelleyStartTime:  shelleyStart,
		SlotLength:        time.Duration(pc.SlotLength * float64(time.Second)),
		SlotsPerKESPeriod: pc.SlotsPerKESPeriod,
		MaxKESEvolutions:  pc.MaxKESEvolutions,
		MaxClockSkew:      maxClockSkew,
		ColdVKey:          coldVKey,
		GuardPath:         pc.GuardFile,

		ControlClientCommonNames: controlNames,
		SignClientCommonNames:    signNames,
	}, nil
}

// loadColdVKey resolves the pool cold verification key from an inline hex value
// or a file (cardano-cli text envelope or raw/hex), returning the raw 32 bytes.
func loadColdVKey(hexStr, filePath string) ([]byte, error) {
	if hexStr != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
		if err != nil {
			return nil, fmt.Errorf("cold_vkey_hex: %w", err)
		}
		return unwrapVKey(raw)
	}
	if filePath == "" {
		return nil, errors.New(
			"one of kes_agent.cold_vkey_hex or kes_agent.cold_vkey_file is required",
		)
	}
	fileBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read %q: %w", filePath, err)
	}
	// A raw 32-byte binary file (one of the documented formats) is not valid
	// hex or JSON text, so it must be detected before routing through
	// ReadCborInput, which only understands hex-encoded or envelope text.
	// Guard the heuristic with looksLikeText: raw key material is random
	// bytes and vanishingly unlikely to be all printable text, so a 32-byte
	// file that IS text-shaped (e.g. malformed/truncated hex or JSON that
	// happens to be 32 bytes long) still falls through to the decode path
	// below and surfaces a clear error instead of being silently accepted.
	if len(fileBytes) == 32 && !looksLikeText(fileBytes) {
		return unwrapVKey(fileBytes)
	}
	raw, err := bursa.ReadCborInput(fileBytes)
	if err != nil {
		return nil, err
	}
	return unwrapVKey(raw)
}

// looksLikeText reports whether b consists entirely of printable ASCII and
// common whitespace (spaces, tabs, newlines) -- the shape of hex-encoded or
// JSON-envelope key files. Raw 32-byte key material is random and
// vanishingly unlikely to satisfy this.
func looksLikeText(b []byte) bool {
	for _, c := range b {
		switch {
		case c == '\n' || c == '\r' || c == '\t':
			continue
		case c < 0x20 || c > 0x7e:
			return false
		}
	}
	return true
}

// unwrapVKey returns the raw 32-byte key from either a bare 32-byte value or a
// CBOR bytestring wrapping it.
func unwrapVKey(b []byte) ([]byte, error) {
	if len(b) == 32 {
		return b, nil
	}
	var inner []byte
	if _, err := cbor.Decode(b, &inner); err != nil {
		return nil, fmt.Errorf(
			"cold vkey is neither 32 raw bytes nor CBOR bytes: %w",
			err,
		)
	}
	if len(inner) != 32 {
		return nil, fmt.Errorf("cold vkey must be 32 bytes, got %d", len(inner))
	}
	return inner, nil
}

// parseSocketMode parses an octal file-mode string (e.g. "0600"), defaulting to
// 0600 when empty.
func parseSocketMode(s string) (os.FileMode, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0o600, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("socket mode %q: %w", s, err)
	}
	return os.FileMode(v), nil
}

// validateServiceSocketMode rejects a service-socket mode that grants other
// (world) write access. Connecting to a Unix socket requires write permission
// on the socket file, so a world-writable service socket would let any local
// user receive a pushed KES signing key (serve-key mode) or submit sign
// requests (sign mode). Group write is intentionally still allowed: the
// documented producer setup shares the service socket with a dedicated group.
func validateServiceSocketMode(mode os.FileMode) error {
	if mode.Perm()&0o002 != 0 {
		return fmt.Errorf(
			"service socket mode %04o must not grant other (world) write access",
			mode.Perm(),
		)
	}
	return nil
}

// validateControlSocketMode rejects a control-socket mode that grants group
// or other write access. The control socket accepts gen-staged-key,
// install-key, and drop-key commands, so a group/other-writable peer could
// install or drop KES keys; unlike the service socket, it must never be
// widened beyond owner-only write access.
func validateControlSocketMode(mode os.FileMode) error {
	if mode.Perm()&0o022 != 0 {
		return fmt.Errorf(
			"control socket mode %04o must not grant group or other write access",
			mode.Perm(),
		)
	}
	return nil
}

// validateRemoteClientTransport refuses a remote client list unless the
// attested listener is TLS with client certificate verification, the only
// transport on which a client can be identified.
func validateRemoteClientTransport(kc config.KESAgentConfig) error {
	field := remoteClientListField("kes_agent", config.KESAgentProfileConfig{
		ControlClientSPKISHA256:  kc.ControlClientSPKISHA256,
		SignClientSPKISHA256:     kc.SignClientSPKISHA256,
		ControlClientCommonNames: kc.ControlClientCommonNames,
		SignClientCommonNames:    kc.SignClientCommonNames,
	})
	for i, pc := range kc.Profiles {
		if field != "" {
			break
		}
		field = remoteClientListField(fmt.Sprintf("kes_agent.profiles[%d]", i), pc)
	}
	if field == "" {
		return nil
	}
	if kc.AttestedListenAddress == "" || kc.AttestedPlaintext ||
		kc.AttestedClientCAFile == "" {
		return fmt.Errorf(
			"%s requires attested_listen_address with attested_client_ca_file and cannot be combined with attested_plaintext",
			field,
		)
	}
	return nil
}

// remoteClientListField names the first remote client list pc sets, prefixed
// by its config path, or returns "".
func remoteClientListField(prefix string, pc config.KESAgentProfileConfig) string {
	switch {
	case len(pc.SignClientSPKISHA256) > 0:
		return prefix + ".sign_client_spki_sha256"
	case len(pc.ControlClientSPKISHA256) > 0:
		return prefix + ".control_client_spki_sha256"
	case len(pc.SignClientCommonNames) > 0:
		return prefix + ".sign_client_common_names"
	case len(pc.ControlClientCommonNames) > 0:
		return prefix + ".control_client_common_names"
	}
	return ""
}

// parseSPKIList decodes SHA-256 SubjectPublicKeyInfo digests, each exactly 32
// bytes as hex. Case is ignored; field names errors with the config path.
func parseSPKIList(field string, entries []string) ([][sha256.Size]byte, error) {
	out := make([][sha256.Size]byte, 0, len(entries))
	for i, entry := range entries {
		raw, err := hex.DecodeString(strings.TrimSpace(entry))
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf(
				"%s[%d] must be 64 hex characters (32 bytes)", field, i,
			)
		}
		out = append(out, [sha256.Size]byte(raw))
	}
	return out, nil
}

// parseCommonNameList checks a client CommonName list: every entry must name
// something once surrounding space is trimmed. Matching is exact and
// case-sensitive.
func parseCommonNameList(field string, entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for i, entry := range entries {
		name := strings.TrimSpace(entry)
		if name == "" {
			return nil, fmt.Errorf("%s[%d] must not be empty", field, i)
		}
		out = append(out, name)
	}
	return out, nil
}
