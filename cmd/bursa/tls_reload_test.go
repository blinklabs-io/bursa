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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/signer/api"
	"github.com/blinklabs-io/bursa/kesagent/wire"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type reloadCert struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	keyPEM  []byte
}

func (c reloadCert) spki() string {
	sum := sha256.Sum256(c.cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func (c reloadCert) tlsCert() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key}
}

var reloadSerial atomic.Int64

// reloadIssue signs tmpl with parent, or self-signs it when parent is nil.
func reloadIssue(t *testing.T, parent *reloadCert, tmpl *x509.Certificate) reloadCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(reloadSerial.Add(1))
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	if tmpl.IsCA {
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return reloadCert{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

// reloadPKI is a server CA with two server certificates and two client CAs,
// old and new, each with a client certificate, as in a CA rotation.
type reloadPKI struct {
	serverCA, serverA, serverB reloadCert
	oldCA, newCA               reloadCert
	oldClient, newClient       reloadCert
}

func newReloadPKI(t *testing.T) reloadPKI {
	t.Helper()
	var p reloadPKI
	p.serverCA = reloadIssue(t, nil, &x509.Certificate{
		Subject: pkix.Name{CommonName: "server ca"}, IsCA: true,
	})
	server := func() reloadCert {
		return reloadIssue(t, &p.serverCA, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "server"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
	}
	p.serverA, p.serverB = server(), server()
	p.oldCA = reloadIssue(t, nil, &x509.Certificate{
		Subject: pkix.Name{CommonName: "old client ca"}, IsCA: true,
	})
	p.newCA = reloadIssue(t, nil, &x509.Certificate{
		Subject: pkix.Name{CommonName: "new client ca"}, IsCA: true,
	})
	client := func(ca *reloadCert) reloadCert {
		return reloadIssue(t, ca, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "producer-a"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
	}
	p.oldClient, p.newClient = client(&p.oldCA), client(&p.newCA)
	return p
}

// replaceFile publishes data at path by renaming a new file over it, with
// owner-only access as the kes-agent key file requires.
func replaceFile(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		t.Fatal(err)
	}
}

type reloadFiles struct{ cert, key, ca string }

func writeReloadFiles(t *testing.T, server reloadCert, cas ...reloadCert) reloadFiles {
	t.Helper()
	dir := t.TempDir()
	f := reloadFiles{
		cert: filepath.Join(dir, "tls.crt"),
		key:  filepath.Join(dir, "tls.key"),
		ca:   filepath.Join(dir, "ca.crt"),
	}
	replaceFile(t, f.cert, server.certPEM)
	replaceFile(t, f.key, server.keyPEM)
	replaceFile(t, f.ca, caBundle(cas...))
	return f
}

func (f reloadFiles) rotate(t *testing.T, server reloadCert) {
	t.Helper()
	replaceFile(t, f.key, server.keyPEM)
	replaceFile(t, f.cert, server.certPEM)
}

func caBundle(cas ...reloadCert) []byte {
	out := []byte{}
	for _, c := range cas {
		out = append(out, c.certPEM...)
	}
	return out
}

// syncLog collects log output written from handshake goroutines.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *syncLog) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, nil))
}

// attestedHandshake completes one TLS handshake with the attested listener ln,
// as client when it is non-nil, and returns the served certificate's SPKI and
// the server-side handshake error.
func attestedHandshake(
	t *testing.T,
	ln net.Listener,
	p reloadPKI,
	client *reloadCert,
) (string, error) {
	t.Helper()
	server := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			server <- err
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			server <- err
			return
		}
		_, _ = tc.Write([]byte{1})
		server <- nil
	}()
	roots := x509.NewCertPool()
	roots.AddCert(p.serverCA.cert)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1"}
	if client != nil {
		cfg.Certificates = []tls.Certificate{client.tlsCert()}
	}
	served := ""
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cfg)
	if err == nil {
		sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo)
		served = hex.EncodeToString(sum[:])
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
	}
	return served, <-server
}

// The attested listener serves a rotated keypair and client CA bundle from the
// next handshake, keeps the last good pair while a rotation is half written,
// and staged-key attestations follow the served key without a handshake.
func TestAttestedListenerReloadsRotatedFiles(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA, p.oldCA, p.newCA)
	logs := &syncLog{}
	ln, attestedTLS, err := attestedListener(config.KESAgentConfig{
		AttestedListenAddress:    "127.0.0.1:0",
		AttestedTLSCertFile:      f.cert,
		AttestedTLSKeyFile:       f.key,
		AttestedClientCAFile:     f.ca,
		AttestedRequireHybridTLS: true,
	}, logs.logger())
	if err != nil {
		t.Fatalf("attestedListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	source := stagedKeyAttestationSource(nil, attestedTLS)
	attests := func(want reloadCert) {
		t.Helper()
		att, err := wire.SignStagedKey(source(), "pool", make([]byte, 32), make([]byte, 28))
		if err != nil {
			t.Fatal(err)
		}
		if err := att.Verify(); err != nil {
			t.Fatal(err)
		}
		if sum := att.SPKISHA256(); hex.EncodeToString(sum[:]) != want.spki() {
			t.Fatalf("attestation SPKI %x, want %s", sum, want.spki())
		}
	}
	serves := func(client *reloadCert, want reloadCert) {
		t.Helper()
		served, err := attestedHandshake(t, ln, p, client)
		if err != nil {
			t.Fatalf("handshake: %v", err)
		}
		if served != want.spki() {
			t.Fatalf("served %s, want %s", served, want.spki())
		}
	}
	refuses := func(client *reloadCert) {
		t.Helper()
		if _, err := attestedHandshake(t, ln, p, client); err == nil {
			t.Fatal("handshake succeeded")
		}
	}

	// Overlap bundle [old, new]: both clients admitted.
	serves(&p.oldClient, p.serverA)
	serves(&p.newClient, p.serverA)
	refuses(nil)
	attests(p.serverA)

	// Keypair rotation: the attestation key follows before any handshake.
	f.rotate(t, p.serverB)
	attests(p.serverB)
	serves(&p.newClient, p.serverB)
	if !strings.Contains(logs.String(), "server_spki_sha256="+p.serverB.spki()) {
		t.Fatalf("rotated server_spki_sha256 not logged:\n%s", logs)
	}

	// A certificate published ahead of its key is not served.
	replaceFile(t, f.cert, p.serverA.certPEM)
	serves(&p.newClient, p.serverB)
	attests(p.serverB)
	if !strings.Contains(logs.String(), "TLS certificate reload failed") {
		t.Fatalf("mismatched pair not logged:\n%s", logs)
	}
	replaceFile(t, f.key, p.serverA.keyPEM)
	serves(&p.newClient, p.serverA)

	// CA rotation to [new]: the old CA's client is refused.
	replaceFile(t, f.ca, caBundle(p.newCA))
	refuses(&p.oldClient)
	serves(&p.newClient, p.serverA)

	// A bundle with a block that is not a certificate is refused whole.
	replaceFile(t, f.ca, append(caBundle(p.oldCA), p.oldClient.keyPEM...))
	refuses(&p.oldClient)
	serves(&p.newClient, p.serverA)
}

// A dedicated staged-key attestation key is used however the TLS key rotates.
func TestAttestedListenerRotationKeepsConfiguredAttestationKey(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA, p.oldCA)
	ln, attestedTLS, err := attestedListener(config.KESAgentConfig{
		AttestedListenAddress: "127.0.0.1:0",
		AttestedTLSCertFile:   f.cert,
		AttestedTLSKeyFile:    f.key,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, configured, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	source := stagedKeyAttestationSource(configured, attestedTLS)
	f.rotate(t, p.serverB)
	if got := attestedTLS.Keypair().SPKISHA256; got != p.serverB.spki() {
		t.Fatalf("listener serves %s, want %s", got, p.serverB.spki())
	}
	if source() != configured {
		t.Fatal("TLS rotation replaced the configured attestation key")
	}
}

// signerRig serves the signer's mux under newSignerServerTLS, with an mTLS
// endpoint that echoes the caller and the health endpoints.
type signerRig struct {
	addr string
	p    reloadPKI
}

func newSignerRig(t *testing.T, p reloadPKI, sc config.SignerConfig, logger *slog.Logger) signerRig {
	t.Helper()
	tlsCfg, err := newSignerServerTLS(sc, logger)
	if err != nil {
		t.Fatalf("newSignerServerTLS: %v", err)
	}
	echo := api.AuthMiddleware(
		[]api.Authenticator{newSignerMTLSAuthenticator(sc)},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, api.CallerFromContext(r.Context()))
		}),
	)
	srv := newSignerHTTPServer("", newSignerMux(echo, api.HealthHandler(nil)))
	srv.TLSConfig = tlsCfg
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return signerRig{addr: ln.Addr().String(), p: p}
}

type signerResult struct {
	served  string
	proto   string
	status  int
	body    string
	resumed bool
	err     error
}

// get requests path on a fresh connection, as client when it is non-nil.
func (r signerRig) get(t *testing.T, path string, client *reloadCert) signerResult {
	t.Helper()
	return r.getWithCache(t, path, client, nil)
}

// getWithCache is get with a TLS session cache, so the connection resumes a
// session an earlier one with the same cache was issued.
func (r signerRig) getWithCache(
	t *testing.T,
	path string,
	client *reloadCert,
	cache tls.ClientSessionCache,
) signerResult {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(r.p.serverCA.cert)
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		RootCAs:            roots,
		ServerName:         "127.0.0.1",
		NextProtos:         []string{"h2", "http/1.1"},
		ClientSessionCache: cache,
	}
	if client != nil {
		cfg.Certificates = []tls.Certificate{client.tlsCert()}
	}
	var out signerResult
	transport := &http.Transport{
		TLSClientConfig:   cfg,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := httpClient.Get("https://" + r.addr + path)
	if err != nil {
		out.err = err
		return out
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	out.status, out.body, out.proto = resp.StatusCode, string(body), resp.Proto
	out.resumed = resp.TLS.DidResume
	sum := sha256.Sum256(resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	out.served = hex.EncodeToString(sum[:])
	return out
}

func (r signerRig) wantOK(t *testing.T, path string, client *reloadCert, served reloadCert, body string) {
	t.Helper()
	res := r.get(t, path, client)
	if res.err != nil || res.status != http.StatusOK {
		t.Fatalf("GET %s: status %d err %v", path, res.status, res.err)
	}
	if res.served != served.spki() {
		t.Fatalf("served %s, want %s", res.served, served.spki())
	}
	if body != "" && res.body != body {
		t.Fatalf("GET %s body %q, want %q", path, res.body, body)
	}
	// The per-handshake config keeps HTTP/2, as ListenAndServeTLS offered.
	if res.proto != "HTTP/2.0" {
		t.Fatalf("GET %s negotiated %s, want HTTP/2.0", path, res.proto)
	}
}

// The signer serves a rotated keypair and client CA bundle from the next
// connection; with require_client_cert unset, probes without a certificate
// keep working throughout.
func TestSignerServerTLSReloadsRotatedFiles(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA, p.oldCA, p.newCA)
	logs := &syncLog{}
	sc := config.SignerConfig{
		TLSCertFile:      f.cert,
		TLSKeyFile:       f.key,
		ClientCACert:     f.ca,
		RequireHybridTLS: true,
	}
	r := newSignerRig(t, p, sc, logs.logger())

	r.wantOK(t, "/healthz", nil, p.serverA, "")
	r.wantOK(t, "/v1/whoami", &p.oldClient, p.serverA, "producer-a")
	r.wantOK(t, "/v1/whoami", &p.newClient, p.serverA, "producer-a")

	f.rotate(t, p.serverB)
	r.wantOK(t, "/healthz", nil, p.serverB, "")
	r.wantOK(t, "/v1/whoami", &p.newClient, p.serverB, "producer-a")

	// Half-written rotation: the last good pair stays in service.
	replaceFile(t, f.cert, p.serverA.certPEM)
	r.wantOK(t, "/healthz", nil, p.serverB, "")
	if !strings.Contains(logs.String(), "TLS certificate reload failed") {
		t.Fatalf("mismatched pair not logged:\n%s", logs)
	}
	replaceFile(t, f.cert, []byte("garbage"))
	r.wantOK(t, "/healthz", nil, p.serverB, "")
	f.rotate(t, p.serverA)
	r.wantOK(t, "/healthz", nil, p.serverA, "")

	// A session the old-CA client holds from before the CA rotation.
	cache := tls.NewLRUClientSessionCache(4)
	r.wantOK(t, "/healthz", nil, p.serverA, "")
	if res := r.getWithCache(t, "/v1/whoami", &p.oldClient, cache); res.err != nil ||
		res.body != "producer-a" {
		t.Fatalf("old-CA client before rotation: %+v", res)
	}
	if res := r.getWithCache(t, "/v1/whoami", &p.oldClient, cache); !res.resumed ||
		res.body != "producer-a" {
		t.Fatalf("old-CA client did not resume before rotation: %+v", res)
	}

	replaceFile(t, f.ca, caBundle(p.newCA))
	if res := r.getWithCache(t, "/v1/whoami", &p.oldClient, cache); res.err == nil &&
		(res.status != http.StatusUnauthorized || res.body == "producer-a") {
		t.Fatalf("old-CA client admitted by resuming after CA rotation: %+v", res)
	}
	// The CertificateRequest now names only the new CA, so the client
	// withholds its old certificate and is left unauthenticated; a client
	// that sent it anyway would fail verification.
	if res := r.get(t, "/v1/whoami", &p.oldClient); res.err == nil &&
		(res.status != http.StatusUnauthorized || res.body == "producer-a") {
		t.Fatalf("old-CA client admitted after CA rotation: status %d body %q", res.status, res.body)
	}
	r.wantOK(t, "/v1/whoami", &p.newClient, p.serverA, "producer-a")
	r.wantOK(t, "/healthz", nil, p.serverA, "")
}

func TestSignerServerTLSRequireClientCertAfterReload(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA, p.oldCA)
	r := newSignerRig(t, p, config.SignerConfig{
		TLSCertFile:       f.cert,
		TLSKeyFile:        f.key,
		ClientCACert:      f.ca,
		RequireClientCert: true,
	}, slog.New(slog.DiscardHandler))
	f.rotate(t, p.serverB)
	if res := r.get(t, "/healthz", nil); res.err == nil {
		t.Fatal("connection without a client certificate admitted")
	}
	r.wantOK(t, "/v1/whoami", &p.oldClient, p.serverB, "producer-a")
}

func TestNewSignerServerTLSRefusesBadFiles(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA, p.oldCA)
	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	// One complete CA and the next one cut off partway.
	partial := filepath.Join(t.TempDir(), "partial.pem")
	replaceFile(t, partial, append(caBundle(p.oldCA), p.newCA.certPEM[:len(p.newCA.certPEM)/2]...))
	for name, sc := range map[string]config.SignerConfig{
		"mismatched key":    {TLSCertFile: f.cert, TLSKeyFile: writeReloadFiles(t, p.serverB).key},
		"missing cert":      {TLSCertFile: junk + ".none", TLSKeyFile: f.key},
		"bad client CA":     {TLSCertFile: f.cert, TLSKeyFile: f.key, ClientCACert: junk},
		"partial client CA": {TLSCertFile: f.cert, TLSKeyFile: f.key, ClientCACert: partial},
	} {
		if _, err := newSignerServerTLS(sc, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// signerCRLBlock is a complete PEM block of a type the signer's client CA
// bundle may carry alongside its certificates.
var signerCRLBlock = []byte("-----BEGIN X509 CRL-----\nanVuaw==\n-----END X509 CRL-----\n")

// A client CA bundle that also carries other complete PEM blocks keeps
// starting the signer.
func TestNewSignerServerTLSAcceptsOtherPEMBlocks(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA)
	replaceFile(t, f.ca, append(append(caBundle(p.oldCA), signerCRLBlock...), p.newCA.certPEM...))
	r := newSignerRig(t, p, config.SignerConfig{
		TLSCertFile:  f.cert,
		TLSKeyFile:   f.key,
		ClientCACert: f.ca,
	}, slog.New(slog.DiscardHandler))
	r.wantOK(t, "/v1/whoami", &p.oldClient, p.serverA, "producer-a")
	r.wantOK(t, "/v1/whoami", &p.newClient, p.serverA, "producer-a")
}

// A client CA bundle caught halfway through a rewrite, or holding a
// certificate that does not parse, must not replace the pool in service with
// one missing some of its CAs; the complete bundle that follows is taken.
func TestSignerServerTLSReloadRefusesIncompleteClientCABundle(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	unparsable := []byte("-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n")
	for name, tail := range map[string][]byte{
		"truncated":     p.newCA.certPEM[:len(p.newCA.certPEM)/2],
		"partial begin": []byte("-----BEG"),
		"unparsable":    unparsable,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := writeReloadFiles(t, p.serverA, p.oldCA, p.newCA)
			logs := &syncLog{}
			r := newSignerRig(t, p, config.SignerConfig{
				TLSCertFile:  f.cert,
				TLSKeyFile:   f.key,
				ClientCACert: f.ca,
			}, logs.logger())

			replaceFile(t, f.ca, append(caBundle(p.oldCA), tail...))
			r.wantOK(t, "/v1/whoami", &p.newClient, p.serverA, "producer-a")
			r.wantOK(t, "/v1/whoami", &p.oldClient, p.serverA, "producer-a")
			if !strings.Contains(logs.String(), "client CA reload failed") {
				t.Fatalf("incomplete bundle not logged:\n%s", logs)
			}

			replaceFile(t, f.ca, append(caBundle(p.newCA), signerCRLBlock...))
			r.wantOK(t, "/v1/whoami", &p.newClient, p.serverA, "producer-a")
			if res := r.get(t, "/v1/whoami", &p.oldClient); res.err == nil &&
				(res.status != http.StatusUnauthorized || res.body == "producer-a") {
				t.Fatalf("old-CA client admitted after reload: status %d body %q", res.status, res.body)
			}
		})
	}
}
