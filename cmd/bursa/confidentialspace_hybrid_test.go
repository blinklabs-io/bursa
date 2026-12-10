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
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa"
)

// dialMTLS handshakes with a server using serverConfig, presenting
// clientCertificate and offering curves, and returns the negotiated group.
// The client trusts any server certificate, so with a valid client certificate
// the group is the only reason the handshake can fail.
func dialMTLS(
	t *testing.T,
	serverConfig *tls.Config,
	clientCertificate tls.Certificate,
	curves []tls.CurveID,
) (tls.CurveID, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, serverConfig)
	t.Cleanup(func() { _ = tlsLn.Close() })
	go func() {
		c, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(),
		&tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{clientCertificate},
			CurvePreferences:   curves,
			InsecureSkipVerify: true, //nolint:gosec // throwaway test certificate
		},
	)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return conn.ConnectionState().CurveID, nil
}

func TestConfidentialSpaceTLSConfigRequireHybridTLS(t *testing.T) {
	t.Parallel()
	certFile, keyFile := writeConfidentialSpaceTLSFixture(t)
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	classical := []tls.CurveID{tls.X25519}

	build := func(requireHybrid bool) *tls.Config {
		config, err := confidentialSpaceTLSConfigFromSource(
			t.Context(), "", certFile, keyFile, certFile, "", requireHybrid,
		)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}

	curve, err := dialMTLS(t, build(false), certificate, classical)
	if err != nil || curve != tls.X25519 {
		t.Fatalf("default, classical client: curve=%s err=%v, want X25519", curve, err)
	}
	curve, err = dialMTLS(t, build(true), certificate, nil)
	if err != nil || curve != tls.X25519MLKEM768 {
		t.Fatalf("required, hybrid client: curve=%s err=%v", curve, err)
	}
	_, err = dialMTLS(t, build(true), certificate, classical)
	if err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("required, classical client: got %v, want handshake failure", err)
	}
}

// The secret-backed source reaches the same builder, so the setting holds
// whichever way the certificate is supplied.
func TestConfidentialSpaceTLSConfigForRequireHybridTLS(t *testing.T) {
	t.Parallel()
	certFile, keyFile := writeConfidentialSpaceTLSFixture(t)
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	config, err := confidentialSpaceTLSConfigFor(certificate, certFile, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = dialMTLS(t, config, certificate, []tls.CurveID{tls.X25519})
	if err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("classical client: got %v, want handshake failure", err)
	}
}

// The import command must pass --require-hybrid-tls to its client. The
// workload accepts only a classical group, so the flag alone decides whether
// the handshake is refused.
func TestConfidentialSpaceImportCommandRequireHybridTLS(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	f := newImportFixture(t)
	certFile := filepath.Join(f.dir, "workload.pem")
	keyFile := filepath.Join(f.dir, "workload.key")
	authorityFile := filepath.Join(f.dir, "authority.key")
	keyDER, err := x509.MarshalPKCS8PrivateKey(srv.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		certFile: pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: srv.Certificate().Raw,
		}),
		keyFile: pem.EncodeToMemory(&pem.Block{
			Type: "PRIVATE KEY", Bytes: keyDER,
		}),
		authorityFile: []byte(hex.EncodeToString(
			bytes.Repeat([]byte{7}, ed25519.SeedSize),
		)),
	} {
		if err := bursa.WriteSecretKeyFile(path, data); err != nil {
			t.Fatal(err)
		}
	}

	run := func(extra ...string) error {
		cmd := confidentialSpaceClientCommand()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetContext(t.Context())
		cmd.SetArgs(append([]string{
			"import",
			"--address", srv.URL,
			"--tls-ca-file", certFile,
			"--tls-client-cert-file", certFile,
			"--tls-client-key-file", keyFile,
			"--audience", "https://signer.example",
			"--image-digest", "sha256:" + strings.Repeat("ab", 32),
			"--kms-key", "k",
			"--signing-key-file", f.signingKey,
			"--vkey-file", f.vkeyFile,
			"--authority-key-file", authorityFile,
			"--profile", "pool@preview=0",
		}, extra...))
		return cmd.Execute()
	}

	if err := run(); err == nil ||
		strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("default: got %v, want a non-handshake error", err)
	}
	if err := run("--require-hybrid-tls"); err == nil ||
		!strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("--require-hybrid-tls: got %v, want handshake failure", err)
	}
}
