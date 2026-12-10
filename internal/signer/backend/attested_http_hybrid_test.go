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

package backend

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// startHybridTestServer serves an empty inventory over TLS 1.3 offering only
// curves, and reports the group of each connection on the returned channel.
func startHybridTestServer(
	t *testing.T,
	curves []tls.CurveID,
) (*httptest.Server, chan tls.CurveID) {
	t.Helper()
	groups := make(chan tls.CurveID, 4)
	srv := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			groups <- r.TLS.CurveID
			_, _ = w.Write([]byte(
				`{"version":"bursa-attested-signer/1","keys":[],"attestation":"AA=="}`,
			))
		}),
	)
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, groups
}

// writeHybridTestFiles writes the server certificate as the pinned CA and as
// the client certificate; the server does not verify client certificates.
func writeHybridTestFiles(
	t *testing.T,
	srv *httptest.Server,
) (caFile, certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: srv.Certificate().Raw,
	})
	keyDER, err := x509.MarshalPKCS8PrivateKey(
		srv.TLS.Certificates[0].PrivateKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(dir, "ca.pem")
	certFile = filepath.Join(dir, "client.pem")
	keyFile = filepath.Join(dir, "client.key")
	for path, data := range map[string][]byte{
		caFile:   certPEM,
		certFile: certPEM,
		keyFile: pem.EncodeToMemory(&pem.Block{
			Type: "PRIVATE KEY", Bytes: keyDER,
		}),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return caFile, certFile, keyFile
}

func TestMTLSHTTPEnclaveRequireHybridTLS(t *testing.T) {
	t.Parallel()
	classical := []tls.CurveID{tls.X25519}
	for _, tc := range []struct {
		name          string
		serverCurves  []tls.CurveID
		requireHybrid bool
		wantCurve     tls.CurveID
		wantErr       string
	}{
		{"default accepts classical", classical, false, tls.X25519, ""},
		{"required negotiates hybrid", nil, true, tls.X25519MLKEM768, ""},
		{"required refuses classical", classical, true, 0, "handshake failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, groups := startHybridTestServer(t, tc.serverCurves)
			ca, cert, key := writeHybridTestFiles(t, srv)
			enc, err := NewMTLSHTTPEnclave(srv.URL, ca, cert, key)
			if err != nil {
				t.Fatal(err)
			}
			if tc.requireHybrid {
				if err := enc.RequireHybridTLS(); err != nil {
					t.Fatal(err)
				}
			}
			_, err = enc.Inventory(t.Context(), make([]byte, attestedNonceSize))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := <-groups; got != tc.wantCurve {
				t.Fatalf("negotiated %s, want %s", got, tc.wantCurve)
			}
		})
	}
}

// A plain HTTPS enclave trusts the system roots, so the test server's
// certificate is refused either way. The alert that arrives first says whether
// the key exchange group or the certificate was refused.
func TestHTTPEnclaveRequireHybridTLSWithoutPinnedCA(t *testing.T) {
	t.Parallel()
	srv, _ := startHybridTestServer(t, []tls.CurveID{tls.X25519})
	for _, tc := range []struct {
		name          string
		requireHybrid bool
		wantErr       string
	}{
		{"default reaches certificate check", false, "unknown authority"},
		{"required refuses classical group", true, "handshake failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			enc, err := NewHTTPEnclave(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if tc.requireHybrid {
				if err := enc.RequireHybridTLS(); err != nil {
					t.Fatal(err)
				}
			}
			_, err = enc.Inventory(t.Context(), make([]byte, attestedNonceSize))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestHTTPEnclaveRequireHybridTLSNeedsHTTPS(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{
		"http://127.0.0.1:8080",
		"unix:///run/enclave.sock",
	} {
		enc, err := NewHTTPEnclave(addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := enc.RequireHybridTLS(); err == nil ||
			!strings.Contains(err.Error(), "https") {
			t.Fatalf("%s: got %v, want an https requirement", addr, err)
		}
	}
}

// http.DefaultTransport sets up HTTP/2 when cloned, which leaves it a non-nil
// TLS config without a minimum version, so the plain HTTPS path must set the
// TLS 1.3 minimum on an existing config too.
func TestHTTPEnclaveRequireHybridTLSSetsTLS13Minimum(t *testing.T) {
	t.Parallel()
	enc, err := NewHTTPEnclave("https://127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.RequireHybridTLS(); err != nil {
		t.Fatal(err)
	}
	cfg := enc.client.Transport.(*http.Transport).TLSClientConfig
	if cfg == nil || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS client config %+v, want MinVersion TLS 1.3", cfg)
	}
}
