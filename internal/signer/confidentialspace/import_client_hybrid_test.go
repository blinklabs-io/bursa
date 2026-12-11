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

package confidentialspace

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The server certificate is the pinned CA and the client certificate; the
// server does not verify client certificates, so the key exchange group is the
// only reason a connection can fail.
func TestNewImportClientRequireHybridTLS(t *testing.T) {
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
			groups := make(chan tls.CurveID, 4)
			srv := httptest.NewUnstartedServer(
				http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					groups <- r.TLS.CurveID
					_ = json.NewEncoder(rw).Encode(ImportChallenge{
						Version: ImportProtocol, Challenge: []byte{1},
						Attestation: []byte("t"),
					})
				}),
			)
			srv.TLS = &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: tc.serverCurves,
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)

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
			caFile := filepath.Join(dir, "ca.pem")
			certFile := filepath.Join(dir, "client.pem")
			keyFile := filepath.Join(dir, "client.key")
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
			authority, _ := newEd25519(t)
			c, err := NewImportClient(
				srv.URL, caFile, certFile, keyFile, authority,
				tc.requireHybrid,
			)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Challenge(t.Context())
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
