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

package signer

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
)

// The enclave trusts the system roots, so the test server's certificate is
// refused either way. The alert that arrives first says whether the key
// exchange group or the certificate was refused.
func TestLoadAttestedEnclaveRequireHybridTLS(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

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
			enclave, err := backend.NewHTTPEnclave(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			_, err = loadAttestedEnclave(
				t.Context(),
				config.SignerBackendConfig{
					Name: "gcp", Type: "confidential-space",
					RequireHybridTLS: tc.requireHybrid,
				},
				enclave,
				nil,
			)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadAttestedEnclaveRequireHybridTLSNeedsHTTPS(t *testing.T) {
	t.Parallel()
	enclave, err := backend.NewHTTPEnclave("http://127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	_, err = loadAttestedEnclave(
		t.Context(),
		config.SignerBackendConfig{
			Name: "gcp", Type: "confidential-space", RequireHybridTLS: true,
		},
		enclave,
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("got %v, want an https requirement", err)
	}
}

// Only the attested backends read require_hybrid_tls; on any other type it
// would silently leave the link classical.
func TestBuildBackendsRequireHybridTLSOnlyAttested(t *testing.T) {
	t.Parallel()
	for _, typ := range []string{"software", "sops", "vault", "pkcs11"} {
		cfg := config.SignerBackendConfig{
			Name:             typ,
			Type:             typ,
			Path:             t.TempDir(),
			RequireHybridTLS: true,
		}
		_, err := BuildBackends(t.Context(), []config.SignerBackendConfig{cfg})
		if err == nil || !strings.Contains(err.Error(), "require_hybrid_tls") {
			t.Fatalf("%s with require_hybrid_tls: got %v, want a require_hybrid_tls error", typ, err)
		}
	}
}
