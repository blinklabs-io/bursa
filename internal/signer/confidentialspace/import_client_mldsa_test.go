// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package confidentialspace

import (
	"crypto/ed25519"
	"crypto/tls"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestImportClientBuildsMLDSA65AuthorizedImport(t *testing.T) {
	t.Parallel()
	h, authority := mldsaImportHarness(t, 0x41)
	ch := h.challenge()
	p := h.params()
	p.Authority = authority
	req, err := BuildImportRequest(t.Context(), acceptEvidence{}, ch, p)
	if err != nil {
		t.Fatalf("build with an ML-DSA-65 authority: %v", err)
	}
	if len(req.Authorization) != mldsa65.SignatureSize {
		t.Fatalf("authorization is %d bytes", len(req.Authorization))
	}
	if err := h.importer.Import(t.Context(), req); err != nil {
		t.Fatalf("import authorized by the client: %v", err)
	}
	select {
	case <-h.importer.Done():
	default:
		t.Fatal("import did not finish")
	}
}

func TestImportClientMLDSA65AuthorityNegatives(t *testing.T) {
	t.Parallel()
	_, other := mldsaImportHarness(t, 0x43)

	t.Run("other authority pinned", func(t *testing.T) {
		t.Parallel()
		h, _ := mldsaImportHarness(t, 0x42)
		ch := h.challenge()
		p := h.params()
		p.Authority = other
		req, err := BuildImportRequest(t.Context(), acceptEvidence{}, ch, p)
		if err != nil {
			t.Fatal(err)
		}
		h.requireRefused(req, errImportAuthorization)
	})
	t.Run("tampered request", func(t *testing.T) {
		t.Parallel()
		h, authority := mldsaImportHarness(t, 0x42)
		ch := h.challenge()
		p := h.params()
		p.Authority = authority
		req, err := BuildImportRequest(t.Context(), acceptEvidence{}, ch, p)
		if err != nil {
			t.Fatal(err)
		}
		req.Ciphertext[0] ^= 1
		h.requireRefused(req, errImportAuthorization)
	})
	t.Run("Ed25519 authority against a pinned ML-DSA-65 key", func(t *testing.T) {
		t.Parallel()
		h, _ := mldsaImportHarness(t, 0x42)
		ch := h.challenge()
		req, err := BuildImportRequest(t.Context(), acceptEvidence{}, ch, h.params())
		if err != nil {
			t.Fatal(err)
		}
		if len(req.Authorization) != ed25519.SignatureSize {
			t.Fatalf("authorization is %d bytes", len(req.Authorization))
		}
		h.requireRefused(req, errImportRequest)
	})
	t.Run("malformed Ed25519 authority", func(t *testing.T) {
		t.Parallel()
		h := newImportHarness(t)
		p := h.params()
		p.Authority = ed25519.PrivateKey(make([]byte, 10))
		if _, err := BuildImportRequest(t.Context(), acceptEvidence{}, h.challenge(), p); err == nil {
			t.Fatal("short Ed25519 authority accepted")
		}
	})
}

func TestImportClientEd25519AuthorityUnchanged(t *testing.T) {
	t.Parallel()
	h := newImportHarness(t)
	req, err := BuildImportRequest(
		t.Context(), acceptEvidence{}, h.challenge(), h.params(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Authorization) != ed25519.SignatureSize {
		t.Fatalf("authorization is %d bytes", len(req.Authorization))
	}
	if err := h.importer.Import(t.Context(), req); err != nil {
		t.Fatalf("Ed25519 authorized import: %v", err)
	}
}

func TestImportClientAcceptsMLDSA65Authority(t *testing.T) {
	t.Parallel()
	_, other := mldsaImportHarness(t, 0x44)
	pub := other.Public().(*mldsa65.PublicKey).Bytes()
	c, err := newImportClient("https://workload.example", pub, &tls.Config{
		MinVersion: tls.VersionTLS13,
	})
	if err != nil || c == nil {
		t.Fatalf("ML-DSA-65 authority refused by the client: %v", err)
	}
}
