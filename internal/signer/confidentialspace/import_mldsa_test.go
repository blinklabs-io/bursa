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
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// mldsaImportHarness is an import harness whose workload takes an ML-DSA-65
// provisioning authority.
func mldsaImportHarness(t *testing.T, seed byte) (*importHarness, crypto.Signer) {
	t.Helper()
	h := newImportHarness(t)
	s := [mldsa65.SeedSize]byte(bytes.Repeat([]byte{seed}, mldsa65.SeedSize))
	pub, priv := mldsa65.NewKeyFromSeed(&s)
	importer, err := NewImporter(ImportConfig{
		Audience: importAudience, KMSKey: testKMSKey, Tokens: h.tokens,
		Wrapper: h.wrapper, Store: h.store, Authority: pub.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = importer.Close() })
	h.importer = importer
	return h, priv
}

// reauthorizeWith signs the request as it now stands under its binding.
func reauthorizeWith(
	t *testing.T,
	ch ImportChallenge,
	r *ImportRequest,
	authority crypto.Signer,
) {
	t.Helper()
	binding := importBinding(
		ImportRoute, ch.Challenge, tokenNonceOf(ch.PublicKey, ch.KEMPublicKey),
		ch.PublicKey, r.ClientPublicKey, ch.KEMPublicKey, r.KEMCiphertext,
		testKMSKey, r.Profiles,
	)
	sig, err := signkey.Sign(
		authority, importAuthorizationDigest(binding, r.Ciphertext),
	)
	if err != nil {
		t.Fatal(err)
	}
	r.Authorization = sig
}

func TestImportAcceptsMLDSA65Authority(t *testing.T) {
	t.Parallel()
	h, authority := mldsaImportHarness(t, 0x31)
	ch := h.challenge()
	req := h.request(ch)
	reauthorizeWith(t, ch, &req, authority)
	if len(req.Authorization) != mldsa65.SignatureSize {
		t.Fatalf("authorization is %d bytes", len(req.Authorization))
	}
	if err := h.importer.Import(t.Context(), req); err != nil {
		t.Fatalf("import authorized by an ML-DSA-65 authority: %v", err)
	}
	select {
	case <-h.importer.Done():
	default:
		t.Fatal("import did not finish")
	}
}

func TestImportRefusesMLDSA65AuthorizationForgeries(t *testing.T) {
	t.Parallel()
	_, other := mldsaImportHarness(t, 0x33)

	for name, tc := range map[string]struct {
		mutate func(t *testing.T, ch ImportChallenge, r *ImportRequest)
		want   error
	}{
		"flipped signature bit": {func(_ *testing.T, _ ImportChallenge, r *ImportRequest) {
			r.Authorization[len(r.Authorization)/2] ^= 1
		}, errImportAuthorization},
		"other ML-DSA-65 authority": {func(t *testing.T, ch ImportChallenge, r *ImportRequest) {
			reauthorizeWith(t, ch, r, other)
		}, errImportAuthorization},
		"ciphertext changed after authorization": {func(_ *testing.T, _ ImportChallenge, r *ImportRequest) {
			r.Ciphertext[0] ^= 1
		}, errImportAuthorization},
		"truncated signature": {func(_ *testing.T, _ ImportChallenge, r *ImportRequest) {
			r.Authorization = r.Authorization[:len(r.Authorization)-1]
		}, errImportRequest},
		"Ed25519 signature": {func(*testing.T, ImportChallenge, *ImportRequest) {}, errImportRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, authority := mldsaImportHarness(t, 0x32)
			ch := h.challenge()
			req := h.request(ch) // authorized by the harness's Ed25519 key
			if name != "Ed25519 signature" {
				reauthorizeWith(t, ch, &req, authority)
			}
			tc.mutate(t, ch, &req)
			h.requireRefused(req, tc.want)
		})
	}
}

// TestEd25519AuthorityRefusesMLDSA65Authorization: the algorithm is the
// authority key's, not the request's.
func TestEd25519AuthorityRefusesMLDSA65Authorization(t *testing.T) {
	t.Parallel()
	h := newImportHarness(t)
	_, other := mldsaImportHarness(t, 0x34)
	ch := h.challenge()
	req := h.request(ch)
	reauthorizeWith(t, ch, &req, other)
	h.requireRefused(req, errImportRequest)
}

func TestNewImporterRefusesBadMLDSA65Authority(t *testing.T) {
	t.Parallel()
	h := newImportHarness(t)
	good := make([]byte, mldsa65.PublicKeySize)
	for name, key := range map[string][]byte{
		"truncated": good[:len(good)-1],
		"oversized": append(bytes.Clone(good), 0),
		"mldsa87":   make([]byte, 2592),
	} {
		_, err := NewImporter(ImportConfig{
			Audience: importAudience, KMSKey: testKMSKey, Tokens: h.tokens,
			Wrapper: h.wrapper, Store: h.store, Authority: key,
		})
		if err == nil {
			t.Errorf("%s authority accepted", name)
		}
	}
}

// mldsaLeaf is a client certificate carrying an ML-DSA-65 public key in its
// SubjectPublicKeyInfo, as crypto/x509 parses one from Go 1.27.
func mldsaLeaf(t *testing.T, pub []byte) *x509.Certificate {
	t.Helper()
	spki, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
		},
		PublicKey: asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{RawSubjectPublicKeyInfo: spki}
}

func TestImporterHandlerRefusesMLDSA65AuthorityAsClient(t *testing.T) {
	t.Parallel()
	h, authority := mldsaImportHarness(t, 0x35)
	_, other := mldsaImportHarness(t, 0x36)
	handler := h.importer.Handler()
	post := func(leaf *x509.Certificate) int {
		r := httptest.NewRequest(
			http.MethodPost, ImportChallengeRoute, bytes.NewReader([]byte(`{}`)),
		)
		r.Header.Set("Content-Type", "application/json")
		r = authenticated(r, nil)
		r.TLS.PeerCertificates = []*x509.Certificate{leaf}
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, r)
		return rw.Code
	}
	pub := authority.Public().(*mldsa65.PublicKey).Bytes()
	if code := post(mldsaLeaf(t, pub)); code != http.StatusForbidden {
		t.Fatalf("authority key as the client identity: %d", code)
	}
	otherPub := other.Public().(*mldsa65.PublicKey).Bytes()
	if code := post(mldsaLeaf(t, otherPub)); code != http.StatusOK {
		t.Fatalf("distinct ML-DSA-65 client key: %d", code)
	}
}

func TestIsAuthorityCertificate(t *testing.T) {
	t.Parallel()
	_, authority := mldsaImportHarness(t, 0x37)
	_, other := mldsaImportHarness(t, 0x38)
	pub := authority.Public().(*mldsa65.PublicKey).Bytes()
	otherPub := other.Public().(*mldsa65.PublicKey).Bytes()
	edPub, _ := newEd25519(t)
	for name, tc := range map[string]struct {
		leaf      *x509.Certificate
		authority []byte
		want      bool
	}{
		"ML-DSA-65 authority":     {mldsaLeaf(t, pub), pub, true},
		"other ML-DSA-65 key":     {mldsaLeaf(t, otherPub), pub, false},
		"Ed25519 authority":       {&x509.Certificate{PublicKey: edPub}, edPub, true},
		"Ed25519 vs ML-DSA-65":    {&x509.Certificate{PublicKey: edPub}, pub, false},
		"no key":                  {&x509.Certificate{}, pub, false},
		"Ed25519 in SPKI as bits": {mldsaLeaf(t, edPub), edPub, true},
	} {
		if got := isAuthorityCertificate(tc.leaf, tc.authority); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
