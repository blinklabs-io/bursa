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

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func mldsaCanonical(method, path string, body []byte, tsStr, nonce string) []byte {
	bodyHash := sha256.Sum256(body)
	return []byte(strings.Join(
		[]string{method, path, hex.EncodeToString(bodyHash[:]), tsStr, nonce},
		"|",
	))
}

// signMLDSAReq builds a request signed with ML-DSA-65 over the canonical string.
func signMLDSAReq(
	t *testing.T,
	caller string,
	sk *mldsa65.PrivateKey,
	body []byte,
	ts time.Time,
	nonce string,
) *http.Request {
	t.Helper()
	const method, path = http.MethodPost, "/v1/sign"
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	tsStr := strconv.FormatInt(ts.Unix(), 10)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(
		sk, mldsaCanonical(method, path, body, tsStr, nonce), nil, false, sig,
	); err != nil {
		t.Fatal(err)
	}
	req.Header.Set(HeaderKey, caller)
	req.Header.Set(HeaderTimestamp, tsStr)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, hex.EncodeToString(sig))
	return req
}

func newMixedAuth(
	t *testing.T,
) (*RequestSigningAuthenticator, *mldsa65.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	mlPub, mlPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlVerifier, err := signkey.NewMLDSA65(mlPub.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := NewRequestSigningAuthenticator(
		map[string]ed25519.PublicKey{"ed": edPub},
		60*time.Second,
		WithVerifiers(map[string]signkey.Verifier{"ml": mlVerifier}),
	)
	return a, mlPriv, edPriv
}

func TestRequestSigning_MLDSA65Valid(t *testing.T) {
	t.Parallel()
	a, sk, _ := newMixedAuth(t)
	body := []byte(`{"type":"tx"}`)
	req := signMLDSAReq(t, "ml", sk, body, time.Now(), "n1")
	got, ok, err := a.Authenticate(req)
	if !ok || err != nil || got != "ml" {
		t.Fatalf("valid ML-DSA-65 request: caller=%q ok=%v err=%v", got, ok, err)
	}
	buf := make([]byte, 64)
	n, _ := req.Body.Read(buf)
	if string(buf[:n]) != string(body) {
		t.Fatalf("body not preserved for handler: %q", buf[:n])
	}
}

func TestRequestSigning_MLDSA65Tampered(t *testing.T) {
	t.Parallel()
	a, sk, _ := newMixedAuth(t)

	// Tampered body.
	req := signMLDSAReq(t, "ml", sk, []byte("original"), time.Now(), "n-body")
	req.Body = httptest.NewRequest(
		http.MethodPost, "/v1/sign", strings.NewReader("tampered"),
	).Body
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("tampered body: err = %v, want errInvalidSignature", err)
	}

	// Tampered nonce.
	req = signMLDSAReq(t, "ml", sk, []byte("b"), time.Now(), "n-orig")
	req.Header.Set(HeaderNonce, "n-other")
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("tampered nonce: err = %v, want errInvalidSignature", err)
	}

	// Signature made by another ML-DSA key.
	_, otherSK, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	req = signMLDSAReq(t, "ml", otherSK, []byte("b"), time.Now(), "n-key")
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("wrong key: err = %v, want errInvalidSignature", err)
	}
}

func TestRequestSigning_MLDSA65Replay(t *testing.T) {
	t.Parallel()
	a, sk, _ := newMixedAuth(t)
	if _, _, err := a.Authenticate(
		signMLDSAReq(t, "ml", sk, nil, time.Now(), "dup"),
	); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Authenticate(
		signMLDSAReq(t, "ml", sk, nil, time.Now(), "dup"),
	); err != errReplay {
		t.Fatalf("replay: err = %v, want errReplay", err)
	}
}

func TestRequestSigning_MixedCallers(t *testing.T) {
	t.Parallel()
	a, mlSK, edSK := newMixedAuth(t)

	got, ok, err := a.Authenticate(
		signReq(t, "ed", edSK, http.MethodPost, "/v1/sign", []byte("x"), time.Now(), "e1"),
	)
	if !ok || err != nil || got != "ed" {
		t.Fatalf("ed25519 caller: caller=%q ok=%v err=%v", got, ok, err)
	}
	got, ok, err = a.Authenticate(
		signMLDSAReq(t, "ml", mlSK, []byte("x"), time.Now(), "m1"),
	)
	if !ok || err != nil || got != "ml" {
		t.Fatalf("ML-DSA-65 caller: caller=%q ok=%v err=%v", got, ok, err)
	}

	// An Ed25519 signature presented for the ML-DSA caller (and the reverse)
	// must not authenticate: each caller is bound to its registered algorithm.
	req := signReq(t, "ml", edSK, http.MethodPost, "/v1/sign", []byte("x"), time.Now(), "c1")
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("ed25519 sig for ML-DSA caller: err = %v, want errInvalidSignature", err)
	}
	req = signMLDSAReq(t, "ed", mlSK, []byte("x"), time.Now(), "c2")
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("ML-DSA sig for ed25519 caller: err = %v, want errInvalidSignature", err)
	}
}

func TestRequestSigning_SignatureLengthBound(t *testing.T) {
	t.Parallel()
	a, mlSK, edSK := newMixedAuth(t)

	// Oversized for ML-DSA-65: one byte too many must be refused before the
	// body is read.
	body := &trackingBody{}
	req := signMLDSAReq(t, "ml", mlSK, nil, time.Now(), "big")
	req.Body = body
	req.Header.Set(HeaderSignature, req.Header.Get(HeaderSignature)+"00")
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("oversized ML-DSA signature: err = %v, want errInvalidSignature", err)
	}
	if body.read {
		t.Fatal("oversized signature must be rejected before reading the body")
	}

	// A valid-width Ed25519 signature is too short for an ML-DSA caller.
	req = signReq(t, "ml", edSK, http.MethodPost, "/v1/sign", nil, time.Now(), "short")
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("short signature for ML-DSA caller: err = %v, want errInvalidSignature", err)
	}

	// An ML-DSA-width signature is too long for an Ed25519 caller.
	req = signMLDSAReq(t, "ed", mlSK, nil, time.Now(), "long")
	body = &trackingBody{}
	req.Body = body
	if _, _, err := a.Authenticate(req); err != errInvalidSignature {
		t.Fatalf("long signature for ed25519 caller: err = %v, want errInvalidSignature", err)
	}
	if body.read {
		t.Fatal("over-width signature for ed25519 caller must be rejected before reading the body")
	}
}
