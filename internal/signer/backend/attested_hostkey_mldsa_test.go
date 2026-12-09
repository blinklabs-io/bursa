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
package backend

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// mldsaHostDevice is an armory stand-in that accepts requests signed by one
// ML-DSA-65 host key over a challenge it issued.
type mldsaHostDevice struct {
	mu       sync.Mutex
	pub      []byte
	verifier signkey.Verifier
	issued   map[string]bool
	// next numbers challenges, so a spent challenge is never reissued
	next     int
	signs    int
	invSigns int
	refusal  string
}

func newMLDSAHostDevice(t *testing.T, pub []byte) *mldsaHostDevice {
	t.Helper()
	v, err := signkey.NewAuthority(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &mldsaHostDevice{pub: pub, verifier: v, issued: map[string]bool{}}
}

func (d *mldsaHostDevice) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch r.URL.Path {
	case "/v1/challenge":
		d.next++
		c := bytes.Repeat([]byte{byte(d.next)}, 32)
		d.issued[string(c)] = true
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": AttestedProtocol, "challenge": c,
		})
	case "/v1/inventory":
		var req struct {
			Nonce         []byte `json:"nonce"`
			Profile       string `json:"profile"`
			Challenge     []byte `json:"challenge"`
			HostKey       []byte `json:"host_key"`
			HostSignature []byte `json:"host_signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.HostSignature) == 0 {
			http.Error(w, "host signature required", http.StatusForbidden)
			return
		}
		if !bytes.Equal(req.HostKey, d.pub) ||
			len(req.HostSignature) != d.verifier.SignatureSize() ||
			!d.verifier.Verify(
				AttestedInventoryRequestBinding(req.Nonce, req.Profile, req.Challenge),
				req.HostSignature,
			) {
			http.Error(w, "host signature does not verify", http.StatusForbidden)
			return
		}
		d.invSigns++
		_ = json.NewEncoder(w).Encode(AttestedInventory{Version: AttestedProtocol})
	case "/v1/sign":
		var req AttestedRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := AttestedResponse{
			Version: AttestedProtocol, Nonce: req.Nonce, Signature: []byte{1},
		}
		switch {
		case !bytes.Equal(req.HostKey, d.pub):
			resp.Error = "host key not registered"
		case len(req.HostSignature) != d.verifier.SignatureSize() ||
			!d.verifier.Verify(AttestedRequestBinding(req), req.HostSignature):
			resp.Error = "host signature does not verify"
		case !d.issued[string(req.Challenge)]:
			resp.Error = "unknown or used challenge"
		default:
			delete(d.issued, string(req.Challenge))
			d.signs++
		}
		d.refusal = resp.Error
		_ = json.NewEncoder(w).Encode(resp)
	default:
		http.NotFound(w, r)
	}
}

func mldsaHostKey(seed byte) *mldsa65.PrivateKey {
	s := [mldsa65.SeedSize]byte(bytes.Repeat([]byte{seed}, mldsa65.SeedSize))
	_, k := mldsa65.NewKeyFromSeed(&s)
	return k
}

func TestMLDSA65HostKeyEnclaveSigns(t *testing.T) {
	t.Parallel()
	key := mldsaHostKey(0x41)
	pub, err := signkey.SignerPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	d := newMLDSAHostDevice(t, pub)
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	e, err := NewHostKeyHTTPEnclave(srv.URL, "otg@preview", key)
	if err != nil {
		t.Fatal(err)
	}

	for i := range 2 {
		resp, err := e.Sign(t.Context(), hostKeyRequest())
		if err != nil || resp.Error != "" {
			t.Fatalf("sign %d: resp=%+v err=%v", i, resp, err)
		}
	}
	if d.signs != 2 {
		t.Fatalf("device accepted %d signatures, want 2", d.signs)
	}

	// the unauthenticated inventory is refused, so the signed retry is used
	if _, err := e.Inventory(t.Context(), bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	if d.invSigns != 1 {
		t.Fatalf("signed inventory requests = %d, want 1", d.invSigns)
	}
}

func TestMLDSA65HostKeyEnclaveIsRefusedWhenNotPinned(t *testing.T) {
	t.Parallel()
	pinned, err := signkey.SignerPublicKey(mldsaHostKey(0x42))
	if err != nil {
		t.Fatal(err)
	}
	d := newMLDSAHostDevice(t, pinned)
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)

	// another ML-DSA-65 key signs: the device does not know the key
	e, err := NewHostKeyHTTPEnclave(srv.URL, "otg@preview", mldsaHostKey(0x43))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.Sign(t.Context(), hostKeyRequest())
	if err != nil || resp.Error != "host key not registered" || d.signs != 0 {
		t.Fatalf("resp=%+v err=%v signs=%d", resp, err, d.signs)
	}

	// an Ed25519 key signs: the device is pinned to an ML-DSA-65 key
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := NewHostKeyHTTPEnclave(srv.URL, "otg@preview", edKey)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = e2.Sign(t.Context(), hostKeyRequest())
	if err != nil || resp.Error == "" || d.signs != 0 {
		t.Fatalf("Ed25519 key accepted by an ML-DSA-65 pinned device: resp=%+v err=%v", resp, err)
	}
}

// TestMLDSA65HostKeyEnclaveSignatureIsVerified: the device refuses a request
// whose host signature was made over other bytes, which names the signature
// check rather than the key or challenge checks.
func TestMLDSA65HostKeyEnclaveSignatureIsVerified(t *testing.T) {
	t.Parallel()
	key := mldsaHostKey(0x44)
	pub, _ := signkey.SignerPublicKey(key)
	d := newMLDSAHostDevice(t, pub)
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	e, err := NewHostKeyHTTPEnclave(srv.URL, "otg@preview", key)
	if err != nil {
		t.Fatal(err)
	}

	// a tamper between signing and the wire: wrap the transport
	e.client = &http.Client{Transport: tamperTransport{base: http.DefaultTransport}}
	resp, err := e.Sign(t.Context(), hostKeyRequest())
	if err != nil || resp.Error != "host signature does not verify" {
		t.Fatalf("tampered request: resp=%+v err=%v", resp, err)
	}
}

type tamperTransport struct{ base http.RoundTripper }

func (tt tamperTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != "/v1/sign" {
		return tt.base.RoundTrip(r)
	}
	var req AttestedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, err
	}
	req.Payload = []byte{0xa1}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.Body = readCloser{bytes.NewReader(b)}
	r2.ContentLength = int64(len(b))
	return tt.base.RoundTrip(r2)
}

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }

func TestNewHostKeyHTTPEnclaveRefusesOtherKeys(t *testing.T) {
	t.Parallel()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{
		"nil":               nil,
		"ECDSA key":         ec,
		"short Ed25519 key": ed25519.PrivateKey(make([]byte, 10)),
	} {
		if _, err := NewHostKeyHTTPEnclave("http://127.0.0.1:1", "p", key); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
