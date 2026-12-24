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
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/signer"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/operation"
	"github.com/blinklabs-io/bursa/internal/signer/policy"
	"github.com/blinklabs-io/bursa/internal/signer/watermark"
)

// newACLServerNoAuth builds the same tx-signable server as newACLServer,
// whose ACL grants only "alice" the test key, but registers no
// authenticators. Callers control exactly when SetMTLSAuthenticator /
// SetRequestSigningAuthenticator run relative to Handler().
func newACLServerNoAuth(t *testing.T) (*Server, backend.KeyHash) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	b := backend.NewSoftwareBackend("software")
	h, err := b.AddKey(
		&bursa.LoadedKey{SKey: []byte(priv), VKey: pub},
		backend.KeyTypePayment,
	)
	if err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	pol := policy.KeyPolicy{
		Hash:            h.String(),
		AllowedRequests: []string{"tx"},
		Tx:              &policy.TxPolicy{},
	}
	eng, _ := policy.NewEngine([]policy.KeyPolicy{pol})
	coord := signer.New(signer.Deps{
		Resolver:  backend.NewResolver(b),
		Policy:    eng,
		Watermark: watermark.NewMemWatermark(),
		Cardano:   operation.Cardano(fakeCardano{pub: pub}),
	})
	acl := NewCallerACL(map[string]signer.CallerGrant{
		"alice": {Keys: []backend.KeyHash{h}},
	})
	// No JWT validator: exercise only the mTLS and request-signing chain entries.
	return NewServer(coord, backend.NewResolver(b), eng, acl, nil), h
}

// newACLServer builds a tx-signable server whose ACL grants only "alice" the
// test key. It attaches mTLS and request-signing authenticators registering
// "alice" and "bob" so ACL enforcement can be checked per caller source.
func newACLServer(
	t *testing.T,
) (*Server, backend.KeyHash, map[string]ed25519.PrivateKey) {
	t.Helper()
	srv, h := newACLServerNoAuth(t)

	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	srv.SetRequestSigningAuthenticator(NewRequestSigningAuthenticator(
		map[string]ed25519.PublicKey{
			"alice": alicePub,
			"bob":   bobPub,
		},
		60*time.Second,
	))
	srv.SetMTLSAuthenticator(NewMTLSAuthenticator())

	return srv, h, map[string]ed25519.PrivateKey{
		"alice": alicePriv,
		"bob":   bobPriv,
	}
}

// certWithCN is the state crypto/tls leaves after verifying a client
// certificate: the peer certificate and a verified chain starting with it.
func certWithCN(cn string) *tls.ConnectionState {
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: cn}}
	return &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
}

// signTxBody returns the /v1/sign body for a tx signed by the test key.
func signTxBody(t *testing.T, h backend.KeyHash) []byte {
	t.Helper()
	body, err := json.Marshal(
		SignRequest{
			Type:    "tx",
			Cbor:    ambiguousBabbageTxHex,
			Era:     "babbage",
			Signers: []string{h.String()},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// TestACL_MTLSCaller verifies the ACL applies to a caller derived from a client
// certificate, not just a JWT subject.
func TestACL_MTLSCaller(t *testing.T) {
	srv, h, _ := newACLServer(t)
	handler := srv.Handler()
	body := signTxBody(t, h)

	t.Run("alice allowed", func(t *testing.T) {
		req := httptest.NewRequest(
			http.MethodPost,
			"/v1/sign",
			bytes.NewReader(body),
		)
		req.TLS = certWithCN("alice")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf(
				"expected 200 for alice, got %d: %s",
				rr.Code,
				rr.Body.String(),
			)
		}
	})

	t.Run("bob denied by ACL", func(t *testing.T) {
		req := httptest.NewRequest(
			http.MethodPost,
			"/v1/sign",
			bytes.NewReader(body),
		)
		req.TLS = certWithCN("bob")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf(
				"expected 403 for bob, got %d: %s",
				rr.Code,
				rr.Body.String(),
			)
		}
	})
}

// TestACL_RequestSigningCaller verifies the ACL applies to a caller derived
// from an authorized-keys request signature.
func TestACL_RequestSigningCaller(t *testing.T) {
	srv, h, keys := newACLServer(t)
	handler := srv.Handler()
	body := signTxBody(t, h)

	send := func(caller, nonce string) int {
		bodyHash := sha256.Sum256(body)
		tsStr := strconv.FormatInt(time.Now().Unix(), 10)
		canonical := strings.Join(
			[]string{
				http.MethodPost,
				"/v1/sign",
				hex.EncodeToString(bodyHash[:]),
				tsStr,
				nonce,
			},
			"|",
		)
		sig := ed25519.Sign(keys[caller], []byte(canonical))
		req := httptest.NewRequest(
			http.MethodPost,
			"/v1/sign",
			bytes.NewReader(body),
		)
		req.Header.Set(HeaderKey, caller)
		req.Header.Set(HeaderTimestamp, tsStr)
		req.Header.Set(HeaderNonce, nonce)
		req.Header.Set(HeaderSignature, hex.EncodeToString(sig))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	if code := send("alice", "a1"); code != http.StatusOK {
		t.Fatalf("expected 200 for alice, got %d", code)
	}
	if code := send("bob", "b1"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for bob (ACL), got %d", code)
	}
}

// TestAuthChain_NoCredentials fails closed when no scheme presents a credential.
func TestAuthChain_NoCredentials(t *testing.T) {
	srv, _, _ := newACLServer(t)
	handler := srv.Handler()
	req := httptest.NewRequest(http.MethodGet, "/v1/keys", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with no credentials, got %d", rr.Code)
	}
}

// TestAuthChain_MTLSPrecedence confirms a verified client cert wins even when a
// request-signing credential is also present.
func TestAuthChain_MTLSPrecedence(t *testing.T) {
	srv, h, keys := newACLServer(t)
	handler := srv.Handler()
	body := signTxBody(t, h)

	// Signed request as "bob" (denied by ACL) but presenting an mTLS cert for
	// "alice" (allowed). mTLS precedence -> alice -> 200.
	bodyHash := sha256.Sum256(body)
	tsStr := strconv.FormatInt(time.Now().Unix(), 10)
	canonical := strings.Join(
		[]string{
			http.MethodPost,
			"/v1/sign",
			hex.EncodeToString(bodyHash[:]),
			tsStr,
			"p1",
		},
		"|",
	)
	sig := ed25519.Sign(keys["bob"], []byte(canonical))
	req := httptest.NewRequest(
		http.MethodPost,
		"/v1/sign",
		bytes.NewReader(body),
	)
	req.Header.Set(HeaderKey, "bob")
	req.Header.Set(HeaderTimestamp, tsStr)
	req.Header.Set(HeaderNonce, "p1")
	req.Header.Set(HeaderSignature, hex.EncodeToString(sig))
	req.TLS = certWithCN("alice")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf(
			"expected mTLS identity (alice) to win -> 200, got %d: %s",
			rr.Code,
			rr.Body.String(),
		)
	}
}

// TestAuthChain_NoDowngrade confirms an invalid credential in the stronger
// (mTLS) scheme rejects the request outright, even though a valid
// request-signing credential for an ACL-allowed caller is also present. A
// credential presented for a scheme must never be treated as "absent" just
// because it fails to validate -- that would let an attacker retry a rejected
// stronger credential as a weaker one.
func TestAuthChain_NoDowngrade(t *testing.T) {
	srv, h, keys := newACLServer(t)
	handler := srv.Handler()
	body := signTxBody(t, h)

	bodyHash := sha256.Sum256(body)
	tsStr := strconv.FormatInt(time.Now().Unix(), 10)
	canonical := strings.Join(
		[]string{
			http.MethodPost,
			"/v1/sign",
			hex.EncodeToString(bodyHash[:]),
			tsStr,
			"nd1",
		},
		"|",
	)
	sig := ed25519.Sign(keys["alice"], []byte(canonical))
	req := httptest.NewRequest(
		http.MethodPost,
		"/v1/sign",
		bytes.NewReader(body),
	)
	req.Header.Set(HeaderKey, "alice")
	req.Header.Set(HeaderTimestamp, tsStr)
	req.Header.Set(HeaderNonce, "nd1")
	req.Header.Set(HeaderSignature, hex.EncodeToString(sig))
	// A client cert with no usable identity (no URI/DNS SAN, empty CN) is a
	// credential presented but invalid (errNoCertIdentity), not absent.
	req.TLS = certWithCN("")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf(
			"expected 401 (no downgrade past invalid mTLS credential), got %d: %s",
			rr.Code,
			rr.Body.String(),
		)
	}
}

// TestHandler_AuthenticatorRegisteredAfterHandlerCall guards against
// Handler() memoizing the auth chain at the moment it is called: production
// wiring (cmd/bursa/signer.go) builds the mux from srv.Handler() before the
// TLS listener setup later calls SetMTLSAuthenticator. If Handler() captured
// a fixed chain, an authenticator registered afterward would never take
// effect -- an mTLS-only deployment would 401 every request. The chain must
// be assembled per request from the server's current authenticator fields.
func TestHandler_AuthenticatorRegisteredAfterHandlerCall(t *testing.T) {
	srv, h := newACLServerNoAuth(t)
	// Mirror production order: grab Handler() first...
	handler := srv.Handler()
	// ...then register the mTLS authenticator afterward.
	srv.SetMTLSAuthenticator(NewMTLSAuthenticator())

	body := signTxBody(t, h)
	req := httptest.NewRequest(
		http.MethodPost,
		"/v1/sign",
		bytes.NewReader(body),
	)
	req.TLS = certWithCN("alice")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf(
			"expected 200 (mTLS authenticator set after Handler() must still apply), got %d: %s",
			rr.Code,
			rr.Body.String(),
		)
	}
}
