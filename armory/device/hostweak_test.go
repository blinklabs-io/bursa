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

package device

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"net/http"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// weakEd25519Keys are 32-byte encodings crypto/ed25519.Verify accepts as
// public keys although no private key stands behind them: small-order points
// and non-canonical encodings.
func weakEd25519Keys() map[string][]byte {
	identity := make([]byte, 32)
	identity[0] = 1

	// y = p, a non-canonical encoding of y = 0, an order-4 point
	nonCanonical := bytes.Repeat([]byte{0xff}, 32)
	nonCanonical[0], nonCanonical[31] = 0xed, 0x7f

	// y = p + 1, a non-canonical encoding of the identity
	nonCanonicalIdentity := bytes.Clone(nonCanonical)
	nonCanonicalIdentity[0] = 0xee

	return map[string][]byte{
		"identity":               identity,
		"non-canonical y=p":      nonCanonical,
		"non-canonical identity": nonCanonicalIdentity,
	}
}

// identityForgery is a signature that verifies under the identity key for
// every message: R is the base point and s is 1.
func identityForgery() []byte {
	sig := make([]byte, ed25519.SignatureSize)
	sig[0] = 0x58

	for i := 1; i < 32; i++ {
		sig[i] = 0x66
	}

	sig[32] = 1

	return sig
}

func TestWeakEd25519HostKeysAreRefused(t *testing.T) {
	t.Parallel()

	for name, key := range weakEd25519Keys() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, chip := newTestService(t)
			code, body := post(t, s, "/provision/host-key", HostKeyRequest{PublicKey: key})

			if code == http.StatusOK {
				t.Fatalf("weak host key accepted: %s", body)
			}

			if _, ok := chip.bins[hostKeysID]; ok {
				t.Fatal("host key list written for a refused key")
			}
		})
	}
}

func TestWeakEd25519HostKeyDoesNotVerify(t *testing.T) {
	t.Parallel()

	identity := weakEd25519Keys()["identity"]
	msg := []byte("any message")

	if !ed25519.Verify(identity, msg, identityForgery()) {
		t.Fatal("precondition: the identity key no longer verifies the forgery")
	}

	if verifyHostSignature(identity, msg, identityForgery()) {
		t.Fatal("a forged signature verified under the identity host key")
	}
}

func TestHostPublicKeyRefusesUnusableKeys(t *testing.T) {
	t.Parallel()

	for name, s := range map[string]crypto.Signer{
		"nil ML-DSA-65": (*mldsa65.PrivateKey)(nil),
		"nil Ed25519":   ed25519.PrivateKey(nil),
		"short Ed25519": make(ed25519.PrivateKey, 32),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := HostPublicKey(s); err == nil {
				t.Fatal("public key returned")
			}

			if _, err := SignHost(s, []byte("m")); err == nil {
				t.Fatal("signature returned")
			}
		})
	}
}
