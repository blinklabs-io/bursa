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

package signkey

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestMLDSA65RoundTrip(t *testing.T) {
	t.Parallel()
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewMLDSA65(pk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if v.SignatureSize() != 3309 {
		t.Fatalf("signature size = %d, want 3309", v.SignatureSize())
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte("m"), nil, false, sig); err != nil {
		t.Fatal(err)
	}
	if !v.Verify([]byte("m"), sig) {
		t.Fatal("valid signature rejected")
	}
	if v.Verify([]byte("x"), sig) {
		t.Fatal("signature of another message accepted")
	}
	if _, err := NewMLDSA65(pk.Bytes()[1:]); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestEd25519KeyLength(t *testing.T) {
	t.Parallel()
	if _, err := NewEd25519(make([]byte, 5)); err == nil {
		t.Fatal("short key accepted")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify([]byte("m"), ed25519.Sign(priv, []byte("m"))) {
		t.Fatal("valid signature rejected")
	}
}

// TestEd25519RejectsWeakKeys checks that small-order and non-canonical public
// keys fail construction. crypto/ed25519.Verify accepts them, and a forger who
// knows the key is small-order can make signatures that verify for any message
// without a private key.
func TestEd25519RejectsWeakKeys(t *testing.T) {
	t.Parallel()
	identity := make([]byte, 32)
	identity[0] = 1
	// The identity key verifies R = B, s = 1 for every message.
	forged := make([]byte, 64)
	copy(forged[:32], edwards25519.NewGeneratorPoint().Bytes())
	forged[32] = 1
	if !ed25519.Verify(identity, []byte("any message"), forged) {
		t.Fatal("precondition: identity key no longer verifies forged signature")
	}
	// y = p, a non-canonical encoding of y = 0 (an order-4 point).
	nonCanonical := []byte{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}
	// y = 2^255 - 18, a non-canonical encoding of y = 1 (the identity).
	nonCanonicalIdentity := append([]byte(nil), nonCanonical...)
	nonCanonicalIdentity[0] = 0xee
	cases := map[string][]byte{
		"identity":               identity,
		"all-zero (order 4)":     make([]byte, 32),
		"non-canonical y=p":      nonCanonical,
		"non-canonical identity": nonCanonicalIdentity,
		"not on curve": {
			0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		},
	}
	for name, pub := range cases {
		if _, err := NewEd25519(pub); err == nil {
			t.Errorf("%s: key accepted", name)
		}
	}
}

func TestAuthorityKeyAlgorithms(t *testing.T) {
	t.Parallel()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPub, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		pub    []byte
		priv   crypto.Signer
		sigLen int
	}{
		"ed25519": {edPub, edPriv, ed25519.SignatureSize},
		"mldsa65": {pqPub.Bytes(), pqPriv, mldsa65.SignatureSize},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := SignerPublicKey(tc.priv)
			if err != nil || !bytes.Equal(got, tc.pub) {
				t.Fatalf("public key %x, %v", got[:4], err)
			}
			v, err := NewAuthority(tc.pub)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := Sign(tc.priv, []byte("m"))
			if err != nil {
				t.Fatal(err)
			}
			if v.SignatureSize() != tc.sigLen || len(sig) != tc.sigLen {
				t.Fatalf("signature sizes %d, %d; want %d", v.SignatureSize(), len(sig), tc.sigLen)
			}
			if !v.Verify([]byte("m"), sig) {
				t.Fatal("valid signature rejected")
			}
			if v.Verify([]byte("x"), sig) {
				t.Fatal("signature of another message accepted")
			}
			sig[0] ^= 1
			if v.Verify([]byte("m"), sig) {
				t.Fatal("tampered signature accepted")
			}
		})
	}

	// each verifier refuses the other algorithm's signature
	ev, err := NewAuthority(edPub)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := NewAuthority(pqPub.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	edSig, err := Sign(edPriv, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	pqSig, err := Sign(pqPriv, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if pv.Verify([]byte("m"), edSig) || ev.Verify([]byte("m"), pqSig) {
		t.Fatal("a signature verified under the other algorithm's key")
	}
}

func TestNewAuthorityRefusals(t *testing.T) {
	t.Parallel()
	pqPub, _, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := pqPub.Bytes()
	for name, key := range map[string][]byte{
		"empty":               nil,
		"short":               make([]byte, 31),
		"between sizes":       make([]byte, 33),
		"all-zero ed25519":    make([]byte, ed25519.PublicKeySize),
		"truncated mldsa65":   good[:len(good)-1],
		"oversized mldsa65":   append(bytes.Clone(good), 0),
		"mldsa87 sized key":   make([]byte, 2592),
		"ed25519 with suffix": append(make([]byte, 32), 1),
	} {
		if _, err := NewAuthority(key); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestNewAuthorityRejectsWeakEd25519Keys checks that an Ed25519 authority key
// gets the same small-order and canonical-encoding checks as NewEd25519.
func TestNewAuthorityRejectsWeakEd25519Keys(t *testing.T) {
	t.Parallel()
	identity := make([]byte, 32)
	identity[0] = 1
	nonCanonicalIdentity := bytes.Repeat([]byte{0xff}, 32)
	nonCanonicalIdentity[0] = 0xee
	nonCanonicalIdentity[31] = 0x7f
	notOnCurve := make([]byte, 32)
	notOnCurve[0] = 2
	for name, pub := range map[string][]byte{
		"identity":               identity,
		"non-canonical identity": nonCanonicalIdentity,
		"not on curve":           notOnCurve,
	} {
		if _, err := NewAuthority(pub); err == nil {
			t.Errorf("%s: authority key accepted", name)
		}
	}
}

// TestSignerPublicKeyRefusesUnusableKeys checks that a typed-nil ML-DSA-65 key
// and an Ed25519 key of the wrong length return an error instead of panicking
// in Public.
func TestSignerPublicKeyRefusesUnusableKeys(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]crypto.Signer{
		"nil mldsa65":   (*mldsa65.PrivateKey)(nil),
		"nil ed25519":   ed25519.PrivateKey(nil),
		"short ed25519": make(ed25519.PrivateKey, 32),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := SignerPublicKey(s); err == nil {
				t.Fatal("public key returned")
			}
			if _, err := Sign(s, []byte("m")); err == nil {
				t.Fatal("signature returned")
			}
		})
	}
}
