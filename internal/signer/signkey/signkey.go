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

// Package signkey defines the public-key verifiers accepted for signer API
// request signing, one per supported signature algorithm.
package signkey

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
	// ML-DSA is provided by circl because the standard library's crypto/mldsa
	// requires Go 1.27. Swap this import for crypto/mldsa once the module's
	// minimum Go version is 1.27.
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Supported signature algorithm names, as written in the configuration.
const (
	AlgorithmEd25519 = "ed25519"
	AlgorithmMLDSA65 = "mldsa65"
)

// Verifier checks a detached signature made with one registered public key.
type Verifier interface {
	// Verify reports whether sig is a valid signature of msg.
	Verify(msg, sig []byte) bool
	// SignatureSize is the exact length in bytes of a valid signature.
	SignatureSize() int
}

type ed25519Verifier struct{ pub ed25519.PublicKey }

func (v ed25519Verifier) Verify(msg, sig []byte) bool {
	return ed25519.Verify(v.pub, msg, sig)
}

func (ed25519Verifier) SignatureSize() int { return ed25519.SignatureSize }

type mldsa65Verifier struct{ pub *mldsa65.PublicKey }

// Verify uses an empty FIPS 204 context string.
func (v mldsa65Verifier) Verify(msg, sig []byte) bool {
	return mldsa65.Verify(v.pub, msg, nil, sig)
}

func (mldsa65Verifier) SignatureSize() int { return mldsa65.SignatureSize }

// NewEd25519 returns a verifier for a 32-byte Ed25519 public key. The key must
// be a canonical encoding of a point on the curve outside the small-order
// subgroup: crypto/ed25519.Verify accepts small-order keys, and signatures
// for them can be forged without a private key.
func NewEd25519(pub ed25519.PublicKey) (Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf(
			"ed25519 public key must be %d bytes, got %d",
			ed25519.PublicKeySize,
			len(pub),
		)
	}
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return nil, fmt.Errorf("ed25519 public key: %w", err)
	}
	if !bytes.Equal(p.Bytes(), pub) {
		return nil, errors.New("ed25519 public key is not canonically encoded")
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(
		edwards25519.NewIdentityPoint(),
	) == 1 {
		return nil, errors.New("ed25519 public key is a small-order point")
	}
	return ed25519Verifier{pub: append(ed25519.PublicKey(nil), pub...)}, nil
}

// NewMLDSA65 returns a verifier for a packed ML-DSA-65 (FIPS 204) public key.
func NewMLDSA65(raw []byte) (Verifier, error) {
	if len(raw) != mldsa65.PublicKeySize {
		return nil, fmt.Errorf(
			"mldsa65 public key must be %d bytes, got %d",
			mldsa65.PublicKeySize,
			len(raw),
		)
	}
	pk := new(mldsa65.PublicKey)
	if err := pk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("mldsa65 public key: %w", err)
	}
	return mldsa65Verifier{pub: pk}, nil
}
