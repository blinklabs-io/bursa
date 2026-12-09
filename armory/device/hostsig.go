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
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"

	// ML-DSA is provided by circl because the standard library's crypto/mldsa
	// requires Go 1.27, newer than this module's minimum.
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Host key algorithms, as a stored slot names them.
const (
	hostAlgNone    byte = 0 // an unused slot
	hostAlgEd25519 byte = 1
	hostAlgMLDSA65 byte = 2
)

// hostKeyAlg returns the algorithm of the host public key k, which its
// length identifies, or hostAlgNone for a length no algorithm has. A request
// names its host key by value, so the same length picks the algorithm the
// signature is verified under.
func hostKeyAlg(k []byte) byte {
	switch len(k) {
	case ed25519.PublicKeySize:
		return hostAlgEd25519
	case mldsa65.PublicKeySize:
		return hostAlgMLDSA65
	}

	return hostAlgNone
}

// verifyHostSignature reports whether sig is a signature of msg by the host
// key pub, an Ed25519 key or an ML-DSA-65 key with an empty FIPS 204 context.
// A key of another length, or a signature of the wrong length for its
// algorithm, does not verify.
func verifyHostSignature(pub, msg, sig []byte) bool {
	switch hostKeyAlg(pub) {
	case hostAlgEd25519:
		return len(sig) == ed25519.SignatureSize &&
			ed25519.Verify(pub, msg, sig)
	case hostAlgMLDSA65:
		var key mldsa65.PublicKey

		if len(sig) != mldsa65.SignatureSize ||
			key.UnmarshalBinary(pub) != nil {
			return false
		}

		return mldsa65.Verify(&key, msg, nil, sig)
	}

	return false
}

// HostPublicKey returns the wire form of the public key of host signer s: an
// ed25519.PrivateKey or an *mldsa65.PrivateKey.
func HostPublicKey(s crypto.Signer) ([]byte, error) {
	switch pub := s.Public().(type) {
	case ed25519.PublicKey:
		return append([]byte(nil), pub...), nil
	case *mldsa65.PublicKey:
		return pub.Bytes(), nil
	}

	return nil, errors.New("host key must be an Ed25519 or ML-DSA-65 key")
}

// SignHost returns the signature of msg by host signer s, in the form a
// device verifies under the public key HostPublicKey returns.
func SignHost(s crypto.Signer, msg []byte) ([]byte, error) {
	if _, err := HostPublicKey(s); err != nil {
		return nil, err
	}

	return s.Sign(rand.Reader, msg, crypto.Hash(0))
}
