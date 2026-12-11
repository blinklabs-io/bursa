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

package wire

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"

	// ML-DSA is provided by circl because the standard library's crypto/mldsa
	// requires Go 1.27. Swap this import for crypto/mldsa once the module's
	// minimum Go version is 1.27.
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// StagedKeyAttestationDomain separates a staged-key attestation signature
// from every other signature made with the same identity key, including the
// TLS handshake signatures of the key's certificate.
const StagedKeyAttestationDomain = "bursa-kes-agent-staged-key-v1"

const (
	maxAttestedProfileLen = 256
	maxAttestedSPKILen    = 2048
	maxAttestedSigLen     = mldsa65.SignatureSize
	attestedKESVKeyLen    = 32
	attestedColdHashLen   = 28
)

// oidMLDSA65 is id-ML-DSA-65 (RFC 9881). crypto/x509 cannot encode or parse
// it, so the SPKI of an ML-DSA-65 identity is handled here.
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// subjectPublicKeyInfo is the DER SubjectPublicKeyInfo structure.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// marshalMLDSA65SPKI encodes pub as an RFC 9881 SubjectPublicKeyInfo: the
// algorithm parameters are absent.
func marshalMLDSA65SPKI(pub *mldsa65.PublicKey) ([]byte, error) {
	raw, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
}

// isMLDSA65SPKI reports whether der names id-ML-DSA-65, however malformed the
// rest of it is, so that such an SPKI is never handed to crypto/x509.
func isMLDSA65SPKI(der []byte) bool {
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return false
	}
	return spki.Algorithm.Algorithm.Equal(oidMLDSA65)
}

// parseMLDSA65SPKI decodes an RFC 9881 ML-DSA-65 SubjectPublicKeyInfo. It
// refuses trailing bytes, algorithm parameters, a BIT STRING with unused bits,
// a key of any length but mldsa65.PublicKeySize and any non-canonical encoding.
func parseMLDSA65SPKI(der []byte) (*mldsa65.PublicKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, err
	}
	switch {
	case len(rest) != 0:
		return nil, errors.New("trailing data after ML-DSA-65 spki")
	case !spki.Algorithm.Algorithm.Equal(oidMLDSA65):
		return nil, errors.New("not an ML-DSA-65 spki")
	case len(spki.Algorithm.Parameters.FullBytes) != 0:
		return nil, errors.New("ML-DSA-65 spki carries parameters")
	case spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8:
		return nil, errors.New("ML-DSA-65 spki key has unused bits")
	case len(spki.PublicKey.Bytes) != mldsa65.PublicKeySize:
		return nil, fmt.Errorf(
			"ML-DSA-65 spki key is %d bytes, want %d",
			len(spki.PublicKey.Bytes), mldsa65.PublicKeySize,
		)
	}
	pub := new(mldsa65.PublicKey)
	if err := pub.UnmarshalBinary(spki.PublicKey.Bytes); err != nil {
		return nil, err
	}
	// encoding/asn1 ignores elements past a struct's last field, so an SPKI
	// with extra fields inside its SEQUENCE would otherwise parse. Only the
	// canonical encoding is accepted.
	canonical, err := marshalMLDSA65SPKI(pub)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, der) {
		return nil, errors.New("ML-DSA-65 spki is not in canonical form")
	}
	return pub, nil
}

// Errors returned by StagedKeyAttestation.Verify.
var (
	// ErrStagedKeyAttestationMalformed means a field is missing, the wrong
	// size, or the SPKI is not a supported public key.
	ErrStagedKeyAttestationMalformed = errors.New(
		"malformed staged-key attestation",
	)
	// ErrStagedKeyAttestationSignature means the signature does not verify
	// over the attested fields under the attestation's SPKI.
	ErrStagedKeyAttestationSignature = errors.New(
		"staged-key attestation signature does not verify",
	)
)

// StagedKeyAttestation is an agent's signed statement that it generated KES
// verification key KESVKey in profile Profile, for the pool whose cold
// verification key hashes to ColdKeyHash. SPKI is the DER SubjectPublicKeyInfo
// of the signing identity; a verifier trusts it only after matching its
// SHA-256 against a configured pin.
type StagedKeyAttestation struct {
	Profile     string `json:"profile"`
	KESVKey     []byte `json:"kes_vkey"`
	ColdKeyHash []byte `json:"cold_key_hash"`
	SPKI        []byte `json:"spki"`
	Signature   []byte `json:"signature"`
}

// StagedKeyAttestationMessage is the byte string an attestation signs: the
// domain tag, then each field as a uint64 big-endian length and its bytes.
func StagedKeyAttestationMessage(
	profile string,
	kesVKey, coldKeyHash []byte,
) []byte {
	var out []byte
	out = append(out, StagedKeyAttestationDomain...)
	for _, f := range [][]byte{[]byte(profile), kesVKey, coldKeyHash} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(f)))
		out = append(out, size[:]...)
		out = append(out, f...)
	}
	return out
}

// SignStagedKey attests kesVKey with identity. Ed25519, ECDSA, RSA and
// ML-DSA-65 (circl's *mldsa65.PrivateKey) identities are supported; ECDSA and
// RSA sign the SHA-256 of the message, ML-DSA-65 signs the message with an
// empty context string.
func SignStagedKey(
	identity crypto.Signer,
	profile string,
	kesVKey, coldKeyHash []byte,
) (*StagedKeyAttestation, error) {
	if identity == nil {
		return nil, errors.New("no attestation identity key")
	}
	var spki []byte
	var err error
	if pub, ok := identity.Public().(*mldsa65.PublicKey); ok {
		spki, err = marshalMLDSA65SPKI(pub)
	} else {
		spki, err = x509.MarshalPKIXPublicKey(identity.Public())
	}
	if err != nil {
		return nil, fmt.Errorf("marshal attestation public key: %w", err)
	}
	msg := StagedKeyAttestationMessage(profile, kesVKey, coldKeyHash)
	var sig []byte
	switch identity.Public().(type) {
	case ed25519.PublicKey, *mldsa65.PublicKey:
		sig, err = identity.Sign(rand.Reader, msg, crypto.Hash(0))
	case *ecdsa.PublicKey, *rsa.PublicKey:
		digest := sha256.Sum256(msg)
		sig, err = identity.Sign(rand.Reader, digest[:], crypto.SHA256)
	default:
		return nil, fmt.Errorf(
			"unsupported attestation key type %T",
			identity.Public(),
		)
	}
	if err != nil {
		return nil, fmt.Errorf("sign staged-key attestation: %w", err)
	}
	return &StagedKeyAttestation{
		Profile:     profile,
		KESVKey:     append([]byte(nil), kesVKey...),
		ColdKeyHash: append([]byte(nil), coldKeyHash...),
		SPKI:        spki,
		Signature:   sig,
	}, nil
}

// SPKISHA256 is the digest a verifier pins for this attestation's identity.
func (a *StagedKeyAttestation) SPKISHA256() [sha256.Size]byte {
	return sha256.Sum256(a.SPKI)
}

// IsMLDSA65 reports whether the attestation's SPKI names an ML-DSA-65 key.
func (a *StagedKeyAttestation) IsMLDSA65() bool {
	return a != nil && isMLDSA65SPKI(a.SPKI)
}

// Verify checks the field sizes and the signature under a.SPKI. It does not
// decide whether the identity is trusted, nor whether the attested key,
// pool or profile are the ones wanted; the caller compares those.
func (a *StagedKeyAttestation) Verify() error {
	switch {
	case a == nil:
		return fmt.Errorf("%w: missing", ErrStagedKeyAttestationMalformed)
	case a.Profile == "" || len(a.Profile) > maxAttestedProfileLen:
		return fmt.Errorf("%w: profile", ErrStagedKeyAttestationMalformed)
	case len(a.KESVKey) != attestedKESVKeyLen:
		return fmt.Errorf("%w: kes_vkey must be 32 bytes",
			ErrStagedKeyAttestationMalformed)
	case len(a.ColdKeyHash) != attestedColdHashLen:
		return fmt.Errorf("%w: cold_key_hash must be 28 bytes",
			ErrStagedKeyAttestationMalformed)
	case len(a.SPKI) == 0 || len(a.SPKI) > maxAttestedSPKILen:
		return fmt.Errorf("%w: spki", ErrStagedKeyAttestationMalformed)
	case len(a.Signature) == 0 || len(a.Signature) > maxAttestedSigLen:
		return fmt.Errorf("%w: signature", ErrStagedKeyAttestationMalformed)
	}
	var pub any
	var err error
	if isMLDSA65SPKI(a.SPKI) {
		pub, err = parseMLDSA65SPKI(a.SPKI)
	} else {
		pub, err = x509.ParsePKIXPublicKey(a.SPKI)
	}
	if err != nil {
		return fmt.Errorf("%w: spki: %w", ErrStagedKeyAttestationMalformed, err)
	}
	msg := StagedKeyAttestationMessage(a.Profile, a.KESVKey, a.ColdKeyHash)
	digest := sha256.Sum256(msg)
	var ok bool
	switch k := pub.(type) {
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, msg, a.Signature)
	case *mldsa65.PublicKey:
		if len(a.Signature) != mldsa65.SignatureSize {
			return fmt.Errorf("%w: signature must be %d bytes",
				ErrStagedKeyAttestationMalformed, mldsa65.SignatureSize)
		}
		ok = mldsa65.Verify(k, msg, nil, a.Signature)
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(k, digest[:], a.Signature)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], a.Signature) == nil
	default:
		return fmt.Errorf("%w: unsupported key type %T",
			ErrStagedKeyAttestationMalformed, pub)
	}
	if !ok {
		return ErrStagedKeyAttestationSignature
	}
	return nil
}
