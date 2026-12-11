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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cloudflare/circl/pki"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func newMLDSA65Identity(t *testing.T) crypto.Signer {
	t.Helper()
	_, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// mldsa65SPKIPrefix is the DER of the SubjectPublicKeyInfo up to the key:
// SEQUENCE(1970) { SEQUENCE(11) { OID 2.16.840.1.101.3.4.3.18 }
// BIT STRING(1953) { 0 unused bits.
const mldsa65SPKIPrefix = "308207b2" + "300b" + "0609608648016503040312" +
	"038207a1" + "00"

func TestMLDSA65SPKIEncoding(t *testing.T) {
	t.Parallel()
	id := newMLDSA65Identity(t)
	att := signedFixture(t, id)
	pub := id.Public().(*mldsa65.PublicKey)
	raw, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(mldsa65SPKIPrefix)
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, raw...)
	if !bytes.Equal(att.SPKI, want) {
		t.Fatalf("spki prefix = %x, want %s", att.SPKI[:22], mldsa65SPKIPrefix)
	}
	if len(att.SPKI) > maxAttestedSPKILen {
		t.Fatalf("spki %d bytes exceeds bound %d", len(att.SPKI), maxAttestedSPKILen)
	}
	// An independent encoder must agree byte for byte.
	ref, err := pki.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(att.SPKI, ref) {
		t.Fatal("spki differs from circl pki encoding")
	}
}

func TestStagedKeyAttestationMLDSA65RoundTrip(t *testing.T) {
	t.Parallel()
	att := signedFixture(t, newMLDSA65Identity(t))
	if len(att.Signature) != mldsa65.SignatureSize {
		t.Fatalf("signature = %d bytes", len(att.Signature))
	}
	if err := att.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Pins hash the SPKI as sent.
	if att.SPKISHA256() != sha256.Sum256(att.SPKI) {
		t.Fatal("pin digest")
	}
}

func TestStagedKeyAttestationMLDSA65Refusals(t *testing.T) {
	t.Parallel()
	other := newMLDSA65Identity(t).Public().(*mldsa65.PublicKey)
	otherSPKI, err := marshalMLDSA65SPKI(other)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _ := hex.DecodeString(mldsa65SPKIPrefix)
	mutations := map[string]struct {
		mutate func(a *StagedKeyAttestation)
		want   error
	}{
		"flipped signature": {func(a *StagedKeyAttestation) {
			a.Signature[len(a.Signature)-1] ^= 0x01
		}, ErrStagedKeyAttestationSignature},
		"other profile": {func(a *StagedKeyAttestation) {
			a.Profile = "pool-b"
		}, ErrStagedKeyAttestationSignature},
		"other kes vkey": {func(a *StagedKeyAttestation) {
			a.KESVKey[0] ^= 0x01
		}, ErrStagedKeyAttestationSignature},
		"other cold hash": {func(a *StagedKeyAttestation) {
			a.ColdKeyHash[0] ^= 0x01
		}, ErrStagedKeyAttestationSignature},
		"other identity key": {func(a *StagedKeyAttestation) {
			a.SPKI = otherSPKI
		}, ErrStagedKeyAttestationSignature},
		"short signature": {func(a *StagedKeyAttestation) {
			a.Signature = a.Signature[:len(a.Signature)-1]
		}, ErrStagedKeyAttestationMalformed},
		"oversize signature": {func(a *StagedKeyAttestation) {
			a.Signature = append(a.Signature, 0)
		}, ErrStagedKeyAttestationMalformed},
		"signature far over the bound": {func(a *StagedKeyAttestation) {
			a.Signature = make([]byte, maxAttestedSigLen+1)
		}, ErrStagedKeyAttestationMalformed},
		"wrong oid": {func(a *StagedKeyAttestation) {
			bad := bytes.Clone(a.SPKI)
			bad[16]-- // last OID byte 0x12 -> 0x11, id-ML-DSA-44
			a.SPKI = bad
		}, ErrStagedKeyAttestationMalformed},
		"short key": {func(a *StagedKeyAttestation) {
			spki, err := asn1.Marshal(subjectPublicKeyInfo{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65},
				PublicKey: asn1.BitString{
					Bytes:     make([]byte, mldsa65.PublicKeySize-1),
					BitLength: (mldsa65.PublicKeySize - 1) * 8,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			a.SPKI = spki
		}, ErrStagedKeyAttestationMalformed},
		"truncated spki": {func(a *StagedKeyAttestation) {
			a.SPKI = a.SPKI[:len(a.SPKI)-1]
		}, ErrStagedKeyAttestationMalformed},
		"trailing bytes after spki": {func(a *StagedKeyAttestation) {
			a.SPKI = append(bytes.Clone(a.SPKI), 0)
		}, ErrStagedKeyAttestationMalformed},
		"extra field inside spki sequence": {func(a *StagedKeyAttestation) {
			// Outer SEQUENCE length 0x07b2 -> 0x07b4, then a NULL appended
			// after the BIT STRING.
			bad := append([]byte{0x30, 0x82, 0x07, 0xb4}, a.SPKI[4:]...)
			a.SPKI = append(bad, 0x05, 0x00)
		}, ErrStagedKeyAttestationMalformed},
		"oversize spki": {func(a *StagedKeyAttestation) {
			a.SPKI = append(bytes.Clone(a.SPKI), make([]byte, maxAttestedSPKILen)...)
		}, ErrStagedKeyAttestationMalformed},
		"unused bits": {func(a *StagedKeyAttestation) {
			bad := bytes.Clone(a.SPKI)
			bad[len(prefix)-1] = 0x01
			a.SPKI = bad
		}, ErrStagedKeyAttestationMalformed},
		"parameters present": {func(a *StagedKeyAttestation) {
			raw := a.SPKI[len(prefix):]
			spki, err := asn1.Marshal(subjectPublicKeyInfo{
				Algorithm: pkixAlgWithNullParams(),
				PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
			})
			if err != nil {
				t.Fatal(err)
			}
			a.SPKI = spki
		}, ErrStagedKeyAttestationMalformed},
	}
	for name, m := range mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			att := signedFixture(t, newMLDSA65Identity(t))
			m.mutate(att)
			if err := att.Verify(); !errors.Is(err, m.want) {
				t.Fatalf("Verify = %v, want %v", err, m.want)
			}
		})
	}
}

// A classic-key signature attached to an ML-DSA SPKI, or the reverse, is not
// a valid attestation under either key.
func TestStagedKeyAttestationMLDSA65RejectsMixedKeyTypes(t *testing.T) {
	t.Parallel()
	ml := signedFixture(t, newMLDSA65Identity(t))
	for name, id := range testIdentities(t) {
		classic := signedFixture(t, id)
		swapped := *ml
		swapped.Signature = classic.Signature
		if err := swapped.Verify(); err == nil {
			t.Fatalf("%s signature verified under an ML-DSA spki", name)
		}
		swapped = *classic
		swapped.SPKI = ml.SPKI
		if err := swapped.Verify(); err == nil {
			t.Fatalf("ML-DSA spki verified a %s signature", name)
		}
	}
}

func pkixAlgWithNullParams() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{
		Algorithm:  oidMLDSA65,
		Parameters: asn1.NullRawValue,
	}
}
