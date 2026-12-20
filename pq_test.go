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

package bursa

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/bursa/bip32"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/kes"
	"github.com/blinklabs-io/gouroboros/ledger"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/pqcrypto"
	"golang.org/x/crypto/blake2b"
)

func pqTestRoot() bip32.XPrv {
	return bip32.XPrv(bip32.FromBip39Entropy(make([]byte, 32), nil))
}

func blake224(b []byte) []byte {
	h, _ := blake2b.New(28, nil)
	h.Write(b)
	return h.Sum(nil)
}

// Vectors computed independently with Python hashlib.blake2b over the
// documented derivation, using the zero-entropy root key.
func TestDerivePQSeedVectors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		role           PQRole
		account, index uint32
		want           string
	}{
		{PQRolePayment, 0, 0, "f0b0cfcddfa4530218e252be6a95d0d4835a83446b6dfd6e4ad0d563c119f380"},
		{PQRolePayment, 1, 2, "a34b82179e628ffcd9646cf10aca17243a3d25e26514e3973afe503eefac8823"},
		{PQRoleCommitteeCold, 0, 0, "253cd06d2dba07ae388de33e60d90faebd34f4b2cb7c1896cbfc747bd0e315db3c653e326efafe4a323d288d3393fe24"},
		{PQRolePoolCold, 0, 0, "521ce267780c6dd0d32d41aeedfbad79a0a039b5045e0a819e5a631e7111e0fe"},
		{PQRoleVRF, 0, 0, "e5e3b37128204eebd5eccf5ba65a7c4c9c89853471c5f47e1a28abfb6ef0c553"},
		{PQRoleKES, 0, 0, "8642f0939b02b8c69eebed7f974d418c8313b8df738c4e444357d56b2f0b3516"},
	}
	for _, tc := range tests {
		got, err := DerivePQSeed(pqTestRoot(), tc.role, tc.account, tc.index)
		if err != nil {
			t.Fatalf("%s: %v", tc.role, err)
		}
		if hex.EncodeToString(got) != tc.want {
			t.Errorf("%s/%d/%d: got %x want %s", tc.role, tc.account, tc.index, got, tc.want)
		}
	}
}

func TestDerivePQSeedSeparation(t *testing.T) {
	t.Parallel()
	a, _ := DerivePQSeed(pqTestRoot(), PQRolePayment, 0, 0)
	b, _ := DerivePQSeed(pqTestRoot(), PQRoleStake, 0, 0)
	c, _ := DerivePQSeed(pqTestRoot(), PQRolePayment, 0, 1)
	if bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("seeds for different role or index collide")
	}
	if _, err := DerivePQSeed(pqTestRoot(), PQRole("bogus"), 0, 0); err == nil {
		t.Fatal("expected error for unknown role")
	}
	if _, err := DerivePQSeed(pqTestRoot(), PQRolePayment, 0, 0x80000000); err == nil {
		t.Fatal("expected error for hardened index")
	}
}

func TestPQRoleAlgorithms(t *testing.T) {
	t.Parallel()
	want := map[PQRole]pqcrypto.AlgID{
		PQRolePayment:         pqcrypto.AlgMLDSA44,
		PQRoleStake:           pqcrypto.AlgMLDSA44,
		PQRoleDRep:            pqcrypto.AlgMLDSA44,
		PQRoleCommitteeHot:    pqcrypto.AlgMLDSA44,
		PQRolePoolCold:        pqcrypto.AlgFNDSA512,
		PQRoleCommitteeCold:   pqcrypto.AlgSLHDSASHA2128s,
		PQRoleGenesisDelegate: pqcrypto.AlgSLHDSASHA2128s,
		PQRoleGenesis:         pqcrypto.AlgSLHDSASHA2128s,
	}
	for role, alg := range want {
		k, err := NewPQKey(pqTestRoot(), role, 0, 0)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if k.Alg != alg {
			t.Errorf("%s: alg %v want %v", role, k.Alg, alg)
		}
		obj, err := k.VerificationKeyObject()
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		d, err := pqcrypto.DecodeAs(obj, pqcrypto.KindPublicKey)
		if err != nil || d.Alg != alg {
			t.Errorf("%s: bad vkey object: %v", role, err)
		}
	}
	if _, err := NewPQKey(pqTestRoot(), PQRoleKES, 0, 0); err == nil {
		t.Error("KES is not a plain signature role")
	}
}

func TestPQKeyFileRoundTrip(t *testing.T) {
	t.Parallel()
	for _, role := range []PQRole{PQRolePayment, PQRolePoolCold, PQRoleCommitteeCold} {
		k, err := NewPQKey(pqTestRoot(), role, 0, 3)
		if err != nil {
			t.Fatal(err)
		}
		skf, err := k.SigningKeyFile()
		if err != nil {
			t.Fatal(err)
		}
		vkf, err := k.VerificationKeyFile()
		if err != nil {
			t.Fatal(err)
		}
		if skf.Type == vkf.Type {
			t.Fatalf("%s: signing and verification types equal", role)
		}
		got, err := ParsePQSigningKeyFile(skf)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if got.Role != role || got.Alg != k.Alg || !bytes.Equal(got.Seed, k.Seed) {
			t.Errorf("%s: round trip mismatch", role)
		}
		obj, err := ParsePQVerificationKeyFile(vkf)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		want, _ := k.VerificationKeyObject()
		if !bytes.Equal(obj, want) {
			t.Errorf("%s: vkey round trip mismatch", role)
		}
		// A signing key file is not a verification key file.
		if _, err := ParsePQVerificationKeyFile(skf); err == nil {
			t.Errorf("%s: vkey parser accepted a signing key", role)
		}
		if _, err := ParsePQSigningKeyFile(vkf); err == nil {
			t.Errorf("%s: skey parser accepted a verification key", role)
		}
	}
	// An Ed25519 payment key file must not parse as a PQ key.
	ed, err := GetPaymentSKey(bip32.XPrv(make([]byte, 96)))
	if err == nil {
		if _, err := ParsePQSigningKeyFile(ed); err == nil {
			t.Error("accepted an Ed25519 signing key file")
		}
	}
}

func TestPQKeyFileTypeNames(t *testing.T) {
	t.Parallel()
	k, _ := NewPQKey(pqTestRoot(), PQRolePayment, 0, 0)
	skf, _ := k.SigningKeyFile()
	vkf, _ := k.VerificationKeyFile()
	if skf.Type != "PaymentSigningKeyPQ_mldsa44_EXPERIMENTAL" {
		t.Errorf("skey type %q", skf.Type)
	}
	if vkf.Type != "PaymentVerificationKeyPQ_mldsa44_EXPERIMENTAL" {
		t.Errorf("vkey type %q", vkf.Type)
	}
}

func addrBytes(t *testing.T, a *lcommon.Address) []byte {
	t.Helper()
	b, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPQAddresses(t *testing.T) {
	t.Parallel()
	pay, _ := NewPQKey(pqTestRoot(), PQRolePayment, 0, 0)
	stake, _ := NewPQKey(pqTestRoot(), PQRoleStake, 0, 0)
	payObj, _ := pay.VerificationKeyObject()
	stakeObj, _ := stake.VerificationKeyObject()
	ph, sh := blake224(payObj), blake224(stakeObj)

	base, err := GetPQAddress(ph, sh, "preview")
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{0x00}, ph...), sh...)
	if !bytes.Equal(addrBytes(t, base), want) {
		t.Errorf("base address bytes %x want %x", addrBytes(t, base), want)
	}
	ent, err := GetPQEnterpriseAddress(ph, "preview")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(addrBytes(t, ent), append([]byte{0x60}, ph...)) {
		t.Errorf("enterprise address bytes %x", addrBytes(t, ent))
	}
	rew, err := GetPQRewardAddress(sh, "mainnet")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(addrBytes(t, rew), append([]byte{0xe1}, sh...)) {
		t.Errorf("reward address bytes %x", addrBytes(t, rew))
	}
	if _, err := GetPQEnterpriseAddress(ph[:27], "preview"); err == nil {
		t.Error("expected error for short credential hash")
	}
	if _, err := GetPQEnterpriseAddress(ph, ""); err == nil {
		t.Error("expected invalid network error")
	}
}

func TestPQPoolIDAndVRFHash(t *testing.T) {
	t.Parallel()
	cold, _ := NewPQKey(pqTestRoot(), PQRolePoolCold, 0, 0)
	obj, _ := cold.VerificationKeyObject()
	if !bytes.Equal(cold.KeyHash(), blake224(obj)) {
		t.Error("pool id is not Blake2b-224 of the cold key object")
	}
	id, err := PQPoolIDBech32(cold.KeyHash())
	if err != nil || len(id) < 5 || id[:5] != "pool1" {
		t.Errorf("bech32 pool id %q: %v", id, err)
	}

	var params [pqcrypto.VRFSeedSize]byte
	params[0] = 7
	seed, _ := DerivePQSeed(pqTestRoot(), PQRoleVRF, 0, 0)
	vobj, err := PQVRFVerificationKeyObject(params, seed)
	if err != nil {
		t.Fatal(err)
	}
	var s [32]byte
	copy(s[:], seed)
	want, _ := pqcrypto.NewVRFParams(params).PublicKeyObject(s)
	if !bytes.Equal(vobj, want) {
		t.Error("VRF vkey object differs from pqcrypto")
	}
	h := blake2b.Sum256(vobj)
	if !bytes.Equal(PQVRFKeyHash(vobj), h[:]) {
		t.Error("VRF key hash is not Blake2b-256 of the object")
	}
	skf, err := PQVRFSigningKeyFile(seed)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePQVRFSigningKeyFile(skf)
	if err != nil || !bytes.Equal(back, seed) {
		t.Errorf("VRF skey round trip: %v", err)
	}
	vkf, err := PQVRFVerificationKeyFile(vobj)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePQVRFVerificationKeyFile(vkf); err != nil || !bytes.Equal(got, vobj) {
		t.Errorf("VRF vkey round trip: %v", err)
	}
	if vkf.Type != "VrfVerificationKeyPQ_lav128_EXPERIMENTAL" {
		t.Errorf("vrf vkey type %q", vkf.Type)
	}
}

func TestPQKESKey(t *testing.T) {
	t.Parallel()
	sk, vk, err := DerivePQKES(pqTestRoot(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := DerivePQSeed(pqTestRoot(), PQRoleKES, 0, 0)
	_, wantVK, _ := kes.Sum6FNDSA512.KeyGen(seed)
	if !bytes.Equal(vk, wantVK) || len(vk) != 32 {
		t.Error("KES vk mismatch")
	}
	skf, err := PQKESSigningKeyFile(sk)
	if err != nil {
		t.Fatal(err)
	}
	if skf.Type != "KesSigningKeyPQ_sum6kes_fndsa512_EXPERIMENTAL" {
		t.Errorf("kes skey type %q", skf.Type)
	}
	period, data, err := ParsePQKESSigningKeyFile(skf)
	if err != nil {
		t.Fatal(err)
	}
	if period != sk.Period || !bytes.Equal(data, sk.Data) || len(data) != 2338 {
		t.Errorf("KES skey round trip mismatch (len %d)", len(data))
	}
	vkf, err := PQKESVerificationKeyFile(vk)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	b, _ := hex.DecodeString(vkf.CborHex)
	if _, err := cbor.Decode(b, &raw); err != nil || !bytes.Equal(raw, vk) {
		t.Errorf("KES vkey cbor: %v", err)
	}
}

func TestPQWitness(t *testing.T) {
	t.Parallel()
	txBytes := mustTestTx(t)
	k, _ := NewPQKey(pqTestRoot(), PQRolePayment, 0, 0)
	txType, err := ledger.DetermineTransactionType(txBytes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewTransactionFromCbor(txType, txBytes)
	if err != nil {
		t.Fatal(err)
	}
	txID := tx.Hash().Bytes()

	w, err := CreatePQWitness(txID, k)
	if err != nil {
		t.Fatal(err)
	}
	wantVK, _ := k.VerificationKeyObject()
	if !bytes.Equal(w.Vkey, wantVK) {
		t.Error("witness vkey is not the key object")
	}
	ok, err := pqcrypto.VerifyObject(w.Vkey, txID, w.Signature)
	if err != nil || !ok {
		t.Fatalf("witness does not verify: %v", err)
	}
	// Tampered signature and wrong message must fail.
	bad := append([]byte(nil), w.Signature...)
	bad[len(bad)-1] ^= 1
	if ok, _ := pqcrypto.VerifyObject(w.Vkey, txID, bad); ok {
		t.Error("tampered signature verified")
	}
	other := append([]byte(nil), txID...)
	other[0] ^= 1
	if ok, _ := pqcrypto.VerifyObject(w.Vkey, other, w.Signature); ok {
		t.Error("signature verified for a different tx id")
	}
	if _, err := CreatePQWitness(txID[:31], k); err == nil {
		t.Error("expected error for short tx id")
	}

	signed, err := SignTransactionPQ(txBytes, []*PQKey{k})
	if err != nil {
		t.Fatal(err)
	}
	stx, err := ledger.NewTransactionFromCbor(txType, signed)
	if err != nil {
		t.Fatalf("signed tx does not decode: %v", err)
	}
	if !bytes.Equal(stx.Hash().Bytes(), txID) {
		t.Error("signing changed the transaction id")
	}
	wits := stx.Witnesses().Vkey()
	if len(wits) != 1 || !bytes.Equal(wits[0].Vkey, wantVK) {
		t.Fatalf("expected one PQ witness, got %d", len(wits))
	}
	if ok, err := pqcrypto.VerifyObject(wits[0].Vkey, txID, wits[0].Signature); err != nil || !ok {
		t.Errorf("embedded witness does not verify: %v", err)
	}
	if _, err := SignTransactionPQ(txBytes, nil); err == nil {
		t.Error("expected error with no signers")
	}
}

func TestPQKESKeyHashedCompact(t *testing.T) {
	t.Parallel()
	scheme := kes.HashedCompactSum6FNDSA512
	sk, vk, err := DerivePQKESWith(scheme, pqTestRoot(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := DerivePQSeed(pqTestRoot(), PQRoleKES, 0, 0)
	_, wantVK, _ := scheme.KeyGen(seed)
	if !bytes.Equal(vk, wantVK) || len(vk) != 32 {
		t.Fatal("KES vk mismatch")
	}
	skf, err := PQKESSigningKeyFile(sk)
	if err != nil {
		t.Fatal(err)
	}
	period, data, err := ParsePQKESSigningKeyFile(skf)
	if err != nil {
		t.Fatal(err)
	}
	if period != sk.Period || !bytes.Equal(data, sk.Data) || len(data) != 608 {
		t.Fatalf("KES skey round trip mismatch (len %d)", len(data))
	}
	loaded, err := scheme.SecretKeyFromBytes(period, data)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("header body")
	sig, err := scheme.Sign(loaded, 0, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !scheme.Verify(vk, 0, msg, sig) {
		t.Fatal("loaded key signs an invalid signature")
	}
	plain, _, err := DerivePQKES(pqTestRoot(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Data) == len(sk.Data) {
		t.Fatal("plain and hashed compact keys have the same layout size")
	}
}

func TestPQKESKeyMLDSA44(t *testing.T) {
	t.Parallel()
	for name, scheme := range map[string]kes.SumScheme{
		"plain":  kes.Sum6MLDSA44,
		"hashed": kes.HashedCompactSum6MLDSA44,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sk, vk, err := DerivePQKESWith(scheme, pqTestRoot(), 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			seed, _ := DerivePQSeed(pqTestRoot(), PQRoleKES, 0, 0)
			_, wantVK, _ := scheme.KeyGen(seed)
			if !bytes.Equal(vk, wantVK) || len(vk) != 32 {
				t.Fatal("KES vk mismatch")
			}
			skf, err := PQKESSigningKeyFile(sk)
			if err != nil {
				t.Fatal(err)
			}
			period, data, err := ParsePQKESSigningKeyFile(skf)
			if err != nil {
				t.Fatal(err)
			}
			if period != sk.Period || !bytes.Equal(data, sk.Data) ||
				len(data) != scheme.SecretKeySize() {
				t.Fatalf("KES skey round trip mismatch (len %d)", len(data))
			}
			loaded, err := scheme.SecretKeyFromBytes(period, data)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("header body")
			sig, err := scheme.Sign(loaded, 0, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !scheme.Verify(vk, 0, msg, sig) {
				t.Fatal("loaded key signs an invalid signature")
			}
			// A key of another scheme does not load under this one.
			if _, err := kes.Sum6FNDSA512.SecretKeyFromBytes(period, data); err == nil {
				t.Fatal("FN-DSA-512 scheme accepted an ML-DSA-44 key")
			}
			// A key file of a size no scheme uses is refused.
			for _, bad := range [][]byte{data[:len(data)-1], append(bytes.Clone(data), 0)} {
				kfBad, err := pqKESKeyFileOf(period, bad)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := ParsePQKESSigningKeyFile(kfBad); err == nil {
					t.Fatalf("accepted a %d-byte KES key", len(bad))
				}
			}
		})
	}
}

func pqKESKeyFileOf(period uint64, data []byte) (KeyFile, error) {
	keyCbor, err := cbor.Encode(&pqKESSecret{Period: period, Data: data})
	if err != nil {
		return KeyFile{}, err
	}
	return KeyFile{
		Type:    pqKESSigningType,
		CborHex: hex.EncodeToString(keyCbor),
	}, nil
}
