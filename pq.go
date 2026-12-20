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
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/blinklabs-io/bursa/bip32"
	"github.com/blinklabs-io/bursa/internal/network"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/kes"
	"github.com/blinklabs-io/gouroboros/ledger"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/pqcrypto"
	"github.com/btcsuite/btcd/btcutil/bech32"
	"golang.org/x/crypto/blake2b"
)

// This file implements experimental post-quantum keys for a Dingo-only
// devnet. Nothing here is a Cardano standard: key file types carry an
// EXPERIMENTAL suffix and the derivation below is local to Bursa.
//
// Public keys and signatures are pqcrypto objects (version || algId || kind
// || body) carried in the existing Cardano byte strings. Credentials are the
// Blake2b-224 hash of the whole public key object, so addresses keep their
// usual format.

// PQRole names what a post-quantum key is used for.
type PQRole string

const (
	// PQRolePayment is a payment key (ML-DSA-44).
	PQRolePayment PQRole = "payment"
	// PQRoleStake is a stake key (ML-DSA-44).
	PQRoleStake PQRole = "stake"
	// PQRoleDRep is a DRep key (ML-DSA-44).
	PQRoleDRep PQRole = "drep"
	// PQRoleCommitteeHot is a constitutional committee hot key (ML-DSA-44).
	PQRoleCommitteeHot PQRole = "committee-hot"
	// PQRoleCommitteeCold is a constitutional committee cold key
	// (SLH-DSA-SHA2-128s).
	PQRoleCommitteeCold PQRole = "committee-cold"
	// PQRolePoolCold is a stake pool cold key (FN-DSA-512).
	PQRolePoolCold PQRole = "pool-cold"
	// PQRoleGenesisDelegate is a genesis delegate key (SLH-DSA-SHA2-128s).
	PQRoleGenesisDelegate PQRole = "genesis-delegate"
	// PQRoleGenesis is a genesis key (SLH-DSA-SHA2-128s).
	PQRoleGenesis PQRole = "genesis"
	// PQRoleKES is a Sum6KES key (FN-DSA-512 or ML-DSA-44 leaf). It is not a plain signature
	// role; use DerivePQKES.
	PQRoleKES PQRole = "kes"
	// PQRoleVRF is a LaV-128 VRF key. It is not a plain signature role; use
	// PQVRFVerificationKeyObject.
	PQRoleVRF PQRole = "vrf"
)

// pqDerivationDomain separates PQ seeds from every other use of the root key.
const pqDerivationDomain = "bursa-pq-v1"

const pqKeyFileSuffix = "_EXPERIMENTAL"

type pqRoleSpec struct {
	alg     pqcrypto.AlgID
	name    string // envelope type prefix
	algTag  string // envelope type algorithm tag
	display string
}

var pqSignatureRoles = map[PQRole]pqRoleSpec{
	PQRolePayment: {pqcrypto.AlgMLDSA44, "Payment", "mldsa44", "Payment"},
	PQRoleStake:   {pqcrypto.AlgMLDSA44, "Stake", "mldsa44", "Stake"},
	PQRoleDRep:    {pqcrypto.AlgMLDSA44, "DRep", "mldsa44", "DRep"},
	PQRoleCommitteeHot: {
		pqcrypto.AlgMLDSA44, "ConstitutionalCommitteeHot", "mldsa44",
		"Constitutional Committee Hot",
	},
	PQRoleCommitteeCold: {
		pqcrypto.AlgSLHDSASHA2128s, "ConstitutionalCommitteeCold",
		"slhdsa_sha2_128s", "Constitutional Committee Cold",
	},
	PQRolePoolCold: {
		pqcrypto.AlgFNDSA512, "StakePool", "fndsa512", "Stake Pool Cold",
	},
	PQRoleGenesisDelegate: {
		pqcrypto.AlgSLHDSASHA2128s, "GenesisDelegate", "slhdsa_sha2_128s",
		"Genesis Delegate",
	},
	PQRoleGenesis: {
		pqcrypto.AlgSLHDSASHA2128s, "Genesis", "slhdsa_sha2_128s", "Genesis",
	},
}

func (s pqRoleSpec) signingType() string {
	return s.name + "SigningKeyPQ_" + s.algTag + pqKeyFileSuffix
}

func (s pqRoleSpec) verificationType() string {
	return s.name + "VerificationKeyPQ_" + s.algTag + pqKeyFileSuffix
}

// IsPQRole reports whether role is a known PQ role, including the KES and
// VRF roles.
func IsPQRole(role PQRole) bool {
	if _, ok := pqSignatureRoles[role]; ok {
		return true
	}
	return role == PQRoleKES || role == PQRoleVRF
}

// DerivePQSeed derives the seed for a post-quantum key from the root key.
//
// There is no hierarchical public derivation for these schemes, so each seed
// is an independent keyed hash of the root secret:
//
//	seed = BLAKE2b-512(key = rootKey.PrivateKey(),
//	    msg = "bursa-pq-v1" || 0x00 || role || 0x00 ||
//	          account (uint32 BE) || index (uint32 BE))[:SeedSize]
//
// The root private key is the 64-byte extended secret (kL || kR). SeedSize
// is 32 bytes for ML-DSA-44, FN-DSA-512, Sum6KES-FN-DSA-512 and LaV-128, and
// 48 bytes for SLH-DSA-SHA2-128s. Account and index must be below 2^31,
// matching the Ed25519 derivation.
func DerivePQSeed(
	rootKey bip32.XPrv,
	role PQRole,
	account, index uint32,
) ([]byte, error) {
	size, err := pqSeedSize(role)
	if err != nil {
		return nil, err
	}
	if account >= 0x80000000 || index >= 0x80000000 {
		return nil, ErrInvalidDerivationIndex
	}
	h, err := blake2b.New512(rootKey.PrivateKey())
	if err != nil {
		return nil, fmt.Errorf("failed to create blake2b hasher: %w", err)
	}
	h.Write([]byte(pqDerivationDomain))
	h.Write([]byte{0})
	h.Write([]byte(role))
	h.Write([]byte{0})
	var n [8]byte
	binary.BigEndian.PutUint32(n[:4], account)
	binary.BigEndian.PutUint32(n[4:], index)
	h.Write(n[:])
	return h.Sum(nil)[:size], nil
}

func pqSeedSize(role PQRole) (int, error) {
	if role == PQRoleKES || role == PQRoleVRF {
		return 32, nil
	}
	spec, ok := pqSignatureRoles[role]
	if !ok {
		return 0, fmt.Errorf("unknown post-quantum key role %q", role)
	}
	scheme, err := pqcrypto.Scheme(spec.alg)
	if err != nil {
		return 0, err
	}
	return scheme.SeedSize(), nil
}

// PQKey is a post-quantum signature key held as its seed.
type PQKey struct {
	Role PQRole
	Alg  pqcrypto.AlgID
	Seed []byte
}

// NewPQKey derives the signature key for role. KES and VRF are not
// signature roles and are rejected.
func NewPQKey(
	rootKey bip32.XPrv,
	role PQRole,
	account, index uint32,
) (*PQKey, error) {
	spec, ok := pqSignatureRoles[role]
	if !ok {
		return nil, fmt.Errorf(
			"role %q is not a post-quantum signature key role", role,
		)
	}
	seed, err := DerivePQSeed(rootKey, role, account, index)
	if err != nil {
		return nil, err
	}
	return &PQKey{Role: role, Alg: spec.alg, Seed: seed}, nil
}

// VerificationKeyObject returns the public key as a pqcrypto object.
func (k *PQKey) VerificationKeyObject() ([]byte, error) {
	return pqcrypto.PublicKeyObject(k.Alg, k.Seed)
}

// KeyHash returns the 28-byte Blake2b-224 hash of the public key object.
// It is the payment, stake, DRep, committee, genesis or pool credential.
// It returns nil when the key is malformed.
func (k *PQKey) KeyHash() []byte {
	obj, err := k.VerificationKeyObject()
	if err != nil {
		return nil
	}
	return PQVerificationKeyHash(obj)
}

// PQVerificationKeyHash returns the 28-byte Blake2b-224 hash of a public key
// object.
func PQVerificationKeyHash(obj []byte) []byte {
	h := lcommon.Blake2b224Hash(obj)
	return h[:]
}

// Sign signs msg and returns a pqcrypto signature object.
func (k *PQKey) Sign(msg []byte) ([]byte, error) {
	return pqcrypto.SignObject(k.Alg, k.Seed, msg)
}

func pqKeyFile(typ, desc string, payload []byte) (KeyFile, error) {
	keyCbor, err := cbor.Encode(payload)
	if err != nil {
		return KeyFile{}, fmt.Errorf("failed to encode key CBOR: %w", err)
	}
	kf := KeyFile{
		Type:        typ,
		Description: desc,
		CborHex:     hex.EncodeToString(keyCbor),
	}
	kf.SetCbor(keyCbor)
	return kf, nil
}

func pqKeyFilePayload(kf KeyFile) ([]byte, error) {
	raw, err := hex.DecodeString(kf.CborHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode cborHex: %w", err)
	}
	return decodeKeyEnvelopeBytes(raw, "post-quantum key")
}

// SigningKeyFile returns the signing key file; cborHex holds the seed.
func (k *PQKey) SigningKeyFile() (KeyFile, error) {
	spec, ok := pqSignatureRoles[k.Role]
	if !ok {
		return KeyFile{}, fmt.Errorf("unknown post-quantum key role %q", k.Role)
	}
	return pqKeyFile(
		spec.signingType(),
		spec.display+" Signing Key (post-quantum, experimental)",
		k.Seed,
	)
}

// VerificationKeyFile returns the verification key file; cborHex holds the
// pqcrypto public key object.
func (k *PQKey) VerificationKeyFile() (KeyFile, error) {
	spec, ok := pqSignatureRoles[k.Role]
	if !ok {
		return KeyFile{}, fmt.Errorf("unknown post-quantum key role %q", k.Role)
	}
	obj, err := k.VerificationKeyObject()
	if err != nil {
		return KeyFile{}, err
	}
	return pqKeyFile(
		spec.verificationType(),
		spec.display+" Verification Key (post-quantum, experimental)",
		obj,
	)
}

// ParsePQSigningKeyFile reads a PQ signing key file produced by
// PQKey.SigningKeyFile. The role comes from the file type.
func ParsePQSigningKeyFile(kf KeyFile) (*PQKey, error) {
	for role, spec := range pqSignatureRoles {
		if kf.Type != spec.signingType() {
			continue
		}
		seed, err := pqKeyFilePayload(kf)
		if err != nil {
			return nil, err
		}
		scheme, err := pqcrypto.Scheme(spec.alg)
		if err != nil {
			return nil, err
		}
		if len(seed) != scheme.SeedSize() {
			return nil, fmt.Errorf(
				"invalid %s seed size: got %d, expected %d",
				spec.display, len(seed), scheme.SeedSize(),
			)
		}
		return &PQKey{Role: role, Alg: spec.alg, Seed: seed}, nil
	}
	return nil, fmt.Errorf(
		"%q is not a post-quantum signing key file type", kf.Type,
	)
}

// ParsePQVerificationKeyFile reads a PQ verification key file for any
// signature role and returns the public key object. It validates the object
// against the algorithm the file type names.
func ParsePQVerificationKeyFile(kf KeyFile) ([]byte, error) {
	for _, spec := range pqSignatureRoles {
		if kf.Type != spec.verificationType() {
			continue
		}
		obj, err := pqKeyFilePayload(kf)
		if err != nil {
			return nil, err
		}
		dec, err := pqcrypto.DecodeAs(obj, pqcrypto.KindPublicKey)
		if err != nil {
			return nil, err
		}
		if dec.Alg != spec.alg {
			return nil, fmt.Errorf(
				"%s verification key holds %s, expected %s",
				spec.display, dec.Alg, spec.alg,
			)
		}
		return obj, nil
	}
	return nil, fmt.Errorf(
		"%q is not a post-quantum verification key file type", kf.Type,
	)
}

// GetPQAddress returns the base address for PQ payment and stake credentials
// (see PQVerificationKeyHash).
func GetPQAddress(
	paymentHash, stakeHash []byte,
	networkName string,
) (*lcommon.Address, error) {
	return newPQAddress(
		lcommon.AddressTypeKeyKey, networkName, paymentHash, stakeHash,
	)
}

// GetPQEnterpriseAddress returns the enterprise address for a PQ payment
// credential.
func GetPQEnterpriseAddress(
	paymentHash []byte,
	networkName string,
) (*lcommon.Address, error) {
	return newPQAddress(
		lcommon.AddressTypeKeyNone, networkName, paymentHash, nil,
	)
}

// GetPQRewardAddress returns the reward address for a PQ stake credential.
func GetPQRewardAddress(
	stakeHash []byte,
	networkName string,
) (*lcommon.Address, error) {
	return newPQAddress(
		lcommon.AddressTypeNoneKey, networkName, nil, stakeHash,
	)
}

func newPQAddress(
	addrType uint8,
	networkName string,
	payment, stake []byte,
) (*lcommon.Address, error) {
	if networkName == "" {
		return nil, ErrInvalidNetwork
	}
	networkID, ok := network.AddressID(networkName)
	if !ok {
		return nil, ErrInvalidNetwork
	}
	if (addrType != lcommon.AddressTypeNoneKey && len(payment) != 28) ||
		(addrType != lcommon.AddressTypeKeyNone && len(stake) != 28) {
		return nil, errors.New("credential hash must be 28 bytes")
	}
	addr, err := lcommon.NewAddressFromParts(addrType, networkID, payment, stake)
	if err != nil {
		return nil, fmt.Errorf("error creating address: %w", err)
	}
	return &addr, nil
}

// PQPoolIDBech32 returns the "pool" bech32 form of a pool ID, which is the
// Blake2b-224 hash of the pool cold key object.
func PQPoolIDBech32(h []byte) (string, error) {
	if len(h) != 28 {
		return "", errors.New("pool ID must be 28 bytes")
	}
	words, err := bech32.ConvertBits(h, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert pool ID bits: %w", err)
	}
	return bech32.Encode("pool", words)
}

// PQVRFVerificationKeyObject derives the LaV-128 verification key object for
// a VRF seed (from DerivePQSeed with PQRoleVRF). paramsSeed is the network's
// LaV public parameter seed; the public key depends on it.
func PQVRFVerificationKeyObject(
	paramsSeed [pqcrypto.VRFSeedSize]byte,
	seed []byte,
) ([]byte, error) {
	if len(seed) != pqcrypto.VRFSeedSize {
		return nil, fmt.Errorf(
			"invalid VRF seed size: got %d, expected %d",
			len(seed), pqcrypto.VRFSeedSize,
		)
	}
	var s [pqcrypto.VRFSeedSize]byte
	copy(s[:], seed)
	return pqcrypto.NewVRFParams(paramsSeed).PublicKeyObject(s)
}

// PQVRFKeyHash returns the VRF key hash a pool registration carries: the
// Blake2b-256 hash of the VRF verification key bytes, here the LaV object.
func PQVRFKeyHash(vkeyObject []byte) []byte {
	h := lcommon.Blake2b256Hash(vkeyObject)
	return h[:]
}

const (
	pqVRFSigningType      = "VrfSigningKeyPQ_lav128" + pqKeyFileSuffix
	pqVRFVerificationType = "VrfVerificationKeyPQ_lav128" + pqKeyFileSuffix
	pqKESSigningType      = "KesSigningKeyPQ_sum6kes_fndsa512" + pqKeyFileSuffix
	pqKESVerificationType = "KesVerificationKeyPQ_sum6kes_fndsa512" +
		pqKeyFileSuffix
)

// PQVRFSigningKeyFile returns the VRF signing key file holding the seed.
func PQVRFSigningKeyFile(seed []byte) (KeyFile, error) {
	if len(seed) != pqcrypto.VRFSeedSize {
		return KeyFile{}, fmt.Errorf(
			"invalid VRF seed size: got %d, expected %d",
			len(seed), pqcrypto.VRFSeedSize,
		)
	}
	return pqKeyFile(
		pqVRFSigningType, "VRF Signing Key (post-quantum, experimental)", seed,
	)
}

// ParsePQVRFSigningKeyFile returns the seed held by a PQ VRF signing key
// file.
func ParsePQVRFSigningKeyFile(kf KeyFile) ([]byte, error) {
	if kf.Type != pqVRFSigningType {
		return nil, fmt.Errorf("%q is not a post-quantum VRF signing key", kf.Type)
	}
	seed, err := pqKeyFilePayload(kf)
	if err != nil {
		return nil, err
	}
	if len(seed) != pqcrypto.VRFSeedSize {
		return nil, fmt.Errorf(
			"invalid VRF seed size: got %d, expected %d",
			len(seed), pqcrypto.VRFSeedSize,
		)
	}
	return seed, nil
}

// ParsePQVRFVerificationKeyFile returns the LaV public key object held by a
// PQ VRF verification key file.
func ParsePQVRFVerificationKeyFile(kf KeyFile) ([]byte, error) {
	if kf.Type != pqVRFVerificationType {
		return nil, fmt.Errorf(
			"%q is not a post-quantum VRF verification key", kf.Type,
		)
	}
	obj, err := pqKeyFilePayload(kf)
	if err != nil {
		return nil, err
	}
	dec, err := pqcrypto.DecodeAs(obj, pqcrypto.KindPublicKey)
	if err != nil {
		return nil, err
	}
	if dec.Alg != pqcrypto.AlgLaV128FS {
		return nil, fmt.Errorf("%s is not a VRF key", dec.Alg)
	}
	return obj, nil
}

// PQVRFVerificationKeyFile returns the VRF verification key file holding the
// LaV public key object.
func PQVRFVerificationKeyFile(vkeyObject []byte) (KeyFile, error) {
	dec, err := pqcrypto.DecodeAs(vkeyObject, pqcrypto.KindPublicKey)
	if err != nil {
		return KeyFile{}, err
	}
	if dec.Alg != pqcrypto.AlgLaV128FS {
		return KeyFile{}, fmt.Errorf("%s is not a VRF key", dec.Alg)
	}
	return pqKeyFile(
		pqVRFVerificationType,
		"VRF Verification Key (post-quantum, experimental)",
		vkeyObject,
	)
}

// DerivePQKES derives the Sum6KES-FN-DSA-512 key at period 0 and its 32-byte
// root verification key.
func DerivePQKES(
	rootKey bip32.XPrv,
	account, index uint32,
) (*kes.SumSecretKey, []byte, error) {
	return DerivePQKESWith(kes.Sum6FNDSA512, rootKey, account, index)
}

// DerivePQKESWith is DerivePQKES for a chosen KES scheme. The seed does not
// depend on the scheme, so each scheme yields its own root key from it.
func DerivePQKESWith(
	scheme kes.SumScheme,
	rootKey bip32.XPrv,
	account, index uint32,
) (*kes.SumSecretKey, []byte, error) {
	seed, err := DerivePQSeed(rootKey, PQRoleKES, account, index)
	if err != nil {
		return nil, nil, err
	}
	return scheme.KeyGen(seed)
}

// pqKESSchemes are the KES schemes a key file may hold.
var pqKESSchemes = []kes.SumScheme{
	kes.Sum6FNDSA512, kes.HashedCompactSum6FNDSA512,
	kes.Sum6MLDSA44, kes.HashedCompactSum6MLDSA44,
}

// pqKESSecret is the signing key file payload.
type pqKESSecret struct {
	cbor.StructAsArray
	Period uint64
	Data   []byte
}

// PQKESSigningKeyFile returns the KES signing key file of a key of either
// scheme. cborHex holds the
// array [period, secret key data], so an evolved key keeps its period.
func PQKESSigningKeyFile(sk *kes.SumSecretKey) (KeyFile, error) {
	if sk == nil || sk.Data == nil {
		return KeyFile{}, errors.New("KES secret key is nil or erased")
	}
	if want := sk.Scheme().SecretKeySize(); len(sk.Data) != want {
		return KeyFile{}, fmt.Errorf(
			"invalid KES secret key size: got %d, expected %d",
			len(sk.Data), want,
		)
	}
	keyCbor, err := cbor.Encode(&pqKESSecret{Period: sk.Period, Data: sk.Data})
	if err != nil {
		return KeyFile{}, fmt.Errorf("failed to encode KES key CBOR: %w", err)
	}
	kf := KeyFile{
		Type:        pqKESSigningType,
		Description: "KES Signing Key (post-quantum, experimental)",
		CborHex:     hex.EncodeToString(keyCbor),
	}
	kf.SetCbor(keyCbor)
	return kf, nil
}

// ParsePQKESSigningKeyFile returns the period and secret key data held by a
// PQ KES signing key file.
func ParsePQKESSigningKeyFile(kf KeyFile) (uint64, []byte, error) {
	if kf.Type != pqKESSigningType {
		return 0, nil, fmt.Errorf("%q is not a post-quantum KES signing key", kf.Type)
	}
	raw, err := hex.DecodeString(kf.CborHex)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to decode cborHex: %w", err)
	}
	var v pqKESSecret
	n, err := cbor.Decode(raw, &v)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to decode KES key CBOR: %w", err)
	}
	if n != len(raw) {
		return 0, nil, errors.New("trailing bytes after KES key CBOR")
	}
	// The file does not name its scheme: the layouts differ in size and
	// the loader checks the data against the network's scheme.
	if !slices.ContainsFunc(pqKESSchemes, func(sc kes.SumScheme) bool {
		return len(v.Data) == sc.SecretKeySize()
	}) {
		sizes := make([]int, len(pqKESSchemes))
		for i, sc := range pqKESSchemes {
			sizes[i] = sc.SecretKeySize()
		}
		return 0, nil, fmt.Errorf(
			"invalid KES secret key size: got %d, expected one of %v",
			len(v.Data), sizes,
		)
	}
	if v.Period > kes.Sum6FNDSA512.MaxPeriod() {
		return 0, nil, fmt.Errorf("KES period %d out of range", v.Period)
	}
	return v.Period, v.Data, nil
}

// PQKESVerificationKeyFile returns the KES verification key file holding the
// 32-byte root key.
func PQKESVerificationKeyFile(vk []byte) (KeyFile, error) {
	if len(vk) != 32 {
		return KeyFile{}, fmt.Errorf(
			"invalid KES verification key size: got %d, expected 32", len(vk),
		)
	}
	return pqKeyFile(
		pqKESVerificationType,
		"KES Verification Key (post-quantum, experimental)",
		vk,
	)
}

// ParsePQKESVerificationKeyFile returns the 32-byte root key held by a PQ KES
// verification key file.
func ParsePQKESVerificationKeyFile(kf KeyFile) ([]byte, error) {
	if kf.Type != pqKESVerificationType {
		return nil, fmt.Errorf("%q is not a post-quantum KES verification key", kf.Type)
	}
	vk, err := pqKeyFilePayload(kf)
	if err != nil {
		return nil, err
	}
	if len(vk) != 32 {
		return nil, fmt.Errorf(
			"invalid KES verification key size: got %d, expected 32", len(vk),
		)
	}
	return vk, nil
}

// PQKESSchemeByName returns the KES scheme a network's pqCrypto.kes genesis
// value names. The empty name is Sum6KES-FN-DSA-512.
func PQKESSchemeByName(name string) (kes.SumScheme, error) {
	switch name {
	case "", "sum6-fn-dsa-512":
		return kes.Sum6FNDSA512, nil
	case "hashed-compact-sum6-fn-dsa-512":
		return kes.HashedCompactSum6FNDSA512, nil
	case "sum6-ml-dsa-44":
		return kes.Sum6MLDSA44, nil
	case "hashed-compact-sum6-ml-dsa-44":
		return kes.HashedCompactSum6MLDSA44, nil
	}
	return kes.SumScheme{}, fmt.Errorf("unknown --kes-scheme %q", name)
}

// CreatePQWitness signs a 32-byte transaction id and returns a vkey witness
// whose vkey and signature are pqcrypto objects.
func CreatePQWitness(txID []byte, key *PQKey) (lcommon.VkeyWitness, error) {
	if len(txID) != 32 {
		return lcommon.VkeyWitness{}, fmt.Errorf(
			"transaction id must be 32 bytes, got %d", len(txID),
		)
	}
	if key == nil {
		return lcommon.VkeyWitness{}, errors.New("signing key cannot be nil")
	}
	vkey, err := key.VerificationKeyObject()
	if err != nil {
		return lcommon.VkeyWitness{}, err
	}
	sig, err := key.Sign(txID)
	if err != nil {
		return lcommon.VkeyWitness{}, err
	}
	// Refuse to emit a witness the verifier would reject.
	if ok, err := pqcrypto.VerifyObject(vkey, txID, sig); err != nil || !ok {
		return lcommon.VkeyWitness{}, ErrSignatureVerification
	}
	return lcommon.VkeyWitness{Vkey: vkey, Signature: sig}, nil
}

// SignTransactionPQ is SignTransaction for post-quantum keys. The body and
// transaction id are unchanged.
func SignTransactionPQ(txCbor []byte, signers []*PQKey) ([]byte, error) {
	if len(signers) == 0 {
		return nil, errors.New("no signing keys provided")
	}
	txType, err := ledger.DetermineTransactionType(txCbor)
	if err != nil {
		return nil, fmt.Errorf("failed to determine transaction era: %w", err)
	}
	return SignTransactionPQForEra(txCbor, txType, signers)
}

// SignTransactionPQForEra is SignTransactionPQ for a transaction of a known
// era (a ledger.TxType value), which selects the witness set encoding.
func SignTransactionPQForEra(
	txCbor []byte,
	txType uint,
	signers []*PQKey,
) ([]byte, error) {
	if len(signers) == 0 {
		return nil, errors.New("no signing keys provided")
	}
	tx, err := ledger.NewTransactionFromCbor(txType, txCbor)
	if err != nil {
		return nil, fmt.Errorf("failed to decode transaction: %w", err)
	}
	txID := tx.Hash().Bytes()
	wits := make([]lcommon.VkeyWitness, 0, len(signers))
	for _, k := range signers {
		w, err := CreatePQWitness(txID, k)
		if err != nil {
			return nil, err
		}
		wits = append(wits, w)
	}
	return injectVkeyWitnesses(txCbor, wits, useTagForTxType(txType))
}
