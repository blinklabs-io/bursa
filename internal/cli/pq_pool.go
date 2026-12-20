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

package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
)

const pqOpCertType = "NodeOperationalCertificatePQ_EXPERIMENTAL"

// RunCertPQOpCert writes an operational certificate for a post-quantum pool:
// the cold signature is a pqcrypto object and the file carries the cold
// verification key object, in the layout of a cardano-cli certificate.
func RunCertPQOpCert(
	kesVkeyFile, coldSkeyFile, outFile string,
	counter, kesPeriod uint64,
) error {
	if outFile == "" {
		return errors.New("--out-file is required")
	}
	kvf, err := readPQKeyFile(kesVkeyFile)
	if err != nil {
		return err
	}
	kesVkey, err := bursa.ParsePQKESVerificationKeyFile(kvf)
	if err != nil {
		return fmt.Errorf("%s: %w", kesVkeyFile, err)
	}
	skf, err := readPQKeyFile(coldSkeyFile)
	if err != nil {
		return err
	}
	cold, err := bursa.ParsePQSigningKeyFile(skf)
	if err != nil {
		return fmt.Errorf("%s: %w", coldSkeyFile, err)
	}
	if cold.Role != bursa.PQRolePoolCold {
		return fmt.Errorf("%s is a %s key: expected a pool cold key", coldSkeyFile, cold.Role)
	}
	opCert, coldVkey, err := ledger.CreateOpCertPQ(
		kesVkey, counter, kesPeriod, cold.Alg, cold.Seed,
	)
	if err != nil {
		return err
	}
	payload, err := cbor.Encode([]any{
		[]any{
			opCert.KesVkey, opCert.IssueNumber, opCert.KesPeriod,
			opCert.ColdSignature,
		},
		coldVkey,
	})
	if err != nil {
		return err
	}
	return writeCertEnvelope(
		pqOpCertType,
		"Operational Certificate (post-quantum, experimental)",
		payload, outFile,
	)
}

func pqStakeCredential(stakeVkeyFile string) (cbor.RawMessage, []byte, error) {
	h, err := pqCredentialHash(stakeVkeyFile, "Stake")
	if err != nil {
		return nil, nil, err
	}
	enc, err := cbor.Encode([]any{uint64(0), h})
	if err != nil {
		return nil, nil, err
	}
	return cbor.RawMessage(enc), h, nil
}

// RunCertPQStakeRegistration writes a Conway stake registration certificate
// (reg_cert, with the deposit) for a post-quantum stake key.
func RunCertPQStakeRegistration(
	stakeVkeyFile, outFile string,
	deposit uint64,
) error {
	cred, _, err := pqStakeCredential(stakeVkeyFile)
	if err != nil {
		return err
	}
	enc, err := cbor.Encode([]any{uint64(7), cred, deposit})
	if err != nil {
		return err
	}
	return writeCertEnvelope(
		"CertificateConway", "Stake Address Registration Certificate",
		enc, outFile,
	)
}

// RunCertPQStakeDelegation writes a stake delegation certificate for a
// post-quantum stake key to the pool with the given ID (bech32 or hex).
func RunCertPQStakeDelegation(
	stakeVkeyFile, poolID, outFile string,
) error {
	cred, _, err := pqStakeCredential(stakeVkeyFile)
	if err != nil {
		return err
	}
	poolHash, err := parsePoolID(poolID)
	if err != nil {
		return fmt.Errorf("failed to parse pool ID: %w", err)
	}
	enc, err := cbor.Encode([]any{uint64(2), cred, poolHash})
	if err != nil {
		return err
	}
	return writeCertEnvelope(
		"CertificateShelley", "Stake Delegation Certificate", enc, outFile,
	)
}

// RunCertPQPoolRegistration writes a pool registration certificate for a
// post-quantum pool: the pool key hash is the hash of the cold key object,
// the VRF key hash that of the LaV key object, and owners are post-quantum
// stake key hashes. The reward account owner is used when no owner is given.
func RunCertPQPoolRegistration(
	coldVkeyFile, vrfVkeyFile, rewardAccount, outFile string,
	pledge, cost uint64,
	margin float64,
	ownerVkeyFiles []string,
	relays PoolRelayFlags,
) error {
	marginNum, marginDenom, err := floatToRational(margin)
	if err != nil {
		return err
	}
	coldHash, err := pqCredentialHash(coldVkeyFile, "StakePool")
	if err != nil {
		return err
	}
	vrfKF, vrfObj, err := pqVerificationKeyObject(vrfVkeyFile)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(vrfKF.Type, "VrfVerificationKeyPQ_") {
		return fmt.Errorf("%s is not a VRF verification key", vrfVkeyFile)
	}
	rewardAddr, err := lcommon.NewAddress(strings.TrimSpace(rewardAccount))
	if err != nil {
		return fmt.Errorf("failed to parse reward account address: %w", err)
	}
	rewardBytes, err := rewardAddr.Bytes()
	if err != nil {
		return err
	}
	var owners []lcommon.AddrKeyHash
	if len(ownerVkeyFiles) == 0 {
		if rewardAddr.Type() != lcommon.AddressTypeNoneKey {
			return errors.New(
				"reward account is not a stake key address: " +
					"--owner-stake-vkey-file is required",
			)
		}
		owners = append(owners, rewardAddr.StakeKeyHash())
	}
	for _, f := range ownerVkeyFiles {
		h, err := pqCredentialHash(f, "Stake")
		if err != nil {
			return err
		}
		owners = append(owners, lcommon.AddrKeyHash(lcommon.NewBlake2b224(h)))
	}
	poolRelays, err := parsePoolRelays(relays)
	if err != nil {
		return err
	}
	var vrfHash lcommon.VrfKeyHash
	copy(vrfHash[:], bursa.PQVRFKeyHash(vrfObj))
	cborBytes, err := bursa.CreatePoolRegistrationCertificate(
		&bursa.PoolRegistrationCertificate{
			Operator:      lcommon.PoolKeyHash(lcommon.NewBlake2b224(coldHash)),
			VrfKeyHash:    vrfHash,
			Pledge:        pledge,
			Cost:          cost,
			MarginNum:     marginNum,
			MarginDenom:   marginDenom,
			RewardAccount: rewardBytes,
			PoolOwners:    owners,
			Relays:        poolRelays,
		},
	)
	if err != nil {
		return err
	}
	return writeCertEnvelope(
		"CertificateShelley", "Stake Pool Registration Certificate",
		cborBytes, outFile,
	)
}
