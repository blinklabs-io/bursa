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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/pqcrypto"
)

func readPQKeyFile(path string) (bursa.KeyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return bursa.KeyFile{}, fmt.Errorf("failed to read key file %q: %w", path, err)
	}
	var kf bursa.KeyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return bursa.KeyFile{}, fmt.Errorf("failed to parse key file %q: %w", path, err)
	}
	return kf, nil
}

// emitPQText writes a single line to outFile, or to standard output when
// outFile is empty.
func emitPQText(text, outFile string) error {
	if outFile == "" {
		return printStdout(text + "\n")
	}
	return writeOutputFile(outFile, []byte(text+"\n"))
}

// RunKeyPQ derives an experimental post-quantum key and writes its key
// files. The VRF verification key needs vrfParamsSeedHex, the network's
// 32-byte LaV parameter seed in hex.
func RunKeyPQ(
	mnemonic, mnemonicFile, password, role string,
	accountIndex, index uint32,
	vrfParamsSeedHex, kesScheme, signingKeyFile, verificationKeyFile string,
) error {
	pqRole := bursa.PQRole(role)
	if !bursa.IsPQRole(pqRole) {
		return fmt.Errorf("unknown post-quantum key role %q", role)
	}
	if signingKeyFile == "" && verificationKeyFile == "" {
		return errors.New(
			"pass --signing-key-file and/or --verification-key-file: " +
				"post-quantum keys are only written to files",
		)
	}
	if signingKeyFile == stdoutDestination ||
		verificationKeyFile == stdoutDestination {
		return errors.New("post-quantum keys cannot be written to standard output")
	}
	var paramsSeed [pqcrypto.VRFSeedSize]byte
	if pqRole == bursa.PQRoleVRF && verificationKeyFile != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(vrfParamsSeedHex))
		if err != nil || len(raw) != pqcrypto.VRFSeedSize {
			return fmt.Errorf(
				"--vrf-params-seed must be %d bytes of hex",
				pqcrypto.VRFSeedSize,
			)
		}
		copy(paramsSeed[:], raw)
	}
	if _, err := bursa.PQKESSchemeByName(kesScheme); err != nil {
		return err
	}
	resolvedMnemonic, err := resolveMnemonic(mnemonic, mnemonicFile)
	if err != nil {
		return err
	}
	rootKey, err := bursa.GetRootKeyFromMnemonic(resolvedMnemonic, password)
	if err != nil {
		return fmt.Errorf("failed to derive root key: %w", err)
	}

	var skf, vkf bursa.KeyFile
	switch pqRole { //nolint:exhaustive // every other role is a plain signature key
	case bursa.PQRoleKES:
		scheme, err := bursa.PQKESSchemeByName(kesScheme)
		if err != nil {
			return err
		}
		sk, vk, err := bursa.DerivePQKESWith(scheme, rootKey, accountIndex, index)
		if err != nil {
			return err
		}
		if skf, err = bursa.PQKESSigningKeyFile(sk); err != nil {
			return err
		}
		if vkf, err = bursa.PQKESVerificationKeyFile(vk); err != nil {
			return err
		}
	case bursa.PQRoleVRF:
		seed, err := bursa.DerivePQSeed(rootKey, pqRole, accountIndex, index)
		if err != nil {
			return err
		}
		if skf, err = bursa.PQVRFSigningKeyFile(seed); err != nil {
			return err
		}
		if verificationKeyFile != "" {
			obj, err := bursa.PQVRFVerificationKeyObject(paramsSeed, seed)
			if err != nil {
				return err
			}
			if vkf, err = bursa.PQVRFVerificationKeyFile(obj); err != nil {
				return err
			}
		}
	default:
		key, err := bursa.NewPQKey(rootKey, pqRole, accountIndex, index)
		if err != nil {
			return err
		}
		if skf, err = key.SigningKeyFile(); err != nil {
			return err
		}
		if vkf, err = key.VerificationKeyFile(); err != nil {
			return err
		}
	}
	if signingKeyFile != "" {
		if err := writeKeyFile(skf, signingKeyFile); err != nil {
			return err
		}
	}
	if verificationKeyFile != "" {
		if err := writeKeyFile(vkf, verificationKeyFile); err != nil {
			return err
		}
	}
	return nil
}

// pqVerificationKeyObject reads any PQ verification key file that has a
// credential or key hash: a signature role or the VRF key.
func pqVerificationKeyObject(path string) (kf bursa.KeyFile, obj []byte, err error) {
	kf, err = readPQKeyFile(path)
	if err != nil {
		return kf, nil, err
	}
	obj, err = bursa.ParsePQVerificationKeyFile(kf)
	if err != nil {
		var vrfErr error
		obj, vrfErr = bursa.ParsePQVRFVerificationKeyFile(kf)
		if vrfErr != nil {
			return kf, nil, err
		}
	}
	return kf, obj, nil
}

// RunKeyPQHash prints the hash of a PQ verification key file: the
// Blake2b-224 credential hash, or the Blake2b-256 key hash for a VRF key.
// The bech32 format is the pool ID and is only valid for a pool cold key.
func RunKeyPQHash(vkeyFile, format, outFile string) error {
	kf, obj, err := pqVerificationKeyObject(vkeyFile)
	if err != nil {
		return err
	}
	isVRF := strings.HasPrefix(kf.Type, "VrfVerificationKeyPQ_")
	isPool := strings.HasPrefix(kf.Type, "StakePoolVerificationKeyPQ_")
	var h []byte
	if isVRF {
		h = bursa.PQVRFKeyHash(obj)
	} else {
		h = bursa.PQVerificationKeyHash(obj)
	}
	switch format {
	case "", "hex":
		return emitPQText(hex.EncodeToString(h), outFile)
	case "bech32":
		if !isPool {
			return errors.New("bech32 output is only defined for a pool cold key")
		}
		id, err := bursa.PQPoolIDBech32(h)
		if err != nil {
			return err
		}
		return emitPQText(id, outFile)
	default:
		return fmt.Errorf("invalid output format %q: expected hex or bech32", format)
	}
}

func pqCredentialHash(path string, want string) ([]byte, error) {
	kf, obj, err := pqVerificationKeyObject(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(kf.Type, want+"VerificationKeyPQ_") {
		return nil, fmt.Errorf(
			"%s has envelope type %q: expected a %s verification key",
			path, kf.Type, strings.ToLower(want),
		)
	}
	return bursa.PQVerificationKeyHash(obj), nil
}

// RunKeyPQAddress prints an address built from PQ verification key files:
// a base address from payment and stake, an enterprise address from payment
// alone, or, with reward set, the reward address of the stake key.
func RunKeyPQAddress(
	paymentVKeyFile, stakeVKeyFile, networkName string,
	reward bool,
	outFile string,
) error {
	var payment, stake []byte
	var err error
	if paymentVKeyFile != "" {
		if payment, err = pqCredentialHash(paymentVKeyFile, "Payment"); err != nil {
			return err
		}
	}
	if stakeVKeyFile != "" {
		if stake, err = pqCredentialHash(stakeVKeyFile, "Stake"); err != nil {
			return err
		}
	}
	var text string
	switch {
	case reward:
		if stake == nil || payment != nil {
			return errors.New("--reward needs --stake-vkey-file and no --payment-vkey-file")
		}
		addr, err := bursa.GetPQRewardAddress(stake, networkName)
		if err != nil {
			return err
		}
		text = addr.String()
	case payment == nil:
		return errors.New("--payment-vkey-file is required")
	case stake == nil:
		addr, err := bursa.GetPQEnterpriseAddress(payment, networkName)
		if err != nil {
			return err
		}
		text = addr.String()
	default:
		addr, err := bursa.GetPQAddress(payment, stake, networkName)
		if err != nil {
			return err
		}
		text = addr.String()
	}
	return emitPQText(text, outFile)
}

// RunTxSignPQ signs a transaction with experimental post-quantum signing key
// files and writes the signed transaction envelope.
func RunTxSignPQ(
	txFile string,
	signingKeyFiles []string,
	outFile, era string,
) error {
	txBytes, txType, err := readTxFile(txFile, era)
	if err != nil {
		return err
	}
	if len(signingKeyFiles) == 0 {
		return errors.New("at least one --signing-key-file is required")
	}
	signers := make([]*bursa.PQKey, 0, len(signingKeyFiles))
	for _, p := range signingKeyFiles {
		kf, err := readPQKeyFile(p)
		if err != nil {
			return err
		}
		key, err := bursa.ParsePQSigningKeyFile(kf)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		signers = append(signers, key)
	}
	signed, err := bursa.SignTransactionPQForEra(txBytes, txType, signers)
	if err != nil {
		return err
	}
	envType, _ := bursa.TxEnvelopeTypes(txType)
	out, err := bursa.WriteCborEnvelope(
		envType, "Signed transaction", signed, outFile,
	)
	if err != nil {
		return err
	}
	if outFile == "" {
		return printStdout(out)
	}
	return nil
}
