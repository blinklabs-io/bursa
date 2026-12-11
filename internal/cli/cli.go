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
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/bip32"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/logging"
	networkutil "github.com/blinklabs-io/bursa/internal/network"
	"github.com/blinklabs-io/gouroboros/cbor"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/btcsuite/btcd/btcutil/bech32"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/sync/errgroup"
)

// It remains a default entrypoint for creation
func Run(cfg *config.Config, output string) error {
	return RunCreate(cfg, output)
}

func RunCreate(cfg *config.Config, output string) error {
	if output == "" {
		return errors.New(
			"wallet create writes the mnemonic and private keys: " +
				"an output directory is required",
		)
	}
	logger := logging.GetLogger()
	// Load mnemonic
	var err error
	mnemonic := cfg.Mnemonic
	if mnemonic == "" {
		mnemonic, err = bursa.GenerateMnemonic()
		if err != nil {
			return fmt.Errorf("failed to generate mnemonic: %w", err)
		}
	}
	w, err := bursa.NewWallet(mnemonic, bursa.WithNetwork(cfg.Network))
	if err != nil {
		return fmt.Errorf("failed to initialize wallet: %w", err)
	}
	if w == nil {
		return errors.New("wallet empty after init... this shouldn't happen")
	}

	logger.Info("Loaded mnemonic and generated address")

	keyFiles, err := bursa.ExtractKeyFiles(w)
	if err != nil {
		return fmt.Errorf("failed to extract key files: %w", err)
	}

	fileMap := make([]map[string]string, 0, 3+len(keyFiles))
	fileMap = append(fileMap,
		map[string]string{"seed.txt": w.Mnemonic},
		map[string]string{"payment.addr": w.PaymentAddress},
		map[string]string{"stake.addr": w.StakeAddress},
	)
	for key, value := range keyFiles {
		fileMap = append(fileMap, map[string]string{key: value})
	}
	return writeWalletDir(output, fileMap)
}

// writeWalletDir writes the wallet files into output, creating it if needed.
// It refuses an existing directory other users can write to, where they could
// replace the files after they are written.
func writeWalletDir(output string, fileMap []map[string]string) error {
	if err := os.MkdirAll(output, 0o700); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}
	info, err := os.Stat(output)
	if err != nil {
		return fmt.Errorf("failed to stat output directory: %w", err)
	}
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" &&
		mode&0o022 != 0 {
		return fmt.Errorf(
			"output directory %q has mode %04o; group/other write access is not permitted",
			output,
			mode,
		)
	}
	if err := writeWalletOutputs(output, fileMap); err != nil {
		return err
	}
	logging.GetLogger().Info("wrote output files", "directory", output)
	return nil
}

// secretStdin is where a secret file path of "-" is read from.
var secretStdin io.Reader = os.Stdin

// ReadSecretFile reads a secret from path, or from stdin when path is "-",
// without the trailing line break.
func ReadSecretFile(path string, stdin io.Reader) (string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// resolveMnemonic loads a mnemonic from various sources in order of precedence:
// 1. Direct mnemonic string
// 2. MNEMONIC environment variable
// 3. File specified by mnemonicFile (--mnemonic-file flag), "-" for stdin
// 4. Default file "seed.txt" in current directory
func resolveMnemonic(mnemonic, mnemonicFile string) (string, error) {
	// 1. Direct mnemonic string takes highest precedence
	if mnemonic != "" {
		return strings.TrimSpace(mnemonic), nil
	}

	// 2. Check MNEMONIC environment variable
	if envMnemonic := os.Getenv("MNEMONIC"); envMnemonic != "" {
		return strings.TrimSpace(envMnemonic), nil
	}

	// 3. Read from specified file or default to seed.txt
	filePath := mnemonicFile
	if filePath == "" {
		filePath = "seed.txt"
	}

	data, err := ReadSecretFile(filePath, secretStdin)
	if err != nil {
		if mnemonicFile != "" {
			// User explicitly specified a file that doesn't exist
			return "", fmt.Errorf(
				"failed to read mnemonic file %q: %w",
				mnemonicFile,
				err,
			)
		}
		// Default seed.txt not found and no other source available
		return "", errors.New(
			"no mnemonic provided: use --mnemonic-file, " +
				"set MNEMONIC env var, or create seed.txt",
		)
	}
	resolved := strings.TrimSpace(data)
	if resolved == "" {
		return "", fmt.Errorf("mnemonic file %q is empty", filePath)
	}
	return resolved, nil
}

func RunRestore(
	cfg *config.Config,
	mnemonic, mnemonicFile, password, output string,
) error {
	logger := logging.GetLogger()

	// Load mnemonic from various sources (in order of precedence)
	resolvedMnemonic, err := resolveMnemonic(mnemonic, mnemonicFile)
	if err != nil {
		return fmt.Errorf("failed to load mnemonic: %w", err)
	}

	w, err := bursa.NewWallet(
		resolvedMnemonic,
		bursa.WithNetwork(cfg.Network),
		bursa.WithPassword(password),
	)
	if err != nil {
		return fmt.Errorf("failed to restore wallet: %w", err)
	}
	if w == nil {
		return errors.New("wallet empty after restore... this shouldn't happen")
	}

	logger.Info("Restored wallet from mnemonic")

	// Key files hold private keys, so they only ever go to --output; the
	// diagnostic log carries addresses alone.
	if output == "" {
		logger.Info("PAYMENT_ADDRESS", "payment_address", w.PaymentAddress)
		logger.Info("STAKE_ADDRESS", "stake_address", w.StakeAddress)
		return nil
	}

	keyFiles, err := bursa.ExtractKeyFiles(w)
	if err != nil {
		return fmt.Errorf("failed to extract key files: %w", err)
	}
	fileMap := make([]map[string]string, 0, 2+len(keyFiles))
	fileMap = append(fileMap,
		map[string]string{"payment.addr": w.PaymentAddress},
		map[string]string{"stake.addr": w.StakeAddress},
	)
	for key, value := range keyFiles {
		fileMap = append(fileMap, map[string]string{key: value})
	}
	return writeWalletDir(output, fileMap)
}

func RunLoad(dir string, showSecrets bool) {
	logger := logging.GetLogger()
	if dir == "" {
		logger.Error("directory path cannot be empty")
		os.Exit(1)
	}
	keys, err := bursa.LoadWalletDir(dir, showSecrets)
	if err != nil {
		logger.Error("failed to load wallet keys", "dir", dir, "error", err)
		os.Exit(1)
	}
	bursa.PrintLoadedKeys(keys, showSecrets)
}

// stdoutDestination is the destination value that selects standard output.
const stdoutDestination = "-"

// keyDestination checks that a derivation command was told where its secret
// key material goes. It reports whether the secret is printed to standard
// output, which must be requested with "-"; leaving the signing key file empty
// is an error unless only a verification key file is requested.
func keyDestination(signingKeyFile, verificationKeyFile string) (bool, error) {
	switch {
	case signingKeyFile == stdoutDestination && verificationKeyFile != "":
		return false, errors.New(
			"signing key destination \"-\" cannot be combined with a verification key file",
		)
	case signingKeyFile == stdoutDestination:
		return true, nil
	case signingKeyFile == "" && verificationKeyFile == "":
		return false, errors.New(
			"no destination for secret key output: pass --signing-key-file " +
				"<path>, or --signing-key-file - to write to standard output",
		)
	}
	return false, nil
}

// RunKeyRoot derives and outputs the root extended private key from a mnemonic
func RunKeyRoot(mnemonic, mnemonicFile, password, signingKeyFile string) error {
	toStdout, err := keyDestination(signingKeyFile, "")
	if err != nil {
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

	// If signing key file is specified, write to file
	if !toStdout {
		// Create KeyFile for root signing key
		rootSKey, err := bursa.GetRootSKey(rootKey)
		if err != nil {
			return fmt.Errorf("failed to create root signing key file: %w", err)
		}

		if err := writeKeyFile(rootSKey, signingKeyFile); err != nil {
			return err
		}
	} else {
		// Output in bech32 format
		if err := printlnStdout(rootKey.String()); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyAccount derives and outputs an account extended private key
func RunKeyAccount(
	mnemonic, mnemonicFile, password, signingKeyFile string,
	accountIndex uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, "")
	if err != nil {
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

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	// If signing key file is specified, write to file
	if !toStdout {
		// Create KeyFile for account signing key
		accountSKey, err := bursa.GetAccountSKey(accountKey)
		if err != nil {
			return fmt.Errorf(
				"failed to create account signing key file: %w",
				err,
			)
		}

		if err := writeKeyFile(accountSKey, signingKeyFile); err != nil {
			return err
		}
	} else {
		// Output in bech32 format with acct_xsk prefix
		encoded, err := encodeAccountKey(accountKey)
		if err != nil {
			return fmt.Errorf("failed to encode account key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyPayment derives and outputs a payment extended private key
func RunKeyPayment(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	accountIndex, paymentIndex uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	paymentKey, err := bursa.GetPaymentKey(accountKey, paymentIndex)
	if err != nil {
		return fmt.Errorf("failed to derive payment key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			paymentSKey, err := bursa.GetPaymentSKey(paymentKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create payment signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(paymentSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			paymentVKey, err := bursa.GetPaymentVKey(paymentKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create payment verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(paymentVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with addr_xsk prefix
		encoded, err := encodePaymentKey(paymentKey)
		if err != nil {
			return fmt.Errorf("failed to encode payment key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyStake derives and outputs a stake extended private key
func RunKeyStake(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	accountIndex, stakeIndex uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	stakeKey, err := bursa.GetStakeKey(accountKey, stakeIndex)
	if err != nil {
		return fmt.Errorf("failed to derive stake key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			stakeSKey, err := bursa.GetStakeSKey(stakeKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create stake signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(stakeSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			stakeVKey, err := bursa.GetStakeVKey(stakeKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create stake verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(stakeVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with stake_xsk prefix
		encoded, err := encodeStakeKey(stakeKey)
		if err != nil {
			return fmt.Errorf("failed to encode stake key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyPolicy derives a policy key from a mnemonic and outputs it in bech32
func RunKeyPolicy(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	policyKey, err := bursa.GetPolicyKey(rootKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive policy key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			policySKey, err := bursa.GetPolicySKey(policyKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create policy signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(policySKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			policyVKey, err := bursa.GetPolicyVKey(policyKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create policy verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(policyVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with policy_xsk prefix
		encoded, err := encodePolicyKey(policyKey)
		if err != nil {
			return fmt.Errorf("failed to encode policy key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// encodeExtendedPrivateKey encodes an extended private key in bech32 format
// with the specified human-readable prefix (hrp).
func encodeExtendedPrivateKey(key []byte, hrp string) (string, error) {
	converted, err := bech32.ConvertBits(key, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert bits: %w", err)
	}
	encoded, err := bech32.Encode(hrp, converted)
	if err != nil {
		return "", fmt.Errorf("failed to bech32 encode: %w", err)
	}
	return encoded, nil
}

// encodeAccountKey encodes an account extended private key in bech32 format
func encodeAccountKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "acct_xsk")
}

// encodePaymentKey encodes a payment extended private key in bech32 format
func encodePaymentKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "addr_xsk")
}

// encodeStakeKey encodes a stake extended private key in bech32 format
func encodeStakeKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "stake_xsk")
}

// encodePolicyKey encodes a policy extended private key in bech32 format
func encodePolicyKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "policy_xsk")
}

// RunKeyPoolCold derives a pool cold key from a mnemonic and outputs in bech32
func RunKeyPoolCold(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	// CIP-1853: usecase is fixed to 0 as per specification
	poolColdKey, err := bursa.GetPoolColdKey(rootKey, 0, index)
	if err != nil {
		return fmt.Errorf("failed to derive pool cold key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			poolColdSKey, err := bursa.GetPoolColdSKey(poolColdKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create pool cold signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(poolColdSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			poolColdVKey, err := bursa.GetPoolColdVKey(poolColdKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create pool cold verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(poolColdVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with pool_xsk prefix
		encoded, err := encodePoolColdKey(poolColdKey)
		if err != nil {
			return fmt.Errorf("failed to encode pool cold key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyPoolOwner derives the plain Ed25519 form of a CIP-1852 stake key
// (k_L as the RFC 8032 seed). With "-" it prints the plain stake_sk bech32.
// sameDestination reports whether two output paths name the same file:
// equal once absolute with their directories' symlinks resolved, or the same
// existing file.
func sameDestination(a, b string) bool {
	if resolveDestination(a) == resolveDestination(b) {
		return true
	}

	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)

	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

func resolveDestination(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}

	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(dir, filepath.Base(abs))
	}

	return abs
}

func RunKeyPoolOwner(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	accountIndex, index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
		return err
	}
	// the verification key would overwrite the signing key
	if signingKeyFile != "" && verificationKeyFile != "" &&
		sameDestination(signingKeyFile, verificationKeyFile) {
		return errors.New(
			"signing and verification key files are the same file",
		)
	}

	resolvedMnemonic, err := resolveMnemonic(mnemonic, mnemonicFile)
	if err != nil {
		return err
	}

	rootKey, err := bursa.GetRootKeyFromMnemonic(resolvedMnemonic, password)
	if err != nil {
		return fmt.Errorf("failed to derive root key: %w", err)
	}

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	stakeKey, err := bursa.GetStakeKey(accountKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive stake key: %w", err)
	}

	skey, err := bursa.GetStakePlainSKey(stakeKey)
	if err != nil {
		return fmt.Errorf(
			"failed to create pool owner signing key file: %w",
			err,
		)
	}

	if toStdout {
		// KeyFile.String bech32-encodes the 32-byte seed with the CIP-5
		// stake_sk prefix; it falls back to cborHex only on malformed input.
		encoded := skey.String()
		if !strings.HasPrefix(encoded, "stake_sk1") {
			return errors.New("failed to encode pool owner key")
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
		return nil
	}

	if signingKeyFile != "" {
		if err := writeKeyFile(skey, signingKeyFile); err != nil {
			return err
		}
	}
	if verificationKeyFile != "" {
		vkey, err := bursa.GetStakePlainVKey(stakeKey)
		if err != nil {
			return fmt.Errorf(
				"failed to create pool owner verification key file: %w",
				err,
			)
		}
		if err := writeKeyFile(vkey, verificationKeyFile); err != nil {
			return err
		}
	}
	return nil
}

// RunKeyBLS generates a Dijkstra-era BLS signing key and registration material.
func RunKeyBLS(signingKeyFile, verificationKeyFile, outputFile string) error {
	if signingKeyFile == "" {
		return errors.New("BLS signing key file is required")
	}
	if err := validateDistinctPaths(signingKeyFile, verificationKeyFile, outputFile); err != nil {
		return err
	}
	key, err := bursa.NewBLSKey()
	if err != nil {
		return err
	}
	if signingKeyFile != "" {
		envelope, err := key.BLSKeyEnvelope()
		if err != nil {
			return err
		}
		if err := writeKeyFile(envelope, signingKeyFile); err != nil {
			return err
		}
	}
	if verificationKeyFile != "" {
		envelope, err := key.BLSVerificationKeyEnvelope()
		if err != nil {
			return err
		}
		if err := writeKeyFile(envelope, verificationKeyFile); err != nil {
			return err
		}
	}

	registration := struct {
		PublicKey       string `json:"publicKey"`
		PossessionProof string `json:"possessionProof"`
	}{
		PublicKey:       hex.EncodeToString(key.PublicKey),
		PossessionProof: hex.EncodeToString(key.PossessionProof),
	}
	data, err := json.MarshalIndent(registration, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal BLS registration material: %w", err)
	}
	data = append(data, '\n')
	if outputFile != "" {
		if err := bursa.WriteSecretKeyFile(outputFile, data); err != nil {
			return fmt.Errorf("write BLS registration material: %w", err)
		}
		return nil
	}
	if err := printStdout(string(data)); err != nil {
		return err
	}
	return nil
}

func validateDistinctPaths(paths ...string) error {
	type outputPath struct {
		input string
		path  string
		info  os.FileInfo
	}
	seen := make(map[string]outputPath, len(paths))
	for _, path := range paths {
		if path == "" {
			continue
		}
		resolved, err := canonicalOutputPath(path)
		if err != nil {
			return fmt.Errorf("resolve output path %q: %w", path, err)
		}
		info, err := os.Stat(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect output path %q: %w", path, err)
		}
		candidate := outputPath{input: path, path: resolved, info: info}
		for key, previous := range seen {
			if key == resolved ||
				(info != nil && previous.info != nil && os.SameFile(info, previous.info)) {
				return fmt.Errorf(
					"output paths %q and %q resolve to the same file",
					previous.input,
					path,
				)
			}
		}
		seen[resolved] = candidate
	}
	return nil
}

func canonicalOutputPath(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absPath = filepath.Clean(absPath)
	current := absPath
	suffix := make([]string, 0, 2)
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			resolved, err = filepath.Abs(resolved)
			if err != nil {
				return "", err
			}
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			resolved = strings.ToLower(resolved)
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}

// encodePoolColdKey encodes a pool cold extended private key in bech32 format
func encodePoolColdKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "pool_xsk")
}

// RunKeyCalidus derives a Calidus key and outputs it in bech32
func RunKeyCalidus(
	mnemonic, mnemonicFile, password,
	signingKeyFile, verificationKeyFile string,
	accountIndex, index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
		return err
	}

	resolvedMnemonic, err := resolveMnemonic(mnemonic, mnemonicFile)
	if err != nil {
		return err
	}

	rootKey, err := bursa.GetRootKeyFromMnemonic(
		resolvedMnemonic,
		password,
	)
	if err != nil {
		return fmt.Errorf("failed to derive root key: %w", err)
	}

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	calidusKey, err := bursa.GetCalidusKey(accountKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive Calidus key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			calidusSKey, err := bursa.GetCalidusSKey(calidusKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create Calidus signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(
				calidusSKey,
				signingKeyFile,
			); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			calidusVKey, err := bursa.GetCalidusVKey(calidusKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create Calidus verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(
				calidusVKey,
				verificationKeyFile,
			); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with calidus_xsk prefix
		encoded, err := encodeCalidusKey(calidusKey)
		if err != nil {
			return fmt.Errorf(
				"failed to encode Calidus key: %w",
				err,
			)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// encodeCalidusKey encodes a Calidus extended private key in bech32
func encodeCalidusKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "calidus_xsk")
}

// encodeDRepKey encodes a DRep extended private key in bech32 format
func encodeDRepKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "drep_xsk")
}

// encodeCommitteeColdKey encodes a committee cold extended private key
func encodeCommitteeColdKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "cc_cold_xsk")
}

// encodeCommitteeHotKey encodes a committee hot extended private key
func encodeCommitteeHotKey(key []byte) (string, error) {
	return encodeExtendedPrivateKey(key, "cc_hot_xsk")
}

// RunKeyDRep derives a DRep key from a mnemonic and outputs it in bech32
func RunKeyDRep(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	accountIndex, index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	// CIP-0105: DRep key derivation from account key
	drepKey, err := bursa.GetDRepKey(accountKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive DRep key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			drepSKey, err := bursa.GetDRepSKey(drepKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create DRep signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(drepSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			drepVKey, err := bursa.GetDRepVKey(drepKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create DRep verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(drepVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with drep_xsk prefix
		encoded, err := encodeDRepKey(drepKey)
		if err != nil {
			return fmt.Errorf("failed to encode DRep key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyCommitteeCold derives a committee cold key and outputs it in bech32
func RunKeyCommitteeCold(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	accountIndex, index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	// CIP-0105: Committee cold key derivation from account key (role 4)
	committeeColdKey, err := bursa.GetCommitteeColdKey(accountKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive committee cold key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			committeeColdSKey, err := bursa.GetCommitteeColdSKey(
				committeeColdKey,
			)
			if err != nil {
				return fmt.Errorf(
					"failed to create committee cold signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(committeeColdSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			committeeColdVKey, err := bursa.GetCommitteeColdVKey(
				committeeColdKey,
			)
			if err != nil {
				return fmt.Errorf(
					"failed to create committee cold verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(committeeColdVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with cc_cold_xsk prefix
		encoded, err := encodeCommitteeColdKey(committeeColdKey)
		if err != nil {
			return fmt.Errorf("failed to encode committee cold key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyCommitteeHot derives a committee hot key and outputs it in bech32
func RunKeyCommitteeHot(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	accountIndex, index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	accountKey, err := bursa.GetAccountKey(rootKey, accountIndex)
	if err != nil {
		return fmt.Errorf("failed to derive account key: %w", err)
	}

	// CIP-0105: Committee hot key derivation from account key (role 5)
	committeeHotKey, err := bursa.GetCommitteeHotKey(accountKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive committee hot key: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			committeeHotSKey, err := bursa.GetCommitteeHotSKey(committeeHotKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create committee hot signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(committeeHotSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			committeeHotVKey, err := bursa.GetCommitteeHotVKey(committeeHotKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create committee hot verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(committeeHotVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output in bech32 format with cc_hot_xsk prefix
		encoded, err := encodeCommitteeHotKey(committeeHotKey)
		if err != nil {
			return fmt.Errorf("failed to encode committee hot key: %w", err)
		}
		if err := printlnStdout(encoded); err != nil {
			return err
		}
	}

	return nil
}

// RunKeyVRF derives a VRF key pair from a mnemonic and outputs it
func RunKeyVRF(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	// Derive VRF seed from root key
	vrfSeed, err := bursa.GetVRFSeed(rootKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive VRF seed: %w", err)
	}

	// Generate VRF key pair
	vrfPubKey, vrfSecKey, err := bursa.GetVRFKeyPair(vrfSeed)
	if err != nil {
		return fmt.Errorf("failed to generate VRF key pair: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			vrfSKey, err := bursa.GetVRFSKey(vrfSecKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create VRF signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(vrfSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			vrfVKey, err := bursa.GetVRFVKey(vrfPubKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create VRF verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(vrfVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output VRF keys in bech32 format
		// VRF signing key: seed followed by public key, as cardano-cli
		// reads vrf_sk
		vrfSkEncoded, err := encodeVRFSigningKey(
			append(append([]byte(nil), vrfSecKey...), vrfPubKey...),
		)
		if err != nil {
			return fmt.Errorf("failed to encode VRF signing key: %w", err)
		}

		// VRF verification key (public key)
		vrfVkEncoded, err := encodeVRFVerificationKey(vrfPubKey)
		if err != nil {
			return fmt.Errorf("failed to encode VRF verification key: %w", err)
		}

		var out stdoutWriter
		out.printf("vrf_skey: %s\n", vrfSkEncoded)
		out.printf("vrf_vkey: %s\n", vrfVkEncoded)
		if err := out.result(); err != nil {
			return err
		}
	}

	return nil
}

// encodeVRFSigningKey encodes a VRF signing key in bech32 format
func encodeVRFSigningKey(key []byte) (string, error) {
	converted, err := bech32.ConvertBits(key, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert bits: %w", err)
	}
	encoded, err := bech32.Encode("vrf_sk", converted)
	if err != nil {
		return "", fmt.Errorf("failed to bech32 encode: %w", err)
	}
	return encoded, nil
}

// encodeVRFVerificationKey encodes a VRF verification key in bech32 format
func encodeVRFVerificationKey(key []byte) (string, error) {
	converted, err := bech32.ConvertBits(key, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert bits: %w", err)
	}
	encoded, err := bech32.Encode("vrf_vk", converted)
	if err != nil {
		return "", fmt.Errorf("failed to bech32 encode: %w", err)
	}
	return encoded, nil
}

// RunKeyKES derives a KES key pair from a mnemonic and outputs it
func RunKeyKES(
	mnemonic, mnemonicFile, password, signingKeyFile, verificationKeyFile string,
	index uint32,
) error {
	toStdout, err := keyDestination(signingKeyFile, verificationKeyFile)
	if err != nil {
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

	// Derive KES seed from root key
	kesSeed, err := bursa.GetKESSeed(rootKey, index)
	if err != nil {
		return fmt.Errorf("failed to derive KES seed: %w", err)
	}

	// Generate KES key pair
	kesSecKey, kesPubKey, err := bursa.GetKESKeyPair(kesSeed)
	if err != nil {
		return fmt.Errorf("failed to generate KES key pair: %w", err)
	}

	// If key files are specified, write to files
	if !toStdout {
		if signingKeyFile != "" {
			kesSKey, err := bursa.GetKESSKey(kesSecKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create KES signing key file: %w",
					err,
				)
			}
			if err := writeKeyFile(kesSKey, signingKeyFile); err != nil {
				return err
			}
		}

		if verificationKeyFile != "" {
			kesVKey, err := bursa.GetKESVKey(kesPubKey)
			if err != nil {
				return fmt.Errorf(
					"failed to create KES verification key file: %w",
					err,
				)
			}
			if err := writeKeyFile(kesVKey, verificationKeyFile); err != nil {
				return err
			}
		}
	} else {
		// Output KES keys in bech32 format
		// KES signing key (secret key)
		kesSkEncoded, err := encodeKESSigningKey(kesSecKey.Data)
		if err != nil {
			return fmt.Errorf("failed to encode KES signing key: %w", err)
		}

		// KES verification key (public key)
		kesVkEncoded, err := encodeKESVerificationKey(kesPubKey)
		if err != nil {
			return fmt.Errorf("failed to encode KES verification key: %w", err)
		}

		var out stdoutWriter
		out.printf("kes_skey: %s\n", kesSkEncoded)
		out.printf("kes_vkey: %s\n", kesVkEncoded)
		if err := out.result(); err != nil {
			return err
		}
	}

	return nil
}

// encodeKESSigningKey encodes a KES signing key in bech32 format
func encodeKESSigningKey(key []byte) (string, error) {
	converted, err := bech32.ConvertBits(key, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert bits: %w", err)
	}
	encoded, err := bech32.Encode("kes_sk", converted)
	if err != nil {
		return "", fmt.Errorf("failed to bech32 encode: %w", err)
	}
	return encoded, nil
}

// encodeKESVerificationKey encodes a KES verification key in bech32 format
func encodeKESVerificationKey(key []byte) (string, error) {
	converted, err := bech32.ConvertBits(key, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert bits: %w", err)
	}
	encoded, err := bech32.Encode("kes_vk", converted)
	if err != nil {
		return "", fmt.Errorf("failed to bech32 encode: %w", err)
	}
	return encoded, nil
}

// RunCertOpCert creates an operational certificate linking a KES key to a pool cold key
func RunCertOpCert(
	kesVkeyFile, coldSkeyFile, outputFile string,
	counter, kesPeriod uint64,
) error {
	// Read KES verification key
	kesVkeyData, err := os.ReadFile(kesVkeyFile)
	if err != nil {
		return fmt.Errorf("failed to read KES vkey file: %w", err)
	}

	// Parse KES vkey - expect 32 bytes hex or bech32
	kesVkey, err := parseKESVerificationKey(kesVkeyData)
	if err != nil {
		return fmt.Errorf("failed to parse KES vkey: %w", err)
	}

	// Read pool cold signing key
	coldSkeyData, err := bursa.ReadSecretKeyFile(coldSkeyFile)
	if err != nil {
		return fmt.Errorf("failed to read cold skey file: %w", err)
	}

	// Parse cold signing key - expect 32 or 64 bytes hex or bech32
	coldSkey, err := parseSigningKey(coldSkeyData)
	if err != nil {
		return fmt.Errorf("failed to parse cold skey: %w", err)
	}

	// Create operational certificate
	opCert, err := bursa.CreateOperationalCertificate(
		kesVkey,
		counter,
		kesPeriod,
		coldSkey,
	)
	if err != nil {
		return fmt.Errorf("failed to create operational certificate: %w", err)
	}

	// Output the certificate
	if outputFile != "" {
		// Encode certificate to CBOR
		cborHex, err := encodeOpCertCBOR(opCert)
		if err != nil {
			return err
		}
		// Write to file in JSON format (similar to cardano-cli)
		certJSON := fmt.Sprintf(`{
    "type": "NodeOperationalCertificate",
    "description": "Operational Certificate",
    "cborHex": "%s"
}`, cborHex)
		if err := writeOutputFile(outputFile, []byte(certJSON)); err != nil {
			return fmt.Errorf("failed to write certificate file: %w", err)
		}
		if err := printfStdout("Operational certificate written to %s\n", outputFile); err != nil {
			return err
		}
	} else {
		// Output to stdout
		var out stdoutWriter
		out.printf("KES vkey:    %x\n", opCert.KesVkey)
		out.printf("Counter:     %d\n", opCert.IssueNumber)
		out.printf("KES period:  %d\n", opCert.KesPeriod)
		out.printf("Signature:   %x\n", opCert.ColdSignature)
		if err := out.result(); err != nil {
			return err
		}
	}

	return nil
}

// PoolRelayFlags holds the relay specifications accepted by
// RunCertPoolRegistration. Relays are written in the order addresses,
// hosts, multi-hosts.
type PoolRelayFlags struct {
	// Addresses are "IPv4:port" or "[IPv6]:port" single host address relays.
	Addresses []string
	// Hosts are "name:port" or "name" single host name relays.
	Hosts []string
	// MultiHosts are host names for multi host name relays.
	MultiHosts []string
}

// stakeVkeyEnvelopeType is the text envelope type of a stake verification key.
const stakeVkeyEnvelopeType = "StakeVerificationKeyShelley_ed25519"

// resolvePoolOwners returns the stake key hashes of the pool owners. With no
// owner verification key files it defaults to the stake key of the reward
// account.
func resolvePoolOwners(
	ownerVkeyFiles []string,
	rewardAddr lcommon.Address,
) ([]lcommon.AddrKeyHash, error) {
	if len(ownerVkeyFiles) == 0 {
		if rewardAddr.Type() != lcommon.AddressTypeNoneKey {
			return nil, errors.New(
				"reward account is not a stake key address: " +
					"--owner-stake-vkey is required",
			)
		}
		return []lcommon.AddrKeyHash{rewardAddr.StakeKeyHash()}, nil
	}
	owners := make([]lcommon.AddrKeyHash, 0, len(ownerVkeyFiles))
	for _, file := range ownerVkeyFiles {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to read owner stake vkey file: %w",
				err,
			)
		}
		vkey, err := parseVerificationKeyOfType(data, stakeVkeyTypes...)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to parse owner stake vkey %s: %w",
				file,
				err,
			)
		}
		owners = append(owners, lcommon.Blake2b224Hash(vkey))
	}
	return owners, nil
}

// parsePoolRelays converts relay flag values to pool relays, in the order
// addresses, hosts, multi-hosts.
func parsePoolRelays(f PoolRelayFlags) ([]lcommon.PoolRelay, error) {
	relays := []lcommon.PoolRelay{}
	for _, v := range f.Addresses {
		host, portStr, err := net.SplitHostPort(v)
		if err != nil {
			return nil, fmt.Errorf(
				"invalid relay address %q (want IPv4:port or [IPv6]:port): %w",
				v,
				err,
			)
		}
		port, err := parseRelayPort(v, portStr)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, fmt.Errorf(
				"invalid relay address %q: %q is not an IP address",
				v,
				host,
			)
		}
		relay := lcommon.PoolRelay{
			Type: lcommon.PoolRelayTypeSingleHostAddress,
			Port: &port,
		}
		if v4 := ip.To4(); v4 != nil {
			relay.Ipv4 = &v4
		} else {
			v6 := ip.To16()
			relay.Ipv6 = &v6
		}
		relays = append(relays, relay)
	}
	for _, v := range f.Hosts {
		host, portStr, hasPort := strings.Cut(v, ":")
		if host == "" {
			return nil, fmt.Errorf("invalid relay host %q: empty name", v)
		}
		if len(host) > 128 {
			return nil, fmt.Errorf(
				"--relay-host must be at most 128 bytes, got %d",
				len(host),
			)
		}
		relay := lcommon.PoolRelay{
			Type:     lcommon.PoolRelayTypeSingleHostName,
			Hostname: &host,
		}
		if hasPort {
			port, err := parseRelayPort(v, portStr)
			if err != nil {
				return nil, err
			}
			relay.Port = &port
		}
		relays = append(relays, relay)
	}
	for _, v := range f.MultiHosts {
		if v == "" {
			return nil, errors.New("invalid relay multi-host: empty name")
		}
		if len(v) > 128 {
			return nil, fmt.Errorf(
				"--relay-multi-host must be at most 128 bytes, got %d",
				len(v),
			)
		}
		host := v
		relays = append(relays, lcommon.PoolRelay{
			Type:     lcommon.PoolRelayTypeMultiHostName,
			Hostname: &host,
		})
	}
	return relays, nil
}

func parseRelayPort(spec, portStr string) (uint32, error) {
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0, fmt.Errorf(
			"invalid relay port in %q: must be 0-65535",
			spec,
		)
	}
	return uint32(port), nil
}

// RunCertPoolRegistration creates a pool registration certificate
func RunCertPoolRegistration(
	coldVkeyFile, vrfVkeyFile, rewardAccount, outputFile string,
	pledge, cost uint64,
	marginFloat float64,
	metadataURL, metadataHash string,
	ownerVkeyFiles []string,
	relayFlags PoolRelayFlags,
) error {
	marginNum, marginDenom, err := floatToRational(marginFloat)
	if err != nil {
		return err
	}

	// Validate metadata URL and hash are provided together
	if (metadataURL != "") != (metadataHash != "") {
		return errors.New(
			"--metadata-url and --metadata-hash " +
				"must be provided together",
		)
	}
	if len(metadataURL) > 128 {
		return fmt.Errorf(
			"--metadata-url must be at most 128 bytes, got %d",
			len(metadataURL),
		)
	}

	// Read and parse cold verification key
	coldVkeyData, err := os.ReadFile(coldVkeyFile)
	if err != nil {
		return fmt.Errorf(
			"failed to read cold vkey file: %w",
			err,
		)
	}
	coldVkey, err := parseVerificationKeyOfType(
		coldVkeyData, poolColdVkeyTypes...,
	)
	if err != nil {
		return fmt.Errorf("failed to parse cold vkey: %w", err)
	}

	// Read and parse VRF verification key
	vrfVkeyData, err := os.ReadFile(vrfVkeyFile)
	if err != nil {
		return fmt.Errorf(
			"failed to read VRF vkey file: %w",
			err,
		)
	}
	vrfVkey, err := parseVRFVerificationKey(vrfVkeyData)
	if err != nil {
		return fmt.Errorf("failed to parse VRF vkey: %w", err)
	}

	// Compute pool key hash (Blake2b-224 of cold vkey)
	poolKeyHash := lcommon.Blake2b224Hash(coldVkey)

	// Compute VRF key hash (Blake2b-256 of VRF vkey)
	vrfKeyHash := lcommon.Blake2b256Hash(vrfVkey)

	// Parse reward account bech32 address
	rewardAddr, err := lcommon.NewAddress(rewardAccount)
	if err != nil {
		return fmt.Errorf(
			"failed to parse reward account address: %w",
			err,
		)
	}
	rewardAddrBytes, err := rewardAddr.Bytes()
	if err != nil {
		return fmt.Errorf(
			"failed to encode reward account address: %w",
			err,
		)
	}

	owners, err := resolvePoolOwners(ownerVkeyFiles, rewardAddr)
	if err != nil {
		return err
	}
	relays, err := parsePoolRelays(relayFlags)
	if err != nil {
		return err
	}

	// Build pool registration certificate
	cert := &bursa.PoolRegistrationCertificate{
		Operator:      poolKeyHash,
		VrfKeyHash:    vrfKeyHash,
		Pledge:        pledge,
		Cost:          cost,
		MarginNum:     marginNum,
		MarginDenom:   marginDenom,
		RewardAccount: rewardAddrBytes,
		PoolOwners:    owners,
		Relays:        relays,
	}

	// Set metadata if provided
	if metadataURL != "" {
		cert.MetadataURL = metadataURL
		hashBytes, err := hex.DecodeString(metadataHash)
		if err != nil {
			return fmt.Errorf(
				"failed to decode metadata hash: %w",
				err,
			)
		}
		if len(hashBytes) != 32 {
			return fmt.Errorf(
				"metadata hash must be exactly 32 bytes, "+
					"got %d",
				len(hashBytes),
			)
		}
		cert.MetadataHash = lcommon.PoolMetadataHash(hashBytes)
	}

	cborBytes, err := bursa.CreatePoolRegistrationCertificate(cert)
	if err != nil {
		return fmt.Errorf(
			"failed to create pool registration certificate: %w",
			err,
		)
	}

	cborHex := hex.EncodeToString(cborBytes)

	if outputFile != "" {
		certJSON := fmt.Sprintf(
			"{\n"+
				"    \"type\": \"CertificateShelley\",\n"+
				"    \"description\": "+
				"\"Stake Pool Registration Certificate\",\n"+
				"    \"cborHex\": \"%s\"\n"+
				"}",
			cborHex,
		)
		if err := writeOutputFile(
			outputFile,
			[]byte(certJSON),
		); err != nil {
			return fmt.Errorf(
				"failed to write certificate file: %w",
				err,
			)
		}
		if err := printfStdout(
			"Pool registration certificate written to %s\n",
			outputFile,
		); err != nil {
			return err
		}
	} else {
		var out stdoutWriter
		out.printf("Pool ID:     %s\n", poolKeyHash.String())
		out.printf("VRF hash:    %s\n", vrfKeyHash.String())
		out.printf("Pledge:      %d\n", pledge)
		out.printf("Cost:        %d\n", cost)
		out.printf("Margin:      %d/%d\n", marginNum, marginDenom)
		out.printf("CBOR hex:    %s\n", cborHex)
		if err := out.result(); err != nil {
			return err
		}
	}

	return nil
}

// RunCertPoolRetirement creates a pool retirement certificate
func RunCertPoolRetirement(
	coldVkeyFile, outputFile string,
	epoch uint64,
) error {
	// Read and parse cold verification key
	coldVkeyData, err := os.ReadFile(coldVkeyFile)
	if err != nil {
		return fmt.Errorf(
			"failed to read cold vkey file: %w",
			err,
		)
	}
	coldVkey, err := parseVerificationKeyOfType(
		coldVkeyData, poolColdVkeyTypes...,
	)
	if err != nil {
		return fmt.Errorf("failed to parse cold vkey: %w", err)
	}

	// Compute pool key hash (Blake2b-224 of cold vkey)
	poolKeyHash := lcommon.Blake2b224Hash(coldVkey)

	params := &bursa.PoolRetirementCertificateParams{
		PoolKeyHash: poolKeyHash,
		Epoch:       epoch,
	}

	cborBytes, err := bursa.CreatePoolRetirementCertificate(params)
	if err != nil {
		return fmt.Errorf(
			"failed to create pool retirement certificate: %w",
			err,
		)
	}

	cborHex := hex.EncodeToString(cborBytes)

	if outputFile != "" {
		certJSON := fmt.Sprintf(
			"{\n"+
				"    \"type\": \"CertificateShelley\",\n"+
				"    \"description\": "+
				"\"Stake Pool Retirement Certificate\",\n"+
				"    \"cborHex\": \"%s\"\n"+
				"}",
			cborHex,
		)
		if err := writeOutputFile(
			outputFile,
			[]byte(certJSON),
		); err != nil {
			return fmt.Errorf(
				"failed to write certificate file: %w",
				err,
			)
		}
		if err := printfStdout(
			"Pool retirement certificate written to %s\n",
			outputFile,
		); err != nil {
			return err
		}
	} else {
		var out stdoutWriter
		out.printf("Pool ID:  %s\n", poolKeyHash.String())
		out.printf("Epoch:    %d\n", epoch)
		out.printf("CBOR hex: %s\n", cborHex)
		if err := out.result(); err != nil {
			return err
		}
	}

	return nil
}

// parseVRFVerificationKey parses a VRF verification key from formats
func parseVRFVerificationKey(data []byte) ([]byte, error) {
	str := strings.TrimSpace(string(data))

	// Try JSON envelope first
	var env keyEnvelope
	if err := json.Unmarshal(data, &env); err == nil &&
		env.CborHex != "" {
		cborData, err := hex.DecodeString(env.CborHex)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to decode cborHex from envelope: %w",
				err,
			)
		}
		var keyBytes []byte
		if _, err := cbor.Decode(cborData, &keyBytes); err == nil {
			if len(keyBytes) == 32 {
				return keyBytes, nil
			}
			return nil, fmt.Errorf(
				"invalid VRF vkey length in envelope: "+
					"got %d, expected 32",
				len(keyBytes),
			)
		}
		if len(cborData) == 32 {
			return cborData, nil
		}
		return nil, errors.New(
			"invalid CBOR structure in VRF key envelope",
		)
	}

	// Try bech32
	if strings.HasPrefix(str, "vrf_vk") {
		_, decoded, err := bech32.Decode(str)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to decode bech32: %w",
				err,
			)
		}
		key, err := bech32.ConvertBits(decoded, 5, 8, false)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to convert bits: %w",
				err,
			)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf(
				"invalid bech32 VRF key length: "+
					"got %d bytes, expected 32",
				len(key),
			)
		}
		return key, nil
	}

	// Try hex
	key, err := hex.DecodeString(str)
	if err == nil && len(key) == 32 {
		return key, nil
	}

	return nil, errors.New(
		"invalid VRF verification key format " +
			"(expected JSON envelope, bech32, or 32-byte hex)",
	)
}

// floatToRational converts a floating-point margin to a rational
// number (numerator/denominator) with reasonable precision.
func floatToRational(f float64) (int64, int64, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1 {
		return 0, 0, errors.New(
			"pool margin must be a finite value between 0.0 and 1.0",
		)
	}

	// Use 10000 as denominator for pool margins
	// This gives 0.01% precision which is sufficient
	const denom = 10000
	num := int64(math.Round(f * denom))
	// Simplify if possible
	g := gcd(abs64(num), denom)
	return num / g, denom / g, nil
}

func gcd(a, b int64) int64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// keyEnvelope represents a JSON key file envelope
type keyEnvelope struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	CborHex     string `json:"cborHex"`
}

// parseVerificationKeyOfType is parseVerificationKey for a command that
// needs a key of one role. The input must be a text envelope carrying one of
// the accepted types, so a signing key, another role's key, or untyped hex or
// bech32 input is rejected.
func parseVerificationKeyOfType(
	data []byte,
	accepted ...string,
) ([]byte, error) {
	var env keyEnvelope
	if err := json.Unmarshal(data, &env); err != nil || env.CborHex == "" {
		return nil, fmt.Errorf(
			"verification key must be a key envelope of type %s",
			strings.Join(accepted, " or "),
		)
	}
	if !slices.Contains(accepted, env.Type) {
		return nil, fmt.Errorf(
			"key envelope has type %q: expected %s",
			env.Type,
			strings.Join(accepted, " or "),
		)
	}
	return parseVerificationKey(data)
}

// parseKESVerificationKey accepts a KES key envelope, or the bech32 and hex
// forms documented for --kes-vkey.
func parseKESVerificationKey(data []byte) ([]byte, error) {
	var env keyEnvelope
	if err := json.Unmarshal(data, &env); err == nil && env.CborHex != "" {
		return parseVerificationKeyOfType(data, kesVkeyTypes...)
	}
	return parseVerificationKey(data)
}

// Envelope types accepted for each verification key role, covering both the
// cardano-cli and the Shelley-suffixed names.
var (
	paymentVkeyTypes = []string{"PaymentVerificationKeyShelley_ed25519"}
	stakeVkeyTypes   = []string{stakeVkeyEnvelopeType}
	drepVkeyTypes    = []string{
		"DRepVerificationKey_ed25519",
		"DRepVerificationKeyShelley_ed25519",
	}
	committeeColdVkeyTypes = []string{
		"ConstitutionalCommitteeColdVerificationKey_ed25519",
		"CommitteeColdVerificationKeyShelley_ed25519",
	}
	committeeHotVkeyTypes = []string{
		"ConstitutionalCommitteeHotVerificationKey_ed25519",
		"CommitteeHotVerificationKeyShelley_ed25519",
	}
	poolColdVkeyTypes = []string{
		"StakePoolVerificationKey_ed25519",
		"StakePoolVerificationKeyShelley_ed25519",
	}
	kesVkeyTypes = []string{
		"KesVerificationKey_ed25519_kes_2^6",
		"KESVerificationKey_PraosV2",
	}
)

// parseVerificationKey parses a verification key from various formats
func parseVerificationKey(data []byte) ([]byte, error) {
	str := strings.TrimSpace(string(data))

	// Try JSON envelope first
	var env keyEnvelope
	if err := json.Unmarshal(data, &env); err == nil && env.CborHex != "" {
		cborData, err := hex.DecodeString(env.CborHex)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to decode cborHex from envelope: %w",
				err,
			)
		}
		// Decode CBOR to extract raw key bytes
		// cardano-cli uses simple CBOR byte string encoding
		var keyBytes []byte
		if _, err := cbor.Decode(cborData, &keyBytes); err == nil {
			if len(keyBytes) == 32 {
				return keyBytes, nil
			}
			return nil, fmt.Errorf(
				"invalid key length in envelope: got %d, expected 32",
				len(keyBytes),
			)
		}
		// Try array structure: [0, key_bytes] for some key types
		var decoded []any
		if _, err := cbor.Decode(cborData, &decoded); err == nil {
			if len(decoded) == 2 {
				if keyBytes, ok := decoded[1].([]byte); ok {
					if len(keyBytes) == 32 {
						return keyBytes, nil
					}
				}
			}
		}
		// If CBOR structure doesn't match, try using raw bytes
		if len(cborData) == 32 {
			return cborData, nil
		}
		return nil, errors.New(
			"invalid CBOR structure in key envelope",
		)
	}

	// Try bech32 - only accept KES verification keys for operational certificates
	if strings.HasPrefix(str, "kes_vk") {
		_, decoded, err := bech32.Decode(str)
		if err != nil {
			return nil, fmt.Errorf("failed to decode bech32: %w", err)
		}
		key, err := bech32.ConvertBits(decoded, 5, 8, false)
		if err != nil {
			return nil, fmt.Errorf("failed to convert bits: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf(
				"invalid bech32 key length: got %d bytes, expected 32",
				len(key),
			)
		}
		return key, nil
	}

	// Try hex
	key, err := hex.DecodeString(str)
	if err == nil && len(key) == 32 {
		return key, nil
	}

	return nil, errors.New(
		"invalid verification key format (expected JSON envelope, bech32, " +
			"or 32-byte hex)",
	)
}

// parseSigningKey parses a signing key from various formats
func parseSigningKey(data []byte) ([]byte, error) {
	str := strings.TrimSpace(string(data))

	// Try JSON envelope first
	var env keyEnvelope
	if err := json.Unmarshal(data, &env); err == nil && env.CborHex != "" {
		cborData, err := hex.DecodeString(env.CborHex)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to decode cborHex from envelope: %w",
				err,
			)
		}
		// Decode CBOR to extract raw key bytes
		// Extended signing keys are CBOR-encoded as raw bytes
		var keyBytes []byte
		if _, err := cbor.Decode(cborData, &keyBytes); err == nil {
			// Extended key: 64 bytes (32 seed + 32 chain code)
			// Non-extended key: 32 bytes
			if len(keyBytes) == 64 {
				return keyBytes[:32], nil
			}
			if len(keyBytes) == 32 {
				return keyBytes, nil
			}
			return nil, fmt.Errorf(
				"invalid key length in envelope: got %d, expected 32 or 64",
				len(keyBytes),
			)
		}
		// If direct CBOR decode fails, try using raw bytes
		if len(cborData) == 64 {
			return cborData[:32], nil
		}
		if len(cborData) == 32 {
			return cborData, nil
		}
		return nil, errors.New(
			"invalid CBOR structure in signing key envelope",
		)
	}

	// Try bech32
	if strings.HasPrefix(str, "pool_xsk") || strings.HasPrefix(str, "pool_sk") {
		_, decoded, err := bech32.Decode(str)
		if err != nil {
			return nil, fmt.Errorf("failed to decode bech32: %w", err)
		}
		key, err := bech32.ConvertBits(decoded, 5, 8, false)
		if err != nil {
			return nil, fmt.Errorf("failed to convert bits: %w", err)
		}
		// Validate and extract the 32-byte seed from extended keys
		if len(key) == 64 {
			return key[:32], nil
		}
		if len(key) == 32 {
			return key, nil
		}
		return nil, fmt.Errorf(
			"invalid bech32 key length: got %d bytes, expected 32 or 64",
			len(key),
		)
	}

	// Try hex
	key, err := hex.DecodeString(str)
	if err == nil && (len(key) == 32 || len(key) == 64) {
		if len(key) == 64 {
			return key[:32], nil
		}
		return key, nil
	}

	return nil, errors.New(
		"invalid signing key format (expected JSON envelope, bech32, " +
			"or 32/64-byte hex)",
	)
}

// encodeOpCertCBOR encodes an operational certificate to CBOR hex.
//
// The canonical NodeOperationalCertificate is a 2-element structure:
//
//	[[kes_vkey, counter, kes_period, signature], cold_vkey]
//
// i.e. the inner 4-tuple wrapped in an outer array whose second element is
// the pool cold verification key. This matches cardano-cli / node output and
// is what bursa's own decodeOpCert expects, so the emitted cert round-trips.
func encodeOpCertCBOR(
	opCert *bursa.OperationalCertificate,
) (string, error) {
	if len(opCert.ColdVkey) != 32 {
		return "", fmt.Errorf(
			"invalid operational certificate: cold_vkey expected 32 bytes, got %d",
			len(opCert.ColdVkey),
		)
	}
	// Inner cert: [kes_vkey, counter, kes_period, signature]
	innerCert := []any{
		opCert.KesVkey,
		opCert.IssueNumber,
		opCert.KesPeriod,
		opCert.ColdSignature,
	}
	// Outer envelope: [inner_cert, cold_vkey]
	certData := []any{
		innerCert,
		opCert.ColdVkey,
	}
	cborBytes, err := cbor.Encode(certData)
	if err != nil {
		return "", fmt.Errorf("failed to encode certificate to CBOR: %w", err)
	}
	return hex.EncodeToString(cborBytes), nil
}

func RunScriptCreate(
	required int,
	keyHashes []string,
	output, network string,
	all, useAny bool,
	timelockBefore, timelockAfter uint64,
) error {
	logger := logging.GetLogger()

	// Validate parameters
	if all && useAny {
		return errors.New("cannot specify both --all and --any")
	}
	if all && required > 0 {
		return errors.New("cannot specify --required with --all")
	}
	if useAny && required > 0 {
		return errors.New("cannot specify --required with --any")
	}
	if !all && !useAny && required == 0 {
		return errors.New("must specify --required, --all, or --any")
	}
	if len(keyHashes) == 0 {
		return errors.New("must provide at least one key hash")
	}
	if timelockBefore > 0 && timelockAfter > 0 &&
		timelockAfter >= timelockBefore {
		return errors.New(
			"--timelock-after must be less than --timelock-before",
		)
	}

	// Parse key hashes
	hashes := make([][]byte, len(keyHashes))
	for i, hashStr := range keyHashes {
		hash, err := hex.DecodeString(hashStr)
		if err != nil {
			return fmt.Errorf(
				"invalid key hash format %q: %w",
				hashStr,
				err,
			)
		}
		if len(hash) != 28 {
			return fmt.Errorf(
				"invalid key hash length for %q: expected 28 bytes, got %d",
				hashStr,
				len(hash),
			)
		}
		hashes[i] = hash
	}

	// Validate required count
	if required > len(hashes) {
		return fmt.Errorf(
			"required (%d) cannot exceed number of key hashes (%d)",
			required,
			len(hashes),
		)
	}

	// Create the script
	var script bursa.Script
	var err error
	if all {
		script, err = bursa.NewAllMultiSigScript(hashes...)
	} else if useAny {
		script, err = bursa.NewAnyMultiSigScript(hashes...)
	} else {
		script, err = bursa.NewMultiSigScript(required, hashes...)
	}
	if err != nil {
		return fmt.Errorf("failed to create script: %w", err)
	}

	// Apply timelock if specified
	switch {
	case timelockBefore > 0 && timelockAfter > 0:
		var afterScript, beforeScript *bursa.NativeScript
		afterScript, err = bursa.NewScriptAfter(timelockAfter)
		if err == nil {
			beforeScript, err = bursa.NewScriptBefore(timelockBefore)
		}
		if err == nil {
			script, err = bursa.NewScriptAll(afterScript, beforeScript, script)
		}
	case timelockBefore > 0:
		script, err = bursa.NewTimelockedScript(timelockBefore, true, script)
	case timelockAfter > 0:
		script, err = bursa.NewTimelockedScript(timelockAfter, false, script)
	}
	if err != nil {
		return fmt.Errorf("failed to create timelocked script: %w", err)
	}

	// Marshal script data
	scriptData, err := bursa.MarshalScript(script, network)
	if err != nil {
		return fmt.Errorf("failed to marshal script: %w", err)
	}

	// The output file holds only the script, in the cardano-cli simple-script
	// format; the address and hash are reported on stdout.
	if output != "" {
		file, err := os.Create(output)
		if err != nil {
			return fmt.Errorf(
				"failed to create output file %q: %w",
				output,
				err,
			)
		}
		defer func() {
			if err := file.Close(); err != nil {
				logger.Warn("failed to close output file", "error", err)
			}
		}()

		encoder := json.NewEncoder(file)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(scriptData.Script); err != nil {
			return fmt.Errorf("failed to write script to file: %w", err)
		}

		logger.Info("script written to file", "file", output)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(scriptData); err != nil {
		return fmt.Errorf("failed to encode script: %w", err)
	}

	return nil
}

// scriptRequiresSignatures reports whether script contains a signature leaf
// anywhere in its tree. It says nothing about whether those signatures are
// actually necessary for the script to validate (an "any" branch might make
// them optional, a timelock might already be satisfied) -- callers must only
// use it to choose a diagnostic message after the real evaluator has already
// decided a script does not validate, never to decide validity itself.
func scriptRequiresSignatures(script bursa.Script) bool {
	nativeScript, ok := script.(*bursa.NativeScript)
	if !ok {
		return false
	}
	switch s := nativeScript.Item().(type) {
	case *bursa.NativeScriptPubkey:
		return true
	case *bursa.NativeScriptAll:
		return anyScriptRequiresSignatures(convertScripts(s.Scripts))
	case *bursa.NativeScriptAny:
		return anyScriptRequiresSignatures(convertScripts(s.Scripts))
	case *bursa.NativeScriptNofK:
		return anyScriptRequiresSignatures(convertScripts(s.Scripts))
	case *bursa.NativeScriptInvalidBefore, *bursa.NativeScriptInvalidHereafter:
		return false
	}
	return false
}

// convertScripts converts []lcommon.NativeScript to []bursa.Script
func convertScripts(scripts []lcommon.NativeScript) []bursa.Script {
	result := make([]bursa.Script, len(scripts))
	for i := range scripts {
		// Take the address of each element rather than storing the value:
		// scriptRequiresSignatures type-asserts on *bursa.NativeScript, and a
		// value-typed NativeScript stored in the Script interface fails that
		// assertion even though it satisfies the interface, silently
		// reporting every nested script as not requiring signatures.
		result[i] = &scripts[i]
	}
	return result
}

// anyScriptRequiresSignatures checks if any script in the slice requires signatures
func anyScriptRequiresSignatures(scripts []bursa.Script) bool {
	return slices.ContainsFunc(scripts, scriptRequiresSignatures)
}

// RunScriptValidate validates a script against a set of vkey witnesses and the
// current slot. publicKeys and signatures are parallel arrays: publicKeys[i]
// is the hex-encoded Ed25519 verification key whose signature over message is
// signatures[i]. message (or messageHex) is the signed payload, e.g. a
// transaction body hash; it is required whenever the script needs signatures
// and structuralOnly is false.
func RunScriptValidate(
	scriptFile string,
	publicKeys []string,
	signatures []string,
	message string,
	messageHex string,
	slot uint64,
	structuralOnly bool,
	messageProvided bool,
) {
	logger := logging.GetLogger()

	// Read script file
	fileData, err := os.ReadFile(scriptFile)
	if err != nil {
		logger.Error(
			"failed to open script file",
			"file",
			scriptFile,
			"error",
			err,
		)
		os.Exit(1)
	}

	scriptData, err := bursa.ParseScriptFile(fileData)
	if err != nil {
		logger.Error("failed to parse script file", "error", err)
		os.Exit(1)
	}

	// Unmarshal script
	script, err := bursa.UnmarshalScript(scriptData)
	if err != nil {
		logger.Error("failed to unmarshal script", "error", err)
		os.Exit(1)
	}

	// Compute script hash
	hash, err := bursa.GetScriptHash(script)
	if err != nil {
		logger.Error("failed to compute script hash", "error", err)
		os.Exit(1)
	}
	hashHex := hex.EncodeToString(hash)

	// Resolve the signed payload from --message or --message-hex
	var messageBytes []byte
	switch {
	case message != "" && messageHex != "":
		logger.Error("only one of --message or --message-hex may be specified")
		os.Exit(1)
	case messageHex != "":
		messageBytes, err = hex.DecodeString(messageHex)
		if err != nil {
			logger.Error("invalid message-hex format", "error", err)
			os.Exit(1)
		}
	case message != "":
		messageBytes = []byte(message)
	}

	// Parse public keys and signatures into vkey witnesses (parallel arrays)
	if len(publicKeys) != len(signatures) {
		logger.Error(
			"public-keys and signatures must be provided in matching pairs",
			"publicKeys",
			len(publicKeys),
			"signatures",
			len(signatures),
		)
		os.Exit(1)
	}
	witnesses := make([]bursa.ScriptWitness, 0, len(signatures))
	for i, sigStr := range signatures {
		vkey, err := hex.DecodeString(publicKeys[i])
		if err != nil {
			logger.Error(
				"invalid public key format",
				"publicKey",
				publicKeys[i],
				"error",
				err,
			)
			os.Exit(1)
		}
		sig, err := hex.DecodeString(sigStr)
		if err != nil {
			logger.Error(
				"invalid signature format",
				"signature",
				sigStr,
				"error",
				err,
			)
			os.Exit(1)
		}
		if len(sig) == 0 {
			logger.Error("decoded signature is empty", "signature", sigStr)
			os.Exit(1)
		}
		witnesses = append(
			witnesses,
			bursa.ScriptWitness{Vkey: vkey, Signature: sig},
		)
	}

	// Check if signatures are required
	if !structuralOnly && len(witnesses) > 0 && len(messageBytes) == 0 &&
		!messageProvided {
		logger.Error(
			"--message or --message-hex is required to verify signatures",
		)
		os.Exit(1)
	}

	// Validate script. This is the real, slot- and witness-aware evaluator,
	// so it's the only thing allowed to decide satisfiability: a witness-free
	// conditional script (e.g. an "any" branch whose timelock already holds)
	// still validates true here even with no signatures supplied.
	valid := bursa.ValidateScript(
		script,
		messageBytes,
		witnesses,
		slot,
		!structuralOnly,
	)

	// A false result with no witnesses at all, for a script that actually
	// has a signature leaf somewhere, means signatures were required and
	// simply weren't provided -- surface that plainly instead of a bare
	// "valid": false, matching the pre-witness-based CLI contract. This
	// check runs only after ValidateScript has already decided false, so it
	// can never override a script that validated via a witness-free branch.
	if !valid && !structuralOnly && len(witnesses) == 0 &&
		scriptRequiresSignatures(script) {
		logger.Error(
			"signatures required for format validation of scripts with signature requirements (use --structural-only for basic structure checks)",
		)
		os.Exit(1)
	}

	// Output result
	result := map[string]any{
		"valid":          valid,
		"slot":           slot,
		"signatures":     len(witnesses),
		"scriptHash":     hashHex,
		"structuralOnly": structuralOnly,
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		logger.Error("failed to encode result", "error", err)
		os.Exit(1)
	}
}

// RunAddressBuild builds a Cardano address from verification keys
func RunAddressBuild(paymentKey, stakeKey, network, addrType string) error {
	networkId, ok := networkutil.AddressID(network)
	if !ok {
		return fmt.Errorf("invalid network: %s", network)
	}

	// Parse keys based on address type
	switch addrType {
	case "base":
		if paymentKey == "" || stakeKey == "" {
			return errors.New(
				"base addresses require both payment and stake keys",
			)
		}
		paymentHash, err := parseBech32VerificationKey(paymentKey, true)
		if err != nil {
			return fmt.Errorf("invalid payment key: %w", err)
		}
		stakeHash, err := parseBech32VerificationKey(stakeKey, false)
		if err != nil {
			return fmt.Errorf("invalid stake key: %w", err)
		}
		addr, err := lcommon.NewAddressFromParts(
			lcommon.AddressTypeKeyKey,
			networkId,
			paymentHash[:],
			stakeHash[:],
		)
		if err != nil {
			return fmt.Errorf("failed to create address: %w", err)
		}
		if err := printlnStdout(addr.String()); err != nil {
			return err
		}
		return nil

	case "enterprise":
		if paymentKey == "" {
			return errors.New("enterprise addresses require a payment key")
		}
		paymentHash, err := parseBech32VerificationKey(paymentKey, true)
		if err != nil {
			return fmt.Errorf("invalid payment key: %w", err)
		}
		addr, err := lcommon.NewAddressFromParts(
			lcommon.AddressTypeKeyNone,
			networkId,
			paymentHash[:],
			nil,
		)
		if err != nil {
			return fmt.Errorf("failed to create address: %w", err)
		}
		if err := printlnStdout(addr.String()); err != nil {
			return err
		}
		return nil

	case "reward":
		if stakeKey == "" {
			return errors.New("reward addresses require a stake key")
		}
		stakeHash, err := parseBech32VerificationKey(stakeKey, false)
		if err != nil {
			return fmt.Errorf("invalid stake key: %w", err)
		}
		addr, err := lcommon.NewAddressFromParts(
			lcommon.AddressTypeNoneKey,
			networkId,
			nil,
			stakeHash[:],
		)
		if err != nil {
			return fmt.Errorf("failed to create address: %w", err)
		}
		if err := printlnStdout(addr.String()); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("unsupported address type: %s", addrType)
	}
}

// RunAddressEnterprise generates an enterprise address from a payment key
func RunAddressEnterprise(paymentKey, paymentKeyFile, network string) error {
	networkId, ok := networkutil.AddressID(network)
	if !ok {
		return fmt.Errorf("invalid network: %s", network)
	}

	// Load payment key
	var paymentHash [28]byte
	var err error
	if paymentKey != "" {
		// Direct bech32 key
		paymentHash, err = parseBech32VerificationKey(paymentKey, true)
		if err != nil {
			return fmt.Errorf("invalid payment key: %w", err)
		}
	} else if paymentKeyFile != "" {
		// Key from file
		data, err := os.ReadFile(paymentKeyFile)
		if err != nil {
			return fmt.Errorf("failed to read payment key file: %w", err)
		}
		paymentKeyBytes, err := parseVerificationKeyOfType(
			data, paymentVkeyTypes...,
		)
		if err != nil {
			return fmt.Errorf("invalid payment key file: %w", err)
		}
		// Hash the verification key to get the credential, matching bech32 path
		pubKey := bip32.PublicKey(paymentKeyBytes)
		copy(paymentHash[:], pubKey.Hash())
	} else {
		return errors.New("payment key or payment key file must be specified")
	}

	// Generate enterprise address
	addr, err := lcommon.NewAddressFromParts(
		lcommon.AddressTypeKeyNone,
		networkId,
		paymentHash[:],
		nil,
	)
	if err != nil {
		return fmt.Errorf("failed to create enterprise address: %w", err)
	}

	if err := printlnStdout(addr.String()); err != nil {
		return err
	}
	return nil
}

// RunAddressInfo parses a Cardano address and displays its components
func RunAddressInfo(addressStr string) error {
	addr, err := lcommon.NewAddress(addressStr)
	if err != nil {
		return fmt.Errorf("invalid address: %w", err)
	}

	// Print address
	if err := printfStdout("Address: %s\n", addressStr); err != nil {
		return err
	}

	// Determine and print address type
	addrType := addr.Type()
	typeName, typeDesc := getAddressTypeInfo(addrType)
	if err := printfStdout("Type:    %s (%s)\n", typeName, typeDesc); err != nil {
		return err
	}

	// Print network (skip for Byron which handles it differently)
	if addrType != lcommon.AddressTypeByron {
		networkName := "mainnet"
		if addr.NetworkId() == lcommon.AddressNetworkTestnet {
			networkName = "testnet"
		}
		if err := printfStdout("Network: %s\n", networkName); err != nil {
			return err
		}
	}

	// Print credentials based on address type
	if err := printAddressCredentials(&addr, addrType); err != nil {
		return err
	}

	return nil
}

// printAddressCredentials prints the credentials for an address
func printAddressCredentials(addr *lcommon.Address, addrType uint8) error {
	// Handle Byron addresses separately
	if addrType == lcommon.AddressTypeByron {
		return printByronAddress(addr)
	}

	// Check if payment credential exists and is a script
	hasPayment := addrType != lcommon.AddressTypeNoneKey &&
		addrType != lcommon.AddressTypeNoneScript
	paymentIsScript := addrType == lcommon.AddressTypeScriptKey ||
		addrType == lcommon.AddressTypeScriptScript ||
		addrType == lcommon.AddressTypeScriptPointer ||
		addrType == lcommon.AddressTypeScriptNone

	// Check if stake credential exists and is a script
	hasStake := addrType == lcommon.AddressTypeKeyKey ||
		addrType == lcommon.AddressTypeScriptKey ||
		addrType == lcommon.AddressTypeKeyScript ||
		addrType == lcommon.AddressTypeScriptScript ||
		addrType == lcommon.AddressTypeNoneKey ||
		addrType == lcommon.AddressTypeNoneScript
	stakeIsScript := addrType == lcommon.AddressTypeKeyScript ||
		addrType == lcommon.AddressTypeScriptScript ||
		addrType == lcommon.AddressTypeNoneScript

	// Check for pointer addresses
	isPointer := addrType == lcommon.AddressTypeKeyPointer ||
		addrType == lcommon.AddressTypeScriptPointer

	// Print payment credential
	if hasPayment {
		paymentHash := addr.PaymentKeyHash()
		credType := "key hash"
		if paymentIsScript {
			credType = "script hash"
		}
		bech32Str, hexStr, err := formatPaymentCredential(
			paymentHash,
			paymentIsScript,
		)
		if err != nil {
			return fmt.Errorf("failed to format payment credential: %w", err)
		}
		var out stdoutWriter
		out.printf("\nPayment Credential (%s):\n", credType)
		out.printf("  Bech32: %s\n", bech32Str)
		out.printf("  Hex:    %s\n", hexStr)
		if err := out.result(); err != nil {
			return err
		}
	}

	// Print stake credential
	if hasStake && !isPointer {
		stakeHash := addr.StakeKeyHash()
		credType := "key hash"
		if stakeIsScript {
			credType = "script hash"
		}
		bech32Str, hexStr, err := formatStakeCredential(
			stakeHash,
			stakeIsScript,
		)
		if err != nil {
			return fmt.Errorf("failed to format stake credential: %w", err)
		}
		var out stdoutWriter
		out.printf("\nStake Credential (%s):\n", credType)
		out.printf("  Bech32: %s\n", bech32Str)
		out.printf("  Hex:    %s\n", hexStr)
		if err := out.result(); err != nil {
			return err
		}
	}

	// Print pointer for pointer addresses
	if isPointer {
		var out stdoutWriter
		out.printf("\nStake Pointer:\n")
		out.printf("  (pointer details not yet implemented)\n")
		if err := out.result(); err != nil {
			return err
		}
	}

	return nil
}

// printByronAddress prints Byron address details
func printByronAddress(addr *lcommon.Address) error {
	if err := printfStdout("\nByron Address Details:\n"); err != nil {
		return err
	}
	byronType := addr.ByronType()
	switch byronType {
	case lcommon.ByronAddressTypePubkey:
		if err := printfStdout("  Type: Public Key\n"); err != nil {
			return err
		}
	case lcommon.ByronAddressTypeScript:
		if err := printfStdout("  Type: Script\n"); err != nil {
			return err
		}
	case lcommon.ByronAddressTypeRedeem:
		if err := printfStdout("  Type: Redeem\n"); err != nil {
			return err
		}
	default:
		if err := printfStdout("  Type: Unknown (%d)\n", byronType); err != nil {
			return err
		}
	}
	return nil
}

// getAddressTypeInfo returns the name and description for an address type
func getAddressTypeInfo(addrType uint8) (name, description string) {
	switch addrType {
	case lcommon.AddressTypeKeyKey:
		return "Base", "payment key + stake key"
	case lcommon.AddressTypeScriptKey:
		return "Base", "payment script + stake key"
	case lcommon.AddressTypeKeyScript:
		return "Base", "payment key + stake script"
	case lcommon.AddressTypeScriptScript:
		return "Base", "payment script + stake script"
	case lcommon.AddressTypeKeyPointer:
		return "Pointer", "payment key + stake pointer"
	case lcommon.AddressTypeScriptPointer:
		return "Pointer", "payment script + stake pointer"
	case lcommon.AddressTypeKeyNone:
		return "Enterprise", "payment key only"
	case lcommon.AddressTypeScriptNone:
		return "Enterprise", "payment script only"
	case lcommon.AddressTypeByron:
		return "Byron", "legacy bootstrap"
	case lcommon.AddressTypeNoneKey:
		return "Reward", "stake key"
	case lcommon.AddressTypeNoneScript:
		return "Reward", "stake script"
	default:
		return "Unknown", fmt.Sprintf("type %d", addrType)
	}
}

// encodeCredentialBech32 encodes a credential hash in bech32 format
func encodeCredentialBech32(hash []byte, hrp string) (string, error) {
	converted, err := bech32.ConvertBits(hash, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("failed to convert bits: %w", err)
	}
	encoded, err := bech32.Encode(hrp, converted)
	if err != nil {
		return "", fmt.Errorf("failed to bech32 encode: %w", err)
	}
	return encoded, nil
}

// formatPaymentCredential formats a payment credential for display
func formatPaymentCredential(
	hash lcommon.Blake2b224,
	isScript bool,
) (bech32Str, hexStr string, err error) {
	hrp := "addr_vkh"
	if isScript {
		hrp = "script"
	}
	bech32Str, err = encodeCredentialBech32(hash[:], hrp)
	if err != nil {
		return "", "", err
	}
	hexStr = hex.EncodeToString(hash[:])
	return bech32Str, hexStr, nil
}

// formatStakeCredential formats a stake credential for display
func formatStakeCredential(
	hash lcommon.Blake2b224,
	isScript bool,
) (bech32Str, hexStr string, err error) {
	hrp := "stake_vkh"
	if isScript {
		hrp = "script"
	}
	bech32Str, err = encodeCredentialBech32(hash[:], hrp)
	if err != nil {
		return "", "", err
	}
	hexStr = hex.EncodeToString(hash[:])
	return bech32Str, hexStr, nil
}

func RunScriptAddress(scriptFile, network string) {
	logger := logging.GetLogger()

	// Read script file
	fileData, err := os.ReadFile(scriptFile)
	if err != nil {
		logger.Error(
			"failed to open script file",
			"file",
			scriptFile,
			"error",
			err,
		)
		os.Exit(1)
	}

	scriptData, err := bursa.ParseScriptFile(fileData)
	if err != nil {
		logger.Error("failed to parse script file", "error", err)
		os.Exit(1)
	}

	// Unmarshal script
	script, err := bursa.UnmarshalScript(scriptData)
	if err != nil {
		logger.Error("failed to unmarshal script", "error", err)
		os.Exit(1)
	}

	// Compute script hash
	hash, err := bursa.GetScriptHash(script)
	if err != nil {
		logger.Error("failed to compute script hash", "error", err)
		os.Exit(1)
	}
	hashHex := hex.EncodeToString(hash)

	// Generate address
	address, err := bursa.GetScriptAddress(script, network)
	if err != nil {
		logger.Error(
			"failed to generate script address",
			"network",
			network,
			"error",
			err,
		)
		os.Exit(1)
	}

	// Output result
	result := map[string]any{
		"address":    address,
		"network":    network,
		"scriptHash": hashHex,
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		logger.Error("failed to encode result", "error", err)
		os.Exit(1)
	}
}

// parseBech32VerificationKey parses a bech32-encoded verification key and returns its hash
func parseBech32VerificationKey(
	keyStr string,
	isPayment bool,
) ([28]byte, error) {
	var hash [28]byte

	// Decode bech32
	hrp, data, err := bech32.Decode(keyStr)
	if err != nil {
		return hash, fmt.Errorf("failed to decode bech32: %w", err)
	}

	// Verify HRP
	expectedHrp := "addr_vk"
	if !isPayment {
		expectedHrp = "stake_vk"
	}
	if hrp != expectedHrp {
		return hash, fmt.Errorf(
			"invalid key type, expected %s, got %s",
			expectedHrp,
			hrp,
		)
	}

	// Convert from 5-bit to 8-bit
	converted, err := bech32.ConvertBits(data, 5, 8, false)
	if err != nil {
		return hash, fmt.Errorf("failed to convert bits: %w", err)
	}

	// Verify length (32 bytes for ed25519 public key)
	if len(converted) != 32 {
		return hash, errors.New("invalid key length, expected 32 bytes")
	}

	// Create public key and hash it
	pubKey := bip32.PublicKey(converted)
	copy(hash[:], pubKey.Hash())

	return hash, nil
}

// RunHashMetadata generates a Blake2b-256 hash of the metadata file bytes.
// Cardano commits to the exact bytes hosted at the metadata URL; callers that
// want canonical JSON must write that canonical representation before calling
// this function.
func RunHashMetadata(filePath, metadataType string) error {
	logger := logging.GetLogger()

	// Read the metadata file
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read metadata file: %w", err)
	}

	// Validate it's valid JSON
	if !json.Valid(data) {
		return errors.New("invalid JSON in metadata file")
	}

	// Generate Blake2b-256 hash
	hash, err := blake2b.New256(nil)
	if err != nil {
		return fmt.Errorf("failed to create Blake2b hasher: %w", err)
	}

	_, err = hash.Write(data)
	if err != nil {
		return fmt.Errorf("failed to hash metadata: %w", err)
	}

	hashBytes := hash.Sum(nil)
	hashHex := hex.EncodeToString(hashBytes)

	// Output the hash
	logger.Info("Metadata hash generated",
		"file", filePath,
		"type", metadataType,
		"hash", hashHex)

	if err := printfStdout("%s\n", hashHex); err != nil {
		return err
	}

	return nil
}

// fetchURLContent fetches content from a URL with timeout and proper error handling
func fetchURLContent(url string) ([]byte, error) {
	const maxURLBody = 10 << 20 // 10MB limit

	client := &http.Client{
		Timeout: 30 * time.Second,
	}

	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch URL: %w", err)
	}
	if resp == nil {
		return nil, errors.New("received nil response from URL")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(
			"HTTP request failed with status: %s",
			resp.Status,
		)
	}

	// Limit the response body size to prevent OOM
	limitedReader := io.LimitReader(resp.Body, maxURLBody)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	// Check if the response was truncated due to size limit
	if int64(len(data)) == maxURLBody {
		// Try to read one more byte to confirm truncation
		extra := make([]byte, 1)
		n, _ := resp.Body.Read(extra)
		if n > 0 {
			return nil, fmt.Errorf(
				"response body too large (maximum allowed: %d bytes)",
				maxURLBody,
			)
		}
	}

	return data, nil
}

// RunHashAnchorData generates a Blake2b-256 hash of anchor data
func RunHashAnchorData(
	text, fileText, fileBinary, url, expectedHash, outFile string,
) error {
	logger := logging.GetLogger()

	var data []byte
	var source string

	// Determine input source and read data
	switch {
	case text != "":
		data = []byte(text)
		source = "text input"
	case fileText != "":
		var err error
		data, err = os.ReadFile(fileText)
		if err != nil {
			return fmt.Errorf("failed to read text file: %w", err)
		}
		source = "text file: " + fileText
	case fileBinary != "":
		var err error
		data, err = os.ReadFile(fileBinary)
		if err != nil {
			return fmt.Errorf("failed to read binary file: %w", err)
		}
		source = "binary file: " + fileBinary
	case url != "":
		var err error
		data, err = fetchURLContent(url)
		if err != nil {
			return fmt.Errorf("failed to fetch URL content: %w", err)
		}
		source = "URL: " + url
	default:
		return errors.New(
			"no input source specified (use --text, --file-text, --file-binary, or --url)",
		)
	}

	// Generate Blake2b-256 hash
	hash, err := blake2b.New256(nil)
	if err != nil {
		return fmt.Errorf("failed to create Blake2b hasher: %w", err)
	}

	_, err = hash.Write(data)
	if err != nil {
		return fmt.Errorf("failed to hash data: %w", err)
	}

	hashBytes := hash.Sum(nil)
	hashHex := hex.EncodeToString(hashBytes)

	// Verify expected hash if provided
	if expectedHash != "" {
		if !strings.EqualFold(hashHex, expectedHash) {
			return fmt.Errorf(
				"hash verification failed: expected %s, got %s",
				expectedHash,
				hashHex,
			)
		}
		logger.Info(
			"Hash verification successful",
			"expected",
			expectedHash,
			"actual",
			hashHex,
		)
	}

	// Output the hash
	if outFile != "" {
		err := writeOutputFile(outFile, []byte(hashHex+"\n"))
		if err != nil {
			return fmt.Errorf("failed to write hash to file: %w", err)
		}
		logger.Info("Anchor data hash written to file",
			"source", source,
			"file", outFile,
			"hash", hashHex)
	} else {
		logger.Info("Anchor data hash generated",
			"source", source,
			"hash", hashHex)
		if err := printfStdout("%s\n", hashHex); err != nil {
			return err
		}
	}

	return nil
}

// writeKeyFile writes a KeyFile to the specified path in JSON format
func writeKeyFile(kf bursa.KeyFile, path string) error {
	keyStr, err := bursa.GetKeyFile(kf)
	if err != nil {
		return fmt.Errorf("failed to format key file: %w", err)
	}

	if err := bursa.WriteSecretKeyFile(path, []byte(keyStr)); err != nil {
		return fmt.Errorf("failed to write key file %s: %w", path, err)
	}
	return nil
}

func writeWalletOutput(path string, data []byte) error {
	if strings.HasSuffix(path, ".skey") || filepath.Base(path) == "seed.txt" {
		return bursa.WriteSecretKeyFile(path, data)
	}
	return writeOutputFile(path, data)
}

type walletOutputFile struct {
	name string
	data []byte
}

type walletOutputWriter func(path string, data []byte) error

func writeWalletOutputs(output string, fileMap []map[string]string) error {
	return writeWalletOutputsWithWriter(output, fileMap, writeWalletOutput)
}

func writeWalletOutputsWithWriter(
	output string,
	fileMap []map[string]string,
	writer walletOutputWriter,
) error {
	files := make([]walletOutputFile, 0)
	for _, m := range fileMap {
		for name, value := range m {
			files = append(files, walletOutputFile{
				name: name,
				data: []byte(value),
			})
		}
	}
	slices.SortFunc(files, func(a, b walletOutputFile) int {
		return strings.Compare(a.name, b.name)
	})

	workerErrors := make([]error, len(files))
	var g errgroup.Group
	for i, file := range files {
		g.Go(func() error {
			err := writer(filepath.Join(output, file.name), file.data)
			if err != nil {
				workerErrors[i] = fmt.Errorf(
					"failed to write wallet output %s: %w",
					file.name,
					err,
				)
			}
			return err
		})
	}
	_ = g.Wait()

	return errors.Join(workerErrors...)
}

// RunKeyPoolID prints a stake pool's ID: the Blake2b-224 hash of its cold
// verification key. The key comes from coldVKeyFile or, when that is empty,
// is derived from the mnemonic at the given pool cold key index.
func RunKeyPoolID(
	mnemonic, mnemonicFile, password, coldVKeyFile, outputFormat, outFile string,
	index uint32,
) error {
	var format string
	switch outputFormat {
	case "", "bech32":
		format = "bech32"
	case "hex":
		format = "hex"
	default:
		return fmt.Errorf(
			"invalid output format %q: expected bech32 or hex",
			outputFormat,
		)
	}

	var vkey []byte
	if coldVKeyFile != "" {
		data, err := os.ReadFile(coldVKeyFile)
		if err != nil {
			return fmt.Errorf("failed to read cold verification key: %w", err)
		}
		// parseVerificationKey ignores the envelope type, so a signing key
		// or another role's vkey would hash to a plausible but wrong ID.
		var env keyEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			return fmt.Errorf(
				"cold verification key must be a key envelope: %w",
				err,
			)
		}
		switch env.Type {
		case "StakePoolVerificationKey_ed25519",
			"StakePoolVerificationKeyShelley_ed25519":
		default:
			return fmt.Errorf(
				"cold verification key has envelope type %q: expected "+
					"StakePoolVerificationKey_ed25519",
				env.Type,
			)
		}
		vkey, err = parseVerificationKey(data)
		if err != nil {
			return fmt.Errorf("failed to parse cold verification key: %w", err)
		}
	} else {
		resolvedMnemonic, err := resolveMnemonic(mnemonic, mnemonicFile)
		if err != nil {
			return err
		}
		rootKey, err := bursa.GetRootKeyFromMnemonic(resolvedMnemonic, password)
		if err != nil {
			return fmt.Errorf("failed to derive root key: %w", err)
		}
		poolColdKey, err := bursa.GetPoolColdKey(rootKey, 0, index)
		if err != nil {
			return fmt.Errorf("failed to derive pool cold key: %w", err)
		}
		kf, err := bursa.GetPoolColdVKey(poolColdKey)
		if err != nil {
			return fmt.Errorf(
				"failed to create pool cold verification key: %w",
				err,
			)
		}
		cborBytes, err := hex.DecodeString(kf.CborHex)
		if err != nil {
			return fmt.Errorf("failed to decode cold verification key: %w", err)
		}
		if _, err := cbor.Decode(cborBytes, &vkey); err != nil {
			return fmt.Errorf("failed to decode cold verification key: %w", err)
		}
	}

	keyHash, err := hashVerificationKey(vkey)
	if err != nil {
		return err
	}

	poolID := hex.EncodeToString(keyHash)
	if format == "bech32" {
		words, err := bech32.ConvertBits(keyHash, 8, 5, true)
		if err != nil {
			return fmt.Errorf("failed to convert pool ID bits: %w", err)
		}
		poolID, err = bech32.Encode("pool", words)
		if err != nil {
			return fmt.Errorf("failed to encode pool ID: %w", err)
		}
	}

	if outFile == "" {
		if _, err := fmt.Println(poolID); err != nil {
			return fmt.Errorf("failed to write pool ID: %w", err)
		}
		return nil
	}
	if err := writePoolIDFile(outFile, poolID); err != nil {
		return fmt.Errorf("failed to write pool ID file: %w", err)
	}
	return nil
}

// writePoolIDFile writes the ID with mode 0600. The open mode applies only
// when the file is created, so an existing file is chmodded as well.
func writePoolIDFile(path, poolID string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString(poolID + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
