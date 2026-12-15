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

package main

import (
	"os"

	"github.com/blinklabs-io/bursa/internal/cli"
	"github.com/blinklabs-io/bursa/internal/logging"
	"github.com/spf13/cobra"
)

func keyCommand() *cobra.Command {
	keyCommand := cobra.Command{
		Use:   "key",
		Short: "Key derivation commands",
		Long: `Commands for deriving individual keys from a mnemonic.

Keys are derived following Cardano CIP standards and output in bech32 format
suitable for use with cardano-cli and other tools.

Derivation paths by key type:
  CIP-1852: root, account, payment, stake, pool-owner (m/1852'/1815'/...)
  CIP-1853: pool-cold (m/1853'/1815'/...)
  CIP-1855: policy (m/1855'/1815'/...)
  CIP-0105: drep, committee-cold, committee-hot (m/1852'/1815'/account'/role/...)
  CIP-88/151: calidus (m/1852'/1815'/account'/0/index, SPO authentication)
  Dijkstra: bls (random BLS12-381 MinSig key for Leios and Peras registration)

Examples:
  bursa key root --mnemonic-file seed.txt --signing-key-file -
  bursa key account --mnemonic-file seed.txt --index 0 --signing-key-file -
  bursa key payment --mnemonic-file seed.txt --signing-key-file -
  bursa key stake --mnemonic-file seed.txt --signing-key-file -
  bursa key pool-cold --mnemonic-file seed.txt --signing-key-file -
  bursa key pool-id --cold-vkey pool-cold.vkey
  bursa key pool-owner --mnemonic-file seed.txt --signing-key-file owner.skey
  bursa key policy --mnemonic-file seed.txt --signing-key-file -
  bursa key calidus --mnemonic-file seed.txt --signing-key-file -
  bursa key drep --mnemonic-file seed.txt --signing-key-file -
  bursa key committee-cold --mnemonic-file seed.txt --signing-key-file -
  bursa key committee-hot --mnemonic-file seed.txt --signing-key-file -
  bursa key bls --signing-key-file bls.skey --output-file bls.json`,
	}

	keyCommand.AddCommand(
		keyRootCommand(),
		keyAccountCommand(),
		keyPaymentCommand(),
		keyStakeCommand(),
		keyPolicyCommand(),
		keyPoolColdCommand(),
		keyPoolIDCommand(),
		keyPoolOwnerCommand(),
		keyCalidusCommand(),
		keyVRFCommand(),
		keyKESCommand(),
		keyDRepCommand(),
		keyCommitteeColdCommand(),
		keyCommitteeHotCommand(),
		keyBLSCommand(),
		keyPQCommand(),
		keyPQHashCommand(),
		keyPQAddressCommand(),
		keyEncryptCommand(),
		keyDecryptCommand(),
	)
	return &keyCommand
}

func keyBLSCommand() *cobra.Command {
	var signingKeyFile string
	var verificationKeyFile string
	var outputFile string

	cmd := cobra.Command{
		Use:   "bls",
		Short: "Generate a Dijkstra BLS key and possession proof",
		Long: `Generates a cryptographically random BLS12-381 MinSig key for
Dijkstra-era Leios and Peras stake-pool registration. The signing key is never printed;
specify --signing-key-file to persist it in cardano-cli envelope format.
The registration material contains the 96-byte public key and 48-byte proof
of possession as lowercase hexadecimal strings.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cli.RunKeyBLS(
				signingKeyFile,
				verificationKeyFile,
				outputFile,
			)
		},
	}
	cmd.Flags().
		StringVar(&signingKeyFile, "signing-key-file", "", "Path to write the BLS signing key")
	_ = cmd.MarkFlagRequired("signing-key-file")
	cmd.Flags().
		StringVar(&verificationKeyFile, "verification-key-file", "", "Path to write the BLS verification key")
	cmd.Flags().
		StringVar(&outputFile, "output-file", "", "Path to write public key and proof JSON (default: stdout)")
	return &cmd
}

func keyRootCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var signingKeyFile string

	cmd := cobra.Command{
		Use:   "root",
		Short: "Derive root key from mnemonic",
		Long: `Derives the root extended private key from a BIP-39 mnemonic.

The root key is the master key from which all other keys are derived.
Output is in bech32 format (root_xsk prefix) on standard output when --signing-key-file is "-". A path writes a
cardano-cli key file instead; one of the two is required.

The mnemonic can be provided via:
  1. MNEMONIC environment variable
  2. --mnemonic-file flag ("-" reads standard input)
  3. Default file "seed.txt"

Examples:
  bursa key root --mnemonic-file seed.txt --signing-key-file -
  bursa key root --mnemonic-file seed.txt --signing-key-file root.skey
  bursa key root --signing-key-file root.skey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyRoot(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
			); err != nil {
				logging.GetLogger().
					Error("failed to derive root key", "error", err)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)

	return &cmd
}

func keyAccountCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var index uint32
	var signingKeyFile string

	cmd := cobra.Command{
		Use:   "account",
		Short: "Derive account key from mnemonic",
		Long: `Derives an account extended private key from a BIP-39 mnemonic.

The account key follows CIP-1852 path: m/1852'/1815'/account'
Output is in bech32 format (acct_xsk prefix) on standard output when --signing-key-file is "-". A path writes a
cardano-cli key file instead; one of the two is required.

Examples:
  bursa key account --mnemonic-file seed.txt --signing-key-file -
  bursa key account --mnemonic-file seed.txt --index 1 --signing-key-file -
  bursa key account --signing-key-file account.skey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyAccount(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive account key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(&index, "index", 0, "Account index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)

	return &cmd
}

func keyPaymentCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var paymentIndex uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "payment",
		Short: "Derive payment key from mnemonic",
		Long: `Derives a payment extended private key from a BIP-39 mnemonic.

The payment key follows CIP-1852 path: m/1852'/1815'/account'/0/index
Output is in bech32 format (addr_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key payment --mnemonic-file seed.txt --signing-key-file -
  bursa key payment --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key payment --signing-key-file payment.skey --verification-key-file payment.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPayment(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				paymentIndex,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive payment key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().
		Uint32Var(&paymentIndex, "index", 0, "Payment key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyStakeCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var stakeIndex uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "stake",
		Short: "Derive stake key from mnemonic",
		Long: `Derives a stake extended private key from a BIP-39 mnemonic.

The stake key follows CIP-1852 path: m/1852'/1815'/account'/2/index
Output is in bech32 format (stake_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key stake --mnemonic-file seed.txt --signing-key-file -
  bursa key stake --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key stake --signing-key-file stake.skey --verification-key-file stake.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyStake(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				stakeIndex,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive stake key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().
		Uint32Var(&stakeIndex, "index", 0, "Stake key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyPolicyCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "policy",
		Short: "Derive forging policy key from mnemonic",
		Long: `Derives a forging policy extended private key from a BIP-39 mnemonic.

The policy key follows CIP-1855 path: m/1855'/1815'/policy_ix'
These keys are used for native asset minting/burning policies.
Output is in bech32 format (policy_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key policy --mnemonic-file seed.txt --signing-key-file -
  bursa key policy --mnemonic-file seed.txt --index 0 --signing-key-file -
  bursa key policy --signing-key-file policy.skey --verification-key-file policy.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPolicy(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive policy key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(&index, "index", 0, "Policy key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyPoolColdCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "pool-cold",
		Short: "Derive stake pool cold key from mnemonic",
		Long: `Derives a stake pool cold extended private key from a BIP-39 mnemonic.

The pool cold key follows CIP-1853 path: m/1853'/1815'/0'/index'
These keys are used as the long-term identity keys for stake pool operators.
Output is in bech32 format (pool_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key pool-cold --mnemonic-file seed.txt --signing-key-file -
  bursa key pool-cold --mnemonic-file seed.txt --index 0 --signing-key-file -
  bursa key pool-cold --signing-key-file pool-cold.skey --verification-key-file pool-cold.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPoolCold(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive pool cold key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().
		Uint32Var(&index, "index", 0, "Pool cold key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyPoolIDCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var index uint32
	var coldVKeyFile string
	var outputFormat string
	var outFile string

	cmd := cobra.Command{
		Use:   "pool-id",
		Short: "Print a stake pool ID from its cold key",
		Long: `Prints a stake pool's ID, the Blake2b-224 hash of its cold verification key.

The key is read from --cold-vkey, a cardano-cli verification key file such as
the one written by "bursa key pool-cold". Without --cold-vkey the pool cold key
is derived from the mnemonic first, at CIP-1853 index --index.

Output is bech32 (pool1...) by default; --output-format hex prints 56 hex
digits. Both forms are accepted by --pool-id elsewhere in bursa.

Examples:
  bursa key pool-id --cold-vkey pool-cold.vkey
  bursa key pool-id --cold-vkey pool-cold.vkey --output-format hex
  bursa key pool-id --mnemonic-file seed.txt
  bursa key pool-id --cold-vkey pool-cold.vkey --out-file pool.id`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cli.RunKeyPoolID(
				"",
				mnemonicFile,
				password,
				coldVKeyFile,
				outputFormat,
				outFile,
				index,
			)
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&index,
		"index",
		0,
		"Pool cold key index when deriving from a mnemonic (default: 0)",
	)
	cmd.Flags().StringVar(
		&coldVKeyFile,
		"cold-vkey",
		"",
		"Pool cold verification key file",
	)
	cmd.Flags().StringVar(
		&outputFormat,
		"output-format",
		"bech32",
		"Output format: bech32 or hex",
	)
	cmd.Flags().StringVar(
		&outFile,
		"out-file",
		"",
		"Write the pool ID to this file instead of standard output",
	)
	cmd.MarkFlagsMutuallyExclusive("cold-vkey", "mnemonic-file")
	cmd.MarkFlagsMutuallyExclusive("cold-vkey", "password-file")

	return &cmd
}

func keyPoolOwnerCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "pool-owner",
		Short: "Derive plain Ed25519 pool owner (stake) key from mnemonic",
		Long: `Derives the plain Ed25519 form of the stake key from a BIP-39 mnemonic.

This is the plain form of the stake key, for hardware that holds plain Ed25519
keys (for example the SE050). Its public key differs from the one written by
"bursa key stake" for the same path.

The key follows the CIP-1852 stake path m/1852'/1815'/account'/2/index. The
derived key's first 32 bytes (k_L) are used as the RFC 8032 seed. Paths write
StakeSigningKeyShelley_ed25519 and StakeVerificationKeyShelley_ed25519
cardano-cli key files. With --signing-key-file "-" the plain 32-byte signing
key is printed as bech32 with the stake_sk prefix. A signing key destination
is required unless only --verification-key-file is given.

Examples:
  bursa key pool-owner --mnemonic-file seed.txt --signing-key-file -
  bursa key pool-owner --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key pool-owner --signing-key-file owner.skey --verification-key-file owner.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPoolOwner(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive pool owner key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().
		Uint32Var(&index, "index", 0, "Stake key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyCalidusCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "calidus",
		Short: "Derive Calidus key from mnemonic (CIP-88/CIP-151)",
		Long: `Derives a Calidus extended private key from a BIP-39 mnemonic.

The Calidus key is the SPO on-chain authentication hot key defined by
CIP-88/CIP-151. It uses the same derivation path as the payment key:
m/1852'/1815'/account'/0/index

The key is functionally identical to the payment key but uses different
bech32 prefixes (calidus_xsk/calidus_xvk) and different cardano-cli
text envelope types for SPO identity purposes.

Output is in bech32 format (calidus_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key calidus --mnemonic-file seed.txt --signing-key-file -
  bursa key calidus --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key calidus --signing-key-file calidus.skey --verification-key-file calidus.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyCalidus(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive Calidus key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().
		Uint32Var(&index, "index", 0, "Calidus key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyVRFCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "vrf",
		Short: "Derive VRF key pair from mnemonic",
		Long: `Derives a VRF (Verifiable Random Function) key pair from a BIP-39 mnemonic.

VRF keys are used by stake pool operators for leader election in the Praos
consensus protocol. The seed is derived deterministically from the mnemonic,
allowing for key recovery.

Output includes both signing key (vrf_sk) and verification key (vrf_vk)
in bech32 format on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key vrf --mnemonic-file seed.txt --signing-key-file -
  bursa key vrf --mnemonic-file seed.txt --index 0 --signing-key-file -
  bursa key vrf --signing-key-file vrf.skey --verification-key-file vrf.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyVRF(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive VRF key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(&index, "index", 0, "VRF key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyKESCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "kes",
		Short: "Derive KES key pair from mnemonic",
		Long: `Derives a KES (Key Evolving Signature) key pair from a BIP-39 mnemonic.

KES keys are used by stake pool operators for block signing in the Praos
consensus protocol. KES provides forward-secure signatures where compromising
the current key does not compromise past signatures.

This implementation uses Cardano's depth 6, providing 64 time periods.
The seed is derived deterministically from the mnemonic, allowing for key recovery.

Output includes both signing key (kes_sk, 608 bytes) and verification key
(kes_vk, 32 bytes) in bech32 format on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key kes --mnemonic-file seed.txt --signing-key-file -
  bursa key kes --mnemonic-file seed.txt --index 0 --signing-key-file -
  bursa key kes --signing-key-file kes.skey --verification-key-file kes.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyKES(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive KES key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(&index, "index", 0, "KES key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyDRepCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "drep",
		Short: "Derive DRep key from mnemonic",
		Long: `Derives a DRep (Delegated Representative) extended private key from a mnemonic.

The DRep key follows CIP-0105 path: m/1852'/1815'/account'/3/index
These keys are used for governance participation as a Delegated Representative.
Output is in bech32 format (drep_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key drep --mnemonic-file seed.txt --signing-key-file -
  bursa key drep --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key drep --signing-key-file drep.skey --verification-key-file drep.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyDRep(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive DRep key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().Uint32Var(&index, "index", 0, "DRep key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyCommitteeColdCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "committee-cold",
		Short: "Derive committee cold key from mnemonic",
		Long: `Derives a Constitutional Committee cold extended private key from a mnemonic.

The committee cold key follows CIP-0105 path: m/1852'/1815'/account'/4/index
These keys are used for Constitutional Committee membership (long-term identity).
Output is in bech32 format (cc_cold_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key committee-cold --mnemonic-file seed.txt --signing-key-file -
  bursa key committee-cold --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key committee-cold --signing-key-file committee-cold.skey --verification-key-file committee-cold.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyCommitteeCold(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive committee cold key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().
		Uint32Var(&index, "index", 0, "Committee cold key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}

func keyCommitteeHotCommand() *cobra.Command {
	var mnemonicFile string
	var password string
	var accountIndex uint32
	var index uint32
	var signingKeyFile string
	var verificationKeyFile string

	cmd := cobra.Command{
		Use:   "committee-hot",
		Short: "Derive committee hot key from mnemonic",
		Long: `Derives a Constitutional Committee hot extended private key from a mnemonic.

The committee hot key follows CIP-0105 path: m/1852'/1815'/account'/5/index
These keys are used for Constitutional Committee voting (operational key).
Output is in bech32 format (cc_hot_xsk prefix) on standard output when --signing-key-file is "-". Paths write cardano-cli
key files instead; a signing key destination is required unless only
--verification-key-file is given.

Examples:
  bursa key committee-hot --mnemonic-file seed.txt --signing-key-file -
  bursa key committee-hot --mnemonic-file seed.txt --account-index 0 --index 0 --signing-key-file -
  bursa key committee-hot --signing-key-file committee-hot.skey --verification-key-file committee-hot.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyCommitteeHot(
				"",
				mnemonicFile,
				password,
				signingKeyFile,
				verificationKeyFile,
				accountIndex,
				index,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive committee hot key",
					"error",
					err,
				)
				os.Exit(1)
			}
		},
	}

	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().Uint32Var(
		&accountIndex,
		"account-index",
		0,
		"Account index (default: 0)",
	)
	cmd.Flags().
		Uint32Var(&index, "index", 0, "Committee hot key index (default: 0)")
	cmd.Flags().StringVar(
		&signingKeyFile,
		"signing-key-file",
		"",
		`Destination for the signing key: a path for cardano-cli compatible JSON, or "-" for standard output`,
	)
	cmd.Flags().StringVar(
		&verificationKeyFile,
		"verification-key-file",
		"",
		"Path to write verification key in cardano-cli compatible JSON format",
	)

	return &cmd
}
