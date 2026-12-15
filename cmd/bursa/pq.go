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

const pqExperimental = `EXPERIMENTAL: post-quantum keys for a private Dingo devnet. The key file types,
seed derivation and object encodings are not a Cardano standard.`

func keyPQCommand() *cobra.Command {
	var mnemonicFile, password, role, vrfParamsSeed string
	var accountIndex, index uint32
	var signingKeyFile, verificationKeyFile string

	cmd := cobra.Command{
		Use:   "pq",
		Short: "Derive an experimental post-quantum key from a mnemonic",
		Long: `Derives a post-quantum key from a mnemonic and writes key files.

` + pqExperimental + `

Roles and schemes:
  payment, stake, drep, committee-hot   ML-DSA-44
  pool-cold                             FN-DSA-512
  committee-cold, genesis-delegate,
  genesis                               SLH-DSA-SHA2-128s
  kes                                   Sum6KES-FN-DSA-512
  vrf                                   LaV-128 (--vrf-params-seed needed
                                        for the verification key)

Each seed is a keyed BLAKE2b-512 hash of the root secret over the role,
account and index; there is no hierarchical derivation. Signing key files
hold the seed (the KES key holds its period and secret key data).

Examples:
  bursa key pq --role payment --mnemonic-file seed.txt --signing-key-file pay.skey --verification-key-file pay.vkey
  bursa key pq --role vrf --vrf-params-seed <64 hex> --signing-key-file vrf.skey --verification-key-file vrf.vkey`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPQ(
				"", mnemonicFile, password, role,
				accountIndex, index, vrfParamsSeed,
				signingKeyFile, verificationKeyFile,
			); err != nil {
				logging.GetLogger().Error(
					"failed to derive post-quantum key", "error", err,
				)
				os.Exit(1)
			}
		},
	}
	addSecretFlags(&cmd, &mnemonicFile, &password)
	cmd.Flags().StringVar(&role, "role", "", "Key role (see above)")
	_ = cmd.MarkFlagRequired("role")
	cmd.Flags().Uint32Var(&accountIndex, "account-index", 0, "Account index")
	cmd.Flags().Uint32Var(&index, "index", 0, "Key index")
	cmd.Flags().StringVar(
		&vrfParamsSeed, "vrf-params-seed", "",
		"Network LaV parameter seed, 32 bytes of hex (vrf role only)",
	)
	cmd.Flags().StringVar(
		&signingKeyFile, "signing-key-file", "", "Path to write the signing key",
	)
	cmd.Flags().StringVar(
		&verificationKeyFile, "verification-key-file", "",
		"Path to write the verification key",
	)
	return &cmd
}

func keyPQHashCommand() *cobra.Command {
	var vkeyFile, format, outFile string
	cmd := cobra.Command{
		Use:   "pq-hash",
		Short: "Hash an experimental post-quantum verification key",
		Long: `Prints the Blake2b-224 hash of a post-quantum verification key file: the
payment, stake, DRep, committee, genesis or pool credential. For a VRF key it
prints the Blake2b-256 VRF key hash used in pool registration. With
--format bech32 a pool cold key prints as a pool ID.

` + pqExperimental,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPQHash(vkeyFile, format, outFile); err != nil {
				logging.GetLogger().Error(
					"failed to hash post-quantum key", "error", err,
				)
				os.Exit(1)
			}
		},
	}
	cmd.Flags().StringVar(&vkeyFile, "vkey-file", "", "Verification key file")
	_ = cmd.MarkFlagRequired("vkey-file")
	cmd.Flags().StringVar(&format, "format", "hex", "Output format: hex or bech32")
	cmd.Flags().StringVar(&outFile, "out-file", "", "Output file (default: stdout)")
	return &cmd
}

func keyPQAddressCommand() *cobra.Command {
	var paymentVKey, stakeVKey, networkName, outFile string
	var reward bool
	cmd := cobra.Command{
		Use:   "pq-address",
		Short: "Build an address from experimental post-quantum keys",
		Long: `Builds a base address (payment and stake), an enterprise address (payment
only) or, with --reward, a reward address (stake only) from post-quantum
verification key files.

` + pqExperimental,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunKeyPQAddress(
				paymentVKey, stakeVKey, networkName, reward, outFile,
			); err != nil {
				logging.GetLogger().Error(
					"failed to build post-quantum address", "error", err,
				)
				os.Exit(1)
			}
		},
	}
	cmd.Flags().StringVar(&paymentVKey, "payment-vkey-file", "", "Payment verification key file")
	cmd.Flags().StringVar(&stakeVKey, "stake-vkey-file", "", "Stake verification key file")
	cmd.Flags().StringVar(&networkName, "network", "", "Network name")
	_ = cmd.MarkFlagRequired("network")
	cmd.Flags().BoolVar(&reward, "reward", false, "Build the reward address of the stake key")
	cmd.Flags().StringVar(&outFile, "out-file", "", "Output file (default: stdout)")
	return &cmd
}

func txSignPQCommand() *cobra.Command {
	var txFile, era, outFile string
	var signingKeyFiles []string
	cmd := &cobra.Command{
		Use:   "pq-sign",
		Short: "Sign a transaction with experimental post-quantum keys",
		Long: `Adds a vkey witness for each post-quantum signing key. The witness vkey and
signature are pqcrypto objects over the transaction id.

` + pqExperimental,
		Run: func(cmd *cobra.Command, args []string) {
			if err := cli.RunTxSignPQ(txFile, signingKeyFiles, outFile, era); err != nil {
				logging.GetLogger().Error(
					"failed to sign transaction", "error", err,
				)
				os.Exit(1)
			}
		},
	}
	cmd.Flags().StringVar(&txFile, "tx-file", "", "Path to the transaction (hex CBOR or JSON envelope)")
	cmd.Flags().StringArrayVar(&signingKeyFiles, "signing-key-file", nil, "Post-quantum signing key file (repeatable)")
	cmd.Flags().StringVar(&era, "era", "", "Transaction era; required when the input does not name its era")
	cmd.Flags().StringVar(&outFile, "out-file", "", "Output file (default: stdout)")
	_ = cmd.MarkFlagRequired("tx-file")
	_ = cmd.MarkFlagRequired("signing-key-file")
	return cmd
}
