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
	var mnemonicFile, password, role, vrfParamsSeed, kesScheme string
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
				accountIndex, index, vrfParamsSeed, kesScheme,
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
		&kesScheme, "kes-scheme", "",
		"KES scheme (kes role only): sum6-fn-dsa-512 (default), "+
			"hashed-compact-sum6-fn-dsa-512, sum6-ml-dsa-44 or "+
			"hashed-compact-sum6-ml-dsa-44",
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

func pqRun(what string, f func() error) func(*cobra.Command, []string) {
	return func(cmd *cobra.Command, args []string) {
		if err := f(); err != nil {
			logging.GetLogger().Error("failed to "+what, "error", err)
			os.Exit(1)
		}
	}
}

func certPQOpCertCommand() *cobra.Command {
	var kesVkey, coldSkey, out string
	var counter, period uint64
	cmd := &cobra.Command{
		Use:   "pq-op-cert",
		Short: "Create an experimental post-quantum operational certificate",
		Long: "Signs a KES verification key with a post-quantum pool cold key.\n\n" +
			pqExperimental,
		Run: pqRun("create operational certificate", func() error {
			return cli.RunCertPQOpCert(kesVkey, coldSkey, out, counter, period)
		}),
	}
	cmd.Flags().StringVar(&kesVkey, "kes-vkey-file", "", "KES verification key file")
	cmd.Flags().StringVar(&coldSkey, "cold-skey-file", "", "Pool cold signing key file")
	cmd.Flags().StringVar(&out, "out-file", "", "Output file")
	cmd.Flags().Uint64Var(&counter, "counter", 0, "Certificate issue number")
	cmd.Flags().Uint64Var(&period, "kes-period", 0, "KES period the key starts at")
	for _, f := range []string{"kes-vkey-file", "cold-skey-file", "out-file"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}

func certPQStakeRegistrationCommand() *cobra.Command {
	var vkey, out string
	var deposit uint64
	cmd := &cobra.Command{
		Use:   "pq-stake-registration",
		Short: "Create a stake registration certificate for a post-quantum stake key",
		Long:  "The certificate carries the key deposit (Conway reg_cert).\n\n" + pqExperimental,
		Run: pqRun("create stake registration certificate", func() error {
			return cli.RunCertPQStakeRegistration(vkey, out, deposit)
		}),
	}
	cmd.Flags().StringVar(&vkey, "stake-vkey-file", "", "Stake verification key file")
	cmd.Flags().Uint64Var(&deposit, "deposit", 2_000_000, "Key deposit in lovelace")
	cmd.Flags().StringVar(&out, "out-file", "", "Output file")
	_ = cmd.MarkFlagRequired("stake-vkey-file")
	_ = cmd.MarkFlagRequired("out-file")
	return cmd
}

func certPQStakeDelegationCommand() *cobra.Command {
	var vkey, poolID, out string
	cmd := &cobra.Command{
		Use:   "pq-stake-delegation",
		Short: "Create a stake delegation certificate for a post-quantum stake key",
		Long:  pqExperimental,
		Run: pqRun("create stake delegation certificate", func() error {
			return cli.RunCertPQStakeDelegation(vkey, poolID, out)
		}),
	}
	cmd.Flags().StringVar(&vkey, "stake-vkey-file", "", "Stake verification key file")
	cmd.Flags().StringVar(&poolID, "pool-id", "", "Pool ID (bech32 or hex)")
	cmd.Flags().StringVar(&out, "out-file", "", "Output file")
	for _, f := range []string{"stake-vkey-file", "pool-id", "out-file"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}

func certPQPoolRegistrationCommand() *cobra.Command {
	var cold, vrf, reward, out string
	var pledge, cost uint64
	var margin float64
	var owners []string
	var relays cli.PoolRelayFlags
	cmd := &cobra.Command{
		Use:   "pq-pool-registration",
		Short: "Create a pool registration certificate for a post-quantum pool",
		Long: "The pool key hash is the hash of the cold key object, the VRF key\n" +
			"hash that of the LaV key object. Without --owner-stake-vkey-file the\n" +
			"stake key of --reward-account is the owner.\n\n" + pqExperimental,
		Run: pqRun("create pool registration certificate", func() error {
			return cli.RunCertPQPoolRegistration(
				cold, vrf, reward, out, pledge, cost, margin, owners, relays,
			)
		}),
	}
	f := cmd.Flags()
	f.StringVar(&cold, "cold-vkey-file", "", "Pool cold verification key file")
	f.StringVar(&vrf, "vrf-vkey-file", "", "VRF verification key file")
	f.StringVar(&reward, "reward-account", "", "Reward account (bech32 stake address)")
	f.Uint64Var(&pledge, "pledge", 0, "Pledge in lovelace")
	f.Uint64Var(&cost, "cost", 340_000_000, "Fixed cost per epoch in lovelace")
	f.Float64Var(&margin, "margin", 0, "Pool margin, 0.0 to 1.0")
	f.StringArrayVar(&owners, "owner-stake-vkey-file", nil, "Owner stake verification key file (repeatable)")
	f.StringArrayVar(&relays.Addresses, "relay-address", nil, "Relay IPv4:port or [IPv6]:port (repeatable)")
	f.StringArrayVar(&relays.Hosts, "relay-host", nil, "Relay host name with optional port (repeatable)")
	f.StringArrayVar(&relays.MultiHosts, "relay-multi-host", nil, "Relay multi host name (repeatable)")
	f.StringVar(&out, "out-file", "", "Output file")
	for _, n := range []string{"cold-vkey-file", "vrf-vkey-file", "reward-account", "out-file"} {
		_ = cmd.MarkFlagRequired(n)
	}
	return cmd
}
