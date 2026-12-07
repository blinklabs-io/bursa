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
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	typePayment = "PaymentVerificationKeyShelley_ed25519"
	typeStake   = "StakeVerificationKeyShelley_ed25519"
	typeDRep    = "DRepVerificationKey_ed25519"
	typeCCCold  = "ConstitutionalCommitteeColdVerificationKey_ed25519"
	typeCCHot   = "ConstitutionalCommitteeHotVerificationKey_ed25519"
	typePool    = "StakePoolVerificationKey_ed25519"
	typeKES     = "KesVerificationKey_ed25519_kes_2^6"
	typeStakeSK = "StakeSigningKeyShelley_ed25519"
)

func TestVerificationKeyEnvelopeTypes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	vkey := func(name, envType, cborHex string) string {
		return createTestVkeyFile(t, dir, name, envType, "test", cborHex)
	}
	stake := vkey("stake.vkey", typeStake, testStakeVKeyCborHex)
	payment := vkey("payment.vkey", typePayment, testStakeVKeyCborHex)
	drep := vkey("drep.vkey", typeDRep, testDRepVKeyCborHex)
	ccCold := vkey("cc-cold.vkey", typeCCCold, testColdVKeyCborHex)
	ccHot := vkey("cc-hot.vkey", typeCCHot, testHotVKeyCborHex)
	pool := vkey("pool.vkey", typePool, testColdVKeyCborHex)
	kes := vkey("kes.vkey", typeKES, "5820"+hex.EncodeToString(testKESVkey))
	vrf := vkey("vrf.vkey", "VrfVerificationKey_PraosVRF", testVRFVKeyCborHex)
	// A signing key whose CBOR is 32 bytes parses as a verification key.
	stakeSK := vkey("stake.skey", typeStakeSK, testStakeVKeyCborHex)
	coldSkey := vkey(
		"cold.skey", "StakePoolSigningKey_ed25519",
		"5820"+hex.EncodeToString(testColdSkeySeed),
	)
	out := func(name string) string { return filepath.Join(dir, name) }
	poolID := "00000000000000000000000000000000000000000000000000000000"

	tests := []struct {
		name string
		run  func() error
		// got is the envelope type the command is given and must name.
		got string
	}{
		{"stake registration", func() error {
			return RunCertStakeRegistration(payment, out("a"), nil)
		}, typePayment},
		{"stake registration signing key", func() error {
			return RunCertStakeRegistration(stakeSK, out("a"), nil)
		}, typeStakeSK},
		{"stake deregistration", func() error {
			return RunCertStakeDeregistration(drep, out("a"), nil)
		}, typeDRep},
		{"stake delegation", func() error {
			return RunCertStakeDelegation(pool, poolID, out("a"))
		}, typePool},
		{"vote delegation", func() error {
			return RunCertVoteDelegation(
				drep, "", "", out("a"), true, false,
			)
		}, typeDRep},
		{"drep registration", func() error {
			return RunCertDRepRegistration(stake, out("a"), 1, "", "")
		}, typeStake},
		{"drep deregistration", func() error {
			return RunCertDRepDeregistration(ccCold, out("a"), 1)
		}, typeCCCold},
		{"committee hot auth cold key", func() error {
			return RunCertCommitteeHotAuth(drep, ccHot, out("a"))
		}, typeDRep},
		{"committee hot auth hot key", func() error {
			return RunCertCommitteeHotAuth(ccCold, drep, out("a"))
		}, typeDRep},
		{"committee cold resign", func() error {
			return RunCertCommitteeColdResign(drep, out("a"), "", "")
		}, typeDRep},
		{"pool registration cold key", func() error {
			return RunCertPoolRegistration(
				payment, vrf, goldenStakeAddr, out("a"),
				1, 1, 0.03, "", "", nil, PoolRelayFlags{},
			)
		}, typePayment},
		{"pool retirement", func() error {
			return RunCertPoolRetirement(payment, out("a"), 1)
		}, typePayment},
		{"opcert kes key", func() error {
			return RunCertOpCert(payment, coldSkey, out("a"), 1, 1)
		}, typePayment},
		{"address enterprise", func() error {
			return RunAddressEnterprise("", stake, "mainnet")
		}, typeStake},
		{"pool owner", func() error {
			return RunCertPoolRegistration(
				pool, vrf, goldenStakeAddr, out("a"),
				1, 1, 0.03, "", "", []string{payment}, PoolRelayFlags{},
			)
		}, typePayment},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.run()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.got)
		})
	}

	// The matching role, in either of its known envelope type names, is
	// still accepted.
	accepted := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{"stake", func(t *testing.T) error {
			return RunCertStakeRegistration(stake, out("ok1"), nil)
		}},
		{"drep", func(t *testing.T) error {
			return RunCertDRepRegistration(drep, out("ok2"), 1, "", "")
		}},
		{"drep shelley name", func(t *testing.T) error {
			f := createTestVkeyFile(t, dir, "drep2.vkey",
				"DRepVerificationKeyShelley_ed25519", "test",
				testDRepVKeyCborHex)
			return RunCertDRepRegistration(f, out("ok3"), 1, "", "")
		}},
		{"committee", func(t *testing.T) error {
			return RunCertCommitteeHotAuth(ccCold, ccHot, out("ok4"))
		}},
		{"pool shelley name", func(t *testing.T) error {
			f := createTestVkeyFile(t, dir, "pool2.vkey",
				"StakePoolVerificationKeyShelley_ed25519", "test",
				testColdVKeyCborHex)
			return RunCertPoolRetirement(f, out("ok5"), 1)
		}},
		{"opcert", func(t *testing.T) error {
			return RunCertOpCert(kes, coldSkey, out("ok6"), 1, 1)
		}},
		{"address enterprise", func(t *testing.T) error {
			return RunAddressEnterprise("", payment, "mainnet")
		}},
	}
	for _, tt := range accepted {
		t.Run("accepts "+tt.name, func(t *testing.T) {
			require.NoError(t, tt.run(t))
		})
	}
}

// TestVerificationKeyRequiresEnvelope covers input with no envelope type.
// Only the KES key documents bech32 and hex input; every other role must be
// a key envelope, so a kes_vk bech32 string or bare hex cannot stand in for
// it.
func TestVerificationKeyRequiresEnvelope(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	words, err := bech32.ConvertBits(testKESVkey, 8, 5, true)
	require.NoError(t, err)
	kesBech32, err := bech32.Encode("kes_vk", words)
	require.NoError(t, err)
	bareHex := write("bare.vkey", testStakeVKeyCborHex[4:])
	kesB32 := write("kes-bech32.vkey", kesBech32)
	coldSkey := createTestVkeyFile(
		t, dir, "cold.skey", "StakePoolSigningKey_ed25519", "t",
		"5820"+hex.EncodeToString(testColdSkeySeed),
	)
	out := func(name string) string { return filepath.Join(dir, name) }

	for _, in := range []struct{ name, path string }{
		{"bare hex", bareHex},
		{"kes bech32", kesB32},
	} {
		rejected := map[string]func() error{
			"stake registration": func() error {
				return RunCertStakeRegistration(in.path, out("r"), nil)
			},
			"drep registration": func() error {
				return RunCertDRepRegistration(in.path, out("r"), 1, "", "")
			},
			"committee cold resign": func() error {
				return RunCertCommitteeColdResign(in.path, out("r"), "", "")
			},
			"pool retirement": func() error {
				return RunCertPoolRetirement(in.path, out("r"), 1)
			},
			"address enterprise": func() error {
				return RunAddressEnterprise("", in.path, "mainnet")
			},
		}
		for name, run := range rejected {
			t.Run(in.name+" "+name, func(t *testing.T) {
				t.Parallel()
				err := run()
				require.Error(t, err)
				assert.Contains(t, err.Error(), "key envelope")
			})
		}
	}

	for _, in := range []struct{ name, path string }{
		{"bare hex", write("kes.hex", hex.EncodeToString(testKESVkey))},
		{"kes bech32", kesB32},
	} {
		t.Run("opcert accepts "+in.name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, RunCertOpCert(
				in.path, coldSkey, out("oc-"+in.name), 1, 1,
			))
		})
	}
}

// existingModeFile returns the path of a pre-existing 0644 file.
func existingModeFile(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	require.NoError(t, os.Chmod(path, 0o644))
	return path
}

func requireMode0600(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotEqual(t, "old", string(got), "file was not rewritten")
}

func TestOutputFilesEndWithMode0600(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stake := createTestVkeyFile(
		t, dir, "stake.vkey", typeStake, "t", testStakeVKeyCborHex,
	)
	pool := createTestVkeyFile(
		t, dir, "pool.vkey", typePool, "t", testColdVKeyCborHex,
	)
	vrf := createTestVkeyFile(
		t, dir, "vrf.vkey", "VrfVerificationKey_PraosVRF", "t",
		testVRFVKeyCborHex,
	)
	kes := createTestVkeyFile(
		t, dir, "kes.vkey", typeKES, "t",
		"5820"+hex.EncodeToString(testKESVkey),
	)
	coldSkey := createTestVkeyFile(
		t, dir, "cold.skey", "StakePoolSigningKey_ed25519", "t",
		"5820"+hex.EncodeToString(testColdSkeySeed),
	)

	tests := []struct {
		name string
		run  func(out string) error
	}{
		{"opcert", func(out string) error {
			return RunCertOpCert(kes, coldSkey, out, 1, 1)
		}},
		{"pool registration", func(out string) error {
			return RunCertPoolRegistration(
				pool, vrf, goldenStakeAddr, out,
				1, 1, 0.03, "", "", nil, PoolRelayFlags{},
			)
		}},
		{"pool retirement", func(out string) error {
			return RunCertPoolRetirement(pool, out, 1)
		}},
		{"anchor data hash", func(out string) error {
			return RunHashAnchorData("data", "", "", "", "", out)
		}},
		{"certificate envelope", func(out string) error {
			return RunCertStakeRegistration(stake, out, nil)
		}},
		{"wallet output", func(out string) error {
			return writeWalletOutput(out, []byte("new"))
		}},
		{"query json output", func(out string) error {
			return writeJSONOutput(map[string]string{"a": "b"}, out)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := existingModeFile(t, t.TempDir(), "out.json")
			if tt.name == "wallet output" {
				path = existingModeFile(t, t.TempDir(), "out.vkey")
			}
			require.NoError(t, tt.run(path))
			requireMode0600(t, path)
		})
	}
}

// breakStdout replaces os.Stdout with a read-only file, so every write to it
// fails, and returns the restore function.
func breakStdout(t *testing.T) func() {
	t.Helper()
	readOnly, err := os.Open(os.DevNull)
	require.NoError(t, err)
	old := os.Stdout
	os.Stdout = readOnly
	return func() {
		os.Stdout = old
		_ = readOnly.Close()
	}
}

func TestStdoutWriteErrorsAreReturned(t *testing.T) {
	// Not t.Parallel: swaps the process-global os.Stdout.
	dir := t.TempDir()
	stake := createTestVkeyFile(
		t, dir, "stake.vkey", typeStake, "t", testStakeVKeyCborHex,
	)
	pool := createTestVkeyFile(
		t, dir, "pool.vkey", typePool, "t", testColdVKeyCborHex,
	)
	vrf := createTestVkeyFile(
		t, dir, "vrf.vkey", "VrfVerificationKey_PraosVRF", "t",
		testVRFVKeyCborHex,
	)
	kes := createTestVkeyFile(
		t, dir, "kes.vkey", typeKES, "t",
		"5820"+hex.EncodeToString(testKESVkey),
	)
	coldSkey := createTestVkeyFile(
		t, dir, "cold.skey", "StakePoolSigningKey_ed25519", "t",
		"5820"+hex.EncodeToString(testColdSkeySeed),
	)
	plain := filepath.Join(dir, "plain.txt")
	require.NoError(t, os.WriteFile(plain, []byte("secret"), 0o600))
	encrypted := filepath.Join(dir, "plain.enc")
	require.NoError(t, RunKeyEncrypt(plain, encrypted, "pw"))
	payment := createTestVkeyFile(
		t, dir, "payment.vkey", typePayment, "t", testStakeVKeyCborHex,
	)
	m := testKeyMnemonic

	tests := []struct {
		name string
		run  func() error
	}{
		{"key root", func() error { return RunKeyRoot(m, "", "", "-") }},
		{"key account", func() error {
			return RunKeyAccount(m, "", "", "-", 0)
		}},
		{"key payment", func() error {
			return RunKeyPayment(m, "", "", "-", "", 0, 0)
		}},
		{"key stake", func() error {
			return RunKeyStake(m, "", "", "-", "", 0, 0)
		}},
		{"key policy", func() error {
			return RunKeyPolicy(m, "", "", "-", "", 0)
		}},
		{"key pool cold", func() error {
			return RunKeyPoolCold(m, "", "", "-", "", 0)
		}},
		{"key drep", func() error {
			return RunKeyDRep(m, "", "", "-", "", 0, 0)
		}},
		{"key committee cold", func() error {
			return RunKeyCommitteeCold(m, "", "", "-", "", 0, 0)
		}},
		{"key committee hot", func() error {
			return RunKeyCommitteeHot(m, "", "", "-", "", 0, 0)
		}},
		{"key vrf", func() error {
			return RunKeyVRF(m, "", "", "-", "", 0)
		}},
		{"key kes", func() error {
			return RunKeyKES(m, "", "", "-", "", 0)
		}},
		{"key decrypt", func() error {
			return RunKeyDecrypt(encrypted, "-", "pw")
		}},
		{"cert stake registration", func() error {
			return RunCertStakeRegistration(stake, "", nil)
		}},
		{"cert stake registration status", func() error {
			return RunCertStakeRegistration(
				stake, filepath.Join(dir, "status.cert"), nil,
			)
		}},
		{"cert opcert", func() error {
			return RunCertOpCert(kes, coldSkey, "", 1, 1)
		}},
		{"cert opcert status", func() error {
			return RunCertOpCert(
				kes, coldSkey, filepath.Join(dir, "oc.cert"), 1, 1,
			)
		}},
		{"cert pool registration", func() error {
			return RunCertPoolRegistration(
				pool, vrf, goldenStakeAddr, "",
				1, 1, 0.03, "", "", nil, PoolRelayFlags{},
			)
		}},
		{"cert pool retirement", func() error {
			return RunCertPoolRetirement(pool, "", 1)
		}},
		{"address enterprise", func() error {
			return RunAddressEnterprise("", payment, "mainnet")
		}},
		{"address info", func() error {
			return RunAddressInfo(goldenStakeAddr)
		}},
		{"hash anchor data", func() error {
			return RunHashAnchorData("data", "", "", "", "", "")
		}},
		{"query json output", func() error {
			return writeJSONOutput(map[string]string{"a": "b"}, "")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore := breakStdout(t)
			defer restore()
			require.ErrorContains(t, tt.run(), "standard output")
		})
	}
}
