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
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/ledger"
	"github.com/blinklabs-io/gouroboros/pqcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pqTestMnemonic = "abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon art"

func pqKeyPair(t *testing.T, role string, index uint32) (skey, vkey string) {
	t.Helper()
	dir := t.TempDir()
	skey = filepath.Join(dir, role+".skey")
	vkey = filepath.Join(dir, role+".vkey")
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", role, 0, index, "", "", skey, vkey,
	))
	return skey, vkey
}

func TestRunKeyPQ_WritesKeyFiles(t *testing.T) {
	t.Parallel()
	for _, role := range []string{
		"payment", "stake", "drep", "committee-hot", "committee-cold",
		"pool-cold", "genesis-delegate", "genesis",
	} {
		t.Run(role, func(t *testing.T) {
			t.Parallel()
			skey, vkey := pqKeyPair(t, role, 0)
			skf, err := readPQKeyFile(skey)
			require.NoError(t, err)
			key, err := bursa.ParsePQSigningKeyFile(skf)
			require.NoError(t, err)
			assert.Equal(t, bursa.PQRole(role), key.Role)
			vkf, err := readPQKeyFile(vkey)
			require.NoError(t, err)
			obj, err := bursa.ParsePQVerificationKeyFile(vkf)
			require.NoError(t, err)
			want, err := key.VerificationKeyObject()
			require.NoError(t, err)
			assert.Equal(t, want, obj)
		})
	}
}

func TestRunKeyPQ_KESAndVRF(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", "kes", 0, 0, "", "",
		filepath.Join(dir, "kes.skey"), filepath.Join(dir, "kes.vkey"),
	))
	kf, err := readPQKeyFile(filepath.Join(dir, "kes.skey"))
	require.NoError(t, err)
	period, data, err := bursa.ParsePQKESSigningKeyFile(kf)
	require.NoError(t, err)
	assert.Zero(t, period)
	assert.Len(t, data, 2338)

	params := strings.Repeat("07", 32)
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", "vrf", 0, 0, params, "",
		filepath.Join(dir, "vrf.skey"), filepath.Join(dir, "vrf.vkey"),
	))
	vkf, err := readPQKeyFile(filepath.Join(dir, "vrf.vkey"))
	require.NoError(t, err)
	obj, err := bursa.ParsePQVRFVerificationKeyFile(vkf)
	require.NoError(t, err)
	assert.Equal(t, 4+6144, len(obj))

	// The LaV public key depends on the network parameters, so the
	// verification key cannot be produced without them.
	err = RunKeyPQ(
		pqTestMnemonic, "", "", "vrf", 0, 0, "", "",
		"", filepath.Join(dir, "vrf2.vkey"),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vrf-params-seed")
}

func TestRunKeyPQ_Errors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	skey := filepath.Join(dir, "k.skey")
	err := RunKeyPQ(pqTestMnemonic, "", "", "bogus", 0, 0, "", "", skey, "")
	require.Error(t, err)
	err = RunKeyPQ(pqTestMnemonic, "", "", "payment", 0, 0, "", "", "", "")
	require.Error(t, err)
	err = RunKeyPQ(pqTestMnemonic, "", "", "payment", 0, 0, "", "", "-", "")
	require.Error(t, err)
	_, statErr := os.Stat(skey)
	assert.True(t, os.IsNotExist(statErr))
}

func TestRunKeyPQHash(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pvkey := pqKeyPair(t, "payment", 0)
	out := filepath.Join(dir, "hash")
	require.NoError(t, RunKeyPQHash(pvkey, "hex", out))
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	vkf, err := readPQKeyFile(pvkey)
	require.NoError(t, err)
	obj, err := bursa.ParsePQVerificationKeyFile(vkf)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(bursa.PQVerificationKeyHash(obj))+"\n", string(data))

	// bech32 is only defined for pool IDs.
	require.Error(t, RunKeyPQHash(pvkey, "bech32", filepath.Join(dir, "x")))
	_, cvkey := pqKeyPair(t, "pool-cold", 0)
	out2 := filepath.Join(dir, "pool.id")
	require.NoError(t, RunKeyPQHash(cvkey, "bech32", out2))
	data, err = os.ReadFile(out2)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(data), "pool1"))

	// VRF key hash is Blake2b-256 of the object.
	vdir := t.TempDir()
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", "vrf", 0, 0, strings.Repeat("07", 32), "",
		"", filepath.Join(vdir, "vrf.vkey"),
	))
	out3 := filepath.Join(vdir, "vrf.hash")
	require.NoError(t, RunKeyPQHash(filepath.Join(vdir, "vrf.vkey"), "hex", out3))
	data, err = os.ReadFile(out3)
	require.NoError(t, err)
	assert.Len(t, strings.TrimSpace(string(data)), 64)

	// A signing key file is not accepted.
	pskey, _ := pqKeyPair(t, "payment", 1)
	require.Error(t, RunKeyPQHash(pskey, "hex", filepath.Join(dir, "y")))
}

func TestRunKeyPQAddress(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pvkey := pqKeyPair(t, "payment", 0)
	_, svkey := pqKeyPair(t, "stake", 0)

	read := func(path string) string {
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		return strings.TrimSpace(string(b))
	}
	base := filepath.Join(dir, "base")
	require.NoError(t, RunKeyPQAddress(pvkey, svkey, "preview", false, base))
	assert.True(t, strings.HasPrefix(read(base), "addr_test1q"))
	ent := filepath.Join(dir, "ent")
	require.NoError(t, RunKeyPQAddress(pvkey, "", "preview", false, ent))
	assert.True(t, strings.HasPrefix(read(ent), "addr_test1v"))
	rew := filepath.Join(dir, "rew")
	require.NoError(t, RunKeyPQAddress("", svkey, "preview", true, rew))
	assert.True(t, strings.HasPrefix(read(rew), "stake_test1u"))

	require.Error(t, RunKeyPQAddress("", "", "preview", false, filepath.Join(dir, "z")))
	require.Error(t, RunKeyPQAddress(pvkey, svkey, "bogus", false, filepath.Join(dir, "z")))
	// A stake key is not a payment key.
	require.Error(t, RunKeyPQAddress(svkey, "", "preview", false, filepath.Join(dir, "z")))
}

func TestRunTxSignPQ(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	skey, _ := pqKeyPair(t, "payment", 0)
	txFile := filepath.Join("..", "..", "testdata", "conway-unsigned.tx")
	out := filepath.Join(dir, "signed.tx")
	require.NoError(t, RunTxSignPQ(txFile, []string{skey}, out, ""))

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	signed, err := bursa.ReadCborInput(data)
	require.NoError(t, err)
	txType, err := ledger.DetermineTransactionType(signed)
	require.NoError(t, err)
	tx, err := ledger.NewTransactionFromCbor(txType, signed)
	require.NoError(t, err)
	wits := tx.Witnesses().Vkey()
	require.Len(t, wits, 1)
	ok, err := pqcrypto.VerifyObject(wits[0].Vkey, tx.Hash().Bytes(), wits[0].Signature)
	require.NoError(t, err)
	assert.True(t, ok)

	// Missing inputs are rejected.
	require.Error(t, RunTxSignPQ(txFile, nil, out, ""))
	require.Error(t, RunTxSignPQ(txFile, []string{filepath.Join(dir, "missing")}, out, ""))
}
