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
	"os"
	"path/filepath"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/kes"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/pqcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readEnvelopeCbor(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var env struct {
		CborHex string `json:"cborHex"`
	}
	require.NoError(t, json.Unmarshal(data, &env))
	raw, err := hex.DecodeString(env.CborHex)
	require.NoError(t, err)
	return raw
}

func TestRunKeyPQ_HashedCompactKES(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	skey := filepath.Join(dir, "kes.skey")
	vkey := filepath.Join(dir, "kes.vkey")
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", "kes", 0, 0, "",
		"hashed-compact-sum6-fn-dsa-512", skey, vkey,
	))
	kf, err := readPQKeyFile(skey)
	require.NoError(t, err)
	_, data, err := bursa.ParsePQKESSigningKeyFile(kf)
	require.NoError(t, err)
	assert.Equal(t, kes.HashedCompactSum6FNDSA512.SecretKeySize(), len(data))

	root, err := bursa.GetRootKeyFromMnemonic(pqTestMnemonic, "")
	require.NoError(t, err)
	_, want, err := bursa.DerivePQKESWith(kes.HashedCompactSum6FNDSA512, root, 0, 0)
	require.NoError(t, err)
	vkf, err := readPQKeyFile(vkey)
	require.NoError(t, err)
	got, err := bursa.ParsePQKESVerificationKeyFile(vkf)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	err = RunKeyPQ(
		pqTestMnemonic, "", "", "kes", 0, 0, "", "bogus", skey, "",
	)
	require.ErrorContains(t, err, "kes-scheme")
}

func TestRunCertPQOpCert(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	coldSkey, coldVkey := pqKeyPair(t, "pool-cold", 0)
	kesVkey := filepath.Join(dir, "kes.vkey")
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", "kes", 0, 0, "",
		"hashed-compact-sum6-fn-dsa-512", "", kesVkey,
	))
	out := filepath.Join(dir, "opcert.cert")
	require.NoError(t, RunCertPQOpCert(kesVkey, coldSkey, out, 3, 7))

	var env struct {
		Type string `json:"type"`
	}
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &env))
	assert.Equal(t, "NodeOperationalCertificatePQ_EXPERIMENTAL", env.Type)

	var v struct {
		cbor.StructAsArray
		Cert struct {
			cbor.StructAsArray
			KesVkey []byte
			Counter uint64
			Period  uint64
			Sig     []byte
		}
		ColdVkey []byte
	}
	_, err = cbor.Decode(readEnvelopeCbor(t, out), &v)
	require.NoError(t, err)
	assert.EqualValues(t, 3, v.Cert.Counter)
	assert.EqualValues(t, 7, v.Cert.Period)
	vkf, err := readPQKeyFile(coldVkey)
	require.NoError(t, err)
	wantCold, err := bursa.ParsePQVerificationKeyFile(vkf)
	require.NoError(t, err)
	assert.Equal(t, wantCold, v.ColdVkey)
	ok, err := pqcrypto.VerifyObject(
		v.ColdVkey,
		lcommon.OpCertSignableBytes(v.Cert.KesVkey, 3, 7),
		v.Cert.Sig,
	)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestRunCertPQRegistrationCerts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, coldVkey := pqKeyPair(t, "pool-cold", 0)
	_, stakeVkey := pqKeyPair(t, "stake", 0)
	_, payVkey := pqKeyPair(t, "payment", 0)
	vrfVkey := filepath.Join(dir, "vrf.vkey")
	require.NoError(t, RunKeyPQ(
		pqTestMnemonic, "", "", "vrf", 0, 0,
		"d7fef62e08b9884d9a205e1586d5a1e72653e324ed7b2ab55dbefbd8c87796ed",
		"", "", vrfVkey,
	))
	reward := filepath.Join(dir, "stake.addr")
	require.NoError(t, RunKeyPQAddress("", stakeVkey, "testnet", true, reward))
	rewardText, err := os.ReadFile(reward)
	require.NoError(t, err)
	_ = payVkey

	stakeHashFile := filepath.Join(dir, "stake.hash")
	require.NoError(t, RunKeyPQHash(stakeVkey, "hex", stakeHashFile))
	stakeHash, err := os.ReadFile(stakeHashFile)
	require.NoError(t, err)
	coldHashFile := filepath.Join(dir, "cold.hash")
	require.NoError(t, RunKeyPQHash(coldVkey, "hex", coldHashFile))
	coldHash, err := os.ReadFile(coldHashFile)
	require.NoError(t, err)
	vrfHashFile := filepath.Join(dir, "vrf.hash")
	require.NoError(t, RunKeyPQHash(vrfVkey, "hex", vrfHashFile))
	vrfHash, err := os.ReadFile(vrfHashFile)
	require.NoError(t, err)

	// Stake registration: [7, [0, stake hash], deposit].
	regFile := filepath.Join(dir, "reg.cert")
	require.NoError(t, RunCertPQStakeRegistration(stakeVkey, regFile, 2_000_000))
	var reg []cbor.RawMessage
	_, err = cbor.Decode(readEnvelopeCbor(t, regFile), &reg)
	require.NoError(t, err)
	require.Len(t, reg, 3)
	var cred []cbor.RawMessage
	_, err = cbor.Decode(reg[1], &cred)
	require.NoError(t, err)
	var credHash []byte
	_, err = cbor.Decode(cred[1], &credHash)
	require.NoError(t, err)
	assert.Equal(t, string(stakeHash[:56]), hex.EncodeToString(credHash))

	// Delegation: [2, [0, stake hash], pool key hash].
	delFile := filepath.Join(dir, "deleg.cert")
	require.NoError(t, RunCertPQStakeDelegation(stakeVkey, string(coldHash[:56]), delFile))
	var del []cbor.RawMessage
	_, err = cbor.Decode(readEnvelopeCbor(t, delFile), &del)
	require.NoError(t, err)
	require.Len(t, del, 3)
	var pool []byte
	_, err = cbor.Decode(del[2], &pool)
	require.NoError(t, err)
	assert.Equal(t, string(coldHash[:56]), hex.EncodeToString(pool))

	// Pool registration.
	poolFile := filepath.Join(dir, "pool.cert")
	require.NoError(t, RunCertPQPoolRegistration(
		coldVkey, vrfVkey, string(rewardText[:len(rewardText)-1]), poolFile,
		0, 340_000_000, 0, []string{stakeVkey},
		PoolRelayFlags{Hosts: []string{"relay.example:3001"}},
	))
	var wrapper lcommon.CertificateWrapper
	_, err = cbor.Decode(readEnvelopeCbor(t, poolFile), &wrapper)
	require.NoError(t, err)
	cert, ok := wrapper.Certificate.(*lcommon.PoolRegistrationCertificate)
	require.True(t, ok)
	assert.Equal(t, string(coldHash[:56]), hex.EncodeToString(cert.Operator[:]))
	assert.Equal(t, string(vrfHash[:64]), hex.EncodeToString(cert.VrfKeyHash[:]))
	assert.EqualValues(t, 340_000_000, cert.Cost)
	require.Len(t, cert.PoolOwners, 1)
	assert.Equal(t, string(stakeHash[:56]), hex.EncodeToString(cert.PoolOwners[0][:]))
	require.Len(t, cert.Relays, 1)
	assert.Equal(t, "relay.example", *cert.Relays[0].Hostname)
}
