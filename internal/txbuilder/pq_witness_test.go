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

package txbuilder

import (
	"context"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/ledger/conway"
	"github.com/stretchr/testify/require"
)

const pqBuildMnemonic = "abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon art"

// A transaction spending a post-quantum payment input carries a witness of
// several kilobytes, so the fee must be sized from the supplied PQ vkeys.
func TestBuildFeeCoversPQWitness(t *testing.T) {
	t.Parallel()
	root, err := bursa.GetRootKeyFromMnemonic(pqBuildMnemonic, "")
	require.NoError(t, err)
	pay, err := bursa.NewPQKey(root, bursa.PQRolePayment, 0, 0)
	require.NoError(t, err)
	stake, err := bursa.NewPQKey(root, bursa.PQRoleStake, 0, 0)
	require.NoError(t, err)
	addr, err := bursa.GetPQAddress(pay.KeyHash(), stake.KeyHash(), "testnet")
	require.NoError(t, err)
	payVkey, err := pay.VerificationKeyObject()
	require.NoError(t, err)

	chain := NewFakeChain()
	chain.UtxosMap[addr.String()] = []UTxO{MakeUTxO(
		addr.String(),
		"0000000000000000000000000000000000000000000000000000000000000001",
		0, 10_000_000_000,
	)}
	built, err := Build(context.Background(), chain, BuildOptions{
		ChangeAddress:  addr.String(),
		PQWitnessVkeys: [][]byte{payVkey},
	})
	require.NoError(t, err)
	require.Len(t, built.RequiredWitnesses, 1)

	signed, err := bursa.SignTransactionPQ(built.TxCBOR, []*bursa.PQKey{pay})
	require.NoError(t, err)
	minFee, err := bursa.MinFee(len(signed), *chain.PpFee)
	require.NoError(t, err)
	tx, err := conway.NewConwayTransactionFromCbor(built.TxCBOR)
	require.NoError(t, err)
	require.GreaterOrEqual(t, tx.Body.TxFee, minFee,
		"fee %d is below the minimum %d of the signed %d byte transaction",
		tx.Body.TxFee, minFee, len(signed))
}
