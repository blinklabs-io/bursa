// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cip204

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/Salvionied/apollo/v2/backend"
	"github.com/blinklabs-io/bursa/ui/internal/chain"
	"github.com/blinklabs-io/bursa/ui/internal/connector"
	"github.com/blinklabs-io/bursa/ui/internal/spend"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"
	"github.com/blinklabs-io/gouroboros/ledger/shelley"
	"github.com/blinklabs-io/plutigo/data"
	utxorpc "github.com/utxorpc/go-codegen/utxorpc/v1alpha/cardano"
)

const flowPassword = "integration-password"

const otherMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

const flowMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// node is a funded wallet chain that records the transactions it is handed.
type node struct {
	utxos     map[string][]common.Utxo
	params    backend.ProtocolParameters
	submitted [][]byte
}

func newNode(t *testing.T, address string) *node {
	t.Helper()
	addr, err := common.NewAddress(address)
	if err != nil {
		t.Fatal(err)
	}
	var txID common.Blake2b256
	copy(txID[:], []byte("fund-cip204-flow-integration-test"))
	return &node{
		utxos: map[string][]common.Utxo{address: {{
			Id:     shelley.ShelleyTransactionInput{TxId: txID, OutputIndex: 0},
			Output: &fundedOutput{address: addr, lovelace: 50_000_000},
		}}},
		params: backend.ProtocolParameters{
			MinFeeConstant: 155381, MinFeeCoefficient: 44, MaxTxSize: 16384,
			CoinsPerUtxoByte: "4310", KeyDeposits: "2000000", PoolDeposits: "500000000",
		},
	}
}

type fundedOutput struct {
	address  common.Address
	lovelace uint64
}

func (o *fundedOutput) Address() common.Address { return o.address }
func (o *fundedOutput) Amount() *big.Int        { return new(big.Int).SetUint64(o.lovelace) }
func (o *fundedOutput) Assets() *common.MultiAsset[common.MultiAssetTypeOutput] {
	return nil
}
func (o *fundedOutput) Datum() *common.Datum                { return nil }
func (o *fundedOutput) DatumHash() *common.Blake2b256       { return nil }
func (o *fundedOutput) Cbor() []byte                        { return nil }
func (o *fundedOutput) Utxorpc() (*utxorpc.TxOutput, error) { return nil, nil }
func (o *fundedOutput) ScriptRef() common.Script            { return nil }
func (o *fundedOutput) ToPlutusData() data.PlutusData       { return nil }
func (o *fundedOutput) String() string                      { return o.address.String() }

func (n *node) ProtocolParams() (backend.ProtocolParameters, error) { return n.params, nil }
func (n *node) GenesisParams() (backend.GenesisParameters, error) {
	return backend.GenesisParameters{
		ActiveSlotsCoefficient: 0.05, EpochLength: 432000, SlotLength: 1, NetworkMagic: 1,
	}, nil
}
func (n *node) NetworkId() uint8              { return 0 }
func (n *node) CurrentEpoch() (uint64, error) { return 50, nil }
func (n *node) MaxTxFee() (uint64, error)     { return backend.ComputeMaxTxFee(n.params) }
func (n *node) Tip() (uint64, error)          { return 10_000_000, nil }
func (n *node) Utxos(address common.Address) ([]common.Utxo, error) {
	return n.utxos[address.String()], nil
}

func (n *node) EvaluateTx([]byte, []common.Utxo) (map[common.RedeemerKey]common.ExUnits, error) {
	return nil, nil
}

func (n *node) UtxoByRef(hash common.Blake2b256, index uint32) (*common.Utxo, error) {
	for _, list := range n.utxos {
		for _, u := range list {
			if u.Id.Id() == hash && u.Id.Index() == index {
				c := u
				return &c, nil
			}
		}
	}
	return nil, nil
}
func (n *node) ScriptCbor(common.Blake2b224) ([]byte, error) { return nil, nil }
func (n *node) SubmitTx(raw []byte) (common.Blake2b256, error) {
	tx, err := ledger.NewConwayTransactionFromCbor(raw)
	if err != nil {
		return common.Blake2b256{}, err
	}
	n.submitted = append(n.submitted, raw)
	return tx.Id(), nil
}

// fakeKeystore serves one mnemonic. The real keystore serialises its key
// derivation process-wide, which parallel tests would trip over.
type fakeKeystore struct{ mnemonic string }

func (fakeKeystore) Exists() bool             { return false }
func (fakeKeystore) Create(_, _ string) error { return nil }
func (k fakeKeystore) Unlock(string) ([]byte, error) {
	return []byte(k.mnemonic), nil
}

type flow struct {
	spends *spend.Service
	node   *node
	chain  *fakeChain
	answer *Service
	stake  [28]byte
	addr0  string
	acct   *wallet.Account
	rec    Record
}

// newFlow runs the answer builder over a real spend service with a keystore: the
// wallet's own stake key, address window and signing.
func newFlow(t *testing.T) *flow {
	t.Helper()
	acct, err := wallet.Derive(flowMnemonic, "preview", 5)
	if err != nil {
		t.Fatal(err)
	}
	n := newNode(t, acct.ReceiveAddresses[0])
	spends := spend.NewService(n, fakeKeystore{mnemonic: flowMnemonic}, acct)
	stake, err := spends.WalletCredential(spend.SignerStake)
	if err != nil {
		t.Fatal(err)
	}
	rec := mainnetRecord(t)
	rec.Stake = stake
	c := &fakeChain{windows: map[ActionID]Window{
		rec.Answers[0].Action: {Open: true, Registered: true, CloseSlot: closeB},
		rec.Answers[1].Action: {Open: true, Registered: true, CloseSlot: closeA},
		rec.Answers[2].Action: {Open: true, Registered: true, CloseSlot: closeC},
	}}
	return &flow{
		spends: spends, node: n, chain: c, answer: NewService(spends, c),
		stake: stake, addr0: acct.ReceiveAddresses[0], acct: acct, rec: rec,
	}
}

func (f *flow) build(t *testing.T) spend.Preview {
	t.Helper()
	pv, err := f.answer.Build(context.Background(), AnswerRequest{
		Stake: f.stake, Answers: f.rec.Answers,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return pv
}

func (f *flow) unsigned(t *testing.T, pv spend.Preview) (raw []byte, tx *conway.ConwayTransaction) {
	t.Helper()
	u, err := f.spends.ExportUnsigned(pv.PendingID)
	if err != nil {
		t.Fatalf("ExportUnsigned: %v", err)
	}
	raw = mustHex(t, u.UnsignedTxCBOR)
	tx, err = ledger.NewConwayTransactionFromCbor(raw)
	if err != nil {
		t.Fatalf("decode tx: %v", err)
	}
	return raw, tx
}

func hasStakeKey(t *testing.T, vkeys []common.VkeyWitness, stake [28]byte) *common.VkeyWitness {
	t.Helper()
	for i, w := range vkeys {
		if common.Blake2b224Hash(w.Vkey) == common.Blake2b224(stake) {
			return &vkeys[i]
		}
	}
	return nil
}

func TestAnswerTransactionCommitsToTheRecordAndBound(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	raw, tx := f.unsigned(t, f.build(t))

	var parts []cbor.RawMessage
	if _, err := cbor.Decode(raw, &parts); err != nil || len(parts) != 4 {
		t.Fatalf("decode tx: %v (%d parts)", err, len(parts))
	}
	// The auxiliary data is the mainnet record's bytes with this wallet's stake
	// key hash, under label 1695.
	want := append([]byte{0xa1, 0x19, 0x06, 0x9f}, expectedValue(t, hex.EncodeToString(f.stake[:]))...)
	if !bytes.Equal(parts[3], want) {
		t.Fatalf("auxiliary data = %x\nwant           %x", []byte(parts[3]), want)
	}
	if hash := common.Blake2b256Hash(want); tx.Body.TxAuxDataHash == nil || *tx.Body.TxAuxDataHash != hash {
		t.Fatalf("auxiliary data hash = %v, want %x", tx.Body.TxAuxDataHash, hash)
	}
	// Body field 3 is the earliest close among the three actions.
	if got := tx.Body.TTL(); got != closeA {
		t.Fatalf("invalid_hereafter = %d, want %d", got, closeA)
	}
	// Body field 14 lists the stake key hash, so the ledger proves the record.
	signers := tx.RequiredSigners()
	found := false
	for _, s := range signers {
		found = found || s == common.Blake2b224(f.stake)
	}
	if !found {
		t.Fatalf("required signers %x lack the stake key hash %x", signers, f.stake)
	}
	// And the record reads back as a valid one under the CIP's rules.
	meta, ok := tx.Metadata().(common.MetaMap)
	if !ok || len(meta.Pairs) != 1 {
		t.Fatalf("metadata = %#v", tx.Metadata())
	}
	got, err := Decode(meta.Pairs[0].Value, signers)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.Stake != f.stake || len(got.Answers) != 3 || got.Answers[1] != f.rec.Answers[1] {
		t.Fatalf("decoded %+v, want %+v", got, f.rec)
	}
}

func TestConfirmSignsTheAnswerWithTheStakeKey(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	pv := f.build(t)
	if _, err := f.spends.Confirm(context.Background(), pv.PendingID, flowPassword); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if len(f.node.submitted) != 1 {
		t.Fatalf("submitted %d transactions, want 1", len(f.node.submitted))
	}
	tx, err := ledger.NewConwayTransactionFromCbor(f.node.submitted[0])
	if err != nil {
		t.Fatal(err)
	}
	w := hasStakeKey(t, tx.WitnessSet.VkeyWitnesses.Items(), f.stake)
	if w == nil {
		t.Fatal("submitted transaction carries no stake key witness")
	}
	id := tx.Id()
	if !ed25519.Verify(w.Vkey, id[:], w.Signature) {
		t.Fatal("stake key witness does not verify over the transaction body")
	}
}

// An external signer that hands a CIP-30 signTx the unsigned transaction gets the
// stake key's witness back.
func TestExternalSigningReturnsTheStakeWitness(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	raw, tx := f.unsigned(t, f.build(t))
	body, err := spend.ExtractTxBodyCbor(raw)
	if err != nil {
		t.Fatal(err)
	}
	wsCbor, err := f.spends.WitnessTx("", body, tx.RequiredSigners(), []string{f.addr0}, flowPassword, false)
	if err != nil {
		t.Fatalf("WitnessTx: %v", err)
	}
	var ws conway.ConwayTransactionWitnessSet
	if _, err := cbor.Decode(wsCbor, &ws); err != nil {
		t.Fatal(err)
	}
	w := hasStakeKey(t, ws.VkeyWitnesses.Items(), f.stake)
	if w == nil {
		t.Fatal("witness set lacks the stake key")
	}
	id := common.Blake2b256Hash(body)
	if !ed25519.Verify(w.Vkey, id[:], w.Signature) {
		t.Fatal("stake key witness does not verify over the body hash")
	}
}

// A transaction that also needs a key the wallet does not hold is signed only in
// part, and only when the caller allows it.
func TestExternalSigningPartialWitness(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	foreign := common.Blake2b224(bytes.Repeat([]byte{0x77}, 28))
	body, err := cbor.Encode(conway.ConwayTransactionBody{
		TxRequiredSigners: cbor.NewSetType([]common.Blake2b224{common.Blake2b224(f.stake), foreign}, true),
	})
	if err != nil {
		t.Fatal(err)
	}
	signers := []common.Blake2b224{common.Blake2b224(f.stake), foreign}

	if _, err := f.spends.WitnessTx("", body, signers, nil, flowPassword, false); err == nil {
		t.Fatal("WitnessTx signed in full although a required key is not the wallet's")
	}
	wsCbor, err := f.spends.WitnessTx("", body, signers, nil, flowPassword, true)
	if err != nil {
		t.Fatalf("partial WitnessTx: %v", err)
	}
	var ws conway.ConwayTransactionWitnessSet
	if _, err := cbor.Decode(wsCbor, &ws); err != nil {
		t.Fatal(err)
	}
	items := ws.VkeyWitnesses.Items()
	if hasStakeKey(t, items, f.stake) == nil {
		t.Fatal("partial witness set lacks the stake key")
	}
	if len(items) != 1 {
		t.Fatalf("partial witness set has %d witnesses, want only the stake key's", len(items))
	}
}

// noUTxOs stands in for the chain read the connector does on a best-effort
// basis to find which inputs belong to the wallet.
type noUTxOs struct{}

func (noUTxOs) AccountAddresses(context.Context, string) ([]string, error) { return nil, nil }
func (noUTxOs) AddressUTxOs(context.Context, string) ([]chain.UTxO, error) { return nil, nil }

// A dApp-side CIP-30 signTx on the wallet's connector backend returns the stake
// key's witness over the answer transaction's own body.
func TestConnectorSignTxSignsTheAnswer(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	raw, _ := f.unsigned(t, f.build(t))
	backend := connector.NewWalletBackend(nil, f.spends, f.acct, "preview", noUTxOs{})

	wsHex, err := backend.SignTx(context.Background(), hex.EncodeToString(raw), false, flowPassword)
	if err != nil {
		t.Fatalf("SignTx: %v", err)
	}
	var ws conway.ConwayTransactionWitnessSet
	if _, err := cbor.Decode(mustHex(t, wsHex), &ws); err != nil {
		t.Fatal(err)
	}
	w := hasStakeKey(t, ws.VkeyWitnesses.Items(), f.stake)
	if w == nil {
		t.Fatal("witness set lacks the stake key")
	}
	body, err := spend.ExtractTxBodyCbor(raw)
	if err != nil {
		t.Fatal(err)
	}
	id := common.Blake2b256Hash(body)
	if !ed25519.Verify(w.Vkey, id[:], w.Signature) {
		t.Fatal("stake key witness does not verify over the answer transaction's body hash")
	}
}

// The answer transaction itself, with a required key the wallet does not hold
// added to the caller's signer list, is signed in part only when allowed, and
// the partial witness verifies over the answer's body.
func TestExternalSigningPartialWitnessOnTheAnswerTransaction(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	raw, tx := f.unsigned(t, f.build(t))
	body, err := spend.ExtractTxBodyCbor(raw)
	if err != nil {
		t.Fatal(err)
	}
	foreign := common.Blake2b224(bytes.Repeat([]byte{0x77}, 28))
	signers := append(tx.RequiredSigners(), foreign)

	if _, err := f.spends.WitnessTx("", body, signers, []string{f.addr0}, flowPassword, false); err == nil {
		t.Fatal("WitnessTx signed in full although a required key is not the wallet's")
	}
	wsCbor, err := f.spends.WitnessTx("", body, signers, []string{f.addr0}, flowPassword, true)
	if err != nil {
		t.Fatalf("partial WitnessTx: %v", err)
	}
	var ws conway.ConwayTransactionWitnessSet
	if _, err := cbor.Decode(wsCbor, &ws); err != nil {
		t.Fatal(err)
	}
	w := hasStakeKey(t, ws.VkeyWitnesses.Items(), f.stake)
	if w == nil {
		t.Fatal("partial witness set lacks the stake key")
	}
	id := common.Blake2b256Hash(body)
	if !ed25519.Verify(w.Vkey, id[:], w.Signature) {
		t.Fatal("partial stake key witness does not verify over the answer's body hash")
	}
}

func TestAnswerTransactionStaysUnsignableOnHardware(t *testing.T) {
	t.Parallel()
	f := newFlow(t)
	req, err := f.spends.HardwareSignRequest(f.build(t).PendingID)
	if err != nil {
		t.Fatalf("HardwareSignRequest: %v", err)
	}
	if !strings.Contains(req.Unsupported, "auxiliary data") {
		t.Fatalf("Unsupported = %q, want an auxiliary data rejection", req.Unsupported)
	}
}

func TestAccountChangeInvalidatesTheAnswer(t *testing.T) {
	t.Parallel()
	t.Run("before building", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t)
		other, err := wallet.Derive(otherMnemonic, "preview", 5)
		if err != nil {
			t.Fatal(err)
		}
		f.spends.SetAccount("other", other)
		_, err = f.answer.Build(context.Background(), AnswerRequest{
			Stake: f.stake, Answers: f.rec.Answers,
		})
		if !errors.Is(err, spend.ErrWalletChanged) {
			t.Fatalf("err = %v, want ErrWalletChanged", err)
		}
		if f.chain.calls != 0 {
			t.Fatal("chain was queried for a credential the wallet no longer holds")
		}
	})
	t.Run("after building", func(t *testing.T) {
		t.Parallel()
		f := newFlow(t)
		pv := f.build(t)
		other, err := wallet.Derive(otherMnemonic, "preview", 5)
		if err != nil {
			t.Fatal(err)
		}
		f.spends.SetAccount("other", other)
		_, err = f.spends.Confirm(context.Background(), pv.PendingID, flowPassword)
		// Switching the account drops the pending transaction.
		if !errors.Is(err, spend.ErrUnknownPending) {
			t.Fatalf("Confirm err = %v, want ErrUnknownPending", err)
		}
		if len(f.node.submitted) != 0 {
			t.Fatal("a transaction was submitted")
		}
	})
}

func TestScriptStakeCredentialCannotAnswer(t *testing.T) {
	t.Parallel()
	hash := common.Blake2b224(bytes.Repeat([]byte{0x5c}, 28))
	key := common.Blake2b224(bytes.Repeat([]byte{0x6d}, 28))
	a, err := common.NewAddressFromParts(common.AddressTypeKeyScript, 0, key[:], hash[:])
	if err != nil {
		t.Fatal(err)
	}
	spends := spend.NewService(nil, nil, &wallet.Account{ReceiveAddresses: []string{a.String()}})
	c := &fakeChain{}
	var rec Record
	rec.Answers = mainnetRecord(t).Answers
	_, err = NewService(spends, c).Build(context.Background(), AnswerRequest{
		Stake: [28]byte(hash), Answers: rec.Answers,
	})
	if !errors.Is(err, spend.ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
	if c.calls != 0 {
		t.Fatal("chain queried for a script credential")
	}
}
