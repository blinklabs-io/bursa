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
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
)

// The mainnet record published in CIP-204: transaction ed9dc76b... in block
// 13983648. The transaction is pinned whole in testdata, as returned by a
// public indexer; the expected values below are typed from the CIP text and the
// transaction's CBOR, not derived from this package.
const (
	mainnetTxHash   = "ed9dc76b00cca304fa12dca55bc4a9ecb662b93712ca23c4d6f19d287004578b"
	mainnetStake    = "4d85d4526012e2b4aab72be47325ec86e04950b18591e83d4b326736"
	mainnetAuxHash  = "0b98fde9969632e8189bbf0b197c7c03a423d71fc2324475b2b85e2fae067937"
	mainnetTTL      = 198722926
	mainnetAuxBytes = 156 // "carries this metadata (156 bytes ...)" per the CIP
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func actionID(t testing.TB, hash string, index uint16) ActionID {
	t.Helper()
	var id ActionID
	if b := mustHex(t, hash); len(b) != len(id.TxHash) {
		t.Fatalf("action hash %q is %d bytes", hash, len(b))
	} else {
		copy(id.TxHash[:], b)
	}
	id.Index = index
	return id
}

func stakeHash(t testing.TB, h string) [28]byte {
	t.Helper()
	var out [28]byte
	if b := mustHex(t, h); len(b) != len(out) {
		t.Fatalf("hash %q is %d bytes", h, len(b))
	} else {
		copy(out[:], b)
	}
	return out
}

// mainnetRecord is the record of the CIP's example, typed out from its
// diagnostic notation.
func mainnetRecord(t testing.TB) Record {
	t.Helper()
	return Record{
		Stake: stakeHash(t, mainnetStake),
		Answers: []Answer{
			{
				Action: actionID(t, "f6fd3678f12edc58dd8739560149fcdb0b8b6fc77a5f303d49c87c74d1fccb4c", 0),
				Choice: Yes,
			},
			{
				Action: actionID(t, "75e7882a8ef2bc39517bffbfb654e89f525def5a8364d81e11fc5facafc6dd9b", 0),
				Choice: No,
			},
			{
				Action: actionID(t, "418df5986f50547ec4a709f1a5bce6b850753ad6614c873386b7c953fee84a9f", 0),
				Choice: No,
			},
		},
	}
}

// mainnetTx returns the pinned transaction's CBOR and its auxiliary data.
func mainnetTx(t testing.TB) (raw, aux []byte) {
	t.Helper()
	hexTx, err := os.ReadFile("testdata/mainnet_ed9dc76b.tx.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw = mustHex(t, string(hexTx))
	var parts []cbor.RawMessage
	if _, err := cbor.Decode(raw, &parts); err != nil || len(parts) != 4 {
		t.Fatalf("decode tx: %v (%d parts)", err, len(parts))
	}
	return raw, parts[3]
}

func TestMainnetRecordFixture(t *testing.T) {
	t.Parallel()
	raw, aux := mainnetTx(t)

	if len(aux) != mainnetAuxBytes {
		t.Fatalf("auxiliary data is %d bytes, CIP says %d", len(aux), mainnetAuxBytes)
	}
	tx, err := ledger.NewConwayTransactionFromCbor(raw)
	if err != nil {
		t.Fatalf("decode conway tx: %v", err)
	}
	if got := tx.Id().String(); got != mainnetTxHash {
		t.Fatalf("pinned transaction id = %s, want %s", got, mainnetTxHash)
	}
	if tx.Body.TxAuxDataHash == nil ||
		hex.EncodeToString(tx.Body.TxAuxDataHash[:]) != mainnetAuxHash {
		t.Fatalf("body auxiliary data hash = %v, want %s", tx.Body.TxAuxDataHash, mainnetAuxHash)
	}
	if got := lcommon.Blake2b256Hash(aux); hex.EncodeToString(got[:]) != mainnetAuxHash {
		t.Fatalf("blake2b-256 of auxiliary data = %x, want %s", got, mainnetAuxHash)
	}
	if got := tx.Body.TTL(); got != mainnetTTL {
		t.Fatalf("invalid_hereafter = %d, want %d", got, mainnetTTL)
	}

	// Encode must reproduce the on-chain bytes, byte for byte.
	md, err := Encode(mainnetRecord(t))
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := cbor.Encode(lcommon.MetaMap{Pairs: []lcommon.MetaPair{{
		Key:   lcommon.MetaInt{Value: new(big.Int).SetUint64(Label)},
		Value: md,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, aux) {
		t.Fatalf("encoded metadata = %x\nmainnet          %x", got, aux)
	}

	// Decode must read the record the CIP describes, given the transaction's own
	// required signers.
	meta, ok := tx.Metadata().(lcommon.MetaMap)
	if !ok || len(meta.Pairs) != 1 {
		t.Fatalf("tx metadata = %#v", tx.Metadata())
	}
	rec, err := Decode(meta.Pairs[0].Value, tx.RequiredSigners())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := mainnetRecord(t)
	if rec.Stake != want.Stake || len(rec.Answers) != len(want.Answers) {
		t.Fatalf("decoded %+v, want %+v", rec, want)
	}
	for i := range want.Answers {
		if rec.Answers[i] != want.Answers[i] {
			t.Errorf("answer %d = %+v, want %+v", i, rec.Answers[i], want.Answers[i])
		}
	}

	// Without the stake key among the signers the same record is not proven.
	if _, err := Decode(meta.Pairs[0].Value, nil); !errors.Is(err, ErrSignerNotRequired) {
		t.Fatalf("no required signers: err = %v, want ErrSignerNotRequired", err)
	}

	// The transaction's witness for the stake key verifies over the body, so the
	// ledger proof the CIP relies on holds for this fixture.
	stake := stakeHash(t, mainnetStake)
	var verified bool
	for _, w := range tx.WitnessSet.VkeyWitnesses.Items() {
		if lcommon.Blake2b224Hash(w.Vkey) != lcommon.Blake2b224(stake) {
			continue
		}
		id := tx.Id()
		if !ed25519.Verify(w.Vkey, id[:], w.Signature) {
			t.Fatal("stake key witness does not verify over the body hash")
		}
		verified = true
	}
	if !verified {
		t.Fatal("no vkey witness for the stake key")
	}
}
