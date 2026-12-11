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
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/blinklabs-io/gouroboros/cbor"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
)

type md = lcommon.TransactionMetadatum

func mi(n int64) md { return lcommon.MetaInt{Value: big.NewInt(n)} }
func mb(n int, fill byte) md {
	return lcommon.MetaBytes{Value: bytes.Repeat([]byte{fill}, n)}
}
func ml(items ...md) md { return lcommon.MetaList{Items: items} }
func mt(s string) md    { return lcommon.MetaText{Value: s} }

type kv struct{ k, v md }

func mm(pairs ...kv) md {
	out := make([]lcommon.MetaPair, len(pairs))
	for i, p := range pairs {
		out[i] = lcommon.MetaPair{Key: p.k, Value: p.v}
	}
	return lcommon.MetaMap{Pairs: out}
}

var testStake = bytes.Repeat([]byte{0x11}, 28)

func signers() []lcommon.Blake2b224 {
	return []lcommon.Blake2b224{
		lcommon.Blake2b224(bytes.Repeat([]byte{0x99}, 28)),
		lcommon.Blake2b224(testStake),
	}
}

func goodCredential() md { return ml(mi(0), lcommon.MetaBytes{Value: testStake}) }
func goodAction() md     { return ml(mb(32, 0x22), mi(0)) }
func goodAnswer() md     { return ml(goodAction(), mi(1)) }

// record builds a record map with the given fields.
func record(version, credential, answers md, extra ...kv) md {
	pairs := []kv{}
	if version != nil {
		pairs = append(pairs, kv{mi(0), version})
	}
	if credential != nil {
		pairs = append(pairs, kv{mi(1), credential})
	}
	if answers != nil {
		pairs = append(pairs, kv{mi(2), answers})
	}
	return mm(append(pairs, extra...)...)
}

func TestDecodeRejectsMalformedRecords(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		md   md
		is   error
		part string
	}{
		{"not a map", ml(mi(1)), ErrMalformed, "expected map"},
		{"missing version", record(nil, goodCredential(), ml(goodAnswer())), ErrMalformed, "missing map key 0"},
		{"missing credential", record(mi(1), nil, ml(goodAnswer())), ErrMalformed, "missing map key 1"},
		{"missing answers", record(mi(1), goodCredential(), nil), ErrMalformed, "missing map key 2"},
		{"unknown version", record(mi(2), goodCredential(), ml(goodAnswer())), ErrUnsupportedVersion, "2"},
		{"version zero", record(mi(0), goodCredential(), ml(goodAnswer())), ErrUnsupportedVersion, "0"},
		{"version not an integer", record(mt("1"), goodCredential(), ml(goodAnswer())), ErrMalformed, "version"},
		{"script credential", record(mi(1), ml(mi(1), lcommon.MetaBytes{Value: testStake}), ml(goodAnswer())), ErrScriptCredential, ""},
		{"unknown credential tag", record(mi(1), ml(mi(2), lcommon.MetaBytes{Value: testStake}), ml(goodAnswer())), ErrMalformed, "unknown credential tag 2"},
		{"short credential hash", record(mi(1), ml(mi(0), mb(27, 0x11)), ml(goodAnswer())), ErrMalformed, "credential hash"},
		{"long credential hash", record(mi(1), ml(mi(0), mb(29, 0x11)), ml(goodAnswer())), ErrMalformed, "credential hash"},
		{"credential arity", record(mi(1), ml(mi(0), mb(28, 0x11), mi(0)), ml(goodAnswer())), ErrMalformed, "credential must"},
		{"credential not a list", record(mi(1), mb(28, 0x11), ml(goodAnswer())), ErrMalformed, "credential must"},
		{"answers not a list", record(mi(1), goodCredential(), mt("yes")), ErrMalformed, "answers"},
		{"empty answers", record(mi(1), goodCredential(), ml()), ErrMalformed, "answer list is empty"},
		{"answer arity", record(mi(1), goodCredential(), ml(ml(goodAction(), mi(1), mi(0)))), ErrMalformed, "answer must"},
		{"action id arity", record(mi(1), goodCredential(), ml(ml(ml(mb(32, 0x22)), mi(1)))), ErrMalformed, "governance action id must"},
		{"short action hash", record(mi(1), goodCredential(), ml(ml(ml(mb(31, 0x22), mi(0)), mi(1)))), ErrMalformed, "action hash"},
		{"long action hash", record(mi(1), goodCredential(), ml(ml(ml(mb(33, 0x22), mi(0)), mi(1)))), ErrMalformed, "action hash"},
		{"action index past 16 bits", record(mi(1), goodCredential(), ml(ml(ml(mb(32, 0x22), mi(65536)), mi(1)))), ErrMalformed, "exceeds 16 bits"},
		{"negative action index", record(mi(1), goodCredential(), ml(ml(ml(mb(32, 0x22), mi(-1)), mi(1)))), ErrMalformed, "action index"},
		{"unknown choice", record(mi(1), goodCredential(), ml(ml(goodAction(), mi(3)))), ErrMalformed, "unknown choice 3"},
		{"choice not an integer", record(mi(1), goodCredential(), ml(ml(goodAction(), mt("yes")))), ErrMalformed, "choice"},
		{"one bad answer voids the record", record(mi(1), goodCredential(), ml(goodAnswer(), ml(goodAction(), mi(7)))), ErrMalformed, "answer 1"},
		{"non-integer key", record(mi(1), goodCredential(), ml(goodAnswer()), kv{mt("note"), mi(1)}), ErrMalformed, "integer map key"},
		{"duplicate key", record(mi(1), goodCredential(), ml(goodAnswer()), kv{mi(2), ml(goodAnswer())}), ErrMalformed, "duplicate map key 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Decode(tc.md, signers())
			if !errors.Is(err, tc.is) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
			if !strings.Contains(err.Error(), tc.part) {
				t.Fatalf("err = %q, want it to name %q", err, tc.part)
			}
			// A malformed record is never mistaken for an unproven one.
			if tc.is != ErrMalformed && errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v is also ErrMalformed", err)
			}
		})
	}
}

func TestDecodeRequiresTheStakeKeyAmongSigners(t *testing.T) {
	t.Parallel()
	rec := record(mi(1), goodCredential(), ml(goodAnswer()))
	other := []lcommon.Blake2b224{lcommon.Blake2b224(bytes.Repeat([]byte{0x99}, 28))}
	for name, in := range map[string][]lcommon.Blake2b224{"none": nil, "other key": other} {
		if _, err := Decode(rec, in); !errors.Is(err, ErrSignerNotRequired) {
			t.Errorf("%s: err = %v, want ErrSignerNotRequired", name, err)
		}
	}
	if _, err := Decode(rec, signers()); err != nil {
		t.Fatalf("with the stake key among the signers: %v", err)
	}
}

func TestDecodeAcceptsWhatTheCIPAllows(t *testing.T) {
	t.Parallel()
	t.Run("unknown keys are ignored", func(t *testing.T) {
		t.Parallel()
		rec := record(mi(1), goodCredential(), ml(goodAnswer()),
			kv{mi(3), mt("reason")},
			kv{mi(1_000_000), ml(mi(1))},
			kv{mi(-1), mi(1)},
		)
		got, err := Decode(rec, signers())
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if len(got.Answers) != 1 || got.Answers[0].Choice != Yes {
			t.Fatalf("answers = %+v", got.Answers)
		}
	})
	t.Run("key order does not matter to a reader", func(t *testing.T) {
		t.Parallel()
		rec := mm(
			kv{mi(2), ml(goodAnswer())},
			kv{mi(1), goodCredential()},
			kv{mi(0), mi(1)},
		)
		if _, err := Decode(rec, signers()); err != nil {
			t.Fatalf("Decode: %v", err)
		}
	})
	t.Run("repeated action keeps list order", func(t *testing.T) {
		t.Parallel()
		rec := record(mi(1), goodCredential(), ml(
			ml(goodAction(), mi(1)),
			ml(goodAction(), mi(0)),
			ml(goodAction(), mi(2)),
		))
		got, err := Decode(rec, signers())
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		var choices []Choice
		for _, a := range got.Answers {
			choices = append(choices, a.Choice)
		}
		if len(choices) != 3 || choices[0] != Yes || choices[1] != No || choices[2] != Abstain {
			t.Fatalf("choices = %v, want [Yes No Abstain]", choices)
		}
	})
	t.Run("largest action index", func(t *testing.T) {
		t.Parallel()
		rec := record(mi(1), goodCredential(), ml(ml(ml(mb(32, 0x22), mi(65535)), mi(2))))
		got, err := Decode(rec, signers())
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if got.Answers[0].Action.Index != 65535 || got.Answers[0].Choice != Abstain {
			t.Fatalf("answer = %+v", got.Answers[0])
		}
	})
}

// Hand-written CBOR for {0: 1, 1: [0, h'11'*28], 2: [[[h'22'*32, 65535], 2]]}.
func TestEncodeMatchesHandWrittenBytes(t *testing.T) {
	t.Parallel()
	var rec Record
	copy(rec.Stake[:], testStake)
	var id ActionID
	copy(id.TxHash[:], bytes.Repeat([]byte{0x22}, 32))
	id.Index = 65535
	rec.Answers = []Answer{{Action: id, Choice: Abstain}}

	got, err := Encode(rec)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	enc, err := cbor.Encode(got)
	if err != nil {
		t.Fatal(err)
	}
	want := "a3" + "0001" + "01" + "820058" + "1c" + strings.Repeat("11", 28) +
		"02" + "81" + "82" + "82" + "5820" + strings.Repeat("22", 32) + "19ffff" + "02"
	if hexs := hex.EncodeToString(enc); hexs != want {
		t.Fatalf("encoded = %s\nwant      %s", hexs, want)
	}
}

func TestEncodeRejectsInvalidRecords(t *testing.T) {
	t.Parallel()
	if _, err := Encode(Record{}); !errors.Is(err, ErrMalformed) {
		t.Errorf("no answers: err = %v, want ErrMalformed", err)
	}
	rec := mainnetRecord(t)
	rec.Answers[1].Choice = 3
	_, err := Encode(rec)
	if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "unknown choice 3") {
		t.Errorf("unknown choice: err = %v", err)
	}
}
