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
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/blinklabs-io/bursa/ui/internal/chain"
)

type fakeNode struct {
	windows map[chain.GovActionRef]chain.AnswerWindow
	err     error
	gotCred [28]byte
	gotRefs []chain.GovActionRef
}

func (f *fakeNode) AnswerWindows(
	_ context.Context,
	credential [28]byte,
	refs []chain.GovActionRef,
) (map[chain.GovActionRef]chain.AnswerWindow, error) {
	f.gotCred = credential
	f.gotRefs = refs
	return f.windows, f.err
}

func TestFromNodeTranslatesActionsAndWindows(t *testing.T) {
	t.Parallel()
	a := ActionID{Index: 3}
	b := ActionID{Index: 0}
	for i := range a.TxHash {
		a.TxHash[i] = 0xaa
		b.TxHash[i] = 0xbb
	}
	var cred [28]byte
	cred[0] = 9
	node := &fakeNode{windows: map[chain.GovActionRef]chain.AnswerWindow{
		{TxHash: a.TxHash, Index: 3}: {
			Open: true, Registered: false, CloseSlot: 4242,
		},
	}}
	got, err := FromNode(node).AnswerWindows(
		context.Background(), cred, []ActionID{a, b},
	)
	if err != nil {
		t.Fatalf("AnswerWindows: %v", err)
	}
	if node.gotCred != cred {
		t.Errorf("credential = %x, want %x", node.gotCred, cred)
	}
	want := []chain.GovActionRef{
		{TxHash: a.TxHash, Index: 3}, {TxHash: b.TxHash, Index: 0},
	}
	if len(node.gotRefs) != 2 || node.gotRefs[0] != want[0] ||
		node.gotRefs[1] != want[1] {
		t.Errorf("refs = %v, want %v", node.gotRefs, want)
	}
	if len(got) != 1 {
		t.Fatalf("windows = %v, want only the action the node knows", got)
	}
	if w := got[a]; w != (Window{Open: true, Registered: false, CloseSlot: 4242}) {
		t.Errorf("window = %+v", w)
	}
}

func TestFromNodePassesHistoryErrorsThrough(t *testing.T) {
	t.Parallel()
	node := &fakeNode{err: chain.ErrAnswerHistoryUnavailable}
	_, err := FromNode(node).AnswerWindows(
		context.Background(), [28]byte{}, []ActionID{{}},
	)
	if !errors.Is(err, chain.ErrAnswerHistoryUnavailable) {
		t.Fatalf("err = %v, want ErrAnswerHistoryUnavailable", err)
	}
}

func TestAnswerRequestJSON(t *testing.T) {
	t.Parallel()
	const stake = "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
	const tx = "f6fd5fd1e2b0f8ee3b8d8c1e4a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1cb4c"
	var req AnswerRequest
	err := json.Unmarshal([]byte(`{
		"stake": "`+stake+`",
		"answers": [
			{"action": "`+tx+`#0", "choice": "yes"},
			{"action": "`+tx+`#12", "choice": "no"},
			{"action": "`+tx+`#65535", "choice": "abstain"}
		],
		"invalid_hereafter": 777
	}`), &req)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if hexOf(req.Stake[:]) != stake {
		t.Errorf("stake = %x, want %s", req.Stake, stake)
	}
	if req.InvalidHereafter != 777 || len(req.Answers) != 3 {
		t.Fatalf("request = %+v", req)
	}
	for i, want := range []struct {
		index  uint16
		choice Choice
	}{{0, Yes}, {12, No}, {65535, Abstain}} {
		got := req.Answers[i]
		if hexOf(got.Action.TxHash[:]) != tx || got.Action.Index != want.index ||
			got.Choice != want.choice {
			t.Errorf("answer %d = %+v, want index %d choice %d",
				i, got, want.index, want.choice)
		}
	}
}

func TestAnswerRequestJSONRejectsMalformedInput(t *testing.T) {
	t.Parallel()
	const stake = "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
	const tx = "f6fd5fd1e2b0f8ee3b8d8c1e4a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1cb4c"
	for name, body := range map[string]string{
		"short stake":       `{"stake":"0a0b","answers":[{"action":"` + tx + `#0","choice":"yes"}]}`,
		"non-hex stake":     `{"stake":"` + stake[:54] + `zz","answers":[{"action":"` + tx + `#0","choice":"yes"}]}`,
		"no separator":      `{"stake":"` + stake + `","answers":[{"action":"` + tx + `","choice":"yes"}]}`,
		"short action hash": `{"stake":"` + stake + `","answers":[{"action":"abcd#0","choice":"yes"}]}`,
		"index too large":   `{"stake":"` + stake + `","answers":[{"action":"` + tx + `#65536","choice":"yes"}]}`,
		"negative index":    `{"stake":"` + stake + `","answers":[{"action":"` + tx + `#-1","choice":"yes"}]}`,
		"unknown choice":    `{"stake":"` + stake + `","answers":[{"action":"` + tx + `#0","choice":"maybe"}]}`,
		"numeric choice":    `{"stake":"` + stake + `","answers":[{"action":"` + tx + `#0","choice":1}]}`,
		"not an object":     `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var req AnswerRequest
			if err := json.Unmarshal([]byte(body), &req); err == nil {
				t.Fatalf("accepted %s as %+v", body, req)
			}
		})
	}
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }
