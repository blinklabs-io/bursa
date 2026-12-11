package cip204

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blinklabs-io/bursa/ui/internal/chain"
)

// NodeSource is the embedded node's history reader. *chain.Client satisfies it.
type NodeSource interface {
	AnswerWindows(
		ctx context.Context,
		credential [hashSize]byte,
		actions []chain.GovActionRef,
	) (map[chain.GovActionRef]chain.AnswerWindow, error)
}

type nodeChain struct{ src NodeSource }

// FromNode adapts the node's history reader to the builder's Chain.
func FromNode(src NodeSource) Chain { return nodeChain{src: src} }

// AnswerWindows asks the node about each action and returns the ones it knows.
func (n nodeChain) AnswerWindows(
	ctx context.Context,
	credential [hashSize]byte,
	actions []ActionID,
) (map[ActionID]Window, error) {
	refs := make([]chain.GovActionRef, len(actions))
	for i, id := range actions {
		refs[i] = chain.GovActionRef{TxHash: id.TxHash, Index: id.Index}
	}
	got, err := n.src.AnswerWindows(ctx, credential, refs)
	if err != nil {
		return nil, err
	}
	out := make(map[ActionID]Window, len(got))
	for ref, w := range got {
		out[ActionID{TxHash: ref.TxHash, Index: ref.Index}] = Window{
			Open:       w.Open,
			Registered: w.Registered,
			CloseSlot:  w.CloseSlot,
		}
	}
	return out, nil
}

// answerWire is the JSON form of an AnswerRequest.
type answerWire struct {
	Stake   string `json:"stake"`
	Answers []struct {
		Action string `json:"action"`
		Choice string `json:"choice"`
	} `json:"answers"`
	InvalidHereafter uint64 `json:"invalid_hereafter"`
}

var choiceNames = map[string]Choice{"no": No, "yes": Yes, "abstain": Abstain}

// UnmarshalJSON reads the wire form of an answer request:
// {"stake": "<56 hex>", "answers": [{"action": "<tx hash hex>#<index>",
// "choice": "yes"|"no"|"abstain"}], "invalid_hereafter": <slot>}.
func (r *AnswerRequest) UnmarshalJSON(b []byte) error {
	var w answerWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	stake, err := hex.DecodeString(w.Stake)
	if err != nil || len(stake) != hashSize {
		return fmt.Errorf("stake must be %d bytes of hex", hashSize)
	}
	out := AnswerRequest{InvalidHereafter: w.InvalidHereafter}
	copy(out.Stake[:], stake)
	for i, a := range w.Answers {
		id, err := parseActionID(a.Action)
		if err != nil {
			return fmt.Errorf("answer %d: %w", i, err)
		}
		choice, ok := choiceNames[a.Choice]
		if !ok {
			return fmt.Errorf(
				"answer %d: choice must be yes, no or abstain", i,
			)
		}
		out.Answers = append(out.Answers, Answer{Action: id, Choice: choice})
	}
	*r = out
	return nil
}

// parseActionID reads "<tx hash hex>#<index>", the form ActionID.String writes.
func parseActionID(s string) (ActionID, error) {
	var id ActionID
	hash, index, ok := strings.Cut(s, "#")
	if !ok {
		return id, fmt.Errorf("action id %q is not <tx hash>#<index>", s)
	}
	raw, err := hex.DecodeString(hash)
	if err != nil || len(raw) != actionSize {
		return id, fmt.Errorf("action id %q: tx hash must be %d bytes of hex", s, actionSize)
	}
	n, err := strconv.ParseUint(index, 10, 16)
	if err != nil {
		return id, fmt.Errorf("action id %q: index must be 0 to 65535", s)
	}
	copy(id.TxHash[:], raw)
	id.Index = uint16(n)
	return id, nil
}
