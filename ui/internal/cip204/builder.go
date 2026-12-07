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
	"errors"
	"fmt"

	"github.com/blinklabs-io/bursa/ui/internal/spend"
)

// Errors the builder reports for an answer the chain read path says would not
// count. Each wraps the offending action.
var (
	ErrActionNotFound       = errors.New("cip204: governance action not found")
	ErrActionClosed         = errors.New("cip204: governance action no longer accepts answers")
	ErrCredentialIneligible = errors.New(
		"cip204: stake credential was not registered before the action and since",
	)
	ErrWindowUnknown = errors.New("cip204: action closing slot is unknown")
	ErrDuplicate     = errors.New("cip204: action answered twice in one record")
)

// MetadataBuilder is the wallet's transaction builder. *spend.Service satisfies
// it; the built transaction is confirmed through the spend flow.
type MetadataBuilder interface {
	WalletCredential(kind spend.SignerKind) ([28]byte, error)
	BuildMetadata(
		ctx context.Context,
		req spend.MetadataRequest,
	) (spend.Preview, error)
}

// Window is what the chain read path knows about answering one action with one
// stake credential.
type Window struct {
	// Open is true while the ledger still accepts votes on the action: before
	// the start of the first epoch in which it accepts none.
	Open bool
	// Registered is true when the credential was registered before the action
	// was submitted and has stayed registered since.
	Registered bool
	// CloseSlot is the first slot of the action's closing epoch. A block carrying
	// an answer must lie before it.
	CloseSlot uint64
}

// Chain supplies action eligibility. An action it does not return is treated
// as not found.
type Chain interface {
	AnswerWindows(
		ctx context.Context,
		credential [hashSize]byte,
		actions []ActionID,
	) (map[ActionID]Window, error)
}

// Service builds CIP-204 answer transactions for the active wallet.
type Service struct {
	builder MetadataBuilder
	chain   Chain
}

// NewService builds a service over the wallet's builder and the chain read path.
func NewService(b MetadataBuilder, c Chain) *Service {
	return &Service{builder: b, chain: c}
}

// AnswerRequest answers one or more governance actions in one transaction.
type AnswerRequest struct {
	// Stake is the stake key hash the caller showed the holder. It must still be
	// the active wallet's, or the build fails with spend.ErrWalletChanged.
	Stake   [hashSize]byte
	Answers []Answer
	// InvalidHereafter is the transaction's validity upper bound. It may not
	// exceed the earliest closing slot among the answered actions. Zero uses
	// that slot.
	InvalidHereafter uint64
}

// Build checks each answer against the chain read path and builds one
// metadata transaction carrying the whole record, signed for by the wallet's
// stake key and valid no later than the earliest action closes.
func (s *Service) Build(
	ctx context.Context,
	req AnswerRequest,
) (spend.Preview, error) {
	credential, err := s.builder.WalletCredential(spend.SignerStake)
	if err != nil {
		return spend.Preview{}, err
	}
	if credential != req.Stake {
		return spend.Preview{}, spend.ErrWalletChanged
	}
	rec := Record{Stake: credential, Answers: req.Answers}
	md, err := Encode(rec)
	if err != nil {
		return spend.Preview{}, fmt.Errorf("%w: %w", spend.ErrInvalidRequest, err)
	}
	actions := make([]ActionID, len(req.Answers))
	seen := make(map[ActionID]struct{}, len(req.Answers))
	for i, a := range req.Answers {
		if _, dup := seen[a.Action]; dup {
			return spend.Preview{}, fmt.Errorf(
				"%w: %w: %s",
				spend.ErrInvalidRequest,
				ErrDuplicate,
				a.Action,
			)
		}
		seen[a.Action] = struct{}{}
		actions[i] = a.Action
	}
	windows, err := s.chain.AnswerWindows(ctx, credential, actions)
	if err != nil {
		return spend.Preview{}, err
	}
	var earliest uint64
	for _, id := range actions {
		w, ok := windows[id]
		switch {
		case !ok:
			return spend.Preview{}, fmt.Errorf("%w: %s", ErrActionNotFound, id)
		case !w.Open:
			return spend.Preview{}, fmt.Errorf("%w: %s", ErrActionClosed, id)
		case !w.Registered:
			return spend.Preview{}, fmt.Errorf("%w: %s", ErrCredentialIneligible, id)
		case w.CloseSlot == 0:
			return spend.Preview{}, fmt.Errorf("%w: %s", ErrWindowUnknown, id)
		}
		if earliest == 0 || w.CloseSlot < earliest {
			earliest = w.CloseSlot
		}
	}
	bound := req.InvalidHereafter
	switch {
	case bound == 0:
		bound = earliest
	case bound > earliest:
		return spend.Preview{}, fmt.Errorf(
			"%w: validity upper bound %d is after the earliest action close %d",
			spend.ErrInvalidRequest,
			bound,
			earliest,
		)
	}
	return s.builder.BuildMetadata(ctx, spend.MetadataRequest{
		Label:                    Label,
		Value:                    md,
		Signer:                   spend.SignerStake,
		ExpectedSignerCredential: credential,
		InvalidHereafter:         bound,
	})
}
