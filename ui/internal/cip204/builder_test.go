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
	"errors"
	"sync"
	"testing"

	"github.com/blinklabs-io/bursa/ui/internal/spend"
	"github.com/blinklabs-io/gouroboros/cbor"
)

type fakeBuilder struct {
	mu         sync.Mutex
	credential [28]byte
	credErr    error
	buildErr   error
	reqs       []spend.MetadataRequest
}

func (f *fakeBuilder) WalletCredential(kind spend.SignerKind) ([28]byte, error) {
	if kind != spend.SignerStake {
		return [28]byte{}, errors.New("builder asked for a key other than the stake key")
	}
	return f.credential, f.credErr
}

func (f *fakeBuilder) BuildMetadata(
	_ context.Context,
	req spend.MetadataRequest,
) (spend.Preview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	return spend.Preview{PendingID: "p1"}, f.buildErr
}

type fakeChain struct {
	mu      sync.Mutex
	windows map[ActionID]Window
	err     error
	calls   int
	gotCred [28]byte
	gotIDs  []ActionID
}

func (f *fakeChain) AnswerWindows(
	_ context.Context,
	credential [28]byte,
	actions []ActionID,
) (map[ActionID]Window, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.gotCred = credential
	f.gotIDs = append([]ActionID(nil), actions...)
	return f.windows, f.err
}

const (
	walletStake = "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
	closeA      = uint64(200_000_000)
	closeB      = uint64(200_500_000)
	closeC      = uint64(201_000_000)
)

// builderFixture wires a wallet whose stake key hash is walletStake to a chain
// that knows the three mainnet actions, closing at closeA, closeB and closeC.
func builderFixture(t *testing.T) (*Service, *fakeBuilder, *fakeChain, Record) {
	t.Helper()
	rec := mainnetRecord(t)
	rec.Stake = stakeHash(t, walletStake)
	b := &fakeBuilder{credential: rec.Stake}
	c := &fakeChain{windows: map[ActionID]Window{
		rec.Answers[0].Action: {Open: true, Registered: true, CloseSlot: closeB},
		rec.Answers[1].Action: {Open: true, Registered: true, CloseSlot: closeA},
		rec.Answers[2].Action: {Open: true, Registered: true, CloseSlot: closeC},
	}}
	return NewService(b, c), b, c, rec
}

// expectedValue is the mainnet record's bytes with the wallet's stake key hash
// in place of the original holder's: an oracle that does not pass through Encode.
func expectedValue(t *testing.T, stake string) []byte {
	t.Helper()
	_, aux := mainnetTx(t)
	prefix := []byte{0xa1, 0x19, 0x06, 0x9f} // {1695:
	if !bytes.HasPrefix(aux, prefix) {
		t.Fatalf("auxiliary data %x lacks the label prefix", aux[:8])
	}
	old := mustHex(t, mainnetStake)
	if bytes.Count(aux, old) != 1 {
		t.Fatal("mainnet stake hash does not occur exactly once")
	}
	return bytes.Replace(aux[len(prefix):], old, mustHex(t, stake), 1)
}

func TestBuildCarriesTheRecordUnderLabel1695(t *testing.T) {
	t.Parallel()
	s, b, c, rec := builderFixture(t)

	pv, err := s.Build(context.Background(), AnswerRequest{
		Stake: rec.Stake, Answers: rec.Answers,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if pv.PendingID != "p1" {
		t.Fatalf("preview = %+v, want the builder's preview", pv)
	}
	if len(b.reqs) != 1 {
		t.Fatalf("BuildMetadata called %d times, want 1", len(b.reqs))
	}
	req := b.reqs[0]
	if req.Label != 1695 {
		t.Errorf("label = %d, want 1695", req.Label)
	}
	if req.Signer != spend.SignerStake {
		t.Errorf("signer = %q, want the stake key", req.Signer)
	}
	if req.ExpectedSignerCredential != rec.Stake {
		t.Errorf("expected credential = %x, want %x", req.ExpectedSignerCredential, rec.Stake)
	}
	got, err := cbor.Encode(req.Value)
	if err != nil {
		t.Fatal(err)
	}
	if want := expectedValue(t, walletStake); !bytes.Equal(got, want) {
		t.Fatalf("record = %x\nwant     %x", got, want)
	}
	// The chain was asked about this credential and exactly these actions, in
	// answer order, in one call.
	if c.calls != 1 || c.gotCred != rec.Stake || len(c.gotIDs) != 3 {
		t.Fatalf("chain calls = %d cred %x ids %v", c.calls, c.gotCred, c.gotIDs)
	}
	for i, a := range rec.Answers {
		if c.gotIDs[i] != a.Action {
			t.Errorf("chain id %d = %v, want %v", i, c.gotIDs[i], a.Action)
		}
	}
}

// invalid_hereafter = S makes a transaction valid only in slots below S, and an
// answer counts when its block lies before the closing slot, so S may equal the
// earliest close but not exceed it.
func TestBuildBoundsValidityByTheEarliestClose(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		bound uint64
		want  uint64 // 0: rejected
	}{
		{"default is the earliest close", 0, closeA},
		{"exactly the earliest close", closeA, closeA},
		{"one slot before", closeA - 1, closeA - 1},
		{"one slot after", closeA + 1, 0},
		{"the latest close", closeC, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, b, _, rec := builderFixture(t)
			_, err := s.Build(context.Background(), AnswerRequest{
				Stake: rec.Stake, Answers: rec.Answers, InvalidHereafter: tc.bound,
			})
			if tc.want == 0 {
				if !errors.Is(err, spend.ErrInvalidRequest) {
					t.Fatalf("err = %v, want ErrInvalidRequest", err)
				}
				if len(b.reqs) != 0 {
					t.Fatal("BuildMetadata ran for a bound past the earliest close")
				}
				return
			}
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			if got := b.reqs[0].InvalidHereafter; got != tc.want {
				t.Fatalf("InvalidHereafter = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestBuildRefusesAnswersThatWouldNotCount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(rec Record, w map[ActionID]Window)
		is     error
	}{
		{"action not on chain", func(rec Record, w map[ActionID]Window) { delete(w, rec.Answers[2].Action) }, ErrActionNotFound},
		{"action closed", func(rec Record, w map[ActionID]Window) {
			x := w[rec.Answers[1].Action]
			x.Open = false
			w[rec.Answers[1].Action] = x
		}, ErrActionClosed},
		{"credential not registered first", func(rec Record, w map[ActionID]Window) {
			x := w[rec.Answers[2].Action]
			x.Registered = false
			w[rec.Answers[2].Action] = x
		}, ErrCredentialIneligible},
		{"closing slot unknown", func(rec Record, w map[ActionID]Window) {
			x := w[rec.Answers[0].Action]
			x.CloseSlot = 0
			w[rec.Answers[0].Action] = x
		}, ErrWindowUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, b, c, rec := builderFixture(t)
			tc.mutate(rec, c.windows)
			_, err := s.Build(context.Background(), AnswerRequest{
				Stake: rec.Stake, Answers: rec.Answers,
			})
			if !errors.Is(err, tc.is) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
			if len(b.reqs) != 0 {
				t.Fatal("BuildMetadata ran although one answer would not count")
			}
		})
	}
}

func TestBuildRefusesBadRequests(t *testing.T) {
	t.Parallel()
	t.Run("no answers", func(t *testing.T) {
		t.Parallel()
		s, b, c, rec := builderFixture(t)
		_, err := s.Build(context.Background(), AnswerRequest{Stake: rec.Stake})
		if !errors.Is(err, spend.ErrInvalidRequest) || c.calls != 0 || len(b.reqs) != 0 {
			t.Fatalf("err = %v, chain calls %d, builds %d", err, c.calls, len(b.reqs))
		}
	})
	t.Run("same action twice", func(t *testing.T) {
		t.Parallel()
		s, b, c, rec := builderFixture(t)
		twice := append([]Answer{}, rec.Answers...)
		twice = append(twice, Answer{Action: rec.Answers[0].Action, Choice: No})
		_, err := s.Build(context.Background(), AnswerRequest{Stake: rec.Stake, Answers: twice})
		if !errors.Is(err, ErrDuplicate) || !errors.Is(err, spend.ErrInvalidRequest) {
			t.Fatalf("err = %v, want ErrDuplicate", err)
		}
		if c.calls != 0 || len(b.reqs) != 0 {
			t.Fatalf("chain calls %d, builds %d", c.calls, len(b.reqs))
		}
	})
	t.Run("unknown choice", func(t *testing.T) {
		t.Parallel()
		s, b, _, rec := builderFixture(t)
		bad := append([]Answer{}, rec.Answers...)
		bad[0].Choice = 9
		_, err := s.Build(context.Background(), AnswerRequest{Stake: rec.Stake, Answers: bad})
		if !errors.Is(err, spend.ErrInvalidRequest) || len(b.reqs) != 0 {
			t.Fatalf("err = %v, builds %d", err, len(b.reqs))
		}
	})
}

// The stake credential the holder was shown is the one the record names and the
// transaction is signed for; if the wallet moved on, nothing is built or asked.
func TestBuildRejectsAChangedAccount(t *testing.T) {
	t.Parallel()
	s, b, c, rec := builderFixture(t)
	shown := rec.Stake
	shown[0] ^= 0xff
	_, err := s.Build(context.Background(), AnswerRequest{Stake: shown, Answers: rec.Answers})
	if !errors.Is(err, spend.ErrWalletChanged) {
		t.Fatalf("err = %v, want ErrWalletChanged", err)
	}
	if c.calls != 0 || len(b.reqs) != 0 {
		t.Fatalf("chain calls %d, builds %d", c.calls, len(b.reqs))
	}
}

func TestBuildPropagatesCollaboratorErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	t.Run("no wallet", func(t *testing.T) {
		t.Parallel()
		s, b, _, rec := builderFixture(t)
		b.credErr = spend.ErrNoWallet
		if _, err := s.Build(context.Background(), AnswerRequest{Stake: rec.Stake, Answers: rec.Answers}); !errors.Is(err, spend.ErrNoWallet) {
			t.Fatalf("err = %v, want ErrNoWallet", err)
		}
	})
	t.Run("chain", func(t *testing.T) {
		t.Parallel()
		s, b, c, rec := builderFixture(t)
		c.err = boom
		if _, err := s.Build(context.Background(), AnswerRequest{Stake: rec.Stake, Answers: rec.Answers}); !errors.Is(err, boom) || len(b.reqs) != 0 {
			t.Fatalf("err = %v, builds %d", err, len(b.reqs))
		}
	})
	t.Run("builder", func(t *testing.T) {
		t.Parallel()
		s, b, _, rec := builderFixture(t)
		b.buildErr = spend.ErrWalletChanged
		if _, err := s.Build(context.Background(), AnswerRequest{Stake: rec.Stake, Answers: rec.Answers}); !errors.Is(err, spend.ErrWalletChanged) {
			t.Fatalf("err = %v, want ErrWalletChanged", err)
		}
	})
}
