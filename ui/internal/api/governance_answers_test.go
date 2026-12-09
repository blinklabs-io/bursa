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

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/ui/internal/chain"
	"github.com/blinklabs-io/bursa/ui/internal/cip204"
	"github.com/blinklabs-io/bursa/ui/internal/spend"
	"github.com/blinklabs-io/bursa/ui/internal/supervisor"
)

type fakeAnswers struct {
	req cip204.AnswerRequest
	err error
}

func (f *fakeAnswers) Build(
	_ context.Context,
	req cip204.AnswerRequest,
) (spend.Preview, error) {
	f.req = req
	return spend.Preview{PendingID: "p-answer"}, f.err
}

func answersHandler(st Statuser, ga GovernanceAnswers) http.Handler {
	opts := []HandlerOption{}
	if ga != nil {
		opts = append(opts, WithGovernanceAnswers(ga))
	}
	return NewHandler(
		testSessionToken,
		st,
		&fakeVault{},
		&fakeWallet{},
		&fakeSpender{},
		&fakeSettings{},
		&fakeContacts{},
		nil,
		&fakePoolOps{},
		nil,
		&fakeMultiSig{},
		"preview",
		http.NotFoundHandler(),
		opts...)
}

const answerStake = "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"

func answerBody() string {
	return fmt.Sprintf(
		`{"stake":%q,"answers":[{"action":"%s#2","choice":"no"}],"invalid_hereafter":99}`,
		answerStake, strings.Repeat("ab", 32),
	)
}

func TestGovernanceAnswersBuildsAPendingTransaction(t *testing.T) {
	t.Parallel()
	fa := &fakeAnswers{}
	h := answersHandler(readyStatuser(), fa)

	rec := serveSurveyReq(h, http.MethodPost, "/wallet/governance/answers", answerBody())
	if rec.Code != http.StatusOK {
		t.Fatalf("POST = %d %s", rec.Code, rec.Body.String())
	}
	var pv spend.Preview
	if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if pv.PendingID != "p-answer" {
		t.Errorf("pending id = %q", pv.PendingID)
	}
	if hex.EncodeToString(fa.req.Stake[:]) != answerStake ||
		fa.req.InvalidHereafter != 99 || len(fa.req.Answers) != 1 ||
		hex.EncodeToString(fa.req.Answers[0].Action.TxHash[:]) != strings.Repeat("ab", 32) ||
		fa.req.Answers[0].Action.Index != 2 ||
		fa.req.Answers[0].Choice != cip204.No {
		t.Errorf("builder got %+v", fa.req)
	}
}

func TestGovernanceAnswersMapsErrorsToStatuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"unknown action", fmt.Errorf("x: %w", cip204.ErrActionNotFound), http.StatusNotFound},
		{"closed action", fmt.Errorf("x: %w", cip204.ErrActionClosed), http.StatusUnprocessableEntity},
		{"ineligible credential", fmt.Errorf("x: %w", cip204.ErrCredentialIneligible), http.StatusUnprocessableEntity},
		{"unknown close", fmt.Errorf("x: %w", cip204.ErrWindowUnknown), http.StatusServiceUnavailable},
		{"history unavailable", fmt.Errorf("x: %w", chain.ErrAnswerHistoryUnavailable), http.StatusServiceUnavailable},
		{"wallet changed", spend.ErrWalletChanged, http.StatusConflict},
		{"invalid request", fmt.Errorf("%w: %w", spend.ErrInvalidRequest, cip204.ErrDuplicate), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := answersHandler(readyStatuser(), &fakeAnswers{err: tc.err})
			rec := serveSurveyReq(h, http.MethodPost, "/wallet/governance/answers", answerBody())
			if rec.Code != tc.want {
				t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
		})
	}
}

func TestGovernanceAnswersRejectsABadBodyWithoutBuilding(t *testing.T) {
	t.Parallel()
	fa := &fakeAnswers{err: errors.New("must not be called")}
	h := answersHandler(readyStatuser(), fa)
	rec := serveSurveyReq(h, http.MethodPost, "/wallet/governance/answers",
		`{"stake":"00","answers":[]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if len(fa.req.Answers) != 0 {
		t.Fatalf("builder was called with %+v", fa.req)
	}
}

func TestGovernanceAnswersNeedsASyncedNodeAndAService(t *testing.T) {
	t.Parallel()
	syncing := fakeStatuser{s: supervisor.Status{State: supervisor.StateSyncing}}
	h := answersHandler(syncing, &fakeAnswers{})
	rec := serveSurveyReq(h, http.MethodPost, "/wallet/governance/answers", answerBody())
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("syncing node: status = %d, want 503", rec.Code)
	}
	h = answersHandler(readyStatuser(), nil)
	rec = serveSurveyReq(h, http.MethodPost, "/wallet/governance/answers", answerBody())
	if rec.Code != http.StatusNotFound {
		t.Errorf("no service: status = %d, want 404", rec.Code)
	}
}
