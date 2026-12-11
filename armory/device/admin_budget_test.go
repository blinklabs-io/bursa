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

package device

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// budgetFixture is a service with a fixed clock, a valid encrypted cold
// import, and a corrupted copy of another that fails the AEAD check under a
// challenge that stays valid.
type budgetFixture struct {
	s     *Service
	chip  *countingChip
	now   *time.Time
	valid []byte
	bad   []byte
}

func newBudgetFixture(t *testing.T) *budgetFixture {
	t.Helper()

	s, fake := newTestService(t)
	now := time.Now()
	s.now = func() time.Time { return now }

	raw := []byte(
		`{"cold_key_id":551878673,"signing_key":"` +
			coldKeyHex(coldSeed) + `"}`,
	)
	valid := encryptAdminTestRequest(t, s, RouteProvisionCold, raw)

	var req EncryptedAdminRequest
	if err := json.Unmarshal(
		encryptAdminTestRequest(t, s, RouteProvisionCold, raw),
		&req,
	); err != nil {
		t.Fatal(err)
	}
	req.Ciphertext[0] ^= 0xff
	bad, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}

	chip := &countingChip{Chip: fake}
	s.chip = chip

	return &budgetFixture{s: s, chip: chip, now: &now, valid: valid, bad: bad}
}

func (f *budgetFixture) post(t *testing.T, wire []byte) (int, string) {
	t.Helper()

	code, body := rawPost(f.s.Handler(), RouteProvisionCold, wire)

	return code, string(body)
}

func (f *budgetFixture) fail(t *testing.T) {
	t.Helper()

	code, body := f.post(t, f.bad)
	if code != http.StatusBadRequest ||
		!strings.Contains(body, "invalid encrypted admin request") {
		t.Fatalf("failing request within budget: %d %s", code, body)
	}
}

func TestEncryptedAdminFailureBudgetRefusesBeforeChipWork(t *testing.T) {
	t.Parallel()

	f := newBudgetFixture(t)
	proofs := f.s.proofCount

	for range adminFailureBurst {
		f.fail(t)
	}

	calls := f.chip.calls.Load()
	if calls == 0 {
		t.Fatal("failing attempts did not reach the chip")
	}

	for _, wire := range [][]byte{f.bad, f.valid} {
		code, body := f.post(t, wire)
		if code != http.StatusBadRequest ||
			!strings.Contains(body, errAdminFailuresBusy.Error()) {
			t.Fatalf("request over failure budget: %d %s", code, body)
		}
	}

	if got := f.chip.calls.Load(); got != calls {
		t.Fatalf("refused requests made %d chip calls", got-calls)
	}
	if f.s.proofCount != proofs {
		t.Fatalf("identity proof count %d, want %d", f.s.proofCount, proofs)
	}
}

func TestEncryptedAdminFailureBudgetResetsAfterWindow(t *testing.T) {
	t.Parallel()

	f := newBudgetFixture(t)
	for range adminFailureBurst {
		f.fail(t)
	}

	if code, body := f.post(t, f.bad); code != http.StatusBadRequest ||
		!strings.Contains(body, errAdminFailuresBusy.Error()) {
		t.Fatalf("request over failure budget: %d %s", code, body)
	}

	*f.now = f.now.Add(adminFailureWindow)
	f.fail(t)
}

func TestEncryptedAdminValidRequestSucceedsWithinFailureBudget(t *testing.T) {
	t.Parallel()

	f := newBudgetFixture(t)
	for range adminFailureBurst - 1 {
		f.fail(t)
	}

	if code, body := f.post(t, f.valid); code != http.StatusOK {
		t.Fatalf("valid request after failures: %d %s", code, body)
	}
}

func TestEncryptedAdminInvalidChallengeNotCountedAgainstFailureBudget(
	t *testing.T,
) {
	t.Parallel()

	f := newBudgetFixture(t)

	var req EncryptedAdminRequest
	if err := json.Unmarshal(f.bad, &req); err != nil {
		t.Fatal(err)
	}
	// a challenge the device never issued: its MAC does not verify
	req.Challenge[len(req.Challenge)-1] ^= 0xff
	unissued, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}

	for range adminFailureBurst {
		code, body := f.post(t, unissued)
		if code != http.StatusBadRequest ||
			!strings.Contains(body, "unknown or used challenge") {
			t.Fatalf("unissued challenge: %d %s", code, body)
		}
	}

	if code, body := f.post(t, f.valid); code != http.StatusOK {
		t.Fatalf("valid request after unissued challenges: %d %s", code, body)
	}
}

// An encrypted request that opens but fails admin authentication still spends
// the failure budget: each one ran the key exchange and the chip lookup.
func TestEncryptedAdminUnauthorizedCountedAgainstFailureBudget(t *testing.T) {
	t.Parallel()

	s, _ := newHostAuthService(t)
	unsigned := func() []byte {
		// each request takes identity proofs; keep that separate limit
		// out of the way so only the admin failure budget is exercised
		s.mu.Lock()
		s.proofCount = 0
		s.mu.Unlock()

		return encryptAdminTestRequest(
			t,
			s,
			RouteProvisionCold,
			jsonOf(t, requestFor(t, s, RouteProvisionCold)),
		)
	}

	for range adminFailureBurst {
		code, body := rawPost(s.Handler(), RouteProvisionCold, unsigned())
		if code != http.StatusBadRequest ||
			!strings.Contains(string(body), errHostKeyUnknown.Error()) {
			t.Fatalf("unsigned request within budget: %d %s", code, body)
		}
	}

	code, body := rawPost(s.Handler(), RouteProvisionCold, unsigned())
	if code != http.StatusBadRequest ||
		!strings.Contains(string(body), errAdminFailuresBusy.Error()) {
		t.Fatalf("unsigned request over failure budget: %d %s", code, body)
	}
}

// A failure recorded after the window has expired opens a new window and
// counts there, rather than landing in the expired one and being cleared.
func TestEncryptedAdminFailureAfterWindowExpiryCountsInNewWindow(t *testing.T) {
	t.Parallel()

	f := newBudgetFixture(t)
	f.s.adminFailWindow = f.now.Add(-adminFailureWindow)
	f.s.adminFailCount = adminFailureBurst - 1

	f.s.countAdminFailure()

	if f.s.adminFailCount != 1 || !f.s.adminFailWindow.Equal(*f.now) {
		t.Fatalf(
			"failure after expiry: count %d window %v, want 1 at %v",
			f.s.adminFailCount,
			f.s.adminFailWindow,
			*f.now,
		)
	}
}

// An authorized encrypted request whose operation fails cost the same
// key-exchange and chip work as one that fails to open, so it is counted.
func TestEncryptedAdminFailedOperationCountedAgainstFailureBudget(t *testing.T) {
	t.Parallel()

	f := newBudgetFixture(t)
	// each opened request spends its challenge, so seal a fresh one per
	// attempt against the fake chip the fixture wraps, and keep the
	// separate identity-proof limit out of the way
	outOfRange := func() []byte {
		f.s.chip = f.chip.Chip
		defer func() { f.s.chip = f.chip }()
		f.s.mu.Lock()
		f.s.proofCount = 0
		f.s.mu.Unlock()

		return encryptAdminTestRequest(
			t,
			f.s,
			RouteProvisionCold,
			[]byte(
				`{"cold_key_id":1,"signing_key":"`+coldKeyHex(coldSeed)+`"}`,
			),
		)
	}

	for range adminFailureBurst {
		code, body := f.post(t, outOfRange())
		if code != http.StatusBadRequest ||
			!strings.Contains(body, "cold key id outside the cold key range") {
			t.Fatalf("failing operation within budget: %d %s", code, body)
		}
	}

	code, body := f.post(t, f.valid)
	if code != http.StatusBadRequest ||
		!strings.Contains(body, errAdminFailuresBusy.Error()) {
		t.Fatalf("request over failure budget: %d %s", code, body)
	}
}
