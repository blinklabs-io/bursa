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

package chain

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// The tables mirror the subset of Dingo's metadata schema AnswerWindows reads,
// as Dingo's sqlite migrations create it: a proposal's drop epoch lives in the
// governance_proposal_drop companion table, and its transaction's position in
// the transaction table.
var answerSchema = []string{
	`CREATE TABLE governance_proposal (
		id integer PRIMARY KEY AUTOINCREMENT,
		tx_hash blob NOT NULL,
		action_index integer NOT NULL,
		proposed_epoch integer NOT NULL,
		expires_epoch integer NOT NULL,
		enacted_epoch integer,
		ratified_epoch integer,
		expired_epoch integer,
		added_slot integer NOT NULL,
		deleted_slot integer
	)`,
	`CREATE TABLE governance_proposal_drop (
		proposal_id integer PRIMARY KEY,
		dropped_epoch integer,
		dropped_slot integer
	)`,
	`CREATE TABLE epoch (
		id integer PRIMARY KEY,
		epoch_id integer NOT NULL,
		start_slot integer NOT NULL,
		length_in_slots integer NOT NULL
	)`,
	`CREATE TABLE "transaction" (
		id integer PRIMARY KEY AUTOINCREMENT,
		hash blob,
		slot integer,
		block_index integer
	)`,
	`CREATE UNIQUE INDEX idx_transaction_hash ON "transaction"(hash)`,
	`CREATE TABLE certs (
		id integer PRIMARY KEY AUTOINCREMENT,
		transaction_id integer,
		cert_index integer
	)`,
	`CREATE TABLE account_import_baseline (
		credential_tag integer NOT NULL DEFAULT 0,
		staking_key blob NOT NULL,
		pool blob,
		drep blob,
		drep_type integer DEFAULT 0,
		active numeric NOT NULL DEFAULT true,
		added_slot integer NOT NULL DEFAULT 0,
		PRIMARY KEY (credential_tag, staking_key)
	)`,
}

var fixtureRegistrationTables = []string{
	"registration",
	"stake_registration",
	"stake_registration_delegation",
	"stake_vote_registration_delegation",
	"vote_registration_delegation",
}

var fixtureDeregistrationTables = []string{
	"deregistration",
	"stake_deregistration",
}

type answerFixture struct {
	t      *testing.T
	db     *sql.DB
	client *Client
}

func newAnswerFixture(t *testing.T) *answerFixture {
	t.Helper()
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "metadata.sqlite"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	stmts := append([]string{}, answerSchema...)
	for _, table := range append(
		append([]string{}, fixtureRegistrationTables...),
		fixtureDeregistrationTables...,
	) {
		stmts = append(stmts, `CREATE TABLE `+table+` (
			id integer PRIMARY KEY,
			credential_tag integer,
			staking_key blob,
			added_slot integer,
			certificate_id integer
		)`)
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	f := &answerFixture{t: t, db: db, client: &Client{dingoDataDir: dir}}
	// Epochs 500 (slots 1000-1999) and 501 (2000-2999); 501 is current.
	f.exec(`INSERT INTO epoch (epoch_id, start_slot, length_in_slots) VALUES (500, 1000, 1000), (501, 2000, 1000)`)
	return f
}

func (f *answerFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func answerAction(b byte) GovActionRef {
	var ref GovActionRef
	for i := range ref.TxHash {
		ref.TxHash[i] = b
	}
	return ref
}

type fixtureProposal struct {
	action      GovActionRef
	expires     int
	enacted     any
	ratified    any
	dropped     any
	slot, txIdx any
	deletedSlot any
}

// insert runs an INSERT and returns the new row's id.
func (f *answerFixture) insert(q string, args ...any) int64 {
	f.t.Helper()
	res, err := f.db.Exec(q, args...)
	if err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		f.t.Fatalf("%s: last insert id: %v", q, err)
	}
	return id
}

// proposal records a governance action. Its submitting transaction is
// recorded with its index in the block when txIdx is set, and left out of
// the transaction table, as for a snapshot-imported action, when it is not.
func (f *answerFixture) proposal(p fixtureProposal) {
	f.t.Helper()
	if p.slot == nil {
		p.slot = 1100
	}
	id := f.insert(`INSERT INTO governance_proposal
		(tx_hash, action_index, proposed_epoch, expires_epoch, enacted_epoch,
		 ratified_epoch, added_slot, deleted_slot)
		VALUES (?, ?, 500, ?, ?, ?, ?, ?)`,
		p.action.TxHash[:], p.action.Index, p.expires, p.enacted, p.ratified,
		p.slot, p.deletedSlot)
	if p.dropped != nil {
		f.exec(`INSERT INTO governance_proposal_drop
			(proposal_id, dropped_epoch, dropped_slot) VALUES (?, ?, ?)`,
			id, p.dropped, p.slot)
	}
	if p.txIdx != nil {
		f.exec(`INSERT OR IGNORE INTO "transaction" (hash, slot, block_index)
			VALUES (?, ?, ?)`, p.action.TxHash[:], p.slot, p.txIdx)
	}
}

// tx records a transaction at a position: its slot and its index in the
// block. It returns the transaction's id.
func (f *answerFixture) tx(slot, blockIndex int) int64 {
	f.t.Helper()
	return f.insert(`INSERT INTO "transaction" (slot, block_index) VALUES (?, ?)`,
		slot, blockIndex)
}

// event records a registration or deregistration certificate at a position:
// slot, then the transaction's index in its block, then the certificate's.
func (f *answerFixture) event(
	table string,
	cred [28]byte,
	slot, blockIndex, certIndex int,
) {
	f.t.Helper()
	f.certEvent(table, cred, slot, f.tx(slot, blockIndex), certIndex)
}

// certEvent records a registration or deregistration certificate at a given
// index in an already recorded transaction.
func (f *answerFixture) certEvent(
	table string,
	cred [28]byte,
	slot int,
	txID int64,
	certIndex int,
) {
	f.t.Helper()
	certID := f.insert(`INSERT INTO certs (transaction_id, cert_index) VALUES (?, ?)`,
		txID, certIndex)
	f.exec(`INSERT INTO `+table+`
		(credential_tag, staking_key, added_slot, certificate_id) VALUES (0, ?, ?, ?)`,
		cred[:], slot, certID)
}

func (f *answerFixture) window(
	cred [28]byte,
	action GovActionRef,
) (AnswerWindow, bool, error) {
	f.t.Helper()
	got, err := f.client.AnswerWindows(context.Background(), cred, []GovActionRef{action})
	w, ok := got[action]
	return w, ok, err
}

func answerCred(b byte) [28]byte {
	var c [28]byte
	for i := range c {
		c[i] = b
	}
	return c
}

func TestAnswerWindowsEligibility(t *testing.T) {
	t.Parallel()
	cred := answerCred(7)
	other := answerCred(8)
	act := answerAction(1)
	// The action is submitted at slot 1100 as transaction 5 of its block.
	submitted := fixtureProposal{action: act, expires: 502, slot: 1100, txIdx: 5}

	tests := []struct {
		name   string
		setup  func(f *answerFixture)
		want   AnswerWindow
		wantOK bool
	}{
		{
			name: "registered before in an earlier slot stays registered",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 900, 0, 0)
			},
			// expires 502 closes at the start of 503: 2000 + 2*1000.
			want:   AnswerWindow{Open: true, Registered: true, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "registered in an earlier transaction of the same block counts",
			setup: func(f *answerFixture) {
				f.event("registration", cred, 1100, 4, 0)
			},
			want:   AnswerWindow{Open: true, Registered: true, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "registered in the same transaction is too late",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 1100, 5, 0)
			},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "registered after the action is too late",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 1100, 6, 0)
			},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name:   "never registered",
			setup:  func(*answerFixture) {},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "deregistering and registering again does not restore eligibility",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 900, 0, 0)
				f.event("stake_deregistration", cred, 1500, 0, 0)
				f.event("stake_registration_delegation", cred, 1600, 0, 0)
			},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "deregistering in the submitting transaction interrupts registration",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 900, 0, 0)
				f.event("deregistration", cred, 1100, 5, 1)
			},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "a deregistration before the registration is history",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 100, 0, 0)
				f.event("stake_deregistration", cred, 200, 0, 0)
				f.event("vote_registration_delegation", cred, 300, 0, 0)
			},
			want:   AnswerWindow{Open: true, Registered: true, CloseSlot: 4000},
			wantOK: true,
		},
		{
			// The tables are read registrations first, so only the
			// certificate index puts this deregistration before the
			// registration that follows it in the same transaction.
			name: "certificates in one earlier transaction apply in certificate order",
			setup: func(f *answerFixture) {
				f.event("stake_registration", cred, 900, 0, 0)
				tx := f.tx(1000, 0)
				f.certEvent("stake_registration_delegation", cred, 1000, tx, 1)
				f.certEvent("stake_deregistration", cred, 1000, tx, 0)
			},
			want:   AnswerWindow{Open: true, Registered: true, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "a deregistration after a registration in one transaction interrupts it",
			setup: func(f *answerFixture) {
				tx := f.tx(1000, 0)
				f.certEvent("stake_registration", cred, 1000, tx, 0)
				f.certEvent("deregistration", cred, 1000, tx, 1)
			},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
		{
			name: "another credential's registration does not count",
			setup: func(f *answerFixture) {
				f.event("stake_registration", other, 900, 0, 0)
			},
			want:   AnswerWindow{Open: true, Registered: false, CloseSlot: 4000},
			wantOK: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAnswerFixture(t)
			f.proposal(submitted)
			tc.setup(f)
			got, ok, err := f.window(cred, act)
			if err != nil {
				t.Fatalf("AnswerWindows: %v", err)
			}
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("window = %+v (found %v), want %+v (found %v)",
					got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestAnswerWindowsClosing(t *testing.T) {
	t.Parallel()
	cred := answerCred(7)
	act := answerAction(1)
	tests := []struct {
		name string
		p    fixtureProposal
		want AnswerWindow
	}{
		{
			name: "open through the last lifetime epoch",
			p:    fixtureProposal{expires: 501},
			// Epoch 501 is current and the last that takes votes; 502 starts at 3000.
			want: AnswerWindow{Open: true, Registered: true, CloseSlot: 3000},
		},
		{
			name: "closed in the epoch after the lifetime",
			p:    fixtureProposal{expires: 500},
			want: AnswerWindow{Open: false, Registered: true, CloseSlot: 2000},
		},
		{
			name: "ratified into the current epoch takes no more answers",
			p:    fixtureProposal{expires: 510, ratified: 501},
			want: AnswerWindow{Open: false, Registered: true, CloseSlot: 2000},
		},
		{
			name: "enacted before the lifetime ends",
			p:    fixtureProposal{expires: 510, enacted: 501},
			want: AnswerWindow{Open: false, Registered: true, CloseSlot: 2000},
		},
		{
			name: "dropped before the lifetime ends",
			p:    fixtureProposal{expires: 510, dropped: 500},
			want: AnswerWindow{Open: false, Registered: true, CloseSlot: 1000},
		},
		{
			name: "ratified earlier than the lifetime still closes at the ratified epoch",
			p:    fixtureProposal{expires: 510, ratified: 500, dropped: 501},
			want: AnswerWindow{Open: false, Registered: true, CloseSlot: 1000},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAnswerFixture(t)
			tc.p.action = act
			tc.p.slot, tc.p.txIdx = 1100, 5
			f.proposal(tc.p)
			f.event("stake_registration", cred, 900, 0, 0)
			got, ok, err := f.window(cred, act)
			if err != nil || !ok {
				t.Fatalf("AnswerWindows: found %v, err %v", ok, err)
			}
			if got != tc.want {
				t.Fatalf("window = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAnswerWindowsOmitsUnknownAndRemovedActions(t *testing.T) {
	t.Parallel()
	cred := answerCred(7)
	f := newAnswerFixture(t)
	f.proposal(fixtureProposal{
		action: answerAction(1), expires: 502, slot: 1100, txIdx: 5,
		deletedSlot: 1200,
	})
	f.proposal(fixtureProposal{
		action: answerAction(2), expires: 502, slot: 1100, txIdx: 5,
	})
	f.event("stake_registration", cred, 900, 0, 0)
	got, err := f.client.AnswerWindows(
		context.Background(), cred,
		[]GovActionRef{answerAction(1), answerAction(2), answerAction(3)},
	)
	if err != nil {
		t.Fatalf("AnswerWindows: %v", err)
	}
	if _, ok := got[answerAction(1)]; ok {
		t.Error("rolled-back action was reported")
	}
	if _, ok := got[answerAction(3)]; ok {
		t.Error("unknown action was reported")
	}
	if w, ok := got[answerAction(2)]; !ok || !w.Open || !w.Registered {
		t.Errorf("action 2 = %+v (found %v), want open and registered", w, ok)
	}
}

func TestAnswerWindowsReportsIncompleteHistory(t *testing.T) {
	t.Parallel()
	cred := answerCred(7)
	act := answerAction(1)
	tests := []struct {
		name  string
		setup func(f *answerFixture)
	}{
		{
			name: "history imported after the action was submitted",
			setup: func(f *answerFixture) {
				f.proposal(fixtureProposal{action: act, expires: 502, slot: 1100, txIdx: 5})
				f.exec(`INSERT INTO account_import_baseline
					(credential_tag, staking_key, active, added_slot) VALUES (0, ?, TRUE, 1500)`, cred[:])
			},
		},
		{
			name: "action position unknown with a registration in its slot",
			setup: func(f *answerFixture) {
				f.proposal(fixtureProposal{action: act, expires: 502, slot: 1100})
				f.event("stake_registration", cred, 1100, 4, 0)
			},
		},
		{
			name: "no certificate table",
			setup: func(f *answerFixture) {
				f.proposal(fixtureProposal{action: act, expires: 502, slot: 1100, txIdx: 5})
				f.exec(`DROP TABLE certs`)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAnswerFixture(t)
			tc.setup(f)
			_, _, err := f.window(cred, act)
			if !errors.Is(err, ErrAnswerHistoryUnavailable) {
				t.Fatalf("err = %v, want ErrAnswerHistoryUnavailable", err)
			}
		})
	}
}

func TestAnswerWindowsUsesAnImportBaselineBeforeTheAction(t *testing.T) {
	t.Parallel()
	cred := answerCred(7)
	act := answerAction(1)
	f := newAnswerFixture(t)
	f.proposal(fixtureProposal{action: act, expires: 502, slot: 1100, txIdx: 5})
	f.exec(`INSERT INTO account_import_baseline
		(credential_tag, staking_key, active, added_slot) VALUES (0, ?, TRUE, 500)`, cred[:])
	w, ok, err := f.window(cred, act)
	if err != nil || !ok || !w.Registered {
		t.Fatalf("window = %+v (found %v, err %v), want registered", w, ok, err)
	}
	// A later deregistration still interrupts it.
	f.event("stake_deregistration", cred, 1300, 0, 0)
	w, ok, err = f.window(cred, act)
	if err != nil || !ok || w.Registered {
		t.Fatalf("after deregistration: %+v (found %v, err %v), want unregistered",
			w, ok, err)
	}
}

func TestAnswerWindowsWithoutNodeHistory(t *testing.T) {
	t.Parallel()
	act := answerAction(1)
	empty := &Client{}
	if _, err := empty.AnswerWindows(
		context.Background(), answerCred(7), []GovActionRef{act},
	); !errors.Is(err, ErrAnswerHistoryUnavailable) {
		t.Errorf("no data dir: err = %v, want ErrAnswerHistoryUnavailable", err)
	}
	noFile := &Client{dingoDataDir: t.TempDir()}
	if _, err := noFile.AnswerWindows(
		context.Background(), answerCred(7), []GovActionRef{act},
	); !errors.Is(err, ErrAnswerHistoryUnavailable) {
		t.Errorf("no metadata file: err = %v, want ErrAnswerHistoryUnavailable", err)
	}
}
