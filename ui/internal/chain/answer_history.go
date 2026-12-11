package chain

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// GovActionRef names a governance action by its submitting transaction and
// the action's index in it.
type GovActionRef struct {
	TxHash [32]byte
	Index  uint16
}

// AnswerWindow is what the node's ledger history says about answering one
// governance action with one stake credential under CIP-204.
type AnswerWindow struct {
	// Open is true while the ledger still takes votes on the action: the
	// current epoch is before the first epoch in which it takes none.
	Open bool
	// Registered is true when the credential was registered in the ledger
	// state the submitting transaction was applied to, and no deregistration
	// has been recorded since.
	Registered bool
	// CloseSlot is the first slot of the first epoch in which the action takes
	// no more votes. Epochs not yet reached are projected at the current
	// epoch's length.
	CloseSlot uint64
}

// ErrAnswerHistoryUnavailable marks a read that cannot decide eligibility from
// the history the node holds: no metadata database, a ledger state imported
// after the action was submitted, or an unrecorded transaction position.
var ErrAnswerHistoryUnavailable = errors.New(
	"stake credential history unavailable",
)

func answerHistoryUnavailable(format string, args ...any) error {
	return fmt.Errorf(
		"%w: %s",
		ErrAnswerHistoryUnavailable,
		fmt.Sprintf(format, args...),
	)
}

// answerRegistrationTables lists the certificate tables that register or
// deregister a stake credential, with whether each registers it.
var answerRegistrationTables = []struct {
	table     string
	registers bool
}{
	{"registration", true},
	{"stake_registration", true},
	{"stake_registration_delegation", true},
	{"stake_vote_registration_delegation", true},
	{"vote_registration_delegation", true},
	{"deregistration", false},
	{"stake_deregistration", false},
}

// answerEvent is one registration or deregistration certificate and its
// position on chain.
type answerEvent struct {
	registers  bool
	slot       int64
	blockIndex sql.NullInt64
	certIndex  int64
}

type answerEpochs struct {
	current int64
	start   int64
	length  int64
}

// AnswerWindows reports, for each requested governance action the node knows,
// whether an answer by the given stake key credential could count under
// CIP-204: the action still takes votes, and the credential was registered
// before the action was submitted without interruption since. An action the
// node does not know is left out of the result. It reads Dingo's local
// metadata database read-only.
func (c *Client) AnswerWindows(
	ctx context.Context,
	credential [28]byte,
	actions []GovActionRef,
) (map[GovActionRef]AnswerWindow, error) {
	if c.dingoDataDir == "" {
		return nil, answerHistoryUnavailable("no node data directory")
	}
	metadataPath := filepath.Join(c.dingoDataDir, "metadata.sqlite")
	if _, err := os.Stat(metadataPath); errors.Is(err, os.ErrNotExist) {
		return nil, answerHistoryUnavailable("no node metadata database")
	} else if err != nil {
		return nil, fmt.Errorf("answer history metadata: %w", err)
	}
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(metadataPath))
	if err != nil {
		return nil, fmt.Errorf("open answer history metadata: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	for _, table := range []string{
		"governance_proposal", "governance_proposal_drop", "epoch",
		"transaction", "certs",
	} {
		ok, err := sqliteHasTable(ctx, db, table)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, answerHistoryUnavailable("no %s table", table)
		}
	}
	epochs, err := readAnswerEpochs(ctx, db)
	if err != nil {
		return nil, err
	}
	events, err := readAnswerEvents(ctx, db, credential)
	if err != nil {
		return nil, err
	}
	baseline, hasBaseline, err := readAnswerBaseline(ctx, db, credential)
	if err != nil {
		return nil, err
	}

	out := make(map[GovActionRef]AnswerWindow, len(actions))
	for _, ref := range actions {
		if _, done := out[ref]; done {
			continue
		}
		p, found, err := readAnswerProposal(ctx, db, ref)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		closeEpoch := p.closeEpoch()
		closeSlot, err := answerEpochStart(ctx, db, epochs, closeEpoch)
		if err != nil {
			return nil, err
		}
		if closeSlot < 0 {
			return nil, answerHistoryUnavailable(
				"epoch %d has no valid start slot", closeEpoch,
			)
		}
		registered, err := credentialRegisteredAt(p, events, baseline, hasBaseline)
		if err != nil {
			return nil, err
		}
		out[ref] = AnswerWindow{
			Open:       closeEpoch > epochs.current,
			Registered: registered,
			CloseSlot:  uint64(closeSlot),
		}
	}
	return out, nil
}

type answerProposal struct {
	expires, enacted, ratified, expired, dropped sql.NullInt64
	slot                                         int64
	txIndex                                      sql.NullInt64
}

// closeEpoch is the first epoch in which the ledger takes no more votes on
// the proposal: the epoch after its lifetime, or the epoch it was ratified
// into, enacted, expired or dropped in, whichever comes first. A ratified
// action stays among the proposals until enacted an epoch later but takes no
// votes in the epoch it was ratified into.
func (p answerProposal) closeEpoch() int64 {
	closing := p.expires.Int64 + 1
	for _, e := range []sql.NullInt64{p.enacted, p.ratified, p.expired, p.dropped} {
		if e.Valid && e.Int64 >= 0 && e.Int64 < closing {
			closing = e.Int64
		}
	}
	return closing
}

func readAnswerProposal(
	ctx context.Context,
	db *sql.DB,
	ref GovActionRef,
) (answerProposal, bool, error) {
	var p answerProposal
	// Dingo keeps a proposal's drop epoch in the governance_proposal_drop
	// companion table. The submitting transaction's position is read from the
	// transaction table, the same column the certificate events are ordered
	// by; Dingo's governance_proposal_order holds a snapshot sequence position
	// instead for an imported proposal, which is not comparable with it.
	err := db.QueryRowContext(ctx, `
SELECT p.expires_epoch, p.enacted_epoch, p.ratified_epoch, p.expired_epoch,
       d.dropped_epoch, p.added_slot,
       (SELECT tx.block_index FROM "transaction" tx WHERE tx.hash = p.tx_hash)
FROM governance_proposal p
LEFT JOIN governance_proposal_drop d ON d.proposal_id = p.id
WHERE p.tx_hash = ? AND p.action_index = ? AND p.deleted_slot IS NULL
ORDER BY p.id DESC
LIMIT 1`, ref.TxHash[:], ref.Index).Scan(
		&p.expires, &p.enacted, &p.ratified, &p.expired, &p.dropped,
		&p.slot, &p.txIndex,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return answerProposal{}, false, nil
	}
	if err != nil {
		return answerProposal{}, false, fmt.Errorf(
			"read governance proposal: %w", err,
		)
	}
	if p.slot < 0 || !p.expires.Valid || p.expires.Int64 < 0 {
		return answerProposal{}, false, answerHistoryUnavailable(
			"governance proposal has no recorded lifetime",
		)
	}
	return p, true, nil
}

func readAnswerEpochs(ctx context.Context, db *sql.DB) (answerEpochs, error) {
	var id, start, length int64
	err := db.QueryRowContext(ctx, `
SELECT epoch_id, start_slot, length_in_slots
FROM epoch
ORDER BY epoch_id DESC
LIMIT 1`).Scan(&id, &start, &length)
	if errors.Is(err, sql.ErrNoRows) {
		return answerEpochs{}, answerHistoryUnavailable("no epoch recorded")
	}
	if err != nil {
		return answerEpochs{}, fmt.Errorf("read current epoch: %w", err)
	}
	if id < 0 || start < 0 || length <= 0 {
		return answerEpochs{}, answerHistoryUnavailable("invalid current epoch")
	}
	return answerEpochs{current: id, start: start, length: length}, nil
}

// answerEpochStart is the first slot of an epoch: read for a past or current
// epoch, projected at the current epoch's length for a future one.
func answerEpochStart(
	ctx context.Context,
	db *sql.DB,
	epochs answerEpochs,
	epoch int64,
) (int64, error) {
	if epoch > epochs.current {
		return epochs.start + (epoch-epochs.current)*epochs.length, nil
	}
	var start int64
	err := db.QueryRowContext(
		ctx, `SELECT start_slot FROM epoch WHERE epoch_id = ?`, epoch,
	).Scan(&start)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, answerHistoryUnavailable("epoch %d is not recorded", epoch)
	}
	if err != nil {
		return 0, fmt.Errorf("read epoch %d: %w", epoch, err)
	}
	return start, nil
}

// answerEventSQL reads one certificate table's events for a credential;
// {table} is replaced with a name from answerRegistrationTables.
const answerEventSQL = `
SELECT event.added_slot, tx.block_index, COALESCE(certs.cert_index, 0)
FROM {table} event
LEFT JOIN certs ON certs.id = event.certificate_id
LEFT JOIN "transaction" tx ON tx.id = certs.transaction_id
WHERE event.credential_tag = 0 AND event.staking_key = ?`

func readAnswerEvents(
	ctx context.Context,
	db *sql.DB,
	credential [28]byte,
) ([]answerEvent, error) {
	var events []answerEvent
	for _, src := range answerRegistrationTables {
		ok, err := sqliteHasTable(ctx, db, src.table)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, answerHistoryUnavailable("no %s table", src.table)
		}
		got, err := readAnswerTableEvents(ctx, db, src.table, src.registers, credential)
		if err != nil {
			return nil, err
		}
		events = append(events, got...)
	}
	slices.SortStableFunc(events, func(a, b answerEvent) int {
		return cmp.Or(
			cmp.Compare(a.slot, b.slot),
			cmp.Compare(a.blockIndex.Int64, b.blockIndex.Int64),
			cmp.Compare(a.certIndex, b.certIndex),
		)
	})
	return events, nil
}

func readAnswerTableEvents(
	ctx context.Context,
	db *sql.DB,
	table string,
	registers bool,
	credential [28]byte,
) ([]answerEvent, error) {
	rows, err := db.QueryContext(
		ctx,
		strings.ReplaceAll(answerEventSQL, "{table}", table),
		credential[:],
	)
	if err != nil {
		return nil, fmt.Errorf("read %s history: %w", table, err)
	}
	defer rows.Close()
	var events []answerEvent
	for rows.Next() {
		ev := answerEvent{registers: registers}
		if err := rows.Scan(&ev.slot, &ev.blockIndex, &ev.certIndex); err != nil {
			return nil, fmt.Errorf("scan %s history: %w", table, err)
		}
		if ev.slot < 0 {
			return nil, answerHistoryUnavailable("invalid %s slot", table)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read %s history: %w", table, err)
	}
	return events, nil
}

// readAnswerBaseline reads the registration an import or genesis baseline
// established for the credential. Certificates before the baseline slot were
// never recorded as events.
func readAnswerBaseline(
	ctx context.Context,
	db *sql.DB,
	credential [28]byte,
) (int64, bool, error) {
	ok, err := sqliteHasTable(ctx, db, "account_import_baseline")
	if err != nil || !ok {
		return 0, false, err
	}
	var slot int64
	err = db.QueryRowContext(ctx, `
SELECT added_slot FROM account_import_baseline
WHERE credential_tag = 0 AND staking_key = ? AND active`,
		credential[:]).Scan(&slot)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read account import baseline: %w", err)
	}
	if slot < 0 {
		return 0, false, answerHistoryUnavailable("invalid import baseline slot")
	}
	return slot, true, nil
}

// credentialRegisteredAt applies CIP-204's rule 3: registered in the ledger
// state the submitting transaction was applied to, so a registration in that
// transaction does not count, and registered without interruption since, so
// a deregistration in that transaction or later does.
func credentialRegisteredAt(
	p answerProposal,
	events []answerEvent,
	baselineSlot int64,
	hasBaseline bool,
) (bool, error) {
	registered := false
	if hasBaseline {
		if baselineSlot >= p.slot {
			return false, answerHistoryUnavailable(
				"history starts at slot %d, after the action's slot %d",
				baselineSlot,
				p.slot,
			)
		}
		registered = true
	}
	for _, ev := range events {
		before, err := p.precededBy(ev)
		if err != nil {
			return false, err
		}
		switch {
		case before && ev.registers:
			registered = true
		case before:
			registered = false
		case !ev.registers:
			// Deregistered in the submitting transaction or later: whatever
			// registered it, the registration was interrupted.
			return false, nil
		}
	}
	return registered, nil
}

// precededBy reports whether the event's transaction was applied before the
// proposal's. Events in the proposal's slot are ordered by the transactions'
// positions in the block; when either is unrecorded the order is unknown.
func (p answerProposal) precededBy(ev answerEvent) (bool, error) {
	switch {
	case ev.slot < p.slot:
		return true, nil
	case ev.slot > p.slot:
		return false, nil
	case !ev.blockIndex.Valid || !p.txIndex.Valid:
		return false, answerHistoryUnavailable(
			"transaction position in slot %d is not recorded", p.slot,
		)
	}
	return ev.blockIndex.Int64 < p.txIndex.Int64, nil
}
