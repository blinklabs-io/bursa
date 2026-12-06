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

package watermark

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Compile-time proof PostgresWatermark satisfies both guard interfaces and the
// readiness Pinger.
var (
	_ Watermark        = (*PostgresWatermark)(nil)
	_ CounterWatermark = (*PostgresWatermark)(nil)
	_ Pinger           = (*PostgresWatermark)(nil)
)

// PostgresWatermark is a durable, shared Watermark and CounterWatermark backed
// by PostgreSQL via the pure-Go pgx driver (no CGO). A single Postgres instance
// shared by every signer replica is what lets the anti-double-sign guards hold
// across an HA deployment: the monotonic counter guard is enforced in one
// atomic SQL statement (advance-if-greater), so two replicas that concurrently
// try to advance the same key to the same counter cannot both succeed.
type PostgresWatermark struct {
	pool *pgxpool.Pool
}

// poolPingTimeout bounds the liveness ping pgxpool runs on a connection that
// has been idle for over a second. Unbounded, the ping spends the caller's
// whole context on a connection that went silent without a reset, leaving
// none to dial a replacement. The bound applies to each ping, so an acquire
// pays it once per dead idle connection before dialing. It sits well above a
// healthy round trip; a live server slower than this to answer has the
// connection destroyed and redialed. pgxpool.Config.PingTimeout is not
// settable from the DSN.
const poolPingTimeout = 300 * time.Millisecond

// NewPostgresWatermark connects to Postgres at dsn (a libpq/pgx connection
// string or URL), creates the watermark tables if they do not exist, and
// returns a ready store. The dsn must be sourced from the environment by the
// caller; it commonly contains credentials and is never logged. Remote targets
// require hostname-verified TLS; Unix sockets, localhost, and loopback addresses
// are allowed without TLS. A refused, unreachable, or timed-out first dial is
// retried with backoff for up to 20 seconds or until ctx ends; any other
// error returns immediately.
func NewPostgresWatermark(
	ctx context.Context,
	dsn string,
) (*PostgresWatermark, error) {
	if dsn == "" {
		return nil, errors.New("postgres watermark: empty dsn")
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres watermark dsn: %w", err)
	}
	if err := validatePostgresWatermarkConfig(poolConfig.ConnConfig); err != nil {
		return nil, err
	}
	poolConfig.PingTimeout = poolPingTimeout
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("open postgres watermark pool: %w", err)
	}
	s := &PostgresWatermark{pool: pool}
	// The pool connects lazily, so initSchema is the first dial. Wait out a
	// network that is not reachable yet instead of failing startup.
	if err := retryTransientDial(
		ctx,
		defaultDialRetryPolicy,
		s.initSchema,
	); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func validatePostgresWatermarkConfig(config *pgx.ConnConfig) error {
	if config == nil {
		return errors.New("postgres watermark: nil connection config")
	}
	if err := validatePostgresWatermarkTarget(config.Host, config.Port, config.TLSConfig); err != nil {
		return err
	}
	for _, fallback := range config.Fallbacks {
		if fallback == nil {
			return errors.New(
				"postgres watermark: nil fallback connection config",
			)
		}
		if err := validatePostgresWatermarkTarget(fallback.Host, fallback.Port, fallback.TLSConfig); err != nil {
			return err
		}
	}
	return nil
}

func validatePostgresWatermarkTarget(
	host string,
	port uint16,
	tlsConfig *tls.Config,
) error {
	network, _ := pgconn.NetworkAddress(host, port)
	if network == "unix" {
		return nil
	}
	if backend.IsLoopbackHost(host) {
		return nil
	}
	if tlsConfig == nil || tlsConfig.InsecureSkipVerify ||
		tlsConfig.ServerName == "" {
		return fmt.Errorf(
			"postgres watermark: remote host %q requires hostname-verified TLS (sslmode=verify-full)",
			host,
		)
	}
	return nil
}

func (s *PostgresWatermark) initSchema(ctx context.Context) error {
	// signer_watermark records the payload digest per (key, scope) for
	// divergent-payload detection. signer_counter_watermark records the highest
	// monotonic counter per (key, scope). counter is a big-endian, fixed-width
	// hex string so that a lexicographic (TEXT) comparison equals numeric
	// ordering, identical to the sqlite store's encoding — no lossy
	// uint64->int64 conversion is needed.
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS signer_watermark (
			record_key   TEXT PRIMARY KEY,
			payload_hash TEXT NOT NULL,
			signed_at    BIGINT NOT NULL DEFAULT extract(epoch from now())::bigint
		)`,
		`CREATE TABLE IF NOT EXISTS signer_counter_watermark (
			record_key TEXT PRIMARY KEY,
			counter    TEXT NOT NULL,
			updated_at BIGINT NOT NULL DEFAULT extract(epoch from now())::bigint
		)`,
		// Byte order, so one key's records under a scope prefix are one
		// range: PruneSlotRecords seeks it.
		`CREATE INDEX IF NOT EXISTS signer_watermark_record_key_c
			ON signer_watermark (record_key COLLATE "C")`,
	}
	// Replicas starting together on an empty database would otherwise race:
	// concurrent CREATE TABLE IF NOT EXISTS for one name can fail with a
	// unique violation on the catalog. A transaction-scoped advisory lock
	// makes them create the tables one at a time.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin postgres watermark schema transaction: %w", err)
	}
	defer func(rollbackBase context.Context) {
		rollbackCtx, cancel := context.WithTimeout(rollbackBase, time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}(context.WithoutCancel(ctx))
	if _, err := tx.Exec(
		ctx,
		`SELECT pg_advisory_xact_lock($1)`,
		schemaAdvisoryLockID,
	); err != nil {
		return fmt.Errorf("lock postgres watermark schema: %w", err)
	}
	for _, q := range stmts {
		if _, err := tx.Exec(ctx, q); err != nil {
			return fmt.Errorf("create postgres watermark schema: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit postgres watermark schema: %w", err)
	}
	return nil
}

// schemaAdvisoryLockID is the advisory lock key initSchema holds while it
// creates the watermark tables. Its value is arbitrary but fixed.
const schemaAdvisoryLockID int64 = 0x62757273615f776d // "bursa_wm"

// Close releases the underlying connection pool.
func (s *PostgresWatermark) Close() { s.pool.Close() }

// Pool returns the store's connection pool, for a caller that keeps its own
// tables in the same database, such as the KES agent's sealed key store. The
// pool already passed the connection checks NewPostgresWatermark applies. The
// store still owns it: Close closes it.
func (s *PostgresWatermark) Pool() *pgxpool.Pool { return s.pool }

// Ping verifies the Postgres backend can write both watermark tables. The
// readiness writes run in a transaction that is always rolled back. Each probe
// writes its own record key, so a probe transaction another replica leaves
// open does not hold this one's row lock.
func (s *PostgresWatermark) Ping(ctx context.Context) error {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("generate readiness probe key: %w", err)
	}
	probeKey := readinessProbeRecordKey + hex.EncodeToString(suffix[:])
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin watermark readiness transaction: %w", err)
	}
	rolledBack := false
	defer func(rollbackBase context.Context) {
		if rolledBack {
			return
		}
		rollbackCtx, cancel := context.WithTimeout(rollbackBase, time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}(context.WithoutCancel(ctx))

	if _, err := tx.Exec(ctx, `
		INSERT INTO signer_watermark (record_key, payload_hash)
		VALUES ($1, $2)
		ON CONFLICT (record_key) DO UPDATE
		SET payload_hash = signer_watermark.payload_hash
	`, probeKey, readinessProbePayloadHash); err != nil {
		return fmt.Errorf("write payload watermark readiness probe: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO signer_counter_watermark (record_key, counter)
		VALUES ($1, $2)
		ON CONFLICT (record_key) DO UPDATE
		SET counter = signer_counter_watermark.counter
	`, probeKey, readinessProbeCounter); err != nil {
		return fmt.Errorf("write counter watermark readiness probe: %w", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		return fmt.Errorf("rollback watermark readiness transaction: %w", err)
	}
	rolledBack = true
	return nil
}

func (s *PostgresWatermark) Check(
	ctx context.Context,
	key backend.KeyHash,
	scope string,
	payload []byte,
) error {
	d := digest(payload)
	want := hex.EncodeToString(d[:])
	var have string
	err := s.pool.QueryRow(ctx,
		`SELECT payload_hash FROM signer_watermark WHERE record_key = $1`,
		recordKey(key, scope)).Scan(&have)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("watermark check: %w", err)
	}
	if have != want {
		return ErrConflict
	}
	return nil
}

func (s *PostgresWatermark) CheckAndCommit(
	ctx context.Context,
	key backend.KeyHash,
	scope string,
	payload []byte,
) error {
	// Single atomic upsert mirroring the sqlite store: insert when absent, else
	// keep the existing row only when the payload matches. A divergent payload
	// makes the guarded DO UPDATE a no-op so RETURNING yields no row -> conflict.
	d := digest(payload)
	want := hex.EncodeToString(d[:])
	var have string
	err := s.pool.QueryRow(ctx,
		`INSERT INTO signer_watermark (record_key, payload_hash) VALUES ($1, $2)
		 ON CONFLICT (record_key) DO UPDATE SET payload_hash = EXCLUDED.payload_hash
		 WHERE signer_watermark.payload_hash = EXCLUDED.payload_hash
		 RETURNING payload_hash`,
		recordKey(key, scope), want).Scan(&have)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("watermark check and commit: %w", err)
	}
	if have != want {
		return ErrConflict
	}
	return nil
}

func (s *PostgresWatermark) Commit(
	ctx context.Context,
	key backend.KeyHash,
	scope string,
	payload []byte,
) error {
	d := digest(payload)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO signer_watermark (record_key, payload_hash) VALUES ($1, $2)
		 ON CONFLICT (record_key) DO NOTHING`,
		recordKey(key, scope), hex.EncodeToString(d[:]))
	if err != nil {
		return fmt.Errorf("watermark commit: %w", err)
	}
	return nil
}

// pgPruneSlotRecordsSQL deletes the slot records PruneSlotRecords names,
// with the arguments slotPruneArgs builds. The prefix range seeks the
// C-collation record_key index: the primary key sorts by the database
// collation, which need not keep a prefix's keys together. Decimal text does
// not sort numerically, so the slot is compared by length first, then as text
// of equal length; no cast, so no slot is out of range.
const pgPruneSlotRecordsSQL = `DELETE FROM signer_watermark
 WHERE record_key COLLATE "C" >= $1::text COLLATE "C"
   AND record_key COLLATE "C" < $2::text COLLATE "C"
   AND left(record_key, $3::int) = $1::text
   AND substr(record_key, $3::int + 1) ~ '^(0|[1-9][0-9]*)$'
   AND (length(substr(record_key, $3::int + 1)) < $4::int
     OR (length(substr(record_key, $3::int + 1)) = $4::int
       AND substr(record_key, $3::int + 1) COLLATE "C" < $5::text COLLATE "C"))`

// PruneSlotRecords implements SlotPruner.
func (s *PostgresWatermark) PruneSlotRecords(
	ctx context.Context,
	key backend.KeyHash,
	scopePrefix string,
	below uint64,
) (int64, error) {
	tag, err := s.pool.Exec(ctx, pgPruneSlotRecordsSQL,
		slotPruneArgs(key, scopePrefix, below)...)
	if err != nil {
		return 0, fmt.Errorf("watermark prune slot records: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (s *PostgresWatermark) CounterFor(
	ctx context.Context,
	key backend.KeyHash,
	scope string,
) (uint64, bool, error) {
	var have string
	err := s.pool.QueryRow(ctx,
		`SELECT counter FROM signer_counter_watermark WHERE record_key = $1`,
		recordKey(key, scope)).Scan(&have)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("counter watermark lookup: %w", err)
	}
	v, err := counterDecode(have)
	if err != nil {
		return 0, false, fmt.Errorf(
			"counter watermark: corrupt stored counter %q",
			have,
		)
	}
	return v, true, nil
}

func (s *PostgresWatermark) CheckAndCommitCounter(
	ctx context.Context,
	key backend.KeyHash,
	scope string,
	counter uint64,
) error {
	// Atomic advance-if-greater in a SINGLE statement — the core of HA safety.
	// The row is inserted when absent, else updated only when the new counter is
	// strictly greater. When the guard fails the DO UPDATE is a no-op and
	// RETURNING yields no row (pgx.ErrNoRows) -> regression/conflict. Because the
	// compare-and-set happens atomically in Postgres, two replicas racing with
	// the same counter for the same key cannot both advance it.
	want := counterEncode(counter)
	var have string
	// The counter column is compared with an explicit "C" collation so the
	// advance-if-greater guard always evaluates in raw byte order, matching
	// counterEncode's big-endian hex encoding. Without this, a database
	// (or column) using a non-"C" default collation could order the hex
	// strings by locale rules instead of byte value, letting a lower counter
	// advance or rejecting a valid higher one.
	err := s.pool.QueryRow(
		ctx,
		`INSERT INTO signer_counter_watermark (record_key, counter) VALUES ($1, $2)
		 ON CONFLICT (record_key) DO UPDATE SET counter = EXCLUDED.counter, updated_at = extract(epoch from now())::bigint
		 WHERE (EXCLUDED.counter COLLATE "C") > (signer_counter_watermark.counter COLLATE "C")
		 RETURNING counter`,
		recordKey(key, scope),
		want,
	).Scan(&have)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCounterRegression
	}
	if err != nil {
		return fmt.Errorf("counter watermark check and commit: %w", err)
	}
	if have != want {
		return ErrCounterRegression
	}
	return nil
}

func (s *PostgresWatermark) CheckAndRaiseFloor(
	ctx context.Context,
	key backend.KeyHash,
	scope string,
	value uint64,
) error {
	// The same single-statement upsert and "C" collation as
	// CheckAndCommitCounter, with the guard relaxed to >= so an unchanged
	// floor is accepted.
	want := counterEncode(value)
	var have string
	err := s.pool.QueryRow(
		ctx,
		`INSERT INTO signer_counter_watermark (record_key, counter) VALUES ($1, $2)
		 ON CONFLICT (record_key) DO UPDATE SET counter = EXCLUDED.counter, updated_at = extract(epoch from now())::bigint
		 WHERE (EXCLUDED.counter COLLATE "C") >= (signer_counter_watermark.counter COLLATE "C")
		 RETURNING counter`,
		recordKey(key, scope),
		want,
	).Scan(&have)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCounterRegression
	}
	if err != nil {
		return fmt.Errorf("counter watermark raise floor: %w", err)
	}
	if have != want {
		return ErrCounterRegression
	}
	return nil
}

// CheckAndRaiseFloorAndCommit is CheckAndRaiseFloor then CheckAndCommit in
// one statement, so one round trip. Postgres runs every data-modifying CTE
// whether or not the outer query reads it, so the payload upsert selects its
// row only when the floor upsert returned one: a refused floor writes
// nothing. Both upserts keep the guards and "C" collation of the
// single-scope methods.
func (s *PostgresWatermark) CheckAndRaiseFloorAndCommit(
	ctx context.Context,
	key backend.KeyHash,
	floorScope string,
	floor uint64,
	scope string,
	payload []byte,
) error {
	d := digest(payload)
	var floorRows, payloadRows int
	err := s.pool.QueryRow(
		ctx,
		`WITH f AS (
		   INSERT INTO signer_counter_watermark (record_key, counter) VALUES ($1, $2)
		   ON CONFLICT (record_key) DO UPDATE SET counter = EXCLUDED.counter, updated_at = extract(epoch from now())::bigint
		   WHERE (EXCLUDED.counter COLLATE "C") >= (signer_counter_watermark.counter COLLATE "C")
		   RETURNING counter
		 ), p AS (
		   INSERT INTO signer_watermark (record_key, payload_hash)
		   SELECT $3::text, $4::text WHERE EXISTS (SELECT 1 FROM f)
		   ON CONFLICT (record_key) DO UPDATE SET payload_hash = EXCLUDED.payload_hash
		   WHERE signer_watermark.payload_hash = EXCLUDED.payload_hash
		   RETURNING payload_hash
		 )
		 SELECT (SELECT count(*) FROM f), (SELECT count(*) FROM p)`,
		recordKey(key, floorScope),
		counterEncode(floor),
		recordKey(key, scope),
		hex.EncodeToString(d[:]),
	).Scan(&floorRows, &payloadRows)
	if err != nil {
		return fmt.Errorf("watermark raise floor and commit: %w", err)
	}
	if floorRows == 0 {
		return ErrCounterRegression
	}
	if payloadRows == 0 {
		return ErrConflict
	}
	return nil
}

// postgresCounterUpsert returns the guarded upsert for op and its extra
// arguments. The guards and "C" collation match the single-scope methods.
func postgresCounterUpsert(op CounterOp) (string, []any) {
	var guard string
	var extra []any
	switch op.Kind {
	case CounterFloor:
		guard = `(EXCLUDED.counter COLLATE "C") >= (signer_counter_watermark.counter COLLATE "C")`
	case CounterFloorFrom:
		guard = `(EXCLUDED.counter COLLATE "C") >= (signer_counter_watermark.counter COLLATE "C")
		   AND (signer_counter_watermark.counter COLLATE "C") >= ($3 COLLATE "C")`
		extra = []any{counterEncode(op.Min)}
	case CounterStrict:
		guard = `(EXCLUDED.counter COLLATE "C") > (signer_counter_watermark.counter COLLATE "C")`
	case CounterEqual:
		// checked by its own read, never upserted
		guard = `false`
	default:
		guard = `false`
	}
	return `INSERT INTO signer_counter_watermark (record_key, counter) VALUES ($1, $2)
		 ON CONFLICT (record_key) DO UPDATE SET counter = EXCLUDED.counter, updated_at = extract(epoch from now())::bigint
		 WHERE ` + guard + `
		 RETURNING counter`, extra
}

// CheckAndCommitCounters applies every op's guarded upsert in one
// transaction and rolls back on the first refusal. Each upsert locks its row
// until commit, and ops run in argument order, so concurrent callers serialize
// per row.
func (s *PostgresWatermark) CheckAndCommitCounters(
	ctx context.Context,
	key backend.KeyHash,
	ops ...CounterOp,
) error {
	if err := validateCounterOps(ops); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("counter watermark begin: %w", err)
	}
	committed := false
	defer func(base context.Context) {
		if committed {
			return
		}
		rollbackCtx, cancel := context.WithTimeout(base, time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}(context.WithoutCancel(ctx))
	for _, op := range ops {
		if op.Kind == CounterEqual {
			if err := postgresRequireCounter(ctx, tx, key, op); err != nil {
				return err
			}
			continue
		}
		q, extra := postgresCounterUpsert(op)
		want := counterEncode(op.Value)
		var have string
		err := tx.QueryRow(ctx, q, append([]any{recordKey(key, op.Scope), want}, extra...)...).
			Scan(&have)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && have != want) {
			return &CounterRegressionError{Scope: op.Scope}
		}
		if err != nil {
			return fmt.Errorf("counter watermark check and commit: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("counter watermark commit: %w", err)
	}
	committed = true
	return nil
}

// postgresRequireCounter checks a CounterEqual op inside tx. A missing record
// is created at 0 first, so there is always a row to lock, and the read takes
// FOR SHARE: concurrent commits do not block one another, while the reset's
// FOR UPDATE on the same row waits for them and they wait for it.
func postgresRequireCounter(
	ctx context.Context,
	tx pgx.Tx,
	key backend.KeyHash,
	op CounterOp,
) error {
	rk := recordKey(key, op.Scope)
	if _, err := tx.Exec(ctx,
		`INSERT INTO signer_counter_watermark (record_key, counter) VALUES ($1, $2)
		 ON CONFLICT (record_key) DO NOTHING`,
		rk, counterEncode(0)); err != nil {
		return fmt.Errorf("counter watermark check and commit: %w", err)
	}
	var have string
	if err := tx.QueryRow(ctx,
		`SELECT counter FROM signer_counter_watermark WHERE record_key = $1 FOR SHARE`,
		rk).Scan(&have); err != nil {
		return fmt.Errorf("counter watermark check and commit: %w", err)
	}
	if have != counterEncode(op.Value) {
		return &CounterRegressionError{Scope: op.Scope}
	}
	return nil
}
