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

package kesagent

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var _ KeyStore = (*SqliteKeyStore)(nil)

// SqliteKeyStore is a KeyStore in SQLite, in the kes_agent_key table of the
// database file the single-host guard uses. Each (pool_key, network) has at
// most one row per state: 'staged' and 'installed'.
type SqliteKeyStore struct {
	db *sql.DB
}

// NewSqliteKeyStore creates the kes_agent_key table in db if it is missing
// and returns the store. db is the shared guard store's
// (watermark.SqliteWatermark.DB), so the guard and the key share one file and
// one connection; the caller keeps ownership of it.
func NewSqliteKeyStore(ctx context.Context, db *sql.DB) (*SqliteKeyStore, error) {
	if db == nil {
		return nil, errors.New("kesagent: nil SQLite database for the key store")
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS kes_agent_key (
		pool_key      TEXT    NOT NULL,
		network       TEXT    NOT NULL,
		state         TEXT    NOT NULL CHECK (state IN ('staged', 'installed')),
		kes_vkey      BLOB    NOT NULL,
		depth         INTEGER NOT NULL,
		sealed_period INTEGER NOT NULL,
		sealed_key    BLOB    NOT NULL,
		opcert        BLOB,
		generation    INTEGER NOT NULL DEFAULT 0,
		updated_at    INTEGER NOT NULL DEFAULT (strftime('%s','now')),
		PRIMARY KEY (pool_key, network, state)
	)`); err != nil {
		return nil, fmt.Errorf("kesagent: create key store schema: %w", err)
	}
	return &SqliteKeyStore{db: db}, nil
}

// PutStaged replaces the profile's staged record.
func (s *SqliteKeyStore) PutStaged(
	ctx context.Context,
	pool, network string,
	rec SealedKey,
) error {
	depth, err := toInt64("depth", rec.Depth)
	if err != nil {
		return err
	}
	period, err := toInt64("sealed period", rec.SealedPeriod)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO kes_agent_key
			(pool_key, network, state, kes_vkey, depth, sealed_period, sealed_key)
		VALUES (?, ?, 'staged', ?, ?, ?, ?)
		ON CONFLICT (pool_key, network, state) DO UPDATE SET
			kes_vkey      = excluded.kes_vkey,
			depth         = excluded.depth,
			sealed_period = excluded.sealed_period,
			sealed_key    = excluded.sealed_key,
			updated_at    = strftime('%s','now')`,
		pool, network, rec.KESVKey, depth, period, rec.Sealed,
	)
	if err != nil {
		return fmt.Errorf("kesagent: write staged KES key: %w", err)
	}
	return nil
}

// Staged returns the profile's staged record.
func (s *SqliteKeyStore) Staged(
	ctx context.Context,
	pool, network string,
) (SealedKey, bool, error) {
	return s.get(ctx, s.db, pool, network, "staged")
}

// Installed returns the profile's installed record.
func (s *SqliteKeyStore) Installed(
	ctx context.Context,
	pool, network string,
) (SealedKey, bool, error) {
	return s.get(ctx, s.db, pool, network, "installed")
}

// sqliteQuerier is a database, a connection or a transaction.
type sqliteQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *SqliteKeyStore) get(
	ctx context.Context,
	q sqliteQuerier,
	pool, network, state string,
) (SealedKey, bool, error) {
	var (
		rec           SealedKey
		depth, period int64
		generation    int64
	)
	err := q.QueryRowContext(ctx, `
		SELECT kes_vkey, depth, sealed_period, sealed_key, opcert, generation
		FROM kes_agent_key
		WHERE pool_key = ? AND network = ? AND state = ?`,
		pool, network, state,
	).Scan(&rec.KESVKey, &depth, &period, &rec.Sealed, &rec.OpCert, &generation)
	if errors.Is(err, sql.ErrNoRows) {
		return SealedKey{}, false, nil
	}
	if err != nil {
		return SealedKey{}, false, fmt.Errorf(
			"kesagent: read %s KES key: %w",
			state,
			err,
		)
	}
	if rec.Depth, err = toUint64("depth", depth); err != nil {
		return SealedKey{}, false, err
	}
	if rec.SealedPeriod, err = toUint64("sealed period", period); err != nil {
		return SealedKey{}, false, err
	}
	if rec.Generation, err = toUint64("generation", generation); err != nil {
		return SealedKey{}, false, err
	}
	return rec, true, nil
}

// Install moves the staged record to installed in one transaction. The
// transaction is opened with BEGIN IMMEDIATE, so it holds the database's
// write lock before it reads: of two installs at once, on this handle or on
// another one open on the same file, the second waits, then finds no staged
// row and compares against what the first installed.
func (s *SqliteKeyStore) Install(
	ctx context.Context,
	pool, network string,
	kesVKey, opcert []byte,
) (uint64, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("kesagent: begin KES key install: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return 0, fmt.Errorf("kesagent: begin KES key install: %w", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_, _ = conn.ExecContext(rctx, `ROLLBACK`)
	}()
	staged, ok, err := s.get(ctx, conn, pool, network, "staged")
	if err != nil {
		return 0, err
	}
	if !ok {
		installed, ok, err := s.get(ctx, conn, pool, network, "installed")
		if err != nil {
			return 0, err
		}
		return alreadyInstalled(installed, ok, kesVKey, opcert)
	}
	if !bytes.Equal(staged.KESVKey, kesVKey) {
		return 0, ErrOpCertKESVK
	}
	depth, err := toInt64("depth", staged.Depth)
	if err != nil {
		return 0, err
	}
	period, err := toInt64("sealed period", staged.SealedPeriod)
	if err != nil {
		return 0, err
	}
	var generation int64
	if err := conn.QueryRowContext(ctx, `
		INSERT INTO kes_agent_key
			(pool_key, network, state, kes_vkey, depth, sealed_period,
			 sealed_key, opcert, generation)
		VALUES (?, ?, 'installed', ?, ?, ?, ?, ?, 1)
		ON CONFLICT (pool_key, network, state) DO UPDATE SET
			kes_vkey      = excluded.kes_vkey,
			depth         = excluded.depth,
			sealed_period = excluded.sealed_period,
			sealed_key    = excluded.sealed_key,
			opcert        = excluded.opcert,
			generation    = kes_agent_key.generation + 1,
			updated_at    = strftime('%s','now')
		RETURNING generation`,
		pool, network, staged.KESVKey, depth, period, staged.Sealed, opcert,
	).Scan(&generation); err != nil {
		return 0, fmt.Errorf("kesagent: write installed KES key: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `
		DELETE FROM kes_agent_key
		WHERE pool_key = ? AND network = ? AND state = 'staged'`,
		pool, network,
	); err != nil {
		return 0, fmt.Errorf("kesagent: clear staged KES key: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return 0, fmt.Errorf("kesagent: commit KES key install: %w", err)
	}
	committed = true
	return toUint64("generation", generation)
}

// Drop deletes the profile's installed and/or staged record.
func (s *SqliteKeyStore) Drop(
	ctx context.Context,
	pool, network string,
	installed, staged bool,
) error {
	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM kes_agent_key
		WHERE pool_key = ? AND network = ?
		  AND ((state = 'installed' AND ?) OR (state = 'staged' AND ?))`,
		pool, network, installed, staged,
	); err != nil {
		return fmt.Errorf("kesagent: drop KES key: %w", err)
	}
	return nil
}
