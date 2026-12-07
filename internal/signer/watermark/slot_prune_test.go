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
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
)

// runPruneSlotRecords checks SlotPruner against a store: only the key's
// records under the prefix with a numeric slot below the bound are deleted.
func runPruneSlotRecords(
	t *testing.T,
	wm interface {
		Watermark
		SlotPruner
	},
	key, other backend.KeyHash,
) {
	t.Helper()
	ctx := context.Background()
	const prefix = "kes-agent:net-a:slot:"
	const otherPrefix = "kes-agent:net-a/magic=2:slot:"
	// 100 sorts below 39 as text; only a numeric comparison keeps it. Slots
	// past the signed 64-bit range are valid uint64 slots and compare too.
	slots := []string{
		"5", "9", "10", "39", "40", "41", "100", "12345678901",
		"9223372036854775808", "18446744073709551614", "18446744073709551615",
	}
	for _, s := range slots {
		for _, k := range []backend.KeyHash{key, other} {
			for _, p := range []string{prefix, otherPrefix} {
				if err := wm.Commit(ctx, k, p+s, []byte("body")); err != nil {
					t.Fatalf("seed %s%s: %v", p, s, err)
				}
			}
		}
	}
	// Scopes under the prefix that are not a canonical decimal slot, as
	// strconv.FormatUint writes it, are never deleted.
	odd := []string{"", "abc", "1x", "-1", "05", "0000000000000000000001"}
	for _, s := range odd {
		if err := wm.Commit(ctx, key, prefix+s, []byte("body")); err != nil {
			t.Fatalf("seed odd %q: %v", s, err)
		}
	}

	n, err := wm.PruneSlotRecords(ctx, key, prefix, 40)
	if err != nil {
		t.Fatalf("PruneSlotRecords: %v", err)
	}
	if n != 4 {
		t.Fatalf("deleted %d records, want 4 (slots 5, 9, 10, 39)", n)
	}

	// A divergent body is refused where the record remains, and accepted
	// where it was deleted: Check reports ErrConflict only for a kept record.
	kept := func(k backend.KeyHash, p, s string) bool {
		t.Helper()
		err := wm.Check(ctx, k, p+s, []byte("other"))
		if err != nil && !errors.Is(err, ErrConflict) {
			t.Fatalf("check %s%s: %v", p, s, err)
		}
		return errors.Is(err, ErrConflict)
	}
	for _, s := range []string{"5", "9", "10", "39"} {
		if kept(key, prefix, s) {
			t.Errorf("slot %s of the pruned prefix survived", s)
		}
	}
	for _, s := range append(append([]string{}, slots[4:]...), odd...) {
		if !kept(key, prefix, s) {
			t.Errorf("slot %q of the pruned prefix was deleted", s)
		}
	}
	for _, s := range slots {
		if !kept(key, otherPrefix, s) {
			t.Errorf("slot %s under another network prefix was deleted", s)
		}
		if !kept(other, prefix, s) {
			t.Errorf("slot %s of another key was deleted", s)
		}
	}

	if n, err := wm.PruneSlotRecords(ctx, key, prefix, 40); err != nil || n != 0 {
		t.Fatalf("second prune: deleted %d, err %v; want 0, nil", n, err)
	}
	// A bound past the signed 64-bit range still compares every slot: the
	// slots below it go, the bound itself stays.
	n, err = wm.PruneSlotRecords(ctx, key, prefix, math.MaxUint64)
	if err != nil {
		t.Fatalf("prune below MaxUint64: %v", err)
	}
	if n != 6 {
		t.Fatalf("deleted %d records below MaxUint64, want 6", n)
	}
	for _, s := range slots[4 : len(slots)-1] {
		if kept(key, prefix, s) {
			t.Errorf("slot %s survived a prune below MaxUint64", s)
		}
	}
	if !kept(key, prefix, "18446744073709551615") {
		t.Error("slot MaxUint64 deleted by a prune below it")
	}
	for _, s := range odd {
		if !kept(key, prefix, s) {
			t.Errorf("scope %q deleted by a prune below MaxUint64", s)
		}
	}
}

func TestSqlitePruneSlotRecords(t *testing.T) {
	t.Parallel()
	wm, err := NewSqliteWatermark(filepath.Join(t.TempDir(), "wm.db"))
	if err != nil {
		t.Fatalf("NewSqliteWatermark: %v", err)
	}
	defer wm.Close()
	runPruneSlotRecords(t, wm, backend.KeyHash{0x51}, backend.KeyHash{0x52})
}

func TestPostgresPruneSlotRecords(t *testing.T) {
	t.Parallel()
	wm := newTestPG(t, testPGDSN(t))
	runPruneSlotRecords(t, wm, randKey(t), randKey(t))
}

// The prune runs on the signing path against a table that also holds the
// signer's payload records, so it must seek the key's prefix through an
// index instead of scanning every row.
func TestSqlitePruneSlotRecordsSeeksIndex(t *testing.T) {
	t.Parallel()
	wm, err := NewSqliteWatermark(filepath.Join(t.TempDir(), "wm.db"))
	if err != nil {
		t.Fatalf("NewSqliteWatermark: %v", err)
	}
	defer wm.Close()
	rows, err := wm.db.Query(
		"EXPLAIN QUERY PLAN "+sqlitePruneSlotRecordsSQL,
		slotPruneArgs(backend.KeyHash{0x51}, "kes-agent:net-a:slot:", 40)...,
	)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("plan rows: %v", err)
	}
	got := strings.Join(plan, "; ")
	if !strings.Contains(got, "SEARCH watermark USING") {
		t.Fatalf("prune plan does not seek an index: %s", got)
	}
}

func TestPostgresPruneSlotRecordsSeeksIndex(t *testing.T) {
	t.Parallel()
	wm := newTestPG(t, testPGDSN(t))
	ctx := context.Background()
	tx, err := wm.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// A small table is cheaper to scan, so forbid that and see whether the
	// planner has an index to use at all.
	if _, err := tx.Exec(ctx, "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatalf("disable seqscan: %v", err)
	}
	rows, err := tx.Query(ctx,
		"EXPLAIN "+pgPruneSlotRecordsSQL,
		slotPruneArgs(randKey(t), "kes-agent:net-a:slot:", 40)...,
	)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		plan = append(plan, line)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("plan rows: %v", err)
	}
	got := strings.Join(plan, "; ")
	if strings.Contains(got, "Seq Scan") || !strings.Contains(got, "Index Cond") {
		t.Fatalf("prune plan does not seek an index: %s", got)
	}
}

func TestPrefixEnd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"ab|slot:", "ab|slot;"},
		{"a|\x7f", "a}"},
		{"a|é", "a}"},
	} {
		if got := prefixEnd(tc.in); got != tc.want {
			t.Errorf("prefixEnd(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
