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
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/watermark"
)

// checkSlotRecordsPruned signs a header at slot 52 (KES period 5, 10 slots per
// period) over a store that already holds slot records from earlier periods,
// and checks which of them the signature leaves behind. The floor is period 5,
// so records below slot 40 (one period of margin) go and the rest stay.
func checkSlotRecordsPruned(t *testing.T, store SharedGuardStore) {
	t.Helper()
	ctx := context.Background()
	cold := newColdKey(t)
	key := backend.HashPublicKey(cold.pub)
	prefix := "kes-agent:" + networkScope(epoch, 0) + ":slot:"
	otherNet := "kes-agent:" + networkScope(epoch, 764824073) + ":slot:"
	var otherKey backend.KeyHash
	otherKey[0] = 0xEE
	// 100 sorts below 39 as text: a text comparison would delete it.
	old := []string{"5", "9", "10", "39"}
	live := []string{"40", "41", "100"}
	for _, s := range append(append([]string{}, old...), live...) {
		for _, rec := range []struct {
			k backend.KeyHash
			p string
		}{{key, prefix}, {key, otherNet}, {otherKey, prefix}} {
			if err := store.Commit(ctx, rec.k, rec.p+s, []byte("body")); err != nil {
				t.Fatalf("seed %s%s: %v", rec.p, s, err)
			}
		}
	}

	a, spec := sharedHeaderAgent(t, cold, store, 7)
	if _, err := a.SignHeader(5, spec.encode(t)); err != nil {
		t.Fatalf("SignHeader slot 52: %v", err)
	}

	has := func(k backend.KeyHash, p, s string) bool {
		t.Helper()
		return hasSlotRecord(t, store, k, p+s)
	}
	for _, s := range old {
		if has(key, prefix, s) {
			t.Errorf("slot %s record of the signing key was not pruned", s)
		}
	}
	for _, s := range live {
		if !has(key, prefix, s) {
			t.Errorf("slot %s record of the signing key was pruned", s)
		}
	}
	for _, s := range append(append([]string{}, old...), live...) {
		if !has(key, otherNet, s) {
			t.Errorf("slot %s record of another network was pruned", s)
		}
		if !has(otherKey, prefix, s) {
			t.Errorf("slot %s record of another key was pruned", s)
		}
	}
	if !has(key, prefix, "52") {
		t.Error("the signed slot 52 has no record")
	}

	// A guard opened afterwards still refuses a pruned slot, through the
	// floor, and a slot inside the margin or the current period.
	g := openSharedGuard(t, store, cold, epoch)
	if err := g.AuthorizeHeader(
		"k", 3, 39, []byte("other"),
	); !errors.Is(err, ErrPeriodRollback) {
		t.Errorf("pruned slot 39 re-offered: want ErrPeriodRollback, got %v", err)
	}
	if err := g.AuthorizeHeader(
		"k", 5, 52, []byte("other"),
	); !errors.Is(err, ErrSlotEquivocation) {
		t.Errorf("slot 52 re-offered: want ErrSlotEquivocation, got %v", err)
	}
}

func TestSqliteSlotRecordsPruned(t *testing.T) {
	t.Parallel()
	store, err := watermark.NewSqliteWatermark(
		filepath.Join(t.TempDir(), "wm.db"),
	)
	if err != nil {
		t.Fatalf("NewSqliteWatermark: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	checkSlotRecordsPruned(t, store)
}

func TestPostgresSlotRecordsPruned(t *testing.T) {
	t.Parallel()
	checkSlotRecordsPruned(t, testPGStore(t))
}

// A store that cannot prune keeps every record: MemWatermark retains all.
func TestMemSlotRecordsNotPruned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := watermark.NewMemWatermark()
	cold := newColdKey(t)
	key := backend.HashPublicKey(cold.pub)
	scope := "kes-agent:" + networkScope(epoch, 0) + ":slot:5"
	if err := store.Commit(ctx, key, scope, []byte("body")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	a, spec := sharedHeaderAgent(t, cold, store, 7)
	if _, err := a.SignHeader(5, spec.encode(t)); err != nil {
		t.Fatalf("SignHeader: %v", err)
	}
	if err := store.Check(ctx, key, scope, []byte("other")); !errors.Is(
		err, watermark.ErrConflict,
	) {
		t.Fatalf("slot 5 record of a store without pruning: got %v", err)
	}
}

// hasSlotRecord reports whether store still holds a record for scope: a
// divergent body is refused (ErrConflict) only where a record remains. Any
// other error fails the test rather than reading as a deletion.
func hasSlotRecord(
	t *testing.T,
	store SharedGuardStore,
	k backend.KeyHash,
	scope string,
) bool {
	t.Helper()
	err := store.Check(context.Background(), k, scope, []byte("other"))
	if err != nil && !errors.Is(err, watermark.ErrConflict) {
		t.Fatalf("check %s: %v", scope, err)
	}
	return errors.Is(err, watermark.ErrConflict)
}
