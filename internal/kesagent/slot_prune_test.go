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
	"sync/atomic"
	"testing"
	"time"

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
	waitForPrunes(a.profiles[0].guard.(*sharedGuard))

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

// waitForPrunes waits for the slot record prunes g has scheduled. Callers
// sign nothing meanwhile.
func waitForPrunes(g *sharedGuard) {
	g.pruneDone.Wait()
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

// seedSlotRecords commits a record for each slot under the guard's prefix.
func seedSlotRecords(
	t *testing.T,
	store SharedGuardStore,
	g *sharedGuard,
	body string,
	slots ...string,
) {
	t.Helper()
	for _, s := range slots {
		if err := store.Commit(
			context.Background(), g.key, g.slotPrefix+s, []byte(body),
		); err != nil {
			t.Fatalf("seed %s: %v", s, err)
		}
	}
}

// checkPruneOnEveryFloorAdvance raises the floor to period 5 (10 slots per
// period) through calls that do not record a header, and checks the slot
// records below slot 40 are pruned all the same: an equivocation refused
// after the floor was raised, and a period-only Authorize.
func checkPruneOnEveryFloorAdvance(
	t *testing.T,
	newStore func(t *testing.T) SharedGuardStore,
) {
	t.Helper()
	t.Run("equivocation", func(t *testing.T) {
		store := newStore(t)
		g := openSharedGuard(t, store, newColdKey(t), epoch)
		g.slotsPerKESPeriod = 10
		seedSlotRecords(t, store, g, "body", "5", "39", "40")
		seedSlotRecords(t, store, g, "first", "52")
		if err := g.AuthorizeHeader(
			"k", 5, 52, []byte("second"),
		); !errors.Is(err, ErrSlotEquivocation) {
			t.Fatalf("slot 52: want ErrSlotEquivocation, got %v", err)
		}
		waitForPrunes(g)
		if floor, _ := g.Floor(); floor != 5 {
			t.Fatalf("floor %d after the refused header, want 5", floor)
		}
		for _, s := range []string{"5", "39"} {
			if hasSlotRecord(t, store, g.key, g.slotPrefix+s) {
				t.Errorf("slot %s survived a floor raised by an equivocation", s)
			}
		}
		if !hasSlotRecord(t, store, g.key, g.slotPrefix+"40") {
			t.Error("slot 40 inside the margin was pruned")
		}
	})
	t.Run("authorize", func(t *testing.T) {
		store := newStore(t)
		g := openSharedGuard(t, store, newColdKey(t), epoch)
		g.slotsPerKESPeriod = 10
		seedSlotRecords(t, store, g, "body", "5", "39", "40")
		if err := g.Authorize("k", 5); err != nil {
			t.Fatalf("Authorize period 5: %v", err)
		}
		waitForPrunes(g)
		for _, s := range []string{"5", "39"} {
			if hasSlotRecord(t, store, g.key, g.slotPrefix+s) {
				t.Errorf("slot %s survived a floor raised by Authorize", s)
			}
		}
		if !hasSlotRecord(t, store, g.key, g.slotPrefix+"40") {
			t.Error("slot 40 inside the margin was pruned")
		}
	})
}

func TestSqlitePruneOnEveryFloorAdvance(t *testing.T) {
	t.Parallel()
	checkPruneOnEveryFloorAdvance(t, func(t *testing.T) SharedGuardStore {
		store, err := watermark.NewSqliteWatermark(
			filepath.Join(t.TempDir(), "wm.db"),
		)
		if err != nil {
			t.Fatalf("NewSqliteWatermark: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	})
}

func TestPostgresPruneOnEveryFloorAdvance(t *testing.T) {
	t.Parallel()
	checkPruneOnEveryFloorAdvance(t, func(t *testing.T) SharedGuardStore {
		return testPGStore(t)
	})
}

// failingPruneStore is a store whose slot record prune always fails.
type failingPruneStore struct {
	SharedGuardStore
}

func (failingPruneStore) PruneSlotRecords(
	context.Context, backend.KeyHash, string, uint64,
) (int64, error) {
	return 0, errors.New("prune failed")
}

// A failed prune never fails the signature, but it is reported as a failed
// store write, so the guard store error metric counts it.
func TestSlotRecordPruneFailureReported(t *testing.T) {
	t.Parallel()
	store := failingPruneStore{watermark.NewMemWatermark()}
	g := openSharedGuard(t, store, newColdKey(t), epoch)
	g.slotsPerKESPeriod = 10
	var failed int
	g.onWrite = func(_ time.Duration, f bool) {
		if f {
			failed++
		}
	}
	if err := g.AuthorizeHeader("k", 5, 52, []byte("body")); err != nil {
		t.Fatalf("AuthorizeHeader slot 52: %v", err)
	}
	waitForPrunes(g)
	if failed != 1 {
		t.Fatalf("failed store writes reported: %d, want 1 (the prune)", failed)
	}
}

// blockingPruneStore is a store whose slot record prune blocks until release
// is closed, and counts the prunes running at once.
type blockingPruneStore struct {
	SharedGuardStore
	release chan struct{}
	started chan struct{}
	running atomic.Int32
	most    atomic.Int32
	calls   atomic.Int32
}

func (s *blockingPruneStore) PruneSlotRecords(
	ctx context.Context, _ backend.KeyHash, _ string, _ uint64,
) (int64, error) {
	n := s.running.Add(1)
	defer s.running.Add(-1)
	for {
		m := s.most.Load()
		if n <= m || s.most.CompareAndSwap(m, n) {
			break
		}
	}
	s.calls.Add(1)
	select {
	case s.started <- struct{}{}:
	default:
	}
	<-s.release
	return 0, ctx.Err()
}

// A slow prune must not delay the signature that raised the floor, nor a
// later one: Cardano slots are one second. The prune runs off the signing
// path, one at a time, and Close waits for it.
func TestSlotRecordPruneOffSigningPath(t *testing.T) {
	t.Parallel()
	store := &blockingPruneStore{
		SharedGuardStore: watermark.NewMemWatermark(),
		release:          make(chan struct{}),
		started:          make(chan struct{}, 1),
	}
	g, err := newSharedGuard(store, newColdKey(t).pub, epoch, 0)
	if err != nil {
		t.Fatalf("newSharedGuard: %v", err)
	}
	g.slotsPerKESPeriod = 10
	for i, h := range []struct{ period, slot uint64 }{{5, 52}, {6, 61}} {
		done := make(chan error, 1)
		go func() {
			done <- g.AuthorizeHeader("k", h.period, h.slot, []byte("body"))
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("AuthorizeHeader %d: %v", i, err)
			}
		case <-time.After(250 * time.Millisecond):
			close(store.release)
			t.Fatalf("AuthorizeHeader %d waited on the slot record prune", i)
		}
	}
	select {
	case <-store.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the slot record prune never ran")
	}
	closed := make(chan struct{})
	go func() {
		g.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a prune was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(store.release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close never returned after the prune finished")
	}
	if most := store.most.Load(); most != 1 {
		t.Errorf("prunes running at once: %d, want 1", most)
	}
	// The floor rose twice; the second prune runs after the first, or is
	// folded into it, never alongside it.
	if calls := store.calls.Load(); calls < 1 || calls > 2 {
		t.Errorf("prunes run: %d, want 1 or 2", calls)
	}
}
