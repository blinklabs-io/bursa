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
	"sync/atomic"
	"testing"

	"github.com/blinklabs-io/bursa/internal/kesagent/securemem"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// failDropKeyStore fails Drop while fail is set.
type failDropKeyStore struct {
	*memKeyStore
	fail atomic.Bool
}

func (f *failDropKeyStore) Drop(
	ctx context.Context,
	pool, network string,
	installed, staged bool,
) error {
	if f.fail.Load() {
		return errStoreDown
	}
	return f.memKeyStore.Drop(ctx, pool, network, installed, staged)
}

// TestDropKeyStoreFailure: when the key store cannot delete the record,
// drop-key still wipes the local key and reports the error, the dropping
// replica does not reload the record at its next sync, and repeating the
// command once the store is back removes the key everywhere.
func TestDropKeyStoreFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem, _ := memReplicas()
	store := &failDropKeyStore{memKeyStore: mem.keys.(*memKeyStore)}
	r := replica{guard: mem.guard, keys: store}
	cold := newColdKey(t)
	sealer := testSealer(t)
	a := sharedKeyAgent(t, cold, r, sealer)
	b := sharedKeyAgent(t, cold, r, sealer)
	vkey, err := a.GenStagedKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.InstallKey(makeOpCert(t, vkey, 7, 3, cold)); err != nil {
		t.Fatal(err)
	}
	syncKeys(t, "B", b)
	p := sole(t, a)

	store.fail.Store(true)
	if err := a.DropKey("active"); !errors.Is(err, errStoreDown) {
		t.Fatalf("drop-key with the store down: want %v, got %v", errStoreDown, err)
	}
	if a.Info().HasActiveKey {
		t.Fatal("drop-key kept the local key when the store call failed")
	}
	if _, ok, err := store.Installed(ctx, p.keyPool, p.keyNetwork); err != nil || !ok {
		t.Fatalf("installed record after a failed drop: ok=%v err=%v", ok, err)
	}
	syncKeys(t, "A", a)
	if a.Info().HasActiveKey {
		t.Fatal("a sync reloaded the key A dropped while the store was down")
	}

	store.fail.Store(false)
	if err := a.DropKey("active"); err != nil {
		t.Fatalf("repeated drop-key: %v", err)
	}
	if _, ok, err := store.Installed(ctx, p.keyPool, p.keyNetwork); err != nil || ok {
		t.Fatalf("installed record after the repeated drop: ok=%v err=%v", ok, err)
	}
	syncKeys(t, "B", b)
	if b.Info().HasActiveKey {
		t.Fatal("B still holds the key after the repeated drop-key")
	}
}

// TestSyncDropClearsExhausted: a replica that stops serving a key another
// replica dropped from the store no longer reports an exhausted key.
func TestSyncDropClearsExhausted(t *testing.T) {
	t.Parallel()
	ra, rb := memReplicas()
	cold := newColdKey(t)
	sealer := testSealer(t)
	a := sharedKeyAgent(t, cold, ra, sealer)
	b := sharedKeyAgent(t, cold, rb, sealer)
	vkey, err := a.GenStagedKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.InstallKey(makeOpCert(t, vkey, 7, 3, cold)); err != nil {
		t.Fatal(err)
	}
	syncKeys(t, "B", b)
	metrics := NewMetrics().forProfile(DefaultProfileName)
	if metrics == nil {
		t.Fatal("forProfile returned nil")
	}
	pb := sole(t, b)
	pb.mu.Lock()
	pb.metrics = metrics
	pb.mu.Unlock()
	metrics.setExhausted(true) // the reading B's key had before the drop

	if err := a.DropKey("active"); err != nil {
		t.Fatal(err)
	}
	syncKeys(t, "B", b)
	if b.Info().HasActiveKey {
		t.Fatal("B still holds the key dropped from the shared store")
	}
	if got := testutil.ToFloat64(
		metrics.exhausted.WithLabelValues(DefaultProfileName),
	); got != 0 {
		t.Fatalf("exhausted gauge = %v, want 0 (no active key)", got)
	}
}

// queuePush subscribes to a's profile and leaves one key push queued on the
// subscription, as a serve-key subscriber that has not read it yet would.
func queuePush(t *testing.T, a *Agent) chan KeyPush {
	t.Helper()
	p := sole(t, a)
	id, ch, current := p.subscribe()
	t.Cleanup(func() { p.unsubscribe(id) })
	if current == nil {
		t.Fatal("subscribe returned no key push")
	}
	securemem.Wipe(current.KESSignKey)
	p.mu.Lock()
	p.broadcastLocked()
	p.mu.Unlock()
	if len(ch) != 1 {
		t.Fatalf("queued pushes = %d, want 1", len(ch))
	}
	return ch
}

// TestDropKeyWipesQueuedPushes: once a replica stops serving a dropped key,
// no push of it stays queued for a serve-key subscriber, whether the drop
// was local or reached the replica through the shared key store.
func TestDropKeyWipesQueuedPushes(t *testing.T) {
	t.Parallel()
	t.Run("local", func(t *testing.T) {
		t.Parallel()
		r, _ := memReplicas()
		cold := newColdKey(t)
		a := sharedKeyAgent(t, cold, r, testSealer(t))
		vkey, err := a.GenStagedKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.InstallKey(makeOpCert(t, vkey, 7, 3, cold)); err != nil {
			t.Fatal(err)
		}
		ch := queuePush(t, a)
		if err := a.DropKey("active"); err != nil {
			t.Fatal(err)
		}
		if len(ch) != 0 {
			t.Fatal("a push of the dropped key is still queued")
		}
	})
	t.Run("staged only", func(t *testing.T) {
		t.Parallel()
		r, _ := memReplicas()
		cold := newColdKey(t)
		a := sharedKeyAgent(t, cold, r, testSealer(t))
		vkey, err := a.GenStagedKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.InstallKey(makeOpCert(t, vkey, 7, 3, cold)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.GenStagedKey(); err != nil {
			t.Fatal(err)
		}
		ch := queuePush(t, a)
		if err := a.DropKey("staged"); err != nil {
			t.Fatal(err)
		}
		if len(ch) != 1 {
			t.Fatal("dropping the staged key discarded a push of the active key")
		}
		kp := <-ch
		securemem.Wipe(kp.KESSignKey)
	})
	t.Run("synced", func(t *testing.T) {
		t.Parallel()
		ra, rb := memReplicas()
		cold := newColdKey(t)
		sealer := testSealer(t)
		a := sharedKeyAgent(t, cold, ra, sealer)
		b := sharedKeyAgent(t, cold, rb, sealer)
		vkey, err := a.GenStagedKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.InstallKey(makeOpCert(t, vkey, 7, 3, cold)); err != nil {
			t.Fatal(err)
		}
		syncKeys(t, "B", b)
		ch := queuePush(t, b)
		if err := a.DropKey("active"); err != nil {
			t.Fatal(err)
		}
		syncKeys(t, "B", b)
		if b.Info().HasActiveKey {
			t.Fatal("B still holds the key dropped from the shared store")
		}
		if len(ch) != 0 {
			t.Fatal("B still has a push of the dropped key queued")
		}
	})
}
