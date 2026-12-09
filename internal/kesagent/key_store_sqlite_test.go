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
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/internal/signer/watermark"
)

// openSqliteReplica opens the SQLite guard and key store at path, as one
// agent process does. Opening the same path twice stands in for two agents
// on one database file.
func openSqliteReplica(t *testing.T, path string) replica {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wm, err := watermark.NewSqliteWatermark(path)
	if err != nil {
		t.Fatalf("NewSqliteWatermark: %v", err)
	}
	t.Cleanup(func() { _ = wm.Close() })
	ks, err := NewSqliteKeyStore(ctx, wm.DB())
	if err != nil {
		t.Fatalf("NewSqliteKeyStore: %v", err)
	}
	return replica{guard: wm, keys: ks}
}

func sqliteReplicas(t *testing.T) (replica, replica) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kes-agent.db")
	return openSqliteReplica(t, path), openSqliteReplica(t, path)
}

func TestSqliteKeyAgentsShareKey(t *testing.T) {
	t.Parallel()
	ra, rb := sqliteReplicas(t)
	checkAgentsShareKey(t, ra, rb)
}

func TestSqliteKeyConcurrentInstall(t *testing.T) {
	t.Parallel()
	ra, rb := sqliteReplicas(t)
	checkConcurrentInstall(t, ra, rb)
}

func TestSqliteKeyWrongIdentityRefuses(t *testing.T) {
	t.Parallel()
	ra, rb := sqliteReplicas(t)
	checkWrongIdentity(t, ra, rb)
}

func TestSqliteKeyDropShared(t *testing.T) {
	t.Parallel()
	ra, rb := sqliteReplicas(t)
	checkDropKeyShared(t, ra, rb)
}

func TestSqliteKeyRestartReloads(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "kes-agent.db")
	checkRestartReloads(t, openSqliteReplica(t, path), func() replica {
		return openSqliteReplica(t, path)
	})
}

// TestSqliteRestartLoadsInstalledKey: an agent whose process ended after
// install-key (agent and database closed) loads the installed key from the
// file when a new one starts, and signs with it without a new opcert.
func TestSqliteRestartLoadsInstalledKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "kes-agent.db")
	cold := newColdKey(t)
	sealer := testSealer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wm, err := watermark.NewSqliteWatermark(path)
	if err != nil {
		t.Fatalf("NewSqliteWatermark: %v", err)
	}
	ks, err := NewSqliteKeyStore(ctx, wm.DB())
	if err != nil {
		t.Fatalf("NewSqliteKeyStore: %v", err)
	}
	first := sharedKeyAgent(t, cold, replica{guard: wm, keys: ks}, sealer)
	vkey, err := first.GenStagedKey()
	if err != nil {
		t.Fatalf("GenStagedKey: %v", err)
	}
	opcert := makeOpCert(t, vkey, 7, 3, cold)
	if _, err := first.InstallKey(opcert); err != nil {
		t.Fatalf("InstallKey: %v", err)
	}
	signAndVerify(t, "first run", first, sharedSpec(t, cold, vkey, opcert, 7, 52))
	first.Close()
	if err := wm.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}

	again := sharedKeyAgent(t, cold, openSqliteReplica(t, path), sealer)
	syncKeys(t, "restarted agent", again)
	if err := again.Ready(); err != nil {
		t.Fatalf("restarted agent not ready: %v", err)
	}
	info := again.Info()
	if !info.HasActiveKey || !bytes.Equal(info.ActiveKESVKey, vkey) ||
		!bytes.Equal(info.ActiveOpCert, opcert) {
		t.Fatalf("restarted agent: active key %x opcert %x, want %x", info.ActiveKESVKey, info.ActiveOpCert, vkey)
	}
	// The guard is in the same file: slot 52 was signed before the restart.
	other := sharedSpec(t, cold, vkey, opcert, 7, 52)
	other.blockNumber = 2
	if _, err := again.SignHeader(5, other.encode(t)); !errors.Is(err, ErrSlotEquivocation) {
		t.Fatalf("second header for slot 52 after restart: want ErrSlotEquivocation, got %v", err)
	}
	signAndVerify(t, "restarted agent", again, sharedSpec(t, cold, vkey, opcert, 7, 53))
}

func sealedRec(tag byte) SealedKey {
	return SealedKey{
		KESVKey:      bytes.Repeat([]byte{tag}, 32),
		Depth:        6,
		SealedPeriod: 4,
		Sealed:       bytes.Repeat([]byte{tag, 0xee}, 40),
	}
}

func newSqliteKeyStoreAt(t *testing.T, path string) *SqliteKeyStore {
	t.Helper()
	return openSqliteReplica(t, path).keys.(*SqliteKeyStore)
}

func TestSqliteKeyStoreStagedAndInstalled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ks := newSqliteKeyStoreAt(t, filepath.Join(t.TempDir(), "ks.db"))
	const pool, network = "pool-a", "net-a"

	if _, ok, err := ks.Staged(ctx, pool, network); err != nil || ok {
		t.Fatalf("empty Staged: ok=%v err=%v", ok, err)
	}
	if _, ok, err := ks.Installed(ctx, pool, network); err != nil || ok {
		t.Fatalf("empty Installed: ok=%v err=%v", ok, err)
	}

	first, second := sealedRec(1), sealedRec(2)
	if err := ks.PutStaged(ctx, pool, network, first); err != nil {
		t.Fatalf("PutStaged: %v", err)
	}
	got, ok, err := ks.Staged(ctx, pool, network)
	if err != nil || !ok {
		t.Fatalf("Staged: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(got.KESVKey, first.KESVKey) || got.Depth != first.Depth ||
		got.SealedPeriod != first.SealedPeriod || !bytes.Equal(got.Sealed, first.Sealed) ||
		len(got.OpCert) != 0 || got.Generation != 0 {
		t.Fatalf("Staged = %+v, want %+v without opcert or generation", got, first)
	}
	// Staging replaces the staged record; it is not installed.
	if err := ks.PutStaged(ctx, pool, network, second); err != nil {
		t.Fatalf("PutStaged replace: %v", err)
	}
	got, _, _ = ks.Staged(ctx, pool, network)
	if !bytes.Equal(got.KESVKey, second.KESVKey) {
		t.Fatalf("Staged vkey after replace = %x, want %x", got.KESVKey, second.KESVKey)
	}
	if _, ok, _ := ks.Installed(ctx, pool, network); ok {
		t.Fatal("staging installed the key")
	}
	// Records are per pool and per network.
	if _, ok, _ := ks.Staged(ctx, "pool-b", network); ok {
		t.Fatal("staged record leaked to another pool")
	}
	if _, ok, _ := ks.Staged(ctx, pool, "net-b"); ok {
		t.Fatal("staged record leaked to another network")
	}
}

func TestSqliteKeyStoreInstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ks := newSqliteKeyStoreAt(t, filepath.Join(t.TempDir(), "ks.db"))
	const pool, network = "pool-a", "net-a"
	rec := sealedRec(1)
	opcert := []byte("opcert-1")

	if _, err := ks.Install(ctx, pool, network, rec.KESVKey, opcert); !errors.Is(err, ErrNoStagedKey) {
		t.Fatalf("Install with nothing staged: want ErrNoStagedKey, got %v", err)
	}
	if err := ks.PutStaged(ctx, pool, network, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Install(ctx, pool, network, sealedRec(9).KESVKey, opcert); !errors.Is(err, ErrOpCertKESVK) {
		t.Fatalf("Install of another key: want ErrOpCertKESVK, got %v", err)
	}
	if _, ok, _ := ks.Staged(ctx, pool, network); !ok {
		t.Fatal("a refused install cleared the staged record")
	}

	gen, err := ks.Install(ctx, pool, network, rec.KESVKey, opcert)
	if err != nil || gen != 1 {
		t.Fatalf("Install = %d, %v; want generation 1", gen, err)
	}
	if _, ok, _ := ks.Staged(ctx, pool, network); ok {
		t.Fatal("Install left the staged record")
	}
	inst, ok, err := ks.Installed(ctx, pool, network)
	if err != nil || !ok {
		t.Fatalf("Installed: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(inst.KESVKey, rec.KESVKey) || !bytes.Equal(inst.Sealed, rec.Sealed) ||
		!bytes.Equal(inst.OpCert, opcert) || inst.Generation != 1 ||
		inst.Depth != rec.Depth || inst.SealedPeriod != rec.SealedPeriod {
		t.Fatalf("Installed = %+v", inst)
	}

	// The same opcert again is the same install.
	if gen, err := ks.Install(ctx, pool, network, rec.KESVKey, opcert); err != nil || gen != 1 {
		t.Fatalf("repeat Install = %d, %v; want generation 1", gen, err)
	}
	// A different opcert for the installed key is refused and changes nothing.
	if _, err := ks.Install(ctx, pool, network, rec.KESVKey, []byte("opcert-2")); !errors.Is(err, ErrKeyAlreadyInstalled) {
		t.Fatalf("Install with another opcert: want ErrKeyAlreadyInstalled, got %v", err)
	}
	inst, _, _ = ks.Installed(ctx, pool, network)
	if !bytes.Equal(inst.OpCert, opcert) || inst.Generation != 1 {
		t.Fatalf("a refused install changed the installed record: %+v", inst)
	}

	// A newer staged key replaces the installed one with the next generation.
	next := sealedRec(2)
	if err := ks.PutStaged(ctx, pool, network, next); err != nil {
		t.Fatal(err)
	}
	if gen, err := ks.Install(ctx, pool, network, next.KESVKey, []byte("opcert-3")); err != nil || gen != 2 {
		t.Fatalf("Install of the next key = %d, %v; want generation 2", gen, err)
	}
	inst, _, _ = ks.Installed(ctx, pool, network)
	if !bytes.Equal(inst.KESVKey, next.KESVKey) || inst.Generation != 2 {
		t.Fatalf("Installed after the next key = %+v", inst)
	}
}

// TestSqliteKeyStoreConcurrentInstall: handles on one file install the same
// staged key with different opcerts at once; exactly one wins, and the same
// opcert from both is one install.
func TestSqliteKeyStoreConcurrentInstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ks.db")
	stores := [2]*SqliteKeyStore{newSqliteKeyStoreAt(t, path), newSqliteKeyStoreAt(t, path)}
	const pool, network = "pool-a", "net-a"

	run := func(opcerts [2][]byte, vkey []byte) (gens [2]uint64, errs [2]error) {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				gens[i], errs[i] = stores[i].Install(ctx, pool, network, vkey, opcerts[i])
			}()
		}
		close(start)
		wg.Wait()
		return gens, errs
	}

	for round := range byte(20) {
		rec := sealedRec(round + 1)
		if err := stores[0].PutStaged(ctx, pool, network, rec); err != nil {
			t.Fatal(err)
		}
		opcerts := [2][]byte{{round, 0}, {round, 1}}
		_, errs := run(opcerts, rec.KESVKey)
		wins := 0
		for i, err := range errs {
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrKeyAlreadyInstalled):
			default:
				t.Fatalf("round %d install %d: %v", round, i, err)
			}
		}
		if wins != 1 {
			t.Fatalf("round %d: %d installs succeeded, want 1: %v", round, wins, errs)
		}
		inst, _, _ := stores[0].Installed(ctx, pool, network)
		winner := 0
		if errs[0] != nil {
			winner = 1
		}
		if !bytes.Equal(inst.OpCert, opcerts[winner]) {
			t.Fatalf("round %d: stored opcert %x is not the winner's %x", round, inst.OpCert, opcerts[winner])
		}
	}

	rec := sealedRec(100)
	if err := stores[0].PutStaged(ctx, pool, network, rec); err != nil {
		t.Fatal(err)
	}
	same := []byte("same-opcert")
	gens, errs := run([2][]byte{same, same}, rec.KESVKey)
	if errs[0] != nil || errs[1] != nil || gens[0] != gens[1] {
		t.Fatalf("same opcert from both: gens %v errs %v; want one generation, no errors", gens, errs)
	}
}

// TestNewSqliteKeyStoreIsIdempotent: opening the store again over a file that
// already holds records keeps them.
func TestNewSqliteKeyStoreIsIdempotent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ks.db")
	if err := newSqliteKeyStoreAt(t, path).PutStaged(ctx, "p", "n", sealedRec(1)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := newSqliteKeyStoreAt(t, path).Staged(ctx, "p", "n"); err != nil || !ok {
		t.Fatalf("Staged after reopen: ok=%v err=%v", ok, err)
	}
	if _, err := NewSqliteKeyStore(ctx, nil); err == nil {
		t.Fatal("NewSqliteKeyStore accepted a nil database")
	}
}
