//go:build unix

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

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/kesagent"
)

func sqliteStoreConfig(path string) config.KESAgentStoreConfig {
	return config.KESAgentStoreConfig{Type: "sqlite", Path: path}
}

// TestOpenKesAgentStoreSqliteKeepsKeyAcrossRestart opens the sqlite store as
// the daemon does, stages and installs a key, closes it, and opens the same
// file again: the installed key is still there.
func TestOpenKesAgentStoreSqliteKeepsKeyAcrossRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "kes-agent.db")
	rec := kesagent.SealedKey{
		KESVKey: bytes.Repeat([]byte{1}, 32), Depth: 6, SealedPeriod: 2,
		Sealed: []byte("sealed"),
	}
	ctx := context.Background()

	store, err := openKesAgentStore(sqliteStoreConfig(path))
	if err != nil {
		t.Fatalf("openKesAgentStore: %v", err)
	}
	if store == nil {
		t.Fatal("openKesAgentStore returned no store for the sqlite type")
	}
	if store.guard == nil || store.pinger == nil {
		t.Fatal("sqlite store has no guard or pinger")
	}
	if err := store.pinger.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	keys, err := store.openKeys()
	if err != nil {
		t.Fatalf("openKeys: %v", err)
	}
	if err := keys.PutStaged(ctx, "pool", "net", rec); err != nil {
		t.Fatalf("PutStaged: %v", err)
	}
	if _, err := keys.Install(ctx, "pool", "net", rec.KESVKey, []byte("opcert")); err != nil {
		t.Fatalf("Install: %v", err)
	}
	store.Close()

	store, err = openKesAgentStore(sqliteStoreConfig(path))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if store == nil {
		t.Fatal("reopen returned no store for the sqlite type")
	}
	defer store.Close()
	keys, err = store.openKeys()
	if err != nil {
		t.Fatalf("reopen openKeys: %v", err)
	}
	got, ok, err := keys.Installed(ctx, "pool", "net")
	if err != nil || !ok {
		t.Fatalf("Installed after reopen = %+v, %v, %v", got, ok, err)
	}
	want := rec
	want.OpCert = []byte("opcert")
	want.Generation = 1
	if !bytes.Equal(got.KESVKey, want.KESVKey) || got.Depth != want.Depth ||
		got.SealedPeriod != want.SealedPeriod ||
		!bytes.Equal(got.Sealed, want.Sealed) ||
		!bytes.Equal(got.OpCert, want.OpCert) ||
		got.Generation != want.Generation {
		t.Fatalf("Installed after reopen = %+v, want %+v", got, want)
	}
}

// TestOpenKesAgentStoreSqliteCreatesPrivateFile: a missing database file is
// created readable by its owner only.
func TestOpenKesAgentStoreSqliteCreatesPrivateFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "kes-agent.db")
	store, err := openKesAgentStore(sqliteStoreConfig(path))
	if err != nil {
		t.Fatalf("openKesAgentStore: %v", err)
	}
	if store == nil {
		t.Fatal("openKesAgentStore returned no store for the sqlite type")
	}
	defer store.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("new database file has mode %04o; want no group/other access", info.Mode().Perm())
	}
}

// TestOpenKesAgentStoreSqliteRefusesPermissiveFile: a database file that
// group or other can access holds the slot guard and the sealed key, so it is
// refused as other secret files are, before it is opened.
func TestOpenKesAgentStoreSqliteRefusesPermissiveFile(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		t.Run(mode.String(), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "kes-agent.db")
			if err := os.WriteFile(path, nil, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			store, err := openKesAgentStore(sqliteStoreConfig(path))
			if err == nil {
				store.Close()
				t.Fatal("opened a database file with group/other access")
			}
			if !errors.Is(err, bursa.ErrInsecureFileMode) {
				t.Fatalf("err = %v, want ErrInsecureFileMode", err)
			}
			if !strings.Contains(err.Error(), "kes_agent.store.path") {
				t.Fatalf("err = %v, want it to name kes_agent.store.path", err)
			}
		})
	}
}

// TestOpenKesAgentStoreSqliteRefusesDirectory: the path must be a regular
// file.
func TestOpenKesAgentStoreSqliteRefusesDirectory(t *testing.T) {
	t.Parallel()
	store, err := openKesAgentStore(sqliteStoreConfig(t.TempDir()))
	if err == nil {
		store.Close()
		t.Fatal("opened a directory as the database file")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v, want a not-a-regular-file refusal", err)
	}
}

// openWithin runs openKesAgentStore and fails the test, rather than hanging,
// when it does not return: opening a FIFO for reading blocks until a writer
// appears.
func openWithin(
	t *testing.T,
	path string,
) (*kesAgentStore, error) {
	t.Helper()
	type result struct {
		store *kesAgentStore
		err   error
	}
	done := make(chan result, 1)
	go func() {
		store, err := openKesAgentStore(sqliteStoreConfig(path))
		done <- result{store, err}
	}()
	select {
	case r := <-done:
		return r.store, r.err
	case <-time.After(5 * time.Second):
		// Open the FIFO for writing so the blocked reader returns.
		if f, err := os.OpenFile(path, os.O_RDWR, 0); err == nil {
			_ = f.Close()
		}
		r := <-done
		if r.store != nil {
			r.store.Close()
		}
		t.Fatalf("openKesAgentStore blocked on %q", path)
		return nil, nil
	}
}

// TestOpenKesAgentStoreSqliteRefusesFIFO: a FIFO is refused without being
// opened, which would block.
func TestOpenKesAgentStoreSqliteRefusesFIFO(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "kes-agent.db")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := openWithin(t, path)
	if err == nil {
		if store != nil {
			store.Close()
		}
		t.Fatal("opened a FIFO as the database file")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v, want a not-a-regular-file refusal", err)
	}
}

// TestOpenKesAgentStoreSqliteRefusesSymlink: a symlink is refused even when
// it points at a private regular file.
func TestOpenKesAgentStoreSqliteRefusesSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "target.db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "kes-agent.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	store, err := openKesAgentStore(sqliteStoreConfig(link))
	if err == nil {
		if store != nil {
			store.Close()
		}
		t.Fatal("opened a symlink as the database file")
	}
	if !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v, want a not-a-regular-file refusal", err)
	}
}

// TestOpenKesAgentStoreSqliteChecksSideFiles: SQLite's -wal, -shm and
// -journal files hold database content, so one that exists is held to the
// same rules as the database file.
func TestOpenKesAgentStoreSqliteChecksSideFiles(t *testing.T) {
	t.Parallel()
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		t.Run(suffix+" mode", func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "kes-agent.db")
			side := path + suffix
			if err := os.WriteFile(side, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(side, 0o644); err != nil {
				t.Fatal(err)
			}
			store, err := openKesAgentStore(sqliteStoreConfig(path))
			if err == nil {
				if store != nil {
					store.Close()
				}
				t.Fatalf("opened with a group/other-readable %s file", suffix)
			}
			if !errors.Is(err, bursa.ErrInsecureFileMode) ||
				!strings.Contains(err.Error(), suffix) {
				t.Fatalf("err = %v, want ErrInsecureFileMode naming %s", err, suffix)
			}
		})
		t.Run(suffix+" symlink", func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "kes-agent.db")
			if err := os.Symlink(target, path+suffix); err != nil {
				t.Fatal(err)
			}
			store, err := openKesAgentStore(sqliteStoreConfig(path))
			if err == nil {
				if store != nil {
					store.Close()
				}
				t.Fatalf("opened with a symlinked %s file", suffix)
			}
			if !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("err = %v, want a not-a-regular-file refusal", err)
			}
		})
	}
}
