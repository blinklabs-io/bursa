// Copyright 2025 Blink Labs Software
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

package storage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileStore(t *testing.T) {
	// Create a temporary directory for testing
	tempDir, err := os.MkdirTemp("", "bursa-storage-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	store := NewFileStore(tempDir)

	t.Run("CreateWallet", func(t *testing.T) {
		wallet, err := store.CreateWallet("test-wallet")
		assert.NoError(t, err)
		assert.Equal(t, "test-wallet", wallet.Name())
		assert.Empty(t, wallet.Description())
	})

	t.Run("SaveAndLoadWallet", func(t *testing.T) {
		wallet, err := store.CreateWallet("save-test")
		assert.NoError(t, err)

		// Create a bursa wallet to populate from
		bursaWallet, err := bursa.NewWallet(
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		)
		require.NoError(t, err)

		err = wallet.PopulateFrom(bursaWallet)
		require.NoError(t, err)

		// Save the wallet
		err = wallet.Save(context.Background())
		require.NoError(t, err)

		// Load the wallet
		loadedWallet, err := store.GetWallet(context.Background(), "save-test")
		require.NoError(t, err)

		assert.Equal(t, "save-test", loadedWallet.Name())
		assert.Equal(
			t,
			"Wallet created from bursa.Wallet",
			loadedWallet.Description(),
		)

		// Check that items were saved
		items := loadedWallet.ListItems()
		assert.Contains(t, items, "mnemonic")
		assert.Contains(t, items, "payment_address")
		assert.Contains(t, items, "stake_address")
	})

	t.Run("PopulateTo", func(t *testing.T) {
		wallet, err := store.CreateWallet("populate-to-test")
		assert.NoError(t, err)

		// Create a bursa wallet to populate from
		originalWallet, err := bursa.NewWallet(
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		)
		require.NoError(t, err)

		err = wallet.PopulateFrom(originalWallet)
		require.NoError(t, err)

		// Save and reload the wallet
		err = wallet.Save(context.Background())
		require.NoError(t, err)

		loadedWallet, err := store.GetWallet(
			context.Background(),
			"populate-to-test",
		)
		require.NoError(t, err)

		// Create a new empty bursa wallet and populate it
		newWallet := &bursa.Wallet{}
		err = loadedWallet.PopulateTo(newWallet)
		require.NoError(t, err)

		// Verify the data was populated correctly
		assert.Equal(t, originalWallet.Mnemonic, newWallet.Mnemonic)
		assert.Equal(t, originalWallet.PaymentAddress, newWallet.PaymentAddress)
		assert.Equal(t, originalWallet.StakeAddress, newWallet.StakeAddress)
	})

	t.Run("ListWallets", func(t *testing.T) {
		// Create a few wallets
		wallet1, err := store.CreateWallet("list-test-1")
		assert.NoError(t, err)
		wallet2, err := store.CreateWallet("list-test-2")
		assert.NoError(t, err)

		err = wallet1.Save(context.Background())
		require.NoError(t, err)
		err = wallet2.Save(context.Background())
		require.NoError(t, err)

		wallets, err := store.ListWallets(context.Background())
		require.NoError(t, err)

		names := make([]string, len(wallets))
		for i, w := range wallets {
			names[i] = w.Name()
		}

		assert.Contains(t, names, "list-test-1")
		assert.Contains(t, names, "list-test-2")
	})

	t.Run("DeleteWallet", func(t *testing.T) {
		wallet, err := store.CreateWallet("delete-test")
		assert.NoError(t, err)
		err = wallet.Save(context.Background())
		require.NoError(t, err)

		// Verify it exists
		_, err = store.GetWallet(context.Background(), "delete-test")
		require.NoError(t, err)

		// Delete it
		err = store.DeleteWallet(context.Background(), "delete-test")
		require.NoError(t, err)

		// Verify it's gone
		_, err = store.GetWallet(context.Background(), "delete-test")
		assert.Error(t, err)
	})

	t.Run("WalletNotFound", func(t *testing.T) {
		_, err := store.GetWallet(context.Background(), "nonexistent")
		assert.Error(t, err)
	})
}

func TestFileStoreListWalletsReleasesStoreLockBeforeLoading(t *testing.T) {
	store := NewFileStore(t.TempDir())
	wallet, err := store.CreateWallet("list-lock")
	require.NoError(t, err)
	require.NoError(t, wallet.Save(context.Background()))

	loadStarted := make(chan struct{})
	continueLoading := make(chan struct{})
	writeLockAvailable := make(chan bool, 1)
	store.listWalletLoadHook = func() {
		acquired := store.mu.TryLock()
		if acquired {
			store.mu.Unlock()
		}
		writeLockAvailable <- acquired
		close(loadStarted)
		<-continueLoading
	}

	listDone := make(chan error, 1)
	go func() {
		_, err := store.ListWallets(context.Background())
		listDone <- err
	}()
	<-loadStarted

	// ListWallets must not retain a read lock while loading a wallet. A
	// writer must be able to acquire the store lock at this handoff.
	writeLockAcquired := <-writeLockAvailable
	close(continueLoading)
	require.True(
		t,
		writeLockAcquired,
		"ListWallets retained the store read lock",
	)

	select {
	case err := <-listDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ListWallets did not complete")
	}
}

func TestFileStoreWalletOperations(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "bursa-wallet-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	store := NewFileStore(tempDir)
	wallet, err := store.CreateWallet("ops-test")
	assert.NoError(t, err)

	t.Run("ItemOperations", func(t *testing.T) {
		// Test PutItem and GetItem
		wallet.PutItem("test-key", "test-value")
		value, err := wallet.GetItem("test-key")
		require.NoError(t, err)
		assert.Equal(t, "test-value", value)

		// Test ListItems
		items := wallet.ListItems()
		assert.Contains(t, items, "test-key")

		// Test DeleteItem
		wallet.DeleteItem("test-key")
		_, err = wallet.GetItem("test-key")
		assert.Error(t, err)
	})

	t.Run("GetNonexistentItem", func(t *testing.T) {
		_, err := wallet.GetItem("nonexistent")
		assert.Error(t, err)
	})
}

func TestFileStoreDirectoryStructure(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "bursa-dir-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	store := NewFileStore(tempDir)
	wallet, err := store.CreateWallet("dir-test")
	assert.NoError(t, err)
	wallet.PutItem("test", "data")

	err = wallet.Save(context.Background())
	require.NoError(t, err)

	// Check directory structure
	walletDir := filepath.Join(tempDir, "wallet-dir-test")
	assert.DirExists(t, walletDir)

	walletFile := filepath.Join(walletDir, "wallet.json")
	assert.FileExists(t, walletFile)
}

func TestFileStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(dir)
	ctx := context.Background()

	w, err := store.CreateWallet("w1")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	w.PutItem("my-key", "my-value")
	if err := w.Save(ctx); err != nil {
		t.Fatalf("save: %v", err)
	}
	w2, err := store.GetWallet(ctx, "w1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	got, err := w2.GetItem("my-key")
	if err != nil {
		t.Fatalf("get item: %v", err)
	}
	if got != "my-value" {
		t.Fatalf("round trip mismatch: got %q", got)
	}
}

func TestFileStoreGetWalletRejectsSymlinkedWalletPath(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(dir)

	outside := filepath.Join(t.TempDir(), "wallet")
	require.NoError(t, os.Mkdir(outside, 0o700))
	require.NoError(t, os.WriteFile(
		filepath.Join(outside, "wallet.json"),
		[]byte(`{"items":{"secret":"value"}}`),
		0o600,
	))
	require.NoError(t, os.Symlink(outside, store.walletDir("linked")))

	_, err := store.GetWallet(context.Background(), "linked")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "directory is a symlink")
}

func TestFileStoreGetWalletRejectsSymlinkedWalletFile(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(dir)
	walletDir := store.walletDir("linked-file")
	require.NoError(t, os.Mkdir(walletDir, 0o700))

	target := filepath.Join(t.TempDir(), "wallet.json")
	require.NoError(t, os.WriteFile(
		target,
		[]byte(`{"items":{"secret":"value"}}`),
		0o600,
	))
	require.NoError(
		t,
		os.Symlink(target, filepath.Join(walletDir, "wallet.json")),
	)

	_, err := store.GetWallet(context.Background(), "linked-file")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "file is a symlink")
}

func TestFileStoreGetWalletRejectsOversizedWalletFile(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(dir)
	walletDir := store.walletDir("oversized")
	require.NoError(t, os.Mkdir(walletDir, 0o700))
	require.NoError(t, os.WriteFile(
		filepath.Join(walletDir, "wallet.json"),
		make([]byte, expectedMaxWalletFileSize+1),
		0o600,
	))

	_, err := store.GetWallet(context.Background(), "oversized")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}

const expectedMaxWalletFileSize = 4 << 20

func TestFileStoreSaveRefusesEncryptedWalletWithoutKMS(t *testing.T) {
	cfg := config.GetConfig()
	previousResourceID := cfg.Google.ResourceId
	cfg.Google.ResourceId = ""
	t.Cleanup(func() {
		cfg.Google.ResourceId = previousResourceID
	})

	dir := t.TempDir()
	store := NewFileStore(dir)
	ctx := context.Background()

	wallet := &fileWallet{
		name:            "kms-required",
		items:           map[string]string{"mnemonic": "secret seed phrase"},
		store:           store,
		encryptedAtRest: true,
	}

	walletPath := store.walletPath(wallet.name)
	require.NoError(t, os.MkdirAll(filepath.Dir(walletPath), 0o700))
	original := []byte(`{"sops":{"kms":[]}}` + "\n")
	require.NoError(t, os.WriteFile(walletPath, original, 0o600))

	wallet.PutItem("payment_address", "addr_test1changed")
	err := wallet.Save(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "google kms resource id")

	got, err := os.ReadFile(walletPath)
	require.NoError(t, err)
	assert.Equal(t, original, got)
}

func TestFileStoreInvalidWalletNames(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "bursa-invalid-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	store := NewFileStore(tempDir)

	invalidNames := []string{
		"",                          // empty name
		"../../../etc/passwd",       // path traversal
		"wallet/../secret",          // path traversal with valid prefix
		"wallet/with/slashes",       // path separators
		"wallet\\with\\backslashes", // backslashes
		"wallet with spaces",        // spaces (not in allowed charset)
		"wallet@special",            // special characters
		strings.Repeat("a", 256),    // too long
	}

	t.Run("CreateWalletRejectsInvalidNames", func(t *testing.T) {
		for _, name := range invalidNames {
			_, err := store.CreateWallet(name)
			assert.Error(
				t,
				err,
				"CreateWallet should reject invalid name: %s",
				name,
			)
		}
	})

	t.Run("GetWalletRejectsInvalidNames", func(t *testing.T) {
		for _, name := range invalidNames {
			_, err := store.GetWallet(context.Background(), name)
			assert.Error(
				t,
				err,
				"GetWallet should reject invalid name: %s",
				name,
			)
		}
	})

	t.Run("DeleteWalletRejectsInvalidNames", func(t *testing.T) {
		for _, name := range invalidNames {
			err := store.DeleteWallet(context.Background(), name)
			assert.Error(
				t,
				err,
				"DeleteWallet should reject invalid name: %s",
				name,
			)
		}
	})

	// Test that valid names work
	validNames := []string{
		"simple",
		"with-numbers-123",
		"with_underscores",
		"mixed-123_abc",
		"a",
		"long-but-valid-name-1234567890",
	}

	t.Run("ValidNamesWork", func(t *testing.T) {
		for _, name := range validNames {
			wallet, err := store.CreateWallet(name)
			assert.NoError(t, err)
			assert.Equal(t, name, wallet.Name())

			err = wallet.Save(context.Background())
			assert.NoError(t, err, "Save should work for valid name: %s", name)

			loaded, err := store.GetWallet(context.Background(), name)
			assert.NoError(
				t,
				err,
				"GetWallet should work for valid name: %s",
				name,
			)
			assert.Equal(t, name, loaded.Name())
		}
	})
}

func TestFileStoreEncryptsAtRestWithAgeRecipient(t *testing.T) {
	// Not t.Parallel: see useAgeRecipient.
	useAgeRecipient(t)

	store := NewFileStore(t.TempDir())
	ctx := context.Background()
	w, err := store.CreateWallet("age-wallet")
	require.NoError(t, err)
	w.PutItem("mnemonic", "secret seed phrase")
	require.NoError(t, w.Save(ctx))

	onDisk, err := os.ReadFile(store.walletPath("age-wallet"))
	require.NoError(t, err)
	assert.NotContains(t, string(onDisk), "secret seed phrase")

	got, err := store.GetWallet(ctx, "age-wallet")
	require.NoError(t, err)
	item, err := got.GetItem("mnemonic")
	require.NoError(t, err)
	assert.Equal(t, "secret seed phrase", item)
}

// walletDir returns the directory path for a wallet
func (s *FileStore) walletDir(name string) string {
	if err := validateWalletName(name); err != nil {
		// This should never happen if validation is done at public API boundaries
		panic(fmt.Sprintf("invalid wallet name in walletDir: %v", err))
	}
	return filepath.Join(s.baseDir, "wallet-"+name)
}

// walletPath returns the file path for a wallet
func (s *FileStore) walletPath(name string) string {
	if err := validateWalletName(name); err != nil {
		// This should never happen if validation is done at public API boundaries
		panic(fmt.Sprintf("invalid wallet name in walletPath: %v", err))
	}
	return filepath.Join(s.walletDir(name), "wallet.json")
}

func TestFileStoreListWalletsSkipsUnloadableWallets(t *testing.T) {
	store := NewFileStore(t.TempDir())
	good, err := store.CreateWallet("good")
	require.NoError(t, err)
	require.NoError(t, good.Save(context.Background()))

	malformed := store.walletDir("malformed")
	require.NoError(t, os.Mkdir(malformed, 0o700))
	require.NoError(t, os.WriteFile(
		filepath.Join(malformed, "wallet.json"),
		[]byte("{"),
		0o600,
	))
	// A wallet directory without its file is what a concurrent delete leaves
	// behind between the directory scan and the load.
	require.NoError(t, os.Mkdir(store.walletDir("missing"), 0o700))

	wallets, err := store.ListWallets(context.Background())
	require.NoError(t, err)
	require.Len(t, wallets, 1)
	assert.Equal(t, "good", wallets[0].Name())
}

// clearProcessSOPSKeys empties the process configuration's master keys so a
// test can tell them apart from the configuration passed to NewStore.
func clearProcessSOPSKeys(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.GetConfig()
	previousGoogle := cfg.Google.ResourceId
	previousAws := cfg.Aws.KMSKeyARN
	previousAge := cfg.Age.Recipients
	cfg.Google.ResourceId = ""
	cfg.Aws.KMSKeyARN = ""
	cfg.Age.Recipients = ""
	t.Cleanup(func() {
		cfg.Google.ResourceId = previousGoogle
		cfg.Aws.KMSKeyARN = previousAws
		cfg.Age.Recipients = previousAge
	})
	return cfg
}

func TestNewStoreFileEncryptsWithConfiguredKeyOnly(t *testing.T) {
	// Not t.Parallel: mutates the process configuration.
	clearProcessSOPSKeys(t)
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	t.Setenv("SOPS_AGE_KEY", id.String())

	store, err := NewStore(&config.Config{
		Storage: config.StorageConfig{Backend: "file", Dir: t.TempDir()},
		Age:     config.AgeConfig{Recipients: id.Recipient().String()},
	})
	require.NoError(t, err)
	fileStore, ok := store.(*FileStore)
	require.True(t, ok)

	ctx := context.Background()
	w, err := store.CreateWallet("cfg-age-wallet")
	require.NoError(t, err)
	w.PutItem("mnemonic", "secret seed phrase")
	require.NoError(t, w.Save(ctx))

	onDisk, err := os.ReadFile(fileStore.walletPath("cfg-age-wallet"))
	require.NoError(t, err)
	assert.NotContains(t, string(onDisk), "secret seed phrase")

	got, err := store.GetWallet(ctx, "cfg-age-wallet")
	require.NoError(t, err)
	item, err := got.GetItem("mnemonic")
	require.NoError(t, err)
	assert.Equal(t, "secret seed phrase", item)
}

func TestNewStoreFileIgnoresProcessKeyWhenConfigHasNone(t *testing.T) {
	// Not t.Parallel: see useAgeRecipient.
	useAgeRecipient(t)

	store, err := NewStore(&config.Config{
		Storage: config.StorageConfig{
			Backend:                       "file",
			Dir:                           t.TempDir(),
			AllowUnencryptedWalletStorage: true,
		},
	})
	require.NoError(t, err)
	fileStore, ok := store.(*FileStore)
	require.True(t, ok)

	w, err := store.CreateWallet("plain-wallet")
	require.NoError(t, err)
	w.PutItem("mnemonic", "secret seed phrase")
	require.NoError(t, w.Save(context.Background()))

	onDisk, err := os.ReadFile(fileStore.walletPath("plain-wallet"))
	require.NoError(t, err)
	assert.Contains(t, string(onDisk), "secret seed phrase")
	assert.NotContains(t, string(onDisk), `"sops"`)
}

func TestNewStoreFileRejectsWhenOnlyProcessHasKey(t *testing.T) {
	// Not t.Parallel: see useAgeRecipient.
	useAgeRecipient(t)

	store, err := NewStore(&config.Config{
		Storage: config.StorageConfig{Backend: "file", Dir: t.TempDir()},
	})
	require.Error(t, err)
	assert.Nil(t, store)
	assert.Contains(t, err.Error(), "requires a SOPS master key")
}

func TestFileStoreKeySelectionIsFixedAtConstruction(t *testing.T) {
	// Not t.Parallel: mutates the process configuration.
	cfg := clearProcessSOPSKeys(t)
	store := NewFileStore(t.TempDir())

	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	cfg.Age.Recipients = id.Recipient().String()

	w, err := store.CreateWallet("snapshot-wallet")
	require.NoError(t, err)
	w.PutItem("mnemonic", "secret seed phrase")
	require.NoError(t, w.Save(context.Background()))

	onDisk, err := os.ReadFile(store.walletPath("snapshot-wallet"))
	require.NoError(t, err)
	assert.NotContains(t, string(onDisk), `"sops"`)
}

func TestNewStoreRequirePostQuantumRefusesClassicalRecipient(t *testing.T) {
	t.Parallel()
	classical, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(recipient string, require bool) *config.Config {
		return &config.Config{
			Storage: config.StorageConfig{Backend: "file", Dir: t.TempDir()},
			Age: config.AgeConfig{
				Recipients:         recipient,
				RequirePostQuantum: require,
			},
		}
	}
	_, err = NewStore(cfg(classical.Recipient().String(), true))
	if err == nil || !strings.Contains(err.Error(), "age.require_post_quantum") {
		t.Fatalf("err = %v, want it to name age.require_post_quantum", err)
	}
	if _, err := NewStore(cfg(hybrid.Recipient().String(), true)); err != nil {
		t.Fatalf("hybrid recipient refused: %v", err)
	}
	if _, err := NewStore(cfg(classical.Recipient().String(), false)); err != nil {
		t.Fatalf("default refused a classical recipient: %v", err)
	}
}

func TestFileStoreSaveRequirePostQuantumRefusesClassicalRecipient(t *testing.T) {
	t.Parallel()
	classical, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	// Built without NewStore, so only the save-time check can refuse.
	store := newFileStore(t.TempDir(), &config.Config{
		Age: config.AgeConfig{
			Recipients:         classical.Recipient().String(),
			RequirePostQuantum: true,
		},
	})
	w, err := store.CreateWallet("pq-wallet")
	require.NoError(t, err)
	w.PutItem("mnemonic", "secret seed phrase")
	err = w.Save(context.Background())
	require.ErrorContains(t, err, "age.require_post_quantum")

	onDisk, err := os.ReadFile(store.walletPath("pq-wallet"))
	if err == nil {
		assert.NotContains(t, string(onDisk), "secret seed phrase")
	}
}
