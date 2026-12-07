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

package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	sops "github.com/blinklabs-io/bursa/internal/sops"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestKeyTypeFromEnvelope(t *testing.T) {
	tests := []struct {
		envelopeType string
		want         backend.KeyType
	}{
		// Payment signing keys
		{"PaymentSigningKeyShelley_ed25519", backend.KeyTypePayment},
		{
			"PaymentExtendedSigningKeyShelley_ed25519_bip32",
			backend.KeyTypePayment,
		},
		// Stake signing key (must NOT match StakePool prefix)
		{"StakeSigningKeyShelley_ed25519", backend.KeyTypeStake},
		// StakePool signing key (was previously shadowed by the Stake case)
		{"StakePoolSigningKeyShelley_ed25519", backend.KeyTypePool},
		{"StakePoolSigningKey_ed25519", backend.KeyTypePool},
		// Governance / committee keys
		{"DRepSigningKeyShelley_ed25519", backend.KeyTypeDRep},
		{"CommitteeHotSigningKeyShelley_ed25519", backend.KeyTypeCCHot},
		{"CommitteeColdSigningKeyShelley_ed25519", backend.KeyTypeCCCold},
		// Unknown type falls back to the payment default
		{"UnknownFuturekeyShelley_ed25519", backend.KeyTypePayment},
	}
	for _, tc := range tests {
		t.Run(tc.envelopeType, func(t *testing.T) {
			got := keyTypeFromEnvelope(tc.envelopeType, "")
			if got != tc.want {
				t.Errorf(
					"keyTypeFromEnvelope(%q) = %q, want %q",
					tc.envelopeType,
					got,
					tc.want,
				)
			}
		})
	}
}

func TestBuildPolicies(t *testing.T) {
	keys := []config.SignerKeyConfig{{
		Hash:            "00000000000000000000000000000000000000000000000000000001",
		Backend:         "software",
		AllowedRequests: []string{"tx"},
		TxPolicy: map[string]any{
			"max_output_ada": 100,
			"allow_mint":     false,
		},
	}}
	pols, err := BuildPolicies(keys)
	if err != nil {
		t.Fatalf("BuildPolicies: %v", err)
	}
	if len(pols) != 1 || pols[0].Tx == nil || pols[0].Tx.MaxOutputAda != 100 {
		t.Fatalf("unexpected policy mapping: %+v", pols)
	}
}

func TestBuildPolicies_UnknownFieldRejected(t *testing.T) {
	// A typo'd key in tx_policy must fail at boot (not silently be ignored).
	keys := []config.SignerKeyConfig{{
		Hash:            "00000000000000000000000000000000000000000000000000000002",
		Backend:         "software",
		AllowedRequests: []string{"tx"},
		TxPolicy:        map[string]any{"max_output_lovelace": 999},
	}}
	_, err := BuildPolicies(keys)
	if err == nil {
		t.Fatal("expected error for unknown field max_output_lovelace, got nil")
	}
}

func writeTestSkey(
	t *testing.T,
	dir, name string,
	encrypt bool,
	passphrase string,
) string {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, 32)
	envelope := fmt.Sprintf(
		`{"type":"PaymentSigningKeyShelley_ed25519","description":"Payment Signing Key","cborHex":"5820%x"}`,
		seed,
	)
	data := []byte(envelope)
	if encrypt {
		enc, err := sops.EncryptWithPassphrase(data, passphrase)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		data = enc
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestBuildBackends_SoftwarePassphrase(t *testing.T) {
	dir := t.TempDir()
	writeTestSkey(t, dir, "payment.skey", true, "test-passphrase")

	t.Setenv("TEST_BURSA_KEY_PASSPHRASE", "test-passphrase")
	backends, err := BuildBackends(
		context.Background(),
		[]config.SignerBackendConfig{
			{
				Name:          "sw",
				Type:          "software",
				Path:          dir,
				PassphraseEnv: "TEST_BURSA_KEY_PASSPHRASE",
			},
		},
	)
	if err != nil {
		t.Fatalf("BuildBackends: %v", err)
	}
	keys, err := backends[0].ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
}

func TestBuildBackends_SoftwareEncryptedWithoutPassphrase(t *testing.T) {
	dir := t.TempDir()
	writeTestSkey(t, dir, "payment.skey", true, "test-passphrase")

	_, err := BuildBackends(context.Background(), []config.SignerBackendConfig{
		{Name: "sw", Type: "software", Path: dir},
	})
	if err == nil {
		t.Fatal("expected error for encrypted key without passphrase_env")
	}
}

func TestBuildBackends_SoftwareWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	writeTestSkey(t, dir, "payment.skey", true, "correct-passphrase")

	t.Setenv("TEST_BURSA_KEY_PASSPHRASE", "wrong-passphrase")
	_, err := BuildBackends(context.Background(), []config.SignerBackendConfig{
		{
			Name:          "sw",
			Type:          "software",
			Path:          dir,
			PassphraseEnv: "TEST_BURSA_KEY_PASSPHRASE",
		},
	})
	if err == nil {
		t.Fatal("expected error for wrong passphrase")
	}
	if strings.Contains(err.Error(), "wrong-passphrase") {
		t.Fatalf("error message leaks the passphrase: %q", err.Error())
	}
}

func TestBuildBackends_SoftwarePlaintextStillWorks(t *testing.T) {
	dir := t.TempDir()
	writeTestSkey(t, dir, "payment.skey", false, "")

	backends, err := BuildBackends(
		context.Background(),
		[]config.SignerBackendConfig{
			{
				Name:          "sw",
				Type:          "software",
				Path:          dir,
				PassphraseEnv: "UNSET_ENV_VAR_FOR_TEST",
			},
		},
	)
	if err != nil {
		t.Fatalf("BuildBackends: %v", err)
	}
	keys, _ := backends[0].ListKeys(context.Background())
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
}

func TestBuildBackends_SoftwarePolicyType(t *testing.T) {
	root, err := bursa.GetRootKeyFromMnemonic(
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		"",
	)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	policy, err := bursa.GetPolicyKey(root, 0)
	if err != nil {
		t.Fatalf("policy key: %v", err)
	}
	key, err := bursa.GetPolicySKey(policy)
	if err != nil {
		t.Fatalf("policy signing key: %v", err)
	}
	envelope, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("marshal policy key: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policy.skey"), envelope, 0o600); err != nil {
		t.Fatalf("write policy key: %v", err)
	}

	backends, err := BuildBackends(
		context.Background(),
		[]config.SignerBackendConfig{
			{Name: "sw", Type: "software", Path: dir},
		},
	)
	if err != nil {
		t.Fatalf("BuildBackends: %v", err)
	}
	keys, err := backends[0].ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Type() != backend.KeyTypePolicy {
		t.Fatalf("expected derived type policy, got %q", keys[0].Type())
	}
}

type fakeSecretSource struct {
	secrets map[string][]byte
}

func (f *fakeSecretSource) List(_ context.Context) ([]string, error) {
	names := make([]string, 0, len(f.secrets))
	for n := range f.secrets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (f *fakeSecretSource) Get(_ context.Context, name string) ([]byte, error) {
	d, ok := f.secrets[name]
	if !ok {
		return nil, fmt.Errorf("secret %q not found", name)
	}
	return d, nil
}

func TestBuildBackends_Sops(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, 32)
	envelope := fmt.Sprintf(
		`{"type":"PaymentSigningKeyShelley_ed25519","description":"","cborHex":"5820%x"}`,
		seed,
	)
	orig := newSopsSecretSource
	defer func() { newSopsSecretSource = orig }()
	newSopsSecretSource = func(_ context.Context, _ config.SignerBackendConfig) (backend.SecretSource, error) {
		return &fakeSecretSource{
			secrets: map[string][]byte{"signer-payment-1": []byte(envelope)},
		}, nil
	}
	origDecrypt := sopsDecrypt
	defer func() { sopsDecrypt = origDecrypt }()
	sopsDecrypt = func(d []byte) ([]byte, error) { return d, nil } // fake: secrets arrive "decrypted"

	backends, err := BuildBackends(
		context.Background(),
		[]config.SignerBackendConfig{
			{Name: "gcp", Type: "sops", SecretPrefix: "signer-"},
		},
	)
	if err != nil {
		t.Fatalf("BuildBackends: %v", err)
	}
	keys, err := backends[0].ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Backend() != "gcp" {
		t.Fatalf("expected backend gcp, got %q", keys[0].Backend())
	}
	if keys[0].Type() != backend.KeyTypePayment {
		t.Fatalf("expected derived type payment, got %q", keys[0].Type())
	}
}

func TestBuildCallerACL(t *testing.T) {
	hash := strings.Repeat("ab", 28)
	kesVKey := strings.Repeat("cd", 32)
	m, err := BuildCallerACL(
		[]config.SignerCallerConfig{{
			Subject: "alice",
			Keys:    []string{hash},
			OpCerts: []config.SignerCallerOpCertConfig{{
				Key:      hash,
				KESVKeys: []string{kesVKey},
			}},
		}},
	)
	if err != nil {
		t.Fatalf("BuildCallerACL: %v", err)
	}
	if len(m["alice"].Keys) != 1 || len(m["alice"].OpCerts) != 1 {
		t.Fatalf("unexpected alice grant: %#v", m["alice"])
	}
	if _, err := BuildCallerACL([]config.SignerCallerConfig{{Subject: "", Keys: nil}}); err == nil {
		t.Fatal("expected error for empty subject")
	}
	if _, err := BuildCallerACL([]config.SignerCallerConfig{
		{Subject: "a"}, {Subject: "a"},
	}); err == nil {
		t.Fatal("expected error for duplicate subject")
	}
	if _, err := BuildCallerACL([]config.SignerCallerConfig{{Subject: "a", Keys: []string{"zz"}}}); err == nil {
		t.Fatal("expected error for bad hash")
	}
	if _, err := BuildCallerACL([]config.SignerCallerConfig{{
		Subject: "a",
		Keys:    []string{hash},
		OpCerts: []config.SignerCallerOpCertConfig{{
			Key:      strings.Repeat("ef", 28),
			KESVKeys: []string{kesVKey},
		}},
	}}); err == nil {
		t.Fatal("expected error for opcert key outside keys")
	}
	if _, err := BuildCallerACL([]config.SignerCallerConfig{{
		Subject: "a",
		Keys:    []string{hash},
		OpCerts: []config.SignerCallerOpCertConfig{{
			Key:      hash,
			KESVKeys: []string{"abcd"},
		}},
	}}); err == nil {
		t.Fatal("expected error for bad KES verification key")
	}
	if m, _ := BuildCallerACL(nil); m != nil {
		t.Fatal("expected nil map for no callers")
	}
}

func TestBuildAuthorizedKeys(t *testing.T) {
	pubHex := strings.Repeat("cd", 32) // 32 bytes
	m, err := BuildAuthorizedKeys(
		[]config.SignerAuthorizedKeyConfig{
			{Caller: "alice", Ed25519PubkeyHex: pubHex},
		},
	)
	if err != nil {
		t.Fatalf("BuildAuthorizedKeys: %v", err)
	}
	if m["alice"] == nil || m["alice"].SignatureSize() != 64 {
		t.Fatalf("expected an ed25519 verifier for alice, got %v", m["alice"])
	}
	if _, err := BuildAuthorizedKeys([]config.SignerAuthorizedKeyConfig{{Caller: "", Ed25519PubkeyHex: pubHex}}); err == nil {
		t.Fatal("expected error for empty caller")
	}
	if _, err := BuildAuthorizedKeys([]config.SignerAuthorizedKeyConfig{
		{Caller: "a", Ed25519PubkeyHex: pubHex}, {Caller: "a", Ed25519PubkeyHex: pubHex},
	}); err == nil {
		t.Fatal("expected error for duplicate caller")
	}
	if _, err := BuildAuthorizedKeys([]config.SignerAuthorizedKeyConfig{{Caller: "a", Ed25519PubkeyHex: "zz"}}); err == nil {
		t.Fatal("expected error for bad hex")
	}
	if _, err := BuildAuthorizedKeys([]config.SignerAuthorizedKeyConfig{{Caller: "a", Ed25519PubkeyHex: strings.Repeat("ab", 16)}}); err == nil {
		t.Fatal("expected error for wrong-length key")
	}
	if m, _ := BuildAuthorizedKeys(nil); m != nil {
		t.Fatal("expected nil map for no authorized keys")
	}
}

func TestBuildBackends_SopsNoSecrets(t *testing.T) {
	orig := newSopsSecretSource
	defer func() { newSopsSecretSource = orig }()
	newSopsSecretSource = func(_ context.Context, _ config.SignerBackendConfig) (backend.SecretSource, error) {
		return &fakeSecretSource{secrets: map[string][]byte{}}, nil
	}
	_, err := BuildBackends(context.Background(), []config.SignerBackendConfig{
		{Name: "gcp", Type: "sops", SecretPrefix: "signer-"},
	})
	if err == nil {
		t.Fatal("expected error when no secrets match the prefix")
	}
}

func TestBuildCallerACLKESAgents(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 28)
	kesVKey := strings.Repeat("cd", 32)
	pin := strings.Repeat("0f", 32)
	build := func(op config.SignerCallerOpCertConfig) (map[string]CallerGrant, error) {
		op.Key = hash
		return BuildCallerACL([]config.SignerCallerConfig{{
			Subject: "alice",
			Keys:    []string{hash},
			OpCerts: []config.SignerCallerOpCertConfig{op},
		}})
	}

	t.Run("kes_agents alone is a grant", func(t *testing.T) {
		t.Parallel()
		m, err := build(config.SignerCallerOpCertConfig{
			KESAgents: []config.SignerKESAgentConfig{
				{SPKISHA256: strings.ToUpper(pin), Profile: "pool-a"},
			},
		})
		if err != nil {
			t.Fatalf("BuildCallerACL: %v", err)
		}
		h, _ := backend.ParseKeyHash(hash)
		pins := m["alice"].KESAgents[h]
		if len(pins) != 1 || pins[0].Profile != "pool-a" ||
			hex.EncodeToString(pins[0].SPKISHA256[:]) != pin {
			t.Fatalf("pins = %#v", pins)
		}
		if len(m["alice"].OpCerts[h]) != 0 {
			t.Fatalf("unexpected kes_vkeys: %#v", m["alice"].OpCerts)
		}
	})
	t.Run("kes_vkeys and kes_agents together", func(t *testing.T) {
		t.Parallel()
		m, err := build(config.SignerCallerOpCertConfig{
			KESVKeys:  []string{kesVKey},
			KESAgents: []config.SignerKESAgentConfig{{SPKISHA256: pin}},
		})
		if err != nil {
			t.Fatalf("BuildCallerACL: %v", err)
		}
		h, _ := backend.ParseKeyHash(hash)
		if len(m["alice"].OpCerts[h]) != 1 || len(m["alice"].KESAgents[h]) != 1 {
			t.Fatalf("grant = %#v", m["alice"])
		}
	})

	refused := []struct {
		name string
		op   config.SignerCallerOpCertConfig
		want string
	}{
		{
			"neither kes_vkeys nor kes_agents",
			config.SignerCallerOpCertConfig{},
			"neither kes_vkeys nor kes_agents",
		},
		{"short pin", config.SignerCallerOpCertConfig{
			KESAgents: []config.SignerKESAgentConfig{{SPKISHA256: pin[:62]}},
		}, "spki_sha256"},
		{"long pin", config.SignerCallerOpCertConfig{
			KESAgents: []config.SignerKESAgentConfig{{SPKISHA256: pin + "00"}},
		}, "spki_sha256"},
		{"non-hex pin", config.SignerCallerOpCertConfig{
			KESAgents: []config.SignerKESAgentConfig{
				{SPKISHA256: strings.Repeat("zz", 32)},
			},
		}, "spki_sha256"},
		{"empty pin", config.SignerCallerOpCertConfig{
			KESAgents: []config.SignerKESAgentConfig{{}},
		}, "spki_sha256"},
		{"duplicate pin", config.SignerCallerOpCertConfig{
			KESAgents: []config.SignerKESAgentConfig{
				{SPKISHA256: pin}, {SPKISHA256: strings.ToUpper(pin), Profile: "x"},
			},
		}, "duplicate kes_agents"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := build(tc.op)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestBuildAuthorizedKeys_Algorithms(t *testing.T) {
	t.Parallel()
	mlPub, _, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlHex := hex.EncodeToString(mlPub.Bytes())
	edHex := strings.Repeat("cd", 32)

	m, err := BuildAuthorizedKeys([]config.SignerAuthorizedKeyConfig{
		{Caller: "legacy", Ed25519PubkeyHex: edHex},
		{Caller: "ed", Algorithm: "ed25519", PublicKeyHex: edHex},
		{Caller: "ml", Algorithm: "mldsa65", PublicKeyHex: mlHex},
	})
	if err != nil {
		t.Fatalf("BuildAuthorizedKeys: %v", err)
	}
	if got := m["legacy"].SignatureSize(); got != 64 {
		t.Fatalf("legacy signature size = %d, want 64", got)
	}
	if got := m["ed"].SignatureSize(); got != 64 {
		t.Fatalf("ed25519 signature size = %d, want 64", got)
	}
	if got := m["ml"].SignatureSize(); got != 3309 {
		t.Fatalf("mldsa65 signature size = %d, want 3309", got)
	}

	bad := []struct {
		name    string
		entry   config.SignerAuthorizedKeyConfig
		wantErr string
	}{
		{"unknown algorithm", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "rsa", PublicKeyHex: edHex}, "unknown algorithm"},
		{"mldsa wrong length", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "mldsa65", PublicKeyHex: edHex}, "public_key_hex"},
		{"mldsa bad hex", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "mldsa65", PublicKeyHex: "zz"}, "public_key_hex"},
		{"mldsa missing key", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "mldsa65"}, "public_key_hex"},
		{"mldsa with ed25519 field", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "mldsa65", Ed25519PubkeyHex: mlHex}, "ed25519_pubkey_hex"},
		{"ed25519 both fields", config.SignerAuthorizedKeyConfig{Caller: "a", PublicKeyHex: edHex, Ed25519PubkeyHex: edHex}, "only one"},
		{"ed25519 missing key", config.SignerAuthorizedKeyConfig{Caller: "a"}, "public_key_hex"},
		{"ed25519 explicit missing key", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "ed25519"}, "public_key_hex"},
		{"ed25519 wrong length via public_key_hex", config.SignerAuthorizedKeyConfig{Caller: "a", Algorithm: "ed25519", PublicKeyHex: mlHex}, "public_key_hex"},
	}
	for _, tc := range bad {
		_, err := BuildAuthorizedKeys([]config.SignerAuthorizedKeyConfig{tc.entry})
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want substring %q", tc.name, err, tc.wantErr)
		}
	}
}
