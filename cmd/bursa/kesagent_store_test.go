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
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/kesagent"
)

func TestKesAgentStoreDSN(t *testing.T) {
	t.Setenv("BURSA_TEST_KESAGENT_STORE_DSN", "postgres://u:p@localhost/db")
	t.Setenv("BURSA_TEST_KESAGENT_STORE_EMPTY", "")
	tests := []struct {
		name    string
		in      config.KESAgentStoreConfig
		want    string
		wantErr string
	}{
		{name: "unset is the file store", in: config.KESAgentStoreConfig{}},
		{
			name: "explicit file store",
			in:   config.KESAgentStoreConfig{Type: "file"},
		},
		{
			name: "postgres reads dsn_env",
			in: config.KESAgentStoreConfig{
				Type:   "postgres",
				DSNEnv: "BURSA_TEST_KESAGENT_STORE_DSN",
			},
			want: "postgres://u:p@localhost/db",
		},
		{
			name:    "postgres without dsn_env",
			in:      config.KESAgentStoreConfig{Type: "postgres"},
			wantErr: "requires kes_agent.store.dsn_env",
		},
		{
			name: "postgres with an empty variable",
			in: config.KESAgentStoreConfig{
				Type:   "postgres",
				DSNEnv: "BURSA_TEST_KESAGENT_STORE_EMPTY",
			},
			wantErr: "environment variable is empty",
		},
		{
			name: "dsn_env without postgres",
			in: config.KESAgentStoreConfig{
				DSNEnv: "BURSA_TEST_KESAGENT_STORE_DSN",
			},
			wantErr: "is not \"postgres\"",
		},
		{
			name:    "unknown type",
			in:      config.KESAgentStoreConfig{Type: "mysql"},
			wantErr: "must be \"file\", \"postgres\" or \"sqlite\"",
		},
		{
			name: "sqlite reads path",
			in: config.KESAgentStoreConfig{
				Type: "sqlite",
				Path: "/var/lib/bursa/kes-agent.db",
			},
		},
		{
			name:    "sqlite without path",
			in:      config.KESAgentStoreConfig{Type: "sqlite"},
			wantErr: "requires kes_agent.store.path",
		},
		{
			name: "sqlite with dsn_env",
			in: config.KESAgentStoreConfig{
				Type:   "sqlite",
				Path:   "/var/lib/bursa/kes-agent.db",
				DSNEnv: "BURSA_TEST_KESAGENT_STORE_DSN",
			},
			wantErr: "dsn_env is set but kes_agent.store.type is not \"postgres\"",
		},
		{
			name: "sqlite with an in-memory path",
			in: config.KESAgentStoreConfig{
				Type: "sqlite",
				Path: ":memory:",
			},
			wantErr: "must be a file path",
		},
		{
			name: "sqlite with a URI path",
			in: config.KESAgentStoreConfig{
				Type: "sqlite",
				Path: "file::memory:",
			},
			wantErr: "must be a file path",
		},
		{
			name: "sqlite in-memory path with a query",
			in: config.KESAgentStoreConfig{
				Type: "sqlite",
				Path: ":memory:?x=1",
			},
			wantErr: "must not contain \"?\"",
		},
		{
			name: "sqlite file path with a query",
			in: config.KESAgentStoreConfig{
				Type: "sqlite",
				Path: "/var/lib/bursa/a.db?y=1",
			},
			wantErr: "must not contain \"?\"",
		},
		{
			name: "path without sqlite",
			in: config.KESAgentStoreConfig{
				Path: "/var/lib/bursa/kes-agent.db",
			},
			wantErr: "path is set but kes_agent.store.type is not \"sqlite\"",
		},
		{
			name: "path with postgres",
			in: config.KESAgentStoreConfig{
				Type:   "postgres",
				DSNEnv: "BURSA_TEST_KESAGENT_STORE_DSN",
				Path:   "/var/lib/bursa/kes-agent.db",
			},
			wantErr: "path is set but kes_agent.store.type is not \"sqlite\"",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kesAgentStoreDSN(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("kesAgentStoreDSN: %v", err)
			}
			if got != tc.want {
				t.Fatalf("dsn = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestOpenKesAgentStoreRefusesUnverifiedRemote checks that a non-loopback
// PostgreSQL host without hostname-verified TLS (sslmode=verify-full) is
// refused before connecting.
func TestOpenKesAgentStoreRefusesUnverifiedRemote(t *testing.T) {
	t.Setenv(
		"BURSA_TEST_KESAGENT_STORE_REMOTE",
		"postgres://u:p@db.example.invalid/db?sslmode=require",
	)
	store, err := openKesAgentStore(config.KESAgentStoreConfig{
		Type:   "postgres",
		DSNEnv: "BURSA_TEST_KESAGENT_STORE_REMOTE",
	})
	if err == nil {
		store.Close()
		t.Fatal("opened a remote store without verify-full")
	}
	if !strings.Contains(err.Error(), "verify-full") {
		t.Fatalf("err = %v, want a verify-full refusal", err)
	}
}

func TestOpenKesAgentStoreFileIsNil(t *testing.T) {
	store, err := openKesAgentStore(config.KESAgentStoreConfig{})
	if err != nil || store != nil {
		t.Fatalf("file store: store = %v, err = %v; want nil, nil", store, err)
	}
}

func TestKesAgentKeySealer(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(t.TempDir(), "age-identity.txt")
	if err := os.WriteFile(idFile, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recipients := []string{id.Recipient().String()}
	tests := []struct {
		name     string
		in       config.KESAgentStoreConfig
		want     bool
		wantPoll time.Duration
		wantErr  string
	}{
		{name: "unset keeps the key local", in: config.KESAgentStoreConfig{}},
		{
			name: "postgres guard alone keeps the key local",
			in: config.KESAgentStoreConfig{
				Type:   "postgres",
				DSNEnv: "X",
			},
		},
		{
			name: "postgres with age settings shares the key",
			in: config.KESAgentStoreConfig{
				Type:            "postgres",
				AgeRecipients:   recipients,
				AgeIdentityFile: idFile,
			},
			want:     true,
			wantPoll: 10 * time.Second,
		},
		{
			name: "custom poll interval",
			in: config.KESAgentStoreConfig{
				Type:            "postgres",
				AgeRecipients:   recipients,
				AgeIdentityFile: idFile,
				KeyPollInterval: "2s",
			},
			want:     true,
			wantPoll: 2 * time.Second,
		},
		{
			name: "sqlite with age settings keeps the key in the file",
			in: config.KESAgentStoreConfig{
				Type:            "sqlite",
				Path:            "/var/lib/bursa/kes-agent.db",
				AgeRecipients:   recipients,
				AgeIdentityFile: idFile,
			},
			want:     true,
			wantPoll: 10 * time.Second,
		},
		{
			name: "sqlite guard alone keeps the key local",
			in: config.KESAgentStoreConfig{
				Type: "sqlite",
				Path: "/var/lib/bursa/kes-agent.db",
			},
		},
		{
			name: "age settings with the file store",
			in: config.KESAgentStoreConfig{
				Type:            "file",
				AgeRecipients:   recipients,
				AgeIdentityFile: idFile,
			},
			wantErr: "need kes_agent.store.type \"postgres\" or \"sqlite\"",
		},
		{
			name: "age settings without postgres",
			in: config.KESAgentStoreConfig{
				AgeRecipients:   recipients,
				AgeIdentityFile: idFile,
			},
			wantErr: "need kes_agent.store.type",
		},
		{
			name: "recipients without identity",
			in: config.KESAgentStoreConfig{
				Type:          "postgres",
				AgeRecipients: recipients,
			},
			wantErr: "must be set together",
		},
		{
			name: "identity without recipients",
			in: config.KESAgentStoreConfig{
				Type:            "postgres",
				AgeIdentityFile: idFile,
			},
			wantErr: "must be set together",
		},
		{
			name: "poll interval without age settings",
			in: config.KESAgentStoreConfig{
				Type:            "postgres",
				KeyPollInterval: "5s",
			},
			wantErr: "needs age_recipients",
		},
		{
			name: "bad poll interval",
			in: config.KESAgentStoreConfig{
				Type:            "postgres",
				AgeRecipients:   recipients,
				AgeIdentityFile: idFile,
				KeyPollInterval: "0s",
			},
			wantErr: "must be positive",
		},
		{
			name: "missing identity file",
			in: config.KESAgentStoreConfig{
				Type:            "postgres",
				AgeRecipients:   recipients,
				AgeIdentityFile: filepath.Join(t.TempDir(), "missing"),
			},
			wantErr: "read age identity file",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sealer, poll, err := kesAgentKeySealer(tc.in, false, slog.Default())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("kesAgentKeySealer: %v", err)
			}
			if (sealer != nil) != tc.want || poll != tc.wantPoll {
				t.Fatalf("sealer set = %v poll = %v, want %v %v", sealer != nil, poll, tc.want, tc.wantPoll)
			}
		})
	}
}

// TestValidateKesAgentStoreGuards checks that a guard file next to the
// PostgreSQL store is refused, and that the file store keeps it.
func TestValidateKesAgentStoreGuards(t *testing.T) {
	withFile := []kesagent.ProfileConfig{{Name: "pool", GuardPath: "/var/lib/bursa/pool.json"}}
	withoutFile := []kesagent.ProfileConfig{{Name: "pool"}}
	pg := config.KESAgentStoreConfig{Type: "postgres", DSNEnv: "X"}
	if err := validateKesAgentStoreGuards(pg, withFile); err == nil ||
		!strings.Contains(err.Error(), "replaces guard_file") {
		t.Fatalf("postgres with guard_file: err = %v, want a refusal", err)
	}
	if err := validateKesAgentStoreGuards(pg, withoutFile); err != nil {
		t.Fatalf("postgres without guard_file: %v", err)
	}
	if err := validateKesAgentStoreGuards(config.KESAgentStoreConfig{}, withFile); err != nil {
		t.Fatalf("file store with guard_file: %v", err)
	}
	lite := config.KESAgentStoreConfig{Type: "sqlite", Path: "/var/lib/bursa/kes-agent.db"}
	if err := validateKesAgentStoreGuards(lite, withFile); err == nil ||
		!strings.Contains(err.Error(), "replaces guard_file") ||
		!strings.Contains(err.Error(), "sqlite") {
		t.Fatalf("sqlite with guard_file: err = %v, want a refusal naming sqlite", err)
	}
	if err := validateKesAgentStoreGuards(lite, withoutFile); err != nil {
		t.Fatalf("sqlite without guard_file: %v", err)
	}
}

func TestKesAgentKeySealerRequirePostQuantum(t *testing.T) {
	t.Parallel()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	classical, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(t.TempDir(), "id.txt")
	if err := os.WriteFile(idFile, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := config.KESAgentStoreConfig{
		Type:            "sqlite",
		AgeRecipients:   []string{id.Recipient().String(), classical.Recipient().String()},
		AgeIdentityFile: idFile,
	}
	_, _, err = kesAgentKeySealer(sc, true, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "age.require_post_quantum") {
		t.Fatalf("err = %v, want it to name age.require_post_quantum", err)
	}
	if _, _, err := kesAgentKeySealer(sc, false, slog.Default()); err != nil {
		t.Fatalf("default refused a classical recipient: %v", err)
	}
}
