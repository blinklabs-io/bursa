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

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSignerConfig_Env(t *testing.T) {
	// The envconfig tag is SIGNER_LISTEN_PORT; envconfig.Process("bursa",...)
	// reads the bare tag directly when a custom envconfig tag is set, so the
	// effective env var is SIGNER_LISTEN_PORT (not BURSA_SIGNER_LISTEN_PORT).
	t.Setenv("SIGNER_LISTEN_PORT", "19191")
	// Reset globalConfig to defaults so this test is independent.
	globalConfig = defaultConfig()
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Signer.ListenPort != 19191 {
		t.Fatalf("expected signer port 19191, got %d", cfg.Signer.ListenPort)
	}
}

func TestAPIAuthConfig_Env(t *testing.T) {
	t.Setenv("API_LISTEN_ADDRESS", "0.0.0.0")
	t.Setenv("API_TLS_CERT_FILE", "/run/secrets/api-cert.pem")
	t.Setenv("API_TLS_KEY_FILE", "/run/secrets/api-key.pem")
	t.Setenv("API_JWT_SECRET", "01234567890123456789012345678901")
	t.Setenv("API_JWT_ISSUER", "https://issuer.example")
	t.Setenv("API_JWT_AUDIENCE", "bursa-api")
	t.Setenv("API_JWT_ADMIN_SUBJECTS", "wallet-admin,backup-admin")
	globalConfig = defaultConfig()
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Api.ListenAddress != "0.0.0.0" ||
		cfg.Api.JWTSecret != "01234567890123456789012345678901" {
		t.Fatalf("API listen/auth env not loaded: %+v", cfg.Api)
	}
	if cfg.Api.TLSCertFile != "/run/secrets/api-cert.pem" ||
		cfg.Api.TLSKeyFile != "/run/secrets/api-key.pem" {
		t.Fatalf("API TLS env not loaded: %+v", cfg.Api)
	}
	if cfg.Api.JWTIssuer != "https://issuer.example" ||
		cfg.Api.JWTAudience != "bursa-api" {
		t.Fatalf("API JWT claim constraints not loaded: %+v", cfg.Api)
	}
	if len(cfg.Api.JWTAdminSubjects) != 2 ||
		cfg.Api.JWTAdminSubjects[0] != "wallet-admin" ||
		cfg.Api.JWTAdminSubjects[1] != "backup-admin" {
		t.Fatalf(
			"API JWT admin subjects not loaded: %+v",
			cfg.Api.JWTAdminSubjects,
		)
	}
}

func TestStorageAllowUnencryptedWalletStorageEnv(t *testing.T) {
	previous := globalConfig
	t.Cleanup(func() { globalConfig = previous })
	t.Setenv("STORAGE_ALLOW_UNENCRYPTED_WALLET_STORAGE", "true")
	globalConfig = defaultConfig()
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Storage.AllowUnencryptedWalletStorage {
		t.Fatal("storage allow unencrypted wallet storage env was not loaded")
	}
}

func TestLoadConfigFile_StorageAllowUnencryptedWalletStorage(t *testing.T) {
	previous := globalConfig
	t.Cleanup(func() { globalConfig = previous })
	configPath := filepath.Join(t.TempDir(), "bursa.yml")
	if err := os.WriteFile(configPath, []byte("storage:\n  allow_unencrypted_wallet_storage: true\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if !cfg.Storage.AllowUnencryptedWalletStorage {
		t.Fatal("storage allow_unencrypted_wallet_storage was not loaded")
	}
}

// Not t.Parallel: t.Setenv and the package-level globalConfig.
func TestRequireHybridTLSEnv(t *testing.T) {
	globalConfig = defaultConfig()
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Api.RequireHybridTLS || cfg.Signer.RequireHybridTLS ||
		cfg.KESAgent.AttestedRequireHybridTLS {
		t.Fatal("require_hybrid_tls must default to false")
	}

	t.Setenv("API_REQUIRE_HYBRID_TLS", "true")
	t.Setenv("SIGNER_REQUIRE_HYBRID_TLS", "true")
	t.Setenv("KESAGENT_ATTESTED_REQUIRE_HYBRID_TLS", "true")
	globalConfig = defaultConfig()
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Api.RequireHybridTLS || !cfg.Signer.RequireHybridTLS ||
		!cfg.KESAgent.AttestedRequireHybridTLS {
		t.Fatalf(
			"require_hybrid_tls env not loaded: api=%v signer=%v kes=%v",
			cfg.Api.RequireHybridTLS,
			cfg.Signer.RequireHybridTLS,
			cfg.KESAgent.AttestedRequireHybridTLS,
		)
	}
}

// Not t.Parallel: the package-level globalConfig.
func TestLoadConfigFile_RequireHybridTLS(t *testing.T) {
	yaml := `
api:
  require_hybrid_tls: true
signer:
  require_hybrid_tls: true
  backends:
    - name: "gcp"
      type: "confidential-space"
      require_hybrid_tls: true
kes_agent:
  attested_require_hybrid_tls: true
`
	path := filepath.Join(t.TempDir(), "bursa.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if !cfg.Api.RequireHybridTLS || !cfg.Signer.RequireHybridTLS ||
		!cfg.KESAgent.AttestedRequireHybridTLS ||
		len(cfg.Signer.Backends) != 1 ||
		!cfg.Signer.Backends[0].RequireHybridTLS {
		t.Fatalf("require_hybrid_tls YAML not loaded: %+v", cfg)
	}
}

func TestAgeRequirePostQuantumEnv(t *testing.T) {
	previous := globalConfig
	t.Cleanup(func() { globalConfig = previous })
	t.Setenv("AGE_REQUIRE_POST_QUANTUM", "true")
	globalConfig = defaultConfig()
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Age.RequirePostQuantum {
		t.Fatal("AGE_REQUIRE_POST_QUANTUM was not loaded")
	}
}

func TestLoadConfigFile_AgeRequirePostQuantum(t *testing.T) {
	previous := globalConfig
	t.Cleanup(func() { globalConfig = previous })
	configPath := filepath.Join(t.TempDir(), "bursa.yml")
	if err := os.WriteFile(configPath, []byte("age:\n  require_post_quantum: true\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if !cfg.Age.RequirePostQuantum {
		t.Fatal("age.require_post_quantum was not loaded")
	}
}

func TestLoadConfigFile_SignerSection(t *testing.T) {
	yaml := `
signer:
  listen_address: "127.0.0.1"
  listen_port: 9090
  jwt_secret: "supersecret"
  tls_cert_file: "/tmp/cert.pem"
  tls_key_file: "/tmp/key.pem"
  watermark:
    type: "mem"
    mode: "warn"
  backends:
    - name: "primary"
      type: "software"
      path: "/tmp/keys"
      profile: "pool@preview"
  keys:
    - hash: "00000000000000000000000000000000000000000000000000000001"
      backend: "primary"
      allowed_requests: ["tx"]
      tx_policy:
        max_output_ada: 500
        allow_mint: false
`
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "bursa.yml")
	if err := os.WriteFile(cfgFile, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	// Reset globalConfig so prior test state doesn't bleed through.
	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}

	if cfg.Signer.ListenAddress != "127.0.0.1" {
		t.Errorf(
			"listen_address: got %q, want 127.0.0.1",
			cfg.Signer.ListenAddress,
		)
	}
	if cfg.Signer.ListenPort != 9090 {
		t.Errorf("listen_port: got %d, want 9090", cfg.Signer.ListenPort)
	}
	if cfg.Signer.JWTSecret != "supersecret" {
		t.Errorf("jwt_secret: got %q, want supersecret", cfg.Signer.JWTSecret)
	}
	if cfg.Signer.TLSCertFile != "/tmp/cert.pem" {
		t.Errorf(
			"tls_cert_file: got %q, want /tmp/cert.pem",
			cfg.Signer.TLSCertFile,
		)
	}
	if cfg.Signer.TLSKeyFile != "/tmp/key.pem" {
		t.Errorf(
			"tls_key_file: got %q, want /tmp/key.pem",
			cfg.Signer.TLSKeyFile,
		)
	}
	if len(cfg.Signer.Backends) != 1 ||
		cfg.Signer.Backends[0].Name != "primary" {
		t.Errorf("backends not loaded: %+v", cfg.Signer.Backends)
	}
	if got := cfg.Signer.Backends[0].Profile; got != "pool@preview" {
		t.Errorf("backend profile: got %q, want pool@preview", got)
	}
	if len(cfg.Signer.Keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(cfg.Signer.Keys))
	}
	k := cfg.Signer.Keys[0]
	if v, ok := k.TxPolicy["max_output_ada"]; !ok || v != 500 {
		t.Errorf("tx_policy.max_output_ada: got %v, want 500", v)
	}

	// Env override must beat file value.
	globalConfig = defaultConfig()
	t.Setenv("SIGNER_LISTEN_PORT", "7777")
	cfg2, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile (env override): %v", err)
	}
	if cfg2.Signer.ListenPort != 7777 {
		t.Errorf("env override: got port %d, want 7777", cfg2.Signer.ListenPort)
	}
}

func TestLoadConfigFile_ResetsGlobalConfig(t *testing.T) {
	dir := t.TempDir()
	firstFile := filepath.Join(dir, "first.yml")
	if err := os.WriteFile(firstFile, []byte(`
signer:
  watermark:
    type: "file"
    path: "/tmp/watermark"
    mode: "warn"
  backends:
    - name: "primary"
      type: "software"
      path: "/tmp/keys"
  keys:
    - hash: "00000000000000000000000000000000000000000000000000000001"
      backend: "primary"
      allowed_requests: ["tx"]
`), 0o600); err != nil {
		t.Fatalf("write first config: %v", err)
	}
	secondFile := filepath.Join(dir, "second.yml")
	if err := os.WriteFile(secondFile, []byte(`
signer:
  listen_address: "127.0.0.1"
`), 0o600); err != nil {
		t.Fatalf("write second config: %v", err)
	}

	globalConfig = defaultConfig()
	if _, err := LoadConfigFile(firstFile); err != nil {
		t.Fatalf("LoadConfigFile first: %v", err)
	}
	cfg, err := LoadConfigFile(secondFile)
	if err != nil {
		t.Fatalf("LoadConfigFile second: %v", err)
	}

	if len(cfg.Signer.Backends) != 0 {
		t.Fatalf("backends persisted across loads: %+v", cfg.Signer.Backends)
	}
	if len(cfg.Signer.Keys) != 0 {
		t.Fatalf("keys persisted across loads: %+v", cfg.Signer.Keys)
	}
	if cfg.Signer.Watermark.Type != "mem" ||
		cfg.Signer.Watermark.Mode != "enforce" ||
		cfg.Signer.Watermark.Path != "" {
		t.Fatalf(
			"watermark did not reset to defaults: %+v",
			cfg.Signer.Watermark,
		)
	}
}

func TestLoadConfigFile_EmptyPath(t *testing.T) {
	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile("")
	if err != nil {
		t.Fatalf("LoadConfigFile with empty path: %v", err)
	}
	// Default port should be preserved.
	if cfg.Signer.ListenPort != 8090 {
		t.Errorf("default port: got %d, want 8090", cfg.Signer.ListenPort)
	}
}

func TestAPIListenAddressDefaultsToLoopback(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Api.ListenAddress != "127.0.0.1" {
		t.Fatalf(
			"default API listen address: got %q, want 127.0.0.1",
			cfg.Api.ListenAddress,
		)
	}
}

func TestMetricsListenAddressDefaultsToLoopback(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Metrics.ListenAddress != "127.0.0.1" {
		t.Fatalf(
			"default metrics listen address: got %q, want 127.0.0.1",
			cfg.Metrics.ListenAddress,
		)
	}
}

func TestAPIListenAddressOverrides(t *testing.T) {
	t.Run("config file", func(t *testing.T) {
		oldAddress, hadAddress := os.LookupEnv("API_LISTEN_ADDRESS")
		if err := os.Unsetenv("API_LISTEN_ADDRESS"); err != nil {
			t.Fatalf("unset API_LISTEN_ADDRESS: %v", err)
		}
		t.Cleanup(func() {
			var err error
			if hadAddress {
				err = os.Setenv("API_LISTEN_ADDRESS", oldAddress)
			} else {
				err = os.Unsetenv("API_LISTEN_ADDRESS")
			}
			if err != nil {
				t.Errorf("restore API_LISTEN_ADDRESS: %v", err)
			}
		})

		dir := t.TempDir()
		configFile := filepath.Join(dir, "bursa.yml")
		if err := os.WriteFile(
			configFile,
			[]byte(`api:
  address: 0.0.0.0
  tls_cert_file: /run/secrets/api-cert.pem
  tls_key_file: /run/secrets/api-key.pem
  jwt_secret: 01234567890123456789012345678901
  jwt_issuer: https://issuer.example
  jwt_audience: bursa-api
`),
			0o600,
		); err != nil {
			t.Fatalf("write config file: %v", err)
		}
		globalConfig = defaultConfig()
		cfg, err := LoadConfigFile(configFile)
		if err != nil {
			t.Fatalf("LoadConfigFile: %v", err)
		}
		if cfg.Api.ListenAddress != "0.0.0.0" {
			t.Fatalf(
				"config API listen address: got %q, want 0.0.0.0",
				cfg.Api.ListenAddress,
			)
		}
		if cfg.Api.JWTSecret != "01234567890123456789012345678901" ||
			cfg.Api.JWTIssuer != "https://issuer.example" ||
			cfg.Api.JWTAudience != "bursa-api" {
			t.Fatalf("config API auth not loaded: %+v", cfg.Api)
		}
		if cfg.Api.TLSCertFile != "/run/secrets/api-cert.pem" ||
			cfg.Api.TLSKeyFile != "/run/secrets/api-key.pem" {
			t.Fatalf("config API TLS not loaded: %+v", cfg.Api)
		}
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv("API_LISTEN_ADDRESS", "192.0.2.1")
		globalConfig = defaultConfig()
		cfg, err := LoadConfigFile("")
		if err != nil {
			t.Fatalf("LoadConfigFile with environment override: %v", err)
		}
		if cfg.Api.ListenAddress != "192.0.2.1" {
			t.Fatalf(
				"environment API listen address: got %q, want 192.0.2.1",
				cfg.Api.ListenAddress,
			)
		}
	})
}

func TestKESAgentConfig_SocketModeDefaults(t *testing.T) {
	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile("")
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if cfg.KESAgent.ServiceSocketMode != "0600" {
		t.Errorf(
			"default service_socket_mode: got %q, want 0600",
			cfg.KESAgent.ServiceSocketMode,
		)
	}
	if cfg.KESAgent.ControlSocketMode != "0600" {
		t.Errorf(
			"default control_socket_mode: got %q, want 0600",
			cfg.KESAgent.ControlSocketMode,
		)
	}
}

func TestKESAgentConfig_SocketModeFileAndEnv(t *testing.T) {
	yaml := `
kes_agent:
  mode: "serve-key"
  service_socket: "/run/bursa/service.sock"
  control_socket: "/run/bursa/control.sock"
  service_socket_mode: "0660"
  control_socket_mode: "0600"
`
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "bursa.yml")
	if err := os.WriteFile(cfgFile, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	globalConfig = defaultConfig()
	cfg, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if cfg.KESAgent.ServiceSocketMode != "0660" {
		t.Errorf(
			"service_socket_mode: got %q, want 0660",
			cfg.KESAgent.ServiceSocketMode,
		)
	}
	if cfg.KESAgent.ControlSocketMode != "0600" {
		t.Errorf(
			"control_socket_mode: got %q, want 0600",
			cfg.KESAgent.ControlSocketMode,
		)
	}

	// Env override must beat the file value, and each field has its own
	// independent env var.
	globalConfig = defaultConfig()
	t.Setenv("KESAGENT_SERVICE_SOCKET_MODE", "0640")
	t.Setenv("KESAGENT_CONTROL_SOCKET_MODE", "0600")
	cfg2, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile (env override): %v", err)
	}
	if cfg2.KESAgent.ServiceSocketMode != "0640" {
		t.Errorf(
			"env override service_socket_mode: got %q, want 0640",
			cfg2.KESAgent.ServiceSocketMode,
		)
	}
}

func TestDefaultDebugListenAddressIsLoopback(t *testing.T) {
	t.Parallel()
	if got := defaultConfig().Debug.ListenAddress; got != "127.0.0.1" {
		t.Fatalf("default debug listen address = %q, want 127.0.0.1", got)
	}
}

func TestLoadConfigFile_KESAgentProfiles(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "kes-agent.yaml")
	if err := os.WriteFile(cfgFile, []byte(`kes_agent:
  mode: sign
  profiles:
    - name: mainnet-pool
      cold_vkey_file: /etc/bursa/mainnet-cold.vkey
      system_start: "2017-09-23T21:44:51Z"
      slots_per_kes_period: 129600
      guard_file: /var/lib/bursa/mainnet.json
    - name: preview-pool
      cold_vkey_hex: "00"
      system_start: "2022-10-25T00:00:00Z"
      slot_length: 1
      slots_per_kes_period: 129600
      max_kes_evolutions: 62
      guard_file: /var/lib/bursa/preview.json
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	got := cfg.KESAgent.Profiles
	if len(got) != 2 ||
		got[0].Name != "mainnet-pool" ||
		got[0].ColdVKeyFile != "/etc/bursa/mainnet-cold.vkey" ||
		got[0].SlotsPerKESPeriod != 129600 ||
		got[1].GuardFile != "/var/lib/bursa/preview.json" ||
		got[1].MaxKESEvolutions != 62 {
		t.Fatalf("profiles = %+v", got)
	}
}

// Not t.Parallel: LoadConfigFile writes the package-level config.
func TestLoadConfigFile_KESAgentProfileNetworkMagic(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "kes-agent.yaml")
	if err := os.WriteFile(cfgFile, []byte(`kes_agent:
  mode: sign
  profiles:
    - name: net-1
      cold_vkey_hex: "00"
      system_start: "2026-10-18T00:00:00Z"
      network_magic: 4294967295
      slots_per_kes_period: 129600
      guard_file: /var/lib/bursa/net-1.json
    - name: unset
      cold_vkey_hex: "00"
      system_start: "2026-10-18T00:00:00Z"
      slots_per_kes_period: 129600
      guard_file: /var/lib/bursa/unset.json
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	got := cfg.KESAgent.Profiles
	if len(got) != 2 || got[0].NetworkMagic != 4294967295 || got[1].NetworkMagic != 0 {
		t.Fatalf("profiles = %+v", got)
	}
}

// Not t.Parallel: LoadConfigFile writes the package-level config, and the
// test sets the environment.
func TestLoadConfigFile_KESAgentSinglePoolNetworkMagic(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "kes-agent.yaml")
	if err := os.WriteFile(cfgFile, []byte(`kes_agent:
  mode: sign
  network_magic: 7
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile: %v", err)
	}
	if cfg.KESAgent.NetworkMagic != 7 {
		t.Fatalf("network_magic = %d, want 7", cfg.KESAgent.NetworkMagic)
	}
	globalConfig = defaultConfig()
	t.Setenv("KESAGENT_NETWORK_MAGIC", "42")
	cfg, err = LoadConfigFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigFile (env override): %v", err)
	}
	if cfg.KESAgent.NetworkMagic != 42 {
		t.Fatalf("env network_magic = %d, want 42", cfg.KESAgent.NetworkMagic)
	}
}
