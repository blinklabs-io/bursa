// Copyright 2024 Blink Labs Software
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
	"fmt"
	"os"

	"github.com/kelseyhightower/envconfig"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Google   GoogleConfig   `yaml:"google"`
	Aws      AwsConfig      `yaml:"aws"`
	Age      AgeConfig      `yaml:"age"`
	Logging  LoggingConfig  `yaml:"logging"`
	Mnemonic string         `yaml:"mnemonic"        envconfig:"MNEMONIC"`
	Network  string         `yaml:"cardano_network" envconfig:"CARDANO_NETWORK"`
	Api      ApiConfig      `yaml:"api"`
	Metrics  MetricsConfig  `yaml:"metrics"`
	Debug    DebugConfig    `yaml:"debug"`
	Storage  StorageConfig  `yaml:"storage"`
	Signer   SignerConfig   `yaml:"signer"`
	KESAgent KESAgentConfig `yaml:"kes_agent"`
}

// KESAgentConfig holds configuration for the bursa KES agent daemon.
type KESAgentConfig struct {
	// Mode is "serve-key" (push the KES signing key to the producer) or "sign"
	// (sign block headers on the producer's behalf; key never leaves the agent).
	Mode string `yaml:"mode"                    envconfig:"KESAGENT_MODE"`
	// ServiceSocket is the Unix socket the producer connects to.
	ServiceSocket string `yaml:"service_socket"          envconfig:"KESAGENT_SERVICE_SOCKET"`
	// ControlSocket is the Unix socket for gen/install/drop/info commands.
	ControlSocket string `yaml:"control_socket"          envconfig:"KESAGENT_CONTROL_SOCKET"`
	// ServiceSocketMode is the octal file mode for the service socket, which
	// the block producer connects to (default 0600). It may be widened (e.g.
	// "0660" with the producer added to the agent's group) to let a
	// different-UID producer reach it.
	ServiceSocketMode string `yaml:"service_socket_mode"     envconfig:"KESAGENT_SERVICE_SOCKET_MODE"`
	// ControlSocketMode is the octal file mode for the control socket, which
	// handles gen-staged-key/install-key/drop-key/info (default 0600). It must
	// never be widened to group/other access: those commands can drop or
	// install KES keys.
	ControlSocketMode string `yaml:"control_socket_mode"     envconfig:"KESAGENT_CONTROL_SOCKET_MODE"`
	// ColdVKeyFile is a path to the pool cold verification key (cardano-cli
	// text envelope or raw/hex). The agent only ever holds the cold vkey.
	ColdVKeyFile string `yaml:"cold_vkey_file"          envconfig:"KESAGENT_COLD_VKEY_FILE"`
	// ColdVKeyHex is the cold verification key as hex (alternative to the file).
	ColdVKeyHex string `yaml:"cold_vkey_hex"           envconfig:"KESAGENT_COLD_VKEY_HEX"`
	// SystemStart is the Shelley genesis system start (RFC3339).
	SystemStart string `yaml:"system_start"            envconfig:"KESAGENT_SYSTEM_START"`
	// NetworkMagic is the optional Cardano network magic; see
	// KESAgentProfileConfig. Zero is unset.
	NetworkMagic uint32 `yaml:"network_magic"           envconfig:"KESAGENT_NETWORK_MAGIC"`
	// ShelleyStartSlot and ShelleyStartTime (RFC3339) are the first Shelley
	// slot and its time. They are required on networks whose Byron era used
	// longer slots (mainnet: 4492800 at 2020-07-29T21:44:51Z; preprod: 86400
	// at 2022-06-21T00:00:00Z); without them slots are counted from
	// system_start at slot_length.
	ShelleyStartSlot uint64 `yaml:"shelley_start_slot"      envconfig:"KESAGENT_SHELLEY_START_SLOT"`
	ShelleyStartTime string `yaml:"shelley_start_time"      envconfig:"KESAGENT_SHELLEY_START_TIME"`
	// SlotLength is the wall-clock length of one slot in seconds (default 1).
	SlotLength float64 `yaml:"slot_length"             envconfig:"KESAGENT_SLOT_LENGTH"`
	// MaxClockSkew (Go duration, default 5s) is how far ahead of the agent's
	// clock a header's slot may be before sign refuses it.
	MaxClockSkew string `yaml:"max_clock_skew"          envconfig:"KESAGENT_MAX_CLOCK_SKEW"`
	// SlotsPerKESPeriod is the number of slots per KES period (e.g. 129600).
	SlotsPerKESPeriod uint64 `yaml:"slots_per_kes_period"    envconfig:"KESAGENT_SLOTS_PER_KES_PERIOD"`
	// MaxKESEvolutions is the max opcert evolutions (mainnet 62).
	MaxKESEvolutions uint64 `yaml:"max_kes_evolutions"      envconfig:"KESAGENT_MAX_KES_EVOLUTIONS"`
	// EvolveInterval is the scheduler tick as a Go duration string (default 1m).
	EvolveInterval string `yaml:"evolve_interval"         envconfig:"KESAGENT_EVOLVE_INTERVAL"`
	// GuardFile is the required durable monotonic-period store path.
	GuardFile string `yaml:"guard_file"              envconfig:"KESAGENT_GUARD_FILE"`
	// AttestedListenAddress optionally exposes sign mode to a remote producer.
	// With TLS (the default) the listener requires TLS 1.3 and requests a client
	// certificate only when attested_client_ca_file is set.
	AttestedListenAddress string `yaml:"attested_listen_address" envconfig:"KESAGENT_ATTESTED_LISTEN_ADDRESS"`
	AttestedTLSCertFile   string `yaml:"attested_tls_cert_file"  envconfig:"KESAGENT_ATTESTED_TLS_CERT_FILE"`
	AttestedTLSKeyFile    string `yaml:"attested_tls_key_file"   envconfig:"KESAGENT_ATTESTED_TLS_KEY_FILE"`
	AttestedClientCAFile  string `yaml:"attested_client_ca_file" envconfig:"KESAGENT_ATTESTED_CLIENT_CA_FILE"`
	// AttestedPlaintext serves the attested protocol on plain TCP. The TLS
	// certificate, key and client CA files must then be unset.
	AttestedPlaintext bool `yaml:"attested_plaintext"      envconfig:"KESAGENT_ATTESTED_PLAINTEXT"`
	// AttestedRequireHybridTLS makes the TLS listener offer only the
	// X25519MLKEM768 key exchange, so a client without it is refused instead of
	// negotiating a classical exchange. A TLS-terminating proxy in front of the
	// listener breaks it. It needs attested_listen_address with TLS, and is
	// refused without a listen address or with attested_plaintext.
	AttestedRequireHybridTLS bool `yaml:"attested_require_hybrid_tls" envconfig:"KESAGENT_ATTESTED_REQUIRE_HYBRID_TLS"`
	// StagedKeyAttestationKeyFile optionally holds an ML-DSA-65 identity key
	// seed (64 hex characters) that signs staged-key attestations in sign mode
	// instead of the TLS certificate key. A signer grant pins its SPKI.
	StagedKeyAttestationKeyFile string `yaml:"staged_key_attestation_key_file" envconfig:"KESAGENT_STAGED_KEY_ATTESTATION_KEY_FILE"`
	// RequireStagedKeyAttestationKey makes sign mode refuse to start without
	// staged_key_attestation_key_file, rather than attesting with the attested
	// listener's classical TLS key. Defaults to false.
	RequireStagedKeyAttestationKey bool `yaml:"require_staged_key_attestation_key" envconfig:"KESAGENT_REQUIRE_STAGED_KEY_ATTESTATION_KEY"`
	// AttestationProvider identifies the verifier the producer must use.
	AttestationProvider string `yaml:"attestation_provider"    envconfig:"KESAGENT_ATTESTATION_PROVIDER"`
	// AttesterAddress is an HTTPS, loopback HTTP, or Unix-socket provider adapter
	// inside the protected workload that produces nonce-bound evidence.
	AttesterAddress string `yaml:"attester_address"        envconfig:"KESAGENT_ATTESTER_ADDRESS"`
	// Profiles lets one agent serve several pools, on one network or many.
	// When it is set, the single-pool fields above (cold_vkey_file,
	// cold_vkey_hex, system_start, network_magic, slots_per_kes_period,
	// guard_file) must
	// be left unset, and slot_length and max_kes_evolutions at their
	// defaults. Profiles are configured in YAML only.
	Profiles []KESAgentProfileConfig `yaml:"profiles"                ignored:"true"`
	// Store optionally moves every profile's period floor and signed slot
	// records from guard files into a database that several agent replicas
	// share. Without it the agent uses guard files. YAML only.
	Store KESAgentStoreConfig `yaml:"store"                   ignored:"true"`
	// ControlClientSPKISHA256 is control_client_spki_sha256 for the single
	// profile built from the fields above; with profiles, set it in each.
	ControlClientSPKISHA256 []string `yaml:"control_client_spki_sha256" envconfig:"KESAGENT_CONTROL_CLIENT_SPKI_SHA256"`
	// SignClientSPKISHA256 is sign_client_spki_sha256 for the single profile
	// built from the fields above; with profiles, set it in each.
	SignClientSPKISHA256 []string `yaml:"sign_client_spki_sha256" envconfig:"KESAGENT_SIGN_CLIENT_SPKI_SHA256"`
	// ControlClientCommonNames is control_client_common_names for the single
	// profile built from the fields above; with profiles, set it in each.
	ControlClientCommonNames []string `yaml:"control_client_common_names" envconfig:"KESAGENT_CONTROL_CLIENT_COMMON_NAMES"`
	// SignClientCommonNames is sign_client_common_names for the single
	// profile built from the fields above; with profiles, set it in each.
	SignClientCommonNames []string `yaml:"sign_client_common_names" envconfig:"KESAGENT_SIGN_CLIENT_COMMON_NAMES"`
}

// KESAgentStoreConfig selects where the KES agent keeps its slot guard.
type KESAgentStoreConfig struct {
	// Type is "file" (the default when empty: each profile's guard_file),
	// "postgres" (a shared PostgreSQL database) or "sqlite" (a SQLite file
	// for one agent on one host). guard_file must be unset with the last two.
	Type string `yaml:"type"`
	// DSNEnv names an environment variable holding the PostgreSQL connection
	// string, so credentials stay out of the config file. A non-loopback
	// host requires sslmode=verify-full.
	DSNEnv string `yaml:"dsn_env"`
	// Path is the SQLite database file of type "sqlite". It holds the slot
	// guard and, with the age settings, the sealed KES key, so it must be on
	// durable storage that only this agent's user can access.
	Path string `yaml:"path"`
	// AgeRecipients and AgeIdentityFile, set together and only with type
	// "postgres" or "sqlite", keep each profile's KES key in the store: a
	// staged key is sealed with age to AgeRecipients and kept in the
	// database, and the installed key is unsealed with the identities in
	// AgeIdentityFile, by every replica (postgres) or at every restart
	// (sqlite). Without them each agent keeps its key in memory only.
	AgeRecipients   []string `yaml:"age_recipients"`
	AgeIdentityFile string   `yaml:"age_identity_file"`
	// KeyPollInterval is how often each replica checks the database for a
	// newly installed key (a Go duration; default 10s). It needs the age
	// settings.
	KeyPollInterval string `yaml:"key_poll_interval"`
}

// KESAgentProfileConfig is one pool on one network served by the KES agent.
// slot_length and max_kes_evolutions default to 1 and 62. network_magic is
// optional: set it to the Cardano network magic when another profile serves
// the same cold key on a network with the same system_start; zero is unset.
type KESAgentProfileConfig struct {
	Name              string  `yaml:"name"`
	ColdVKeyFile      string  `yaml:"cold_vkey_file"`
	ColdVKeyHex       string  `yaml:"cold_vkey_hex"`
	SystemStart       string  `yaml:"system_start"`
	NetworkMagic      uint32  `yaml:"network_magic"`
	ShelleyStartSlot  uint64  `yaml:"shelley_start_slot"`
	ShelleyStartTime  string  `yaml:"shelley_start_time"`
	SlotLength        float64 `yaml:"slot_length"`
	SlotsPerKESPeriod uint64  `yaml:"slots_per_kes_period"`
	MaxKESEvolutions  uint64  `yaml:"max_kes_evolutions"`
	MaxClockSkew      string  `yaml:"max_clock_skew"`
	GuardFile         string  `yaml:"guard_file"`
	// ControlClientSPKISHA256 lists the SHA-256 SPKI digests (64 hex
	// characters each) of the client certificates that may open a remote
	// control session for this profile, to stage and install keys. It needs
	// the attested listener with attested_client_ca_file and is refused with
	// attested_plaintext.
	ControlClientSPKISHA256 []string `yaml:"control_client_spki_sha256"`
	// SignClientSPKISHA256 lists the SHA-256 SPKI digests (64 hex characters
	// each) of the client certificates that may open a remote signing session
	// for this profile. It needs the attested listener with
	// attested_client_ca_file and is refused with attested_plaintext.
	SignClientSPKISHA256 []string `yaml:"sign_client_spki_sha256"`
	// ControlClientCommonNames and SignClientCommonNames admit a client to the
	// role by the CommonName of a client certificate that
	// attested_client_ca_file verified, so a client can renew its key without
	// a config change. The certificate subject must be exactly one
	// CommonName with no other attribute. Like the SPKI
	// lists, they need attested_client_ca_file and are refused with
	// attested_plaintext.
	ControlClientCommonNames []string `yaml:"control_client_common_names"`
	SignClientCommonNames    []string `yaml:"sign_client_common_names"`
}

// SignerConfig holds configuration for the bursa signer daemon.
type SignerConfig struct {
	ListenAddress string `yaml:"listen_address"              envconfig:"SIGNER_LISTEN_ADDRESS"`
	ListenPort    uint   `yaml:"listen_port"                 envconfig:"SIGNER_LISTEN_PORT"`
	JWTSecret     string `yaml:"jwt_secret"                  envconfig:"SIGNER_JWT_SECRET"`
	JWKSURL       string `yaml:"jwks_url"                    envconfig:"SIGNER_JWKS_URL"`
	JWTIssuer     string `yaml:"jwt_issuer"                  envconfig:"SIGNER_JWT_ISSUER"`
	JWTAudience   string `yaml:"jwt_audience"                envconfig:"SIGNER_JWT_AUDIENCE"`
	TLSCertFile   string `yaml:"tls_cert_file"               envconfig:"SIGNER_TLS_CERT_FILE"`
	TLSKeyFile    string `yaml:"tls_key_file"                envconfig:"SIGNER_TLS_KEY_FILE"`
	// ClientCACert is a PEM file of CA certificate(s) used to verify TLS client
	// certificates (mTLS). When set, TLS client-cert auth is enabled and the
	// caller identity is derived from the verified client certificate.
	ClientCACert string `yaml:"client_ca_cert"              envconfig:"SIGNER_CLIENT_CA_CERT"`
	// RequireClientCert makes a verified client certificate mandatory on every
	// connection (tls.RequireAndVerifyClientCert). When false and ClientCACert
	// is set, a client cert is optional (tls.VerifyClientCertIfGiven) and other
	// auth modes remain available on connections without one.
	RequireClientCert bool `yaml:"require_client_cert"         envconfig:"SIGNER_REQUIRE_CLIENT_CERT"`
	// RequireCNOnlySubject refuses a client certificate whose caller would be
	// its Subject CommonName (no URI or DNS SAN) unless the subject is exactly
	// one CommonName with no other attribute. It needs client_ca_cert.
	// Defaults to false.
	RequireCNOnlySubject bool `yaml:"require_cn_only_subject"     envconfig:"SIGNER_REQUIRE_CN_ONLY_SUBJECT"`
	// RequireHybridTLS makes the TLS listener offer only the X25519MLKEM768
	// key exchange, so a client without it is refused instead of negotiating a
	// classical exchange. It needs tls_cert_file and tls_key_file.
	RequireHybridTLS bool `yaml:"require_hybrid_tls"          envconfig:"SIGNER_REQUIRE_HYBRID_TLS"`
	// RequireMLDSA65StagedKeyAttestation makes the opcert endpoint accept only
	// ML-DSA-65 staged-key attestations. Defaults to false.
	RequireMLDSA65StagedKeyAttestation bool `yaml:"require_mldsa65_staged_key_attestation" envconfig:"SIGNER_REQUIRE_MLDSA65_STAGED_KEY_ATTESTATION"`
	// RequestSignSkewSeconds is the ± timestamp window (seconds) accepted for
	// authorized-keys request signatures. Zero uses the 60s default.
	RequestSignSkewSeconds int `yaml:"request_sign_skew_seconds"   envconfig:"SIGNER_REQUEST_SIGN_SKEW_SECONDS"`
	// AllowInsecureFileBackend opts in to running the plaintext software/file
	// key backend while bound to a non-loopback address. The software backend
	// loads private key material into process memory and is intended for
	// development only; production deployments should use a Vault or SOPS
	// backend. Defaults to false: boot fails if a software/file backend is
	// configured on a non-loopback listen address without this flag.
	AllowInsecureFileBackend bool                        `yaml:"allow_insecure_file_backend" envconfig:"SIGNER_ALLOW_INSECURE_FILE_BACKEND"`
	Watermark                SignerWatermarkConfig       `yaml:"watermark"`
	Backends                 []SignerBackendConfig       `yaml:"backends"`
	Keys                     []SignerKeyConfig           `yaml:"keys"`
	Callers                  []SignerCallerConfig        `yaml:"callers"`
	AuthorizedKeys           []SignerAuthorizedKeyConfig `yaml:"authorized_keys"`
	// CallerPolicies optionally narrows a caller's authority for specific keys.
	// Shape: caller subject -> key hash (hex) -> tx-policy overrides (mapped to
	// policy.CallerTxOverride at setup). An override can only further restrict
	// the key's base policy (intersection); it never widens authority.
	CallerPolicies map[string]map[string]map[string]any `yaml:"caller_policies"`
	// PolicyHookURL, when set, enables an external policy hook: after the static
	// policy allows, the signer POSTs the parsed operation summary over HTTPS and
	// signs only on an allow response (fail closed). Redirects are refused. Off
	// by default.
	PolicyHookURL       string `yaml:"policy_hook_url"             envconfig:"SIGNER_POLICY_HOOK_URL"`
	PolicyHookTimeoutMs uint   `yaml:"policy_hook_timeout_ms"      envconfig:"SIGNER_POLICY_HOOK_TIMEOUT_MS"`
}

// SignerAuthorizedKeyConfig registers a public key that may authenticate via
// the authorized-keys request-signing scheme. Caller is the identity fed to the
// CallerACL. Algorithm selects the signature scheme: "ed25519" (the default
// when empty) or "mldsa65" (ML-DSA-65, FIPS 204). PublicKeyHex is the
// hex-encoded packed public key; for ed25519 the legacy Ed25519PubkeyHex field
// (32-byte key) may be used instead. Exactly one key field must be set, and
// Ed25519PubkeyHex is only valid with the ed25519 algorithm.
type SignerAuthorizedKeyConfig struct {
	Caller           string `yaml:"caller"`
	Algorithm        string `yaml:"algorithm"`
	PublicKeyHex     string `yaml:"public_key_hex"`
	Ed25519PubkeyHex string `yaml:"ed25519_pubkey_hex"`
}

// SignerCallerConfig grants an authenticated caller access to specific keys.
// When any callers are configured, unlisted callers are denied all keys.
type SignerCallerConfig struct {
	Subject string                     `yaml:"subject"`
	Keys    []string                   `yaml:"keys"` // key hashes (hex blake2b-224)
	OpCerts []SignerCallerOpCertConfig `yaml:"opcerts"`
}

// SignerCallerOpCertConfig grants a caller authority to certify KES
// verification keys with one cold key: exactly the keys listed in KESVKeys,
// and any key a trusted KES agent in KESAgents attests it staged for this
// cold key. At least one of the two is required.
type SignerCallerOpCertConfig struct {
	Key       string                 `yaml:"key"` // cold key hash (hex blake2b-224)
	KESVKeys  []string               `yaml:"kes_vkeys"`
	KESAgents []SignerKESAgentConfig `yaml:"kes_agents"`
}

// SignerKESAgentConfig names a KES agent the signer trusts to stage KES keys
// for a cold key, by the SHA-256 of its attestation key's SPKI (the
// server_spki_sha256 the agent logs at startup).
type SignerKESAgentConfig struct {
	SPKISHA256 string `yaml:"spki_sha256"` // 64 hex characters
	// Profile, when set, restricts the pin to attestations from that agent
	// profile.
	Profile string `yaml:"profile"`
}

// SignerWatermarkConfig configures the anti-double-sign watermark store.
type SignerWatermarkConfig struct {
	Type string `yaml:"type"` // "mem" | "file" | "postgres"
	Path string `yaml:"path"` // file: sqlite path
	Mode string `yaml:"mode"` // "off" | "warn" | "enforce"
	// DSN is the Postgres connection string (type "postgres"). Prefer DSNEnv so
	// credentials are not written to the config file; DSN is a plaintext
	// fallback for non-secret local/dev connection strings.
	DSN string `yaml:"dsn"     envconfig:"SIGNER_WATERMARK_DSN"`
	// DSNEnv names an environment variable holding the Postgres connection
	// string. When set it takes precedence over DSN so credentials stay out of
	// the config file.
	DSNEnv string `yaml:"dsn_env"`
}

// SignerBackendConfig configures a key-custody backend.
type SignerBackendConfig struct {
	Name              string                   `yaml:"name"`
	Type              string                   `yaml:"type"`                 // "software" | "sops" | "vault" | "pkcs11" | "nitro" | "confidential-space" | "armory"
	Path              string                   `yaml:"path"`                 // software: key dir; sops: dir of SOPS-encrypted *.json key files (instead of secret_prefix)
	PassphraseEnv     string                   `yaml:"passphrase_env"`       // software: env var holding the key-file passphrase
	SecretPrefix      string                   `yaml:"secret_prefix"`        // sops: secret short-name prefix within google.project (instead of path)
	Address           string                   `yaml:"address"`              // vault: server URL; nitro, confidential-space, armory: enclave URL (http, https, or unix:///socket)
	TransitMount      string                   `yaml:"transit_mount"`        // vault
	TokenEnv          string                   `yaml:"token_env"`            // vault: env var holding the token (default VAULT_TOKEN)
	Module            string                   `yaml:"module"`               // pkcs11: path to the PKCS#11 module (.so)
	TokenLabel        string                   `yaml:"token_label"`          // pkcs11: token label used to select the slot
	Slot              *uint                    `yaml:"slot"`                 // pkcs11: explicit slot id (alternative to token_label)
	PINEnv            string                   `yaml:"pin_env"`              // pkcs11: env var holding the user PIN (never stored in config)
	Keys              []SignerBackendKeyConfig `yaml:"keys"`                 // vault: explicit transit key list; pkcs11: optional CKA_LABEL filter + key type
	RootCAFile        string                   `yaml:"root_ca_file"`         // nitro: PEM file with the AWS Nitro Enclaves root certificate
	PCRs              map[uint]string          `yaml:"pcrs"`                 // nitro: expected PCR index -> hex value; PCR0 is required
	Audience          string                   `yaml:"audience"`             // confidential-space: audience the attestation token must carry
	ImageDigest       string                   `yaml:"image_digest"`         // confidential-space: required container image digest (sha256:...)
	JWKSURL           string                   `yaml:"jwks_url"`             // confidential-space: token signing keys (default: Google's published set)
	TLSCAFile         string                   `yaml:"tls_ca_file"`          // confidential-space: PEM CA for the workload HTTPS certificate
	TLSClientCertFile string                   `yaml:"tls_client_cert_file"` // confidential-space: PEM client certificate presented to the workload
	TLSClientKeyFile  string                   `yaml:"tls_client_key_file"`  // confidential-space: PEM private key for tls_client_cert_file
	RequireHybridTLS  bool                     `yaml:"require_hybrid_tls"`   // nitro, confidential-space, armory (refused on other types): offer only X25519MLKEM768 to the enclave, which needs an https address, so not the unix socket of bursa nitro proxy; a TLS-terminating proxy in the path breaks it
	Profile           string                   `yaml:"profile"`              // confidential-space: optional workload profile; armory: required device profile; sops: optional profile binding the backend to one network; nitro: optional, one of the profiles the enclave serves
	IdentityPublicKey string                   `yaml:"identity_public_key"`  // armory: device identity public key (hex), pinned
	HostKeyFile       string                   `yaml:"host_key_file"`        // armory/nitro: host signing key file authenticating signing requests
	Protocol          string                   `yaml:"protocol"`             // armory: sign protocol for transaction bodies: "1" (default), "negotiate" (version 2, falling back to 1), or "2" (version 2 only)
}

// SignerBackendKeyConfig names a remote key and its Cardano key type. For vault
// Name is the transit key name; for pkcs11 Name is the object's CKA_LABEL.
type SignerBackendKeyConfig struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // payment|stake|drep|cc-hot|cc-cold|pool|policy
}

// SignerKeyConfig mirrors policy.KeyPolicy in YAML; mapped at setup time.
type SignerKeyConfig struct {
	Hash            string   `yaml:"hash"`
	Backend         string   `yaml:"backend"`
	AllowedRequests []string `yaml:"allowed_requests"`
	// TxPolicy and CIP8Policy are decoded as raw maps and mapped to typed
	// policy structs in internal/signer/setup.go via JSON round-trip.
	TxPolicy   map[string]any `yaml:"tx_policy"`
	CIP8Policy map[string]any `yaml:"cip8_policy"`
}

type StorageConfig struct {
	Backend string `yaml:"backend"                          envconfig:"STORAGE_BACKEND"`
	Dir     string `yaml:"dir"                              envconfig:"STORAGE_DIR"`
	DSN     string `yaml:"dsn"                              envconfig:"STORAGE_DSN"`
	// AllowUnencryptedWalletStorage opts into file storage without SOPS or SQLite storage.
	AllowUnencryptedWalletStorage bool `yaml:"allow_unencrypted_wallet_storage" envconfig:"STORAGE_ALLOW_UNENCRYPTED_WALLET_STORAGE"`
}

type ApiConfig struct {
	ListenAddress string `yaml:"address"            envconfig:"API_LISTEN_ADDRESS"`
	ListenPort    uint   `yaml:"port"               envconfig:"API_LISTEN_PORT"`
	TLSCertFile   string `yaml:"tls_cert_file"      envconfig:"API_TLS_CERT_FILE"`
	TLSKeyFile    string `yaml:"tls_key_file"       envconfig:"API_TLS_KEY_FILE"`
	// RequireHybridTLS makes the TLS listener offer only the X25519MLKEM768
	// key exchange, so a client without it is refused instead of negotiating a
	// classical exchange. It needs tls_cert_file and tls_key_file.
	RequireHybridTLS bool `yaml:"require_hybrid_tls" envconfig:"API_REQUIRE_HYBRID_TLS"`
	// JWTSecret enables HS256 bearer authentication for sensitive legacy API
	// routes. Keep it in an environment variable or an external secret store;
	// do not commit it to a config file.
	JWTSecret string `yaml:"jwt_secret"         envconfig:"API_JWT_SECRET"`
	// JWKSURL enables RS256, ES256, or EdDSA bearer authentication. It is
	// mutually exclusive with JWTSecret and must use HTTPS except on loopback.
	JWKSURL     string `yaml:"jwks_url"           envconfig:"API_JWKS_URL"`
	JWTIssuer   string `yaml:"jwt_issuer"         envconfig:"API_JWT_ISSUER"`
	JWTAudience string `yaml:"jwt_audience"       envconfig:"API_JWT_AUDIENCE"`
	// JWTAdminSubjects identifies the authenticated principals allowed to list,
	// retrieve, update, or delete persisted wallets. An empty list denies those
	// operations whenever API authentication is enabled.
	JWTAdminSubjects []string `yaml:"jwt_admin_subjects" envconfig:"API_JWT_ADMIN_SUBJECTS"`
}

type DebugConfig struct {
	ListenAddress string `yaml:"address" envconfig:"DEBUG_LISTEN_ADDRESS"`
	ListenPort    uint   `yaml:"port"    envconfig:"DEBUG_LISTEN_PORT"`
}

type GoogleConfig struct {
	Project    string `yaml:"project"         envconfig:"GOOGLE_PROJECT"`
	ResourceId string `yaml:"kms_resource_id" envconfig:"GCP_KMS_RESOURCE_ID"`
	Prefix     string `yaml:"secret_prefix"   envconfig:"GCP_SECRET_PREFIX"`
}

// AwsConfig selects AWS Secrets Manager storage and an AWS KMS SOPS key.
// Region and credentials come from the standard AWS SDK resolution chain.
type AwsConfig struct {
	KMSKeyARN string `yaml:"kms_key_arn"   envconfig:"AWS_KMS_KEY_ARN"`
	Prefix    string `yaml:"secret_prefix" envconfig:"AWS_SECRET_PREFIX"`
}

// AgeConfig lists the age recipients (comma separated) a SOPS file is
// encrypted to. Decryption identities come from SOPS_AGE_KEY and
// SOPS_AGE_KEY_FILE.
type AgeConfig struct {
	Recipients string `yaml:"recipients" envconfig:"AGE_RECIPIENTS"`
	// RequirePostQuantum refuses every age recipient that is not a
	// post-quantum hybrid (age1pq1...) recipient, for SOPS wallet storage and
	// for kes_agent.store.age_recipients. Unset, such recipients only log a
	// warning.
	RequirePostQuantum bool `yaml:"require_post_quantum" envconfig:"AGE_REQUIRE_POST_QUANTUM"`
}

type LoggingConfig struct {
	Level string `yaml:"level" envconfig:"LOGGING_LEVEL"`
}

type MetricsConfig struct {
	ListenAddress string `yaml:"address" envconfig:"METRICS_LISTEN_ADDRESS"`
	ListenPort    uint   `yaml:"port"    envconfig:"METRICS_LISTEN_PORT"`
}

// defaultConfig returns the default configuration. It is used to initialise
// globalConfig and to reset it between tests.
func defaultConfig() Config {
	return Config{
		Api: ApiConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    8080,
		},
		Google: GoogleConfig{
			Prefix: "bursa-wallet-",
		},
		Aws: AwsConfig{
			Prefix: "bursa-wallet-",
		},
		Logging: LoggingConfig{
			Level: "info",
		},
		Debug: DebugConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    0,
		},
		Metrics: MetricsConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    8081,
		},
		Mnemonic: "",
		Network:  "mainnet",
		Storage: StorageConfig{
			Backend: "",
		},
		Signer: SignerConfig{
			ListenAddress: "",
			ListenPort:    8090,
			Watermark: SignerWatermarkConfig{
				Type: "mem",
				Mode: "enforce",
			},
		},
		KESAgent: KESAgentConfig{
			SlotLength:        1,
			MaxKESEvolutions:  62,
			ServiceSocketMode: "0600",
			ControlSocketMode: "0600",
			EvolveInterval:    "1m",
		},
	}
}

// We use a singleton for the config for convenience
var globalConfig = defaultConfig()

func GetConfig() *Config {
	return &globalConfig
}

func LoadConfig() (*Config, error) {
	if err := envconfig.Process("bursa", &globalConfig); err != nil {
		return nil, fmt.Errorf(
			"failed loading config from environment: %w",
			err,
		)
	}
	return &globalConfig, nil
}

// LoadConfigFile reads a YAML config file into globalConfig and then applies
// environment-variable overrides via envconfig. A missing or empty path falls
// back to env-only loading (current behaviour preserved).
func LoadConfigFile(path string) (*Config, error) {
	globalConfig = defaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf(
				"failed to read config file %q: %w",
				path,
				err,
			)
		}
		if err := yaml.Unmarshal(data, &globalConfig); err != nil {
			return nil, fmt.Errorf(
				"failed to parse config file %q: %w",
				path,
				err,
			)
		}
	}
	if err := envconfig.Process("bursa", &globalConfig); err != nil {
		return nil, fmt.Errorf(
			"failed loading config from environment: %w",
			err,
		)
	}
	return &globalConfig, nil
}
