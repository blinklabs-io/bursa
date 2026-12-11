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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/confidentialspace"
	"github.com/blinklabs-io/bursa/internal/signer/policy"
	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"github.com/blinklabs-io/bursa/internal/signer/watermark"
	sops "github.com/blinklabs-io/bursa/internal/sops"
)

// BuildPolicies maps config key entries (with map-typed tx/cip8 policy) into
// typed policy.KeyPolicy values, via a JSON round-trip keyed on the json tags
// (which mirror the yaml tags on TxPolicy/CIP8Policy).
func BuildPolicies(keys []config.SignerKeyConfig) ([]policy.KeyPolicy, error) {
	out := make([]policy.KeyPolicy, 0, len(keys))
	for _, k := range keys {
		p := policy.KeyPolicy{
			Hash:            k.Hash,
			Backend:         k.Backend,
			AllowedRequests: k.AllowedRequests,
		}
		if k.TxPolicy != nil {
			var tp policy.TxPolicy
			if err := remap(k.TxPolicy, &tp); err != nil {
				return nil, fmt.Errorf("tx_policy for %s: %w", k.Hash, err)
			}
			p.Tx = &tp
		}
		if k.CIP8Policy != nil {
			var cp policy.CIP8Policy
			if err := remap(k.CIP8Policy, &cp); err != nil {
				return nil, fmt.Errorf("cip8_policy for %s: %w", k.Hash, err)
			}
			p.CIP8 = &cp
		}
		out = append(out, p)
	}
	return out, nil
}

// CheckPolicyBackends rejects a key policy whose backend pin matches no
// configured backend name, which would deny every request for the key, or
// matches several, which would accept the key from any of them.
func CheckPolicyBackends(pols []policy.KeyPolicy, backends []backend.Backend) error {
	names := make(map[string]int, len(backends))
	for _, b := range backends {
		names[b.Name()]++
	}
	for _, p := range pols {
		if p.Backend == "" {
			continue
		}
		switch n := names[p.Backend]; n {
		case 1:
		case 0:
			return fmt.Errorf("key %s: policy backend %q is not a configured backend", p.Hash, p.Backend)
		default:
			return fmt.Errorf("key %s: policy backend %q names %d configured backends", p.Hash, p.Backend, n)
		}
	}
	return nil
}

// remap converts a decoded map into a typed struct via a JSON round-trip.
// The policy structs carry both yaml and json tags (same names), so map keys
// from YAML decode bind correctly through JSON.
// DisallowUnknownFields is set so that a typo'd policy key (e.g.
// max_output_lovelace) fails at boot instead of silently being ignored.
func remap(src map[string]any, dst any) error {
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// keyTypeFromEnvelope is a package-local alias for backend.KeyTypeFromEnvelope.
func keyTypeFromEnvelope(envelopeType, description string) backend.KeyType {
	return backend.KeyTypeFromEnvelope(envelopeType, description)
}

// sopsDecrypt is a seam over sops.Decrypt so wiring tests can inject a fake.
var sopsDecrypt = sops.Decrypt

// BuildBackends constructs configured backends. Software backends load only
// *.skey files from their configured directory; other files (.vkey, README,
// etc.) are skipped silently. All backend types (software, sops, vault, pkcs11)
// are wired here; the pkcs11 driver is CGO-only and requires the pkcs11 build
// tag (the default build wires a stub that returns a clear not-compiled-in
// error).
func BuildBackends(
	ctx context.Context,
	cfgs []config.SignerBackendConfig,
) ([]backend.Backend, error) {
	// Non-nil slice so callers (and nilaway) can rely on a non-nil result on the
	// success path; an empty config yields an empty, not nil, slice.
	backends := make([]backend.Backend, 0, len(cfgs))
	for _, c := range cfgs {
		// protocol selects the armory sign protocol; no other backend has one
		if c.Protocol != "" && c.Type != "armory" {
			return nil, fmt.Errorf(
				"%s backend %q: protocol applies only to armory backends",
				c.Type,
				c.Name,
			)
		}
		// only the attested backends read require_hybrid_tls; elsewhere it
		// would leave the link classical without an error
		if c.RequireHybridTLS && c.Type != "nitro" &&
			c.Type != "confidential-space" && c.Type != "armory" {
			return nil, fmt.Errorf(
				"%s backend %q: require_hybrid_tls applies only to nitro, confidential-space and armory backends",
				c.Type,
				c.Name,
			)
		}
		switch c.Type {
		case "software":
			b := backend.NewSoftwareBackend(c.Name)
			entries, err := os.ReadDir(c.Path)
			if err != nil {
				return nil, fmt.Errorf("read key dir %q: %w", c.Path, err)
			}
			passphrase := ""
			if c.PassphraseEnv != "" {
				passphrase = os.Getenv(c.PassphraseEnv)
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				// Only load signing key files; skip .vkey, README, etc.
				if !strings.HasSuffix(e.Name(), ".skey") {
					continue
				}
				path := filepath.Join(c.Path, e.Name())
				data, err := bursa.ReadSecretKeyFile(path)
				if err != nil {
					return nil, fmt.Errorf("read key %q: %w", e.Name(), err)
				}
				if sops.IsPassphraseContainer(data) {
					if passphrase == "" {
						return nil, fmt.Errorf(
							"key %q is passphrase-encrypted but no passphrase is available (set passphrase_env and the referenced variable)",
							e.Name(),
						)
					}
					data, err = sops.DecryptWithPassphrase(data, passphrase)
					if err != nil {
						return nil, fmt.Errorf(
							"decrypt key %q: %w",
							e.Name(),
							err,
						)
					}
				}
				lk, err := bursa.LoadKeyFromBytes(data)
				if err != nil {
					return nil, fmt.Errorf("load key %q: %w", e.Name(), err)
				}
				kt := keyTypeFromEnvelope(lk.Type, lk.Description)
				if _, err := b.AddKey(lk, kt); err != nil {
					return nil, fmt.Errorf("add key %q: %w", e.Name(), err)
				}
			}
			backends = append(backends, b)
		case "sops":
			src, err := newSopsSecretSource(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("sops backend %q: %w", c.Name, err)
			}
			if c.Profile != "" {
				if err := confidentialspace.ValidateProfile(c.Profile); err != nil {
					return nil, fmt.Errorf("sops backend %q: %w", c.Name, err)
				}
			}
			b := backend.NewProfiledSopsBackend(
				c.Name,
				c.Profile,
				src,
				sopsDecrypt,
			)
			names, err := src.List(ctx)
			if err != nil {
				return nil, fmt.Errorf(
					"sops backend %q: list secrets: %w",
					c.Name,
					err,
				)
			}
			if len(names) == 0 {
				if c.Path != "" {
					return nil, fmt.Errorf(
						"sops backend %q: no *%s secrets found in %q",
						c.Name,
						dirSecretExt,
						c.Path,
					)
				}
				return nil, fmt.Errorf(
					"sops backend %q: no secrets found with prefix %q",
					c.Name,
					c.SecretPrefix,
				)
			}
			for _, n := range names {
				b.Register(
					n,
					"",
				) // key type derived from the decrypted envelope
			}
			if err := b.Load(ctx); err != nil {
				return nil, fmt.Errorf("sops backend %q: %w", c.Name, err)
			}
			backends = append(backends, b)
		case "vault":
			b, err := buildVaultBackend(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("vault backend %q: %w", c.Name, err)
			}
			backends = append(backends, b)
		case "pkcs11":
			b, err := buildPKCS11Backend(c)
			if err != nil {
				return nil, fmt.Errorf("pkcs11 backend %q: %w", c.Name, err)
			}
			backends = append(backends, b)
		case "nitro", "confidential-space":
			build := buildNitroBackend
			if c.Type == "confidential-space" {
				build = buildConfidentialSpaceBackend
			}
			b, err := build(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("%s backend %q: %w", c.Type, c.Name, err)
			}
			backends = append(backends, b)
		case "armory":
			b, err := buildArmoryBackend(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("armory backend %q: %w", c.Name, err)
			}
			backends = append(backends, b)
		default:
			return nil, fmt.Errorf("unknown backend type %q", c.Type)
		}
	}
	return backends, nil
}

// CallerGrant is one authenticated caller's cold-key and opcert authority.
// OpCerts maps a cold-key hash to the exact KES verification keys it may
// certify.
type CallerGrant struct {
	Keys    []backend.KeyHash
	OpCerts map[backend.KeyHash][][32]byte
	// KESAgents lists, per cold key, the KES agents trusted to stage KES keys
	// for it.
	KESAgents map[backend.KeyHash][]KESAgentPin
}

// KESAgentPin trusts the KES agent whose attestation key has this SPKI
// SHA-256, optionally only for one agent profile.
type KESAgentPin struct {
	SPKISHA256 [sha256.Size]byte
	Profile    string
}

// BuildCallerACL parses the configured caller list into caller grants.
// Returns nil when no callers are configured (unrestricted for operations
// other than opcert issuance).
func BuildCallerACL(
	callers []config.SignerCallerConfig,
) (map[string]CallerGrant, error) {
	if len(callers) == 0 {
		return nil, nil
	}
	out := make(map[string]CallerGrant, len(callers))
	for _, c := range callers {
		if c.Subject == "" {
			return nil, errors.New("signer.callers entry missing subject")
		}
		if _, dup := out[c.Subject]; dup {
			return nil, fmt.Errorf(
				"duplicate signer.callers subject %q",
				c.Subject,
			)
		}
		hashes := make([]backend.KeyHash, 0, len(c.Keys))
		keySet := make(map[backend.KeyHash]struct{}, len(c.Keys))
		for _, k := range c.Keys {
			h, err := backend.ParseKeyHash(k)
			if err != nil {
				return nil, fmt.Errorf(
					"caller %q key %q: %w",
					c.Subject,
					k,
					err,
				)
			}
			hashes = append(hashes, h)
			keySet[h] = struct{}{}
		}
		opcerts := make(map[backend.KeyHash][][32]byte, len(c.OpCerts))
		agents := make(map[backend.KeyHash][]KESAgentPin)
		for _, opcert := range c.OpCerts {
			h, err := backend.ParseKeyHash(opcert.Key)
			if err != nil {
				return nil, fmt.Errorf(
					"caller %q opcert key %q: %w",
					c.Subject,
					opcert.Key,
					err,
				)
			}
			if _, ok := keySet[h]; !ok {
				return nil, fmt.Errorf(
					"caller %q opcert key %q is not listed in keys",
					c.Subject,
					opcert.Key,
				)
			}
			if _, dup := opcerts[h]; dup {
				return nil, fmt.Errorf(
					"caller %q has duplicate opcert key %q",
					c.Subject,
					opcert.Key,
				)
			}
			if len(opcert.KESVKeys) == 0 && len(opcert.KESAgents) == 0 {
				return nil, fmt.Errorf(
					"caller %q opcert key %q has neither kes_vkeys nor kes_agents",
					c.Subject,
					opcert.Key,
				)
			}
			pins, err := buildKESAgentPins(c.Subject, opcert)
			if err != nil {
				return nil, err
			}
			if len(pins) > 0 {
				agents[h] = pins
			}
			vkeys := make([][32]byte, 0, len(opcert.KESVKeys))
			seen := make(map[[32]byte]struct{}, len(opcert.KESVKeys))
			for _, encoded := range opcert.KESVKeys {
				raw, err := hex.DecodeString(encoded)
				if err != nil || len(raw) != 32 {
					return nil, fmt.Errorf(
						"caller %q opcert key %q has invalid KES verification key %q",
						c.Subject,
						opcert.Key,
						encoded,
					)
				}
				var vkey [32]byte
				copy(vkey[:], raw)
				if _, dup := seen[vkey]; dup {
					return nil, fmt.Errorf(
						"caller %q opcert key %q has duplicate KES verification key %q",
						c.Subject,
						opcert.Key,
						encoded,
					)
				}
				seen[vkey] = struct{}{}
				vkeys = append(vkeys, vkey)
			}
			opcerts[h] = vkeys
		}
		out[c.Subject] = CallerGrant{
			Keys:      hashes,
			OpCerts:   opcerts,
			KESAgents: agents,
		}
	}
	return out, nil
}

// buildKESAgentPins parses an opcert grant's kes_agents. A pin must be 64 hex
// characters and each agent may be listed once per cold key.
func buildKESAgentPins(
	subject string,
	opcert config.SignerCallerOpCertConfig,
) ([]KESAgentPin, error) {
	pins := make([]KESAgentPin, 0, len(opcert.KESAgents))
	seen := make(map[[sha256.Size]byte]struct{}, len(opcert.KESAgents))
	for _, a := range opcert.KESAgents {
		raw, err := hex.DecodeString(a.SPKISHA256)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf(
				"caller %q opcert key %q has invalid kes_agents spki_sha256 %q: want %d hex characters",
				subject,
				opcert.Key,
				a.SPKISHA256,
				2*sha256.Size,
			)
		}
		var pin KESAgentPin
		copy(pin.SPKISHA256[:], raw)
		pin.Profile = a.Profile
		if _, dup := seen[pin.SPKISHA256]; dup {
			return nil, fmt.Errorf(
				"caller %q opcert key %q has duplicate kes_agents spki_sha256 %q",
				subject,
				opcert.Key,
				a.SPKISHA256,
			)
		}
		seen[pin.SPKISHA256] = struct{}{}
		pins = append(pins, pin)
	}
	return pins, nil
}

// BuildAuthorizedKeys parses the configured authorized-keys request-signing
// registrations into caller -> verifier. Returns nil when none are configured.
// Each entry must have a non-empty caller (unique), an algorithm of "ed25519"
// (default when empty) or "mldsa65", and exactly one hex public key of the
// size that algorithm requires. Any invalid entry is an error.
func BuildAuthorizedKeys(
	keys []config.SignerAuthorizedKeyConfig,
) (map[string]signkey.Verifier, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	out := make(map[string]signkey.Verifier, len(keys))
	for _, k := range keys {
		if k.Caller == "" {
			return nil, errors.New(
				"signer.authorized_keys entry missing caller",
			)
		}
		if _, dup := out[k.Caller]; dup {
			return nil, fmt.Errorf(
				"duplicate signer.authorized_keys caller %q",
				k.Caller,
			)
		}
		v, err := buildAuthorizedKey(k)
		if err != nil {
			return nil, err
		}
		out[k.Caller] = v
	}
	return out, nil
}

func buildAuthorizedKey(
	k config.SignerAuthorizedKeyConfig,
) (signkey.Verifier, error) {
	algorithm := k.Algorithm
	if algorithm == "" {
		algorithm = signkey.AlgorithmEd25519
	}
	hexKey, field := k.PublicKeyHex, "public_key_hex"
	switch algorithm {
	case signkey.AlgorithmEd25519:
		if k.PublicKeyHex != "" && k.Ed25519PubkeyHex != "" {
			return nil, fmt.Errorf(
				"authorized key %q: set only one of public_key_hex and ed25519_pubkey_hex",
				k.Caller,
			)
		}
		if k.Ed25519PubkeyHex != "" {
			hexKey, field = k.Ed25519PubkeyHex, "ed25519_pubkey_hex"
		}
	case signkey.AlgorithmMLDSA65:
		if k.Ed25519PubkeyHex != "" {
			return nil, fmt.Errorf(
				"authorized key %q: ed25519_pubkey_hex is not valid with algorithm %q; use public_key_hex",
				k.Caller,
				algorithm,
			)
		}
	default:
		return nil, fmt.Errorf(
			"authorized key %q: unknown algorithm %q (supported: %s, %s)",
			k.Caller,
			k.Algorithm,
			signkey.AlgorithmEd25519,
			signkey.AlgorithmMLDSA65,
		)
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf(
			"authorized key %q: invalid %s: %w",
			k.Caller,
			field,
			err,
		)
	}
	var v signkey.Verifier
	if algorithm == signkey.AlgorithmMLDSA65 {
		v, err = signkey.NewMLDSA65(raw)
	} else {
		v, err = signkey.NewEd25519(raw)
	}
	if err != nil {
		return nil, fmt.Errorf(
			"authorized key %q: %s: %w",
			k.Caller,
			field,
			err,
		)
	}
	return v, nil
}

// BuildCallerPolicies maps the configured caller_policies (caller -> key hash
// hex -> raw tx-override map) into typed per-caller overrides for the policy
// engine. Returns nil when none are configured. Each override is validated by a
// JSON round-trip (unknown keys rejected) so a typo fails at boot.
func BuildCallerPolicies(
	cfg map[string]map[string]map[string]any,
) (map[string]map[backend.KeyHash]*policy.CallerTxOverride, error) {
	if len(cfg) == 0 {
		return nil, nil
	}
	out := make(
		map[string]map[backend.KeyHash]*policy.CallerTxOverride,
		len(cfg),
	)
	for caller, byKey := range cfg {
		if caller == "" {
			return nil, errors.New(
				"signer.caller_policies entry has empty caller subject",
			)
		}
		if len(byKey) == 0 {
			continue
		}
		m := make(map[backend.KeyHash]*policy.CallerTxOverride, len(byKey))
		for hashHex, raw := range byKey {
			h, err := backend.ParseKeyHash(hashHex)
			if err != nil {
				return nil, fmt.Errorf(
					"caller %q key %q: %w",
					caller,
					hashHex,
					err,
				)
			}
			var ov policy.CallerTxOverride
			if err := remap(raw, &ov); err != nil {
				return nil, fmt.Errorf(
					"caller %q key %q override: %w",
					caller,
					hashHex,
					err,
				)
			}
			m[h] = &ov
		}
		out[caller] = m
	}
	return out, nil
}

// BuildPolicyHook constructs the optional external policy hook from config.
// Returns nil, nil when signer.policy_hook_url is unset (hook disabled).
func BuildPolicyHook(cfg config.SignerConfig) (PolicyHook, error) {
	if cfg.PolicyHookURL == "" {
		return nil, nil
	}
	// Bound the configured timeout before the signed conversion so a large
	// value cannot overflow time.Duration (~292 years is far beyond any sane
	// hook timeout).
	timeoutMs := cfg.PolicyHookTimeoutMs
	const maxTimeoutMs = uint(24 * 60 * 60 * 1000) // 1 day
	if timeoutMs > maxTimeoutMs {
		timeoutMs = maxTimeoutMs
	}
	return NewHTTPPolicyHook(
		cfg.PolicyHookURL,
		time.Duration(timeoutMs)*time.Millisecond,
	)
}

// BuildWatermark constructs the configured watermark store and mode. The
// in-memory store is refused in enforce mode because it is not durable.
func BuildWatermark(
	ctx context.Context,
	c config.SignerWatermarkConfig,
) (watermark.Watermark, watermark.Mode, error) {
	mode := watermark.Mode(c.Mode)
	if mode == "" {
		mode = watermark.ModeEnforce
	}
	switch c.Type {
	case "", "mem":
		// In-memory state is lost on restart, which would let a restarted
		// signer sign a divergent payload for an already-signed scope. Test
		// for the modes that do not enforce: New coerces any unrecognised
		// mode to enforce.
		if mode != watermark.ModeWarn && mode != watermark.ModeOff {
			return nil, mode, fmt.Errorf(
				"watermark mode %q enforces and requires durable storage: set signer.watermark.type to \"file\" or \"postgres\", or set mode to \"warn\" or \"off\"",
				mode,
			)
		}
		if mode == watermark.ModeWarn {
			return watermark.NewWarningMemWatermark(), mode, nil
		}
		return watermark.NewMemWatermark(), mode, nil
	case "file":
		if c.Path == "" {
			return nil, mode, fmt.Errorf(
				"watermark type %q requires a non-empty path",
				c.Type,
			)
		}
		wm, err := watermark.NewSqliteWatermark(c.Path)
		return wm, mode, err
	case "postgres":
		dsn, err := watermarkPostgresDSN(c)
		if err != nil {
			return nil, mode, err
		}
		wm, err := watermark.NewPostgresWatermark(ctx, dsn)
		return wm, mode, err
	default:
		return nil, mode, fmt.Errorf("unknown watermark type %q", c.Type)
	}
}

// watermarkPostgresDSN resolves the Postgres connection string for a "postgres"
// watermark config. dsn_env (an environment-variable name) takes precedence so
// credentials stay out of the config file; dsn is a plaintext fallback. Exactly
// one source must yield a non-empty value.
func watermarkPostgresDSN(c config.SignerWatermarkConfig) (string, error) {
	if c.DSNEnv != "" {
		dsn := os.Getenv(c.DSNEnv)
		if dsn == "" {
			return "", fmt.Errorf(
				"watermark dsn_env %q is set but the environment variable is empty",
				c.DSNEnv,
			)
		}
		return dsn, nil
	}
	if c.DSN != "" {
		return c.DSN, nil
	}
	return "", errors.New("watermark type \"postgres\" requires dsn or dsn_env")
}

// CheckBackendWatermark refuses a nitro backend unless the watermark enforces
// on durable storage. The enclave seals its issue counter into host storage,
// but the host can roll that state back and replicas can share one secret, so
// the signer's watermark is what stops a reused issue counter.
func CheckBackendWatermark(
	backends []config.SignerBackendConfig,
	c config.SignerWatermarkConfig,
) error {
	for _, b := range backends {
		if b.Type != "nitro" {
			continue
		}
		// New coerces any mode other than warn or off to enforce
		mode := watermark.Mode(c.Mode)
		enforcing := mode != watermark.ModeWarn && mode != watermark.ModeOff
		durable := c.Type == "file" || c.Type == "postgres"
		if !enforcing || !durable {
			return fmt.Errorf(
				"the nitro backend %q requires signer.watermark.mode \"enforce\" with a durable store (type \"file\" or \"postgres\"): the host holds the enclave's sealed counter state and it can be rolled back",
				b.Name,
			)
		}
		// fail before BuildBackends contacts the enclave, not after
		var err error
		if c.Type == "file" && c.Path == "" {
			err = errors.New(
				"watermark type \"file\" requires a non-empty path",
			)
		} else if c.Type == "file" {
			var fileBacked bool
			fileBacked, err = watermark.SqliteFileBacked(c.Path)
			if err == nil && !fileBacked {
				err = fmt.Errorf(
					"watermark path %q opens an in-memory database",
					c.Path,
				)
			}
		} else if c.Type == "postgres" {
			_, err = watermarkPostgresDSN(c)
		}
		if err != nil {
			return fmt.Errorf(
				"the nitro backend %q requires signer.watermark.mode \"enforce\" with a durable store: %w",
				b.Name,
				err,
			)
		}
	}
	return nil
}
