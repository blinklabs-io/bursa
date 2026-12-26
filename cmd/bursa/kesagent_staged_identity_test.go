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
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/kesagent"
	"github.com/blinklabs-io/bursa/internal/tlsreload"
	"github.com/blinklabs-io/bursa/kesagent/wire"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func writeSeedFile(t *testing.T, contents string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "attest.key")
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func signKC(path string) config.KESAgentConfig {
	return config.KESAgentConfig{
		Mode:                        kesagent.ModeSign,
		StagedKeyAttestationKeyFile: path,
	}
}

func TestLoadStagedKeyIdentity(t *testing.T) {
	t.Parallel()
	seed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	seedHex := hex.EncodeToString(seed)
	wantPub, _ := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))

	t.Run("unset", func(t *testing.T) {
		t.Parallel()
		id, err := loadStagedKeyIdentity(config.KESAgentConfig{Mode: kesagent.ModeSign})
		if id != nil || err != nil {
			t.Fatalf("got key=%t, err=%v; want no key and no error", id != nil, err)
		}
	})
	t.Run("valid seed attests under its public key", func(t *testing.T) {
		t.Parallel()
		id, err := loadStagedKeyIdentity(signKC(writeSeedFile(t, seedHex+"\n", 0o600)))
		if err != nil {
			t.Fatal(err)
		}
		if !wantPub.Equal(id.Public()) {
			t.Fatal("identity public key differs from the seed's key")
		}
		att, err := wire.SignStagedKey(
			id, "p", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 28),
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := att.Verify(); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		t.Parallel()
		cases := map[string]config.KESAgentConfig{
			"serve-key mode": {
				Mode:                        kesagent.ModeServeKey,
				StagedKeyAttestationKeyFile: writeSeedFile(t, seedHex, 0o600),
			},
			"short seed": signKC(writeSeedFile(t, seedHex[:62], 0o600)),
			"non-hex":    signKC(writeSeedFile(t, strings.Repeat("zz", 32), 0o600)),
			"empty":      signKC(writeSeedFile(t, "", 0o600)),
			"missing": {
				Mode:                        kesagent.ModeSign,
				StagedKeyAttestationKeyFile: filepath.Join(t.TempDir(), "none"),
			},
		}
		if runtime.GOOS != "windows" {
			// Chmod after the write: os.WriteFile's mode is masked by the
			// umask, which could leave the file owner-only.
			path := writeSeedFile(t, seedHex, 0o600)
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
			cases["group-readable key file"] = signKC(path)
		}
		for name, kc := range cases {
			if id, err := loadStagedKeyIdentity(kc); err == nil || id != nil {
				t.Errorf("%s: got key=%t, err=%v; want an error", name, id != nil, err)
			}
		}
	})
}

func TestStagedKeyAttestationIdentityPrecedence(t *testing.T) {
	t.Parallel()
	_, mldsaKey, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeConfidentialSpaceTLSFixture(t)
	attestedTLS, err := tlsreload.New(tlsreload.Config{
		CertFile: certFile,
		KeyFile:  keyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsKey := attestedTLS.Keypair().Signer
	cases := map[string]struct {
		configured crypto.Signer
		tls        *tlsreload.Reloader
		want       crypto.Signer
	}{
		"ML-DSA-65 key and TLS listener": {mldsaKey, attestedTLS, mldsaKey},
		"ML-DSA-65 key only":             {mldsaKey, nil, mldsaKey},
		"TLS listener only":              {nil, attestedTLS, tlsKey},
		"neither":                        {nil, nil, nil},
	}
	for name, c := range cases {
		source := stagedKeyAttestationSource(c.configured, c.tls)
		var got crypto.Signer
		if source != nil {
			got = source()
		}
		if got != c.want {
			t.Errorf("%s: wrong attestation identity", name)
		}
	}
}

func TestLoadStagedKeyIdentityRequired(t *testing.T) {
	t.Parallel()
	seedHex := strings.Repeat("ab", mldsa65.SeedSize)

	t.Run("sign mode without a key file is refused", func(t *testing.T) {
		t.Parallel()
		id, err := loadStagedKeyIdentity(config.KESAgentConfig{
			Mode:                           kesagent.ModeSign,
			RequireStagedKeyAttestationKey: true,
		})
		if err == nil || id != nil {
			t.Fatalf("got key=%t, err=%v; want an error and no key", id != nil, err)
		}
		if !strings.Contains(err.Error(), "staged_key_attestation_key_file") {
			t.Fatalf("error does not name the missing key file: %v", err)
		}
	})
	t.Run("serve-key mode is refused", func(t *testing.T) {
		t.Parallel()
		if _, err := loadStagedKeyIdentity(config.KESAgentConfig{
			Mode:                           kesagent.ModeServeKey,
			RequireStagedKeyAttestationKey: true,
		}); err == nil {
			t.Fatal("want an error")
		}
	})
	t.Run("sign mode with a key file loads it", func(t *testing.T) {
		t.Parallel()
		kc := signKC(writeSeedFile(t, seedHex, 0o600))
		kc.RequireStagedKeyAttestationKey = true
		id, err := loadStagedKeyIdentity(kc)
		if err != nil || id == nil {
			t.Fatalf("got key=%t, err=%v; want a key", id != nil, err)
		}
	})
}
