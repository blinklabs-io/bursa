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
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/blinklabs-io/bursa/internal/signer/api"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/kesagent/wire"
	"gopkg.in/yaml.v3"
)

// signer.require_mldsa65_staged_key_attestation, read from a config file,
// reaches the boot-time ACL: a classical attestation from a pinned agent is
// refused when it is set and admitted when it is not.
func TestNewSignerCallerACLRequireMLDSA65FromConfig(t *testing.T) {
	t.Parallel()
	coldPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coldHash := backend.HashPublicKey(coldPub)
	kesVKey := bytes.Repeat([]byte{7}, 32)
	_, agentKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	att, err := wire.SignStagedKey(agentKey, "p", kesVKey, coldHash[:])
	if err != nil {
		t.Fatal(err)
	}
	spki := att.SPKISHA256()
	for _, require := range []bool{true, false} {
		doc := fmt.Sprintf(`signer:
  require_mldsa65_staged_key_attestation: %t
  callers:
    - subject: alice
      keys: [%q]
      opcerts:
        - key: %q
          kes_agents:
            - spki_sha256: %q
`, require, hex.EncodeToString(coldHash[:]),
			hex.EncodeToString(coldHash[:]), hex.EncodeToString(spki[:]))
		var cfg config.Config
		if err := yaml.Unmarshal([]byte(doc), &cfg); err != nil {
			t.Fatalf("parse config: %v", err)
		}
		acl, err := newSignerCallerACL(cfg.Signer)
		if err != nil {
			t.Fatalf("newSignerCallerACL: %v", err)
		}
		err = acl.AuthorizeAttestedOpCert("alice", coldHash, kesVKey, att)
		if require && !errors.Is(err, api.ErrAttestationNotMLDSA65) {
			t.Errorf("required: err = %v, want %v", err, api.ErrAttestationNotMLDSA65)
		}
		if !require && err != nil {
			t.Errorf("not required: err = %v, want nil", err)
		}
	}
}
