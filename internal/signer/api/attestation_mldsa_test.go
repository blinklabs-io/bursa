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

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/internal/kesagent"
	"github.com/blinklabs-io/bursa/internal/signer"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/kesagent/wire"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// An agent with an ML-DSA-65 identity key, served over its control socket, is
// admitted by the signer through the SPKI pin, and an agent whose key is not
// pinned is not.
func TestAgentMLDSA65StagedKeyAttestationAdmittedBySigner(t *testing.T) {
	t.Parallel()
	coldPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityPub, identity, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	agent, err := kesagent.New(kesagent.Config{
		Mode:              kesagent.ModeServeKey,
		SystemStart:       time.Now().Add(-time.Hour),
		SlotLength:        time.Second,
		SlotsPerKESPeriod: 129600,
		MaxKESEvolutions:  62,
		ColdVKey:          coldPub,
		GuardPath:         filepath.Join(dir, "guard.json"),
		EvolveInterval:    time.Hour,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatalf("kesagent.New: %v", err)
	}
	t.Cleanup(agent.Close)
	agent.SetStagedKeyIdentity(identity)
	sock := filepath.Join(dir, "c.sock")
	ln, err := kesagent.ListenUnix(sock, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = agent.ServeControl(ctx, ln) }()

	reply, err := kesagent.ControlRequest(
		ctx, sock, kesagent.Command{Command: kesagent.CmdGenStagedKey},
	)
	if err != nil || !reply.Ok {
		t.Fatalf("gen-staged-key: %+v, %v", reply, err)
	}
	att := reply.StagedKeyAttestation
	if att == nil {
		t.Fatal("agent with an ML-DSA-65 identity key returned no attestation")
	}
	// The SPKI ends with the BIT STRING holding the raw public key, so this
	// binds the attestation, which the ACL verifies under its SPKI, to the
	// configured identity.
	rawPub, err := identityPub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(att.SPKI, rawPub) {
		t.Fatal("attestation SPKI is not the configured ML-DSA-65 identity")
	}

	coldHash := backend.HashPublicKey(coldPub)
	newACL := func(pin [32]byte) *CallerACL {
		return NewCallerACL(map[string]signer.CallerGrant{
			"alice": {
				Keys: []backend.KeyHash{coldHash},
				KESAgents: map[backend.KeyHash][]signer.KESAgentPin{
					coldHash: {{SPKISHA256: pin, Profile: kesagent.DefaultProfileName}},
				},
			},
		})
	}
	if err := newACL(att.SPKISHA256()).AuthorizeAttestedOpCert(
		"alice", coldHash, reply.KESVKey, att,
	); err != nil {
		t.Fatalf("agent's own ML-DSA-65 attestation refused: %v", err)
	}
	if err := newACL([32]byte{1}).AuthorizeAttestedOpCert(
		"alice", coldHash, reply.KESVKey, att,
	); !errors.Is(err, ErrAttestationAgentUntrusted) {
		t.Fatalf("unpinned agent: err = %v, want ErrAttestationAgentUntrusted", err)
	}
	if err := newACL(att.SPKISHA256()).AuthorizeAttestedOpCert(
		"alice", coldHash, bytes.Repeat([]byte{1}, 32), att,
	); !errors.Is(err, ErrAttestationKESKey) {
		t.Fatalf("err = %v, want ErrAttestationKESKey", err)
	}
}

// With the signer setting on, a classical attestation is refused with its own
// error even from a pinned agent; an ML-DSA-65 one is admitted. With it off
// (the default) the same classical attestation is admitted.
func TestAuthorizeAttestedOpCertRequireMLDSA65(t *testing.T) {
	t.Parallel()
	coldPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coldHash := backend.HashPublicKey(coldPub)
	kesVKey := bytes.Repeat([]byte{7}, 32)
	_, pqIdentity, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, classicalIdentity, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := wire.SignStagedKey(pqIdentity, "p", kesVKey, coldHash[:])
	if err != nil {
		t.Fatal(err)
	}
	classical, err := wire.SignStagedKey(classicalIdentity, "p", kesVKey, coldHash[:])
	if err != nil {
		t.Fatal(err)
	}
	newACL := func(require bool) *CallerACL {
		acl := NewCallerACL(map[string]signer.CallerGrant{
			"alice": {
				Keys: []backend.KeyHash{coldHash},
				KESAgents: map[backend.KeyHash][]signer.KESAgentPin{
					coldHash: {
						{SPKISHA256: pq.SPKISHA256()},
						{SPKISHA256: classical.SPKISHA256()},
					},
				},
			},
		})
		acl.SetRequireMLDSA65Attestation(require)
		return acl
	}
	cases := []struct {
		name    string
		require bool
		att     *wire.StagedKeyAttestation
		want    error
	}{
		{"default admits classical", false, classical, nil},
		{"default admits ML-DSA-65", false, pq, nil},
		{"required refuses classical", true, classical, ErrAttestationNotMLDSA65},
		{"required admits ML-DSA-65", true, pq, nil},
	}
	for _, c := range cases {
		err := newACL(c.require).AuthorizeAttestedOpCert(
			"alice", coldHash, kesVKey, c.att,
		)
		if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}
