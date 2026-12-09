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
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/armory/device"
	"github.com/blinklabs-io/bursa/armory/hostkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestHostKeyAlgorithmFlag(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		args   []string
		typ    string
		pubLen int
	}{
		"default":   {nil, hostkey.Type, ed25519.PublicKeySize},
		"ed25519":   {[]string{"-algorithm", "ed25519"}, hostkey.Type, ed25519.PublicKeySize},
		"ML-DSA-65": {[]string{"-algorithm", "mldsa65"}, hostkey.TypeMLDSA65, mldsa65.PublicKeySize},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			file := filepath.Join(t.TempDir(), "host.skey")

			var out bytes.Buffer

			args := append([]string{"host-key", "-out", file}, tc.args...)
			if err := run(args, &out); err != nil {
				t.Fatal(err)
			}

			if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("host key file mode %v %v", fi, err)
			}

			var env struct {
				Type string `json:"type"`
			}

			data, err := os.ReadFile(file)
			if err != nil || json.Unmarshal(data, &env) != nil || env.Type != tc.typ {
				t.Fatalf("envelope %q, want type %s: %v", data, tc.typ, err)
			}

			key, err := readHostKey(file)
			if err != nil {
				t.Fatal(err)
			}

			pub, err := device.HostPublicKey(key)
			if err != nil {
				t.Fatal(err)
			}

			var req device.HostKeyRequest

			if err := json.Unmarshal(out.Bytes(), &req); err != nil ||
				len(req.PublicKey) != tc.pubLen ||
				!bytes.Equal(req.PublicKey, pub) {
				t.Fatalf("printed %d-byte key, not the host-key request for the key: %v", len(req.PublicKey), err)
			}
		})
	}
}

func TestHostKeyUnknownAlgorithmRefused(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "host.skey")

	var out bytes.Buffer

	err := run([]string{"host-key", "-out", file, "-algorithm", "rsa"}, &out)
	if err == nil || !strings.Contains(err.Error(), "unknown -algorithm") {
		t.Fatalf("unknown algorithm: %v", err)
	}

	if _, statErr := os.Stat(file); statErr == nil || out.Len() != 0 {
		t.Fatal("a refused algorithm wrote a key file or a request")
	}
}

// TestMLDSA65HostKeyProvisionsPinsAndAuthorizes drives the whole path against
// a real device service: the first ML-DSA-65 key registers unsigned, then it
// signs a further admin request, a signing request and a signing log read.
func TestMLDSA65HostKeyProvisionsPinsAndAuthorizes(t *testing.T) {
	t.Parallel()

	srv := adminServer(t)
	dir := t.TempDir()
	pqFile := filepath.Join(dir, "pq.skey")
	edFile := filepath.Join(dir, "ed.skey")

	var pqReq, edReq bytes.Buffer

	if err := run([]string{"host-key", "-algorithm", "mldsa65", "-out", pqFile}, &pqReq); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{"host-key", "-out", edFile}, &edReq); err != nil {
		t.Fatal(err)
	}

	if out, err := adminRun(srv, pqReq.String(), "provision", "host-key"); err != nil {
		t.Fatalf("first ML-DSA-65 host key: %v %s", err, out)
	}

	if out, err := adminRun(srv, "", "provision", "identity"); err == nil {
		t.Fatalf("unsigned provisioning accepted: %s", out)
	}

	// an Ed25519 key is added under the ML-DSA-65 key's authority
	var keys device.HostKeyResponse

	out, err := adminRun(srv, edReq.String(), "-host-key", pqFile, "provision", "host-key")
	if err != nil {
		t.Fatalf("ML-DSA-65 signed admin request: %v %s", err, out)
	}

	if err = json.Unmarshal([]byte(out), &keys); err != nil || len(keys.HostKeys) != 2 {
		t.Fatalf("host keys after the signed registration: %q %v", out, err)
	}

	out, err = adminRun(srv, "", "-host-key", pqFile, "provision", "identity")
	if err != nil {
		t.Fatalf("ML-DSA-65 signed identity: %v", err)
	}

	var id device.IdentityResponse
	if err = json.Unmarshal([]byte(out), &id); err != nil {
		t.Fatal(err)
	}

	idHex := hex.EncodeToString(id.PublicKey)
	wipe := `{"identity_public_key":"` + idHex + `"}`

	if out, err = adminRun(srv, wipe, "wipe", "signlog"); err == nil {
		t.Fatalf("unsigned wipe accepted: %s", out)
	}

	if out, err = adminRun(srv, wipe, "-host-key", pqFile, "wipe", "signlog"); err != nil {
		t.Fatalf("ML-DSA-65 signed wipe: %v %s", err, out)
	}

	// the Ed25519 key pinned beside it still authorizes
	if out, err = adminRun(srv, wipe, "-host-key", edFile, "wipe", "signlog"); err != nil {
		t.Fatalf("Ed25519 signed wipe: %v %s", err, out)
	}
}

func TestMLDSA65HostKeyAuthenticatesSigning(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	dir := t.TempDir()
	hostFile := filepath.Join(dir, "host.skey")

	var out bytes.Buffer

	if err := run([]string{"host-key", "-algorithm", "mldsa65", "-out", hostFile}, &out); err != nil {
		t.Fatal(err)
	}

	var keys device.HostKeyResponse

	devicePost(t, r.srv, "/provision/host-key", json.RawMessage(out.Bytes()), &keys)

	if len(keys.HostKeys) != 1 || len(keys.HostKeys[0]) != mldsa65.PublicKeySize {
		t.Fatalf("host keys after registering the printed request: %d", len(keys.HostKeys))
	}

	kesFile := filepath.Join(dir, "kes.vkey")
	if err := os.WriteFile(kesFile, marshalEnvelope("KesVerificationKey_ed25519_kes_2^6", "", vkeyCBOR(bytes.Repeat([]byte{0x5a}, 32))), 0o600); err != nil {
		t.Fatal(err)
	}

	opcert := func(extra ...string) error {
		args := append([]string{
			"-signer", r.srv.URL, "-source", "", "-identity", hex.EncodeToString(r.identity), "-profile", profile,
		}, extra...)

		return run(
			append(args, "opcert", "-kes-vkey", kesFile, "-kes-period", "7", "-chain-counter", "3", "-out", filepath.Join(dir, "node.cert")),
			&bytes.Buffer{},
		)
	}

	if err := opcert(); err == nil ||
		!strings.Contains(err.Error(), "device refused") {
		t.Fatalf("unauthenticated opcert: err = %v, want a refusal", err)
	}

	if err := opcert("-host-key", hostFile); err != nil {
		t.Fatalf("ML-DSA-65 authenticated opcert: %v", err)
	}
}

func TestSignLogMLDSA65HostKeyAuth(t *testing.T) {
	t.Parallel()

	r := newLogRig(t, 8)
	r.witnessN(t, 1)

	hostFile := filepath.Join(t.TempDir(), "host.skey")

	var out bytes.Buffer
	if err := run([]string{"host-key", "-algorithm", "mldsa65", "-out", hostFile}, &out); err != nil {
		t.Fatal(err)
	}

	var keys device.HostKeyResponse

	devicePost(t, r.srv, "/provision/host-key", json.RawMessage(out.Bytes()), &keys)

	if err := run(r.args("signlog"), &bytes.Buffer{}); err == nil {
		t.Fatal("log served to an unauthenticated host once a host key is registered")
	}

	out.Reset()

	if err := run(r.args("-host-key", hostFile, "signlog"), &out); err != nil ||
		!strings.Contains(out.String(), "ok: 1 entries") {
		t.Fatalf("authenticated: %v\n%s", err, out.String())
	}
}

// TestMultiImageMLDSA65Inventory: the inventory request of a multi image is
// refused unsigned and answered once signed by the scope's ML-DSA-65 key.
func TestMultiImageMLDSA65Inventory(t *testing.T) {
	t.Parallel()

	srv := multiServer(t)
	dir := t.TempDir()

	// the device's first key is of a mainnet scope and registers unsigned;
	// the testnet key is added under its authority
	for i, sc := range []string{"cardano-mainnet", "testnet"} {
		var req bytes.Buffer

		file := filepath.Join(dir, sc+".key")
		if err := run([]string{"host-key", "-algorithm", "mldsa65", "-scope", sc, "-out", file}, &req); err != nil {
			t.Fatal(err)
		}

		args := []string{"provision", "host-key"}
		if i > 0 {
			args = append([]string{"-host-key-dir", dir, "-scope", "cardano-mainnet"}, args...)
		}

		if out, err := adminRun(srv, req.String(), args...); err != nil {
			t.Fatalf("%s key: %v %s", sc, err, out)
		}
	}

	out, err := adminRun(srv, "{}", "-host-key-dir", dir, "-scope", "cardano-mainnet", "provision", "identity")
	if err != nil {
		t.Fatal(err)
	}

	var ident device.IdentityResponse
	if err = json.Unmarshal([]byte(out), &ident); err != nil {
		t.Fatal(err)
	}

	identity := hex.EncodeToString(ident.PublicKey)
	cold := `{"cold_key_id":551878673,"signing_key":"5820` + hex.EncodeToString(bytes.Repeat([]byte{0x61}, 32)) + `"}`
	profileReq := `{"name":"otg@preview","network_id":0,"slot":0,"cold_key_id":551878673,"chain_counter":3}`

	for _, step := range []struct{ body, route string }{{cold, "cold"}, {profileReq, "profile"}} {
		args := []string{"-identity", identity, "-host-key-dir", dir, "-scope", "testnet", "provision", step.route}
		if _, err = adminRun(srv, step.body, args...); err != nil {
			t.Fatalf("%s: %v", step.route, err)
		}
	}

	args := func(extra ...string) []string {
		return append([]string{
			"-signer", srv.URL, "-source", "", "-identity", identity, "-profile", "otg@preview",
		}, append(extra, "keys", "-out-dir", t.TempDir())...)
	}

	if err = run(args(), &bytes.Buffer{}); err == nil {
		t.Fatal("inventory answered without a host key on a multi image")
	}

	if err = run(args("-host-key-dir", dir), &bytes.Buffer{}); err != nil {
		t.Fatalf("inventory signed by the ML-DSA-65 key: %v", err)
	}
}
