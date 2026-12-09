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

package hostkey

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/blinklabs-io/bursa/armory/device"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func writeKey(t *testing.T, typ, cborHex string, mode os.FileMode) string {
	t.Helper()

	file := filepath.Join(t.TempDir(), "host.skey")
	body := fmt.Sprintf(
		"{\n    \"type\": %q,\n    \"description\": %q,\n    \"cborHex\": %q\n}\n",
		typ,
		Description,
		cborHex,
	)

	if err := os.WriteFile(file, []byte(body), mode); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}

	return file
}

func TestReadEd25519(t *testing.T) {
	t.Parallel()

	seed := bytes.Repeat([]byte{0x31}, ed25519.SeedSize)
	want := ed25519.NewKeyFromSeed(seed)

	key, err := Read(writeKey(t, Type, fmt.Sprintf("5820%x", seed), 0o600))
	if err != nil {
		t.Fatal(err)
	}

	got, ok := key.(ed25519.PrivateKey)
	if !ok || !got.Equal(want) {
		t.Fatalf("Ed25519 envelope read as %T, not the key of its seed", key)
	}
}

func TestReadMLDSA65(t *testing.T) {
	t.Parallel()

	var seed [mldsa65.SeedSize]byte
	copy(seed[:], bytes.Repeat([]byte{0x32}, len(seed)))
	wantPub, _ := mldsa65.NewKeyFromSeed(&seed)

	key, err := Read(writeKey(t, TypeMLDSA65, fmt.Sprintf("5820%x", seed), 0o600))
	if err != nil {
		t.Fatal(err)
	}

	pub, err := device.HostPublicKey(key)
	if err != nil || !bytes.Equal(pub, wantPub.Bytes()) {
		t.Fatalf("ML-DSA-65 envelope read as the key %x, %v", pub[:8], err)
	}
}

func TestReadRefusals(t *testing.T) {
	t.Parallel()

	seed := fmt.Sprintf("5820%x", bytes.Repeat([]byte{0x33}, 32))

	for name, file := range map[string]string{
		"unknown type":                writeKey(t, "ArmoryHostSigningKey_rsa", seed, 0o600),
		"readable by others":          writeKey(t, TypeMLDSA65, seed, 0o644),
		"short ML-DSA-65 seed":        writeKey(t, TypeMLDSA65, "5820"+seed[4:len(seed)-2], 0o600),
		"ML-DSA-65 private key bytes": writeKey(t, TypeMLDSA65, "5900"+fmt.Sprintf("%x", make([]byte, mldsa65.PrivateKeySize)), 0o600),
	} {
		if _, err := Read(file); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestAuthenticate checks the host fields Authenticate sets verify under the
// key's own algorithm over the request binding, with the key and signature
// sizes of that algorithm.
func TestAuthenticate(t *testing.T) {
	t.Parallel()

	var seed [mldsa65.SeedSize]byte
	pqPub, pq := mldsa65.NewKeyFromSeed(&seed)
	edKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	challenge := bytes.Repeat([]byte{7}, 32)
	base := device.SignRequest{Version: device.Protocol, Purpose: "opcert-next"}

	req, err := Authenticate(base, edKey, challenge)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(req.HostKey, edKey.Public().(ed25519.PublicKey)) ||
		!ed25519.Verify(req.HostKey, device.RequestBinding(req), req.HostSignature) {
		t.Fatal("Ed25519 host fields do not verify over the request binding")
	}

	req, err = Authenticate(base, pq, challenge)
	if err != nil {
		t.Fatal(err)
	}

	if len(req.HostKey) != mldsa65.PublicKeySize ||
		len(req.HostSignature) != mldsa65.SignatureSize ||
		!bytes.Equal(req.HostKey, pqPub.Bytes()) ||
		!mldsa65.Verify(pqPub, device.RequestBinding(req), nil, req.HostSignature) {
		t.Fatal("ML-DSA-65 host fields do not verify over the request binding")
	}

	if !bytes.Equal(req.Challenge, challenge) {
		t.Fatal("challenge not carried")
	}
}
