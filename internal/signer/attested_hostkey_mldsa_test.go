// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestReadArmoryHostKeyAlgorithms(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{0x61}, 32)
	cbor := "5820" + hex.EncodeToString(seed)

	key, err := ReadArmoryHostKey(
		writeHostKeyFile(t, "ArmoryHostSigningKey_ed25519", cbor, 0o600),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := key.(ed25519.PrivateKey); !ok || !got.Equal(ed25519.NewKeyFromSeed(seed)) {
		t.Fatalf("Ed25519 envelope read as %T", key)
	}

	key, err = ReadArmoryHostKey(
		writeHostKeyFile(t, "ArmoryHostSigningKey_mldsa65", cbor, 0o600),
	)
	if err != nil {
		t.Fatal(err)
	}
	s := [mldsa65.SeedSize]byte(seed)
	wantPub, _ := mldsa65.NewKeyFromSeed(&s)
	pub, err := signkey.SignerPublicKey(key)
	if err != nil || !bytes.Equal(pub, wantPub.Bytes()) {
		t.Fatalf("ML-DSA-65 envelope read as another key: %v", err)
	}

	for name, path := range map[string]string{
		"ML-DSA-65 readable by others": writeHostKeyFile(t, "ArmoryHostSigningKey_mldsa65", cbor, 0o644),
		"ML-DSA-65 short seed":         writeHostKeyFile(t, "ArmoryHostSigningKey_mldsa65", "581f"+cbor[4:len(cbor)-2], 0o600),
		"unknown algorithm":            writeHostKeyFile(t, "ArmoryHostSigningKey_rsa", cbor, 0o600),
	} {
		if _, err := ReadArmoryHostKey(path); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
