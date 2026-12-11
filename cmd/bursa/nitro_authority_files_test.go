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
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// TestReadFixedHexFileOneOfSizes covers the authority key and authorization
// files, which hold an Ed25519 or an ML-DSA-65 value.
func TestReadFixedHexFileOneOfSizes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	read := func(n int, sizes ...int) ([]byte, error) {
		path := filepath.Join(dir, "value.hex")
		raw := bytes.Repeat([]byte{7}, n)
		if err := os.WriteFile(path, []byte(hex.EncodeToString(raw)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return readFixedHexFile(path, "authority public key", sizes...)
	}

	for _, n := range []int{ed25519.PublicKeySize, mldsa65.PublicKeySize} {
		got, err := read(n, ed25519.PublicKeySize, mldsa65.PublicKeySize)
		if err != nil || len(got) != n {
			t.Fatalf("%d-byte key: %d bytes, %v", n, len(got), err)
		}
	}

	for _, n := range []int{0, 31, 33, mldsa65.PublicKeySize - 1, mldsa65.PublicKeySize + 1} {
		_, err := read(n, ed25519.PublicKeySize, mldsa65.PublicKeySize)
		if err == nil || !strings.Contains(err.Error(), "must be 32 or 1952 bytes") {
			t.Fatalf("%d-byte key: %v", n, err)
		}
	}

	if _, err := read(mldsa65.PublicKeySize, ed25519.PublicKeySize); err == nil {
		t.Fatal("an ML-DSA-65 key was accepted where only Ed25519 is")
	}
}
