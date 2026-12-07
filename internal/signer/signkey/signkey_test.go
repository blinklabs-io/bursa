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

package signkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestMLDSA65RoundTrip(t *testing.T) {
	t.Parallel()
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewMLDSA65(pk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if v.SignatureSize() != 3309 {
		t.Fatalf("signature size = %d, want 3309", v.SignatureSize())
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte("m"), nil, false, sig); err != nil {
		t.Fatal(err)
	}
	if !v.Verify([]byte("m"), sig) {
		t.Fatal("valid signature rejected")
	}
	if v.Verify([]byte("x"), sig) {
		t.Fatal("signature of another message accepted")
	}
	if _, err := NewMLDSA65(pk.Bytes()[1:]); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestEd25519KeyLength(t *testing.T) {
	t.Parallel()
	if _, err := NewEd25519(make([]byte, 5)); err == nil {
		t.Fatal("short key accepted")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify([]byte("m"), ed25519.Sign(priv, []byte("m"))) {
		t.Fatal("valid signature rejected")
	}
}
