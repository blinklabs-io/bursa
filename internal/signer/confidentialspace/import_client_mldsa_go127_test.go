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

//go:build go1.27

package confidentialspace

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// crypto/x509 parses and signs ML-DSA certificates from Go 1.27, so a client
// certificate can carry the ML-DSA-65 authority key.
func TestImportClientRefusesMLDSA65AuthorityAsTLSIdentity(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{0x45}, mldsa65.SeedSize)
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{der}, PrivateKey: priv,
	}}}
	s := [mldsa65.SeedSize]byte(seed)
	authority, _ := mldsa65.NewKeyFromSeed(&s)
	if _, err := newImportClient("https://workload.example", authority.Bytes(), cfg); err == nil ||
		!strings.Contains(err.Error(), "must not be the TLS client identity") {
		t.Fatalf("ML-DSA-65 authority key as the client identity: %v", err)
	}
	s[0] ^= 1
	other, _ := mldsa65.NewKeyFromSeed(&s)
	if _, err := newImportClient("https://workload.example", other.Bytes(), cfg); err != nil {
		t.Fatalf("distinct authority refused: %v", err)
	}
}
