// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//

package device

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/armory/profile"
	"golang.org/x/crypto/chacha20poly1305"
)

type adminChannelFixture struct {
	s           *Service
	route       string
	req         IdentityProofRequest
	proof       IdentityProofResponse
	hostPrivate *ecdh.PrivateKey
	identity    ed25519.PublicKey
	identityKey ed25519.PrivateKey
}

func newAdminChannelFixture(t *testing.T) adminChannelFixture {
	t.Helper()

	s, chip := newTestService(t)
	code, body := post(t, s, RouteProvisionIdentity, IdentityRequest{})
	if code != http.StatusOK {
		t.Fatalf("provision identity: %d %s", code, body)
	}
	req := testIdentityProofRequest(t, s)
	code, body = post(t, s, RouteIdentityProof, req)
	if code != http.StatusOK {
		t.Fatalf("identity proof: %d %s", code, body)
	}
	var proof IdentityProofResponse
	if err := json.Unmarshal(body, &proof); err != nil {
		t.Fatal(err)
	}
	hostPrivate, err := ecdh.X25519().NewPrivateKey(
		bytes.Repeat([]byte{0x91}, x25519KeySize),
	)
	if err != nil {
		t.Fatal(err)
	}

	return adminChannelFixture{
		s:           s,
		route:       req.Route,
		req:         req,
		proof:       proof,
		hostPrivate: hostPrivate,
		identity:    proof.PublicKey,
		identityKey: chip.keys[profile.IdentityKeyID],
	}
}

func (f adminChannelFixture) seal(t *testing.T, plain []byte) EncryptedAdminRequest {
	t.Helper()

	ch, err := NewAdminChannel(
		f.route, f.identity, f.req, f.proof, f.hostPrivate,
	)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ch.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}

	return sealed
}

func TestAdminChannelHybridRoundTrip(t *testing.T) {
	t.Parallel()

	f := newAdminChannelFixture(t)
	if got := len(f.proof.KEMPublicKey); got != mlkem.EncapsulationKeySize768 {
		t.Fatalf("proof ML-KEM key is %d bytes, want %d",
			got, mlkem.EncapsulationKeySize768)
	}

	plain := []byte(`{"cold_key_id":1,"signing_key":"seed"}`)
	sealed := f.seal(t, plain)
	if got := len(sealed.KEMCiphertext); got != mlkem.CiphertextSize768 {
		t.Fatalf("request KEM ciphertext is %d bytes, want %d",
			got, mlkem.CiphertextSize768)
	}

	got, err := f.s.openAdminRequest(f.route, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("opened %q, want %q", got, plain)
	}
}

func TestAdminChannelRejectsTamperedKEMCiphertext(t *testing.T) {
	t.Parallel()

	f := newAdminChannelFixture(t)
	sealed := f.seal(t, []byte(`{"cold_key_id":1}`))

	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	_, foreign := other.EncapsulationKey().Encapsulate()

	flipped := bytes.Clone(sealed.KEMCiphertext)
	flipped[len(flipped)/2] ^= 1

	for name, ct := range map[string][]byte{
		"bit flip":           flipped,
		"encapsulated other": foreign,
	} {
		bad := sealed
		bad.KEMCiphertext = ct
		if _, err := f.s.openAdminRequest(f.route, bad); err == nil ||
			!strings.Contains(err.Error(), "invalid encrypted admin request") {
			t.Fatalf("%s: err = %v, want invalid encrypted admin request",
				name, err)
		}
	}

	// The failures above did not consume the challenge: the untouched request
	// still opens, so the rejections came from the KEM ciphertext alone.
	if _, err := f.s.openAdminRequest(f.route, sealed); err != nil {
		t.Fatalf("untouched request: %v", err)
	}
}

func TestAdminChannelRejectsMissingKEMFields(t *testing.T) {
	t.Parallel()

	f := newAdminChannelFixture(t)
	sealed := f.seal(t, []byte(`{"cold_key_id":1}`))

	for name, ct := range map[string][]byte{
		"nil":   nil,
		"empty": {},
		"short": sealed.KEMCiphertext[:mlkem.CiphertextSize768-1],
	} {
		bad := sealed
		bad.KEMCiphertext = ct
		if _, err := f.s.openAdminRequest(f.route, bad); err == nil ||
			!strings.Contains(err.Error(), "invalid encrypted admin request") {
			t.Fatalf("device, %s KEM ciphertext: err = %v", name, err)
		}
	}

	// A proof without the ML-KEM key, correctly signed by the pinned identity
	// over the binding that omits it, is still refused by the host.
	proof := f.proof
	proof.KEMPublicKey = nil
	proof.Attestation = ed25519.Sign(
		f.identityKey,
		IdentityBinding(f.req, proof.PublicKey, proof.EncryptionPublicKey, nil),
	)
	if _, err := NewAdminChannel(
		f.route, f.identity, f.req, proof, f.hostPrivate,
	); err == nil || !strings.Contains(err.Error(), "ML-KEM") {
		t.Fatalf("host, missing ML-KEM key: err = %v, want ML-KEM refusal", err)
	}
}

func TestIdentityProofSignatureCoversKEMPublicKey(t *testing.T) {
	t.Parallel()

	f := newAdminChannelFixture(t)
	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	substituted := f.proof
	substituted.KEMPublicKey = other.EncapsulationKey().Bytes()
	if _, err := NewAdminChannel(
		f.route, f.identity, f.req, substituted, f.hostPrivate,
	); err == nil ||
		!strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("substituted ML-KEM key: err = %v, want signature refusal", err)
	}

	if bytes.Equal(
		IdentityBinding(f.req, f.proof.PublicKey, f.proof.EncryptionPublicKey,
			f.proof.KEMPublicKey),
		IdentityBinding(f.req, f.proof.PublicKey, f.proof.EncryptionPublicKey,
			substituted.KEMPublicKey),
	) {
		t.Fatal("identity binding does not depend on the ML-KEM key")
	}
}

// TestAdminChannelKeyNeedsBothSharedSecrets forges a request as an adversary
// who has broken one of the two exchanges and holds the whole public
// transcript. The device must reject both forgeries and accept the request
// sealed under both secrets.
func TestAdminChannelKeyNeedsBothSharedSecrets(t *testing.T) {
	t.Parallel()

	f := newAdminChannelFixture(t)
	sealed := f.seal(t, []byte(`{"cold_key_id":1}`))

	devicePublic, err := ecdh.X25519().NewPublicKey(f.proof.EncryptionPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	x25519Shared, err := f.hostPrivate.ECDH(devicePublic)
	if err != nil {
		t.Fatal(err)
	}
	kemPrivate, err := deriveAdminKEM(
		f.s.challengeKey, f.route, f.req.Challenge, f.req.HostPublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	kemShared, err := kemPrivate.Decapsulate(sealed.KEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	binding := IdentityBinding(
		f.req,
		f.proof.PublicKey,
		f.proof.EncryptionPublicKey,
		f.proof.KEMPublicKey,
	)
	plain := []byte(`{"cold_key_id":2}`)
	forge := func(shared, kem []byte) EncryptedAdminRequest {
		t.Helper()
		key, err := deriveAdminChannelKey(
			shared, kem, sealed.KEMCiphertext, binding,
		)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			t.Fatal(err)
		}
		forged := sealed
		forged.Ciphertext = aead.Seal(nil, sealed.Nonce, plain, binding)
		return forged
	}

	for name, req := range map[string]EncryptedAdminRequest{
		"X25519 secret only": forge(x25519Shared, nil),
		"ML-KEM secret only": forge(nil, kemShared),
	} {
		if _, err := f.s.openAdminRequest(f.route, req); err == nil ||
			!strings.Contains(err.Error(), "invalid encrypted admin request") {
			t.Fatalf("%s: err = %v, want invalid encrypted admin request",
				name, err)
		}
	}

	// Control: the same forgery under both secrets opens, so the rejections
	// above came from the missing secret.
	got, err := f.s.openAdminRequest(f.route, forge(x25519Shared, kemShared))
	if err != nil {
		t.Fatalf("both secrets: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("opened %q, want %q", got, plain)
	}
}
