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
package nitro

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/binary"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/stretchr/testify/require"
)

func testMLDSAKey(t *testing.T, seed byte) *mldsa65.PrivateKey {
	t.Helper()
	s := [mldsa65.SeedSize]byte(bytes.Repeat([]byte{seed}, mldsa65.SeedSize))
	_, k := mldsa65.NewKeyFromSeed(&s)
	return k
}

func authorityPub(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	pub, err := signkey.SignerPublicKey(k)
	require.NoError(t, err)
	return pub
}

func authoritySign(t *testing.T, k crypto.Signer, msg []byte) []byte {
	t.Helper()
	sig, err := signkey.Sign(k, msg)
	require.NoError(t, err)
	return sig
}

// newAuthorityService is newTestService with the given authorities.
func newAuthorityService(
	t *testing.T,
	evidence []byte,
	provision, signer crypto.Signer,
) (*Service, *fakeKMS) {
	t.Helper()
	kms := &fakeKMS{
		dataKey:          bytes.Repeat([]byte{0x5a}, dataKeySize),
		expectedEvidence: evidence,
	}
	service, err := NewService(
		&fakeRecipient{evidence: evidence},
		func(string, Credentials) (KMS, error) { return kms, nil },
		authorityPub(t, provision),
		authorityPub(t, signer),
	)
	require.NoError(t, err)
	return service, kms
}

func provisionWith(
	t *testing.T,
	service *Service,
	authority crypto.Signer,
) (*ProvisionResponse, error) {
	t.Helper()
	request := ProvisionRequest{
		Version: Protocol, Region: "us-east-1", Credentials: testCredentials,
		KMSKeyID: testKMSKey, Role: backend.KeyTypePool,
	}
	request.Authorization = authoritySign(
		t, authority, ProvisionAuthorizationBinding(request),
	)
	return service.Provision(context.Background(), &request)
}

func opCertRequestFor(env Envelope) *backend.AttestedRequest {
	payload := make([]byte, 48)
	copy(payload[:32], bytes.Repeat([]byte{4}, 32))
	binary.BigEndian.PutUint64(payload[32:40], 5)
	binary.BigEndian.PutUint64(payload[40:48], 120)
	return &backend.AttestedRequest{
		Version: backend.AttestedProtocol, Purpose: backend.PurposeOpCert,
		KeyHash: backend.HashPublicKey(env.PublicKey).String(),
		Role:    backend.KeyTypePool,
		Nonce:   bytes.Repeat([]byte{7}, requestNonceSize),
		Payload: payload,
	}
}

// signAs gives request a challenge and signs it with authority, as the host
// does, and returns the service's answer.
func signAs(
	t *testing.T,
	service *Service,
	request *backend.AttestedRequest,
	authority crypto.Signer,
	mutate func(*backend.AttestedRequest),
) error {
	t.Helper()
	challenge, err := service.Challenge(
		context.Background(), &ChallengeRequest{Version: Protocol},
	)
	require.NoError(t, err)
	request.Challenge = challenge.Challenge
	request.HostKey = authorityPub(t, authority)
	request.HostSignature = authoritySign(
		t, authority, backend.AttestedRequestBinding(*request),
	)
	if mutate != nil {
		mutate(request)
	}
	_, err = service.Sign(context.Background(), request)
	return err
}

func TestMLDSA65AuthoritiesProvisionAndSign(t *testing.T) {
	t.Parallel()
	provision, signer := testMLDSAKey(t, 0x21), testMLDSAKey(t, 0x22)
	service, _ := newAuthorityService(t, testEvidence(t, 3), provision, signer)

	response, err := provisionWith(t, service, provision)
	require.NoError(t, err)
	request := opCertRequestFor(response.Envelope)
	require.NoError(t, signAs(t, service, request, signer, nil))
}

// TestMixedAuthorityAlgorithms: each authority has its own algorithm.
func TestMixedAuthorityAlgorithms(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		provision, signer crypto.Signer
	}{
		"ML-DSA-65 provisioning, Ed25519 signer": {testMLDSAKey(t, 0x23), testSignerAuthority},
		"Ed25519 provisioning, ML-DSA-65 signer": {testProvisionAuthority, testMLDSAKey(t, 0x24)},
		"Ed25519 both":                           {testProvisionAuthority, testSignerAuthority},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service, _ := newAuthorityService(t, testEvidence(t, 3), tc.provision, tc.signer)
			response, err := provisionWith(t, service, tc.provision)
			require.NoError(t, err)
			require.NoError(t, signAs(t, service, opCertRequestFor(response.Envelope), tc.signer, nil))
		})
	}
}

func TestMLDSA65ProvisionAuthorizationRefusals(t *testing.T) {
	t.Parallel()
	provision, signer := testMLDSAKey(t, 0x25), testMLDSAKey(t, 0x26)
	request := ProvisionRequest{
		Version: Protocol, Region: "us-east-1", Credentials: testCredentials,
		KMSKeyID: testKMSKey, Role: backend.KeyTypePool,
	}
	binding := ProvisionAuthorizationBinding(request)
	good := authoritySign(t, provision, binding)

	for name, authorization := range map[string][]byte{
		"missing":                    nil,
		"flipped bit":                func() []byte { b := bytes.Clone(good); b[100] ^= 1; return b }(),
		"truncated":                  good[:len(good)-1],
		"Ed25519 signature":          ed25519.Sign(testProvisionAuthority, binding),
		"signer authority signature": authoritySign(t, signer, binding),
		"other ML-DSA-65 key":        authoritySign(t, testMLDSAKey(t, 0x27), binding),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service, kms := newAuthorityService(t, testEvidence(t, 1), provision, signer)
			r := request
			r.Authorization = authorization
			_, err := service.Provision(context.Background(), &r)
			require.ErrorIs(t, err, ErrProtocol)
			require.ErrorContains(t, err, "provisioning authorization invalid")
			require.Zero(t, kms.calls)
		})
	}
}

func TestMLDSA65SignerAuthorityRefusals(t *testing.T) {
	t.Parallel()
	provision, signer := testMLDSAKey(t, 0x28), testMLDSAKey(t, 0x29)

	for name, tc := range map[string]struct {
		as     crypto.Signer
		mutate func(*backend.AttestedRequest)
	}{
		"flipped signature bit": {signer, func(r *backend.AttestedRequest) { r.HostSignature[200] ^= 1 }},
		"truncated signature": {signer, func(r *backend.AttestedRequest) {
			r.HostSignature = r.HostSignature[:len(r.HostSignature)-1]
		}},
		"Ed25519 signature under the ML-DSA-65 key": {signer, func(r *backend.AttestedRequest) {
			r.HostSignature = ed25519.Sign(testSignerAuthority, backend.AttestedRequestBinding(*r))
		}},
		"payload changed after signing": {signer, func(r *backend.AttestedRequest) { r.Payload[0] ^= 1 }},
		"unregistered ML-DSA-65 key":    {testMLDSAKey(t, 0x2a), nil},
		"provisioning authority":        {provision, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service, _ := newAuthorityService(t, testEvidence(t, 3), provision, signer)
			response, err := provisionWith(t, service, provision)
			require.NoError(t, err)
			err = signAs(t, service, opCertRequestFor(response.Envelope), tc.as, tc.mutate)
			require.ErrorIs(t, err, ErrProtocol)
			require.ErrorContains(t, err, "signer authorization invalid")
		})
	}
}

func TestNewServiceAuthorityKeyValidation(t *testing.T) {
	t.Parallel()
	good := authorityPub(t, testMLDSAKey(t, 0x2b))
	ed := authorityPub(t, testSignerAuthority)
	for name, keys := range map[string][2][]byte{
		"truncated ML-DSA-65 provisioning": {good[:len(good)-1], ed},
		"oversized ML-DSA-65 signer":       {ed, append(bytes.Clone(good), 0)},
		"all-zero Ed25519 signer":          {good, make([]byte, ed25519.PublicKeySize)},
		"empty provisioning":               {nil, ed},
		"shared ML-DSA-65 key":             {good, good},
	} {
		_, err := NewService(
			&fakeRecipient{},
			func(string, Credentials) (KMS, error) { return nil, nil },
			keys[0], keys[1],
		)
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
