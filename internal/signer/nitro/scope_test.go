// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package nitro

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/stretchr/testify/require"
)

// An enclave without profiles refuses a request that names one, and a request
// that carries an era. A refused request must not consume its nonce or advance
// the issue counter.
func TestServiceRefusesUnsupportedSignScope(t *testing.T) {
	era := uint(7)
	for name, mutate := range map[string]func(*backend.AttestedRequest){
		"era":     func(r *backend.AttestedRequest) { r.Era = &era },
		"profile": func(r *backend.AttestedRequest) { r.Profile = "pool@mainnet" },
	} {
		t.Run(name, func(t *testing.T) {
			service, _, _ := newTestService(t, testEvidence(t, 6))
			env := provisionTestKey(t, service)
			payload := make([]byte, 48)
			copy(payload[:32], bytes.Repeat([]byte{4}, 32))
			binary.BigEndian.PutUint64(payload[32:40], 9)
			binary.BigEndian.PutUint64(payload[40:48], 120)
			request := backend.AttestedRequest{
				Version: backend.AttestedProtocol, Purpose: backend.PurposeOpCert,
				KeyHash: backend.HashPublicKey(env.PublicKey).
					String(),
				Role: backend.KeyTypePool,
				Nonce: bytes.Repeat(
					[]byte{7},
					requestNonceSize,
				), Payload: payload,
			}
			refused := request
			mutate(&refused)
			_, err := service.Sign(context.Background(), &refused)
			require.ErrorIs(t, err, ErrProtocol)

			authorizeTestRequest(t, service, &request)
			signed, err := service.Sign(context.Background(), &request)
			require.NoError(t, err)
			require.True(
				t,
				ed25519.Verify(env.PublicKey, payload, signed.Signature),
			)
		})
	}
}

func TestServiceRequiresSignerAuthorization(t *testing.T) {
	service, _, _ := newTestService(t, testEvidence(t, 7))
	env := provisionTestKey(t, service)
	request := backend.AttestedRequest{
		Version: backend.AttestedProtocol, Purpose: backend.PurposeOpCert,
		KeyHash: backend.HashPublicKey(env.PublicKey).
			String(),
		Role: backend.KeyTypePool,
		Nonce: bytes.Repeat(
			[]byte{8},
			requestNonceSize,
		), Payload: make([]byte, 48),
	}

	_, err := service.Sign(context.Background(), &request)
	require.ErrorContains(t, err, "signer challenge is required")

	challenge, err := service.Challenge(
		context.Background(),
		&ChallengeRequest{Version: Protocol},
	)
	require.NoError(t, err)
	other := ed25519.NewKeyFromSeed(
		bytes.Repeat([]byte{0x35}, ed25519.SeedSize),
	)
	request.Challenge = challenge.Challenge
	request.HostKey = other.Public().(ed25519.PublicKey)
	request.HostSignature = ed25519.Sign(
		other,
		backend.AttestedRequestBinding(request),
	)
	_, err = service.Sign(context.Background(), &request)
	require.ErrorContains(t, err, "signer authorization invalid")

	request.HostKey = testSignerAuthority.Public().(ed25519.PublicKey)
	request.HostSignature = ed25519.Sign(
		other,
		backend.AttestedRequestBinding(request),
	)
	_, err = service.Sign(context.Background(), &request)
	require.ErrorContains(t, err, "signer authorization invalid")

	request.HostSignature = ed25519.Sign(
		testSignerAuthority,
		backend.AttestedRequestBinding(request),
	)
	response, err := service.Sign(context.Background(), &request)
	require.NoError(t, err)
	require.True(
		t,
		ed25519.Verify(env.PublicKey, request.Payload, response.Signature),
	)
}

func TestServiceExpiresUnusedChallenges(t *testing.T) {
	service, _, _ := newTestService(t, testEvidence(t, 7))
	current := time.Unix(1_000, 0)
	service.now = func() time.Time { return current }
	for range maxSeenNonces {
		_, err := service.Challenge(
			context.Background(),
			&ChallengeRequest{Version: Protocol},
		)
		require.NoError(t, err)
	}
	_, err := service.Challenge(
		context.Background(),
		&ChallengeRequest{Version: Protocol},
	)
	require.ErrorContains(t, err, "challenge cache is full")
	require.Equal(t, current.Add(challengeTTL), service.challengeNextExpiry)

	current = current.Add(challengeTTL)
	_, err = service.Challenge(
		context.Background(),
		&ChallengeRequest{Version: Protocol},
	)
	require.NoError(t, err)
	require.Len(t, service.challenges, 1)
	require.Equal(t, current.Add(challengeTTL), service.challengeNextExpiry)
}
