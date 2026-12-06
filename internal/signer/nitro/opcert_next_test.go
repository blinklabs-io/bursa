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
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/opcertrule"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/stretchr/testify/require"
)

const (
	refusalBelowFloor  = "chain counter below the recorded on-chain counter"
	refusalAboveIssued = "chain counter above the last counter the device issued"
	refusalBackdated   = "KES period below the logged opcert at this counter"
)

// newProfiledTestService is newTestService for an enclave that serves
// profiles.
func newProfiledTestService(
	t *testing.T,
	evidence []byte,
	profiles ...string,
) *Service {
	t.Helper()
	service, err := NewService(
		&fakeRecipient{evidence: evidence},
		func(string, Credentials) (KMS, error) {
			return &fakeKMS{
				dataKey:          bytes.Repeat([]byte{0x5a}, dataKeySize),
				expectedEvidence: evidence,
			}, nil
		},
		testProvisionAuthority.Public().(ed25519.PublicKey),
		testSignerAuthority.Public().(ed25519.PublicKey),
		profiles...,
	)
	require.NoError(t, err)
	return service
}

// authorizedRequest is a signer-authorized opcert request.
func authorizedRequest(
	t *testing.T,
	service *Service,
	pub []byte,
	purpose backend.Purpose,
	profile string,
	payload []byte,
	nonce byte,
) *backend.AttestedRequest {
	t.Helper()
	request := &backend.AttestedRequest{
		Version: backend.AttestedProtocol,
		Purpose: purpose,
		KeyHash: backend.HashPublicKey(pub).String(),
		Role:    backend.KeyTypePool,
		Nonce:   bytes.Repeat([]byte{nonce}, requestNonceSize),
		Payload: payload,
		Profile: profile,
	}
	authorizeTestRequest(t, service, request)
	return request
}

// requireIssued signs an opcert-next request and checks the issue number the
// enclave chose, the signature over the payload carrying it, the sealed state
// released with it, and, for a profile, the binding signature.
func requireIssued(
	t *testing.T,
	service *Service,
	pub []byte,
	profile string,
	chain, period uint64,
	nonce byte,
	want uint64,
) *SignResponse {
	t.Helper()
	kes := bytes.Repeat([]byte{0x23}, 32)
	payload := lcommon.OpCertSignableBytes(kes, chain, period)
	request := authorizedRequest(
		t, service, pub, backend.PurposeOpCertNext, profile, payload, nonce,
	)
	resp, err := service.Sign(context.Background(), request)
	require.NoError(t, err)
	require.Empty(t, resp.Error)
	require.NotNil(t, resp.IssueCounter)
	require.Equal(t, want, *resp.IssueCounter)
	require.True(t, ed25519.Verify(
		pub, lcommon.OpCertSignableBytes(kes, want, period), resp.Signature,
	))
	require.NotEmpty(t, resp.SealedState)
	if profile == "" {
		require.Empty(t, resp.BindingSignature)
	} else {
		require.True(t, ed25519.Verify(
			pub,
			backend.AttestedResponseBinding(*request, resp.Signature, ""),
			resp.BindingSignature,
		))
	}
	return resp
}

// requireRefused signs an opcert-next request and checks that the enclave
// refuses it with the rule's text, and releases no signature, issue number
// or state.
func requireRefused(
	t *testing.T,
	service *Service,
	pub []byte,
	profile string,
	chain, period uint64,
	nonce byte,
	text string,
) {
	t.Helper()
	payload := lcommon.OpCertSignableBytes(
		bytes.Repeat([]byte{0x23}, 32), chain, period,
	)
	request := authorizedRequest(
		t, service, pub, backend.PurposeOpCertNext, profile, payload, nonce,
	)
	resp, err := service.Sign(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, text, resp.Error)
	require.Equal(t, backend.AttestedProtocol, resp.Version)
	require.Equal(t, request.Nonce, resp.Nonce)
	require.Empty(t, resp.Signature)
	require.Empty(t, resp.BindingSignature)
	require.Nil(t, resp.IssueCounter)
	require.Empty(t, resp.SealedState)
}

func TestOpCertNextRules(t *testing.T) {
	t.Parallel()
	service, _, _ := newTestService(t, testEvidence(t, 6))
	pub := provisionTestKey(t, service).PublicKey

	// first issue: chain 0 -> issue 1
	requireIssued(t, service, pub, "", 0, 100, 1, 1)
	// the same number again at the same period and at a higher one
	requireIssued(t, service, pub, "", 0, 100, 2, 1)
	requireIssued(t, service, pub, "", 0, 101, 3, 1)
	// a lower period than the recorded one is refused
	requireRefused(t, service, pub, "", 0, 100, 4, refusalBackdated)
	// the pool forged with counter 1: next is 2
	requireIssued(t, service, pub, "", 1, 102, 5, 2)
	// a chain counter below the highest one reported is refused
	requireRefused(t, service, pub, "", 0, 200, 6, refusalBelowFloor)
	// a chain counter above the last issued is refused
	requireRefused(t, service, pub, "", 3, 200, 7, refusalAboveIssued)
	// a refusal changed nothing: reissue of 2 still works
	requireIssued(t, service, pub, "", 1, 102, 8, 2)
}

func TestOpCertNextOutOfRange(t *testing.T) {
	t.Parallel()
	service, _, _ := newTestService(t, testEvidence(t, 6))
	pub := provisionTestKey(t, service).PublicKey
	// a chain counter with no successor is refused with the rule's text
	requireRefused(
		t, service, pub, "", math.MaxUint64, 102, 1,
		opcertrule.ErrOutOfRange.Error(),
	)
}

func TestOpCertNextRefusalKeepsNonce(t *testing.T) {
	t.Parallel()
	service, _, _ := newTestService(t, testEvidence(t, 6))
	pub := provisionTestKey(t, service).PublicKey
	requireIssued(t, service, pub, "", 0, 100, 1, 1)

	// the refusal consumed no nonce: the same nonce serves the valid retry
	requireRefused(t, service, pub, "", 0, 50, 2, refusalBackdated)
	requireIssued(t, service, pub, "", 0, 100, 2, 1)
	// and the success consumed it
	request := authorizedRequest(
		t, service, pub, backend.PurposeOpCertNext, "",
		opcertPayload(0x23, 0, 100), 2,
	)
	_, err := service.Sign(context.Background(), request)
	require.ErrorContains(t, err, "nonce replay")
}

func TestOpCertNextStateSurvivesReload(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	first, _, _ := newTestService(t, evidence)
	env := provisionTestKey(t, first)
	pub := env.PublicKey
	requireIssued(t, first, pub, "", 4, 100, 1, 5)
	signed := requireIssued(t, first, pub, "", 5, 110, 2, 6)

	restarted, _, _ := newTestService(t, evidence)
	require.NoError(t, reloadWithState(restarted, env, signed.SealedState))
	// the floor, the last issued number and its KES period outlive the restart
	requireRefused(t, restarted, pub, "", 4, 200, 3, refusalBelowFloor)
	requireRefused(t, restarted, pub, "", 7, 200, 4, refusalAboveIssued)
	requireRefused(t, restarted, pub, "", 5, 109, 5, refusalBackdated)
	requireIssued(t, restarted, pub, "", 5, 110, 6, 6)
	requireIssued(t, restarted, pub, "", 6, 111, 7, 7)
}

func TestOpCertNextAfterExplicitIssue(t *testing.T) {
	t.Parallel()
	service, _, _ := newTestService(t, testEvidence(t, 6))
	pub := provisionTestKey(t, service).PublicKey

	// an explicit issue records its number and KES period
	_, err := signPayload(service, pub, opcertPayload(0x11, 3, 100), 1)
	require.NoError(t, err)
	requireRefused(t, service, pub, "", 2, 99, 2, refusalBackdated)
	requireRefused(t, service, pub, "", 4, 100, 3, refusalAboveIssued)
	requireIssued(t, service, pub, "", 2, 100, 4, 3)
	// the explicit path now sees the opcert-next issue
	_, err = signCounter(service, pub, 3, 5)
	require.ErrorContains(t, err, "different payload")
	_, err = signCounter(service, pub, 2, 6)
	require.ErrorContains(t, err, "issue counter is not increasing")
	_, err = signCounter(service, pub, 4, 7)
	require.NoError(t, err)
}

func TestExplicitIssueAtMaxCounterIsRefused(t *testing.T) {
	t.Parallel()
	service, _, _ := newTestService(t, testEvidence(t, 6))
	pub := provisionTestKey(t, service).PublicKey
	_, err := signCounter(service, pub, 5, 1)
	require.NoError(t, err)

	// a counter with no successor would wrap the next number to zero and make
	// the state look fresh
	_, err = signCounter(service, pub, math.MaxUint64, 2)
	require.ErrorIs(t, err, ErrProtocol)
	_, err = signCounter(service, pub, 4, 3)
	require.ErrorContains(t, err, "issue counter is not increasing")
}

func TestReloadRestoresOnlyRaisedOpCertNextState(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	service, _, _ := newTestService(t, evidence)
	env := provisionTestKey(t, service)
	pub := env.PublicKey
	low := requireIssued(t, service, pub, "", 2, 100, 1, 3)
	requireIssued(t, service, pub, "", 3, 120, 2, 4)

	// an older stored state neither lowers the number nor the floor
	require.NoError(t, reloadWithState(service, env, low.SealedState))
	requireRefused(t, service, pub, "", 2, 120, 3, refusalBelowFloor)
	requireRefused(t, service, pub, "", 3, 119, 4, refusalBackdated)
	requireIssued(t, service, pub, "", 3, 120, 5, 4)
}

func TestProfilesHaveIsolatedState(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	service := newProfiledTestService(t, evidence, "pool@mainnet", "pool@preview")
	env := provisionTestKey(t, service)
	pub := env.PublicKey
	main, preview := "pool@mainnet", "pool@preview"

	requireIssued(t, service, pub, main, 9, 100, 1, 10)
	// the other profile has seen nothing: a lower chain counter is accepted
	requireIssued(t, service, pub, preview, 1, 50, 2, 2)
	requireRefused(t, service, pub, main, 8, 100, 3, refusalBelowFloor)
	requireRefused(t, service, pub, preview, 0, 50, 4, refusalBelowFloor)
	// explicit issues are per profile too
	signed, err := signExplicit(service, pub, preview, opcertPayload(0x11, 5, 60), 5)
	require.NoError(t, err)
	requireIssued(t, service, pub, main, 9, 100, 6, 10)
	requireRefused(t, service, pub, preview, 8, 60, 7, refusalAboveIssued)

	// all profiles' state is in the one sealed record and survives a restart
	restarted := newProfiledTestService(t, evidence, main, preview)
	require.NoError(t, reloadWithState(restarted, env, signed.SealedState))
	requireRefused(t, restarted, pub, preview, 0, 60, 8, refusalBelowFloor)
	requireIssued(t, restarted, pub, preview, 5, 61, 9, 6)
	requireRefused(t, restarted, pub, main, 8, 100, 10, refusalBelowFloor)
}

// signExplicit signs an explicit-counter opcert for a profile.
func signExplicit(
	service *Service,
	pub []byte,
	profile string,
	payload []byte,
	nonce byte,
) (*SignResponse, error) {
	request := &backend.AttestedRequest{
		Version: backend.AttestedProtocol,
		Purpose: backend.PurposeOpCert,
		KeyHash: backend.HashPublicKey(pub).String(),
		Role:    backend.KeyTypePool,
		Nonce:   bytes.Repeat([]byte{nonce}, requestNonceSize),
		Payload: payload,
		Profile: profile,
	}
	challenge, err := service.Challenge(
		context.Background(),
		&ChallengeRequest{Version: Protocol},
	)
	if err != nil {
		return nil, err
	}
	request.Challenge = challenge.Challenge
	request.HostKey = testSignerAuthority.Public().(ed25519.PublicKey)
	request.HostSignature = ed25519.Sign(
		testSignerAuthority,
		backend.AttestedRequestBinding(*request),
	)
	response, err := service.Sign(context.Background(), request)
	if err == nil {
		err = verifyBinding(request, response, pub)
	}
	return response, err
}

func verifyBinding(
	request *backend.AttestedRequest,
	response *SignResponse,
	pub []byte,
) error {
	if request.Profile == "" {
		return nil
	}
	if !ed25519.Verify(
		pub,
		backend.AttestedResponseBinding(*request, response.Signature, ""),
		response.BindingSignature,
	) {
		return errors.New("binding signature does not verify")
	}
	return nil
}

func TestProfiledBindingNamesTheProfile(t *testing.T) {
	t.Parallel()
	service := newProfiledTestService(
		t, testEvidence(t, 6), "pool@mainnet", "pool@preview",
	)
	pub := provisionTestKey(t, service).PublicKey
	payload := opcertPayload(0x11, 5, 60)
	request := authorizedRequest(
		t, service, pub, backend.PurposeOpCert, "pool@mainnet", payload, 1,
	)
	resp, err := service.Sign(context.Background(), request)
	require.NoError(t, err)

	// the signature is the Cardano one, and the binding fails for any other
	// profile, so a proxy cannot reuse the response for it
	require.True(t, ed25519.Verify(pub, payload, resp.Signature))
	other := *request
	other.Profile = "pool@preview"
	require.False(t, ed25519.Verify(
		pub,
		backend.AttestedResponseBinding(other, resp.Signature, ""),
		resp.BindingSignature,
	))
	require.True(t, ed25519.Verify(
		pub,
		backend.AttestedResponseBinding(*request, resp.Signature, ""),
		resp.BindingSignature,
	))
}

func TestProfiledServiceRefusesUnservedProfiles(t *testing.T) {
	t.Parallel()
	service := newProfiledTestService(t, testEvidence(t, 6), "pool@mainnet")
	pub := provisionTestKey(t, service).PublicKey
	for name, profile := range map[string]string{
		"no profile": "", "other profile": "pool@preview",
	} {
		t.Run(name, func(t *testing.T) {
			for _, purpose := range []backend.Purpose{
				backend.PurposeOpCert, backend.PurposeOpCertNext,
			} {
				request := authorizedRequest(
					t, service, pub, purpose, profile, opcertPayload(0x11, 5, 60), 1,
				)
				_, err := service.Sign(context.Background(), request)
				require.ErrorIs(t, err, ErrProtocol)
			}
		})
	}
	// the refusals consumed nothing: the served profile signs the same nonce
	requireIssued(t, service, pub, "pool@mainnet", 0, 60, 1, 1)
}

func TestInventoryAttestsTheSelectedProfile(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	recipient := &fakeRecipient{evidence: evidence}
	service, err := NewService(
		recipient,
		func(string, Credentials) (KMS, error) {
			return &fakeKMS{
				dataKey:          bytes.Repeat([]byte{0x5a}, dataKeySize),
				expectedEvidence: evidence,
			}, nil
		},
		testProvisionAuthority.Public().(ed25519.PublicKey),
		testSignerAuthority.Public().(ed25519.PublicKey),
		"pool@mainnet", "pool@preview",
	)
	require.NoError(t, err)
	pub := provisionTestKey(t, service).PublicKey
	nonce := bytes.Repeat([]byte{9}, requestNonceSize)

	inv, err := service.Inventory(context.Background(), &InventoryRequest{
		Version: Protocol, Nonce: nonce, Profile: "pool@preview",
	})
	require.NoError(t, err)
	require.Equal(t, pub, inv.Keys[0].PublicKey)
	require.Equal(
		t,
		backend.InventoryBindingForProfile(nonce, "pool@preview", inv.Keys),
		recipient.attested[0],
	)
	require.NotEqual(
		t,
		backend.InventoryBindingForProfile(nonce, "pool@mainnet", inv.Keys),
		recipient.attested[0],
	)
	for _, profile := range []string{"", "pool@other"} {
		_, err = service.Inventory(context.Background(), &InventoryRequest{
			Version: Protocol, Nonce: nonce, Profile: profile,
		})
		require.ErrorIs(t, err, ErrProtocol)
	}

	// an enclave without profiles refuses one
	plain, _, _ := newTestService(t, evidence)
	provisionTestKey(t, plain)
	_, err = plain.Inventory(context.Background(), &InventoryRequest{
		Version: Protocol, Nonce: nonce, Profile: "pool@preview",
	})
	require.ErrorIs(t, err, ErrProtocol)
}

func TestNewServiceValidatesProfiles(t *testing.T) {
	t.Parallel()
	kms := func(string, Credentials) (KMS, error) { return nil, nil }
	build := func(profiles ...string) error {
		_, err := NewService(
			&fakeRecipient{}, kms,
			testProvisionAuthority.Public().(ed25519.PublicKey),
			testSignerAuthority.Public().(ed25519.PublicKey),
			profiles...,
		)
		return err
	}
	require.NoError(t, build())
	require.NoError(t, build("p", "a.b_c-d@E9", strings.Repeat("p", 32)))
	require.ErrorContains(t, build("p", "p"), "duplicate profile")
	require.Error(t, build(""))
	require.Error(t, build(strings.Repeat("p", 33)))
	require.Error(t, build("pool mainnet"))
	require.Error(t, build("pool/mainnet"))
	many := make([]string, 0, maxProfiles+1)
	for i := range maxProfiles + 1 {
		many = append(many, strings.Repeat("p", 31)+string(rune('a'+i)))
	}
	require.NoError(t, build(many[:maxProfiles]...))
	require.Error(t, build(many...))
}

func TestStateOfEveryProfileFitsTheSealedStateLimit(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	names := make([]string, 0, maxProfiles)
	for i := range maxProfiles {
		names = append(names, strings.Repeat("p", 31)+string(rune('a'+i)))
	}
	service := newProfiledTestService(t, evidence, names...)
	env := provisionTestKey(t, service)
	var sealed []byte
	for i, name := range names {
		// the widest numbers the rules accept
		sealed = requireIssued(
			t, service, env.PublicKey, name,
			math.MaxUint64-3, math.MaxUint64, byte(i+1), math.MaxUint64-2,
		).SealedState
	}
	require.LessOrEqual(t, len(sealed), maxSealedStateSize)

	restarted := newProfiledTestService(t, evidence, names...)
	require.NoError(t, reloadWithState(restarted, env, sealed))
	for i, name := range names {
		requireRefused(
			t, restarted, env.PublicKey, name,
			math.MaxUint64-4, math.MaxUint64, byte(i+101), refusalBelowFloor,
		)
	}
}

func TestReloadRefusesStateOfUnservedScopes(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	service := newProfiledTestService(t, evidence, "pool@mainnet", "pool@preview")
	env := provisionTestKey(t, service)
	signed := requireIssued(t, service, env.PublicKey, "pool@preview", 0, 5, 1, 1)

	// a profile this enclave does not serve
	narrower := newProfiledTestService(t, evidence, "pool@mainnet")
	require.ErrorIs(t, reloadWithState(narrower, env, signed.SealedState), ErrCounterState)
	_, err := signExplicit(narrower, env.PublicKey, "pool@mainnet", opcertPayload(1, 1, 1), 2)
	require.ErrorIs(t, err, ErrNotLoaded)

	// an unprofiled enclave, and the record of one
	plain, _, _ := newTestService(t, evidence)
	require.ErrorIs(t, reloadWithState(plain, env, signed.SealedState), ErrCounterState)

	// a record from before profiles is the unprofiled scope, which a profiled
	// enclave does not serve; dropping it would lose its counter at the next
	// seal
	v1 := sealV1State(t, testSealKey(t), env.PublicKey, env.KMSKeyID, 5)
	v2 := sealRawState(
		t, testSealKey(t), env.PublicKey, env.KMSKeyID,
		"bursa-nitro-counter/2", 5, bytes.Repeat([]byte{1}, 32),
	)
	for _, state := range [][]byte{v1, v2} {
		profiled := newProfiledTestService(t, evidence, "pool@mainnet")
		require.ErrorIs(t, reloadWithState(profiled, env, state), ErrCounterState)
		unprofiled, _, _ := newTestService(t, evidence)
		require.NoError(t, reloadWithState(unprofiled, env, state))
		_, err := signCounter(unprofiled, env.PublicKey, 6, 3)
		require.NoError(t, err)
	}
}

func TestV3StateHoldsNoSingleCounter(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	first, _, _ := newTestService(t, evidence)
	env := provisionTestKey(t, first)
	// the unknown-version record of the previous format, now the current
	// version, is not a scoped record
	state := sealRawState(
		t, testSealKey(t), env.PublicKey, env.KMSKeyID,
		"bursa-nitro-counter/3", 5, bytes.Repeat([]byte{1}, 32),
	)
	restarted, _, _ := newTestService(t, evidence)
	require.ErrorIs(t, reloadWithState(restarted, env, state), ErrCounterState)
}

// memorySaver keeps the last sealed state the proxy saved.
type memorySaver struct {
	mu    sync.Mutex
	saved [][]byte
}

func (m *memorySaver) SaveSealedState(_ context.Context, state []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saved = append(m.saved, bytes.Clone(state))
	return nil
}

func (m *memorySaver) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.saved)
}

// serviceEnclave serves the proxy's enclave API from a Service in process.
type serviceEnclave struct{ service *Service }

func (e serviceEnclave) Inventory(
	ctx context.Context,
	nonce []byte,
	profile string,
) (backend.AttestedInventory, error) {
	inv, err := e.service.Inventory(ctx, &InventoryRequest{
		Version: Protocol, Nonce: nonce, Profile: profile,
	})
	if err != nil {
		return backend.AttestedInventory{}, err
	}
	return *inv, nil
}

func (e serviceEnclave) Challenge(
	ctx context.Context,
) (ChallengeResponse, error) {
	resp, err := e.service.Challenge(ctx, &ChallengeRequest{Version: Protocol})
	if err != nil {
		return ChallengeResponse{}, err
	}
	return *resp, nil
}

func (e serviceEnclave) Sign(
	ctx context.Context,
	req backend.AttestedRequest,
) (SignResponse, error) {
	resp, err := e.service.Sign(ctx, &req)
	if err != nil {
		return SignResponse{}, err
	}
	return *resp, nil
}

// acceptEvidence accepts every attestation document; the inventory binding is
// checked at the service.
type acceptEvidence struct{}

func (acceptEvidence) Verify(context.Context, []byte, []byte) error { return nil }

// The signer host sends opcert-next to the proxy as it does to the armory:
// it accepts the issue number and a counter refusal becomes
// ErrCustodyCounterConflict, with the sealed state saved for each issue only.
func TestHostOpCertNextThroughProxy(t *testing.T) {
	t.Parallel()
	for name, profile := range map[string]string{
		"unprofiled": "", "profiled": "pool@mainnet",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			evidence := testEvidence(t, 6)
			var service *Service
			if profile == "" {
				service, _, _ = newTestService(t, evidence)
			} else {
				service = newProfiledTestService(t, evidence, profile, "pool@other")
			}
			pub := provisionTestKey(t, service).PublicKey
			saver := &memorySaver{}
			handler, err := NewProxyHandler(serviceEnclave{service}, saver)
			require.NoError(t, err)
			server := httptest.NewServer(handler)
			t.Cleanup(server.Close)

			enclave, err := backend.NewHostKeyHTTPEnclave(
				server.URL, profile, testSignerAuthority,
			)
			require.NoError(t, err)
			b := backend.NewProfiledAttestedBackend(
				"nitro", profile, enclave, acceptEvidence{},
			)
			require.NoError(t, b.Load(t.Context()))
			ref, err := b.GetKey(t.Context(), backend.HashPublicKey(pub))
			require.NoError(t, err)
			next, ok := ref.(backend.OpCertNextSigner)
			require.True(t, ok)

			kes := bytes.Repeat([]byte{0x23}, 32)
			sig, issue, err := next.SignOpCertNext(t.Context(), kes, 4, 100)
			require.NoError(t, err)
			require.Equal(t, uint64(5), issue)
			require.True(t, ed25519.Verify(
				pub, lcommon.OpCertSignableBytes(kes, 5, 100), sig,
			))
			require.Equal(t, 1, saver.count())

			for _, tc := range []struct {
				name          string
				chain, period uint64
			}{
				{"below floor", 3, 100},
				{"above issued", 6, 100},
				{"backdated reissue", 4, 99},
			} {
				_, _, err := next.SignOpCertNext(t.Context(), kes, tc.chain, tc.period)
				require.ErrorIs(
					t, err, backend.ErrCustodyCounterConflict, tc.name,
				)
			}
			// refusals saved nothing
			require.Equal(t, 1, saver.count())
		})
	}
}

func TestProxyForwardsInventoryProfile(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	service := newProfiledTestService(t, evidence, "pool@mainnet")
	provisionTestKey(t, service)
	handler, err := NewProxyHandler(serviceEnclave{service}, &memorySaver{})
	require.NoError(t, err)
	body := `{"nonce":"` +
		"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=" + `","profile":`
	for profile, want := range map[string]int{
		`"pool@mainnet"`: http.StatusOK,
		`"pool@other"`:   http.StatusBadGateway,
		`""`:             http.StatusBadGateway,
	} {
		request := httptest.NewRequest(
			http.MethodPost, "/v1/inventory", strings.NewReader(body+profile+"}"),
		)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		require.Equal(t, want, response.Code, profile)
	}
}

func TestProxyRefusesRefusalWithSignature(t *testing.T) {
	t.Parallel()
	enclave := refusingEnclave{}
	handler, err := NewProxyHandler(enclave, &memorySaver{})
	require.NoError(t, err)
	request := httptest.NewRequest(
		http.MethodPost, "/v1/sign",
		strings.NewReader(`{"version":"`+backend.AttestedProtocol+`"}`),
	)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	require.Equal(t, http.StatusBadGateway, response.Code)
}

// refusingEnclave answers every sign with a refusal that also carries a
// signature.
type refusingEnclave struct{ serviceEnclave }

func (refusingEnclave) Sign(
	context.Context,
	backend.AttestedRequest,
) (SignResponse, error) {
	return SignResponse{AttestedResponse: backend.AttestedResponse{
		Version:   backend.AttestedProtocol,
		Error:     refusalBackdated,
		Signature: []byte{1},
	}}, nil
}

func TestReloadMergesKESPeriodAtEqualIssue(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	service, _, _ := newTestService(t, evidence)
	env := provisionTestKey(t, service)
	pub := env.PublicKey
	// the same issue number, recorded at period 100 and then at 120
	atLow := requireIssued(t, service, pub, "", 5, 100, 1, 6)
	atHigh := requireIssued(t, service, pub, "", 5, 120, 2, 6)

	// a later stored state at the same number raises the recorded period
	raised, _, _ := newTestService(t, evidence)
	require.NoError(t, reloadWithState(raised, env, atLow.SealedState))
	require.NoError(t, reloadWithState(raised, env, atHigh.SealedState))
	requireRefused(t, raised, pub, "", 5, 110, 3, refusalBackdated)
	requireIssued(t, raised, pub, "", 5, 120, 4, 6)

	// an earlier stored state at the same number does not lower it
	kept, _, _ := newTestService(t, evidence)
	require.NoError(t, reloadWithState(kept, env, atHigh.SealedState))
	require.NoError(t, reloadWithState(kept, env, atLow.SealedState))
	requireRefused(t, kept, pub, "", 5, 110, 5, refusalBackdated)
	requireIssued(t, kept, pub, "", 5, 120, 6, 6)
}

func TestRPCCarriesOpCertNextAndProfiles(t *testing.T) {
	t.Parallel()
	const profile = "pool@mainnet"
	service := newProfiledTestService(t, testEvidence(t, 6), profile)
	pub := provisionTestKey(t, service).PublicKey
	client, _ := testRPCClient(t, service)

	_, err := client.Inventory(
		context.Background(), bytes.Repeat([]byte{1}, requestNonceSize), profile,
	)
	require.NoError(t, err)
	_, err = client.Inventory(
		context.Background(), bytes.Repeat([]byte{2}, requestNonceSize), "",
	)
	require.Error(t, err)

	sign := func(chain, period uint64, nonce byte) SignResponse {
		t.Helper()
		request := backend.AttestedRequest{
			Version: backend.AttestedProtocol,
			Purpose: backend.PurposeOpCertNext,
			KeyHash: backend.HashPublicKey(pub).String(),
			Role:    backend.KeyTypePool,
			Nonce:   bytes.Repeat([]byte{nonce}, requestNonceSize),
			Payload: opcertPayload(0x23, chain, period),
			Profile: profile,
		}
		authorizeRPCRequest(t, client, &request)
		response, err := client.Sign(context.Background(), request)
		require.NoError(t, err)
		return response
	}
	issued := sign(4, 100, 1)
	require.Empty(t, issued.Error)
	require.NotNil(t, issued.IssueCounter)
	require.Equal(t, uint64(5), *issued.IssueCounter)
	require.NotEmpty(t, issued.BindingSignature)
	require.NotEmpty(t, issued.SealedState)

	// a refusal crosses the RPC as the rule's text, with nothing released
	refused := sign(4, 99, 2)
	require.Equal(t, refusalBackdated, refused.Error)
	require.Empty(t, refused.Signature)
	require.Empty(t, refused.BindingSignature)
	require.Nil(t, refused.IssueCounter)
	require.Empty(t, refused.SealedState)
}

func TestReloadAcceptsLegacyStateAtMaxCounter(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	first, _, _ := newTestService(t, evidence)
	env := provisionTestKey(t, first)
	pub := env.PublicKey
	sealKey := testSealKey(t)
	// the previous enclave signed an explicit counter of math.MaxUint64 and
	// sealed it in a version 1 or 2 record
	last := opcertPayload(0x11, math.MaxUint64, 100)
	states := map[string][]byte{
		"v1": sealV1State(t, sealKey, pub, env.KMSKeyID, math.MaxUint64),
		"v2": sealRawState(
			t, sealKey, pub, env.KMSKeyID,
			"bursa-nitro-counter/2", math.MaxUint64, hashPayload(last),
		),
	}
	for name, state := range states {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// a fresh service, and one already holding a lower counter
			fresh, _, _ := newTestService(t, evidence)
			held, _, _ := newTestService(t, evidence)
			require.NoError(t, reloadWithState(held, env, nil))
			_, err := signCounter(held, pub, 5, 1)
			require.NoError(t, err)
			for _, service := range []*Service{fresh, held} {
				require.NoError(t, reloadWithState(service, env, state))
				// nothing is issued after it, so no number wraps to zero
				for i, counter := range []uint64{
					0, 6, math.MaxUint64 - 1, math.MaxUint64,
				} {
					_, err := signCounter(service, pub, counter, byte(10+i))
					require.ErrorContains(t, err, "no successor")
				}
				_, err := signPayload(service, pub, last, 20)
				require.ErrorContains(t, err, "no successor")
				for i, chain := range []uint64{
					0, math.MaxUint64 - 2, math.MaxUint64,
				} {
					requireRefused(
						t, service, pub, "", chain, 200, byte(30+i),
						opcertrule.ErrOutOfRange.Error(),
					)
				}
			}
		})
	}
}

func TestIdenticalResignKeepsMergedKESPeriod(t *testing.T) {
	t.Parallel()
	evidence := testEvidence(t, 6)
	service, _, _ := newTestService(t, evidence)
	env := provisionTestKey(t, service)
	pub := env.PublicKey
	payload := opcertPayload(0x11, 6, 100)
	_, err := signPayload(service, pub, payload, 1)
	require.NoError(t, err)
	// a record of the same issue number at a higher KES period raises the
	// recorded period and keeps the held payload hash
	raised, err := sealCounterState(
		testSealKey(t), pub, env.KMSKeyID,
		map[string]scopeState{"": {
			rule:        opcertrule.Record(opcertrule.State{}, 6, 120),
			payloadHash: hashPayload(opcertPayload(0x11, 6, 120)),
		}},
	)
	require.NoError(t, err)
	require.NoError(t, reloadWithState(service, env, raised))
	requireRefused(t, service, pub, "", 5, 110, 2, refusalBackdated)

	// re-signing the identical payload lowers the period neither in memory
	// nor in the sealed state
	again, err := signPayload(service, pub, payload, 3)
	require.NoError(t, err)
	requireRefused(t, service, pub, "", 5, 110, 4, refusalBackdated)
	restarted, _, _ := newTestService(t, evidence)
	require.NoError(t, reloadWithState(restarted, env, again.SealedState))
	requireRefused(t, restarted, pub, "", 5, 110, 5, refusalBackdated)
	requireIssued(t, restarted, pub, "", 5, 120, 6, 6)
}
