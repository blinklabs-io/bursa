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
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/opcertrule"
	"github.com/blinklabs-io/bursa/internal/signer/signkey"
)

const (
	requestNonceSize = 32
	maxSeenNonces    = 65536
	// challengeTTL bounds how long an unused challenge occupies the cache.
	// Challenge is reachable without signer authorization, so a host that
	// requests challenges and never signs must not exhaust capacity forever.
	challengeTTL = time.Minute
)

// Service owns the active plaintext key and performs every cryptographic
// operation. It is intended to run only in the measured enclave image.
type Service struct {
	initMu              sync.Mutex
	mu                  sync.Mutex
	recipient           Recipient
	kms                 KMSFactory
	provisionAuthority  []byte
	signerAuthority     []byte
	provisionVerifier   signkey.Verifier
	signerVerifier      signkey.Verifier
	key                 ed25519.PrivateKey
	pub                 ed25519.PublicKey
	envelope            Envelope
	challenges          map[[requestNonceSize]byte]time.Time
	challengeNextExpiry time.Time
	now                 func() time.Time
	seen                map[[requestNonceSize]byte]struct{}
	// served is the set of profiles this enclave signs for: just "" when it
	// has none configured, otherwise exactly its profiles.
	served map[string]struct{}
	// scopes holds the counter state of each served profile that has signed.
	scopes map[string]scopeState
	// sealKey seals the counter state. It is derived from the KMS data key,
	// which never leaves Provision and Reload, and it is cleared when the
	// loaded key changes.
	sealKey []byte
}

// NewService constructs an enclave service from the NSM recipient, an
// enclave-side KMS client factory, and measured provisioning and signer
// authorities. profiles names the workload profiles the enclave signs for,
// each with its own counter state under the one pool key; with none, the
// enclave serves unprofiled requests only, and with some, it serves only
// requests that name one of them.
func NewService(
	recipient Recipient,
	kms KMSFactory,
	provisionAuthority, signerAuthority []byte,
	profiles ...string,
) (*Service, error) {
	if recipient == nil || kms == nil {
		return nil, errors.New(
			"nitro recipient, KMS factory, provisioning authority, and signer authority are required",
		)
	}
	provisionVerifier, perr := signkey.NewAuthority(provisionAuthority)
	signerVerifier, serr := signkey.NewAuthority(signerAuthority)
	if perr != nil || serr != nil {
		return nil, errors.New(
			"nitro recipient, KMS factory, provisioning authority, and signer authority are required",
		)
	}
	if bytes.Equal(provisionAuthority, signerAuthority) {
		return nil, errors.New(
			"provisioning and signer authorities must differ",
		)
	}
	served, err := servedProfiles(profiles)
	if err != nil {
		return nil, err
	}
	return &Service{
		recipient: recipient, kms: kms,
		served: served, scopes: make(map[string]scopeState),
		provisionAuthority: bytes.Clone(provisionAuthority),
		signerAuthority:    bytes.Clone(signerAuthority),
		provisionVerifier:  provisionVerifier,
		signerVerifier:     signerVerifier,
		challenges:         make(map[[requestNonceSize]byte]time.Time),
		now:                time.Now,
		seen:               make(map[[requestNonceSize]byte]struct{}),
	}, nil
}

// servedProfiles validates the configured profiles. No profile means the
// unprofiled scope alone.
func servedProfiles(profiles []string) (map[string]struct{}, error) {
	if len(profiles) == 0 {
		return map[string]struct{}{"": {}}, nil
	}
	if len(profiles) > maxProfiles {
		return nil, fmt.Errorf("at most %d profiles may be served", maxProfiles)
	}
	served := make(map[string]struct{}, len(profiles))
	for _, name := range profiles {
		if err := validateProfileName(name); err != nil {
			return nil, err
		}
		if _, dup := served[name]; dup {
			return nil, fmt.Errorf("duplicate profile %q", name)
		}
		served[name] = struct{}{}
	}
	return served, nil
}

func validateKMSRequest(region, keyID string, credentials Credentials) error {
	if region == "" {
		return errors.New("AWS region is required")
	}
	if err := credentials.validate(); err != nil {
		return err
	}
	parsed, err := arn.Parse(keyID)
	if err != nil {
		return fmt.Errorf("KMS key ID must be an ARN: %w", err)
	}
	if parsed.Partition != "aws" || parsed.Service != "kms" ||
		parsed.Region != region ||
		parsed.Resource == "" {
		return errors.New(
			"KMS key ARN must be an AWS KMS resource in the configured region",
		)
	}
	// The envelope authenticates the key ID, so an alias that is later
	// repointed would make the stored data key undecryptable.
	if !strings.HasPrefix(parsed.Resource, "key/") ||
		len(parsed.Resource) == len("key/") {
		return errors.New("KMS key ID must be a key ARN, not an alias")
	}
	return nil
}

// Provision generates a pool cold seed, envelope-encrypts it, installs it,
// and returns only the wrapped envelope.
func (s *Service) Provision(
	ctx context.Context,
	req *ProvisionRequest,
) (*ProvisionResponse, error) {
	s.initMu.Lock()
	defer s.initMu.Unlock()
	if req == nil || req.Version != Protocol {
		return nil, fmt.Errorf("%w: invalid provision version", ErrProtocol)
	}
	if req.Role != backend.KeyTypePool {
		return nil, fmt.Errorf(
			"%w: Nitro custody initially supports only %q keys",
			ErrProtocol,
			backend.KeyTypePool,
		)
	}
	if err := validateKMSRequest(req.Region, req.KMSKeyID, req.Credentials); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	if len(req.Authorization) != s.provisionVerifier.SignatureSize() ||
		!s.provisionVerifier.Verify(
			ProvisionAuthorizationBinding(*req),
			req.Authorization,
		) {
		return nil, fmt.Errorf(
			"%w: provisioning authorization invalid",
			ErrProtocol,
		)
	}
	s.mu.Lock()
	if len(s.key) != 0 || len(s.pub) != 0 {
		env := cloneEnvelope(s.envelope)
		matches := env.KMSKeyID == req.KMSKeyID && env.Role == req.Role
		s.mu.Unlock()
		if !matches {
			return nil, fmt.Errorf(
				"%w: pool cold key is already loaded",
				ErrProtocol,
			)
		}
		return &ProvisionResponse{Version: Protocol, Envelope: env}, nil
	}
	s.mu.Unlock()
	kms, err := s.kms(req.Region, req.Credentials)
	if err != nil {
		return nil, fmt.Errorf("create KMS client: %w", err)
	}
	evidence, err := s.recipient.KMSAttestation()
	if err != nil {
		return nil, fmt.Errorf("KMS recipient attestation: %w", err)
	}
	if err := requireProductionEvidence(evidence); err != nil {
		return nil, err
	}
	kmsCiphertext, recipientCiphertext, err := kms.GenerateDataKey(
		ctx,
		req.KMSKeyID,
		evidence,
	)
	if err != nil {
		return nil, fmt.Errorf("KMS generate data key: %w", err)
	}
	dataKey, err := decryptRecipient(s.recipient, recipientCiphertext)
	if err != nil {
		return nil, err
	}
	defer clear(dataKey)
	sealKey, err := deriveSealKey(dataKey)
	if err != nil {
		return nil, fmt.Errorf("derive counter sealing key: %w", err)
	}
	defer clear(sealKey)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate pool cold key: %w", err)
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	pub := bytes.Clone(key.Public().(ed25519.PublicKey))
	env := Envelope{
		Version:          EnvelopeVersion,
		Role:             backend.KeyTypePool,
		KMSKeyID:         req.KMSKeyID,
		PublicKey:        pub,
		EncryptedDataKey: bytes.Clone(kmsCiphertext),
	}
	env.Ciphertext, env.Nonce, err = sealSeed(dataKey, seed, env)
	if err != nil {
		clear(key)
		return nil, fmt.Errorf("wrap pool cold key: %w", err)
	}
	s.install(key, pub, env, sealKey, nil)
	clear(key)
	return &ProvisionResponse{Version: Protocol, Envelope: env}, nil
}

// Reload recovers a wrapped key through recipient-attested KMS and restores
// the counter state of each profile from the sealed state the host stored with
// the last released signature. A tampered state, one sealed for another pool
// key or KMS key, or one that holds a profile this enclave does not serve
// (including the unprofiled scope of an older state, when it serves profiles)
// refuses the reload. An absent state starts with no known counter, which is no
// weaker than the host restoring an older secret version. An already loaded
// service accepts only the same public key, preserving its replay state, and
// never lowers a counter, a floor or a recorded KES period to a stored one; the
// payload hash of the winning counter is kept with it.
func (s *Service) Reload(
	ctx context.Context,
	req *ReloadRequest,
) (*ReloadResponse, error) {
	s.initMu.Lock()
	defer s.initMu.Unlock()
	if req == nil || req.Version != Protocol {
		return nil, fmt.Errorf("%w: invalid reload version", ErrProtocol)
	}
	if err := validateEnvelope(req.Envelope); err != nil {
		return nil, err
	}
	if len(req.SealedState) > maxSealedStateSize {
		return nil, fmt.Errorf(
			"%w: state exceeds %d bytes",
			ErrCounterState,
			maxSealedStateSize,
		)
	}
	s.mu.Lock()
	activePublicKey := bytes.Clone(s.pub)
	s.mu.Unlock()
	if len(activePublicKey) != 0 &&
		!bytes.Equal(activePublicKey, req.Envelope.PublicKey) {
		return nil, fmt.Errorf(
			"%w: a different pool cold key is already loaded",
			ErrProtocol,
		)
	}
	if err := validateKMSRequest(req.Region, req.Envelope.KMSKeyID, req.Credentials); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	kms, err := s.kms(req.Region, req.Credentials)
	if err != nil {
		return nil, fmt.Errorf("create KMS client: %w", err)
	}
	evidence, err := s.recipient.KMSAttestation()
	if err != nil {
		return nil, fmt.Errorf("KMS recipient attestation: %w", err)
	}
	if err := requireProductionEvidence(evidence); err != nil {
		return nil, err
	}
	recipientCiphertext, err := kms.Decrypt(
		ctx,
		req.Envelope.KMSKeyID,
		req.Envelope.EncryptedDataKey,
		evidence,
	)
	if err != nil {
		return nil, fmt.Errorf("KMS decrypt data key: %w", err)
	}
	dataKey, err := decryptRecipient(s.recipient, recipientCiphertext)
	if err != nil {
		return nil, err
	}
	defer clear(dataKey)
	seed, err := openSeed(dataKey, req.Envelope)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	if !bytes.Equal(pub, req.Envelope.PublicKey) {
		clear(key)
		return nil, fmt.Errorf(
			"%w: public key does not match plaintext",
			ErrEnvelope,
		)
	}
	sealKey, err := deriveSealKey(dataKey)
	if err != nil {
		clear(key)
		return nil, fmt.Errorf("derive counter sealing key: %w", err)
	}
	defer clear(sealKey)
	// Authenticate the state before installing anything, so a refused reload
	// leaves a loaded service untouched. No state is a legacy start.
	var restored *counterRecord
	if len(req.SealedState) != 0 {
		record, err := openCounterState(
			sealKey,
			pub,
			req.Envelope.KMSKeyID,
			req.SealedState,
		)
		if err != nil {
			clear(key)
			return nil, err
		}
		for name := range record.scopes {
			if _, ok := s.served[name]; !ok {
				clear(key)
				return nil, fmt.Errorf(
					"%w: state holds profile %q, which this enclave does not serve",
					ErrCounterState,
					name,
				)
			}
		}
		restored = &record
	}
	s.install(key, pub, req.Envelope, sealKey, restored)
	clear(key)
	return &ReloadResponse{Version: Protocol, PublicKey: bytes.Clone(pub)}, nil
}

// Inventory returns the active public key and NSM evidence bound to the
// caller's fresh nonce, selected profile and exact inventory. The profile
// must be one the enclave serves, "" when it serves none.
func (s *Service) Inventory(
	_ context.Context,
	req *InventoryRequest,
) (*backend.AttestedInventory, error) {
	if req == nil || req.Version != Protocol ||
		len(req.Nonce) != requestNonceSize {
		return nil, fmt.Errorf("%w: invalid inventory request", ErrProtocol)
	}
	if _, ok := s.served[req.Profile]; !ok {
		return nil, fmt.Errorf(
			"%w: profile is not served by this enclave",
			ErrProtocol,
		)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pub) != ed25519.PublicKeySize {
		return nil, ErrNotLoaded
	}
	keys := []backend.AttestedKeyInfo{
		{Role: backend.KeyTypePool, PublicKey: bytes.Clone(s.pub)},
	}
	binding := backend.InventoryBindingForProfile(req.Nonce, req.Profile, keys)
	evidence, err := s.recipient.Attest(binding)
	if err != nil {
		return nil, fmt.Errorf("inventory attestation: %w", err)
	}
	if err := requireProductionEvidence(evidence); err != nil {
		return nil, err
	}
	return &backend.AttestedInventory{
		Version:     backend.AttestedProtocol,
		Keys:        keys,
		Attestation: evidence,
	}, nil
}

// Challenge returns a one-time value that binds the next signing request to
// the separately authorized signer process rather than the untrusted proxy.
func (s *Service) Challenge(
	_ context.Context,
	req *ChallengeRequest,
) (*ChallengeResponse, error) {
	if req == nil || req.Version != Protocol {
		return nil, fmt.Errorf("%w: invalid challenge request", ErrProtocol)
	}
	var challenge [requestNonceSize]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, fmt.Errorf("generate signer challenge: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.challenges) >= maxSeenNonces {
		if s.challengeNextExpiry.IsZero() ||
			!now.Before(s.challengeNextExpiry) {
			s.purgeExpiredChallenges(now)
		}
	}
	if len(s.challenges) >= maxSeenNonces {
		return nil, fmt.Errorf("%w: challenge cache is full", ErrProtocol)
	}
	expires := now.Add(challengeTTL)
	s.challenges[challenge] = expires
	if s.challengeNextExpiry.IsZero() ||
		expires.Before(s.challengeNextExpiry) {
		s.challengeNextExpiry = expires
	}
	return &ChallengeResponse{
		Version:   backend.AttestedProtocol,
		Challenge: bytes.Clone(challenge[:]),
	}, nil
}

// Sign accepts canonical pool-cold operational-certificate signables: opcert
// with an explicit issue counter, and opcert-next, where the enclave chooses
// the issue number from the chain counter with the armory device's rules
// (internal/signer/opcertrule) and its sealed state. A request names one of the
// enclave's served profiles, each with its own state, and a profiled request
// is answered with a binding signature (backend.AttestedResponseBinding) so an
// untrusted proxy cannot move it to another profile.
//
// An explicit counter must rise, except that a payload identical to the one
// last signed at the stored counter is signed again. An opcert-next request
// may reissue the last number at a KES period no lower than the recorded one.
// A refused opcert-next request returns the rule's error text in the response,
// consumes no nonce and changes no state.
func (s *Service) Sign(
	_ context.Context,
	req *backend.AttestedRequest,
) (*SignResponse, error) {
	if req == nil || req.Version != backend.AttestedProtocol ||
		(req.Purpose != backend.PurposeOpCert &&
			req.Purpose != backend.PurposeOpCertNext) ||
		req.Era != nil ||
		req.Role != backend.KeyTypePool ||
		len(req.Payload) != 48 ||
		len(req.Nonce) != requestNonceSize {
		return nil, fmt.Errorf("%w: invalid opcert request", ErrProtocol)
	}
	if _, ok := s.served[req.Profile]; !ok {
		return nil, fmt.Errorf("%w: invalid opcert request", ErrProtocol)
	}
	var nonce [requestNonceSize]byte
	copy(nonce[:], req.Nonce)
	chainOrIssue := binary.BigEndian.Uint64(req.Payload[32:40])
	period := binary.BigEndian.Uint64(req.Payload[40:48])

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.key) != ed25519.PrivateKeySize {
		return nil, ErrNotLoaded
	}
	if req.KeyHash != backend.HashPublicKey(s.pub).String() {
		return nil, fmt.Errorf("%w: key hash mismatch", ErrProtocol)
	}
	var challenge [requestNonceSize]byte
	if len(req.Challenge) != requestNonceSize {
		return nil, fmt.Errorf("%w: signer challenge is required", ErrProtocol)
	}
	copy(challenge[:], req.Challenge)
	expires, exists := s.challenges[challenge]
	if !exists {
		return nil, fmt.Errorf(
			"%w: signer challenge is unknown or used",
			ErrProtocol,
		)
	}
	if !s.now().Before(expires) {
		s.deleteChallenge(challenge, expires)
		return nil, fmt.Errorf("%w: signer challenge expired", ErrProtocol)
	}
	if !bytes.Equal(req.HostKey, s.signerAuthority) ||
		len(req.HostSignature) != s.signerVerifier.SignatureSize() ||
		!s.signerVerifier.Verify(backend.AttestedRequestBinding(*req), req.HostSignature) {
		return nil, fmt.Errorf("%w: signer authorization invalid", ErrProtocol)
	}
	s.deleteChallenge(challenge, expires)
	if _, exists := s.seen[nonce]; exists {
		return nil, fmt.Errorf("%w: request nonce replay", ErrProtocol)
	}
	if len(s.seen) >= maxSeenNonces {
		return nil, fmt.Errorf("%w: replay cache is full", ErrProtocol)
	}
	cur, hasScope := s.scopes[req.Profile]
	signable := req.Payload
	var next opcertrule.State
	var issued *uint64
	if req.Purpose == backend.PurposeOpCertNext {
		state, issue, err := opcertrule.Apply(cur.rule, chainOrIssue, period)
		if err != nil {
			return &SignResponse{AttestedResponse: backend.AttestedResponse{
				Version: backend.AttestedProtocol,
				Nonce:   bytes.Clone(req.Nonce),
				Error:   opCertNextRefusal(err),
			}}, nil
		}
		signable = bytes.Clone(req.Payload)
		binary.BigEndian.PutUint64(signable[32:40], issue)
		next, issued = state, &issue
	} else {
		// math.MaxUint64 has no successor, and a scope that issued it can
		// issue nothing more
		if chainOrIssue == math.MaxUint64 ||
			cur.rule.LastIssued == math.MaxUint64 {
			return nil, fmt.Errorf(
				"%w: opcert issue counter has no successor",
				ErrProtocol,
			)
		}
		if hasScope && chainOrIssue < cur.rule.NextIssueNumber {
			// A request whose payload is identical to the one signed at the
			// stored counter is signed again. Ed25519 is deterministic, so
			// the signature is the one already issued and nothing new
			// exists. It recovers a response that was lost after the state
			// was saved.
			if chainOrIssue+1 != cur.rule.NextIssueNumber ||
				cur.payloadHash == nil {
				return nil, fmt.Errorf(
					"%w: opcert issue counter is not increasing",
					ErrProtocol,
				)
			}
			if subtle.ConstantTimeCompare(
				cur.payloadHash,
				hashPayload(req.Payload),
			) != 1 {
				return nil, fmt.Errorf(
					"%w: opcert issue counter already signed for a different payload",
					ErrProtocol,
				)
			}
			// Nothing new is issued, so the state stays as it is. Recording
			// the payload's KES period would lower one a reload raised.
			next = cur.rule
		} else {
			next = opcertrule.Record(cur.rule, chainOrIssue, period)
		}
	}
	// Seal before consuming the nonce or changing the state, so a sealing
	// failure releases nothing and changes nothing.
	scopes := maps.Clone(s.scopes)
	scopes[req.Profile] = scopeState{
		rule:        next,
		payloadHash: hashPayload(signable),
	}
	sealed, err := sealCounterState(
		s.sealKey,
		s.pub,
		s.envelope.KMSKeyID,
		scopes,
	)
	if err != nil {
		return nil, fmt.Errorf("seal counter state: %w", err)
	}
	s.seen[nonce] = struct{}{}
	s.scopes = scopes
	sig := ed25519.Sign(s.key, signable)
	resp := &SignResponse{AttestedResponse: backend.AttestedResponse{
		Version:      backend.AttestedProtocol,
		Nonce:        bytes.Clone(req.Nonce),
		Signature:    sig,
		IssueCounter: issued,
	}, SealedState: sealed}
	if req.Profile != "" {
		resp.BindingSignature = ed25519.Sign(
			s.key,
			backend.AttestedResponseBinding(*req, sig, ""),
		)
	}
	return resp, nil
}

// opCertNextRefusal is the response error text for an opcert-next rule
// refusal. The signer host recognises these texts and maps all but the
// out-of-range one to a counter conflict.
func opCertNextRefusal(err error) string {
	for _, rule := range []error{
		opcertrule.ErrBelowFloor,
		opcertrule.ErrAboveIssued,
		opcertrule.ErrKESBackdated,
		opcertrule.ErrOutOfRange,
	} {
		if errors.Is(err, rule) {
			return rule.Error()
		}
	}
	return "request refused"
}

func (s *Service) install(
	key ed25519.PrivateKey,
	pub ed25519.PublicKey,
	env Envelope,
	sealKey []byte,
	restored *counterRecord,
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sameKey := bytes.Equal(s.pub, pub)
	clear(s.key)
	clear(s.sealKey)
	s.sealKey = bytes.Clone(sealKey)
	s.key = bytes.Clone(key)
	s.pub = bytes.Clone(pub)
	s.envelope = cloneEnvelope(env)
	if !sameKey {
		s.challenges = make(map[[requestNonceSize]byte]time.Time)
		s.challengeNextExpiry = time.Time{}
		s.seen = make(map[[requestNonceSize]byte]struct{})
		s.scopes = make(map[string]scopeState)
	}
	// Restore under the same lock as the install, so no Sign can run between
	// them. State only ever advances, and a scope's payload hash travels with
	// its counter: when the stored counter wins, so does its hash. At an equal
	// counter the hash already held stays, and a stored one fills a gap. The
	// floor, and the KES period at an equal last issue number, only rise.
	if restored != nil {
		scopes := maps.Clone(s.scopes)
		for name, stored := range restored.scopes {
			current, held := scopes[name]
			scopes[name] = mergeScope(current, held, stored)
		}
		s.scopes = scopes
	}
}

// mergeScope combines the counter state a service holds with a stored one,
// never lowering the issue number, the floor, or the recorded KES period.
func mergeScope(current scopeState, held bool, stored scopeState) scopeState {
	if !held {
		return stored
	}
	merged := current
	switch {
	case stored.rule.NextIssueNumber > current.rule.NextIssueNumber:
		merged = stored
	case stored.rule.NextIssueNumber == current.rule.NextIssueNumber:
		if current.payloadHash == nil {
			merged.payloadHash = stored.payloadHash
		}
		if stored.rule.LastIssued == current.rule.LastIssued {
			merged.rule.LastIssuedPeriod = max(
				current.rule.LastIssuedPeriod,
				stored.rule.LastIssuedPeriod,
			)
		}
	}
	merged.rule.Floor = max(current.rule.Floor, stored.rule.Floor)
	return merged
}

func (s *Service) deleteChallenge(
	challenge [requestNonceSize]byte,
	expires time.Time,
) {
	delete(s.challenges, challenge)
	if expires.Equal(s.challengeNextExpiry) {
		s.recalculateChallengeNextExpiry()
	}
}

func (s *Service) recalculateChallengeNextExpiry() {
	nextExpiry := time.Time{}
	for _, expires := range s.challenges {
		if nextExpiry.IsZero() || expires.Before(nextExpiry) {
			nextExpiry = expires
		}
	}
	s.challengeNextExpiry = nextExpiry
}

func (s *Service) purgeExpiredChallenges(now time.Time) {
	nextExpiry := time.Time{}
	for challenge, expires := range s.challenges {
		if !now.Before(expires) {
			delete(s.challenges, challenge)
			continue
		}
		if nextExpiry.IsZero() || expires.Before(nextExpiry) {
			nextExpiry = expires
		}
	}
	s.challengeNextExpiry = nextExpiry
}
