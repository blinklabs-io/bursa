// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package nitro

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/opcertrule"
)

const (
	// counterStateVersion names the sealed counter record. It is bound into
	// the AEAD additional data, so a record of another version is refused.
	// Version 3 holds one scope per served profile, each with the
	// opcert-next rule state and the hash of the payload last signed;
	// versions 1 and 2 still load, as the unprofiled scope.
	counterStateVersion = "bursa-nitro-counter/3"
	// counterStateVersionV2 is the record of a single counter and the hash of
	// the payload signed at it.
	counterStateVersionV2 = "bursa-nitro-counter/2"
	// counterStateVersionV1 is the oldest record, which holds no payload
	// hash. It still loads, and allows no re-sign at its counter.
	counterStateVersionV1 = "bursa-nitro-counter/1"
	// counterSealLabel separates the sealing key from the envelope's data key
	// use of the same KMS data key.
	counterSealLabel = "bursa-nitro-counter-seal/1"
	// maxSealedStateSize bounds a sealed counter state, as the Confidential
	// Space counter object is bounded. maxProfiles scopes at their widest
	// fit within it.
	maxSealedStateSize = 4096
	// maxProfiles bounds the profiles one enclave serves, so the sealed state
	// of every scope fits in maxSealedStateSize.
	maxProfiles = 8
	// maxProfileLength bounds a profile name, as the armory device does.
	maxProfileLength = 32
)

// validateProfileName applies the armory device's rule, which the
// Confidential Space workload applies too: 1 to 32 letters, digits and
// "._@-".
func validateProfileName(name string) error {
	if name == "" || len(name) > maxProfileLength {
		return fmt.Errorf(
			"profile name must be 1 to %d characters", maxProfileLength,
		)
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '@', c == '-':
		default:
			return fmt.Errorf("profile name %q has an invalid character", name)
		}
	}
	return nil
}

// scopeRecord is the plaintext of one scope in a sealed counter record.
type scopeRecord struct {
	NextIssueNumber  uint64 `json:"next_issue_number"`
	Floor            uint64 `json:"floor"`
	LastIssued       uint64 `json:"last_issued"`
	LastIssuedPeriod uint64 `json:"last_issued_period"`
	// PayloadHash is the SHA-256 of the exact 48-byte payload signed at
	// LastIssued.
	PayloadHash []byte `json:"payload_hash,omitempty"`
}

// counterState is the plaintext of the sealed counter record. A record exists
// only once a signature was issued, so its presence means a counter is known.
// Version 3 carries Scopes; versions 1 and 2 carry LastIssued and, from
// version 2, PayloadHash.
type counterState struct {
	Version     string                 `json:"version"`
	KeyHash     string                 `json:"key_hash"`
	LastIssued  uint64                 `json:"last_issued,omitempty"`
	PayloadHash []byte                 `json:"payload_hash,omitempty"`
	Scopes      map[string]scopeRecord `json:"scopes,omitempty"`
}

// payloadHashSize is the length of a SHA-256 digest.
const payloadHashSize = sha256.Size

// hashPayload returns the SHA-256 of an opcert payload. SHA-256 is already
// the enclave's hash for the sealing key and the additional data, so it adds
// no dependency, and the digest only has to be collision resistant: it sits
// inside the AEAD-sealed record, where the host can neither read nor forge it.
func hashPayload(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return sum[:]
}

// scopeState is the counter state of one served profile: the opcert-next
// rule state, and the hash of the payload signed at its last issue number.
// payloadHash is nil when the state came from a record that holds none, which
// allows no re-sign at that issue number.
type scopeState struct {
	rule        opcertrule.State
	payloadHash []byte
}

// counterRecord is an authenticated counter state: one scope per profile,
// with "" the unprofiled scope.
type counterRecord struct {
	scopes map[string]scopeState
}

// deriveSealKey derives the counter sealing key from the KMS data key. Only
// the enclave holds the data key, so only the enclave can seal or open state.
func deriveSealKey(dataKey []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, dataKey, nil, counterSealLabel, dataKeySize)
}

// counterAAD binds a sealed state to one pool key and KMS key.
func counterAAD(version string, pub []byte, kmsKeyID string) []byte {
	h := sha256.New()
	writeField := func(value []byte) {
		var size [4]byte
		binary.BigEndian.PutUint32(
			size[:],
			uint32(len(value)),
		) // #nosec G115 -- fields are memory-bounded
		h.Write(size[:])
		h.Write(value)
	}
	writeField([]byte(version))
	writeField(pub)
	writeField([]byte(kmsKeyID))
	return h.Sum(nil)
}

func counterGCM(sealKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(sealKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealCounterState returns nonce || AES-256-GCM(state) for the pool key.
func sealCounterState(
	sealKey, pub []byte,
	kmsKeyID string,
	scopes map[string]scopeState,
) ([]byte, error) {
	if len(scopes) == 0 || len(scopes) > maxProfiles {
		return nil, errors.New("counter state needs 1 to maxProfiles scopes")
	}
	records := make(map[string]scopeRecord, len(scopes))
	for name, scope := range scopes {
		if len(scope.payloadHash) != payloadHashSize {
			return nil, errors.New("counter state needs a payload hash")
		}
		records[name] = scopeRecord{
			NextIssueNumber:  scope.rule.NextIssueNumber,
			Floor:            scope.rule.Floor,
			LastIssued:       scope.rule.LastIssued,
			LastIssuedPeriod: scope.rule.LastIssuedPeriod,
			PayloadHash:      scope.payloadHash,
		}
	}
	gcm, err := counterGCM(sealKey)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(counterState{
		Version: counterStateVersion,
		KeyHash: backend.HashPublicKey(pub).String(),
		Scopes:  records,
	})
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate counter nonce: %w", err)
	}
	aad := counterAAD(counterStateVersion, pub, kmsKeyID)
	return gcm.Seal(nonce, nonce, plain, aad), nil
}

// openCounterState authenticates sealed and returns the record. The version
// is inside the ciphertext but bound into the additional data, so each known
// version is tried and the one that authenticates must match the record's own
// version field. Any failure wraps ErrCounterState.
func openCounterState(
	sealKey, pub []byte,
	kmsKeyID string,
	sealed []byte,
) (counterRecord, error) {
	if len(sealed) > maxSealedStateSize {
		return counterRecord{}, fmt.Errorf(
			"%w: state exceeds %d bytes",
			ErrCounterState,
			maxSealedStateSize,
		)
	}
	gcm, err := counterGCM(sealKey)
	if err != nil {
		return counterRecord{}, ErrCounterState
	}
	if len(sealed) < gcm.NonceSize() {
		return counterRecord{}, fmt.Errorf(
			"%w: state is truncated",
			ErrCounterState,
		)
	}
	nonce, ciphertext := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	var plain []byte
	var version string
	for _, candidate := range []string{counterStateVersion, counterStateVersionV2, counterStateVersionV1} {
		opened, err := gcm.Open(
			nil,
			nonce,
			ciphertext,
			counterAAD(candidate, pub, kmsKeyID),
		)
		if err == nil {
			plain, version = opened, candidate
			break
		}
	}
	if plain == nil {
		return counterRecord{}, fmt.Errorf(
			"%w: state is not authentic for this key",
			ErrCounterState,
		)
	}
	var state counterState
	if err := json.Unmarshal(plain, &state); err != nil {
		return counterRecord{}, fmt.Errorf("%w: %w", ErrCounterState, err)
	}
	if state.Version != version ||
		state.KeyHash != backend.HashPublicKey(pub).String() {
		return counterRecord{}, errors.Join(
			ErrCounterState,
			errors.New("state identity mismatch"),
		)
	}
	if version == counterStateVersion {
		return openScopes(state)
	}
	if len(state.Scopes) != 0 {
		return counterRecord{}, fmt.Errorf(
			"%w: %s state holds scopes",
			ErrCounterState,
			version,
		)
	}
	// A record from before profiles is the unprofiled scope. Every number up
	// to LastIssued was issued, so the next is the one after it. An earlier
	// enclave could issue math.MaxUint64, which has no successor: that scope
	// keeps it as the last issue number, and Sign refuses every request
	// after it.
	scope := scopeState{rule: opcertrule.State{
		NextIssueNumber: math.MaxUint64,
		LastIssued:      math.MaxUint64,
	}}
	if state.LastIssued != math.MaxUint64 {
		scope.rule = opcertrule.Record(
			opcertrule.State{}, state.LastIssued, 0,
		)
	}
	switch version {
	case counterStateVersionV2:
		if len(state.PayloadHash) != payloadHashSize {
			return counterRecord{}, fmt.Errorf(
				"%w: payload hash must be %d bytes",
				ErrCounterState,
				payloadHashSize,
			)
		}
		scope.payloadHash = state.PayloadHash
	case counterStateVersionV1:
		if len(state.PayloadHash) != 0 {
			return counterRecord{}, fmt.Errorf(
				"%w: version 1 state holds a payload hash",
				ErrCounterState,
			)
		}
	}
	return counterRecord{scopes: map[string]scopeState{"": scope}}, nil
}

// openScopes validates the scopes of a current-version record.
func openScopes(state counterState) (counterRecord, error) {
	if state.LastIssued != 0 || len(state.PayloadHash) != 0 {
		return counterRecord{}, fmt.Errorf(
			"%w: scoped state holds a single counter",
			ErrCounterState,
		)
	}
	if len(state.Scopes) == 0 || len(state.Scopes) > maxProfiles {
		return counterRecord{}, fmt.Errorf(
			"%w: state must hold 1 to %d scopes",
			ErrCounterState,
			maxProfiles,
		)
	}
	scopes := make(map[string]scopeState, len(state.Scopes))
	for name, scope := range state.Scopes {
		if name != "" {
			if err := validateProfileName(name); err != nil {
				return counterRecord{}, fmt.Errorf(
					"%w: %w", ErrCounterState, err,
				)
			}
		}
		if len(scope.PayloadHash) != payloadHashSize ||
			scope.NextIssueNumber == 0 ||
			scope.LastIssued >= scope.NextIssueNumber {
			return counterRecord{}, fmt.Errorf(
				"%w: scope %q is malformed",
				ErrCounterState,
				name,
			)
		}
		scopes[name] = scopeState{
			rule: opcertrule.State{
				NextIssueNumber:  scope.NextIssueNumber,
				Floor:            scope.Floor,
				LastIssued:       scope.LastIssued,
				LastIssuedPeriod: scope.LastIssuedPeriod,
			},
			payloadHash: scope.PayloadHash,
		}
	}
	return counterRecord{scopes: scopes}, nil
}
