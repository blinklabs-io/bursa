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

package device

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// hostKeysID holds the registered host public keys: maxHostKeys slots, an
	// all-zero key marking one unused.
	hostKeysID uint32 = 0x20e50021
	// hostKeysStageID makes replacing hostKeysID recoverable across power loss.
	// A valid staged list is authoritative until the canonical copy is written
	// and the stage is deleted.
	hostKeysStageID uint32 = 0x20e50024
)

const (
	maxHostKeys = 4
	// hostKeysLen is the size of the unscoped list older images wrote. The
	// current list has hostEntrySize bytes per slot, so the size tells the
	// formats apart.
	hostKeysLen = maxHostKeys * ed25519.PublicKeySize

	// A scoped slot is the key, a scope kind, the network id and the first
	// bytes of the SHA-256 of the chain label (zero without a label).
	chainTagSize  = 8
	hostEntrySize = ed25519.PublicKeySize + 2 + chainTagSize
	hostListSize  = maxHostKeys * hostEntrySize

	// A versioned slot is the format version, the key algorithm, the scope
	// as in a scoped slot, and the key padded with zeros to the largest key
	// size. A list holding a key that does not fit a scoped slot is written
	// in this format; a list of Ed25519 keys only keeps the smaller scoped
	// format, so an older image still reads it. The sizes of the three
	// formats differ, so the size tells them apart.
	hostSlotVersion  byte = 2
	hostSlotMetaSize      = 4 + chainTagSize
	hostSlotSize          = hostSlotMetaSize + mldsa65.PublicKeySize
	hostSlotListSize      = maxHostKeys * hostSlotSize

	scopeLegacy byte = 0 // written by an image that did not scope keys
	scopeImage  byte = 1 // trusted by images of one network and chain

	// challengeSize is the wire size of a challenge: 8 bytes of issue time
	// (Unix nanoseconds, big endian), 8 random bytes and a 16-byte MAC over
	// both under a key generated at boot.
	challengeSize = 32
	challengeTime = 8
	challengeBody = 16
	// challengeTTL is how long an issued challenge stays valid.
	challengeTTL = 60 * time.Second
)

// ChallengeResponse carries a one-time challenge for an authenticated
// signing request.
type ChallengeResponse struct {
	Version   string `json:"version"`
	Challenge []byte `json:"challenge"`
}

// HostKeyRequest adds or revokes a host public key.
type HostKeyRequest struct {
	HostAuth
	PublicKey []byte `json:"public_key"`
	// Scope names the scope a key is added for in a multi image: "testnet"
	// or a chain label such as "prime-mainnet". It is part of the signed
	// request. A single-scope image takes it empty or naming its own scope.
	Scope string `json:"scope,omitempty"`
}

// HostKeyResponse lists the registered host public keys.
type HostKeyResponse struct {
	HostKeys [][]byte `json:"host_keys"`
}

var (
	errHostKeyUnknown = errors.New("host key not registered")
	errHostKeysBad    = errors.New(
		"host key list unreadable; wipe the device to reset it",
	)
	errHostAuthMissing = errors.New("signing requires host authentication")
	// errLastHostKey refuses a revoke that would empty the key list: an
	// empty list is the bootstrap state, which accepts unsigned requests
	errLastHostKey = errors.New(
		"the last host key may not be revoked; wipe the device to return to the bootstrap state",
	)
)

// RequireHostAuth refuses every signing request that is not authenticated
// by a registered host key, including while none is registered.
func (s *Service) RequireHostAuth() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.requireHostAuth = true
}

// Host authentication modes, as hostAuthMode reports them.
const (
	hostAuthRequired  = "host auth: required"
	hostAuthBootstrap = "host auth: bootstrap, no host key registered, unsigned requests accepted"
	// a mainnet single-scope image signs only for a registered host key,
	// but takes its admin requests unsigned until the first is registered
	hostAuthBootstrapAdmin = "host auth: bootstrap, no host key registered, unsigned provisioning and wipe requests accepted; signing requires a host key"
	// a multi provisioning image takes the device's first host key unsigned
	hostAuthFirstKey = "host auth: required; no host key registered, the first host key is accepted unsigned"
	hostAuthBadList  = "host auth: host key list unreadable, authenticated requests refused until a restart reads a valid list or a device wipe"
)

// hostAuthMode reports, in one line, how the service authenticates requests
// with the host keys it holds now; the caller holds the service lock. Routes
// that never take host authentication, such as /v1/challenge and
// /wipe/device, are not covered.
func (s *Service) hostAuthMode() string {
	switch {
	case s.hostKeysBad:
		return hostAuthBadList
	case len(s.hostEntries) != 0:
		// a key of another scope also means unsigned requests are refused
		return hostAuthRequired
	case s.multi() && s.firstHostKeyOpen:
		return hostAuthFirstKey
	case s.multi():
		return hostAuthRequired
	case s.requireHostAuth:
		return hostAuthBootstrapAdmin
	default:
		return hostAuthBootstrap
	}
}

// hostEntry is one stored host key with the scope it was registered for.
type hostEntry struct {
	key     []byte
	kind    byte
	network uint8
	chain   [chainTagSize]byte
}

func chainTag(chain string) (tag [chainTagSize]byte) {
	if chain != "" {
		sum := sha256.Sum256([]byte(chain))
		copy(tag[:], sum[:])
	}

	return tag
}

// scopeEntry is the entry for key registered by this build.
func (s *Service) scopeEntry(key []byte) hostEntry {
	return hostEntry{
		key:     bytes.Clone(key),
		kind:    scopeImage,
		network: s.network,
		chain:   chainTag(s.chain),
	}
}

// trusts reports whether this build trusts, lists and may revoke e. A build
// serves the keys of its own network and chain. Legacy keys carry no scope
// and are served by every build but a mainnet one: the only devices holding
// them are testnet devices, and a mainnet build cannot tell which network
// they were registered for.
func (s *Service) trusts(e hostEntry) bool {
	if s.multi() {
		_, ok := s.entryScope(e)
		return ok
	}

	if e.kind == scopeLegacy {
		return !s.networkFixed || s.network != 1
	}

	return e.network == s.network && e.chain == chainTag(s.chain)
}

// setHostEntries stores entries and derives the keys this build serves.
func (s *Service) setHostEntries(entries []hostEntry) {
	s.hostEntries, s.hostKeys = entries, nil

	for _, e := range entries {
		if s.trusts(e) {
			s.hostKeys = append(s.hostKeys, e.key)
		}
	}
}

// loadHostKeys reads the host key list from chip. A valid staged replacement is
// authoritative. A missing canonical and stage means no host key is registered;
// an unreadable object refuses signing and every authenticated provisioning and
// wipe request until a restart reads a valid list or a device wipe resets it.
func (s *Service) loadHostKeys(chip Chip) error {
	s.setHostEntries(nil)
	s.hostKeysBad = false

	staged, err := chip.Exists(hostKeysStageID)
	if err != nil {
		return err
	}

	id := hostKeysID
	if staged {
		id = hostKeysStageID
	} else {
		ok, err := chip.Exists(hostKeysID)
		if err != nil || !ok {
			return err
		}
	}

	b, err := chip.ReadBinary(id)
	validSize := len(b) == hostListSize || len(b) == hostSlotListSize ||
		(id == hostKeysID && len(b) == hostKeysLen)
	if err != nil || !validSize {
		s.logf("host key list: unreadable (%d bytes, %v)", len(b), err)
		s.hostKeysBad = true

		return nil
	}

	var entries []hostEntry

	if len(b) == hostSlotListSize {
		entries, err = parseHostSlots(b)
	} else {
		entries, err = parseHostEntries(b)
	}

	if err != nil {
		s.logf("host key list: %v", err)
		s.hostKeysBad = true

		return nil
	}

	s.setHostEntries(entries)

	for _, k := range s.hostKeys {
		s.logf("host key %x", keyHash(k))
	}

	// the last key is never revoked and a wipe deletes the object, so a
	// present list with no key is not a valid empty list
	if len(entries) == 0 {
		s.logf("host key list: present but empty")
		s.hostKeysBad = true
	}

	return nil
}

// clock returns the current time, from the test hook when set.
func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}

	return time.Now()
}

// challengeMAC returns the MAC of a challenge body under the boot key.
func (s *Service) challengeMAC(body []byte) []byte {
	m := hmac.New(sha256.New, s.challengeKey)
	m.Write(body)

	return m.Sum(nil)[:challengeSize-challengeBody]
}

// challenge issues a one-time challenge. It is stateless: the challenge
// carries its issue time and a MAC under a key generated at boot, so no
// number of unauthenticated requests can evict or exhaust a challenge the
// host holds. Challenges expire after challengeTTL. Each request also forgets
// used challenges that have expired.
func (s *Service) challenge(struct{}) (ChallengeResponse, error) {
	if len(s.challengeKey) == 0 {
		k := make([]byte, 32)

		if _, err := rand.Read(k); err != nil {
			s.logf("challenge key: %v", err)
			return ChallengeResponse{}, errDevice
		}

		s.challengeKey = k
	}

	c := make([]byte, challengeSize)

	if _, err := rand.Read(c[challengeTime:challengeBody]); err != nil {
		s.logf("challenge: %v", err)
		return ChallengeResponse{}, errDevice
	}

	now := s.clock()
	s.purgeUsed(now)

	stamp := uint64(now.UnixNano()) //nolint:gosec // post-epoch time
	binary.BigEndian.PutUint64(c, stamp)
	copy(c[challengeBody:], s.challengeMAC(c[:challengeBody]))

	return ChallengeResponse{Version: Protocol, Challenge: c}, nil
}

// validateChallenge checks that challenge ch carries this boot's MAC, is
// younger than challengeTTL, was not issued in the future, and is unused.
func (s *Service) validateChallenge(ch []byte) error {
	errBad := errors.New("unknown or used challenge")

	if len(ch) != challengeSize || len(s.challengeKey) == 0 ||
		!hmac.Equal(ch[challengeBody:], s.challengeMAC(ch[:challengeBody])) {
		return errBad
	}

	now := s.clock()
	raw := binary.BigEndian.Uint64(ch)
	if raw > math.MaxInt64 {
		return errBad
	}

	issued := time.Unix(0, int64(raw)) //nolint:gosec // checked above

	if age := now.Sub(issued); age < 0 || age >= challengeTTL {
		return errBad
	}

	s.purgeUsed(now)

	var key [challengeSize]byte

	copy(key[:], ch)

	if _, used := s.usedChallenges[key]; used {
		return errBad
	}

	return nil
}

// takeChallenge validates and burns challenge ch. The used set drops entries
// once they expire. Encrypted provisioning burns a challenge after the AEAD
// opens but before the request is authorized, so a peer on the link can grow
// the set; each such request needs a proof from identityProof, whose rate
// limit bounds the growth.
func (s *Service) takeChallenge(ch []byte) error {
	if err := s.validateChallenge(ch); err != nil {
		return err
	}

	now := s.clock()
	var key [challengeSize]byte
	copy(key[:], ch)

	if s.usedChallenges == nil {
		s.usedChallenges = map[[challengeSize]byte]struct{}{}
	}

	s.usedChallenges[key] = struct{}{}
	s.usedOrder = append(
		s.usedOrder,
		usedChallenge{expires: now.Add(challengeTTL), key: key},
	)

	return nil
}

// usedChallenge is a burned challenge and when it may be forgotten.
type usedChallenge struct {
	expires time.Time
	key     [challengeSize]byte
}

// purgeUsed forgets used challenges that have expired. The queue is in use
// order and each entry expires challengeTTL after its use, never before its
// issue time plus challengeTTL, so the front expires first and the purge
// visits only the entries it drops.
func (s *Service) purgeUsed(now time.Time) {
	n := 0

	for n < len(s.usedOrder) && !now.Before(s.usedOrder[n].expires) {
		delete(s.usedChallenges, s.usedOrder[n].key)
		n++
	}

	if n == len(s.usedOrder) {
		s.usedOrder = nil
	} else {
		s.usedOrder = s.usedOrder[n:]
	}
}

// authenticate checks a signing request against the registered host keys:
// the key is registered, its signature covers the request and challenge, and
// the challenge is outstanding. The challenge is burned only after the
// signature verifies, so a forged request cannot use up a real one.
func (s *Service) authenticate(req SignRequest) error {
	_, err := s.authenticateHostScope(
		req.HostKey,
		req.HostSignature,
		req.Challenge,
		RequestBinding(req),
		func(sc Scope) error {
			if !s.multi() {
				return nil
			}

			// the key is authentic; in a multi image it must also be of the
			// scope of the profile it signs for. An unknown profile is refused
			// later as ever.
			if p, ok := s.profiles[req.Profile]; ok {
				if target, err := s.scopeOf(p.NetworkID, p.Name); err == nil &&
					target != sc {
					return errScopeMismatch
				}
			}

			return nil
		},
	)

	return err
}

// authenticateHost checks that hostKey is registered, that sig is its
// signature over binding, and that challenge is outstanding, burning it. With
// no host key registered for any network or chain it refuses when host
// authentication is required and accepts otherwise.
func (s *Service) authenticateHost(
	hostKey, sig, challenge, binding []byte,
) error {
	_, err := s.authenticateHostScope(hostKey, sig, challenge, binding, nil)

	return err
}

// authenticateHostScope is authenticateHost returning the scope of the key
// that authenticated the request: its registered scope in a multi image, the
// image's scope otherwise. authorize, when set, refuses a scope that may not
// make the request; it runs after the signature verifies and before the
// challenge is burned, so only an authorized request uses one up. A request
// accepted because no host key exists returns the image scope and no error.
func (s *Service) authenticateHostScope(
	hostKey, sig, challenge, binding []byte,
	authorize func(Scope) error,
) (Scope, error) {
	if s.hostKeysBad {
		return Scope{}, errHostKeysBad
	}

	if len(s.hostKeys) == 0 {
		if s.requireHostAuth {
			return Scope{}, errHostAuthMissing
		}

		// a key of another network or chain still means the device
		// refuses unauthenticated requests
		if len(s.hostEntries) == 0 {
			return s.imageScope(), nil
		}
	}

	registered := false

	for _, k := range s.hostKeys {
		if bytes.Equal(k, hostKey) {
			registered = true
			break
		}
	}

	if !registered {
		return Scope{}, errHostKeyUnknown
	}

	if !verifyHostSignature(hostKey, binding, sig) {
		return Scope{}, errors.New("host signature does not verify")
	}

	candidates := []Scope{s.imageScope()}

	if s.multi() {
		if candidates = s.hostKeyScopes(hostKey); len(candidates) == 0 {
			return Scope{}, errHostKeyUnknown
		}
	}

	// a key registered for several scopes acts under the first that allows
	// the request; the refusal reported is the first scope's
	sc := candidates[0]

	if authorize != nil {
		var refusal error

		for _, c := range candidates {
			err := authorize(c)
			if err == nil {
				sc, refusal = c, nil
				break
			}

			if refusal == nil {
				refusal = err
			}
		}

		if refusal != nil {
			return Scope{}, refusal
		}
	}

	if err := s.takeChallenge(challenge); err != nil {
		return Scope{}, err
	}

	return sc, nil
}

func validHostKey(k []byte) error {
	switch len(k) {
	case ed25519.PublicKeySize:
		if !strongEd25519Key(k) {
			return errors.New(
				"host key is not a canonical Ed25519 key outside the small-order subgroup",
			)
		}

		return nil
	case mldsa65.PublicKeySize:
		var pub mldsa65.PublicKey

		if err := pub.UnmarshalBinary(k); err != nil {
			return fmt.Errorf("host key is not an ML-DSA-65 public key: %w", err)
		}

		return nil
	}

	return errors.New(
		"host key must be a 32-byte Ed25519 or a 1952-byte ML-DSA-65 public key",
	)
}

// addHostKey registers a host key for this build's network and chain.
// Registering a key twice is not an error. The slots are shared by every
// network, so keys of other scopes count toward the limit.
func (s *Service) addHostKey(req HostKeyRequest) (HostKeyResponse, error) {
	if err := validHostKey(req.PublicKey); err != nil {
		return HostKeyResponse{}, err
	}

	if s.multi() {
		return s.addHostKeyMulti(req)
	}

	if req.Scope != "" && req.Scope != s.imageScope().Name() {
		return HostKeyResponse{}, fmt.Errorf(
			"this image serves the scope %s, not %q",
			s.imageScope().Name(),
			req.Scope,
		)
	}

	for _, k := range s.hostKeys {
		if bytes.Equal(k, req.PublicKey) {
			return HostKeyResponse{HostKeys: s.hostKeys}, nil
		}
	}

	if len(s.hostEntries) >= maxHostKeys {
		return HostKeyResponse{}, errors.New(
			"host key list is full; revoke a key first",
		)
	}

	return s.writeHostKeys(
		append(
			append([]hostEntry(nil), s.hostEntries...),
			s.scopeEntry(req.PublicKey),
		),
	)
}

// revokeHostKey removes a registered host key this build trusts; keys of
// other networks and chains are not visible to it. The last key of the device
// stays: an empty list is the bootstrap state, so only a device wipe empties
// it.
func (s *Service) revokeHostKey(req HostKeyRequest) (HostKeyResponse, error) {
	if s.multi() {
		return s.revokeHostKeyMulti(req)
	}

	entries := []hostEntry{}
	found := false

	for _, e := range s.hostEntries {
		if s.trusts(e) && bytes.Equal(e.key, req.PublicKey) {
			found = true
			continue
		}

		entries = append(entries, e)
	}

	if !found {
		return HostKeyResponse{}, errHostKeyUnknown
	}

	if len(entries) == 0 {
		return HostKeyResponse{}, errLastHostKey
	}

	return s.writeHostKeys(entries)
}

// writeHostKeys writes entries and serves them once the write reads back; an
// empty list deletes both copies. A failed write leaves the stored list
// unknown, so signing and every authenticated provisioning and wipe request
// are refused until a restart reads a valid list or a device wipe resets it.
// The list is always written in a scoped or versioned format, with legacy
// entries kept legacy.
func (s *Service) writeHostKeys(entries []hostEntry) (HostKeyResponse, error) {
	var err error

	if len(entries) == 0 {
		err = s.deleteHostKeys()
	} else {
		b := encodeHostList(entries)

		if err = s.writeHostKeyObject(hostKeysStageID, b); err == nil {
			if err = s.writeHostKeyObject(hostKeysID, b); err == nil {
				err = s.deleteHostKeyObject(hostKeysStageID)
			}
		}
	}

	if err != nil {
		s.logf("write host keys: %v", err)
		s.setHostEntries(nil)
		s.hostKeysBad = true
		s.logf("%s", s.hostAuthMode())

		return HostKeyResponse{}, errDevice
	}

	// a request signed while no host key existed was not checked, so its
	// challenge was not burned; a new challenge key voids every challenge
	// issued before the first host key, so none of them can replay
	if len(s.hostEntries) == 0 && len(entries) > 0 {
		s.challengeKey, s.usedChallenges, s.usedOrder = nil, nil, nil
	}

	s.setHostEntries(entries)
	s.hostKeysBad = false

	for _, k := range s.hostKeys {
		s.logf("host key %x", keyHash(k))
	}

	s.logf("%s", s.hostAuthMode())

	return HostKeyResponse{HostKeys: s.listedKeys()}, nil
}

// writeHostKeyObject writes and verifies one copy of the host key list.
func (s *Service) writeHostKeyObject(id uint32, b []byte) error {
	if err := s.chip.WriteBinary(id, b); err != nil {
		return err
	}

	got, err := s.chip.ReadBinary(id)
	if err == nil && !bytes.Equal(got, b) {
		err = errors.New("read back differs")
	}

	return err
}

// deleteHostKeys removes the key list object and checks it is gone, so a
// delete whose reply was lost still counts. Both copies must be gone before
// the device returns to the bootstrap state.
func (s *Service) deleteHostKeys() error {
	for _, id := range []uint32{hostKeysID, hostKeysStageID} {
		if err := s.deleteHostKeyObject(id); err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) deleteHostKeyObject(id uint32) error {
	delErr := s.chip.Delete(id)

	ok, err := s.chip.Exists(id)
	if err != nil {
		return err
	}

	if ok {
		if delErr == nil {
			delErr = errors.New("object still exists")
		}

		return delErr
	}

	return nil
}
