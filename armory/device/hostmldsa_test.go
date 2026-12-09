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
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func mldsaHostKey(seed byte) *mldsa65.PrivateKey {
	s := [mldsa65.SeedSize]byte(bytes.Repeat([]byte{seed}, mldsa65.SeedSize))
	_, k := mldsa65.NewKeyFromSeed(&s)

	return k
}

func signerPub(t *testing.T, k crypto.Signer) []byte {
	t.Helper()

	pub, err := HostPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}

	return pub
}

// authenticateWith is authenticate for a host key of either algorithm.
func authenticateWith(
	t *testing.T,
	req SignRequest,
	k crypto.Signer,
	ch []byte,
) SignRequest {
	t.Helper()

	req.Challenge = ch
	req.HostKey = signerPub(t, k)

	sig, err := SignHost(k, RequestBinding(req))
	if err != nil {
		t.Fatal(err)
	}

	req.HostSignature = sig

	return req
}

// authAsSigner is authAs for a host key of either algorithm.
func authAsSigner(t *testing.T, s *Service, k crypto.Signer) error {
	t.Helper()

	c, err := s.challenge(struct{}{})
	if err != nil {
		t.Fatal(err)
	}

	binding := []byte("binding")

	sig, err := SignHost(k, binding)
	if err != nil {
		t.Fatal(err)
	}

	return s.authenticateHost(signerPub(t, k), sig, c.Challenge, binding)
}

// addHostKeySigned registers pub on the provisioning handler of s, signed by
// signer, which is already registered.
func addHostKeySigned(
	t *testing.T,
	s *Service,
	pub []byte,
	signer crypto.Signer,
) {
	t.Helper()

	h := s.ProvisioningHandler()

	code, b := rawPost(h, "/v1/challenge", []byte("{}"))
	if code != http.StatusOK {
		t.Fatalf("challenge: %d %s", code, b)
	}

	var ch ChallengeResponse
	if err := json.Unmarshal(b, &ch); err != nil {
		t.Fatal(err)
	}

	body, err := json.Marshal(HostKeyRequest{PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}

	if body, err = SignAdminRequest("/provision/host-key", body, signer, ch.Challenge); err != nil {
		t.Fatal(err)
	}

	if code, out := rawPost(h, "/provision/host-key", body); code != http.StatusOK {
		t.Fatalf("add host key: %d %s", code, out)
	}
}

// reload returns a service reading the host key list from chip.
func reload(t *testing.T, chip *fakeChip) *Service {
	t.Helper()

	s := New(&sync.Mutex{}, t.Logf)
	if err := s.SetChip(chip); err != nil {
		t.Fatal(err)
	}

	return s
}

func TestMLDSAHostKeyAuthorizesSigning(t *testing.T) {
	t.Parallel()

	k := mldsaHostKey(0x51)
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	registerHostKey(t, s, signerPub(t, k))

	if got := len(chip.bins[hostKeysID]); got != hostSlotListSize {
		t.Fatalf("stored list is %d bytes, want %d", got, hostSlotListSize)
	}

	req := authenticateWith(t, opcertRequest(t, s, chip, 1), k, challenge(t, s))
	if len(req.HostKey) != mldsa65.PublicKeySize ||
		len(req.HostSignature) != mldsa65.SignatureSize {
		t.Fatalf("host key %d bytes, signature %d", len(req.HostKey), len(req.HostSignature))
	}

	if r := postSign(t, s, req); r.Error != "" || len(r.Signature) == 0 {
		t.Fatalf("ML-DSA-65 authenticated request refused: %+v", r)
	}

	// the registration survives a restart
	s = reload(t, chip)

	r := postSign(
		t,
		s,
		authenticateWith(t, opcertRequest(t, s, chip, 2), k, challenge(t, s)),
	)
	if r.Error != "" {
		t.Fatalf("ML-DSA-65 host key lost across a restart: %+v", r)
	}
}

func TestMLDSAHostKeyRefusals(t *testing.T) {
	t.Parallel()

	k := mldsaHostKey(0x52)
	era := uint(6)

	cases := map[string]func(t *testing.T, req SignRequest, ch []byte) SignRequest{
		"flipped signature bit": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			req = authenticateWith(t, req, k, ch)
			req.HostSignature[len(req.HostSignature)/2] ^= 1

			return req
		},
		"truncated signature": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			req = authenticateWith(t, req, k, ch)
			req.HostSignature = req.HostSignature[:len(req.HostSignature)-1]

			return req
		},
		"Ed25519 signature": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			req = authenticateWith(t, req, k, ch)
			req.HostSignature = ed25519.Sign(testHostKey, RequestBinding(req))

			return req
		},
		"signature of another ML-DSA key": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			req = authenticateWith(t, req, k, ch)

			sig, err := SignHost(mldsaHostKey(0x53), RequestBinding(req))
			if err != nil {
				t.Fatal(err)
			}

			req.HostSignature = sig

			return req
		},
		"unregistered ML-DSA key": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			return authenticateWith(t, req, mldsaHostKey(0x53), ch)
		},
		"signature over another era": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			req = authenticateWith(t, req, k, ch)
			req.Era = &era

			return req
		},
		"signature over another payload": func(t *testing.T, req SignRequest, ch []byte) SignRequest {
			req = authenticateWith(t, req, k, ch)
			req.Payload = bytes.Clone(req.Payload[:47])

			return req
		},
	}

	for name, breakReq := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, chip := newTestService(t)
			provisionTestProfile(t, s)
			registerHostKey(t, s, signerPub(t, k))

			req := breakReq(t, opcertRequest(t, s, chip, 1), challenge(t, s))
			before := chip.signs

			r := postSign(t, s, req)
			if r.Error == "" || len(r.Signature) != 0 ||
				len(r.BindingSignature) != 0 {
				t.Fatalf("signed: %+v", r)
			}

			if chip.signs != before {
				t.Fatal("chip signed for a refused request")
			}
		})
	}
}

// TestMLDSAHostKeyRefusalIsTheSignatureCheck names the rule that refuses a
// forged request, so another guard cannot stand in for it.
func TestMLDSAHostKeyRefusalIsTheSignatureCheck(t *testing.T) {
	t.Parallel()

	k := mldsaHostKey(0x54)
	s, _ := newTestService(t)
	registerHostKey(t, s, signerPub(t, k))

	c, err := s.challenge(struct{}{})
	if err != nil {
		t.Fatal(err)
	}

	binding := []byte("binding")

	sig, err := SignHost(k, binding)
	if err != nil {
		t.Fatal(err)
	}

	sig[0] ^= 1

	err = s.authenticateHost(signerPub(t, k), sig, c.Challenge, binding)
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("forged ML-DSA-65 signature: %v", err)
	}

	// the forged request did not burn the challenge
	sig, err = SignHost(k, binding)
	if err != nil {
		t.Fatal(err)
	}

	if err = s.authenticateHost(signerPub(t, k), sig, c.Challenge, binding); err != nil {
		t.Fatalf("forgery consumed the challenge: %v", err)
	}
}

func TestHostKeyLengthIsValidated(t *testing.T) {
	t.Parallel()

	good := signerPub(t, mldsaHostKey(0x55))

	for name, key := range map[string][]byte{
		"empty":                  nil,
		"short Ed25519":          good[:31],
		"between key sizes":      good[:33],
		"truncated ML-DSA-65":    good[:len(good)-1],
		"oversized ML-DSA-65":    append(bytes.Clone(good), 0),
		"all-zero Ed25519":       make([]byte, ed25519.PublicKeySize),
		"ML-DSA-44 sized key":    make([]byte, 1312),
		"ML-DSA-87 sized key":    make([]byte, 2592),
		"Ed25519 key plus label": append(bytes.Clone(good[:32]), "x"...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, chip := newTestService(t)
			code, body := post(t, s, "/provision/host-key", HostKeyRequest{PublicKey: key})

			if code == http.StatusOK {
				t.Fatalf("%d-byte host key accepted: %s", len(key), body)
			}

			if _, ok := chip.bins[hostKeysID]; ok {
				t.Fatal("host key list written for a refused key")
			}
		})
	}

	s, _ := newTestService(t)
	if code, body := post(t, s, "/provision/host-key", HostKeyRequest{PublicKey: good}); code != http.StatusOK {
		t.Fatalf("valid ML-DSA-65 key refused: %d %s", code, body)
	}
}

func TestMixedHostKeyList(t *testing.T) {
	t.Parallel()

	pq := mldsaHostKey(0x56)
	s, chip := newTestService(t)
	provisionTestProfile(t, s)

	registerHostKey(t, s, hostPub(testHostKey))
	addHostKeySigned(t, s, signerPub(t, pq), testHostKey)
	addHostKeySigned(t, s, hostPub(testHostKey2), pq)

	if got := len(chip.bins[hostKeysID]); got != hostSlotListSize {
		t.Fatalf("stored list is %d bytes, want %d", got, hostSlotListSize)
	}

	if _, ok := chip.bins[hostKeysStageID]; ok {
		t.Fatal("host key write left its stage")
	}

	s = reload(t, chip)

	if got := len(s.hostKeys); got != 3 {
		t.Fatalf("reloaded %d host keys, want 3", got)
	}

	for i, k := range []crypto.Signer{testHostKey, pq, testHostKey2} {
		if err := authAsSigner(t, s, k); err != nil {
			t.Fatalf("key %d refused after reload: %v", i, err)
		}
	}

	// the first 32 bytes of an ML-DSA-65 key are not an Ed25519 key
	c, err := s.challenge(struct{}{})
	if err != nil {
		t.Fatal(err)
	}

	err = s.authenticateHost(signerPub(t, pq)[:ed25519.PublicKeySize], make([]byte, ed25519.SignatureSize), c.Challenge, []byte("binding"))
	if !errors.Is(err, errHostKeyUnknown) {
		t.Fatalf("prefix of a registered ML-DSA-65 key: %v", err)
	}

	if err = authAsSigner(t, s, scopeKey(0x57)); !errors.Is(err, errHostKeyUnknown) {
		t.Fatalf("unregistered Ed25519 key: %v", err)
	}

	// removing the last ML-DSA-65 key returns the list to the scoped format
	// older images read
	code, body := postAsSigner(t, s, "/provision/host-key/revoke", HostKeyRequest{PublicKey: signerPub(t, pq)}, testHostKey)
	if code != http.StatusOK {
		t.Fatalf("revoke: %d %s", code, body)
	}

	if got := len(chip.bins[hostKeysID]); got != hostListSize {
		t.Fatalf("stored list is %d bytes after the revoke, want %d", got, hostListSize)
	}

	s = reload(t, chip)

	for _, k := range []crypto.Signer{testHostKey, testHostKey2} {
		if err := authAsSigner(t, s, k); err != nil {
			t.Fatalf("Ed25519 key refused after the list shrank: %v", err)
		}
	}

	if err := authAsSigner(t, s, pq); err == nil {
		t.Fatal("revoked ML-DSA-65 key accepted")
	}
}

func postAsSigner(
	t *testing.T,
	s *Service,
	path string,
	req any,
	key crypto.Signer,
) (int, []byte) {
	t.Helper()

	h := s.ProvisioningHandler()

	code, b := rawPost(h, "/v1/challenge", []byte("{}"))
	if code != http.StatusOK {
		t.Fatalf("challenge: %d %s", code, b)
	}

	var ch ChallengeResponse
	if err := json.Unmarshal(b, &ch); err != nil {
		t.Fatal(err)
	}

	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}

	if body, err = SignAdminRequest(path, body, key, ch.Challenge); err != nil {
		t.Fatal(err)
	}

	return rawPost(h, path, body)
}

// TestLegacyHostKeyListUpgrades reads each list format an older image wrote,
// adds an ML-DSA-65 key and checks the older keys still verify.
func TestLegacyHostKeyListUpgrades(t *testing.T) {
	t.Parallel()

	pq := mldsaHostKey(0x58)

	formats := map[string]func(chip *fakeChip){
		"unscoped": func(chip *fakeChip) {
			list := make([]byte, hostKeysLen)
			copy(list, hostPub(testHostKey))
			chip.bins[hostKeysID] = list
		},
		"scoped": func(chip *fakeChip) {
			list := make([]byte, hostListSize)
			copy(list, hostPub(testHostKey))
			list[ed25519.PublicKeySize] = scopeImage
			chip.bins[hostKeysID] = list
		},
	}

	for name, seed := range formats {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, chip := newTestService(t)
			seed(chip)
			s = reload(t, chip)

			if err := authAsSigner(t, s, testHostKey); err != nil {
				t.Fatalf("legacy host key refused: %v", err)
			}

			code, body := postAsSigner(t, s, "/provision/host-key", HostKeyRequest{PublicKey: signerPub(t, pq)}, testHostKey)
			if code != http.StatusOK {
				t.Fatalf("add ML-DSA-65 key: %d %s", code, body)
			}

			if got := len(chip.bins[hostKeysID]); got != hostSlotListSize {
				t.Fatalf("stored list is %d bytes, want %d", got, hostSlotListSize)
			}

			s = reload(t, chip)

			for i, k := range []crypto.Signer{testHostKey, pq} {
				if err := authAsSigner(t, s, k); err != nil {
					t.Fatalf("key %d refused after the upgrade: %v", i, err)
				}
			}

			// an unscoped key keeps its legacy scope across the rewrite
			var kind byte

			for _, e := range s.hostEntries {
				if bytes.Equal(e.key, hostPub(testHostKey)) {
					kind = e.kind
				}
			}

			want := scopeImage
			if name == "unscoped" {
				want = scopeLegacy
			}

			if kind != want {
				t.Fatalf("Ed25519 key scope %d after the upgrade, want %d", kind, want)
			}
		})
	}
}

func TestStagedVersionedHostKeysAreAuthoritative(t *testing.T) {
	t.Parallel()

	pq := mldsaHostKey(0x59)

	// the canonical copy is the older list, the stage the upgrade in flight
	chip := newFakeChip()
	old := make([]byte, hostKeysLen)
	copy(old, hostPub(testHostKey))
	chip.bins[hostKeysID] = old

	chip.bins[hostKeysStageID] = encodeHostList([]hostEntry{
		{key: signerPub(t, pq), kind: scopeImage},
	})

	s := reload(t, chip)

	if err := authAsSigner(t, s, pq); err != nil {
		t.Fatalf("staged ML-DSA-65 key: %v", err)
	}

	if err := authAsSigner(t, s, testHostKey); err == nil {
		t.Fatal("superseded canonical key accepted")
	}
}

func TestVersionedHostKeyListCorruptionFailsClosed(t *testing.T) {
	t.Parallel()

	pq := mldsaHostKey(0x5a)
	valid := encodeHostList([]hostEntry{
		{key: signerPub(t, pq), kind: scopeImage},
		{key: hostPub(testHostKey), kind: scopeImage},
	})

	if len(valid) != hostSlotListSize {
		t.Fatalf("fixture is %d bytes, want %d", len(valid), hostSlotListSize)
	}

	second := hostSlotSize // the Ed25519 slot

	for name, corrupt := range map[string]func([]byte){
		"unknown slot version": func(b []byte) { b[0] = 1 },
		"unknown algorithm":    func(b []byte) { b[1] = 9 },
		"unused slot version":  func(b []byte) { b[3*hostSlotSize] = 0 },
		"unknown scope":        func(b []byte) { b[2] = 7 },
		"Ed25519 slot with trailing key bytes": func(b []byte) {
			b[second+hostSlotMetaSize+ed25519.PublicKeySize] = 1
		},
		"unused slot with a key": func(b []byte) {
			b[2*hostSlotSize+hostSlotMetaSize] = 1
		},
		"used slot without a key": func(b []byte) {
			clear(b[second+hostSlotMetaSize : second+hostSlotMetaSize+ed25519.PublicKeySize])
		},
		"truncated": func(b []byte) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			list := bytes.Clone(valid)
			corrupt(list)

			if name == "truncated" {
				list = list[:len(list)-1]
			}

			s, chip := newTestService(t)
			provisionTestProfile(t, s)
			chip.bins[hostKeysID] = list
			s = reload(t, chip)

			r := postSign(t, s, opcertRequest(t, s, chip, 1))
			if !strings.Contains(r.Error, errHostKeysBad.Error()) {
				t.Fatalf("corrupt versioned list did not fail closed: %+v", r)
			}
		})
	}

	// the valid fixture is accepted, so each refusal above is its own
	s := reload(t, &fakeChip{bins: map[uint32][]byte{hostKeysID: valid}, keys: map[uint32]ed25519.PrivateKey{}})
	if s.hostKeysBad || len(s.hostKeys) != 2 {
		t.Fatalf("valid versioned list: bad=%v keys=%d", s.hostKeysBad, len(s.hostKeys))
	}
}

func TestHostListFormatSizesDiffer(t *testing.T) {
	t.Parallel()

	sizes := map[int]bool{hostKeysLen: true, hostListSize: true, hostSlotListSize: true}
	if len(sizes) != 3 {
		t.Fatalf("host list formats share a size: %d %d %d", hostKeysLen, hostListSize, hostSlotListSize)
	}
}

// TestHostKeyFormatChangeInterruptionKeepsAuthentication drives the real
// transition between list formats through a power loss after the canonical
// object is deleted to change its size: the staged copy must carry the list.
func TestHostKeyFormatChangeInterruptionKeepsAuthentication(t *testing.T) {
	t.Parallel()

	pq := mldsaHostKey(0x5b)

	for name, start := range map[string]func() []byte{
		"unscoped to versioned": func() []byte {
			list := make([]byte, hostKeysLen)
			copy(list, hostPub(testHostKey))

			return list
		},
		"scoped to versioned": func() []byte {
			list := make([]byte, hostListSize)
			copy(list, hostPub(testHostKey))
			list[ed25519.PublicKeySize] = scopeImage

			return list
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			base := newFakeChip()
			base.bins[hostKeysID] = start()
			chip := &interruptedResizeChip{fakeChip: base}

			s := New(&sync.Mutex{}, t.Logf)
			if err := s.SetChip(chip); err != nil {
				t.Fatal(err)
			}

			if _, err := s.addHostKey(HostKeyRequest{PublicKey: signerPub(t, pq)}); err == nil {
				t.Fatal("interrupted resize reported success")
			}

			if _, ok := base.bins[hostKeysID]; ok {
				t.Fatal("the canonical list survived the interrupted resize")
			}

			s = reload(t, base)

			for i, k := range []crypto.Signer{testHostKey, pq} {
				if err := authAsSigner(t, s, k); err != nil {
					t.Errorf("key %d after the interrupted upgrade: %v", i, err)
				}
			}
		})
	}

	// the other direction: the last ML-DSA-65 key goes and the list shrinks
	t.Run("versioned to scoped", func(t *testing.T) {
		t.Parallel()

		base := newFakeChip()
		base.bins[hostKeysID] = encodeHostList([]hostEntry{
			{key: hostPub(testHostKey), kind: scopeImage},
			{key: signerPub(t, pq), kind: scopeImage},
		})
		chip := &interruptedResizeChip{fakeChip: base}

		s := New(&sync.Mutex{}, t.Logf)
		if err := s.SetChip(chip); err != nil {
			t.Fatal(err)
		}

		if _, err := s.revokeHostKey(HostKeyRequest{PublicKey: signerPub(t, pq)}); err == nil {
			t.Fatal("interrupted resize reported success")
		}

		s = reload(t, base)

		if err := authAsSigner(t, s, testHostKey); err != nil {
			t.Errorf("remaining key after the interrupted shrink: %v", err)
		}

		if err := authAsSigner(t, s, pq); err == nil {
			t.Error("revoked ML-DSA-65 key accepted after the interrupted shrink")
		}
	})
}
