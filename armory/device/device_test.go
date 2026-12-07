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
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/armory/profile"
	"github.com/blinklabs-io/gouroboros/ledger"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/blake2b"
)

const testColdID uint32 = 0x20e50010

// testReward is the testnet reward address pinned in the test profile.
var testReward = "e0" + strings.Repeat("ee", 28)

// fakeChip is a software SE050: keys and binary objects by object ID.
type fakeChip struct {
	keys map[uint32]ed25519.PrivateKey
	bins map[uint32][]byte

	failWrite  bool
	failExists bool
	failImport bool
	// lostImportReply stores an imported key but reports a transport
	// error, as when the chip's answer is lost after the write
	lostImportReply bool
	// signs counts signatures made
	signs int
	// tornWrite stores only half of a binary write and reports success
	tornWrite bool
	// failDelete refuses deletes and keeps the object
	failDelete bool
	// failDeleteAfter, when non-zero, lets that many deletes succeed and
	// refuses the next one
	failDeleteAfter int
	deletes         int
	// failPublic fails the public key read of these objects
	failPublic map[uint32]bool
}

func newFakeChip() *fakeChip {
	c := &fakeChip{
		keys: map[uint32]ed25519.PrivateKey{},
		bins: map[uint32][]byte{},
	}
	c.keys[testColdID] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

	return c
}

func (c *fakeChip) Exists(id uint32) (bool, error) {
	if c.failExists {
		return false, errors.New("i2c failure")
	}

	_, k := c.keys[id]
	_, b := c.bins[id]

	return k || b, nil
}

func (c *fakeChip) GenerateEd25519(id uint32, _ bool) error {
	if ok, _ := c.Exists(id); ok {
		return errors.New("object exists")
	}

	_, priv, _ := ed25519.GenerateKey(nil)
	c.keys[id] = priv

	return nil
}

func (c *fakeChip) ImportEd25519(id uint32, seed []byte, _ bool) error {
	if c.failImport {
		return errors.New("i2c failure")
	}

	if ok, _ := c.Exists(id); ok {
		return errors.New("object exists")
	}

	c.keys[id] = ed25519.NewKeyFromSeed(seed)

	if c.lostImportReply {
		return errors.New("i2c failure after write")
	}

	return nil
}

func (c *fakeChip) PublicKeyEd25519(id uint32) (ed25519.PublicKey, error) {
	if c.failPublic[id] {
		return nil, errors.New("i2c failure")
	}

	k, ok := c.keys[id]

	if !ok {
		return nil, errors.New("no key")
	}

	return k.Public().(ed25519.PublicKey), nil
}

func (c *fakeChip) SignEd25519(id uint32, msg []byte) ([]byte, error) {
	k, ok := c.keys[id]

	if !ok {
		return nil, errors.New("no key")
	}

	if id != profile.IdentityKeyID {
		c.signs++
	}

	return ed25519.Sign(k, msg), nil
}

func (c *fakeChip) WriteBinary(id uint32, data []byte) error {
	if c.failWrite {
		return errors.New("i2c failure")
	}

	if c.tornWrite {
		data = data[:len(data)/2]
	}

	c.bins[id] = bytes.Clone(data)
	return nil
}

func (c *fakeChip) Delete(id uint32) error {
	if c.failDelete ||
		c.failDeleteAfter != 0 && c.deletes >= c.failDeleteAfter {
		return errors.New("i2c failure")
	}

	c.deletes++

	delete(c.bins, id)
	delete(c.keys, id)

	return nil
}

func (c *fakeChip) ReadBinary(id uint32) ([]byte, error) {
	b, ok := c.bins[id]

	if !ok {
		return nil, errors.New("no object")
	}

	return bytes.Clone(b), nil
}

func newTestService(t *testing.T) (*Service, *fakeChip) {
	t.Helper()

	chip := newFakeChip()
	s := New(&sync.Mutex{}, t.Logf)

	if err := s.SetChip(chip); err != nil {
		t.Fatal(err)
	}

	return s, chip
}

func post(t *testing.T, s *Service, path string, req any) (int, []byte) {
	t.Helper()

	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if AdminRouteContainsSecrets(path) && testRequestContainsSecrets(path, b) {
		b = encryptAdminTestRequest(t, s, path, b)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, jsonRequest(path, bytes.NewReader(b)))

	return w.Code, w.Body.Bytes()
}

func testRequestContainsSecrets(route string, body []byte) bool {
	mk := adminRequests[route]
	if mk == nil {
		return false
	}
	req := mk()
	if err := json.Unmarshal(body, req); err != nil {
		return false
	}
	holder := req.(secretHolder)
	for _, secret := range holder.secrets() {
		if len(*secret) != 0 {
			return true
		}
	}

	return false
}

func encryptAdminTestRequest(
	t *testing.T,
	s *Service,
	route string,
	body []byte,
) []byte {
	t.Helper()

	chip, ok := s.chip.(*fakeChip)
	if !ok {
		t.Fatal("test service does not use a fake chip")
	}
	failExists := chip.failExists
	chip.failExists = false
	defer func() { chip.failExists = failExists }()
	if _, ok = chip.keys[profile.IdentityKeyID]; !ok {
		chip.keys[profile.IdentityKeyID] = ed25519.NewKeyFromSeed(
			bytes.Repeat([]byte{0x79}, ed25519.SeedSize),
		)
	}
	code, response := post(t, s, "/v1/challenge", struct{}{})
	if code != http.StatusOK {
		t.Fatalf("admin channel challenge: %d %s", code, response)
	}
	var challenge ChallengeResponse
	if err := json.Unmarshal(response, &challenge); err != nil {
		t.Fatal(err)
	}
	hostPrivate, err := ecdh.X25519().NewPrivateKey(
		bytes.Repeat([]byte{0x71}, x25519KeySize),
	)
	if err != nil {
		t.Fatal(err)
	}
	proofRequest := IdentityProofRequest{
		Version:       Protocol,
		Route:         route,
		Challenge:     challenge.Challenge,
		HostPublicKey: hostPrivate.PublicKey().Bytes(),
	}
	code, response = post(t, s, RouteIdentityProof, proofRequest)
	if code != http.StatusOK {
		t.Fatalf("admin channel identity proof: %d %s", code, response)
	}
	var proof IdentityProofResponse
	if err = json.Unmarshal(response, &proof); err != nil {
		t.Fatal(err)
	}
	identity, err := s.chip.PublicKeyEd25519(profile.IdentityKeyID)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := NewAdminChannel(
		route,
		identity,
		proofRequest,
		proof,
		hostPrivate,
	)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := channel.Seal(body)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(encrypted)
	if err != nil {
		t.Fatal(err)
	}

	return wire
}

func provisionTestProfile(t *testing.T, s *Service) ProvisionResponse {
	t.Helper()

	chain := uint64(3)
	code, body := post(t, s, "/provision/profile", ProvisionRequest{
		Name: "otg@preview", Slot: 0, ColdKeyID: testColdID, ChainCounter: &chain,
		RewardAccount: testReward,
	})

	if code != http.StatusOK {
		t.Fatalf("provision: %d %s", code, body)
	}

	var resp ProvisionResponse

	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}

	return resp
}

func hashHex(pub []byte) string {
	h := keyHash(pub)
	return hex.EncodeToString(h[:])
}

func nonce(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func sign(t *testing.T, s *Service, req SignRequest) SignResponse {
	t.Helper()

	req.Version = Protocol

	code, body := post(t, s, "/v1/sign", req)

	if code != http.StatusOK {
		t.Fatalf("sign: %d %s", code, body)
	}

	var resp SignResponse

	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(resp.Nonce, req.Nonce) || resp.Version != Protocol {
		t.Fatalf("response does not echo version and nonce: %+v", resp)
	}

	return resp
}

func TestProvisionProfile(t *testing.T) {
	s, chip := newTestService(t)
	resp := provisionTestProfile(t, s)

	p := profile.Profile{Slot: 0}

	for _, id := range []uint32{p.OwnerKeyID(), p.RecordID()} {
		if ok, _ := chip.Exists(id); !ok {
			t.Fatalf("object %#08x not created", id)
		}
	}

	owner, _ := chip.PublicKeyEd25519(p.OwnerKeyID())

	if !bytes.Equal(resp.OwnerPublicKey, owner) {
		t.Fatal("response owner key differs from chip")
	}

	rec, _ := chip.ReadBinary(p.RecordID())
	got, err := profile.Decode(rec)

	if err != nil || !got.FloorSet || got.OpCertFloor != 3 ||
		got.ColdKeyID != testColdID ||
		got.RewardAccount != testReward {
		t.Fatalf("record %+v, %v", got, err)
	}

	for name, req := range map[string]ProvisionRequest{
		"same slot":     {Name: "other", Slot: 0, ColdKeyID: testColdID},
		"same name":     {Name: "otg@preview", Slot: 1, ColdKeyID: 0x20e50011},
		"same cold key": {Name: "other", Slot: 1, ColdKeyID: testColdID},
		"no cold key":   {Name: "other", Slot: 1, ColdKeyID: 0x20e50011},
		"bad cold id":   {Name: "other", Slot: 1, ColdKeyID: 0x20e50300},
		"bad reward":    {Name: "other", Slot: 1, ColdKeyID: 0x20e50011, RewardAccount: "e1" + strings.Repeat("ee", 28)},
	} {
		if code, _ := post(t, s, "/provision/profile", req); code == http.StatusOK {
			t.Errorf("%s: provisioned", name)
		}
	}
}

func TestProvisionProfileKeepsExistingKeys(t *testing.T) {
	s, chip := newTestService(t)
	p := profile.Profile{Slot: 0}

	// a key left by an interrupted provisioning is reused, never replaced
	_ = chip.GenerateEd25519(p.OwnerKeyID(), false)
	before, _ := chip.PublicKeyEd25519(p.OwnerKeyID())

	resp := provisionTestProfile(t, s)

	if !bytes.Equal(resp.OwnerPublicKey, before) {
		t.Fatal("existing owner key replaced")
	}
}

func TestProvisionIdentity(t *testing.T) {
	s, chip := newTestService(t)

	code, first := post(t, s, "/provision/identity", struct{}{})

	if code != http.StatusOK {
		t.Fatalf("%d %s", code, first)
	}

	_, second := post(t, s, "/provision/identity", struct{}{})

	if !bytes.Equal(first, second) {
		t.Fatal("identity key changed on second call")
	}

	pub, _ := chip.PublicKeyEd25519(profile.IdentityKeyID)

	var resp IdentityResponse

	if err := json.Unmarshal(first, &resp); err != nil ||
		!bytes.Equal(resp.PublicKey, pub) {
		t.Fatalf("identity response %s", first)
	}
}

func testIdentityProofRequest(t *testing.T, s *Service) IdentityProofRequest {
	t.Helper()

	code, body := post(t, s, "/v1/challenge", struct{}{})
	if code != http.StatusOK {
		t.Fatalf("challenge: %d %s", code, body)
	}
	var challenge ChallengeResponse
	if err := json.Unmarshal(body, &challenge); err != nil {
		t.Fatal(err)
	}
	hostPrivate, err := ecdh.X25519().NewPrivateKey(
		bytes.Repeat([]byte{0x91}, x25519KeySize),
	)
	if err != nil {
		t.Fatal(err)
	}

	return IdentityProofRequest{
		Version:       Protocol,
		Route:         RouteProvisionCold,
		Challenge:     challenge.Challenge,
		HostPublicKey: hostPrivate.PublicKey().Bytes(),
	}
}

func TestIdentityProofAttestsAdminChannel(t *testing.T) {
	t.Parallel()

	s, _ := newTestService(t)
	code, body := post(t, s, RouteProvisionIdentity, IdentityRequest{})
	if code != http.StatusOK {
		t.Fatalf("provision identity: %d %s", code, body)
	}

	req := testIdentityProofRequest(t, s)
	code, body = post(t, s, RouteIdentityProof, req)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}

	var resp IdentityProofResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}

	if resp.Version != Protocol {
		t.Fatalf("version = %q, want %q", resp.Version, Protocol)
	}

	if !ed25519.Verify(
		resp.PublicKey,
		IdentityBinding(
			req,
			resp.PublicKey,
			resp.EncryptionPublicKey,
			resp.KEMPublicKey,
		),
		resp.Attestation,
	) {
		t.Fatal("identity attestation does not verify")
	}

	tampered := req
	tampered.Route = RouteProvisionProfile

	if ed25519.Verify(
		resp.PublicKey,
		IdentityBinding(
			tampered,
			resp.PublicKey,
			resp.EncryptionPublicKey,
			resp.KEMPublicKey,
		),
		resp.Attestation,
	) {
		t.Fatal("identity attestation verifies for another nonce")
	}
}

func TestIdentityProofRejectsOversizedChallenge(t *testing.T) {
	t.Parallel()

	s, _ := newTestService(t)
	code, body := post(t, s, RouteProvisionIdentity, IdentityRequest{})
	if code != http.StatusOK {
		t.Fatalf("provision identity: %d %s", code, body)
	}
	req := testIdentityProofRequest(t, s)
	req.Challenge = make([]byte, challengeSize+1)
	code, body = post(
		t,
		s,
		RouteIdentityProof,
		req,
	)
	if code != http.StatusBadRequest ||
		!strings.Contains(string(body), "unknown or used challenge") {
		t.Fatalf("oversized identity challenge: %d %s", code, body)
	}
}

func TestIdentityProofRateLimitBoundsChipWork(t *testing.T) {
	t.Parallel()

	s, _ := newTestService(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	code, body := post(t, s, RouteProvisionIdentity, IdentityRequest{})
	if code != http.StatusOK {
		t.Fatalf("provision identity: %d %s", code, body)
	}
	req := testIdentityProofRequest(t, s)
	for range identityProofBurst {
		code, body = post(t, s, RouteIdentityProof, req)
		if code != http.StatusOK {
			t.Fatalf("identity proof within burst: %d %s", code, body)
		}
	}
	code, body = post(t, s, RouteIdentityProof, req)
	if code != http.StatusBadRequest ||
		!strings.Contains(string(body), errIdentityProofBusy.Error()) {
		t.Fatalf("identity proof over burst: %d %s", code, body)
	}

	now = now.Add(identityProofWindow)
	code, body = post(t, s, RouteIdentityProof, req)
	if code != http.StatusOK {
		t.Fatalf("identity proof after window: %d %s", code, body)
	}
}

func TestIdentityProofDoesNotCreateIdentity(t *testing.T) {
	t.Parallel()

	s, chip := newTestService(t)
	req := testIdentityProofRequest(t, s)
	code, body := post(
		t,
		s,
		RouteIdentityProof,
		req,
	)

	if code != http.StatusBadRequest ||
		!strings.Contains(string(body), errIdentityNotProvisioned.Error()) {
		t.Fatalf("identity proof before provisioning: %d %s", code, body)
	}

	if _, err := chip.PublicKeyEd25519(profile.IdentityKeyID); err == nil {
		t.Fatal("identity proof created an identity key")
	}
}

func TestInventory(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	post(t, s, "/provision/identity", struct{}{})

	code, body := post(
		t,
		s,
		"/v1/inventory",
		InventoryRequest{Nonce: nonce(1), Profile: "otg@preview"},
	)

	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}

	var inv Inventory

	if err := json.Unmarshal(body, &inv); err != nil {
		t.Fatal(err)
	}

	if inv.Version != Protocol || len(inv.Keys) != 2 {
		t.Fatalf("inventory %+v", inv)
	}

	p := profile.Profile{Slot: 0, ColdKeyID: testColdID}

	for i, want := range []struct {
		role string
		id   uint32
	}{{"pool", p.ColdKeyID}, {"stake", p.OwnerKeyID()}} {
		pub, _ := chip.PublicKeyEd25519(want.id)

		if inv.Keys[i].Role != want.role ||
			!bytes.Equal(inv.Keys[i].PublicKey, pub) {
			t.Fatalf("key %d = %+v, want %s", i, inv.Keys[i], want.role)
		}
	}

	identity, _ := chip.PublicKeyEd25519(profile.IdentityKeyID)

	if !ed25519.Verify(
		identity,
		InventoryBindingForProfile(nonce(1), "otg@preview", inv.Keys),
		inv.Attestation,
	) {
		t.Fatal("attestation does not verify under the identity key")
	}

	if ed25519.Verify(
		identity,
		InventoryBindingForProfile(nonce(2), "otg@preview", inv.Keys),
		inv.Attestation,
	) {
		t.Fatal("attestation verifies for another nonce")
	}

	if ed25519.Verify(
		identity,
		InventoryBindingForProfile(nonce(1), "otg@mainnet", inv.Keys),
		inv.Attestation,
	) {
		t.Fatal("attestation verifies for another profile")
	}

	if code, _ := post(t, s, "/v1/inventory", InventoryRequest{Nonce: nonce(1), Profile: "nope"}); code == http.StatusOK {
		t.Fatal("inventory for unknown profile")
	}
}

func TestInventoryNeedsIdentity(t *testing.T) {
	s, _ := newTestService(t)
	provisionTestProfile(t, s)

	if code, _ := post(t, s, "/v1/inventory", InventoryRequest{Nonce: nonce(1), Profile: "otg@preview"}); code == http.StatusOK {
		t.Fatal("inventory without an identity key")
	}
}

// certBody is a testnet body paid by an off-device wallet that carries certs.
func certBody(certs ...[]any) []byte {
	payer := append([]byte{0x60}, bytes.Repeat([]byte{0xc3}, 28)...)

	b, err := cbor.Marshal(map[uint64]any{
		0: []any{[]any{make([]byte, 32), uint64(0)}},
		1: []any{[]any{payer, uint64(5_000_000)}},
		2: uint64(200_000),
		3: uint64(90_000_000),
		4: certs,
	})
	if err != nil {
		panic(err)
	}

	return b
}

func retirement(
	pool [28]byte,
) []any {
	return []any{uint64(4), pool[:], uint64(900)}
}

func regDeleg(owner, pool [28]byte) []any {
	return []any{
		uint64(11),
		[]any{uint64(0), owner[:]},
		pool[:],
		uint64(2_000_000),
	}
}

func TestSignTxBody(t *testing.T) {
	s, chip := newTestService(t)
	resp := provisionTestProfile(t, s)
	cold, _ := chip.PublicKeyEd25519(testColdID)
	pool, owner := keyHash(cold), keyHash(resp.OwnerPublicKey)

	for _, c := range []struct {
		role string
		pub  []byte
		body []byte
	}{
		{"pool", cold, certBody(retirement(pool))},
		{"stake", resp.OwnerPublicKey, certBody(regDeleg(owner, pool))},
	} {
		r := sign(t, s, SignRequest{
			Purpose: "tx-body", KeyHash: hashHex(c.pub), Role: c.role,
			Nonce: []byte(
				c.role,
			), Payload: c.body, Profile: "otg@preview", Era: conwayEra(),
		})

		if r.Error != "" {
			t.Fatalf("%s refused: %s", c.role, r.Error)
		}

		hash := blake2b.Sum256(c.body)

		if !ed25519.Verify(c.pub, hash[:], r.Signature) {
			t.Fatalf("%s signature is not over blake2b-256(body)", c.role)
		}
	}

	body := certBody(retirement(pool))
	hash := blake2b.Sum256(body)

	for name, req := range map[string]SignRequest{
		"policy refuses": {
			Purpose: "tx-body", KeyHash: hashHex(cold), Role: "pool",
			Payload: certBody(retirement([28]byte{1})), Era: conwayEra(),
		},
		"key hash of another role": {
			Purpose: "tx-body", KeyHash: hashHex(cold), Role: "stake",
			Payload: body, Era: conwayEra(),
		},
		"payment role": {
			Purpose: "tx-body", KeyHash: hashHex(cold), Role: "payment",
			Payload: body, Era: conwayEra(),
		},
		"no era":  {Purpose: "tx-body", KeyHash: hashHex(cold), Role: "pool", Payload: body},
		"tx-hash": {Purpose: "tx-hash", KeyHash: hashHex(cold), Role: "pool", Payload: hash[:]},
		"opcert":  {Purpose: "opcert", KeyHash: hashHex(cold), Role: "pool", Payload: make([]byte, 48)},
		"cip8":    {Purpose: "cip8", KeyHash: hashHex(cold), Role: "pool", Payload: []byte{1}},
	} {
		req.Profile = "otg@preview"
		req.Nonce = []byte(name)

		if r := sign(t, s, req); r.Error == "" || r.Signature != nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestRewardAccountChange(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	next := "e0" + strings.Repeat("dd", 28)

	if code, body := post(t, s, "/provision/reward", RewardRequest{Profile: "otg@preview", RewardAccount: next}); code != http.StatusOK {
		t.Fatalf("change: %d %s", code, body)
	}

	rec, _ := chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())

	if p, _ := profile.Decode(rec); p.RewardAccount != next ||
		p.OpCertFloor != 3 {
		t.Fatalf("record after change: %+v", p)
	}

	if s.profiles["otg@preview"].RewardAccount != next {
		t.Fatal("cached profile not updated")
	}

	for name, req := range map[string]RewardRequest{
		"mainnet on testnet profile": {Profile: "otg@preview", RewardAccount: "e1" + strings.Repeat("dd", 28)},
		"unknown profile":            {Profile: "nope", RewardAccount: next},
		"empty":                      {Profile: "otg@preview"},
	} {
		if code, _ := post(t, s, "/provision/reward", req); code == http.StatusOK {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignRefusesReplayedNonce(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	cold, _ := chip.PublicKeyEd25519(testColdID)
	req := SignRequest{
		Purpose: "tx-body", KeyHash: hashHex(cold), Role: "pool",
		Nonce: nonce(9), Payload: certBody(retirement(keyHash(cold))),
		Profile: "otg@preview", Era: conwayEra(),
	}

	if r := sign(t, s, req); r.Error != "" {
		t.Fatalf("first: %s", r.Error)
	}

	if r := sign(t, s, req); r.Error == "" {
		t.Fatal("replayed nonce signed")
	}
}

func TestNonceRingEvicts(t *testing.T) {
	var r nonceRing

	for i := range nonceRingSize + 1 {
		if !r.add([]byte{byte(i), byte(i >> 8)}) {
			t.Fatalf("nonce %d refused", i)
		}
	}

	if !r.add([]byte{0, 0}) {
		t.Fatal("oldest nonce still remembered after the ring wrapped")
	}

	last := nonceRingSize

	if r.add([]byte{byte(last), byte(last >> 8)}) {
		t.Fatal("recent nonce accepted twice")
	}
}

func opCertPayload(kes []byte, chain, period uint64) []byte {
	p := bytes.Clone(kes)
	p = binary.BigEndian.AppendUint64(p, chain)

	return binary.BigEndian.AppendUint64(p, period)
}

func TestOpCertNext(t *testing.T) {
	s, chip := newTestService(t)
	owner := provisionTestProfile(t, s).OwnerPublicKey

	cold, _ := chip.PublicKeyEd25519(testColdID)
	kes := bytes.Repeat([]byte{0x4b}, 32)

	r := sign(t, s, SignRequest{
		Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
		Nonce: nonce(
			1,
		), Payload: opCertPayload(kes, 3, 1100), Profile: "otg@preview",
	})

	if r.Error != "" || r.IssueCounter == nil || *r.IssueCounter != 4 {
		t.Fatalf("response %+v", r)
	}

	if !ed25519.Verify(cold, opCertPayload(kes, 4, 1100), r.Signature) {
		t.Fatal("signature is not over kes_vkey || issue || period")
	}

	// the pool forged with the counter the device issued
	r = sign(t, s, SignRequest{
		Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
		Nonce: nonce(
			2,
		), Payload: opCertPayload(kes, 4, 1100), Profile: "otg@preview",
	})

	if r.Error != "" || *r.IssueCounter != 5 {
		t.Fatalf("response %+v", r)
	}

	r = sign(t, s, SignRequest{
		Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
		Nonce: nonce(
			3,
		), Payload: opCertPayload(kes, 5, 1100), Profile: "otg@preview",
	})

	if r.Error != "" || *r.IssueCounter != 6 {
		t.Fatalf("response %+v", r)
	}

	rec, _ := chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())

	if p, _ := profile.Decode(rec); p.OpCertFloor != 5 || p.LastIssued != 6 {
		t.Fatalf("floor and issued counter not persisted: %+v", p)
	}

	for name, req := range map[string]SignRequest{
		"below floor":  {Role: "pool", KeyHash: hashHex(cold), Payload: opCertPayload(kes, 4, 1100)},
		"short":        {Role: "pool", KeyHash: hashHex(cold), Payload: make([]byte, 40)},
		"non-pool key": {Role: "stake", KeyHash: hashHex(owner), Payload: opCertPayload(kes, 5, 1100)},
	} {
		req.Purpose = "opcert-next"
		req.Profile = "otg@preview"
		req.Nonce = []byte(name)

		if r := sign(t, s, req); r.Error == "" {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestOpCertNextRefusesChainAboveIssued(t *testing.T) {
	t.Parallel()

	s, chip := newTestService(t)
	provisionTestProfile(t, s)

	cold, _ := chip.PublicKeyEd25519(testColdID)
	kes := bytes.Repeat([]byte{0x4b}, 32)
	req := func(n byte, chain uint64) SignRequest {
		return SignRequest{
			Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
			Nonce: nonce(
				n,
			), Payload: opCertPayload(kes, chain, 1100), Profile: "otg@preview",
		}
	}
	record := func() profile.Profile {
		rec, _ := chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())
		p, err := profile.Decode(rec)
		if err != nil {
			t.Fatal(err)
		}

		return p
	}

	// the provisioned floor is 3 and nothing is issued yet: no bound
	if r := sign(t, s, req(1, 3)); r.Error != "" || *r.IssueCounter != 4 {
		t.Fatalf("first issue: %+v", r)
	}

	before := record()

	// the ledger only has counters the device issued, so 5 is not on chain
	r := sign(t, s, req(2, 5))

	if r.Error == "" || r.Signature != nil || r.IssueCounter != nil {
		t.Fatalf("chain above the issued counter signed: %+v", r)
	}

	if after := record(); after != before {
		t.Fatalf("refusal changed the record: %+v -> %+v", before, after)
	}

	if r = sign(t, s, req(3, 4)); r.Error != "" || *r.IssueCounter != 5 {
		t.Fatalf("chain at the issued counter: %+v", r)
	}
}

func TestOpCertNextOldRecordUnbounded(t *testing.T) {
	t.Parallel()

	s, chip := newTestService(t)
	provisionTestProfile(t, s)

	cold, _ := chip.PublicKeyEd25519(testColdID)
	kes := bytes.Repeat([]byte{0x4b}, 32)

	// a record written before the issued counter existed carries only the floor
	rec, _ := chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())
	p, err := profile.Decode(rec)

	if err != nil || p.LastIssued != 0 || !p.FloorSet {
		t.Fatalf("provisioned record %+v, %v", p, err)
	}

	r := sign(t, s, SignRequest{
		Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
		Nonce: nonce(
			1,
		), Payload: opCertPayload(kes, 50, 1100), Profile: "otg@preview",
	})

	if r.Error != "" || *r.IssueCounter != 51 {
		t.Fatalf("unset issued counter bounded the chain counter: %+v", r)
	}

	rec, _ = chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())

	if p, _ = profile.Decode(rec); p.LastIssued != 51 || p.OpCertFloor != 50 {
		t.Fatalf("first opcert-next did not set the issued counter: %+v", p)
	}
}

func TestFloorResetClearsIssued(t *testing.T) {
	t.Parallel()

	s, chip := newTestService(t)
	provisionTestProfile(t, s)

	cold, _ := chip.PublicKeyEd25519(testColdID)
	kes := bytes.Repeat([]byte{0x4b}, 32)
	req := func(n byte, chain uint64) SignRequest {
		return SignRequest{
			Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
			Nonce: nonce(
				n,
			), Payload: opCertPayload(kes, chain, 1100), Profile: "otg@preview",
		}
	}

	if r := sign(t, s, req(1, 9)); r.Error != "" {
		t.Fatal(r.Error)
	}

	if code, body := post(t, s, "/provision/floor", FloorRequest{Profile: "otg@preview", ChainCounter: 20}); code != http.StatusOK {
		t.Fatalf("floor reset: %d %s", code, body)
	}

	rec, _ := chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())

	if p, _ := profile.Decode(rec); p.OpCertFloor != 20 || p.LastIssued != 0 {
		t.Fatalf("reset left %+v", p)
	}

	// after the reset the operator's counter is what the device works from
	if r := sign(t, s, req(2, 20)); r.Error != "" || *r.IssueCounter != 21 {
		t.Fatalf("after reset: %+v", r)
	}
}

func TestRequestBodyLimit(t *testing.T) {
	s, _ := newTestService(t)
	big := `{"nonce":"` + strings.Repeat("A", maxRequest) + `"}`

	w := httptest.NewRecorder()
	s.Handler().
		ServeHTTP(w, jsonRequest("/v1/inventory", strings.NewReader(big)))

	if w.Code == http.StatusOK {
		t.Fatal("oversized request accepted")
	}
}

func TestNoChip(t *testing.T) {
	s := New(&sync.Mutex{}, t.Logf)

	if code, _ := post(t, s, "/v1/inventory", InventoryRequest{Nonce: nonce(1), Profile: "x"}); code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", code)
	}
}

func TestSetChipSkipsUnreadableRecord(t *testing.T) {
	chip := newFakeChip()
	good := profile.Profile{Name: "good", Slot: 1, ColdKeyID: 0x20e50011}
	rec, _ := profile.Encode(good)
	chip.bins[good.RecordID()] = rec
	chip.bins[profile.Profile{Slot: 0}.RecordID()] = []byte("{torn")
	chip.keys[0x20e50011] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	_ = chip.GenerateEd25519(good.OwnerKeyID(), false)
	_ = chip.GenerateEd25519(profile.IdentityKeyID, false)

	s := New(&sync.Mutex{}, t.Logf)

	if err := s.SetChip(chip); err != nil {
		t.Fatal(err)
	}

	if code, body := post(t, s, "/v1/inventory", InventoryRequest{Nonce: nonce(1), Profile: "good"}); code != http.StatusOK {
		t.Fatalf("readable profile not served: %d %s", code, body)
	}

	// the unreadable record may hold any cold key, so the cold key guard
	// cannot be checked until it is repaired
	if code, _ := post(t, s, "/provision/profile", ProvisionRequest{Name: "new", Slot: 2, ColdKeyID: testColdID}); code == http.StatusOK {
		t.Fatal("provisioned while a record is unreadable")
	}
}

func TestFloorReset(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)

	cold, _ := chip.PublicKeyEd25519(testColdID)
	kes := bytes.Repeat([]byte{0x4b}, 32)
	req := func(n byte, chain uint64) SignRequest {
		return SignRequest{
			Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
			Nonce: nonce(
				n,
			), Payload: opCertPayload(kes, chain, 1100), Profile: "otg@preview",
		}
	}

	if r := sign(t, s, req(1, 9)); r.Error != "" {
		t.Fatal(r.Error)
	}

	if r := sign(t, s, req(2, 4)); r.Error == "" {
		t.Fatal("chain below floor signed")
	}

	if code, body := post(t, s, "/provision/floor", FloorRequest{Profile: "otg@preview", ChainCounter: 4}); code != http.StatusOK {
		t.Fatalf("floor reset: %d %s", code, body)
	}

	r := sign(t, s, req(3, 4))

	if r.Error != "" || *r.IssueCounter != 5 {
		t.Fatalf("after reset: %+v", r)
	}

	rec, _ := chip.ReadBinary(profile.Profile{Slot: 0}.RecordID())

	if p, _ := profile.Decode(rec); p.OpCertFloor != 4 {
		t.Fatalf("reset floor not persisted: %+v", p)
	}

	if code, _ := post(t, s, "/provision/floor", FloorRequest{Profile: "nope", ChainCounter: 1}); code == http.StatusOK {
		t.Fatal("floor reset for unknown profile")
	}
}

func TestOpCertNextFloorWriteFailure(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	chip.failWrite = true

	cold, _ := chip.PublicKeyEd25519(testColdID)
	r := sign(t, s, SignRequest{
		Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool",
		Nonce: nonce(
			1,
		), Payload: opCertPayload(make([]byte, 32), 7, 1100), Profile: "otg@preview",
	})

	if r.Error == "" || r.Signature != nil {
		t.Fatalf("signed without persisting the floor: %+v", r)
	}

	if s.profiles["otg@preview"].OpCertFloor != 3 {
		t.Fatal("cached floor raised although the write failed")
	}
}

func TestChipErrorsReportedAsDeviceErrors(t *testing.T) {
	s, chip := newTestService(t)
	chip.failExists = true

	code, body := post(
		t,
		s,
		"/provision/profile",
		ProvisionRequest{Name: "x", Slot: 3, ColdKeyID: testColdID},
	)

	if code == http.StatusOK ||
		!strings.Contains(string(body), "device error") {
		t.Fatalf("got %d %q, want a device error", code, body)
	}
}

func conwayEra() *uint {
	era := uint(ledger.TxTypeConway)
	return &era
}

// TestResponseBindingMatchesBursa checks ResponseBinding against vectors from
// Bursa's backend.AttestedResponseBinding, with and without an era, and pins
// the ProtocolSummary binding, which Bursa does not request.
func TestResponseBindingMatchesBursa(t *testing.T) {
	sig := make([]byte, 64)
	for i := range sig {
		sig[i] = byte(i)
	}

	era := uint(6)
	req := SignRequest{
		Version: Protocol, Purpose: "tx-body", KeyHash: "ab12", Role: "pool",
		Nonce: []byte{
			1,
			2,
			3,
		}, Payload: []byte{0xa0, 0xff}, Profile: "otg@preview", Era: &era,
	}

	if got := hex.EncodeToString(ResponseBinding(req, sig, "")); got != "0c01c305ffe8ff31572a4a84655dff50ab2e79354ce185b2f55166451b21e74e" {
		t.Errorf("with era: %s", got)
	}

	// under ProtocolSummary the summary is one more field, even when empty
	req.Version = ProtocolSummary

	if got := hex.EncodeToString(ResponseBinding(req, sig, bindingSummary)); got != "6ab76583323a170aa60568ea957da0106db5fd0fee07b7eb6e44e349d60ead5a" {
		t.Errorf("with summary: %s", got)
	}

	if got := hex.EncodeToString(ResponseBinding(req, sig, "")); got != "26ed8ac0ce67ec8b80b5c50eb6e778b8ce85443c681262e4f7c1bbd086437110" {
		t.Errorf("with empty summary: %s", got)
	}

	req.Version = Protocol

	req.Era, req.Purpose = nil, "opcert-next"

	if got := hex.EncodeToString(ResponseBinding(req, sig, "")); got != "c7bb01b9f9a9ddcc251b13cda8f4c25f2913c290157b39d8565543992fd63e93" {
		t.Errorf("without era: %s", got)
	}
}

// TestSignSummaryNegotiated checks a version-1 tx-body reply is unchanged: no
// summary field and the version-1 binding. Only a request for
// ProtocolSummary gets the summary back, bound by the binding signature.
func TestSignSummaryNegotiated(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	cold, _ := chip.PublicKeyEd25519(testColdID)
	pool := keyHash(cold)

	for i, version := range []string{Protocol, ProtocolSummary} {
		req := SignRequest{
			Version: version, Purpose: "tx-body", KeyHash: hashHex(cold), Role: "pool", Nonce: nonce(byte(20 + i)),
			Payload: certBody(
				retirement(pool),
			), Profile: "otg@preview", Era: conwayEra(),
		}

		code, body := post(t, s, "/v1/sign", req)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", version, code, body)
		}

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}

		var r SignResponse
		if err := json.Unmarshal(body, &r); err != nil {
			t.Fatal(err)
		}

		if r.Error != "" || r.Version != version {
			t.Fatalf("%s: version %q error %q", version, r.Version, r.Error)
		}

		_, hasSummary := raw["summary"]

		if version == Protocol {
			if hasSummary {
				t.Fatalf("version 1 reply carries a summary: %s", body)
			}

			if !ed25519.Verify(
				cold,
				ResponseBinding(req, r.Signature, ""),
				r.BindingSignature,
			) {
				t.Fatal("version 1 reply does not carry the version 1 binding")
			}

			continue
		}

		if !hasSummary || r.Summary == "" {
			t.Fatalf("summary reply carries no summary: %s", body)
		}

		if !ed25519.Verify(
			cold,
			ResponseBinding(req, r.Signature, r.Summary),
			r.BindingSignature,
		) {
			t.Fatal("binding signature does not cover the summary")
		}

		if ed25519.Verify(
			cold,
			ResponseBinding(req, r.Signature, ""),
			r.BindingSignature,
		) {
			t.Error("binding signature accepts a dropped summary")
		}
	}
}

// bindingSummary is the summary in the ProtocolSummary binding vector.
const bindingSummary = "fee=170000 pool-reg pledge=100000000000 cost=170000000 margin=1/100 relays=1 leios=false"

// TestSignResponseBindsRequest checks every signature comes with a binding
// signature from the same key over the complete request, so a proxy cannot
// pair a response with another nonce or profile.
func TestSignResponseBindsRequest(t *testing.T) {
	s, chip := newTestService(t)
	provisionTestProfile(t, s)
	cold, _ := chip.PublicKeyEd25519(testColdID)
	pool := keyHash(cold)

	for _, req := range []SignRequest{
		{
			Purpose: "tx-body", KeyHash: hashHex(cold), Role: "pool", Nonce: nonce(1),
			Payload: certBody(retirement(pool)), Profile: "otg@preview", Era: conwayEra(),
		},
		{
			Purpose: "opcert-next", KeyHash: hashHex(cold), Role: "pool", Nonce: nonce(2),
			Payload: opCertPayload(bytes.Repeat([]byte{0x4b}, 32), 3, 1100), Profile: "otg@preview",
		},
	} {
		r := sign(t, s, req)
		if r.Error != "" {
			t.Fatalf("%s refused: %s", req.Purpose, r.Error)
		}

		req.Version = Protocol

		// a version-1 reply carries no summary; TestSignSummaryNegotiated
		// covers the negotiated one
		if r.Summary != "" {
			t.Fatalf("%s: summary %q", req.Purpose, r.Summary)
		}

		if !ed25519.Verify(
			cold,
			ResponseBinding(req, r.Signature, r.Summary),
			r.BindingSignature,
		) {
			t.Fatalf(
				"%s: binding signature does not cover the request",
				req.Purpose,
			)
		}

		other := req
		other.Profile = "other@preview"

		if ed25519.Verify(
			cold,
			ResponseBinding(other, r.Signature, r.Summary),
			r.BindingSignature,
		) {
			t.Errorf(
				"%s: binding signature accepts another profile",
				req.Purpose,
			)
		}

		other = req
		other.Nonce = nonce(9)

		if ed25519.Verify(
			cold,
			ResponseBinding(other, r.Signature, r.Summary),
			r.BindingSignature,
		) {
			t.Errorf("%s: binding signature accepts another nonce", req.Purpose)
		}

		if ed25519.Verify(
			cold,
			ResponseBinding(req, r.Signature, r.Summary+" pledge=1"),
			r.BindingSignature,
		) {
			t.Errorf(
				"%s: binding signature accepts another summary",
				req.Purpose,
			)
		}
	}

	r := sign(t, s, SignRequest{
		Purpose: "tx-body", KeyHash: hashHex(cold), Role: "pool", Nonce: nonce(3),
		Payload: certBody(
			retirement([28]byte{1}),
		), Profile: "otg@preview", Era: conwayEra(),
	})

	if r.Error == "" || r.BindingSignature != nil {
		t.Fatalf("refusal carries a binding signature: %+v", r)
	}
}
