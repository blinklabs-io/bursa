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
	"crypto/sha256"
	"strconv"
)

// Protocol is the attested-signer protocol version Bursa speaks.
const Protocol = "bursa-attested-signer/1"

// ProtocolSummary is the sign request version that asks for the signing
// policy's summary in the reply, bound by the binding signature. Inventory
// stays at Protocol.
const ProtocolSummary = "bursa-attested-signer/2"

// identityDomain separates device identity proofs from every other identity
// key signature.
const identityDomain = "bursa-armory-identity/2"

// inventoryProfileDomain separates a profile-bound inventory attestation from
// the legacy unprofiled inventory binding.
const inventoryProfileDomain = "bursa-attested-inventory-profile/1"

// KeyInfo is one key in an inventory.
type KeyInfo struct {
	Role      string `json:"role"`
	PublicKey []byte `json:"public_key"`
}

// IdentityBinding is the digest the device identity key signs to authenticate
// the ephemeral X25519 and ML-KEM-768 encryption keys for one private-key
// provisioning route.
func IdentityBinding(
	req IdentityProofRequest,
	publicKey, encryptionPublicKey, kemPublicKey []byte,
) []byte {
	h := sha256.New()

	for _, field := range [][]byte{
		[]byte(identityDomain),
		[]byte(Protocol),
		[]byte(req.Route),
		req.Challenge,
		req.HostPublicKey,
		encryptionPublicKey,
		kemPublicKey,
		publicKey,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	return h.Sum(nil)
}

// InventoryBinding is the legacy unprofiled digest the identity key signs for
// an inventory. It matches Bursa's backend.InventoryBinding: the protocol
// version, the caller's nonce, then each key's length-prefixed role and public
// key. Profiled callers use InventoryBindingForProfile.
func InventoryBinding(nonce []byte, keys []KeyInfo) []byte {
	h := sha256.New()
	h.Write([]byte(Protocol))
	h.Write(nonce)

	for _, k := range keys {
		h.Write([]byte(strconv.Itoa(len(k.Role)) + ":" + k.Role))
		h.Write(k.PublicKey)
	}

	return h.Sum(nil)
}

// InventoryBindingForProfile is the inventory digest for a selected profile.
// An empty profile retains InventoryBinding exactly. A non-empty profile uses
// a separate domain and length-prefixes the protocol, nonce and profile before
// the existing ordered key encoding.
func InventoryBindingForProfile(
	nonce []byte,
	profile string,
	keys []KeyInfo,
) []byte {
	if profile == "" {
		return InventoryBinding(nonce, keys)
	}

	h := sha256.New()
	for _, field := range [][]byte{
		[]byte(inventoryProfileDomain),
		[]byte(Protocol),
		nonce,
		[]byte(profile),
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}
	for _, k := range keys {
		h.Write([]byte(strconv.Itoa(len(k.Role)) + ":" + k.Role))
		h.Write(k.PublicKey)
	}
	return h.Sum(nil)
}

// ResponseBinding is the digest the selected key signs alongside the Cardano
// signature: each request field and the signature, length-prefixed, so a
// response cannot be paired with another nonce, profile or payload. An absent
// era is an empty field. For Protocol it matches Bursa's
// backend.AttestedResponseBinding. Under ProtocolSummary the summary is one
// more field, present even when empty. A version-1 reply carries no summary;
// a summary on one does not verify.
func ResponseBinding(req SignRequest, signature []byte, summary string) []byte {
	h := sha256.New()

	var era []byte
	if req.Era != nil {
		era = []byte(strconv.FormatUint(uint64(*req.Era), 10))
	}

	for _, field := range [][]byte{
		[]byte(req.Version),
		[]byte(req.Purpose),
		[]byte(req.KeyHash),
		[]byte(req.Role),
		req.Nonce,
		req.Payload,
		[]byte(req.Profile),
		era,
		signature,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	if req.Version == ProtocolSummary || summary != "" {
		h.Write([]byte(strconv.Itoa(len(summary)) + ":" + summary))
	}

	return h.Sum(nil)
}

// requestDomain separates host signatures over requests from every other
// signature the host key could make.
const requestDomain = "bursa-armory-request/1"

// RequestBinding is the digest a host key signs to authenticate a signing
// request: the domain string, then each request field and the challenge,
// length-prefixed as in ResponseBinding. An absent era is an empty field.
func RequestBinding(req SignRequest) []byte {
	h := sha256.New()

	var era []byte
	if req.Era != nil {
		era = []byte(strconv.FormatUint(uint64(*req.Era), 10))
	}

	for _, field := range [][]byte{
		[]byte(requestDomain),
		[]byte(req.Version),
		[]byte(req.Purpose),
		[]byte(req.KeyHash),
		[]byte(req.Role),
		req.Nonce,
		req.Payload,
		[]byte(req.Profile),
		era,
		req.Challenge,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	return h.Sum(nil)
}

// signLogDomain separates host signatures over signing log reads from every
// other signature the host key could make.
const signLogDomain = "bursa-armory-signlog-read/1"

// signLogResponseDomain separates device attestations over signing log
// snapshots from every other identity-key signature.
const signLogResponseDomain = "bursa-armory-signlog-response/1"

// SignLogBinding is the digest a host key signs to authenticate a signing log
// read: the domain string, the first block, the block count and the
// challenge, length-prefixed as in RequestBinding.
func SignLogBinding(req SignLogRequest) []byte {
	h := sha256.New()

	for _, field := range [][]byte{
		[]byte(signLogDomain),
		[]byte(strconv.FormatUint(req.From, 10)),
		[]byte(strconv.FormatUint(uint64(req.Count), 10)),
		req.Nonce,
		req.Challenge,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	return h.Sum(nil)
}

// SignLogResponseBinding is the digest the device identity key signs for a
// signing log snapshot. The fresh client nonce makes a recorded snapshot
// unusable in a later request. The range and response fields are included so
// none can be substituted before the host verifies the log against the signed
// head.
func SignLogResponseBinding(req SignLogRequest, resp SignLogResponse) []byte {
	h := sha256.New()

	for _, field := range [][]byte{
		[]byte(signLogResponseDomain),
		req.Nonce,
		[]byte(strconv.FormatUint(req.From, 10)),
		[]byte(strconv.FormatUint(uint64(req.Count), 10)),
		[]byte(resp.Version),
		[]byte(strconv.FormatUint(resp.HeadSeq, 10)),
		resp.HeadHash,
		[]byte(strconv.FormatUint(resp.NumBlocks, 10)),
		[]byte(strconv.FormatUint(resp.From, 10)),
		resp.Blocks,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	return h.Sum(nil)
}

// inventoryRequestDomain separates host signatures over inventory requests
// from every other signature the host key could make.
const inventoryRequestDomain = "bursa-armory-inventory-request/1"

// InventoryRequestBinding is the digest a host key signs to authenticate an
// inventory request to a multi image: the domain string, the nonce, the
// profile and the challenge, length-prefixed as in RequestBinding.
func InventoryRequestBinding(req InventoryRequest) []byte {
	h := sha256.New()

	for _, field := range [][]byte{
		[]byte(inventoryRequestDomain),
		req.Nonce,
		[]byte(req.Profile),
		req.Challenge,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	return h.Sum(nil)
}
