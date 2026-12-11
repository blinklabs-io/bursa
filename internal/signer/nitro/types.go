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

// Package nitro implements the AWS Nitro Enclaves side of Bursa's attested
// signer protocol. The host handles storage and byte forwarding only; key
// recovery and signing happen inside the enclave.
package nitro

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
)

const (
	// Protocol is the version carried by every host/enclave RPC.
	Protocol = "bursa-nitro-custody/1"
	// EnvelopeVersion is the only wrapped-key representation accepted.
	EnvelopeVersion = 1
	// DefaultSignerPort is the enclave gRPC listener port.
	DefaultSignerPort = 10350
	// DefaultKMSProxyPort is the host KMS byte-proxy listener port.
	DefaultKMSProxyPort = 10351
)

var (
	// ErrProtocol marks a malformed, unsupported, or replayed RPC.
	ErrProtocol = errors.New("nitro custody protocol violation")
	// ErrNotLoaded is returned until an envelope has been recovered.
	ErrNotLoaded = errors.New("nitro custody key is not loaded")
	// ErrMeasurement is returned when recipient evidence is absent or debug.
	ErrMeasurement = errors.New("nitro production measurement required")
	// ErrEnvelope marks malformed or unauthentic wrapped key material.
	ErrEnvelope = errors.New("invalid wrapped key envelope")
	// ErrNoEnvelope marks an existing Secrets Manager secret with no value.
	ErrNoEnvelope = errors.New("wrapped key envelope is absent")
	// ErrCounterState marks sealed counter state that is malformed, tampered,
	// or sealed for a different pool key or KMS key.
	ErrCounterState = errors.New("invalid sealed counter state")
)

// Credentials are temporary AWS credentials delivered to the enclave for a
// single KMS client. Long-lived credentials are deliberately unsupported.
type Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
}

func (c Credentials) validate() error {
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" {
		return errors.New("temporary AWS credentials are incomplete")
	}
	return nil
}

// Envelope is the only key representation permitted outside the enclave.
// Ciphertext is an AES-256-GCM encrypted Ed25519 seed. EncryptedDataKey is the
// KMS CiphertextBlob for the AES key.
type Envelope struct {
	Version          uint            `json:"version"`
	Role             backend.KeyType `json:"role"`
	KMSKeyID         string          `json:"kms_key_id"`
	PublicKey        []byte          `json:"public_key"`
	EncryptedDataKey []byte          `json:"encrypted_data_key"`
	Ciphertext       []byte          `json:"ciphertext"`
	Nonce            []byte          `json:"nonce"`
}

// ProvisionRequest asks the enclave to generate and wrap one pool cold key.
type ProvisionRequest struct {
	Version       string          `json:"version"`
	Region        string          `json:"region"`
	Credentials   Credentials     `json:"credentials"`
	KMSKeyID      string          `json:"kms_key_id"`
	Role          backend.KeyType `json:"role"`
	Authorization []byte          `json:"authorization"`
}

const provisionAuthorizationDomain = "bursa-nitro-provision/1"

// ProvisionAuthorizationBinding is the digest an offline provisioning
// authority signs to permit one exact KMS key, account, region, and key role.
func ProvisionAuthorizationBinding(req ProvisionRequest) []byte {
	h := sha256.New()
	for _, field := range [][]byte{
		[]byte(provisionAuthorizationDomain),
		[]byte(req.Version),
		[]byte(req.Region),
		[]byte(req.KMSKeyID),
		[]byte(req.Role),
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}
	return h.Sum(nil)
}

// ProvisionResponse returns only wrapped material and public metadata.
type ProvisionResponse struct {
	Version  string   `json:"version"`
	Envelope Envelope `json:"envelope"`
}

// ReloadRequest recovers an existing envelope after process or enclave restart.
type ReloadRequest struct {
	Version     string      `json:"version"`
	Region      string      `json:"region"`
	Credentials Credentials `json:"credentials"`
	Envelope    Envelope    `json:"envelope"`
	// SealedState is the counter state the enclave returned with its last
	// released signature. Absent for a key that never signed.
	SealedState []byte `json:"sealed_state,omitempty"`
}

// SignResponse is the enclave's Sign result. SealedState is the counter state
// after this signature, sealed so that only the enclave can open it. The host
// must persist it before releasing Signature, and never forwards it to the
// signer.
type SignResponse struct {
	backend.AttestedResponse
	SealedState []byte `json:"sealed_state"`
}

// ReloadResponse confirms which public key was installed.
type ReloadResponse struct {
	Version   string `json:"version"`
	PublicKey []byte `json:"public_key"`
}

// InventoryRequest is the gRPC form of backend.Enclave.Inventory.
type InventoryRequest struct {
	Version string `json:"version"`
	Nonce   []byte `json:"nonce"`
	// Profile selects the workload profile the inventory attests, "" for an
	// enclave that serves none.
	Profile string `json:"profile,omitempty"`
}

// ChallengeRequest asks the enclave for a one-time signer-authorization
// challenge.
type ChallengeRequest struct {
	Version string `json:"version"`
}

// ChallengeResponse carries a challenge that the authorized signer process
// must bind into its next signing request.
type ChallengeResponse struct {
	Version   string `json:"version"`
	Challenge []byte `json:"challenge"`
}

// KMS exposes only the recipient-attested operations required for envelope
// encryption. Implementations must never return plaintext data keys.
type KMS interface {
	GenerateDataKey(ctx context.Context, keyID string, recipient []byte) (
		kmsCiphertext, ciphertextForRecipient []byte, err error,
	)
	Decrypt(
		ctx context.Context,
		keyID string,
		kmsCiphertext, recipient []byte,
	) (
		ciphertextForRecipient []byte, err error,
	)
}

// KMSFactory creates an enclave-side KMS client. The client sends TLS through
// the host byte proxy, but constructs and signs each KMS request in-enclave.
type KMSFactory func(region string, credentials Credentials) (KMS, error)

// Recipient creates NSM evidence for AWS KMS and decrypts the resulting
// CiphertextForRecipient inside the enclave. Attest binds arbitrary user data
// into an NSM document for the signer-side inventory verifier.
type Recipient interface {
	KMSAttestation() ([]byte, error)
	DecryptKMSRecipient([]byte) ([]byte, error)
	Attest(userData []byte) ([]byte, error)
}
