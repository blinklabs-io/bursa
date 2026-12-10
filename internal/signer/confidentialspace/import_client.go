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

package confidentialspace

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/signer/backend"
	"github.com/blinklabs-io/bursa/internal/signer/signkey"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// maxImportResponse bounds a challenge response: an attestation token of at
// most maxTokenSize, which JSON carries base64-encoded, the ML-KEM-768
// encapsulation key (1,580 bytes in base64) and a few small fields.
const maxImportResponse = (maxTokenSize+2)/3*4 + 4<<10

// ImportParams is what the operator seals to the workload.
type ImportParams struct {
	// KMSKey is the workload's Cloud KMS key, which the binding covers.
	KMSKey string
	// Seed is the 32-byte Ed25519 seed of the pool cold key.
	Seed []byte
	// VKey is the pool's registered cold verification key, taken from an
	// input independent of Seed.
	VKey []byte
	// Keys gives each profile its own pool cold key, in place of Seed and
	// VKey, which one key shared by every profile uses. It names exactly the
	// profiles of Profiles, under distinct keys.
	Keys     map[string]ImportKey
	Profiles []ImportProfile
	// Authority is the provisioning authority's signing key, Ed25519 or
	// ML-DSA-65.
	Authority crypto.Signer
}

// ImportKey is one profile's pool cold key: its Ed25519 seed and the pool's
// registered verification key, taken from an input independent of the seed.
type ImportKey struct {
	Seed []byte
	VKey []byte
}

// VerifyImportChallenge checks that the attestation token vouches for this
// challenge and this channel key. The verifier checks Google's signature, the
// audience, the image digest and the production and debug claims, and that
// the token carries the one nonce it is asked for; both nonces are asked for.
func VerifyImportChallenge(
	ctx context.Context,
	verifier backend.AttestationVerifier,
	ch ImportChallenge,
) error {
	if verifier == nil {
		return errors.New("import requires an attestation verifier")
	}
	if ch.Version != ImportProtocol ||
		len(ch.Challenge) != importChallengeSize ||
		len(ch.PublicKey) != curve25519.PointSize ||
		len(ch.KEMPublicKey) != mlkem.EncapsulationKeySize768 ||
		len(ch.Attestation) == 0 {
		return errors.New("import challenge is malformed")
	}
	if err := verifier.Verify(ctx, ch.Attestation, ch.Challenge); err != nil {
		return fmt.Errorf("attestation does not cover the challenge: %w", err)
	}
	if err := verifier.Verify(
		ctx, ch.Attestation, tokenNonceOf(ch.PublicKey, ch.KEMPublicKey),
	); err != nil {
		return fmt.Errorf(
			"attestation does not cover the workload's channel key: %w", err,
		)
	}
	return nil
}

// BuildImportRequest verifies ch, then seals the key to the workload it
// attests and has the provisioning authority sign the binding and the
// ciphertext.
func BuildImportRequest(
	ctx context.Context,
	verifier backend.AttestationVerifier,
	ch ImportChallenge,
	p ImportParams,
) (ImportRequest, error) {
	if err := VerifyImportChallenge(ctx, verifier, ch); err != nil {
		return ImportRequest{}, err
	}
	return buildImportRequest(ImportRoute, ch, p)
}

// buildImportRequest binds the request to route. Only ImportRoute is served;
// tests build for another to show the binding refuses it.
func buildImportRequest(
	route string,
	ch ImportChallenge,
	p ImportParams,
) (ImportRequest, error) {
	multi := len(p.Keys) > 0
	if (!multi && (len(p.Seed) != ed25519.SeedSize ||
		len(p.VKey) != ed25519.PublicKeySize)) ||
		(multi && (len(p.Seed) != 0 || len(p.VKey) != 0)) ||
		!validImportAuthority(p.Authority) ||
		p.KMSKey == "" {
		return ImportRequest{}, errors.New("import parameters are incomplete")
	}
	protocol := ImportProtocol
	if multi {
		protocol = ImportProtocolKeys
	}
	entries := slices.Clone(p.Profiles)
	slices.SortFunc(entries, func(a, b ImportProfile) int {
		return strings.Compare(a.Profile, b.Profile)
	})
	names := make([]string, len(entries))
	for n, e := range entries {
		if e.NextIssueNumber >= math.MaxUint64-1 {
			return ImportRequest{}, ErrCounterRegression
		}
		names[n] = e.Profile
	}
	if err := validateImportProfiles(names); err != nil {
		return ImportRequest{}, err
	}
	if multi && len(p.Keys) != len(names) {
		return ImportRequest{}, errors.New(
			"import keys must name exactly the import profiles",
		)
	}
	counters, err := json.Marshal(entries)
	if err != nil {
		return ImportRequest{}, err
	}
	// Validated profiles keep this far below the bound; the bound makes the
	// capacity below provably small. The capacity is exact so the seed is
	// never copied by a reallocation that wipe would miss.
	if len(counters) > maxRequestBody {
		return ImportRequest{}, errors.New("import profiles exceed size limit")
	}
	keyCount := 1
	if multi {
		keyCount = len(names)
	}
	body := make([]byte, 0, keyCount*importBodyFixedSize+len(counters))
	defer func() { wipe(body) }()
	if multi {
		for _, name := range names {
			k, ok := p.Keys[name]
			if !ok || len(k.Seed) != ed25519.SeedSize ||
				len(k.VKey) != ed25519.PublicKeySize {
				return ImportRequest{}, errors.New(
					"import keys must name exactly the import profiles",
				)
			}
			body = append(body, k.Seed...)
			body = append(body, k.VKey...)
		}
	} else {
		body = append(body, p.Seed...)
		body = append(body, p.VKey...)
	}
	body = append(body, counters...)

	clientSeed := make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(clientSeed); err != nil {
		return ImportRequest{}, fmt.Errorf("generate channel key: %w", err)
	}
	defer wipe(clientSeed)
	clientKey, err := curve25519.X25519(clientSeed, curve25519.Basepoint)
	if err != nil {
		return ImportRequest{}, fmt.Errorf("derive channel key: %w", err)
	}
	shared, err := curve25519.X25519(clientSeed, ch.PublicKey)
	if err != nil {
		return ImportRequest{}, errors.New("workload channel key is invalid")
	}
	defer wipe(shared)
	kemKey, err := mlkem.NewEncapsulationKey768(ch.KEMPublicKey)
	if err != nil {
		return ImportRequest{}, errors.New("workload KEM key is invalid")
	}
	kemShared, kemCiphertext := kemKey.Encapsulate()
	defer wipe(kemShared)
	bind := importBinding
	if multi {
		bind = importBindingKeys
	}
	binding := bind(
		route, ch.Challenge, tokenNonceOf(ch.PublicKey, ch.KEMPublicKey),
		ch.PublicKey, clientKey, ch.KEMPublicKey, kemCiphertext,
		p.KMSKey, names,
	)
	key, err := importChannelKey(shared, kemShared, binding)
	if err != nil {
		return ImportRequest{}, err
	}
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return ImportRequest{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return ImportRequest{}, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, body, binding)
	authorization, err := signkey.Sign(
		p.Authority, importAuthorizationDigest(binding, ciphertext),
	)
	if err != nil {
		return ImportRequest{}, fmt.Errorf("sign import authorization: %w", err)
	}
	return ImportRequest{
		Version:         protocol,
		Challenge:       bytes.Clone(ch.Challenge),
		Profiles:        names,
		ClientPublicKey: clientKey,
		KEMCiphertext:   kemCiphertext,
		Nonce:           nonce,
		Ciphertext:      ciphertext,
		Authorization:   authorization,
	}, nil
}

// validImportAuthority reports whether a is a usable Ed25519 or ML-DSA-65
// signing key. An Ed25519 key of the wrong length would panic in Public.
func validImportAuthority(a crypto.Signer) bool {
	if a == nil {
		return false
	}
	if k, ok := a.(ed25519.PrivateKey); ok {
		return len(k) == ed25519.PrivateKeySize
	}
	_, err := signkey.SignerPublicKey(a)
	return err == nil
}

// ImportClient talks to an import-mode workload over mutual TLS.
type ImportClient struct {
	base   *url.URL
	client *http.Client
}

// NewImportClient creates a client for the workload at address, which must be
// https. It refuses a client certificate whose key is the provisioning
// authority's: the two identities must differ. requireHybrid offers only
// X25519MLKEM768, so a workload without it is refused instead of negotiating a
// classical exchange; a TLS-terminating proxy in the path breaks it.
func NewImportClient(
	address, caFile, certFile, keyFile string,
	authority []byte,
	requireHybrid bool,
) (*ImportClient, error) {
	rootPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read tls ca file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("tls ca file contains no certificates")
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read TLS client certificate: %w", err)
	}
	keyPEM, err := bursa.ReadSecretKeyFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read TLS client private key: %w", err)
	}
	defer clear(keyPEM)
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load TLS client certificate: %w", err)
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		Certificates: []tls.Certificate{certificate},
	}
	if requireHybrid {
		tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return newImportClient(address, authority, tlsConfig)
}

func newImportClient(
	address string,
	authority []byte,
	tlsConfig *tls.Config,
) (*ImportClient, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("import address must use https")
	}
	for _, cert := range tlsConfig.Certificates {
		if len(cert.Certificate) == 0 {
			continue
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse TLS client certificate: %w", err)
		}
		if isAuthorityCertificate(leaf, authority) {
			return nil, errors.New(
				"the provisioning authority must not be the TLS client identity",
			)
		}
	}
	return &ImportClient{
		base: u,
		client: &http.Client{
			Timeout:   60 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Challenge requests a challenge. The caller must verify it with
// VerifyImportChallenge, which BuildImportRequest does.
func (c *ImportClient) Challenge(ctx context.Context) (ImportChallenge, error) {
	var ch ImportChallenge
	if err := c.post(ctx, ImportChallengeRoute, struct{}{}, &ch); err != nil {
		return ImportChallenge{}, err
	}
	return ch, nil
}

// Import sends the request and returns once the workload has written the key.
func (c *ImportClient) Import(ctx context.Context, req ImportRequest) error {
	var out struct {
		Version string `json:"version"`
	}
	if err := c.post(ctx, ImportRoute, req, &out); err != nil {
		return err
	}
	if out.Version != ImportProtocol {
		return errors.New("import response has an unexpected version")
	}
	return nil
}

func (c *ImportClient) post(
	ctx context.Context,
	route string,
	in, out any,
) error {
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, c.base.JoinPath(route).String(),
		bytes.NewReader(data),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", route, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxImportResponse+1))
	if err != nil {
		return fmt.Errorf("read %s response: %w", route, err)
	}
	if len(body) > maxImportResponse {
		return fmt.Errorf("%s response exceeds size limit", route)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"POST %s returned HTTP %d: %s",
			route, resp.StatusCode, strings.TrimSpace(string(body)),
		)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode %s response: %w", route, err)
	}
	return requireJSONEOF(dec)
}
