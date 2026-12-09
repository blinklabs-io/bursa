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

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/blinklabs-io/bursa/armory/device"
	"github.com/blinklabs-io/bursa/armory/hostkey"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	hostKeyDesc = hostkey.Description

	// the -algorithm values of host-key
	algEd25519 = "ed25519"
	algMLDSA65 = "mldsa65"
)

// newHostKey writes a new host signing key to file, which must not exist,
// and prints the /provision/host-key request body for its public key, which
// /provision/host-key/revoke takes as well. A multi image needs the scope the
// key is for in the request; scope is empty for a single-scope image. alg is
// algEd25519 or algMLDSA65.
func newHostKey(file, scope, alg string, out io.Writer) error {
	if scope != "" {
		if err := checkScopeName(scope); err != nil {
			return err
		}
	}

	hostKeyType, pub, seed, err := generateHostKey(alg)
	if err != nil {
		return err
	}
	defer clear(seed)

	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	// O_EXCL means this call created file, so a failed write removes it
	if _, err = f.Write(marshalEnvelope(hostKeyType, hostKeyDesc, vkeyCBOR(seed))); err != nil {
		f.Close()
		_ = os.Remove(file)

		return err
	}

	if err = f.Close(); err != nil {
		_ = os.Remove(file)

		return err
	}

	req, err := json.Marshal(
		device.HostKeyRequest{PublicKey: pub, Scope: scope},
	)
	if err != nil {
		return err
	}

	_, err = fmt.Fprintf(out, "%s\n", req)

	return err
}

// generateHostKey generates a host key of algorithm alg and returns its
// envelope type, public key and seed.
func generateHostKey(alg string) (typ string, pub, seed []byte, err error) {
	switch alg {
	case algEd25519:
		p, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", nil, nil, err
		}

		// Seed returns a copy, so the expanded key is cleared here
		defer clear(priv)

		return hostkey.Type, p, priv.Seed(), nil
	case algMLDSA65:
		var s [mldsa65.SeedSize]byte

		if _, err := rand.Read(s[:]); err != nil {
			return "", nil, nil, err
		}

		p, sk := mldsa65.NewKeyFromSeed(&s)
		*sk = mldsa65.PrivateKey{}

		return hostkey.TypeMLDSA65, p.Bytes(), s[:], nil
	}

	return "", nil, nil, fmt.Errorf(
		"unknown -algorithm %q; use %s or %s",
		alg,
		algEd25519,
		algMLDSA65,
	)
}

// readHostKey reads a host signing key file, refusing one others can read.
func readHostKey(
	file string,
) (crypto.Signer, error) {
	return hostkey.Read(file)
}

// sign posts a signing request, first authenticating it with the host key
// when the session has one.
func (s *session) sign(
	req device.SignRequest,
	resp *device.SignResponse,
) error {
	if s.hostKey != nil {
		var ch device.ChallengeResponse

		if err := s.c.post("/v1/challenge", struct{}{}, &ch); err != nil {
			return err
		}

		var err error

		if req, err = hostkey.Authenticate(req, s.hostKey, ch.Challenge); err != nil {
			return err
		}
	}

	return s.c.post("/v1/sign", req, resp)
}

// maxAdminRequest bounds a provisioning or wipe request read from stdin; the
// device refuses a larger one.
const maxAdminRequest = 64 << 10

// readAdminRequest reads a JSON request, taking an empty input as {}.
func readAdminRequest(in io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(in, maxAdminRequest+1))
	if err != nil {
		return nil, err
	}

	if len(body) > maxAdminRequest {
		return nil, errors.New("request is larger than the device accepts")
	}

	if len(bytes.TrimSpace(body)) == 0 {
		return []byte("{}"), nil
	}

	return body, nil
}

// authenticateDevice establishes a one-use encrypted channel authenticated by
// the pinned device identity before a private key is read from request input.
func authenticateDevice(
	c *client,
	identity ed25519.PublicKey,
	route string,
) (*device.AdminChannel, error) {
	var challenge device.ChallengeResponse
	if err := c.post("/v1/challenge", struct{}{}, &challenge); err != nil {
		return nil, err
	}
	if challenge.Version != device.Protocol {
		return nil, errors.New("device returned an invalid channel challenge")
	}

	hostPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	req := device.IdentityProofRequest{
		Version:       device.Protocol,
		Route:         route,
		Challenge:     challenge.Challenge,
		HostPublicKey: hostPrivate.PublicKey().Bytes(),
	}
	var resp device.IdentityProofResponse
	if err = c.post(device.RouteIdentityProof, req, &resp); err != nil {
		return nil, err
	}

	return device.NewAdminChannel(route, identity, req, resp, hostPrivate)
}

// adminRequest posts the JSON request on in to a provisioning or wipe route
// and prints the device's answer. With a host key it fetches a challenge and
// signs the request, as a device holding a host key requires; without one the
// request goes unsigned, which a device accepts only while it holds no host
// key, and always for /wipe/device and /wipe/objects.
func adminRequest(
	c *client,
	route, hostKeyFile string,
	channel *device.AdminChannel,
	in io.Reader,
	out io.Writer,
) error {
	signed := device.AdminRoutes()[route]

	if !signed && route != "/wipe/device" && route != "/wipe/objects" {
		return fmt.Errorf("unknown route %s", route)
	}

	var hostKey crypto.Signer

	if hostKeyFile != "" && signed {
		var err error

		hostKey, err = readHostKey(hostKeyFile)
		if err != nil {
			return err
		}
	}

	if device.AdminRouteContainsSecrets(route) && channel == nil {
		return errors.New("authenticated admin channel is required")
	}

	body, err := readAdminRequest(in)
	if err != nil {
		return err
	}
	defer clear(body)

	// the device wipe and the object listing are never signed
	if hostKey != nil {
		var ch device.ChallengeResponse

		if err = c.post("/v1/challenge", struct{}{}, &ch); err != nil {
			return err
		}

		if body, err = device.SignAdminRequest(route, body, hostKey, ch.Challenge); err != nil {
			return err
		}
	}

	if channel != nil {
		encrypted, sealErr := channel.Seal(body)
		if sealErr != nil {
			return sealErr
		}
		clear(body)
		body, err = json.Marshal(encrypted)
		if err != nil {
			return err
		}
	}

	if route == device.RouteReset {
		resp, postErr := c.postResponse(route, json.RawMessage(body))
		if postErr != nil {
			return postErr
		}
		_, err = out.Write(resp)

		return err
	}

	var resp json.RawMessage
	if err = c.post(route, json.RawMessage(body), &resp); err != nil {
		return err
	}

	_, err = fmt.Fprintf(out, "%s\n", bytes.TrimSpace(resp))

	return err
}

// adminKeyFile returns the host key file that signs the request on in for
// route, and the request itself, read so its scope can be named: file when
// given, else the key of the request's scope in dir. Requests the device does
// not authenticate take no key.
func adminKeyFile(
	route, file, dir, scope string,
	in io.Reader,
) (string, io.Reader, error) {
	switch {
	case dir == "":
		return file, in, nil
	case file != "":
		return "", nil, errors.New("-host-key and -host-key-dir are exclusive")
	case !device.AdminRoutes()[route]:
		return "", in, nil
	}

	body, err := readAdminRequest(in)
	if err != nil {
		return "", nil, err
	}

	if scope, err = requestScope(route, body, scope); err != nil {
		return "", nil, err
	}

	file, err = scopedHostKeyFile(dir, scope)

	return file, bytes.NewReader(body), err
}

// profileScope is the scope a profile name belongs to: the mainnet scope of a
// multi image its "@<chain>-mainnet" suffix names, else testnet.
func profileScope(name string) string {
	if i := strings.LastIndexByte(name, '@'); i >= 0 {
		for _, sc := range device.MultiScopes() {
			if sc.Network != 0 && sc.Name() == name[i+1:] {
				return sc.Name()
			}
		}
	}

	return device.ScopeTestnet.Name()
}

// scopeHelp names the scopes of a multi image. Any scope imports into any
// free cold key object; the object then belongs to that scope.
func scopeHelp() string {
	names := make([]string, 0, len(device.MultiScopes()))

	for _, sc := range device.MultiScopes() {
		names = append(names, sc.Name())
	}

	return "scopes: " + strings.Join(names, ", ") +
		"; a cold_key_id is any free cold key object, which then belongs to the scope that imported it"
}

// checkScopeName refuses a scope that is not one of a multi image's, so it
// names a known key file and no path outside the key directory.
func checkScopeName(scope string) error {
	names := []string{}

	for _, sc := range device.MultiScopes() {
		if sc.Name() == scope {
			return nil
		}

		names = append(names, sc.Name())
	}

	return fmt.Errorf(
		"scope %q is not one of %s",
		scope,
		strings.Join(names, ", "),
	)
}

// scopedHostKeyFile is the host key file of scope in dir.
func scopedHostKeyFile(dir, scope string) (string, error) {
	if scope == "" {
		return "", errors.New(
			"-host-key-dir needs the scope: a profile name or -scope",
		)
	}

	if err := checkScopeName(scope); err != nil {
		return "", err
	}

	return filepath.Join(dir, scope+".key"), nil
}

// requestScope is the scope of the host key that signs body, a request for
// route: -scope when given, else the scope the request names (a host key's
// scope, or a profile's). Requests that name none, cold keys and the
// device-wide ones, need -scope.
func requestScope(route string, body []byte, override string) (string, error) {
	if override != "" {
		return override, nil
	}

	var req struct {
		Scope     string `json:"scope"`
		Profile   string `json:"profile"`
		Name      string `json:"name"`
		NetworkID uint8  `json:"network_id"`
	}

	if err := json.Unmarshal(body, &req); err != nil {
		return "", fmt.Errorf("malformed request for %s", route)
	}

	switch {
	case req.Scope != "":
		return req.Scope, nil
	case req.Profile != "":
		return profileScope(req.Profile), nil
	case req.Name != "" && route == device.RouteProvisionProfile && req.NetworkID == 0:
		return "testnet", nil
	case req.Name != "" && route == device.RouteProvisionProfile:
		return profileScope(req.Name), nil
	}

	return "", fmt.Errorf("%s names no profile or scope: give -scope", route)
}
