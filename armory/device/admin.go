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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// adminDomain separates host signatures over provisioning and wipe requests
// from every other signature the host key could make.
const adminDomain = "bursa-armory-admin/1"

// RouteIdentityProof authenticates a one-use private-key provisioning channel.
const RouteIdentityProof = "/v1/identity"

// Provisioning and wipe routes that require host authentication once a host
// key is registered.
const (
	RouteProvisionProfile    = "/provision/profile"
	RouteProvisionFloor      = "/provision/floor"
	RouteProvisionReward     = "/provision/reward"
	RouteProvisionPins       = "/provision/pins"
	RouteProvisionCold       = "/provision/cold"
	RouteProvisionIdentity   = "/provision/identity"
	RouteProvisionHostKey    = "/provision/host-key"
	RouteProvisionHostRevoke = "/provision/host-key/revoke"
	RouteWipeProfile         = "/wipe/profile"
	RouteWipeSignLog         = "/wipe/signlog"
	RouteWipeCold            = "/wipe/cold"
	RouteReset               = "/reset"
)

// HostAuth authenticates a provisioning or wipe request: the host key signs
// AdminBinding over the route, the request with these fields empty, and a
// challenge from /v1/challenge.
type HostAuth struct {
	Challenge     []byte `json:"challenge,omitempty"`
	HostKey       []byte `json:"host_key,omitempty"`
	HostSignature []byte `json:"host_signature,omitempty"`
}

func (a *HostAuth) hostAuth() *HostAuth { return a }

// hostAuthed is a request that carries HostAuth.
type hostAuthed interface {
	hostAuth() *HostAuth
}

// IdentityRequest asks the device to create or return its identity key.
type IdentityRequest struct {
	HostAuth
}

// ResetRequest asks the provisioning or wipe image to restart the device.
type ResetRequest struct {
	HostAuth
}

// WipeSignLogRequest confirms the reset of the signing log head, as
// WipeDeviceRequest, and authenticates it with a host key.
type WipeSignLogRequest struct {
	IdentityPublicKey string `json:"identity_public_key"`
	HostAuth
}

// WipeColdRequest confirms the removal of one cold key that no profile
// names, as WipeDeviceRequest, and authenticates it with a host key.
type WipeColdRequest struct {
	IdentityPublicKey string `json:"identity_public_key"`
	ColdKeyID         uint32 `json:"cold_key_id"`
	HostAuth
}

// adminRequests creates the request type of each authenticated route.
var adminRequests = map[string]func() hostAuthed{
	RouteProvisionProfile:    func() hostAuthed { return &ProvisionRequest{} },
	RouteProvisionFloor:      func() hostAuthed { return &FloorRequest{} },
	RouteProvisionReward:     func() hostAuthed { return &RewardRequest{} },
	RouteProvisionPins:       func() hostAuthed { return &PinsRequest{} },
	RouteProvisionCold:       func() hostAuthed { return &ColdRequest{} },
	RouteProvisionIdentity:   func() hostAuthed { return &IdentityRequest{} },
	RouteProvisionHostKey:    func() hostAuthed { return &HostKeyRequest{} },
	RouteProvisionHostRevoke: func() hostAuthed { return &HostKeyRequest{} },
	RouteWipeProfile:         func() hostAuthed { return &WipeProfileRequest{} },
	RouteWipeSignLog:         func() hostAuthed { return &WipeSignLogRequest{} },
	RouteWipeCold:            func() hostAuthed { return &WipeColdRequest{} },
	RouteReset:               func() hostAuthed { return &ResetRequest{} },
}

// AdminRoutes returns the routes that take host authentication.
func AdminRoutes() map[string]bool {
	routes := make(map[string]bool, len(adminRequests))
	for route := range adminRequests {
		routes[route] = true
	}

	return routes
}

// AdminRouteContainsSecrets reports whether route can carry private key
// material that must only be sent to an authenticated device.
func AdminRouteContainsSecrets(route string) bool {
	mk, ok := adminRequests[route]
	if !ok {
		return false
	}

	_, ok = mk().(secretHolder)

	return ok
}

// secretHolder is a request that carries private keys.
type secretHolder interface {
	secrets() []*secretHex
}

// secrets returns the decoded cborHex signing key of the request.
func (r *ColdRequest) secrets() []*secretHex { return []*secretHex{&r.SigningKey} }

// secrets returns the decoded cborHex owner signing key of the request.
func (r *ProvisionRequest) secrets() []*secretHex { return []*secretHex{&r.OwnerSigningKey} }

// keyDigest is the SHA-256 of the bytes a cborHex private key decodes to:
// the canonical request binds the key by it, so the key itself never passes
// through encoding/json, whose pooled buffers are not cleared. secretHex
// marshals it as the same hex string a host computes from the cborHex.
func keyDigest(key secretHex) secretHex {
	sum := sha256.Sum256(key)

	return secretHex(sum[:])
}

// canonicalRequest is the JSON of req with its authentication fields empty
// and each private key replaced by its keyDigest: what the host key signs a
// digest of.
func canonicalRequest(req hostAuthed) ([]byte, error) {
	a := req.hostAuth()
	saved := *a
	*a = HostAuth{}

	defer func() { *a = saved }()

	if h, ok := req.(secretHolder); ok {
		for _, p := range h.secrets() {
			if len(*p) == 0 {
				continue
			}

			key, digest := *p, keyDigest(*p)
			*p = digest

			defer func() { *p = key; clear(digest) }()
		}
	}

	return json.Marshal(req)
}

// AdminBinding is the digest a host key signs to authenticate a request to
// route: the domain string, the route, the canonical request and the
// challenge, length-prefixed as in RequestBinding.
func AdminBinding(route string, canonical, challenge []byte) []byte {
	h := sha256.New()

	for _, field := range [][]byte{
		[]byte(adminDomain), []byte(route), canonical, challenge,
	} {
		h.Write([]byte(strconv.Itoa(len(field)) + ":"))
		h.Write(field)
	}

	return h.Sum(nil)
}

// SignAdminRequest returns body, the JSON request for route, carrying the
// challenge, the public key of key and its signature. Fields the route does
// not take are refused, as the device does.
func SignAdminRequest(
	route string,
	body []byte,
	key crypto.Signer,
	challenge []byte,
) ([]byte, error) {
	mk, ok := adminRequests[route]
	if !ok {
		return nil, fmt.Errorf(
			"route %s does not take host authentication",
			route,
		)
	}

	req := mk()

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()

	if err := dec.Decode(req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return nil, fmt.Errorf("malformed request for %s", route)
	}

	canonical, err := canonicalRequest(req)
	if err != nil {
		return nil, err
	}

	pub, err := HostPublicKey(key)
	if err != nil {
		return nil, err
	}

	sig, err := SignHost(key, AdminBinding(route, canonical, challenge))
	if err != nil {
		return nil, err
	}

	*req.hostAuth() = HostAuth{
		Challenge:     challenge,
		HostKey:       pub,
		HostSignature: sig,
	}

	return json.Marshal(req)
}

// handleAdmin is handle for a route that changes the device. With no host key
// registered for any network or chain the first request is served unsigned,
// so a fresh device can be set up. Once one exists the request must carry a
// signature from a key this build trusts; the device wipe is the way out
// when every such key is lost.
func handleAdmin[Req any, P interface {
	*Req
	hostAuthed
}, Resp any](s *Service, route string, fn func(Req) (Resp, error)) http.HandlerFunc {
	if AdminRouteContainsSecrets(route) {
		return handleEncryptedAdmin[Req, P](s, route, fn)
	}

	return handle(s, func(req Req) (Resp, error) {
		var zero Resp

		// the caller is known only while this request runs
		defer func() { s.caller = caller{} }()

		if err := s.authorizeAdmin(route, P(&req)); err != nil {
			return zero, err
		}

		return fn(req)
	})
}

// ResetHandler authenticates a reset request and schedules reset under the
// image's admin-route authentication rules.
func (s *Service) ResetHandler(reset func()) http.HandlerFunc {
	return handleWithResponse(
		s,
		func(req ResetRequest) (struct{}, error) {
			defer func() { s.caller = caller{} }()

			if err := s.authorizeAdmin(RouteReset, &req); err != nil {
				return struct{}{}, err
			}

			reset()

			return struct{}{}, nil
		},
		func(w http.ResponseWriter, _ *http.Request, _ struct{}) {
			fmt.Fprintln(w, "resetting")
		},
	)
}

func handleEncryptedAdmin[Req any, P interface {
	*Req
	hostAuthed
}, Resp any](s *Service, route string, fn func(Req) (Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowed(w, r, Address) {
			return
		}

		wire, err := io.ReadAll(
			http.MaxBytesReader(w, r.Body, maxEncryptedRequest),
		)
		if err != nil {
			http.Error(w, errMalformedRequest.Error(), http.StatusBadRequest)
			return
		}
		defer clear(wire)

		var fields map[string]ignored
		if err = json.Unmarshal(wire, &fields); err != nil {
			http.Error(w, errMalformedRequest.Error(), http.StatusBadRequest)
			return
		}
		_, encrypted := fields["ciphertext"]
		if !encrypted && len(wire) > maxRequest {
			http.Error(w, errMalformedRequest.Error(), http.StatusBadRequest)
			return
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		if s.chip == nil {
			http.Error(w, errNoChip.Error(), http.StatusServiceUnavailable)
			return
		}

		body := wire
		if encrypted {
			var request EncryptedAdminRequest
			dec := json.NewDecoder(bytes.NewReader(wire))
			dec.DisallowUnknownFields()
			if err = dec.Decode(&request); err != nil ||
				dec.Decode(&struct{}{}) != io.EOF {
				http.Error(
					w,
					errMalformedRequest.Error(),
					http.StatusBadRequest,
				)
				return
			}
			if s.adminFailuresSpent() {
				http.Error(
					w,
					errAdminFailuresBusy.Error(),
					http.StatusBadRequest,
				)
				return
			}
			// a request whose challenge is not valid fails before any
			// key-exchange or chip work and is not counted
			worked := s.validateChallenge(request.Challenge) == nil
			body, err = s.openAdminRequest(route, request)
			if err != nil {
				if worked {
					s.countAdminFailure()
				}
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		defer clear(body)

		var req Req
		if err = decodeSecretRequest(body, P(&req)); err != nil {
			if encrypted {
				s.countAdminFailure()
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer clearSecrets(P(&req))
		if !encrypted {
			for _, secret := range any(P(&req)).(secretHolder).secrets() {
				if len(*secret) != 0 {
					http.Error(
						w,
						"private-key provisioning request must be encrypted",
						http.StatusBadRequest,
					)
					return
				}
			}
		}
		defer func() { s.caller = caller{} }()

		if err = s.authorizeAdmin(route, P(&req)); err != nil {
			// an opened request that fails authentication cost the
			// same key-exchange and chip work as one that fails to open
			if encrypted {
				s.countAdminFailure()
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := fn(req)
		if err != nil {
			// a failed operation cost the same key-exchange and chip
			// work as a request that fails to open
			if encrypted {
				s.countAdminFailure()
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			s.logf("admin %s: write response: %v", route, err)
		}
	}
}

// authorizeAdmin checks req's host authentication for route.
func (s *Service) authorizeAdmin(route string, req hostAuthed) error {
	if s.hostKeysBad {
		return errHostKeysBad
	}

	s.caller = caller{}

	if s.multi() {
		return s.authorizeMulti(route, req)
	}

	// no host key of any scope: the bootstrap state
	if len(s.hostEntries) == 0 {
		return nil
	}

	canonical, err := canonicalRequest(req)
	if err != nil {
		s.logf("canonical request: %v", err)
		return errDevice
	}

	a := req.hostAuth()

	return s.authenticateHost(
		a.HostKey,
		a.HostSignature,
		a.Challenge,
		AdminBinding(route, canonical, a.Challenge),
	)
}

// adminFailuresSpent reports whether adminFailureBurst encrypted admin
// requests have failed within the current window.
func (s *Service) adminFailuresSpent() bool {
	now := s.clock()
	if s.adminFailWindow.IsZero() || now.Before(s.adminFailWindow) ||
		now.Sub(s.adminFailWindow) >= adminFailureWindow {
		s.adminFailWindow = time.Time{}
		s.adminFailCount = 0
	}

	return s.adminFailCount >= adminFailureBurst
}

// countAdminFailure records an encrypted admin request that failed after its
// challenge was found valid.
func (s *Service) countAdminFailure() {
	// the window may have expired while the request was being worked on;
	// recheck so the failure lands in the current window
	s.adminFailuresSpent()
	if s.adminFailWindow.IsZero() {
		s.adminFailWindow = s.clock()
	}
	if s.adminFailCount < adminFailureBurst {
		s.adminFailCount++
	}
}
