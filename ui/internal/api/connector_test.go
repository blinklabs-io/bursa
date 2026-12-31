// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/ui/internal/connector"
	"github.com/blinklabs-io/bursa/ui/internal/spend"
	"github.com/blinklabs-io/bursa/ui/internal/vault"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
)

var testConnectorKeys sync.Map

func newTestConnectorKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, base64.RawURLEncoding.EncodeToString(encoded)
}

func authorizeTestConnectorRequest(
	t *testing.T,
	svc *connector.Service,
	authority string,
	req *http.Request,
) {
	t.Helper()
	keyValue, ok := testConnectorKeys.Load(authority)
	if !ok {
		t.Fatal("missing test connector private key")
	}
	challenge, err := svc.IssueChallenge(req.Header.Get("Origin"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	bodyDigest := sha256.Sum256(body)
	payload := []byte(
		"bursa-connector-v1\n" + challenge + "\n" + req.Method + "\n" + req.URL.Path + "\n" +
			base64.RawURLEncoding.EncodeToString(bodyDigest[:]),
	)
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, keyValue.(*ecdsa.PrivateKey), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	req.Header.Set("X-Bursa-Challenge", challenge)
	req.Header.Set("X-Bursa-Signature", base64.RawURLEncoding.EncodeToString(signature))
}

// fakeConnectorBackend is a minimal Backend implementation for tests in this package.
type fakeConnectorBackend struct{}

func (f *fakeConnectorBackend) NetworkID() int { return 0 }

func (f *fakeConnectorBackend) Utxos(
	_ context.Context,
	_ string,
	_ *connector.Paginate,
) ([]string, error) {
	return nil, nil
}

func (f *fakeConnectorBackend) Balance(
	_ context.Context,
) (string, error) {
	return "", nil
}

func (f *fakeConnectorBackend) UsedAddresses(
	_ context.Context,
	_ *connector.Paginate,
) ([]string, error) {
	return nil, nil
}

func (f *fakeConnectorBackend) UnusedAddresses(
	_ context.Context,
) ([]string, error) {
	return nil, nil
}

func (f *fakeConnectorBackend) ChangeAddress(
	_ context.Context,
) (string, error) {
	return "", nil
}

func (f *fakeConnectorBackend) RewardAddresses(
	_ context.Context,
) ([]string, error) {
	return nil, nil
}

func (f *fakeConnectorBackend) Collateral(
	_ context.Context,
	_ string,
) ([]string, error) {
	return nil, nil
}

func (f *fakeConnectorBackend) BindingGeneration() uint64 { return 0 }

func (f *fakeConnectorBackend) InspectTx(
	_ context.Context,
	_ string,
) (spend.TxSummary, error) {
	return spend.TxSummary{}, nil
}

func (f *fakeConnectorBackend) SignTx(
	_ context.Context,
	_ string,
	_ bool,
	_ string,
) (string, error) {
	return "", nil
}

func (f *fakeConnectorBackend) SignData(
	_, _, _ string,
) (string, string, error) {
	return "", "", nil
}

func (f *fakeConnectorBackend) SubmitTx(
	_ context.Context,
	_ string,
) (string, error) {
	return "", nil
}

func (f *fakeConnectorBackend) PubDRepKey(
	_ string,
) (string, error) {
	return "", nil
}

func (f *fakeConnectorBackend) RegisteredPubStakeKeys(
	_ string,
) ([]string, error) {
	return nil, nil
}

func (f *fakeConnectorBackend) UnregisteredPubStakeKeys(
	_ string,
) ([]string, error) {
	return nil, nil
}

// newTestService creates a real connector.Service, pairs it with the given
// extensionID, and returns the service with its public-key authority.
func newTestService(
	t *testing.T,
	extensionID string,
) (*connector.Service, string) {
	t.Helper()
	svc := connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	svc.SetActiveAccount("test-wallet", &wallet.Account{AccountIndex: 0})
	code, err := svc.BeginPair(extensionID)
	if err != nil {
		t.Fatalf("BeginPair: %v", err)
	}
	key, publicKey := newTestConnectorKey(t)
	token, err := svc.ConfirmPair(extensionID, code, publicKey)
	if err != nil {
		t.Fatalf("ConfirmPair: %v", err)
	}
	testConnectorKeys.Store(token, key)
	t.Cleanup(func() { testConnectorKeys.Delete(token) })
	return svc, token
}

// newOKHandler returns a handler that flips *called to true and responds 200,
// so a test can assert whether the middleware actually passed the request
// through to the next handler.
func newOKHandler(called *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*called = true
		w.WriteHeader(http.StatusOK)
	})
}

// numericCodeRe matches any plausible numeric pairing code in a string.
var numericCodeRe = regexp.MustCompile(`\b\d{6,}\b`)

func TestConnectorPairRoute(t *testing.T) {
	const extID = "chrome-extension://testpair"

	newSvc := func(t *testing.T) *connector.Service {
		t.Helper()
		return connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	}

	t.Run("initiate: empty code → 202, no code in body", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)

		_, publicKey := newTestConnectorKey(t)
		body := `{"extension_id":"` + extID + `","public_key":"` + publicKey + `"}`
		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pair",
			strings.NewReader(body),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", extID)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", rec.Code)
		}
		// Security: ensure no numeric pairing code leaked in response body.
		if numericCodeRe.MatchString(rec.Body.String()) {
			t.Errorf(
				"response body contains a numeric pairing code (security leak): %q",
				rec.Body.String(),
			)
		}
		var resp map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		if resp["status"] != "pending" {
			t.Errorf("status field = %q, want \"pending\"", resp["status"])
		}
	})

	t.Run(
		"confirm: correct code → 200 without a bearer secret",
		func(t *testing.T) {
			svc := newSvc(t)
			mux := http.NewServeMux()
			registerConnector(mux, svc, withConnectorPairingCodeAuthorizer(func(string) error { return nil }))

			// Learn the code directly (simulates in-app display).
			_, publicKey := newTestConnectorKey(t)
			if err := svc.BeginKeyPair(extID, publicKey); err != nil {
				t.Fatal(err)
			}
			code := svc.PendingPairings()[0].Code
			body := `{"extension_id":"` + extID + `","code":"` + code + `","public_key":"` + publicKey + `"}`
			req := httptest.NewRequest(
				http.MethodPost,
				"/connector/confirm-pair",
				strings.NewReader(body),
			)
			req.Header.Set("Content-Type", "application/json")
			req.Host = "127.0.0.1:8090"
			req.Header.Set("Origin", "http://127.0.0.1:8090")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf(
					"status = %d, want 200; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
			var resp map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response is not valid JSON: %v", err)
			}
			if resp["ok"] != true || resp["token"] != nil {
				t.Fatalf("response = %#v, want ok without token", resp)
			}
		},
	)

	t.Run("confirm: wrong code → 403", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)

		// Start a pair so the extension_id is known to the service.
		svc.BeginPair(extID)

		_, publicKey := newTestConnectorKey(t)
		body := `{"extension_id":"` + extID + `","code":"000000","public_key":"` + publicKey + `"}`
		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pair",
			strings.NewReader(body),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", extID)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("malformed JSON → 400", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)

		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pair",
			strings.NewReader("{bad json"),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", extID)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("empty extension_id → 400", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)

		body := `{"extension_id":"","code":""}`
		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pair",
			strings.NewReader(body),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", extID)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestConnectorPairOriginPolicy(t *testing.T) {
	t.Parallel()
	const extID = "chrome-extension://testpair"

	post := func(t *testing.T, svc *connector.Service, origin, body string) *httptest.ResponseRecorder {
		t.Helper()
		mux := http.NewServeMux()
		registerConnector(mux, svc)
		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pair",
			strings.NewReader(body),
		)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	tests := []struct {
		name   string
		origin string
	}{
		{"missing origin", ""},
		{"web page origin", "https://evil.example"},
		{"different extension", "chrome-extension://other"},
	}
	for _, tc := range tests {
		t.Run(
			tc.name+" is refused without creating a pairing",
			func(t *testing.T) {
				t.Parallel()
				svc := connector.NewService(
					t.TempDir(),
					&fakeConnectorBackend{},
					nil,
				)
				rec := post(t, svc, tc.origin, `{"extension_id":"`+extID+`"}`)
				if rec.Code != http.StatusForbidden {
					t.Fatalf(
						"initiate status = %d, want 403; body: %s",
						rec.Code,
						rec.Body.String(),
					)
				}
				if got := len(svc.PendingPairings()); got != 0 {
					t.Fatalf("refused request created %d pending pairings", got)
				}
			},
		)
	}

	t.Run(
		"confirm with a foreign origin is refused and keeps the code usable",
		func(t *testing.T) {
			t.Parallel()
			svc := connector.NewService(
				t.TempDir(),
				&fakeConnectorBackend{},
				nil,
			)
			_, publicKey := newTestConnectorKey(t)
			err := svc.BeginKeyPair(extID, publicKey)
			code := svc.PendingPairings()[0].Code
			if err != nil {
				t.Fatalf("BeginPair: %v", err)
			}
			rec := post(
				t,
				svc,
				"https://evil.example",
				`{"extension_id":"`+extID+`","code":"`+code+`","public_key":"`+publicKey+`"}`,
			)
			if rec.Code != http.StatusForbidden {
				t.Fatalf(
					"status = %d, want 403; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
			if err := svc.ConfirmDesktopPair(extID, code); err != nil {
				t.Fatal(err)
			}
		},
	)

	t.Run(
		"bare extension id matches its normalized origin",
		func(t *testing.T) {
			t.Parallel()
			svc := connector.NewService(
				t.TempDir(),
				&fakeConnectorBackend{},
				nil,
			)
			_, publicKey := newTestConnectorKey(t)
			rec := post(t, svc, extID, `{"extension_id":"testpair","public_key":"`+publicKey+`"}`)
			if rec.Code != http.StatusAccepted {
				t.Fatalf(
					"status = %d, want 202; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
		},
	)

	t.Run(
		"oversized pairing body is refused before decoding",
		func(t *testing.T) {
			t.Parallel()
			svc := connector.NewService(
				t.TempDir(),
				&fakeConnectorBackend{},
				nil,
			)
			// Well under the mux-wide request limit, far over what a pairing needs.
			body := `{"extension_id":"` + extID + `","code":"` + strings.Repeat(
				"0",
				64<<10,
			) + `"}`
			rec := post(t, svc, extID, body)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf(
					"status = %d, want 413; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
		},
	)

	t.Run(
		"valid pairing object followed by oversized trailing data is refused",
		func(t *testing.T) {
			t.Parallel()
			svc := connector.NewService(
				t.TempDir(),
				&fakeConnectorBackend{},
				nil,
			)
			body := `{"extension_id":"testpair"}` + strings.Repeat(
				" ",
				64<<10,
			) + `x`
			rec := post(t, svc, extID, body)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf(
					"status = %d, want 413; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
			if got := len(svc.PendingPairings()); got != 0 {
				t.Fatalf("oversized request created %d pending pairings", got)
			}
		},
	)

	t.Run(
		"valid pairing object followed by trailing data is refused",
		func(t *testing.T) {
			t.Parallel()
			svc := connector.NewService(
				t.TempDir(),
				&fakeConnectorBackend{},
				nil,
			)
			rec := post(t, svc, extID, `{"extension_id":"testpair"} {}`)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf(
					"status = %d, want 400; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
		},
	)
}

// decideWhenPending polls svc.Pending() until at least one request appears (or
// 2 seconds elapse), then calls svc.Decide with the given Decision.
func decideWhenPending(
	t *testing.T,
	svc *connector.Service,
	d connector.Decision,
) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending := svc.Pending()
		if len(pending) > 0 {
			if err := svc.Decide(pending[0].ID, d); err != nil {
				t.Errorf("Decide: %v", err)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("decideWhenPending: no pending request within 2s")
}

// TestConnectorErrorCode unit-tests the connectorErrorCode helper across the
// full method/error matrix without any HTTP layer.
func TestConnectorErrorCode(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		err        error
		wantStatus int
		wantCode   int
		wantInfo   string
	}{
		// ErrNotGranted → 403, -3
		{
			"ErrNotGranted/getBalance",
			"getBalance",
			connector.ErrNotGranted,
			403,
			-3,
			"connector: origin not granted",
		},
		// ErrRefused → 403, -3
		{
			"ErrRefused/unknown",
			"unknown",
			connector.ErrRefused,
			403,
			-3,
			"connector: refused",
		},
		// Unknown address usage is temporarily unavailable but remains a CIP-30 Refused error.
		{
			"ErrAddressUsageUnknown",
			"getUsedAddresses",
			connector.ErrAddressUsageUnknown,
			503,
			-3,
			"connector: address usage is unavailable",
		},
		// ErrTimeout → 408, -3
		{
			"ErrTimeout",
			"signTx",
			connector.ErrTimeout,
			408,
			-3,
			"request timed out",
		},
		// ErrQueueFull → 429, -3
		{
			"ErrQueueFull",
			"signTx",
			connector.ErrQueueFull,
			429,
			-3,
			"connector: too many pending requests",
		},
		// ErrUserDeclined by method
		{
			"ErrUserDeclined/signData",
			"signData",
			connector.ErrUserDeclined,
			403,
			3,
			"connector: user declined",
		},
		{
			"ErrUserDeclined/signTx",
			"signTx",
			connector.ErrUserDeclined,
			403,
			2,
			"connector: user declined",
		},
		{
			"ErrUserDeclined/submitTx",
			"submitTx",
			connector.ErrUserDeclined,
			403,
			1,
			"connector: user declined",
		},
		{
			"ErrUserDeclined/other",
			"enable",
			connector.ErrUserDeclined,
			403,
			-3,
			"connector: user declined",
		},
		// internal error → 500, -2
		{"internalError", "getBalance", errors.New("boom"), 500, -2, "boom"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, code, info := connectorErrorCode(tc.method, tc.err)
			if status != tc.wantStatus {
				t.Errorf("httpStatus = %d, want %d", status, tc.wantStatus)
			}
			if code != tc.wantCode {
				t.Errorf("error_code = %d, want %d", code, tc.wantCode)
			}
			if info != tc.wantInfo {
				t.Errorf("info = %q, want %q", info, tc.wantInfo)
			}
		})
	}
}

// TestConnectorRequest tests the POST /connector/request route.
func TestConnectorRequest(t *testing.T) {
	const extID = "chrome-extension://reqtest"

	// newSvcServer creates a paired service and an httptest.Server with
	// registerConnector wired up and the middleware applied. Returns the service,
	// server, and the public-key authority.
	newSvcServer := func(t *testing.T) (*connector.Service, *httptest.Server, string) {
		t.Helper()
		svc, token := newTestService(t, extID)
		mux := http.NewServeMux()
		registerConnector(mux, svc)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return svc, srv, token
	}

	// post sends a POST /connector/request with the given JSON body (no auth headers).
	// The returned *http.Response body is already read and closed.
	postRequest := func(t *testing.T, svc *connector.Service, srv *httptest.Server, token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(
			http.MethodPost,
			srv.URL+"/connector/request",
			strings.NewReader(body),
		)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", extID)
		authorizeTestConnectorRequest(t, svc, token, req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		return resp
	}

	t.Run("ungranted origin → 403 error_code -3", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		body := `{"origin":"https://a.io","method":"getBalance","params":null}`
		resp := postRequest(t, svc, srv, token, body)
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		var out struct {
			ErrorCode int    `json:"error_code"`
			Info      string `json:"info"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if out.ErrorCode != -3 {
			t.Errorf("error_code = %d, want -3", out.ErrorCode)
		}
	})

	t.Run("malformed body → 400 error_code -1", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		resp := postRequest(t, svc, srv, token, "{bad json")
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
		var out struct {
			ErrorCode int `json:"error_code"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if out.ErrorCode != -1 {
			t.Errorf("error_code = %d, want -1", out.ErrorCode)
		}
	})

	t.Run("empty method → 400 error_code -1", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		body := `{"origin":"https://a.io","method":"","params":null}`
		resp := postRequest(t, svc, srv, token, body)
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
		var out struct {
			ErrorCode int `json:"error_code"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if out.ErrorCode != -1 {
			t.Errorf("error_code = %d, want -1", out.ErrorCode)
		}
	})

	t.Run("enable approved → 200 result true", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		// Fire enable in a goroutine (it blocks until decided).
		type result struct {
			resp *http.Response
		}
		ch := make(chan result, 1)
		go func() {
			body := `{"origin":"https://b.io","method":"enable","params":null}`
			resp := postRequest(t, svc, srv, token, body)
			ch <- result{resp: resp}
		}()

		// Wait for the request to appear in the queue, then approve.
		decideWhenPending(t, svc, connector.Decision{Approved: true})

		res := <-ch
		defer res.resp.Body.Close()

		if res.resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", res.resp.StatusCode)
		}
		var out struct {
			Result json.RawMessage `json:"result"`
		}
		if err := json.NewDecoder(res.resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if string(out.Result) != "true" {
			t.Errorf("result = %s, want true", out.Result)
		}
	})

	t.Run("signTx rejected → 403 error_code 2", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		// First grant the origin via enable.
		enableDone := make(chan struct{})
		go func() {
			defer close(enableDone)
			body := `{"origin":"https://c.io","method":"enable","params":null}`
			resp := postRequest(t, svc, srv, token, body)
			resp.Body.Close()
		}()
		decideWhenPending(t, svc, connector.Decision{Approved: true})
		<-enableDone

		// Now fire signTx in a goroutine and reject it.
		type result struct {
			resp *http.Response
		}
		ch := make(chan result, 1)
		go func() {
			body := `{"origin":"https://c.io","method":"signTx","params":{"tx":"aabbcc","partialSign":false}}`
			resp := postRequest(t, svc, srv, token, body)
			ch <- result{resp: resp}
		}()

		decideWhenPending(t, svc, connector.Decision{Approved: false})

		res := <-ch
		defer res.resp.Body.Close()

		if res.resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", res.resp.StatusCode)
		}
		var out struct {
			ErrorCode int `json:"error_code"`
		}
		if err := json.NewDecoder(res.resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if out.ErrorCode != 2 {
			t.Errorf(
				"error_code = %d, want 2 (TxSignError.UserDeclined)",
				out.ErrorCode,
			)
		}
	})
}

func TestConnectorRequestUnpairRevokesPendingAuthorization(t *testing.T) {
	const (
		extID      = "chrome-extension://pending-revocation"
		dappOrigin = "https://pending.example"
	)
	svc, token := newTestService(t, extID)
	mux := http.NewServeMux()
	registerConnector(mux, svc)

	request := httptest.NewRequest(
		http.MethodPost,
		"http://localhost/connector/request",
		strings.NewReader(
			`{"origin":"`+dappOrigin+`","method":"enable","params":null}`,
		),
	)
	request.Header.Set("Origin", extID)
	authorizeTestConnectorRequest(t, svc, token, request)
	requestResult := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		mux.ServeHTTP(requestResult, request)
		close(done)
	}()

	var pendingID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending := svc.Pending()
		if len(pending) > 0 {
			pendingID = pending[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pendingID == "" {
		t.Fatal("request did not reach approval queue")
	}

	unpair := httptest.NewRequest(
		http.MethodPost,
		"http://localhost/connector/unpair",
		nil,
	)
	unpair.Header.Set("Origin", "http://localhost")
	unpairResult := httptest.NewRecorder()
	mux.ServeHTTP(unpairResult, unpair)
	if unpairResult.Code != http.StatusOK {
		t.Fatalf("unpair status = %d, want 200", unpairResult.Code)
	}

	code, err := svc.BeginPair(extID)
	if err != nil {
		t.Fatalf("BeginPair: %v", err)
	}
	_, publicKey := newTestConnectorKey(t)
	if _, err := svc.ConfirmPair(extID, code, publicKey); err != nil {
		t.Fatalf("ConfirmPair: %v", err)
	}

	decision := httptest.NewRequest(
		http.MethodPost,
		"http://localhost/connector/decide",
		strings.NewReader(
			fmt.Sprintf(
				`{"id":%q,"approved":true,"password":""}`,
				pendingID,
			),
		),
	)
	decision.Header.Set("Origin", "http://localhost")
	decisionResult := httptest.NewRecorder()
	mux.ServeHTTP(decisionResult, decision)
	if decisionResult.Code == http.StatusOK {
		t.Fatal("revoked request remained approvable")
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("connector request did not return after unpair")
	}
	if requestResult.Code != http.StatusForbidden {
		t.Fatalf(
			"request status = %d, want 403; body: %s",
			requestResult.Code,
			requestResult.Body.String(),
		)
	}
	for _, origin := range svc.Grants() {
		if origin == dappOrigin {
			t.Fatal("revoked request created a grant")
		}
	}
}

// TestConnectorSelfRevoke tests POST /connector/self-revoke: the
// extension-facing, token-gated counterpart of the SPA-facing
// /connector/grants/revoke. The paired extension's popup has no way to
// satisfy strictSameOrigin (its Origin is chrome-extension://<id>, not the
// API's own host), so it must be able to revoke a grant using its bearer
// token instead.
func TestConnectorSelfRevoke(t *testing.T) {
	const extID = "chrome-extension://selfrevoketest"

	newSvcServer := func(t *testing.T) (*connector.Service, *httptest.Server, string) {
		t.Helper()
		svc, token := newTestService(t, extID)
		mux := http.NewServeMux()
		registerConnector(mux, svc)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return svc, srv, token
	}

	postSelfRevoke := func(t *testing.T, svc *connector.Service, srv *httptest.Server, token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(
			http.MethodPost,
			srv.URL+"/connector/self-revoke",
			strings.NewReader(body),
		)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", extID)
		if _, ok := testConnectorKeys.Load(token); ok {
			authorizeTestConnectorRequest(t, svc, token, req)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		return resp
	}

	t.Run("valid token revokes a granted origin", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		done := make(chan struct{})
		go func() {
			defer close(done)
			//nolint:errcheck
			svc.Handle(
				context.Background(),
				"https://selfrevoke.io",
				"enable",
				nil,
			)
		}()
		decideWhenPending(t, svc, connector.Decision{Approved: true})
		<-done

		grants := svc.Grants()
		found := false
		for _, g := range grants {
			if g == "https://selfrevoke.io" {
				found = true
			}
		}
		if !found {
			t.Fatalf("grant not present before revoke: %v", grants)
		}

		resp := postSelfRevoke(
			t,
			svc,
			srv,
			token,
			`{"origin":"https://selfrevoke.io"}`,
		)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		for _, g := range svc.Grants() {
			if g == "https://selfrevoke.io" {
				t.Fatalf(
					"origin still granted after self-revoke: %v",
					svc.Grants(),
				)
			}
		}
	})

	t.Run("missing/invalid token → 401, grant untouched", func(t *testing.T) {
		svc, srv, _ := newSvcServer(t)

		done := make(chan struct{})
		go func() {
			defer close(done)
			//nolint:errcheck
			svc.Handle(
				context.Background(),
				"https://stillgranted.io",
				"enable",
				nil,
			)
		}()
		decideWhenPending(t, svc, connector.Decision{Approved: true})
		<-done

		resp := postSelfRevoke(
			t,
			svc,
			srv,
			"wrong-token",
			`{"origin":"https://stillgranted.io"}`,
		)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}

		found := false
		for _, g := range svc.Grants() {
			if g == "https://stillgranted.io" {
				found = true
			}
		}
		if !found {
			t.Error("grant was removed despite an invalid token")
		}
	})

	t.Run("empty origin → 400", func(t *testing.T) {
		svc, srv, token := newSvcServer(t)

		resp := postSelfRevoke(t, svc, srv, token, `{"origin":""}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
	})
}

// TestConnectorEvents tests GET /connector/events using a real httptest.Server
// (ResponseRecorder cannot flush mid-handler, so a live server is required).
func TestConnectorEvents(t *testing.T) {
	svc := connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	svc.SetActiveAccount("test-wallet", &wallet.Account{AccountIndex: 0})

	mux := http.NewServeMux()
	registerConnector(mux, svc)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Use a 3 s deadline so the test cannot hang if something goes wrong.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		srv.URL+"/connector/events",
		nil,
	)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	// Browser EventSource can send this same-origin GET without an Origin header.
	// The loopback Host is the request's same-origin and DNS-rebinding boundary.
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want \"text/event-stream\"", ct)
	}

	// Fire enable in a goroutine: it enqueues and blocks until decided.
	// The SSE stream should emit a data event for this pending request.
	go func() {
		//nolint:errcheck // background; we only care about whether a request appears
		svc.Handle(
			context.Background(),
			"https://a.io",
			"enable",
			nil,
		) //nolint:errcheck
	}()

	type queueSnapshot struct {
		Type    string              `json:"type"`
		Pending []connector.Request `json:"pending"`
	}

	// Read authoritative snapshots until the pending request appears.
	scanner := bufio.NewScanner(resp.Body)
	found := false
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		var snapshot queueSnapshot
		if err := json.Unmarshal([]byte(payload), &snapshot); err != nil ||
			snapshot.Type != "snapshot" {
			continue
		}
		for _, pending := range snapshot.Pending {
			if pending.Method == "enable" && pending.Origin == "https://a.io" {
				found = true
				break
			}
		}
		if found {
			break
		}
	}

	if !found {
		t.Error(
			"did not receive expected SSE data event for pending enable request",
		)
	}

	// Decide the request and require a subsequent authoritative empty snapshot,
	// proving removals/timeouts cannot remain stuck in the overlay.
	for _, pending := range svc.Pending() {
		_ = svc.Decide(pending.ID, connector.Decision{Approved: false})
	}
	removed := false
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var snapshot queueSnapshot
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &snapshot); err == nil &&
			snapshot.Type == "snapshot" &&
			len(snapshot.Pending) == 0 {
			removed = true
			break
		}
	}
	if !removed {
		t.Error("did not receive authoritative empty snapshot after decision")
	}
	// cancel() (deferred above) ends the SSE stream.
}

func TestConnectorEventsRejectsCrossOrigin(t *testing.T) {
	svc := connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	handler := handleConnectorEvents(svc)

	tests := []struct {
		name   string
		host   string
		origin string
	}{
		{
			name:   "cross-origin header",
			host:   "127.0.0.1:8090",
			origin: "https://evil.example",
		},
		{
			name: "DNS-rebound Host without Origin",
			host: "evil.example:8090",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/connector/events", nil)
			req.Host = test.host
			if test.origin != "" {
				req.Header.Set("Origin", test.origin)
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf(
					"status = %d, want 403; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
		})
	}
}

type writeDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *writeDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestConnectorRequestClearsWriteDeadline(t *testing.T) {
	svc := connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	req := httptest.NewRequest(
		http.MethodPost,
		"/connector/request",
		strings.NewReader(
			`{"origin":"https://a.io","method":"isEnabled"}`,
		),
	)
	rec := &writeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}

	handleConnectorRequest(svc).ServeHTTP(rec, req)

	if len(rec.deadlines) != 1 || !rec.deadlines[0].IsZero() {
		t.Fatalf(
			"write deadlines = %v, want one cleared deadline",
			rec.deadlines,
		)
	}
}

// TestConnectorGrants tests GET /connector/grants, POST /connector/grants/revoke,
// POST /connector/decide, POST /connector/unpair, and the same-origin guard.
func TestConnectorGrants(t *testing.T) {
	const extID = "chrome-extension://granttest"

	newSvc := func(t *testing.T) *connector.Service {
		t.Helper()
		return connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	}

	// newSvcPaired returns a paired service + its mux.
	newSvcPaired := func(t *testing.T) (*connector.Service, *http.ServeMux) {
		t.Helper()
		svc, _ := newTestService(t, extID)
		mux := http.NewServeMux()
		registerConnector(mux, svc)
		return svc, mux
	}
	strictReq := func(method, path, body string) *http.Request {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Origin", "http://127.0.0.1:8090")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		return req
	}

	t.Run(
		"GET /connector/grants returns grants + paired info",
		func(t *testing.T) {
			svc, mux := newSvcPaired(t)

			// Grant an origin by doing enable+decide via the service directly.
			done := make(chan struct{})
			go func() {
				defer close(done)
				//nolint:errcheck
				svc.Handle(
					context.Background(),
					"https://dapp.io",
					"enable",
					nil,
				)
			}()
			decideWhenPending(t, svc, connector.Decision{Approved: true})
			<-done

			req := httptest.NewRequest(http.MethodGet, "/connector/grants", nil)
			// No Origin header + loopback Host → same-origin (the real SPA GET).
			req.Host = "127.0.0.1:8090"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf(
					"status = %d, want 200; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
			var resp struct {
				Origins     []string `json:"origins"`
				Paired      bool     `json:"paired"`
				ExtensionID string   `json:"extension_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !resp.Paired {
				t.Error("expected paired = true")
			}
			if resp.ExtensionID != extID {
				t.Errorf("extension_id = %q, want %q", resp.ExtensionID, extID)
			}
			found := false
			for _, o := range resp.Origins {
				if o == "https://dapp.io" {
					found = true
				}
			}
			if !found {
				t.Errorf(
					"expected https://dapp.io in origins, got %v",
					resp.Origins,
				)
			}
		},
	)

	t.Run(
		"GET /connector/grants unpaired has paired=false and empty extension_id",
		func(t *testing.T) {
			svc := newSvc(t)
			mux := http.NewServeMux()
			registerConnector(mux, svc)

			req := httptest.NewRequest(http.MethodGet, "/connector/grants", nil)
			req.Host = "127.0.0.1:8090"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			var resp struct {
				Origins     []string `json:"origins"`
				Paired      bool     `json:"paired"`
				ExtensionID string   `json:"extension_id"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if resp.Paired {
				t.Error("expected paired = false for unpaired service")
			}
			if resp.ExtensionID != "" {
				t.Errorf("extension_id = %q, want empty", resp.ExtensionID)
			}
		},
	)

	t.Run(
		"POST /connector/grants/revoke removes a granted origin",
		func(t *testing.T) {
			svc, mux := newSvcPaired(t)

			// Grant an origin first.
			done := make(chan struct{})
			go func() {
				defer close(done)
				//nolint:errcheck
				svc.Handle(
					context.Background(),
					"https://revoke.io",
					"enable",
					nil,
				)
			}()
			decideWhenPending(t, svc, connector.Decision{Approved: true})
			<-done

			// Verify it's granted.
			grants := svc.Grants()
			found := false
			for _, g := range grants {
				if g == "https://revoke.io" {
					found = true
				}
			}
			if !found {
				t.Fatalf("grant not present before revoke: %v", grants)
			}

			body := `{"origin":"https://revoke.io"}`
			req := strictReq(http.MethodPost, "/connector/grants/revoke", body)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf(
					"status = %d, want 200; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}
			var resp map[string]bool
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !resp["ok"] {
				t.Error("expected ok=true")
			}
			// Verify revoked.
			for _, g := range svc.Grants() {
				if g == "https://revoke.io" {
					t.Error("origin still present after revoke")
				}
			}
		},
	)

	t.Run(
		"POST /connector/grants/revoke empty origin → 400",
		func(t *testing.T) {
			_, mux := newSvcPaired(t)

			body := `{"origin":""}`
			req := strictReq(http.MethodPost, "/connector/grants/revoke", body)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
		},
	)

	t.Run("POST /connector/decide unknown id → 404", func(t *testing.T) {
		_, mux := newSvcPaired(t)

		body := `{"id":"no-such-id","approved":true,"password":""}`
		req := strictReq(http.MethodPost, "/connector/decide", body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf(
				"status = %d, want 404; body: %s",
				rec.Code,
				rec.Body.String(),
			)
		}
	})

	t.Run(
		"POST /connector/decide real pending id → 200, goroutine unblocks",
		func(t *testing.T) {
			svc, mux := newSvcPaired(t)

			// Enqueue a request via Handle so we get a real pending id.
			enableDone := make(chan error, 1)
			go func() {
				_, err := svc.Handle(
					context.Background(),
					"https://decide.io",
					"enable",
					nil,
				)
				enableDone <- err
			}()

			// Wait for the request to appear in the queue.
			deadline := time.Now().Add(2 * time.Second)
			var pendingID string
			for time.Now().Before(deadline) {
				p := svc.Pending()
				if len(p) > 0 {
					pendingID = p[0].ID
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if pendingID == "" {
				t.Fatal("no pending request within 2s")
			}

			body := `{"id":"` + pendingID + `","approved":true,"password":""}`
			req := strictReq(http.MethodPost, "/connector/decide", body)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf(
					"status = %d, want 200; body: %s",
					rec.Code,
					rec.Body.String(),
				)
			}

			// Goroutine should unblock now.
			select {
			case <-enableDone:
				// Good.
			case <-time.After(2 * time.Second):
				t.Error(
					"Handle goroutine did not unblock within 2s after Decide",
				)
			}
		},
	)

	t.Run("POST /connector/decide malformed body → 400", func(t *testing.T) {
		_, mux := newSvcPaired(t)

		req := strictReq(http.MethodPost, "/connector/decide", "{bad json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("POST /connector/unpair → 200, idempotent", func(t *testing.T) {
		_, mux := newSvcPaired(t)

		for i := 0; i < 2; i++ {
			req := strictReq(http.MethodPost, "/connector/unpair", "")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf(
					"attempt %d: status = %d, want 200; body: %s",
					i+1,
					rec.Code,
					rec.Body.String(),
				)
			}
			var resp map[string]bool
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("attempt %d: decode: %v", i+1, err)
			}
			if !resp["ok"] {
				t.Errorf("attempt %d: expected ok=true", i+1)
			}
		}
	})

	t.Run("POST /connector/unpair reports storage failure", func(t *testing.T) {
		dir := t.TempDir()
		svc := connector.NewService(dir, &fakeConnectorBackend{}, nil)
		code, err := svc.BeginPair(extID)
		if err != nil {
			t.Fatalf("BeginPair: %v", err)
		}
		key, publicKey := newTestConnectorKey(t)
		token, err := svc.ConfirmPair(extID, code, publicKey)
		if err != nil {
			t.Fatalf("ConfirmPair: %v", err)
		}
		testConnectorKeys.Store(token, key)
		t.Cleanup(func() { testConnectorKeys.Delete(token) })
		// Replace the token file with a non-empty directory so removal fails.
		tokenPath := filepath.Join(dir, "connector-token.json")
		if err := os.Remove(tokenPath); err != nil {
			t.Fatalf("remove token file: %v", err)
		}
		if err := os.Mkdir(tokenPath, 0o700); err != nil {
			t.Fatalf("make token directory: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tokenPath, "retained"), []byte("token"), 0o600); err != nil {
			t.Fatalf("write token directory entry: %v", err)
		}

		mux := http.NewServeMux()
		registerConnector(mux, svc)
		req := strictReq(http.MethodPost, "/connector/unpair", "")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf(
				"status = %d, want 500; body: %s",
				rec.Code,
				rec.Body.String(),
			)
		}
		if svc.VerifyAuthority(token, extID) {
			t.Fatal("failed unpair must still revoke the in-memory token")
		}
	})

	t.Run("same-origin guard: cross-origin Origin → 403", func(t *testing.T) {
		_, mux := newSvcPaired(t)

		paths := []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/connector/grants", ""},
			{
				http.MethodPost,
				"/connector/grants/revoke",
				`{"origin":"https://x.io"}`,
			},
			{
				http.MethodPost,
				"/connector/decide",
				`{"id":"x","approved":false}`,
			},
			{http.MethodPost, "/connector/unpair", ""},
		}
		for _, p := range paths {
			var bodyReader *strings.Reader
			if p.body != "" {
				bodyReader = strings.NewReader(p.body)
			} else {
				bodyReader = strings.NewReader("")
			}
			req := httptest.NewRequest(p.method, p.path, bodyReader)
			req.Header.Set("Origin", "https://evil.example")
			req.Host = "localhost:8080"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf(
					"%s %s with evil Origin: status = %d, want 403",
					p.method,
					p.path,
					rec.Code,
				)
			}
		}
	})

	t.Run(
		"same-origin guard: GET grants no Origin header, loopback Host → allowed",
		func(t *testing.T) {
			_, mux := newSvcPaired(t)

			// The SPA's own same-origin GET omits Origin but always arrives over a
			// loopback Host — that case must still be allowed.
			req := httptest.NewRequest(http.MethodGet, "/connector/grants", nil)
			req.Host = "127.0.0.1:8090"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Errorf(
					"status = %d, want 200 for no-Origin GET over loopback",
					rec.Code,
				)
			}
		},
	)

	t.Run(
		"same-origin guard: GET grants no Origin header, rebound Host → rejected",
		func(t *testing.T) {
			_, mux := newSvcPaired(t)

			// A DNS-rebound page (evil.com → 127.0.0.1) fetching a relative URL sends
			// no Origin header but a public Host. This must be refused so the paired
			// extension ID and connected-origin list cannot leak.
			req := httptest.NewRequest(http.MethodGet, "/connector/grants", nil)
			req.Host = "evil.com"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf(
					"status = %d, want 403 for no-Origin GET over rebound Host",
					rec.Code,
				)
			}
		},
	)
}

// TestConnectorSameOriginDNSRebinding verifies the DNS-rebinding defence in
// sameOrigin: a request whose Host resolves to loopback but whose Host header
// is an external domain must be rejected even when Origin matches that domain.
func TestConnectorSameOriginDNSRebinding(t *testing.T) {
	_, mux := func() (*connector.Service, *http.ServeMux) {
		svc, _ := newTestService(t, "chrome-extension://rebindtest")
		m := http.NewServeMux()
		registerConnector(m, svc)
		return svc, m
	}()

	// A DNS-rebound host: Host: evil.com:8090 with matching Origin.
	// The same-origin exact-match would pass (Origin == "http://evil.com:8090"),
	// but the loopback guard must reject it because evil.com is not loopback.
	req := httptest.NewRequest(http.MethodGet, "/connector/grants", nil)
	req.Host = "evil.com:8090"
	req.Header.Set("Origin", "http://evil.com:8090")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf(
			"DNS-rebind: status = %d, want 403 (got body: %s)",
			rec.Code,
			rec.Body.String(),
		)
	}

	// Loopback host on any port must still pass.
	for _, tc := range []struct {
		host   string
		origin string
	}{
		{"127.0.0.1:9999", "http://127.0.0.1:9999"},
		{"localhost:8080", "http://localhost:8080"},
		{"[::1]:4242", "http://[::1]:4242"},
	} {
		req2 := httptest.NewRequest(http.MethodGet, "/connector/grants", nil)
		req2.Host = tc.host
		req2.Header.Set("Origin", tc.origin)
		rec2 := httptest.NewRecorder()
		mux.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Errorf("loopback host=%q origin=%q: status = %d, want 200",
				tc.host, tc.origin, rec2.Code)
		}
	}
}

// TestIsLoopbackHost unit-tests the isLoopbackHost helper directly.
func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.1:8080", true},
		{"localhost", true},
		{"localhost:9000", true},
		{"::1", true},
		{"[::1]", true},
		{"[::1]:4242", true},
		{"LOCALHOST", true},       // case-insensitive
		{"127.0.0.1:65535", true}, // high port
		{"evil.com", false},
		{"evil.com:8090", false},
		{"10.0.0.1", false},
		{"192.168.1.1:8080", false},
		{"", false},
	}
	for _, tc := range cases {
		got := isLoopbackHost(tc.host)
		if got != tc.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestConnectorMiddleware(t *testing.T) {
	const extID = "chrome-extension://abc123"
	svc, token := newTestService(t, extID)

	paired := func() (string, bool) { return svc.PairedExtensionID() }
	mw := connectorMiddleware(svc, paired)

	tests := []struct {
		name       string
		method     string
		path       string
		origin     string
		tokenHdr   string
		wantStatus int
		// optional header assertions
		wantCORSOrigin string // non-empty → check Access-Control-Allow-Origin
		wantNextCalled bool   // middleware should have called okHandler
	}{
		{
			name:           "valid token and origin reaches next handler",
			method:         http.MethodGet,
			path:           "/connector/utxos",
			origin:         extID,
			tokenHdr:       token,
			wantStatus:     http.StatusOK,
			wantCORSOrigin: extID,
			wantNextCalled: true,
		},
		{
			name:       "missing token returns 401",
			method:     http.MethodGet,
			path:       "/connector/utxos",
			origin:     extID,
			tokenHdr:   "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong token returns 401",
			method:     http.MethodGet,
			path:       "/connector/utxos",
			origin:     extID,
			tokenHdr:   "bad-token",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong origin returns 401",
			method:     http.MethodGet,
			path:       "/connector/utxos",
			origin:     "chrome-extension://evil",
			tokenHdr:   token,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:           "OPTIONS preflight returns 204 with CORS headers",
			method:         http.MethodOptions,
			path:           "/connector/utxos",
			origin:         extID,
			tokenHdr:       "",
			wantStatus:     http.StatusNoContent,
			wantCORSOrigin: extID,
		},
		{
			name:           "/connector/pair bypasses token check (no token)",
			method:         http.MethodPost,
			path:           "/connector/pair",
			origin:         extID,
			tokenHdr:       "",
			wantStatus:     http.StatusOK,
			wantNextCalled: true,
		},
		{
			// The pair exemption must be an EXACT path match. A crafted path
			// that merely ends in /connector/pair must NOT bypass the token
			// check, or it would widen the unauthenticated surface.
			name:       "crafted suffix path does not bypass token check",
			method:     http.MethodPost,
			path:       "/evil/connector/pair",
			origin:     extID,
			tokenHdr:   "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "pair prefix path does not bypass token check",
			method:     http.MethodPost,
			path:       "/connector/pairXYZ",
			origin:     extID,
			tokenHdr:   "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:           "CORS Allow-Origin header equals paired extension id",
			method:         http.MethodGet,
			path:           "/connector/balance",
			origin:         extID,
			tokenHdr:       token,
			wantStatus:     http.StatusOK,
			wantCORSOrigin: extID,
			wantNextCalled: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.tokenHdr != "" {
				if _, ok := testConnectorKeys.Load(tc.tokenHdr); ok {
					req.Header.Set("Origin", extID)
					authorizeTestConnectorRequest(t, svc, tc.tokenHdr, req)
					req.Header.Set("Origin", tc.origin)
				} else {
					req.Header.Set("X-Bursa-Challenge", "invalid")
					req.Header.Set("X-Bursa-Signature", "invalid")
				}
			}

			var nextCalled bool
			rec := httptest.NewRecorder()
			mw(newOKHandler(&nextCalled)).ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if nextCalled != tc.wantNextCalled {
				t.Errorf(
					"next handler called = %v, want %v",
					nextCalled,
					tc.wantNextCalled,
				)
			}
			if tc.wantCORSOrigin != "" {
				got := rec.Header().Get("Access-Control-Allow-Origin")
				if got != tc.wantCORSOrigin {
					t.Errorf(
						"Access-Control-Allow-Origin = %q, want %q",
						got,
						tc.wantCORSOrigin,
					)
				}
			}
		})
	}
}

func TestConnectorMiddlewareNormalizesRawPairedExtensionID(t *testing.T) {
	svc, token := newTestService(t, "abc123")
	paired := func() (string, bool) { return svc.PairedExtensionID() }
	mw := connectorMiddleware(svc, paired)

	var nextCalled bool
	req := httptest.NewRequest(http.MethodGet, "/connector/utxos", nil)
	req.Header.Set("Origin", "chrome-extension://abc123")
	authorizeTestConnectorRequest(t, svc, token, req)
	rec := httptest.NewRecorder()

	mw(newOKHandler(&nextCalled)).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	if !nextCalled {
		t.Fatal("next handler was not called")
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "chrome-extension://abc123" {
		t.Fatalf(
			"Access-Control-Allow-Origin = %q, want chrome-extension://abc123",
			got,
		)
	}
}

func TestConnectorMiddlewareAcceptsFirefoxExtensionOrigin(t *testing.T) {
	t.Parallel()
	const origin = "moz-extension://5c0cbe2a-0e5f-4b0a-9a3c-1f2f6c0c1d11"
	svc, token := newTestService(t, origin)
	mw := connectorMiddleware(svc, svc.PairedExtensionID)

	var nextCalled bool
	req := httptest.NewRequest(http.MethodGet, "/connector/utxos", nil)
	req.Header.Set("Origin", origin)
	authorizeTestConnectorRequest(t, svc, token, req)
	rec := httptest.NewRecorder()
	mw(newOKHandler(&nextCalled)).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !nextCalled {
		t.Fatalf(
			"status = %d, next called = %v; body: %s",
			rec.Code,
			nextCalled,
			rec.Body.String(),
		)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
}

func TestConnectorMiddlewareConsumesSignedChallenge(t *testing.T) {
	const origin = "chrome-extension://single-use"
	svc, authority := newTestService(t, origin)
	mw := connectorMiddleware(svc, svc.PairedExtensionID)
	called := false
	handler := mw(newOKHandler(&called))
	req := httptest.NewRequest(http.MethodPost, "/connector/request", strings.NewReader(`{"method":"getBalance"}`))
	req.Header.Set("Origin", origin)
	authorizeTestConnectorRequest(t, svc, authority, req)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("first request = %d, called=%v", rec.Code, called)
	}

	called = false
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("replayed request = %d, called=%v, want 401 and not called", rec.Code, called)
	}
}

// TestHandlePendingPairings verifies POST /connector/pending-pairings.
func TestHandlePendingPairings(t *testing.T) {
	const extID = "chrome-extension://pending-pair-test"

	newSvc := func(t *testing.T) *connector.Service {
		t.Helper()
		return connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	}

	strictReq := func(method, body string) *http.Request {
		req := httptest.NewRequest(
			method,
			"/connector/pending-pairings",
			strings.NewReader(body),
		)
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Origin", "http://127.0.0.1:8090")
		return req
	}

	t.Run(
		"strict same-origin no pending pairings returns empty array",
		func(t *testing.T) {
			svc := newSvc(t)
			mux := http.NewServeMux()
			registerConnector(mux, svc)

			req := strictReq(http.MethodPost, "")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			var pairings []map[string]string
			if err := json.NewDecoder(rec.Body).Decode(&pairings); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(pairings) != 0 {
				t.Fatalf("want empty array, got %v", pairings)
			}
		},
	)

	t.Run(
		"strict same-origin with pending pairing hides code without password",
		func(t *testing.T) {
			svc := newSvc(t)
			mux := http.NewServeMux()
			registerConnector(mux, svc)

			code, _ := svc.BeginPair(extID)

			req := strictReq(http.MethodPost, "")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			var pairings []map[string]string
			if err := json.NewDecoder(rec.Body).Decode(&pairings); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(pairings) != 1 {
				t.Fatalf("want 1 pairing, got %d", len(pairings))
			}
			if pairings[0]["extension_id"] != extID {
				t.Errorf(
					"extension_id: want %q, got %q",
					extID,
					pairings[0]["extension_id"],
				)
			}
			if pairings[0]["code"] != "" {
				t.Errorf(
					"code leaked without password: got %q",
					pairings[0]["code"],
				)
			}
			if strings.Contains(rec.Body.String(), code) {
				t.Fatalf(
					"response leaked pairing code %q: %s",
					code,
					rec.Body.String(),
				)
			}
		},
	)

	t.Run(
		"strict same-origin with password returns extension_id + code",
		func(t *testing.T) {
			svc := newSvc(t)
			mux := http.NewServeMux()
			var gotPassword string
			registerConnector(
				mux,
				svc,
				withConnectorPairingCodeAuthorizer(func(password string) error {
					gotPassword = password
					return nil
				}),
			)

			code, _ := svc.BeginPair(extID)

			req := strictReq(http.MethodPost, `{"password":"vault-secret"}`)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if gotPassword != "vault-secret" {
				t.Fatalf(
					"authorizer password = %q, want vault-secret",
					gotPassword,
				)
			}
			var pairings []map[string]string
			if err := json.NewDecoder(rec.Body).Decode(&pairings); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(pairings) != 1 {
				t.Fatalf("want 1 pairing, got %d", len(pairings))
			}
			if pairings[0]["extension_id"] != extID {
				t.Errorf(
					"extension_id: want %q, got %q",
					extID,
					pairings[0]["extension_id"],
				)
			}
			if pairings[0]["code"] != code {
				t.Errorf("code: want %q, got %q", code, pairings[0]["code"])
			}
		},
	)

	t.Run("wrong password does not expose pairing code", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(
			mux,
			svc,
			withConnectorPairingCodeAuthorizer(func(string) error {
				return vault.ErrWrongPassword
			}),
		)

		code, _ := svc.BeginPair(extID)

		req := strictReq(http.MethodPost, `{"password":"wrong"}`)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		if strings.Contains(rec.Body.String(), code) {
			t.Fatalf(
				"response leaked pairing code %q: %s",
				code,
				rec.Body.String(),
			)
		}
	})

	t.Run("no-Origin POST is rejected", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)
		code, _ := svc.BeginPair(extID)

		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pending-pairings",
			nil,
		)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if strings.Contains(rec.Body.String(), code) {
			t.Fatalf(
				"response leaked pairing code %q: %s",
				code,
				rec.Body.String(),
			)
		}
	})

	t.Run("no-Origin GET does not expose pairing code", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)
		code, _ := svc.BeginPair(extID)

		req := httptest.NewRequest(
			http.MethodGet,
			"/connector/pending-pairings",
			nil,
		)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code == http.StatusOK {
			t.Fatalf("GET status = 200, want non-200")
		}
		if strings.Contains(rec.Body.String(), code) {
			t.Fatalf(
				"GET response leaked pairing code %q: %s",
				code,
				rec.Body.String(),
			)
		}
	})

	t.Run("cross-origin request is rejected with 403", func(t *testing.T) {
		svc := newSvc(t)
		mux := http.NewServeMux()
		registerConnector(mux, svc)

		req := httptest.NewRequest(
			http.MethodPost,
			"/connector/pending-pairings",
			nil,
		)
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Origin", "https://evil.example.com")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})
}

type observedConnectorBody struct{ read bool }

func (b *observedConnectorBody) Read([]byte) (int, error) { b.read = true; return 0, io.EOF }
func (*observedConnectorBody) Close() error               { return nil }

func TestConnectorRejectsBeforeReadingUnauthorizedBody(t *testing.T) {
	const origin = "chrome-extension://paired"
	svc, authority := newTestService(t, origin)
	called := false
	handler := connectorMiddleware(svc, svc.PairedExtensionID)(newOKHandler(&called))
	req := httptest.NewRequest(http.MethodPost, "/connector/request", nil)
	req.Header.Set("Origin", origin)
	body := &observedConnectorBody{}
	req.Body = body
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || body.read || called {
		t.Fatal("unsigned body was read or admitted")
	}
	authorizeTestConnectorRequest(t, svc, authority, req)
	body.read = false
	req.Body = body
	req.Header.Set("Origin", "chrome-extension://evil")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || body.read || called {
		t.Fatal("wrong-origin body was read or admitted")
	}
	req.Header.Set("Origin", origin)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatal("wrong-origin challenge was reusable")
	}
}

func TestDesktopPairingRequiresSessionAndPassword(t *testing.T) {
	const extID = "chrome-extension://desktop-confirm"
	svc := connector.NewService(t.TempDir(), &fakeConnectorBackend{}, nil)
	_, key := newTestConnectorKey(t)
	if err := svc.BeginKeyPair(extID, key); err != nil {
		t.Fatal(err)
	}
	code := svc.PendingPairings()[0].Code
	mux := http.NewServeMux()
	registerConnector(mux, svc, withConnectorPairingCodeAuthorizer(func(password string) error {
		if password != "correct" {
			return vault.ErrWrongPassword
		}
		return nil
	}))
	handler := sessionGuard(testSessionToken, mux)
	for _, tc := range []struct {
		name, session, password string
		want                    int
	}{
		{"no session", "", "correct", http.StatusUnauthorized},
		{"wrong password", testSessionToken, "wrong", http.StatusUnauthorized},
		{"valid", testSessionToken, "correct", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/connector/confirm-pair", strings.NewReader(`{"extension_id":"`+extID+`","code":"`+code+`","password":"`+tc.password+`"}`))
			req.Host = "127.0.0.1:8090"
			req.Header.Set("Origin", "http://127.0.0.1:8090")
			req.Header.Set("X-Bursa-Session", tc.session)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status=%d want=%d: %s", rec.Code, tc.want, rec.Body.String())
			}
			_, paired := svc.PairedExtensionID()
			if paired != (tc.want == http.StatusOK) {
				t.Fatal("pairing changed without authorized confirmation")
			}
		})
	}
}
