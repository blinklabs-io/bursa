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

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/config"
	signerapi "github.com/blinklabs-io/bursa/internal/signer/api"
	"github.com/blinklabs-io/bursa/internal/storage"
	bip39 "github.com/blinklabs-io/go-bip39"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/go-playground/validator/v10"
	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type notifyingListener struct {
	net.Listener
	started chan struct{}
	once    sync.Once
}

func (l *notifyingListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.started) })
	return l.Listener.Accept()
}

func TestStartUsesConfiguredFileStorageForWalletCRUD(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	t.Setenv("SOPS_AGE_KEY", identity.String())
	storageDir := t.TempDir()
	apiBase, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	metricsBase, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	apiListener := &notifyingListener{
		Listener: apiBase,
		started:  make(chan struct{}),
	}
	metricsListener := &notifyingListener{
		Listener: metricsBase,
		started:  make(chan struct{}),
	}
	cfg := &config.Config{
		Network: "mainnet",
		Storage: config.StorageConfig{Backend: "file", Dir: storageDir},
		Age:     config.AgeConfig{Recipients: identity.Recipient().String()},
		Api: config.ApiConfig{
			ListenAddress:    "127.0.0.1",
			ListenPort:       uint(apiBase.Addr().(*net.TCPAddr).Port),
			JWTSecret:        secret,
			JWTAudience:      testAPIAudience,
			JWTAdminSubjects: []string{"wallet-admin"},
		},
		Metrics: config.MetricsConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    uint(metricsBase.Addr().(*net.TCPAddr).Port),
		},
	}
	globalConfig := config.GetConfig()
	originalConfig := *globalConfig
	*globalConfig = *cfg
	t.Cleanup(func() { *globalConfig = originalConfig })

	ctx, cancel := context.WithCancel(context.Background())
	finished := false
	result := make(chan error, 1)
	go func() { result <- Start(ctx, cfg, apiListener, metricsListener) }()
	t.Cleanup(func() {
		cancel()
		if finished {
			return
		}
		select {
		case <-result:
		case <-time.After(5 * time.Second):
			t.Error("API server did not stop after cancellation")
		}
	})
	select {
	case <-apiListener.started:
	case <-time.After(5 * time.Second):
		t.Fatal("API server did not start")
	}
	select {
	case <-metricsListener.started:
	case <-time.After(5 * time.Second):
		t.Fatal("metrics server did not start")
	}

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "wallet-admin",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)
	// The client may dial a spare connection it never sends a request on.
	// The server counts a connection that has not yet sent a request as busy
	// for five seconds, and Start would not return until then. A dedicated
	// connection per request leaves nothing for the client to dial speculatively.
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	baseURL := "http://" + apiListener.Addr().String()
	request := func(method, path, body string) *http.Response {
		t.Helper()
		req, reqErr := http.NewRequest(
			method,
			baseURL+path,
			strings.NewReader(body),
		)
		require.NoError(t, reqErr)
		req.Header.Set("Authorization", "Bearer "+token)
		response, reqErr := client.Do(req)
		require.NoError(t, reqErr)
		return response
	}

	createdResponse := request(http.MethodPost, "/api/wallet/create", "")
	var created bursa.Wallet
	require.NoError(t, json.NewDecoder(createdResponse.Body).Decode(&created))
	createdResponse.Body.Close()
	require.Equal(t, http.StatusOK, createdResponse.StatusCode)
	require.NotEmpty(t, created.Mnemonic)

	listResponse := request(http.MethodGet, "/api/wallet/list", "")
	var names []string
	require.NoError(t, json.NewDecoder(listResponse.Body).Decode(&names))
	listResponse.Body.Close()
	require.Equal(t, http.StatusOK, listResponse.StatusCode)
	require.Len(t, names, 1)
	storedFile, err := os.ReadFile(
		filepath.Join(storageDir, "wallet-"+names[0], "wallet.json"),
	)
	require.NoError(t, err)
	require.NotContains(t, string(storedFile), created.Mnemonic)
	require.NotContains(t, string(storedFile), created.PaymentSKey.CborHex)

	getResponse := request(
		http.MethodPost,
		"/api/wallet/get",
		`{"name":"`+names[0]+`"}`,
	)
	var loaded bursa.Wallet
	require.NoError(t, json.NewDecoder(getResponse.Body).Decode(&loaded))
	getResponse.Body.Close()
	require.Equal(t, http.StatusOK, getResponse.StatusCode)
	require.Equal(t, created.Mnemonic, loaded.Mnemonic)

	updateResponse := request(
		http.MethodPost,
		"/api/wallet/update",
		`{"name":"`+names[0]+`","description":"updated"}`,
	)
	updateResponse.Body.Close()
	require.Equal(t, http.StatusOK, updateResponse.StatusCode)
	deleteResponse := request(
		http.MethodPost,
		"/api/wallet/delete",
		`{"name":"`+names[0]+`"}`,
	)
	deleteResponse.Body.Close()
	require.Equal(t, http.StatusOK, deleteResponse.StatusCode)

	for _, missingRequest := range []struct {
		path string
		body string
	}{
		{path: "/api/wallet/get", body: `{"name":"` + names[0] + `"}`},
		{path: "/api/wallet/update", body: `{"name":"` + names[0] + `","description":"updated again"}`},
		{path: "/api/wallet/delete", body: `{"name":"` + names[0] + `"}`},
	} {
		missingResponse := request(
			http.MethodPost,
			missingRequest.path,
			missingRequest.body,
		)
		missingResponse.Body.Close()
		require.Equal(
			t,
			http.StatusNotFound,
			missingResponse.StatusCode,
			missingRequest.path,
		)
	}

	cancel()
	select {
	case err := <-result:
		finished = true
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("API server did not stop after cancellation")
	}
}

func TestStartRejectsUnencryptedWalletStorage(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	tests := []struct {
		name string
		cfg  config.Config
	}{
		{
			name: "file without SOPS key",
			cfg: config.Config{
				Storage: config.StorageConfig{
					Backend: "file",
					Dir:     t.TempDir(),
				},
				Api: config.ApiConfig{
					ListenAddress:    "127.0.0.1",
					JWTSecret:        "01234567890123456789012345678901",
					JWTAudience:      testAPIAudience,
					JWTAdminSubjects: []string{"wallet-admin"},
				},
				Metrics: config.MetricsConfig{ListenAddress: "127.0.0.1"},
			},
		},
		{
			name: "sqlite despite configured SOPS key",
			cfg: config.Config{
				Storage: config.StorageConfig{
					Backend: "sqlite",
					DSN:     ":memory:",
				},
				Age: config.AgeConfig{
					Recipients: identity.Recipient().String(),
				},
				Api: config.ApiConfig{
					ListenAddress:    "127.0.0.1",
					JWTSecret:        "01234567890123456789012345678901",
					JWTAudience:      testAPIAudience,
					JWTAdminSubjects: []string{"wallet-admin"},
				},
				Metrics: config.MetricsConfig{ListenAddress: "127.0.0.1"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := Start(ctx, &tt.cfg, nil, nil)
			require.ErrorContains(t, err, "unencrypted wallet storage")
		})
	}
}

func TestStartStopsServersOnContextCancellation(t *testing.T) {
	apiBase, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create API listener: %v", err)
	}
	metricsBase, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		apiBase.Close()
		t.Fatalf("failed to create metrics listener: %v", err)
	}

	apiListener := &notifyingListener{
		Listener: apiBase,
		started:  make(chan struct{}),
	}
	metricsListener := &notifyingListener{
		Listener: metricsBase,
		started:  make(chan struct{}),
	}
	cfg := &config.Config{
		Network: "testnet",
		Api: config.ApiConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    uint(apiBase.Addr().(*net.TCPAddr).Port),
		},
		Metrics: config.MetricsConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    uint(metricsBase.Addr().(*net.TCPAddr).Port),
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- Start(ctx, cfg, apiListener, metricsListener)
	}()

	select {
	case <-apiListener.started:
	case <-time.After(5 * time.Second):
		t.Fatal("API server did not start listening")
	}
	select {
	case <-metricsListener.started:
	case <-time.After(5 * time.Second):
		t.Fatal("metrics server did not start listening")
	}

	cancel()
	select {
	case err := <-result:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("API Start did not return after context cancellation")
	}

	apiReplacement, err := net.Listen("tcp", apiBase.Addr().String())
	assert.NoError(t, err, "API listener remained open after shutdown")
	if err == nil {
		apiReplacement.Close()
	}
	metricsReplacement, err := net.Listen("tcp", metricsBase.Addr().String())
	assert.NoError(t, err, "metrics listener remained open after shutdown")
	if err == nil {
		metricsReplacement.Close()
	}
}

func deterministicAPITestMnemonic(t *testing.T) string {
	t.Helper()
	entropy := make([]byte, 32)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	mnemonic, err := bip39.NewMnemonic(entropy)
	require.NoError(t, err)
	return mnemonic
}

func mockWalletResponseJSON(t *testing.T) []byte {
	t.Helper()
	wallet, err := bursa.NewWallet(deterministicAPITestMnemonic(t))
	require.NoError(t, err)
	response := struct {
		Mnemonic       string        `json:"mnemonic"`
		PaymentAddress string        `json:"payment_address"`
		StakeAddress   string        `json:"stake_address"`
		PaymentVKey    bursa.KeyFile `json:"payment_vkey"`
		PaymentSKey    bursa.KeyFile `json:"payment_skey"`
		StakeVKey      bursa.KeyFile `json:"stake_vkey"`
		StakeSKey      bursa.KeyFile `json:"stake_skey"`
	}{
		Mnemonic:       wallet.Mnemonic,
		PaymentAddress: wallet.PaymentAddress,
		StakeAddress:   wallet.StakeAddress,
		PaymentVKey:    wallet.PaymentVKey,
		PaymentSKey:    wallet.PaymentExtendedSKey,
		StakeVKey:      wallet.StakeVKey,
		StakeSKey:      wallet.StakeExtendedSKey,
	}
	data, err := json.Marshal(response)
	require.NoError(t, err)
	return data
}

type fakeLegacyWalletStore struct {
	listErr        error
	wallets        map[string]*bursa.Wallet
	descriptions   map[string]string
	createdWallets int
	updatedWallet  string
	deletedWallet  string
}

func (f *fakeLegacyWalletStore) Create(
	_ context.Context,
	name string,
	wallet *bursa.Wallet,
	description string,
) error {
	if f.wallets == nil {
		f.wallets = make(map[string]*bursa.Wallet)
	}
	if f.descriptions == nil {
		f.descriptions = make(map[string]string)
	}
	f.wallets[name] = wallet
	f.descriptions[name] = description
	f.createdWallets++
	return nil
}

func (f *fakeLegacyWalletStore) List(context.Context) ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	names := make([]string, 0, len(f.wallets))
	for name := range f.wallets {
		names = append(names, name)
	}
	return names, nil
}

func (f *fakeLegacyWalletStore) Get(
	_ context.Context,
	name string,
) (*bursa.Wallet, error) {
	wallet, ok := f.wallets[name]
	if !ok {
		return nil, fmt.Errorf("wallet %q: %w", name, storage.ErrWalletNotFound)
	}
	return wallet, nil
}

func (f *fakeLegacyWalletStore) Update(
	_ context.Context,
	name,
	description string,
) (bool, error) {
	if _, ok := f.wallets[name]; !ok {
		return false, fmt.Errorf(
			"wallet %q: %w",
			name,
			storage.ErrWalletNotFound,
		)
	}
	if f.descriptions[name] == description {
		return false, nil
	}
	f.descriptions[name] = description
	f.updatedWallet = name
	return true, nil
}

func (f *fakeLegacyWalletStore) Delete(_ context.Context, name string) error {
	if _, ok := f.wallets[name]; !ok {
		return fmt.Errorf("wallet %q: %w", name, storage.ErrWalletNotFound)
	}
	f.deletedWallet = name
	return nil
}

func TestWriteErrorSanitizesServerErrors(t *testing.T) {
	t.Run("server error", func(t *testing.T) {
		w := httptest.NewRecorder()

		writeError(
			w,
			http.StatusInternalServerError,
			fmt.Errorf("database secret"),
		)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.JSONEq(t, `{"error":"Internal server error"}`, w.Body.String())
	})

	t.Run("client error", func(t *testing.T) {
		w := httptest.NewRecorder()

		writeError(
			w,
			http.StatusBadRequest,
			fmt.Errorf("client validation detail"),
		)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(
			t,
			`{"error":"client validation detail"}`,
			w.Body.String(),
		)
	})
}

func TestDecodeAndValidateConsumesFullRequest(t *testing.T) {
	type request struct {
		Name string `json:"name" validate:"required"`
	}

	tests := []struct {
		name       string
		body       string
		wantOK     bool
		wantStatus int
	}{
		{
			name:   "trailing whitespace",
			body:   `{"name":"ok"}` + " \n\t",
			wantOK: true,
		},
		{
			name:       "multiple JSON values",
			body:       `{"name":"ok"}{"name":"extra"}`,
			wantOK:     false,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "trailing garbage",
			body:       `{"name":"ok"}not-json`,
			wantOK:     false,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(
				http.MethodPost,
				"/",
				strings.NewReader(tt.body),
			)
			var req request

			gotOK := decodeAndValidate(w, r, &req)

			assert.Equal(t, tt.wantOK, gotOK)
			if tt.wantOK {
				assert.Equal(t, "ok", req.Name)
				return
			}
			assert.Equal(t, tt.wantStatus, w.Code)
			assert.JSONEq(
				t,
				`{"error":"invalid JSON request"}`,
				w.Body.String(),
			)
		})
	}
}

func TestDecodeAndValidateCapsRequestBody(t *testing.T) {
	type request struct {
		Name string `json:"name" validate:"required"`
	}
	body := `{"name":"` + strings.Repeat("a", maxRequestBodyBytes) + `"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	var req request

	gotOK := decodeAndValidate(w, r, &req)

	assert.False(t, gotOK)
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	assert.JSONEq(t, `{"error":"request body too large"}`, w.Body.String())
}

const testAPIAudience = "bursa-api"

func mustAPIHS256(t testing.TB, secret []byte) signerapi.Validator {
	t.Helper()
	v, err := signerapi.HS256Validator(secret, "", testAPIAudience)
	require.NoError(t, err)
	return v
}

func TestBuildAPIAuthValidatesTrustSource(t *testing.T) {
	ctx := context.Background()

	auth, err := buildAPIAuth(ctx, &config.Config{})
	assert.NoError(t, err)
	assert.Nil(t, auth)

	_, err = buildAPIAuth(ctx, &config.Config{Api: config.ApiConfig{
		JWTSecret:   "too-short",
		JWTAudience: testAPIAudience,
	}})
	assert.ErrorContains(t, err, "at least 32 bytes")

	_, err = buildAPIAuth(ctx, &config.Config{Api: config.ApiConfig{
		JWTSecret:   strings.Repeat("s", 32),
		JWTAudience: testAPIAudience,
		JWKSURL:     "https://issuer.example/jwks.json",
	}})
	assert.ErrorContains(t, err, "mutually exclusive")

	_, err = buildAPIAuth(ctx, &config.Config{Api: config.ApiConfig{
		JWTSecret: strings.Repeat("s", 32),
	}})
	assert.ErrorContains(t, err, "api.jwt_audience")

	_, err = buildAPIAuth(ctx, &config.Config{Api: config.ApiConfig{
		JWKSURL: "https://127.0.0.1:1/jwks.json",
	}})
	assert.ErrorContains(t, err, "api.jwt_audience")

	secret := strings.Repeat("s", 32)
	for _, audience := range []string{"bursa-api", "wallet-service"} {
		auth, err = buildAPIAuth(ctx, &config.Config{Api: config.ApiConfig{
			JWTSecret:   secret,
			JWTAudience: audience,
		}})
		require.NoError(t, err)
		require.NotNil(t, auth)
		for _, tokenAudience := range []string{"bursa-api", "wallet-service"} {
			token, err := jwt.NewWithClaims(
				jwt.SigningMethodHS256,
				jwt.RegisteredClaims{
					Subject:   "caller",
					Audience:  jwt.ClaimStrings{tokenAudience},
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
			).SignedString([]byte(secret))
			require.NoError(t, err)
			_, err = auth(token)
			if tokenAudience == audience {
				assert.NoError(t, err, "audience %q", audience)
			} else {
				assert.Error(t, err, "configured %q accepted %q", audience, tokenAudience)
			}
		}
	}
}

func TestValidateAPIExposureRejectsUnauthenticatedNonLoopback(t *testing.T) {
	cfg := &config.Config{Api: config.ApiConfig{ListenAddress: "0.0.0.0"}}
	err := validateAPIExposure(cfg, nil)
	assert.ErrorContains(t, err, "not loopback")
	assert.ErrorContains(t, err, "authentication")

	assert.NoError(t, validateAPIExposure(&config.Config{Api: config.ApiConfig{
		ListenAddress: "127.0.0.1",
	}}, nil))
	err = validateAPIExposure(cfg, mustAPIHS256(t, []byte("01234567890123456789012345678901")))
	assert.ErrorContains(t, err, "TLS")

	cfg.Api.TLSCertFile = "/run/secrets/api-cert.pem"
	cfg.Api.TLSKeyFile = "/run/secrets/api-key.pem"
	assert.NoError(t, validateAPIExposure(cfg, mustAPIHS256(t, []byte("01234567890123456789012345678901"))))

	assert.ErrorContains(t, validateAPIExposure(&config.Config{
		Google: config.GoogleConfig{Project: "test", ResourceId: "test"},
		Api: config.ApiConfig{
			ListenAddress: "0.0.0.0",
			TLSCertFile:   "cert.pem",
			TLSKeyFile:    "key.pem",
		},
	}, mustAPIHS256(t, []byte("01234567890123456789012345678901"))), "jwt_admin_subjects")
}

func TestValidateAPIExposureRequiresAWSWalletAdministrator(t *testing.T) {
	cfg := &config.Config{
		Storage: config.StorageConfig{Backend: "aws"},
		Api:     config.ApiConfig{ListenAddress: "127.0.0.1"},
	}
	assert.ErrorContains(
		t,
		validateAPIExposure(cfg, nil),
		"authentication is required",
	)

	auth := mustAPIHS256(t, []byte("01234567890123456789012345678901"))
	assert.ErrorContains(
		t,
		validateAPIExposure(cfg, auth),
		"jwt_admin_subjects",
	)
	cfg.Api.JWTAdminSubjects = []string{"wallet-admin"}
	assert.NoError(t, validateAPIExposure(cfg, auth))
}

func TestValidateAPIExposureRejectsIncompleteTLSConfiguration(t *testing.T) {
	auth := mustAPIHS256(t, []byte("01234567890123456789012345678901"))

	for _, cfg := range []*config.Config{
		{Api: config.ApiConfig{ListenAddress: "127.0.0.1", TLSCertFile: "cert.pem"}},
		{Api: config.ApiConfig{ListenAddress: "127.0.0.1", TLSKeyFile: "key.pem"}},
	} {
		assert.ErrorContains(t, validateAPIExposure(cfg, auth), "both")
	}
}

func TestValidateAPIExposureRequiresGCPWalletAuthentication(t *testing.T) {
	cfg := &config.Config{
		Google: config.GoogleConfig{Project: "project", ResourceId: "resource"},
		Api:    config.ApiConfig{ListenAddress: "127.0.0.1"},
	}

	assert.ErrorContains(
		t,
		validateAPIExposure(cfg, nil),
		"authentication is required",
	)

	auth := mustAPIHS256(t, []byte("01234567890123456789012345678901"))
	assert.ErrorContains(
		t,
		validateAPIExposure(cfg, auth),
		"jwt_admin_subjects",
	)
	cfg.Api.JWTAdminSubjects = []string{""}
	assert.ErrorContains(
		t,
		validateAPIExposure(cfg, auth),
		"jwt_admin_subjects",
	)
}

func TestStartRejectsUnauthenticatedNonLoopbackAPI(t *testing.T) {
	cfg := &config.Config{Api: config.ApiConfig{ListenAddress: "0.0.0.0"}}

	err := Start(context.Background(), cfg, nil, nil)

	assert.ErrorContains(t, err, "not loopback")
	assert.ErrorContains(t, err, "authentication")
}

func writeTestTLSCertificate(t *testing.T) (string, string, *tls.Config) {
	t.Helper()

	fixtureServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixtureServer.Close()
	certificate := fixtureServer.Certificate()
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(
		fixtureServer.TLS.Certificates[0].PrivateKey,
	)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server-cert.pem")
	keyFile := filepath.Join(dir, "server-key.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certificate.Raw,
	}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeyDER,
	}), 0o600))

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(certificate)
	serverName := "127.0.0.1"
	if len(certificate.DNSNames) > 0 {
		serverName = certificate.DNSNames[0]
	}
	return certFile, keyFile, &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootCAs,
		ServerName: serverName,
	}
}

func TestStartServesTLSForAuthenticatedNonLoopbackAPI(t *testing.T) {
	certFile, keyFile, clientTLS := writeTestTLSCertificate(t)
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	metricsListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer metricsListener.Close()

	cfg := &config.Config{
		Api: config.ApiConfig{
			ListenAddress: "0.0.0.0",
			JWTSecret:     "01234567890123456789012345678901",
			JWTAudience:   testAPIAudience,
			TLSCertFile:   certFile,
			TLSKeyFile:    keyFile,
		},
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- Start(context.Background(), cfg, apiListener, metricsListener)
	}()
	t.Cleanup(func() {
		_ = apiListener.Close()
		select {
		case <-serveErr:
		case <-time.After(time.Second):
			t.Error("API server did not stop after its listener closed")
		}
	})

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}
	baseURL := "https://" + apiListener.Addr().String()
	resp, err := client.Get(baseURL + "/api/wallet/create")
	assert.NoError(t, err)
	if assert.NotNil(t, resp) {
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		require.NotNil(t, resp.TLS)
		assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
		assert.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)
	}

	tls12 := clientTLS.Clone()
	tls12.MaxVersion = tls.VersionTLS12
	conn, err := tls.Dial("tcp", apiListener.Addr().String(), tls12)
	if err == nil {
		_ = conn.Close()
	}
	require.ErrorContains(t, err, "protocol version not supported")

	classical := clientTLS.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	conn, err = tls.Dial("tcp", apiListener.Addr().String(), classical)
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), conn.ConnectionState().Version)
	assert.Equal(t, tls.X25519, conn.ConnectionState().CurveID)
	require.NoError(t, conn.Close())

	swaggerResp, err := client.Get(baseURL + "/swagger/doc.json")
	assert.NoError(t, err)
	if assert.NotNil(t, swaggerResp) {
		defer swaggerResp.Body.Close()
		var swaggerDoc struct {
			Schemes []string `json:"schemes"`
		}
		assert.NoError(t, json.NewDecoder(swaggerResp.Body).Decode(&swaggerDoc))
		assert.Equal(t, []string{"https"}, swaggerDoc.Schemes)
	}
}

func TestStartRequireHybridTLSRefusesClassicalOnlyClient(t *testing.T) {
	t.Parallel()

	certFile, keyFile, clientTLS := writeTestTLSCertificate(t)
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	metricsListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer metricsListener.Close()

	cfg := &config.Config{
		Api: config.ApiConfig{
			ListenAddress:    "0.0.0.0",
			JWTSecret:        "01234567890123456789012345678901",
			JWTAudience:      testAPIAudience,
			TLSCertFile:      certFile,
			TLSKeyFile:       keyFile,
			RequireHybridTLS: true,
		},
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- Start(context.Background(), cfg, apiListener, metricsListener)
	}()
	t.Cleanup(func() {
		_ = apiListener.Close()
		select {
		case <-serveErr:
		case <-time.After(time.Second):
			t.Error("API server did not stop after its listener closed")
		}
	})

	hybrid := clientTLS.Clone()
	hybrid.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	conn, err := tls.Dial("tcp", apiListener.Addr().String(), hybrid)
	require.NoError(t, err)
	assert.Equal(t, tls.X25519MLKEM768, conn.ConnectionState().CurveID)
	require.NoError(t, conn.Close())

	classical := clientTLS.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	conn, err = tls.Dial("tcp", apiListener.Addr().String(), classical)
	if err == nil {
		_ = conn.Close()
	}
	// A received alert is a "remote error"; a dial failure is also a
	// *net.OpError, so the Op is what pins the refusal to the server.
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr == nil {
		t.Fatalf("err = %v, want a *net.OpError", err)
	}
	assert.Equal(t, "remote error", opErr.Op)
	require.ErrorContains(t, err, "handshake failure")
}

func TestAPITLSConfiguredRequireHybridTLSNeedsCertificate(t *testing.T) {
	t.Parallel()

	_, err := apiTLSConfigured(&config.Config{
		Api: config.ApiConfig{RequireHybridTLS: true},
	})
	require.ErrorContains(t, err, "require_hybrid_tls")

	tlsConfigured, err := apiTLSConfigured(&config.Config{
		Api: config.ApiConfig{
			RequireHybridTLS: true,
			TLSCertFile:      "cert.pem",
			TLSKeyFile:       "key.pem",
		},
	})
	require.NoError(t, err)
	assert.True(t, tlsConfigured)
}

func TestProtectedAPIHandlerRequiresBearerToken(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	auth := mustAPIHS256(t, []byte(secret))
	handler := protectAPIHandler(
		auth,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	)

	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(
		unauthenticated,
		httptest.NewRequest(http.MethodPost, "/sensitive", nil),
	)
	assert.Equal(t, http.StatusUnauthorized, unauthenticated.Code)

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "test-caller",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	assert.NoError(t, err)
	authorized := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sensitive", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(authorized, req)
	assert.Equal(t, http.StatusNoContent, authorized.Code)
}

func TestRegisterAPIHandlersProtectsSensitiveRoutes(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	cfg := &config.Config{
		Google: config.GoogleConfig{Project: "test", ResourceId: "test"},
	}
	mux := http.NewServeMux()
	registerAPIHandlers(
		mux,
		cfg,
		mustAPIHS256(t, []byte(secret)),
	)

	sensitiveRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/wallet/create"},
		{http.MethodPost, "/api/wallet/restore"},
		{http.MethodGet, "/api/wallet/list"},
		{http.MethodPost, "/api/wallet/get"},
		{http.MethodPost, "/api/wallet/update"},
		{http.MethodPost, "/api/wallet/delete"},
		{http.MethodPost, "/api/address/enumerate"},
		{http.MethodPost, "/api/tx/sign"},
		{http.MethodPost, "/api/tx/witness"},
		{http.MethodPost, "/api/sign/data"},
	}
	for _, route := range sensitiveRoutes {
		t.Run(route.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(route.method, route.path, nil))
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
		})
	}

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "test-caller",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	assert.NoError(t, err)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/wallet/restore", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	mux.ServeHTTP(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)

	public := httptest.NewRecorder()
	mux.ServeHTTP(
		public,
		httptest.NewRequest(http.MethodGet, "/healthcheck", nil),
	)
	assert.Equal(t, http.StatusOK, public.Code)
}

func TestRegisterAPIHandlersRejectsCrossOriginWalletDerivation(t *testing.T) {
	mnemonic, err := bursa.GenerateMnemonic()
	require.NoError(t, err)
	restoreBody, err := json.Marshal(WalletRestoreRequest{Mnemonic: mnemonic})
	require.NoError(t, err)

	cfg := config.GetConfig()
	original := *cfg
	t.Cleanup(func() { *cfg = original })
	*cfg = config.Config{Network: "preprod"}

	mux := http.NewServeMux()
	registerAPIHandlers(mux, cfg, nil)

	for _, request := range []struct {
		name string
		path string
		body []byte
	}{
		{name: "create", path: "/api/wallet/create"},
		{name: "restore", path: "/api/wallet/restore", body: restoreBody},
	} {
		t.Run(request.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(
				http.MethodPost,
				"http://127.0.0.1:8080"+request.path,
				bytes.NewReader(request.body),
			)
			req.Header.Set("Origin", "https://attacker.example")
			mux.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusForbidden, recorder.Code)
		})
	}
}

func TestRegisterAPIHandlersPreservesWalletDerivationClients(t *testing.T) {
	mnemonic, err := bursa.GenerateMnemonic()
	require.NoError(t, err)
	restoreBody, err := json.Marshal(WalletRestoreRequest{Mnemonic: mnemonic})
	require.NoError(t, err)

	cfg := config.GetConfig()
	original := *cfg
	t.Cleanup(func() { *cfg = original })
	*cfg = config.Config{Network: "preprod"}

	mux := http.NewServeMux()
	registerAPIHandlers(mux, cfg, nil)

	for _, request := range []struct {
		name   string
		path   string
		body   []byte
		origin string
	}{
		{name: "non-browser create", path: "/api/wallet/create"},
		{
			name:   "same-origin browser restore",
			path:   "/api/wallet/restore",
			body:   restoreBody,
			origin: "http://127.0.0.1:8080",
		},
	} {
		t.Run(request.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(
				http.MethodPost,
				"http://127.0.0.1:8080"+request.path,
				bytes.NewReader(request.body),
			)
			if request.origin != "" {
				req.Header.Set("Origin", request.origin)
				req.Header.Set("Sec-Fetch-Site", "same-origin")
			}
			mux.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusOK, recorder.Code)
		})
	}
}

func TestRegisterAPIHandlersRequiresStorageAdminToPersistWallets(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	mnemonic, err := bursa.GenerateMnemonic()
	require.NoError(t, err)
	restoreBody, err := json.Marshal(WalletRestoreRequest{Mnemonic: mnemonic})
	require.NoError(t, err)
	cfg := config.GetConfig()
	original := *cfg
	t.Cleanup(func() { *cfg = original })
	*cfg = config.Config{
		Network: "preprod",
		Storage: config.StorageConfig{Backend: "aws"},
		Api:     config.ApiConfig{JWTAdminSubjects: []string{"wallet-admin"}},
	}
	store := &fakeLegacyWalletStore{}
	mux := http.NewServeMux()
	registerAPIHandlers(
		mux,
		cfg,
		mustAPIHS256(t, []byte(secret)),
		store,
	)
	nonAdminToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "wallet-user",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)

	for _, request := range []struct {
		name string
		path string
		body string
	}{
		{name: "create", path: "/api/wallet/create"},
		{name: "restore", path: "/api/wallet/restore", body: string(restoreBody)},
	} {
		t.Run(request.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(
				http.MethodPost,
				request.path,
				strings.NewReader(request.body),
			)
			req.Header.Set("Authorization", "Bearer "+nonAdminToken)
			mux.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusForbidden, recorder.Code)
		})
	}
	assert.Zero(t, store.createdWallets)
}

func TestRegisterAPIHandlersKeepsEphemeralWalletRestoreAvailable(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	mux := http.NewServeMux()
	registerAPIHandlers(
		mux,
		&config.Config{},
		mustAPIHS256(t, []byte(secret)),
	)
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "wallet-user",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/wallet/restore", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	mux.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
}

func TestRegisterAPIHandlersProtectsGCPWalletRoutes(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	cfg := &config.Config{
		Google: config.GoogleConfig{Project: "test", ResourceId: "test"},
		Api:    config.ApiConfig{JWTAdminSubjects: []string{"test-caller"}},
	}
	mux := http.NewServeMux()
	registerAPIHandlers(
		mux,
		cfg,
		mustAPIHS256(t, []byte(secret)),
	)

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/wallet/list", ""},
		{http.MethodPost, "/api/wallet/get", `{}`},
		{http.MethodPost, "/api/wallet/update", `{}`},
		{http.MethodPost, "/api/wallet/delete", `{}`},
	}

	t.Run("unauthenticated requests are denied", func(t *testing.T) {
		for _, route := range routes {
			t.Run(route.path, func(t *testing.T) {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(
					route.method,
					route.path,
					strings.NewReader(route.body),
				)
				mux.ServeHTTP(w, r)

				assert.Equal(t, http.StatusUnauthorized, w.Code)
				assert.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
			})
		}
	})

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "test-caller",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)

	t.Run("authorized requests reach the wallet handlers", func(t *testing.T) {
		for _, route := range routes[1:] {
			t.Run(route.path, func(t *testing.T) {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(
					route.method,
					route.path,
					strings.NewReader(route.body),
				)
				r.Header.Set("Authorization", "Bearer "+token)
				mux.ServeHTTP(w, r)

				// These requests pass authentication and reach the GCP handler;
				// the test does not require live Google credentials.
				assert.NotEqual(t, http.StatusUnauthorized, w.Code)
			})
		}
	})
}

type apiTestStorageStore struct{}

func (apiTestStorageStore) GetWallet(
	context.Context,
	string,
) (storage.Wallet, error) {
	return nil, errors.New("not found")
}

func (apiTestStorageStore) ListWallets(
	context.Context,
) ([]storage.Wallet, error) {
	return nil, errors.New("wallet contents should not be loaded for names")
}

func (apiTestStorageStore) ListWalletNames(context.Context) ([]string, error) {
	return []string{"wallet-1"}, nil
}

func (apiTestStorageStore) CreateWallet(string) (storage.Wallet, error) {
	return nil, errors.New("unused")
}

func (apiTestStorageStore) DeleteWallet(context.Context, string) error {
	return nil
}

func TestConfiguredAWSStoreIsWiredToProtectedWalletRoutes(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	cfg := &config.Config{
		Storage: config.StorageConfig{Backend: "aws"},
		Api: config.ApiConfig{
			ListenAddress:    "127.0.0.1",
			JWTAdminSubjects: []string{"wallet-admin"},
		},
	}
	factoryCalled := false
	store, err := configuredWalletStoreWithFactory(
		cfg,
		func(got *config.Config) (storage.Store, error) {
			factoryCalled = true
			assert.Equal(t, "aws", got.Storage.Backend)
			return apiTestStorageStore{}, nil
		},
	)
	require.NoError(t, err)
	require.True(t, factoryCalled, "configured backend factory must be called")

	mux := http.NewServeMux()
	registerAPIHandlers(
		mux,
		cfg,
		mustAPIHS256(t, []byte(secret)),
		store,
	)
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "wallet-admin",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/api/wallet/list", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, req)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.JSONEq(t, `["wallet-1"]`, response.Body.String())
}

func TestLegacyWalletStoreRequirePostQuantumRefusesClassicalRecipient(t *testing.T) {
	t.Parallel()
	classical, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	// No storage backend and no KMS resource: the API falls back to the
	// legacy Google Secret Manager store without calling the factory.
	cfg := &config.Config{
		Google: config.GoogleConfig{Project: "test-project"},
		Age: config.AgeConfig{
			Recipients:         classical.Recipient().String(),
			RequirePostQuantum: true,
		},
	}
	factory := func(*config.Config) (storage.Store, error) {
		t.Fatal("factory called without a configured backend")
		return nil, nil
	}
	_, err = configuredWalletStoreWithFactory(cfg, factory)
	require.ErrorContains(t, err, "age.require_post_quantum")

	cfg.Age.RequirePostQuantum = false
	store, err := configuredWalletStoreWithFactory(cfg, factory)
	require.NoError(t, err)
	require.Nil(t, store)
}

func TestWalletCreateFailsClosedWhenConfiguredStoreCannotPersist(t *testing.T) {
	cfg := config.GetConfig()
	original := *cfg
	cfg.Storage.Backend = "aws"
	defer func() { *cfg = original }()

	response := httptest.NewRecorder()
	handleWalletCreate(
		response,
		httptest.NewRequest(http.MethodPost, "/api/wallet/create", nil),
	)
	assert.Equal(t, http.StatusInternalServerError, response.Code)
	assert.NotContains(t, response.Body.String(), "secret")
}

func TestWalletListDoesNotExposeStorageErrors(t *testing.T) {
	const backendError = "AWS secret access token must not reach the caller"
	store := &fakeLegacyWalletStore{listErr: errors.New(backendError)}
	handler := withLegacyStore(store, http.HandlerFunc(handleWalletList))
	response := httptest.NewRecorder()
	handler.ServeHTTP(
		response,
		httptest.NewRequest(http.MethodGet, "/api/wallet/list", nil),
	)

	assert.Equal(t, http.StatusInternalServerError, response.Code)
	assert.NotContains(t, response.Body.String(), backendError)
	assert.Contains(t, response.Body.String(), "failed to load wallets")
}

func TestGCPWalletRoutesFailClosedWithoutAuth(t *testing.T) {
	cfg := &config.Config{
		Google: config.GoogleConfig{Project: "project", ResourceId: "resource"},
	}
	store := &fakeLegacyWalletStore{
		wallets: map[string]*bursa.Wallet{
			"secret": {Mnemonic: "sensitive mnemonic"},
		},
		descriptions: make(map[string]string),
	}
	mux := http.NewServeMux()
	registerAPIHandlers(mux, cfg, nil, store)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/get",
		strings.NewReader(`{"name":"secret"}`),
	)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"))
	assert.NotContains(t, rec.Body.String(), "sensitive mnemonic")
}

func TestGCPWalletRoutesAuthorizedOperations(t *testing.T) {
	const secret = "01234567890123456789012345678901"
	const walletName = "wallet-1"
	store := &fakeLegacyWalletStore{
		wallets: map[string]*bursa.Wallet{
			walletName: {Mnemonic: "test mnemonic"},
		},
		descriptions: make(map[string]string),
	}
	cfg := &config.Config{
		Google: config.GoogleConfig{Project: "test", ResourceId: "test"},
		Api:    config.ApiConfig{JWTAdminSubjects: []string{"wallet-admin"}},
	}
	mux := http.NewServeMux()
	registerAPIHandlers(
		mux,
		cfg,
		mustAPIHS256(t, []byte(secret)),
		store,
	)
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "wallet-admin",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)

	request := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		mux.ServeHTTP(w, r)
		return w
	}

	list := request(http.MethodGet, "/api/wallet/list", "")
	assert.Equal(t, http.StatusOK, list.Code)
	assert.JSONEq(t, `["wallet-1"]`, list.Body.String())

	get := request(http.MethodPost, "/api/wallet/get", `{"name":"wallet-1"}`)
	assert.Equal(t, http.StatusOK, get.Code)
	assert.Contains(t, get.Body.String(), "test mnemonic")

	nonAdminToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "wallet-reader",
		Audience:  jwt.ClaimStrings{testAPIAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).
		SignedString([]byte(secret))
	require.NoError(t, err)
	nonAdmin := httptest.NewRecorder()
	nonAdminRequest := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/get",
		strings.NewReader(`{"name":"wallet-1"}`),
	)
	nonAdminRequest.Header.Set("Authorization", "Bearer "+nonAdminToken)
	mux.ServeHTTP(nonAdmin, nonAdminRequest)
	assert.Equal(t, http.StatusForbidden, nonAdmin.Code)

	updatesBefore := testutil.ToFloat64(walletsUpdatedCounter)
	unchanged := request(
		http.MethodPost,
		"/api/wallet/update",
		`{"name":"wallet-1","description":""}`,
	)
	assert.Equal(t, http.StatusOK, unchanged.Code)
	assert.Equal(t, updatesBefore, testutil.ToFloat64(walletsUpdatedCounter))

	update := request(
		http.MethodPost,
		"/api/wallet/update",
		`{"name":"wallet-1","description":"updated"}`,
	)
	assert.Equal(t, http.StatusOK, update.Code)
	assert.Equal(t, walletName, store.updatedWallet)
	assert.Equal(t, "updated", store.descriptions[walletName])
	assert.Equal(t, updatesBefore+1, testutil.ToFloat64(walletsUpdatedCounter))

	deleted := request(
		http.MethodPost,
		"/api/wallet/delete",
		`{"name":"wallet-1"}`,
	)
	assert.Equal(t, http.StatusOK, deleted.Code)
	assert.Equal(t, walletName, store.deletedWallet)
}

func TestDecodeAndValidateSanitizesValidationErrors(t *testing.T) {
	type request struct {
		TxCbor string `json:"tx_cbor" validate:"required"`
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`))
	var req request

	gotOK := decodeAndValidate(w, r, &req)

	assert.False(t, gotOK)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(
		t,
		`{"error":"Validation failed","fields":{"tx_cbor":"this field is required"}}`,
		w.Body.String(),
	)
	assert.NotContains(t, w.Body.String(), "Key:")
	assert.NotContains(t, w.Body.String(), "TxCbor")
	assert.NotContains(t, w.Body.String(), "validate")
}

func startAPI(
	t *testing.T,
) (apiBaseURL, metricsBaseURL string, cleanup func()) {
	t.Helper()

	// Create listeners for API and metrics with ephemeral ports
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create API listener: %v", err)
	}
	metricsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create metrics listener: %v", err)
	}

	// Retrieve the dynamically assigned ports
	apiPort := apiListener.Addr().(*net.TCPAddr).Port
	metricsPort := metricsListener.Addr().(*net.TCPAddr).Port

	// Create the configuration
	cfg := &config.Config{
		Network: "testnet",
		Api: config.ApiConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    uint(apiPort),
		},
		Metrics: config.MetricsConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    uint(metricsPort),
		},
	}

	// Start the API in a separate goroutine
	ctx, cancel := context.WithCancel(context.Background())

	// Define cleanup to be called after the test
	cleanup = func() {
		cancel()
	}

	go func() {
		if err := Start(ctx, cfg, apiListener, metricsListener); err != nil {
			// NOTE: This logs the error but does not fail the entire test
			t.Errorf("failed to start API: %v", err)
		}
	}()

	// Construct base URLs
	apiBaseURL = fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	metricsBaseURL = fmt.Sprintf("http://127.0.0.1:%d", metricsPort)

	// Verify server readiness by checking the /healthcheck endpoint
	waitForServer(apiBaseURL)

	return apiBaseURL, metricsBaseURL, cleanup
}

// waitForServer actively waits for the server to be ready with retries.
func waitForServer(apiBaseURL string) {
	const maxRetries = 50
	const retryInterval = 10 * time.Millisecond

	for range maxRetries {
		resp, err := http.Get(fmt.Sprintf("%s/healthcheck", apiBaseURL))
		if err == nil && resp != nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return // Server is ready
			}
		}
		time.Sleep(retryInterval)
	}

	panic("server did not start within the expected time")
}

func TestMetricsEndpoint(t *testing.T) {
	// Start the API
	apiBaseURL, metricsBaseURL, cleanup := startAPI(t)
	defer cleanup()

	// Test the /metrics endpoint
	resp, err := http.Get(fmt.Sprintf("%s/metrics", metricsBaseURL))
	assert.NotEqual(t, resp, nil)
	assert.NoError(t, err, "failed to call metrics endpoint")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	resp.Body.Close()

	apiResp, err := http.Get(fmt.Sprintf("%s/metrics", apiBaseURL))
	require.NoError(t, err, "failed to call API listener")
	defer apiResp.Body.Close()
	require.Equal(t, http.StatusNotFound, apiResp.StatusCode)
}

func TestRegisterAPIHandlersDoesNotExposeMetrics(t *testing.T) {
	mux := http.NewServeMux()
	registerAPIHandlers(mux, &config.Config{}, nil)
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	require.Equal(t, http.StatusNotFound, response.Code)
}

func TestValidateMetricsExposureAcceptsExplicitAddress(t *testing.T) {
	for address, want := range map[string]string{
		"":          "127.0.0.1:8081",
		"0.0.0.0":   "0.0.0.0:8081",
		"::":        "[::]:8081",
		"192.0.2.1": "192.0.2.1:8081",
	} {
		t.Run(address, func(t *testing.T) {
			cfg := &config.Config{
				Metrics: config.MetricsConfig{
					ListenAddress: address,
					ListenPort:    8081,
				},
			}
			require.NoError(t, validateMetricsExposure(cfg, nil))
			require.Equal(t, want, metricsListenAddress(cfg))
		})
	}
}

func TestValidateMetricsExposureRejectsAddressWithPort(t *testing.T) {
	for _, address := range []string{"127.0.0.1:9000", "[::1]:9000", "localhost:9000"} {
		t.Run(address, func(t *testing.T) {
			cfg := &config.Config{
				Metrics: config.MetricsConfig{
					ListenAddress: address,
					ListenPort:    8081,
				},
			}
			require.Error(t, validateMetricsExposure(cfg, nil))
		})
	}
}

type addrOnlyListener struct {
	net.Listener
	addr net.Addr
}

func (l addrOnlyListener) Addr() net.Addr { return l.addr }

func TestValidateMetricsExposureAcceptsSuppliedListener(t *testing.T) {
	cfg := &config.Config{
		Metrics: config.MetricsConfig{
			ListenAddress: "127.0.0.1",
			ListenPort:    8081,
		},
	}
	listener := addrOnlyListener{
		addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8081},
	}
	require.NoError(t, validateMetricsExposure(cfg, listener))
}

func TestMetricsListenAddressFormatsIPv6(t *testing.T) {
	for _, address := range []string{"::1", "[::1]"} {
		t.Run(address, func(t *testing.T) {
			cfg := &config.Config{
				Metrics: config.MetricsConfig{
					ListenAddress: address,
					ListenPort:    8081,
				},
			}
			require.NoError(t, validateMetricsExposure(cfg, nil))
			require.Equal(t, "[::1]:8081", metricsListenAddress(cfg))
		})
	}
}

func TestMetricsRegistered(t *testing.T) {
	// api.init() allows to not start the metrics server
	metricFamilies, err := prometheus.DefaultGatherer.Gather()
	assert.NoError(t, err, "Unable to gather metrics from default registry")

	// Flags to check if our metrics exist
	foundWalletsCreated := false
	foundWalletsFail := false
	foundWalletsRestore := false

	for _, mf := range metricFamilies {
		switch mf.GetName() {
		case "bursa_wallets_created_count":
			foundWalletsCreated = true
		case "bursa_wallets_fail_count":
			foundWalletsFail = true
		case "bursa_wallets_restore_count":
			foundWalletsRestore = true
		}
	}

	// Verify that all expected metrics are present
	assert.True(t, foundWalletsCreated,
		"Expected metric `bursa_wallets_created_count` was not registered")
	assert.True(t, foundWalletsFail,
		"Expected metric `bursa_wallets_fail_count` was not registered")
	assert.True(t, foundWalletsRestore,
		"Expected metric `bursa_wallets_restore_count` was not registered")
}

func TestRestoreWallet(t *testing.T) {
	t.Run("Successful Wallet Restoration", func(t *testing.T) {
		t.Parallel()
		mockResponse := mockWalletResponseJSON(t)
		mnemonic := deterministicAPITestMnemonic(t)

		// Create a mock server
		server := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/wallet/restore" && r.Method == "POST" {
					var request WalletRestoreRequest
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						http.Error(w, "Invalid request", http.StatusBadRequest)
						return
					}

					// Respond with the mock wallet JSON data
					w.WriteHeader(http.StatusOK)
					_, err := w.Write(mockResponse)
					if err != nil {
						t.Fatalf("Failed to write response: %v", err)
					}

				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			}),
		)
		defer server.Close()

		// Prepare the request body
		requestBody, _ := json.Marshal(WalletRestoreRequest{
			Mnemonic: mnemonic,
		})

		resp, err := http.Post(
			server.URL+"/api/wallet/restore",
			"application/json",
			bytes.NewBuffer(requestBody),
		)
		if err != nil {
			t.Fatalf("Failed to make request: %v", err)
		}
		defer resp.Body.Close()

		responseBody, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("Failed to read response body: %v", err)
		}

		var expectedResponse, actualResponse map[string]any

		if err := json.Unmarshal(mockResponse, &expectedResponse); err != nil {
			t.Fatalf("Failed to unmarshal expected response: %v", err)
		}
		if err := json.Unmarshal(responseBody, &actualResponse); err != nil {
			t.Fatalf("Failed to unmarshal actual response: %v", err)
		}

		if !reflect.DeepEqual(expectedResponse, actualResponse) {
			t.Errorf(
				"Expected response %v, got %v",
				expectedResponse,
				actualResponse,
			)
		}
	})
}

func parseMetric(metricsData []byte, metricName string) float64 {
	lines := strings.SplitSeq(string(metricsData), "\n")
	for line := range lines {
		// Skip empty lines or comment lines that start with "#"
		if len(line) == 0 || strings.HasPrefix(line, "#") {
			continue
		}

		// Example lines we want to match:
		//   bursa_wallets_created_count 0

		if strings.HasPrefix(line, metricName) {
			parts := strings.Fields(line)
			if len(parts) == 2 {
				// parts[0] could be "bursa_wallets_created_count"
				// parts[1] is the numeric value string
				val, err := strconv.ParseFloat(parts[1], 64)
				if err == nil {
					return val
				}
			}
		}
	}
	// If the metric wasn't found
	return -1
}

func TestWalletCreateIncrementsCounter(t *testing.T) {
	// Start the API (includes metrics)
	apiBaseURL, metricsBaseURL, cleanup := startAPI(t)
	defer cleanup()

	// Fetch the metrics once to get the current count
	resp, err := http.Get(fmt.Sprintf("%s/metrics", metricsBaseURL))
	assert.NotEqual(t, resp, nil)
	assert.NoError(t, err, "failed to call initial metrics endpoint")
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	initialBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.NoError(t, err, "failed to read initial metrics response")

	initialCount := parseMetric(initialBody, "bursa_wallets_created_count")
	// If parseMetric returned -1, the metric wasn't found at all.
	assert.NotEqual(t, float64(-1), initialCount,
		"Expected `bursa_wallets_created_count` to be registered initially")

	// Call /api/wallet/create to create a wallet
	createWalletResp, err := http.Post(
		fmt.Sprintf("%s/api/wallet/create", apiBaseURL),
		"application/json",
		nil,
	)
	assert.NotEqual(t, createWalletResp, nil)
	assert.NoError(t, err, "failed to call /api/wallet/create endpoint")
	assert.Equal(t, http.StatusOK, createWalletResp.StatusCode,
		"expected /api/wallet/create to return 200 on success")
	createWalletResp.Body.Close()

	// Poll metrics until the counter increments or timeout.
	// The handler increments the Prometheus counter after writing
	// the response, so there is a brief window where the client
	// has received the 200 but the counter has not yet been
	// incremented on the server side.
	expected := initialCount + 1
	var newCount float64
	for range 20 {
		resp2, err := http.Get(
			fmt.Sprintf("%s/metrics", metricsBaseURL),
		)
		assert.NotEqual(t, resp2, nil)
		assert.NoError(
			t, err, "failed to call second metrics endpoint",
		)
		assert.Equal(t, http.StatusOK, resp2.StatusCode)

		secondBody, err := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		assert.NoError(
			t, err, "failed to read second metrics response",
		)

		newCount = parseMetric(
			secondBody, "bursa_wallets_created_count",
		)
		if newCount >= expected {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	assert.Equal(
		t,
		expected,
		newCount,
		"bursa_wallets_created_count should have incremented by 1 after creating a wallet",
	)
}

func TestCreateWalletReturnsMnemonic(t *testing.T) {
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	resp, err := http.Post(
		fmt.Sprintf("%s/api/wallet/create", apiBaseURL),
		"application/json",
		nil,
	)
	assert.NotEqual(t, resp, nil)
	assert.NoError(t, err, "failed to call wallet create endpoint")
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.NoError(t, err, "failed to read wallet create response")

	var createWalletResponse map[string]any
	if err := json.Unmarshal(body, &createWalletResponse); err != nil {
		t.Fatalf("Failed to unmarshal create wallet response: %v", err)
	}

	mnemonicVal, ok := createWalletResponse["mnemonic"]
	if !ok {
		t.Errorf(
			"Expected key 'mnemonic' in createWalletResponse, but it was missing",
		)
	} else {
		mnemonicStr, isString := mnemonicVal.(string)
		if !isString || mnemonicStr == "" {
			t.Errorf("Expected 'mnemonic' to be a non-empty string, got %v", mnemonicVal)
		}
	}
}

func TestWalletCreateMethodNotAllowed(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test GET method (should fail)
	resp, err := http.Get(
		fmt.Sprintf("%s/api/wallet/create", apiBaseURL),
	)
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestWalletRestoreMethodNotAllowed(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test GET method (should fail)
	resp, err := http.Get(fmt.Sprintf("%s/api/wallet/restore", apiBaseURL))
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHealthcheckEndpoint(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test the /healthcheck endpoint
	resp, err := http.Get(fmt.Sprintf("%s/healthcheck", apiBaseURL))
	assert.NoError(t, err, "failed to call healthcheck endpoint")
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Check response body
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, `{"healthy": true}`, string(body))
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
}

func TestSwaggerEndpoint(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test the /swagger/ endpoint
	resp, err := http.Get(fmt.Sprintf("%s/swagger/", apiBaseURL))
	assert.NoError(t, err, "failed to call swagger endpoint")
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Swagger should return HTML content
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(
		t,
		string(body),
		"swagger",
		"response should contain swagger content",
	)
}

func TestHealthcheckMethodNotAllowed(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test POST method (should fail)
	resp, err := http.Post(
		fmt.Sprintf("%s/healthcheck", apiBaseURL),
		"application/json",
		nil,
	)
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestWalletListEndpointGCPNotConfigured(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test the /api/wallet/list endpoint
	resp, err := http.Get(fmt.Sprintf("%s/api/wallet/list", apiBaseURL))
	assert.NoError(t, err, "failed to call wallet list endpoint")
	assert.NotNil(t, resp)
	defer resp.Body.Close()

	// GCP routes are only registered if GCP is configured
	// Since test setup doesn't configure GCP, expect 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestWalletListMethodGCPNotConfigured(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test POST method (should return 404 since GCP not configured)
	resp, err := http.Post(
		fmt.Sprintf("%s/api/wallet/list", apiBaseURL),
		"application/json",
		nil,
	)
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestWalletGetEndpointGCPNotConfigured(t *testing.T) {
	t.Run("Invalid JSON", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with invalid JSON (should return 404 since GCP not configured)
		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/get", apiBaseURL),
			"application/json",
			strings.NewReader("invalid json"),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("Validation Error", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with empty request (should return 404 since GCP not configured)
		req := WalletGetRequest{}
		reqBody, _ := json.Marshal(req)

		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/get", apiBaseURL),
			"application/json",
			bytes.NewReader(reqBody),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("Nonexistent Wallet", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with valid request but nonexistent wallet (should return 404 since GCP not configured)
		req := WalletGetRequest{Name: "nonexistent-wallet"}
		reqBody, _ := json.Marshal(req)

		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/get", apiBaseURL),
			"application/json",
			bytes.NewReader(reqBody),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}

func TestWalletGetMethodGCPNotConfigured(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test GET method (should return 404 since GCP not configured)
	resp, err := http.Get(fmt.Sprintf("%s/api/wallet/get", apiBaseURL))
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestWalletDeleteEndpointGCPNotConfigured(t *testing.T) {
	t.Run("Invalid JSON", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with invalid JSON (should return 404 since GCP not configured)
		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/delete", apiBaseURL),
			"application/json",
			strings.NewReader("invalid json"),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("Validation Error", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with empty request (should return 404 since GCP not configured)
		req := WalletDeleteRequest{}
		reqBody, _ := json.Marshal(req)

		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/delete", apiBaseURL),
			"application/json",
			bytes.NewReader(reqBody),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}

func TestWalletDeleteMethodGCPNotConfigured(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test GET method (should return 404 since GCP not configured)
	resp, err := http.Get(fmt.Sprintf("%s/api/wallet/delete", apiBaseURL))
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestWalletUpdateEndpointGCPNotConfigured(t *testing.T) {
	t.Run("Invalid JSON", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with invalid JSON (should return 404 since GCP not configured)
		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/update", apiBaseURL),
			"application/json",
			strings.NewReader("invalid json"),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("Validation Error", func(t *testing.T) {
		// Start the API
		apiBaseURL, _, cleanup := startAPI(t)
		defer cleanup()

		// Test with empty request (should return 404 since GCP not configured)
		req := WalletUpdateRequest{}
		reqBody, _ := json.Marshal(req)

		resp, err := http.Post(
			fmt.Sprintf("%s/api/wallet/update", apiBaseURL),
			"application/json",
			bytes.NewReader(reqBody),
		)
		assert.NoError(t, err)
		assert.NotNil(t, resp)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}

func TestWalletUpdateMethodGCPNotConfigured(t *testing.T) {
	// Start the API
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	// Test GET method (should return 404 since GCP not configured)
	resp, err := http.Get(fmt.Sprintf("%s/api/wallet/update", apiBaseURL))
	assert.NoError(t, err)
	assert.NotNil(t, resp)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestHandleScriptCreate(t *testing.T) {
	// Setup
	reqBody := `{
		"type": "nOf",
		"required": 2,
		"key_hashes": [
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c",
			"02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d",
			"030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"
		],
		"network": "mainnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleScriptCreate(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response for stronger assertions
	var response ScriptResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.Equal(t, "NativeScript", response.Type)
	scriptType, ok := response.Script["type"]
	assert.True(t, ok)
	assert.Equal(t, "atLeast", scriptType)
	assert.Equal(t, float64(2), response.Script["required"])
	assert.NotEmpty(t, response.Address)
	assert.NotEmpty(t, response.ScriptHash)
	assert.Contains(t, response.Address, "addr1")
}

func TestHandleScriptCreateAllAndAny(t *testing.T) {
	tests := []struct {
		name         string
		reqBody      string
		expectedType string
	}{
		{
			name: "all script type",
			reqBody: `{
				"type": "all",
				"key_hashes": [
					"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c",
					"02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"
				],
				"network": "mainnet"
			}`,
			expectedType: "all",
		},
		{
			name: "any script type",
			reqBody: `{
				"type": "any",
				"key_hashes": [
					"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c",
					"02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"
				],
				"network": "mainnet"
			}`,
			expectedType: "any",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(
				http.MethodPost,
				"/api/script/create",
				strings.NewReader(tt.reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			// Execute
			handleScriptCreate(w, req)

			// Assert
			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)

			assert.Equal(t, http.StatusOK, resp.StatusCode)

			// Decode JSON response for stronger assertions
			var response ScriptResponse
			err = json.Unmarshal(body, &response)
			assert.NoError(t, err)

			// Verify response structure
			assert.Equal(t, "NativeScript", response.Type)
			assert.NotEmpty(t, response.Script)
			assert.NotEmpty(t, response.Address)
			assert.NotEmpty(t, response.ScriptHash)

			// Verify script structure contains the expected type
			scriptType, ok := response.Script["type"].(string)
			assert.True(t, ok, "script.type should be a string")
			assert.Equal(t, tt.expectedType, scriptType)
		})
	}
}

func TestHandleScriptValidate(t *testing.T) {
	// Setup
	reqBody := `{
		"script": {
			"type": "nOf",
			"n": 2,
			"scripts": [
				{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"},
				{"type": "sig", "keyHash": "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"},
				{"type": "sig", "keyHash": "030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"}
			]
		},
		"require_signatures": false
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/validate",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleScriptValidate(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, string(body), "scriptHash")
	assert.Contains(t, string(body), "valid")

	// Decode JSON to check valid field specifically
	var result map[string]any
	err = json.Unmarshal(body, &result)
	assert.NoError(t, err)
	assert.Equal(t, true, result["valid"])
}

func TestBoundedScriptValidationRejectsAdmissionOverflow(t *testing.T) {
	started := make(chan struct{}, maxConcurrentScriptValidations)
	release := make(chan struct{})
	firstDone := make(chan struct{}, maxConcurrentScriptValidations)

	handler := boundedScriptValidation(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			started <- struct{}{}
			<-release
			w.WriteHeader(http.StatusNoContent)
		}),
	)

	for range maxConcurrentScriptValidations {
		go func() {
			handler.ServeHTTP(
				httptest.NewRecorder(),
				httptest.NewRequest(
					http.MethodPost,
					"/api/script/validate",
					nil,
				),
			)
			firstDone <- struct{}{}
		}()
	}
	for range maxConcurrentScriptValidations {
		<-started
	}

	w := httptest.NewRecorder()
	handler.ServeHTTP(
		w,
		httptest.NewRequest(http.MethodPost, "/api/script/validate", nil),
	)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.JSONEq(t, `{"error":"Internal server error"}`, w.Body.String())

	close(release)
	for range maxConcurrentScriptValidations {
		<-firstDone
	}
}

func TestHandleScriptValidateErrors(t *testing.T) {
	tests := []struct {
		name           string
		reqBody        string
		expectedStatus int
		expectedError  string
	}{
		{
			name: "invalid keyHash format",
			reqBody: `{
				"script": {
					"type": "nOf",
					"n": 2,
					"scripts": [
						{"type": "sig", "keyHash": "invalid-hex"}
					]
				}
			}`,
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid script format",
		},
		{
			name: "missing required fields",
			reqBody: `{
				"script": {
					"type": "nOf"
				}
			}`,
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid script format",
		},
		{
			name: "unsupported script type",
			reqBody: `{
				"script": {
					"type": "invalid",
					"n": 2,
					"scripts": [
						{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"}
					]
				}
			}`,
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid script format",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(
				http.MethodPost,
				"/api/script/validate",
				strings.NewReader(tt.reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleScriptValidate(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)

			assert.Equal(t, tt.expectedStatus, resp.StatusCode)
			assert.Contains(t, string(body), tt.expectedError)
		})
	}
}

func TestHandleScriptAddress(t *testing.T) {
	// Setup
	reqBody := `{
		"script": {
			"type": "nOf",
			"n": 2,
			"scripts": [
				{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"},
				{"type": "sig", "keyHash": "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"},
				{"type": "sig", "keyHash": "030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"}
			]
		},
		"network": "mainnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/address",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleScriptAddress(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response for stronger assertions
	var response ScriptAddressResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.NotEmpty(t, response.Address)
	assert.Equal(t, "mainnet", response.Network)
	assert.NotEmpty(t, response.ScriptHash)
	assert.Contains(t, response.Address, "addr1")
}

// readTestData reads test data from a file in the testdata directory
func readTestData(filename string) string {
	data, err := os.ReadFile(filepath.Join("testdata", filename))
	if err != nil {
		panic(
			fmt.Sprintf("failed to read test data file %s: %v", filename, err),
		)
	}
	return string(data)
}

func TestHandleAddressParse(t *testing.T) {
	// Test parsing a mainnet base address
	reqBody := `{
		"address": "addr1qxwqkfd3qz5pdwmemtv2llmetegdyku4ffxuldjcfrs05nfjtw33ktf3j6amgxsgnj9u3fa5nrle79nv2g24npnth0esk2dy7q"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressParse(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response
	var response AddressParseResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.Equal(
		t,
		"addr1qxwqkfd3qz5pdwmemtv2llmetegdyku4ffxuldjcfrs05nfjtw33ktf3j6amgxsgnj9u3fa5nrle79nv2g24npnth0esk2dy7q",
		response.Address,
	)
	assert.Equal(t, "base", response.Type)
	assert.Equal(t, "payment key + stake key", response.TypeDesc)
	assert.Equal(t, "mainnet", response.Network)
	assert.NotNil(t, response.Payment)
	assert.NotNil(t, response.Stake)
	assert.Equal(t, "key", response.Payment.Type)
	assert.Equal(t, "key", response.Stake.Type)
}

func TestHandleAddressParseTestnet(t *testing.T) {
	// Test parsing a testnet address
	reqBody := `{
		"address": "addr_test1qqqcea9cpx0480yjvvklp0tw4yw56r6q9qc437gpqwg6swwc3w03xmxfgcfw6v7asa6vdapakdr6ukq5mrhawfwnjvfsqeaxws"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressParse(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response
	var response AddressParseResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.Equal(t, "testnet", response.Network)
}

func TestHandleAddressParseEnterprise(t *testing.T) {
	// Test parsing an enterprise address
	reqBody := `{
		"address": "addr_test1vqqcea9cpx0480yjvvklp0tw4yw56r6q9qc437gpqwg6swg560kjv"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressParse(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response
	var response AddressParseResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.Equal(t, "enterprise", response.Type)
	assert.Equal(t, "payment key only", response.TypeDesc)
	assert.NotNil(t, response.Payment)
	assert.Nil(t, response.Stake)
}

func TestHandleAddressParseInvalid(t *testing.T) {
	// Test parsing an invalid address
	reqBody := `{
		"address": "invalid_address"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressParse(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressBuild(t *testing.T) {
	// Test building a base address
	reqBody := readTestData("address_build_base.json")

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressBuild(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response
	var response AddressBuildResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.NotEmpty(t, response.Address)
	assert.Equal(t, "mainnet", response.Network)
	assert.Equal(t, "base", response.Type)
	assert.Contains(t, response.Address, "addr1")
}

func TestHandleAddressBuildEnterprise(t *testing.T) {
	// Test building an enterprise address
	reqBody := readTestData("address_build_enterprise.json")

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressBuild(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Decode JSON response
	var response AddressBuildResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)

	assert.NotEmpty(t, response.Address)
	assert.Equal(t, "mainnet", response.Network)
	assert.Equal(t, "enterprise", response.Type)
	assert.Contains(t, response.Address, "addr1")
}

func TestHandleAddressBuildInvalidKey(t *testing.T) {
	// Test building with invalid key
	reqBody := readTestData("address_build_invalid.json")

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute
	handleAddressBuild(w, req)

	// Assert
	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// --- Additional tests for increased coverage ---

func TestHandleWalletRestore_ValidMnemonic(t *testing.T) {
	mnemonic := deterministicAPITestMnemonic(t)
	reqBody, _ := json.Marshal(WalletRestoreRequest{
		Mnemonic: mnemonic,
	})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/restore",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var wallet map[string]any
	err = json.Unmarshal(body, &wallet)
	assert.NoError(t, err)
	assert.NotEmpty(t, wallet["payment_address"])
	assert.NotEmpty(t, wallet["stake_address"])
	assert.Equal(t, mnemonic, wallet["mnemonic"])
}

func TestHandleWalletRestore_InvalidMnemonic(t *testing.T) {
	reqBody, _ := json.Marshal(WalletRestoreRequest{
		Mnemonic: "invalid mnemonic words that are not valid",
	})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/restore",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "error")
}

func TestHandleWalletRestore_MissingMnemonic(t *testing.T) {
	reqBody, _ := json.Marshal(WalletRestoreRequest{})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/restore",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "Validation failed")
}

func TestHandleWalletRestore_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/restore",
		strings.NewReader("not valid json"),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "invalid JSON request")
}

func TestHandleWalletRestore_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/wallet/restore",
		nil,
	)
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleWalletRestore_WithPassword(t *testing.T) {
	mnemonic := deterministicAPITestMnemonic(t)
	reqBody, _ := json.Marshal(WalletRestoreRequest{
		Mnemonic: mnemonic,
		Password: "testpassword",
	})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/restore",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestHandleWalletRestore_WithDerivationIndices(t *testing.T) {
	mnemonic := deterministicAPITestMnemonic(t)
	reqBody, _ := json.Marshal(WalletRestoreRequest{
		Mnemonic:  mnemonic,
		AccountId: 1,
		PaymentId: 2,
		StakeId:   3,
	})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/restore",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleWalletRestore(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestHandleWalletCreate_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/wallet/create",
		nil,
	)
	w := httptest.NewRecorder()

	handleWalletCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleWalletCreate_Success(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/wallet/create",
		nil,
	)
	w := httptest.NewRecorder()

	handleWalletCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var wallet map[string]any
	err = json.Unmarshal(body, &wallet)
	assert.NoError(t, err)
	assert.NotEmpty(t, wallet["mnemonic"])
	assert.NotEmpty(t, wallet["payment_address"])
	assert.NotEmpty(t, wallet["stake_address"])
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", resp.Header.Get("Pragma"))
}

func TestHandleWalletCreateCapsRequestBody(t *testing.T) {
	body := strings.NewReader(
		`{"request":"` + strings.Repeat("a", maxRequestBodyBytes) + `"}`,
	)
	req := httptest.NewRequest(http.MethodPost, "/api/wallet/create", body)
	w := httptest.NewRecorder()
	handleWalletCreate(w, req)
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	assert.JSONEq(t, `{"error":"request body too large"}`, w.Body.String())
}

func TestHandleScriptCreate_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader("not valid json"),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "invalid JSON request")
}

func TestHandleScriptCreate_ValidationError(t *testing.T) {
	// Missing required fields
	reqBody := `{"type": "invalid_type"}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "Validation failed")
}

func TestHandleScriptCreate_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/script/create",
		nil,
	)
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleScriptCreate_NOfInvalidRequired(t *testing.T) {
	// required = 0 for nOf is invalid (exceeds key count)
	reqBody := `{
		"type": "nOf",
		"required": 5,
		"key_hashes": [
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
		],
		"network": "mainnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(
		t,
		string(body),
		"Invalid required signatures count",
	)
}

func TestHandleScriptCreate_WithTimelockBefore(t *testing.T) {
	reqBody := `{
		"type": "all",
		"key_hashes": [
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
		],
		"network": "mainnet",
		"timelock_before": 1000000
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var response ScriptResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)
	assert.NotEmpty(t, response.Address)
}

func TestHandleScriptCreate_WithTimelockAfter(t *testing.T) {
	reqBody := `{
		"type": "any",
		"key_hashes": [
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
		],
		"network": "mainnet",
		"timelock_after": 500000
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var response ScriptResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)
	assert.NotEmpty(t, response.Address)
}

func TestHandleScriptCreate_BothTimelocks(t *testing.T) {
	reqBody := `{
		"type": "all",
		"key_hashes": [
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
		],
		"network": "mainnet",
		"timelock_before": 2000000,
		"timelock_after": 1000000
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "response body: %s", body)

	var response ScriptResponse
	require.NoError(t, json.Unmarshal(body, &response))
	scriptJSON, err := json.Marshal(response.Script)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"type": "all",
		"scripts": [
			{"type": "after", "slot": 1000000},
			{"type": "before", "slot": 2000000},
			{
				"type": "all",
				"scripts": [{
					"type": "sig",
					"keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
				}]
			}
		]
	}`, string(scriptJSON))
}

func TestHandleScriptCreate_InvalidTimelockWindow(t *testing.T) {
	for _, testCase := range []struct {
		name           string
		timelockBefore uint64
		timelockAfter  uint64
	}{
		{name: "equal slots", timelockBefore: 1000, timelockAfter: 1000},
		{name: "after beyond before", timelockBefore: 1000, timelockAfter: 1001},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			reqBody := fmt.Sprintf(`{
				"type": "all",
				"key_hashes": [
					"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
				],
				"network": "mainnet",
				"timelock_before": %d,
				"timelock_after": %d
			}`, testCase.timelockBefore, testCase.timelockAfter)

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/script/create",
				strings.NewReader(reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleScriptCreate(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.JSONEq(t, `{
				"error": "timelock_after must be less than timelock_before"
			}`, string(body))
		})
	}
}

func TestHandleScriptCreate_CanonicalNetworks(t *testing.T) {
	for _, network := range []string{"mainnet", "preprod", "preview"} {
		t.Run(network, func(t *testing.T) {
			reqBody := fmt.Sprintf(`{
				"type": "nOf",
				"required": 1,
				"key_hashes": [
					"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
				],
				"network": %q
			}`, network)

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/script/create",
				strings.NewReader(reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleScriptCreate(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)
			assert.Equal(
				t,
				http.StatusOK,
				resp.StatusCode,
				"response body: %s",
				body,
			)
		})
	}
}

func TestHandleScriptCreate_LegacyTestnetRejected(t *testing.T) {
	reqBody := `{
		"type": "nOf",
		"required": 1,
		"key_hashes": [
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"
		],
		"network": "testnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, string(body), "Validation failed")
}

func TestHandleScriptValidate_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/script/validate",
		nil,
	)
	w := httptest.NewRecorder()

	handleScriptValidate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleScriptValidate_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/validate",
		strings.NewReader("not valid json"),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptValidate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleScriptValidate_AllScript(t *testing.T) {
	reqBody := `{
		"script": {
			"type": "all",
			"scripts": [
				{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"},
				{"type": "sig", "keyHash": "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"}
			]
		},
		"require_signatures": false
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/validate",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptValidate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var result ScriptValidateResponse
	err = json.Unmarshal(body, &result)
	assert.NoError(t, err)
	assert.True(t, result.Valid)
	assert.NotEmpty(t, result.ScriptHash)
}

func TestHandleScriptValidate_AnyScript(t *testing.T) {
	reqBody := `{
		"script": {
			"type": "any",
			"scripts": [
				{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"}
			]
		},
		"require_signatures": false
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/validate",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptValidate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var result ScriptValidateResponse
	err = json.Unmarshal(body, &result)
	assert.NoError(t, err)
	assert.True(t, result.Valid)
}

func TestHandleScriptAddress_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/script/address",
		nil,
	)
	w := httptest.NewRecorder()

	handleScriptAddress(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleScriptAddress_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/address",
		strings.NewReader("not json"),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptAddress(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleScriptAddress_MissingNetwork(t *testing.T) {
	reqBody := `{
		"script": {
			"type": "all",
			"scripts": [
				{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"}
			]
		}
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/address",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptAddress(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "Validation failed")
}

func TestHandleScriptAddress_InvalidScript(t *testing.T) {
	reqBody := `{
		"script": {
			"type": "invalid"
		},
		"network": "mainnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/address",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptAddress(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "Invalid script format")
}

func TestHandleScriptAddress_CanonicalNetworks(t *testing.T) {
	for _, network := range []string{"mainnet", "preprod", "preview"} {
		t.Run(network, func(t *testing.T) {
			reqBody := fmt.Sprintf(`{
				"script": {
					"type": "all",
					"scripts": [
						{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"}
					]
				},
				"network": %q
			}`, network)

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/script/address",
				strings.NewReader(reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleScriptAddress(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)
			assert.Equal(
				t,
				http.StatusOK,
				resp.StatusCode,
				"response body: %s",
				body,
			)

			var response ScriptAddressResponse
			err = json.Unmarshal(body, &response)
			assert.NoError(t, err)
			assert.Equal(t, network, response.Network)
		})
	}
}

func TestHandleAddressParse_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/address/parse",
		nil,
	)
	w := httptest.NewRecorder()

	handleAddressParse(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleAddressParse_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader("not json"),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressParse(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressParse_EmptyAddress(t *testing.T) {
	reqBody := `{"address": ""}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressParse(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressParse_StakeAddress(t *testing.T) {
	reqBody := `{
		"address": "stake1uye9hgcm95cedwa5rgyfez7g576f3lulzek9y92ese4mhucu439t0"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/parse",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressParse(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var response AddressParseResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)
	assert.Equal(t, "reward", response.Type)
	assert.Equal(t, "mainnet", response.Network)
	assert.Nil(t, response.Payment)
	assert.NotNil(t, response.Stake)
}

func TestHandleAddressBuild_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/address/build",
		nil,
	)
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestHandleAddressBuild_InvalidJSON(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader("not json"),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressBuild_MissingNetwork(t *testing.T) {
	reqBody := `{
		"paymentKey": "addr_vk18nqps65rh0azud77qruff3dctszahutmrhkxg87mlfny0addcles83lnyc"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressBuild_RewardType(t *testing.T) {
	reqBody := `{
		"stakeKey": "stake_vk1swf4qsf28mzdn2kexqumas5fj43psj674xathpv45mcj04y2lv5scvw4uv",
		"network": "mainnet",
		"type": "reward"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var response AddressBuildResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)
	assert.Equal(t, "reward", response.Type)
	assert.NotEmpty(t, response.Address)
	assert.Equal(t, "mainnet", response.Network)
}

func TestHandleAddressBuild_BaseMissingStakeKey(t *testing.T) {
	reqBody := `{
		"paymentKey": "addr_vk18nqps65rh0azud77qruff3dctszahutmrhkxg87mlfny0addcles83lnyc",
		"network": "mainnet",
		"type": "base"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Contains(t, string(body), "require both")
}

func TestHandleAddressBuild_EnterpriseMissingPaymentKey(
	t *testing.T,
) {
	reqBody := `{
		"network": "mainnet",
		"type": "enterprise"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressBuild_RewardMissingStakeKey(t *testing.T) {
	reqBody := `{
		"network": "mainnet",
		"type": "reward"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressBuild_CanonicalNetworks(t *testing.T) {
	for _, network := range []string{"mainnet", "preprod", "preview"} {
		t.Run(network, func(t *testing.T) {
			reqBody := fmt.Sprintf(`{
				"paymentKey": "addr_vk18nqps65rh0azud77qruff3dctszahutmrhkxg87mlfny0addcles83lnyc",
				"stakeKey": "stake_vk1swf4qsf28mzdn2kexqumas5fj43psj674xathpv45mcj04y2lv5scvw4uv",
				"network": %q
			}`, network)

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/address/build",
				strings.NewReader(reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleAddressBuild(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)
			assert.Equal(
				t,
				http.StatusOK,
				resp.StatusCode,
				"response body: %s",
				body,
			)

			var response AddressBuildResponse
			err = json.Unmarshal(body, &response)
			assert.NoError(t, err)
			assert.Equal(t, network, response.Network)
		})
	}
}

func TestHandleAddressBuild_DefaultType(t *testing.T) {
	// When type is not specified, default to base
	reqBody := `{
		"paymentKey": "addr_vk18nqps65rh0azud77qruff3dctszahutmrhkxg87mlfny0addcles83lnyc",
		"stakeKey": "stake_vk1swf4qsf28mzdn2kexqumas5fj43psj674xathpv45mcj04y2lv5scvw4uv",
		"network": "mainnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/build",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressBuild(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var response AddressBuildResponse
	err = json.Unmarshal(body, &response)
	assert.NoError(t, err)
	assert.Equal(t, "base", response.Type)
}

func TestToSnakeCase(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"KeyHashes", "key_hashes"},
		{"TimelockBefore", "timelock_before"},
		{"RequireSignatures", "require_signatures"},
		{"simple", "simple"},
		{"XMLParser", "xml_parser"},
		{"ID", "id"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := toSnakeCase(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestToJSONFieldName(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"KeyHashes", "key_hashes"},
		{"TimelockBefore", "timelock_before"},
		{"RequireSignatures", "require_signatures"},
		{"AccountId", "account_id"},
		{"PaymentId", "payment_id"},
		{"StakeId", "stake_id"},
		{"DrepId", "drep_id"},
		{"CommitteeColdId", "committee_cold_id"},
		{"CommitteeHotId", "committee_hot_id"},
		{"PoolColdId", "pool_cold_id"},
		{"AddressId", "address_id"},
		{"Unknown", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := toJSONFieldName(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestFormatValidationErrors(t *testing.T) {
	// Test by actually validating a struct with known errors
	type testStruct struct {
		Name     string `validate:"required"`
		Required int    `validate:"min=1"`
	}

	err := validate.Struct(testStruct{})
	assert.Error(t, err)

	result := formatValidationErrors(
		err.(validator.ValidationErrors),
	)
	assert.Contains(t, result, "required")
}

func TestGetAddressTypeInfo(t *testing.T) {
	tests := []struct {
		name         string
		addrType     uint8
		expectedName string
		expectedDesc string
	}{
		{"KeyKey", 0x00, "base", "payment key + stake key"},
		{"ScriptKey", 0x01, "base", "payment script + stake key"},
		{"KeyScript", 0x02, "base", "payment key + stake script"},
		{
			"ScriptScript", 0x03, "base",
			"payment script + stake script",
		},
		{
			"KeyPointer", 0x04, "pointer",
			"payment key + stake pointer",
		},
		{
			"ScriptPointer", 0x05, "pointer",
			"payment script + stake pointer",
		},
		{"KeyNone", 0x06, "enterprise", "payment key only"},
		{
			"ScriptNone", 0x07, "enterprise",
			"payment script only",
		},
		{"Byron", 0x08, "byron", "legacy bootstrap"},
		{"NoneKey", 0x0e, "reward", "stake key"},
		{"NoneScript", 0x0f, "reward", "stake script"},
		{"Unknown", 0xff, "unknown", "type 255"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, desc := getAddressTypeInfo(tt.addrType)
			assert.Equal(t, tt.expectedName, name)
			assert.Equal(t, tt.expectedDesc, desc)
		})
	}
}

func TestHealthcheck_DirectHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthcheck", nil)
	w := httptest.NewRecorder()

	handleHealthcheck(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, `{"healthy": true}`, string(body))
	assert.Equal(
		t,
		"application/json",
		resp.Header.Get("Content-Type"),
	)
}

func TestHandleScriptCreate_InvalidKeyHashLength(t *testing.T) {
	// key_hash with wrong length should fail validation
	reqBody := `{
		"type": "all",
		"key_hashes": ["0102030405"],
		"network": "mainnet"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/create",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptCreate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleScriptValidate_WithSlot(t *testing.T) {
	reqBody := `{
		"script": {
			"type": "all",
			"scripts": [
				{"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"}
			]
		},
		"slot": 12345,
		"require_signatures": false
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/validate",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptValidate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var result ScriptValidateResponse
	err = json.Unmarshal(body, &result)
	assert.NoError(t, err)
	assert.Equal(t, uint64(12345), result.Slot)
}

// TestHandleScriptValidate_StructuralOnlyIgnoresLegacySignatures ensures a
// structural-only request (require_signatures: false) that still supplies
// the legacy "signatures" field without a matching "public_keys" array is
// not rejected by the public_keys/signatures pairing check: that pairing is
// only meaningful when cryptographic verification is requested.
func TestHandleScriptValidate_StructuralOnlyIgnoresLegacySignatures(
	t *testing.T,
) {
	reqBody := `{
		"script": {"type": "sig", "keyHash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c"},
		"signatures": ["` + strings.Repeat("00", 64) + `"],
		"require_signatures": false
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/script/validate",
		strings.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleScriptValidate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, string(body))

	var result ScriptValidateResponse
	require.NoError(t, json.Unmarshal(body, &result))
	assert.True(t, result.Valid)
}

// TestHandleScriptValidate_CryptographicVerification exercises the fix for
// issue #727: /api/script/validate must cryptographically verify each
// Ed25519 signature against its public key and the script's key hash, not
// merely check that the signature is 64 bytes.
func TestHandleScriptValidate_CryptographicVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keyHash := hex.EncodeToString(lcommon.Blake2b224Hash(pub).Bytes())
	message := []byte("tx body hash placeholder")
	messageHex := hex.EncodeToString(message)
	validSig := hex.EncodeToString(ed25519.Sign(priv, message))

	scriptJSON := fmt.Sprintf(`{"type":"sig","keyHash":"%s"}`, keyHash)

	validate := func(t *testing.T, reqBody string) *ScriptValidateResponse {
		t.Helper()
		req := httptest.NewRequest(
			http.MethodPost,
			"/api/script/validate",
			strings.NewReader(reqBody),
		)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()

		handleScriptValidate(w, req)

		resp := w.Result()
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

		var result ScriptValidateResponse
		require.NoError(t, json.Unmarshal(body, &result))
		return &result
	}

	t.Run("valid witness verifies", func(t *testing.T) {
		reqBody := fmt.Sprintf(`{
			"script": %s,
			"message": "%s",
			"public_keys": ["%s"],
			"signatures": ["%s"],
			"require_signatures": true
		}`, scriptJSON, messageHex, hex.EncodeToString(pub), validSig)
		result := validate(t, reqBody)
		assert.True(t, result.Valid)
	})

	t.Run("random signature bytes are rejected", func(t *testing.T) {
		randomSig := make([]byte, ed25519.SignatureSize)
		_, err := rand.Read(randomSig)
		require.NoError(t, err)
		reqBody := fmt.Sprintf(`{
			"script": %s,
			"message": "%s",
			"public_keys": ["%s"],
			"signatures": ["%s"],
			"require_signatures": true
		}`, scriptJSON, messageHex, hex.EncodeToString(pub), hex.EncodeToString(randomSig))
		result := validate(t, reqBody)
		assert.False(t, result.Valid)
	})

	t.Run("signature from the wrong key is rejected", func(t *testing.T) {
		wrongKeySig := ed25519.Sign(otherPriv, message)
		reqBody := fmt.Sprintf(`{
			"script": %s,
			"message": "%s",
			"public_keys": ["%s"],
			"signatures": ["%s"],
			"require_signatures": true
		}`, scriptJSON, messageHex, hex.EncodeToString(otherPub), hex.EncodeToString(wrongKeySig))
		result := validate(t, reqBody)
		assert.False(t, result.Valid)
	})

	t.Run("signature over the wrong payload is rejected", func(t *testing.T) {
		wrongPayloadSig := ed25519.Sign(priv, []byte("a different payload"))
		reqBody := fmt.Sprintf(`{
			"script": %s,
			"message": "%s",
			"public_keys": ["%s"],
			"signatures": ["%s"],
			"require_signatures": true
		}`, scriptJSON, messageHex, hex.EncodeToString(pub), hex.EncodeToString(wrongPayloadSig))
		result := validate(t, reqBody)
		assert.False(t, result.Valid)
	})
}

func TestHandleTxDecode(t *testing.T) {
	// Read the unsigned transaction fixture
	txHex, err := os.ReadFile("../../testdata/conway-unsigned.tx")
	assert.NoError(t, err)

	reqBody, err := json.Marshal(TxDecodeRequest{
		TxCbor: string(bytes.TrimSpace(txHex)),
	})
	assert.NoError(t, err)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/tx/decode",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleTxDecode(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
		"expected 200, body: %s",
		string(body),
	)

	var insp bursa.TxInspection
	err = json.Unmarshal(body, &insp)
	assert.NoError(t, err)
	assert.Equal(
		t,
		"c599a51234a1ee8570b60438d7eedd55a6fa1ed3cf3b6c1da01fb1703762632b",
		insp.TxId,
		"tx id must match the fixture",
	)
	assert.Equal(t, "Conway", insp.Era, "era must be Conway")
}

func TestHandleTxID(t *testing.T) {
	txHex, err := os.ReadFile("../../testdata/conway-unsigned.tx")
	assert.NoError(t, err)

	reqBody, err := json.Marshal(TxIDRequest{
		TxCbor: string(bytes.TrimSpace(txHex)),
	})
	assert.NoError(t, err)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/tx/id",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleTxID(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
		"expected 200, body: %s",
		string(body),
	)

	var txResp TxIDResponse
	err = json.Unmarshal(body, &txResp)
	assert.NoError(t, err)
	assert.Equal(
		t,
		"c599a51234a1ee8570b60438d7eedd55a6fa1ed3cf3b6c1da01fb1703762632b",
		txResp.TxId,
	)
}

func TestTxIDRouteRegistered(t *testing.T) {
	apiBaseURL, _, cleanup := startAPI(t)
	defer cleanup()

	txHex, err := os.ReadFile("../../testdata/conway-unsigned.tx")
	assert.NoError(t, err)
	reqBody, err := json.Marshal(TxIDRequest{
		TxCbor: string(bytes.TrimSpace(txHex)),
	})
	assert.NoError(t, err)

	resp, err := http.Post(
		fmt.Sprintf("%s/api/tx/id", apiBaseURL),
		"application/json",
		bytes.NewReader(reqBody),
	)
	if err != nil {
		t.Fatalf("http.Post: %v", err)
	}
	if resp == nil {
		t.Fatal("http.Post returned nil response")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
		"expected 200, body: %s",
		string(body),
	)

	var txResp TxIDResponse
	err = json.Unmarshal(body, &txResp)
	assert.NoError(t, err)
	assert.Equal(
		t,
		"c599a51234a1ee8570b60438d7eedd55a6fa1ed3cf3b6c1da01fb1703762632b",
		txResp.TxId,
	)
}

func TestHandleTxSign(t *testing.T) {
	// Generate a wallet to sign with
	mnemonic, err := bursa.GenerateMnemonic()
	assert.NoError(t, err)
	wallet, err := bursa.NewWallet(mnemonic, bursa.WithNetwork("mainnet"))
	assert.NoError(t, err)

	// Marshal the payment extended signing key as cardano-cli envelope JSON
	skeyJSON, err := json.Marshal(wallet.PaymentExtendedSKey)
	assert.NoError(t, err)

	// Read the unsigned transaction fixture
	txHex, err := os.ReadFile("../../testdata/conway-unsigned.tx")
	assert.NoError(t, err)

	reqBody, err := json.Marshal(TxSignRequest{
		TxCbor:      string(bytes.TrimSpace(txHex)),
		SigningKeys: []string{string(skeyJSON)},
	})
	assert.NoError(t, err)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/tx/sign",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleTxSign(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
		"expected 200, body: %s",
		string(body),
	)

	var txResp TxCborResponse
	err = json.Unmarshal(body, &txResp)
	assert.NoError(t, err)
	assert.NotEmpty(t, txResp.TxCbor)
	assert.Equal(
		t,
		"c599a51234a1ee8570b60438d7eedd55a6fa1ed3cf3b6c1da01fb1703762632b",
		txResp.TxId,
		"tx id must match the fixture",
	)
}

func TestHandleTxOperationsRejectMalformedTransactionInput(t *testing.T) {
	mnemonic, err := bursa.GenerateMnemonic()
	assert.NoError(t, err)
	wallet, err := bursa.NewWallet(mnemonic, bursa.WithNetwork("mainnet"))
	assert.NoError(t, err)
	skeyJSON, err := json.Marshal(wallet.PaymentExtendedSKey)
	assert.NoError(t, err)

	witnessCBOR, err := bursa.EncodeWitness(lcommon.VkeyWitness{
		Vkey:      make([]byte, 32),
		Signature: make([]byte, 64),
	})
	assert.NoError(t, err)

	tests := []struct {
		name    string
		path    string
		handler http.HandlerFunc
		body    any
	}{
		{
			name:    "sign",
			path:    "/api/tx/sign",
			handler: handleTxSign,
			body: TxSignRequest{
				TxCbor:      "80",
				SigningKeys: []string{string(skeyJSON)},
			},
		},
		{
			name:    "witness",
			path:    "/api/tx/witness",
			handler: handleTxWitness,
			body: TxWitnessRequest{
				TxCbor:     "80",
				SigningKey: string(skeyJSON),
			},
		},
		{
			name:    "assemble",
			path:    "/api/tx/assemble",
			handler: handleTxAssemble,
			body: TxAssembleRequest{
				TxCbor:    "80",
				Witnesses: []string{hex.EncodeToString(witnessCBOR)},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reqBody, err := json.Marshal(tt.body)
			assert.NoError(t, err)

			req := httptest.NewRequest(
				http.MethodPost,
				tt.path,
				bytes.NewReader(reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			tt.handler(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.NotContains(t, string(body), "Internal server error")
		})
	}
}

func TestHandleSignData(t *testing.T) {
	// Generate a wallet to sign with
	mnemonic, err := bursa.GenerateMnemonic()
	assert.NoError(t, err)
	wallet, err := bursa.NewWallet(mnemonic, bursa.WithNetwork("mainnet"))
	assert.NoError(t, err)

	// Marshal the payment extended signing key as cardano-cli envelope JSON
	skeyJSON, err := json.Marshal(wallet.PaymentExtendedSKey)
	assert.NoError(t, err)

	addr, err := lcommon.NewAddress(wallet.PaymentAddress)
	assert.NoError(t, err)
	addrBytes, err := addr.Bytes()
	assert.NoError(t, err)
	addrHex := hex.EncodeToString(addrBytes)
	payloadHex := fmt.Sprintf("%x", []byte("hi"))

	reqBody, err := json.Marshal(SignDataRequest{
		Address:    addrHex,
		Payload:    payloadHex,
		SigningKey: string(skeyJSON),
	})
	assert.NoError(t, err)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/sign/data",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleSignData(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
		"expected 200, body: %s",
		string(body),
	)

	var signResp SignDataResponse
	err = json.Unmarshal(body, &signResp)
	assert.NoError(t, err)
	assert.NotEmpty(t, signResp.Signature)
	assert.NotEmpty(t, signResp.Key)
}

func TestHandleSignDataRejectsMalformedHex(t *testing.T) {
	tests := []struct {
		name string
		req  SignDataRequest
	}{
		{
			name: "address",
			req: SignDataRequest{
				Address:    "0",
				Payload:    "00",
				SigningKey: "{}",
			},
		},
		{
			name: "payload",
			req: SignDataRequest{
				Address:    "00",
				Payload:    "0",
				SigningKey: "{}",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reqBody, err := json.Marshal(tt.req)
			assert.NoError(t, err)

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/sign/data",
				bytes.NewReader(reqBody),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleSignData(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
		})
	}
}

func TestHandleVerifyDataRejectsMalformedPayloadHex(t *testing.T) {
	reqBody, err := json.Marshal(VerifyDataRequest{
		Signature: "00",
		Key:       "00",
		Payload:   "0",
	})
	assert.NoError(t, err)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/sign/verify",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleVerifyData(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestHandleAddressEnumerate(t *testing.T) {
	m, err := bursa.GenerateMnemonic()
	if err != nil {
		t.Fatalf("failed to generate mnemonic: %v", err)
	}

	reqBody, _ := json.Marshal(AddressEnumerateRequest{
		Mnemonic: m,
		Network:  "preview",
		Count:    3,
	})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/address/enumerate",
		bytes.NewReader(reqBody),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handleAddressEnumerate(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	assert.Equal(
		t,
		http.StatusOK,
		resp.StatusCode,
		"expected 200, body: %s",
		string(body),
	)

	var addrs []bursa.EnumeratedAddress
	err = json.Unmarshal(body, &addrs)
	assert.NoError(t, err)
	assert.Len(t, addrs, 3)
	assert.Equal(t, uint32(0), addrs[0].Index)
	assert.Equal(t, uint32(1), addrs[1].Index)
	assert.Equal(t, uint32(2), addrs[2].Index)
}

// The validation slots exist to bound expensive work, but the slot used to be
// taken before the body was read — so an unauthenticated client could hold all
// four by sending bodies slowly, or never finishing them, and every honest
// request got a 503 while no validation was running at all.
func TestScriptValidationSlotIsNotHeldWhileReadingTheBody(t *testing.T) {
	inHandler := make(chan struct{}, maxConcurrentScriptValidations+1)
	release := make(chan struct{})
	handler := boundedScriptValidation(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			inHandler <- struct{}{}
			<-release
			w.WriteHeader(http.StatusOK)
		}),
	)

	// Occupy every slot with requests that have arrived in full.
	for range maxConcurrentScriptValidations {
		go func() {
			req := httptest.NewRequest(
				http.MethodPost,
				"/api/script/validate",
				strings.NewReader("{}"),
			)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	for range maxConcurrentScriptValidations {
		select {
		case <-inHandler:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("slots were never taken")
		}
	}

	// A client that stops mid-body must be refused by the read, not by the
	// slot limiter, and must not have consumed one.
	stalled := &stallingBody{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	req := httptest.NewRequest(http.MethodPost, "/api/script/validate", stalled)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-stalled.started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("body was never read")
	}
	select {
	case <-inHandler:
		close(release)
		t.Fatal("a slot was taken before the body finished arriving")
	case <-time.After(100 * time.Millisecond):
	}

	stalled.fail()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the stalled request never completed")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf(
			"status = %d, want %d for a body that did not arrive",
			rec.Code,
			http.StatusBadRequest,
		)
	}
	close(release)
}

func TestScriptValidationBodyReadsAreAdmissionLimited(t *testing.T) {
	handler := boundedScriptValidation(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	)
	done := make(chan int, maxConcurrentScriptValidations+1)
	bodies := make([]*retainingBody, 0, maxConcurrentScriptValidations)

	for range maxConcurrentScriptValidations {
		body := newRetainingBody()
		bodies = append(bodies, body)
		go func() {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(
				rec,
				httptest.NewRequest(
					http.MethodPost,
					"/api/script/validate",
					body,
				),
			)
			done <- rec.Code
		}()
		select {
		case <-body.started:
		case <-time.After(5 * time.Second):
			t.Fatal("body reader did not start")
		}
	}

	extra := newRetainingBody()
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(
			rec,
			httptest.NewRequest(http.MethodPost, "/api/script/validate", extra),
		)
		done <- rec.Code
	}()

	extraRead := false
	remaining := maxConcurrentScriptValidations
	select {
	case <-extra.started:
		extraRead = true
		remaining++
	case status := <-done:
		if status != http.StatusServiceUnavailable {
			t.Fatalf(
				"overflow status = %d, want %d",
				status,
				http.StatusServiceUnavailable,
			)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("overflow request neither started reading nor returned")
	}

	for _, body := range bodies {
		body.fail()
	}
	if extraRead {
		extra.fail()
	}
	for range remaining {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("body reader did not finish")
		}
	}
	if extraRead {
		t.Fatal(
			"a request body was read after all body admission slots were occupied",
		)
	}
}

// stallingBody delivers nothing until fail() is called, standing in for a
// client that has sent headers and then stopped.
type stallingBody struct {
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
}

func (b *stallingBody) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.release
	return 0, errors.New("client went away")
}

func (b *stallingBody) Close() error { return nil }

func (b *stallingBody) fail() { close(b.release) }

// retainingBody delivers almost the full request limit, then blocks before
// EOF so io.ReadAll retains the allocated buffer until fail is called.
type retainingBody struct {
	remaining int
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
}

func newRetainingBody() *retainingBody {
	return &retainingBody{
		remaining: maxRequestBodyBytes - 1,
		started:   make(chan struct{}),
		release:   make(chan struct{}),
	}
}

func (b *retainingBody) Read(p []byte) (int, error) {
	if b.remaining > 0 {
		n := min(len(p), b.remaining)
		for i := range n {
			p[i] = ' '
		}
		b.remaining -= n
		return n, nil
	}
	b.startOnce.Do(func() { close(b.started) })
	<-b.release
	return 0, errors.New("client went away")
}

func (b *retainingBody) Close() error { return nil }

func (b *retainingBody) fail() { close(b.release) }

// A listener that fails its first Accept, so the serving goroutine reports a
// real error rather than the closure http.Server recognises.
//
// failed closes on the first Close. http.Server.Serve closes its listener only
// after it has already classified the Accept error, so closure means the
// serving error is decided and cannot be reclassified as ErrServerClosed by a
// Shutdown that starts afterwards. Closing from Accept instead would let a
// cancellation land before that classification.
type failingListener struct {
	net.Listener
	failed  chan struct{}
	once    sync.Once
	failErr error
}

func (l *failingListener) Accept() (net.Conn, error) {
	return nil, l.failErr
}

func (l *failingListener) Close() error {
	l.once.Do(func() { close(l.failed) })
	return l.Listener.Close()
}

// A serving error and a cancelled context can be ready at the same moment, and
// select picks between ready cases at random. The cancellation branch used to
// return nil unconditionally, so roughly half the time a server that had
// genuinely failed was reported as a clean shutdown — and the failure is only
// reachable in that window, since once Shutdown has been called http.Serve
// returns ErrServerClosed and no serving error reaches the channel at all.
//
// Repeated, because one pass would be a coin toss: without the fix, twenty
// consecutive runs all taking the error branch is a one-in-a-million event.
func TestStartReportsServingErrorRacingCancellation(t *testing.T) {
	errBoom := errors.New("boom")
	for i := range 20 {
		apiBase, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("api listener: %v", err)
		}
		metricsBase, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			apiBase.Close()
			t.Fatalf("metrics listener: %v", err)
		}
		apiListener := &failingListener{
			Listener: apiBase,
			failed:   make(chan struct{}),
			failErr:  errBoom,
		}
		metricsListener := &notifyingListener{
			Listener: metricsBase,
			started:  make(chan struct{}),
		}
		cfg := &config.Config{
			Network: "testnet",
			Api: config.ApiConfig{
				ListenAddress: "127.0.0.1",
				ListenPort:    uint(apiBase.Addr().(*net.TCPAddr).Port),
			},
			Metrics: config.MetricsConfig{
				ListenAddress: "127.0.0.1",
				ListenPort:    uint(metricsBase.Addr().(*net.TCPAddr).Port),
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() {
			result <- Start(ctx, cfg, apiListener, metricsListener)
		}()

		// Cancel only once the serving error is decided, so it is either already
		// queued or about to be, and Start must report it on either branch of
		// its select.
		select {
		case <-apiListener.failed:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("api listener was never accepted on")
		}
		cancel()

		select {
		case err := <-result:
			if !errors.Is(err, errBoom) {
				t.Fatalf("run %d: Start = %v, want the serving error", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d: Start did not return", i)
		}
		metricsBase.Close()
	}
}

func TestHandleAddressParseFormats(t *testing.T) {
	t.Parallel()

	const (
		baseBech32 = "addr1qxwqkfd3qz5pdwmemtv2llmetegdyku4ffxuldjcfrs05nfjtw33ktf3j6amgxsgnj9u3fa5nrle79nv2g24npnth0esk2dy7q"
		baseHex    = "019c0b25b100a816bb79dad8afff795e50d25b954a4dcfb65848e0fa4d325ba31b2d3196bbb41a089c8bc8a7b498ff9f166c521559866bbbf3"
		baseB64    = "AZwLJbEAqBa7edrYr/95XlDSW5VKTc+2WEjg+k0yW6MbLTGWu7QaCJyLyKe0mP+fFmxSFVmGa7vz"
		stakeBech  = "stake1uye9hgcm95cedwa5rgyfez7g576f3lulzek9y92ese4mhucu439t0"
		stakeHex   = "e1325ba31b2d3196bbb41a089c8bc8a7b498ff9f166c521559866bbbf3"
		byronBase5 = "Ae2tdPwUPEZ4YjgvykNpoFeYUxoyhNj2kg8KfKWN2FizsSpLUPv68MpTVDo"
		byronHex   = "82d818582183581c4d947501de882f64dba476c342abc6b31979be1c8cfaa01f424b0779a0001a4085d696"
	)

	tests := []struct {
		name        string
		body        string
		wantStatus  int
		wantAddress string
		wantType    string
		wantNetwork string
	}{
		{
			name:        "explicit text format",
			body:        `{"address":"` + baseBech32 + `","format":"text"}`,
			wantStatus:  http.StatusOK,
			wantAddress: baseBech32,
			wantType:    "base",
			wantNetwork: "mainnet",
		},
		{
			name:        "hex base address",
			body:        `{"address":"` + baseHex + `","format":"hex"}`,
			wantStatus:  http.StatusOK,
			wantAddress: baseBech32,
			wantType:    "base",
			wantNetwork: "mainnet",
		},
		{
			name:        "base64 base address",
			body:        `{"address":"` + baseB64 + `","format":"base64"}`,
			wantStatus:  http.StatusOK,
			wantAddress: baseBech32,
			wantType:    "base",
			wantNetwork: "mainnet",
		},
		{
			name:        "hex stake address",
			body:        `{"address":"` + stakeHex + `","format":"hex"}`,
			wantStatus:  http.StatusOK,
			wantAddress: stakeBech,
			wantType:    "reward",
			wantNetwork: "mainnet",
		},
		{
			name:        "hex byron address",
			body:        `{"address":"` + byronHex + `","format":"hex"}`,
			wantStatus:  http.StatusOK,
			wantAddress: byronBase5,
			wantType:    "byron",
		},
		{
			name:       "invalid hex",
			body:       `{"address":"zz","format":"hex"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid base64",
			body:       `{"address":"!!!!","format":"base64"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "hex that is not an address",
			body:       `{"address":"00","format":"hex"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "bech32 text under hex format",
			body:       `{"address":"` + baseBech32 + `","format":"hex"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown format",
			body:       `{"address":"` + baseBech32 + `","format":"bytes"}`,
			wantStatus: http.StatusBadRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(
				http.MethodPost,
				"/api/address/parse",
				strings.NewReader(tc.body),
			)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			handleAddressParse(w, req)

			resp := w.Result()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, resp.StatusCode, string(body))
			if tc.wantStatus != http.StatusOK {
				return
			}
			var got AddressParseResponse
			require.NoError(t, json.Unmarshal(body, &got))
			assert.Equal(t, tc.wantAddress, got.Address)
			assert.Equal(t, tc.wantType, got.Type)
			assert.Equal(t, tc.wantNetwork, got.Network)
		})
	}
}

func TestNewHTTPServerBoundsEveryConnectionPhase(t *testing.T) {
	t.Parallel()

	srv := newHTTPServer(http.NotFoundHandler())

	assert.Positive(t, srv.ReadHeaderTimeout, "ReadHeaderTimeout")
	assert.Positive(t, srv.ReadTimeout, "ReadTimeout")
	assert.Positive(t, srv.WriteTimeout, "WriteTimeout")
	assert.Positive(t, srv.IdleTimeout, "IdleTimeout")
}
