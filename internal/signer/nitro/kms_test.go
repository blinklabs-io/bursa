// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package nitro

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"
)

type fakeKMSAPI struct {
	generateInput *kms.GenerateDataKeyInput
	decryptInput  *kms.DecryptInput
	plaintext     []byte
}

func (f *fakeKMSAPI) GenerateDataKey(
	_ context.Context,
	input *kms.GenerateDataKeyInput,
	_ ...func(*kms.Options),
) (*kms.GenerateDataKeyOutput, error) {
	f.generateInput = input
	return &kms.GenerateDataKeyOutput{
		CiphertextBlob: []byte(
			"wrapped",
		), CiphertextForRecipient: []byte("recipient"),
		Plaintext: f.plaintext,
	}, nil
}

func (f *fakeKMSAPI) Decrypt(
	_ context.Context,
	input *kms.DecryptInput,
	_ ...func(*kms.Options),
) (*kms.DecryptOutput, error) {
	f.decryptInput = input
	return &kms.DecryptOutput{
		CiphertextForRecipient: []byte("recipient"),
		Plaintext:              f.plaintext,
	}, nil
}

func TestAWSKMSAlwaysUsesRecipientAttestation(t *testing.T) {
	api := &fakeKMSAPI{}
	provider := &awsKMS{client: api}
	document := []byte("attestation")
	_, _, err := provider.GenerateDataKey(
		context.Background(),
		testKMSKey,
		document,
	)
	require.NoError(t, err)
	require.Equal(t, document, api.generateInput.Recipient.AttestationDocument)
	require.Equal(
		t,
		types.KeyEncryptionMechanismRsaesOaepSha256,
		api.generateInput.Recipient.KeyEncryptionAlgorithm,
	)
	_, err = provider.Decrypt(
		context.Background(),
		testKMSKey,
		[]byte("wrapped"),
		document,
	)
	require.NoError(t, err)
	require.Equal(t, document, api.decryptInput.Recipient.AttestationDocument)
}

func TestAWSKMSRejectsPlaintextResponses(t *testing.T) {
	api := &fakeKMSAPI{plaintext: []byte("host-visible")}
	provider := &awsKMS{client: api}
	_, _, err := provider.GenerateDataKey(
		context.Background(),
		testKMSKey,
		[]byte("attestation"),
	)
	require.ErrorContains(t, err, "plaintext")
	require.Equal(t, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, api.plaintext)
}

func TestKMSEndpointIsFixed(t *testing.T) {
	endpoint, err := KMSEndpoint("us-east-1")
	require.NoError(t, err)
	require.Equal(t, "kms.us-east-1.amazonaws.com:443", endpoint)
	for _, region := range []string{"", "https://attacker.example", "us-east-1.attacker", "cn-north-1"} {
		_, err := KMSEndpoint(region)
		require.Error(t, err)
	}
}

func TestKMSProxyHTTPClientIgnoresEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	client := NewKMSProxyHTTPClient(DefaultKMSProxyPort)
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	if transport.Proxy == nil {
		return
	}
	request, err := http.NewRequest(
		http.MethodPost,
		"https://kms.us-east-1.amazonaws.com/",
		nil,
	)
	require.NoError(t, err)
	proxy, err := transport.Proxy(request)
	require.NoError(t, err)
	require.Nil(t, proxy)
}

// getThroughKMSClientTransport sends one request through a clone of the
// production KMS transport, with only the vsock dialer replaced by a TCP dial to
// a local TLS 1.3 server that offers serverCurves. It also returns the key
// exchange groups the client offered in its ClientHello.
func getThroughKMSClientTransport(
	t *testing.T,
	serverCurves []tls.CurveID,
) (*http.Response, []tls.CurveID, error) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) {},
	))
	srv.EnableHTTP2 = true
	offered := make(chan []tls.CurveID, 1)
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: serverCurves,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case offered <- slices.Clone(hello.SupportedCurves):
			default:
			}
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client := NewKMSProxyHTTPClient(DefaultKMSProxyPort)
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.TLSClientConfig)
	transport = transport.Clone()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	transport.TLSClientConfig.RootCAs = pool
	addr := srv.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", addr)
	}
	client.Transport = transport

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"https://example.com/",
		nil,
	)
	require.NoError(t, err)
	response, err := client.Do(request)
	var clientCurves []tls.CurveID
	select {
	case clientCurves = <-offered:
	default:
	}
	if err != nil {
		return nil, clientCurves, err
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response, clientCurves, nil
}

func TestKMSProxyHTTPClientRequiresHybridPQTLS(t *testing.T) {
	t.Parallel()
	response, offered, err := getThroughKMSClientTransport(
		t,
		[]tls.CurveID{tls.X25519MLKEM768},
	)
	require.NoError(t, err)
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768}, offered)
	require.NotNil(t, response.TLS)
	require.Equal(t, uint16(tls.VersionTLS13), response.TLS.Version)
	require.Equal(t, tls.X25519MLKEM768, response.TLS.CurveID)
	require.Equal(t, 2, response.ProtoMajor)
}

func TestKMSProxyHTTPClientRejectsClassicalOnlyTLS(t *testing.T) {
	t.Parallel()
	_, offered, err := getThroughKMSClientTransport(
		t,
		[]tls.CurveID{tls.X25519},
	)
	// The client offered only the hybrid group, so the X25519-only server
	// had no common key exchange and refused the handshake.
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768}, offered)
	// Over TCP, a received alert surfaces as a "remote error" net.OpError
	// wrapping the alert; tls.AlertError is only returned on QUIC.
	var opErr *net.OpError
	require.ErrorAs(t, err, &opErr)
	if opErr == nil {
		t.Fatal("expected a non-nil *net.OpError")
	}
	require.Equal(t, "remote error", opErr.Op)
	require.EqualError(t, opErr.Err, tls.AlertError(alertHandshakeFailure).Error())
}

// alertHandshakeFailure is the TLS handshake_failure alert (RFC 8446, 6.2).
const alertHandshakeFailure = 40
