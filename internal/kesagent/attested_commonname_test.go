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

package kesagent

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blinklabs-io/gouroboros/kes"
)

// subjectClient issues a client certificate with subject under p's CA.
func (p *controlPKI) subjectClient(subject pkix.Name) (tls.Certificate, spki) {
	p.t.Helper()
	leaf, _, cert := tlsTestCert(p.t, p.ca, p.caKey, &x509.Certificate{
		Subject:     subject,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return cert, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

// commonNamePool is a one-profile agent with an installed key whose sign and
// control lists name clients by CommonName.
func commonNamePool(t *testing.T, sign, control []string) *Agent {
	t.Helper()
	cold := newColdKey(t)
	pc := profileOn(t, networkA, "pool", cold)
	pc.SignClientCommonNames = sign
	pc.ControlClientCommonNames = control
	a := newMultiAgent(t, pc)
	install(t, a, "pool", cold, 3, 52, 5)
	return a
}

func wantRoleRefused(t *testing.T, what string, resp AttestationResponse) {
	t.Helper()
	if resp.Error != ErrRoleNotPermitted.Error() || resp.Role != "" ||
		len(resp.KESVKey) != 0 || len(resp.Attestation) != 0 {
		t.Fatalf("%s: want refusal, got %+v", what, resp)
	}
}

func TestRemoteCommonNameAuthorizesRoles(t *testing.T) {
	t.Parallel()
	pki := newControlPKI(t)
	producer, _ := pki.subjectClient(pkix.Name{CommonName: "producer-a"})
	// cert-manager renewing the client certificate rotates its key under the
	// same CA and CommonName; no pin changes.
	renewed, _ := pki.subjectClient(pkix.Name{CommonName: "producer-a"})
	ops, _ := pki.subjectClient(pkix.Name{CommonName: "ops"})
	a := commonNamePool(t, []string{"producer-a"}, []string{"ops"})
	rig := pki.serve(t, a)

	admit(t, rig.open(t, producer), RoleSign, "")
	admit(t, rig.open(t, renewed), RoleSign, "pool")
	admit(t, rig.open(t, ops), RoleControl, "")

	wantRoleRefused(t, "sign client asking for control",
		challenge(t, rig.open(t, producer), RoleControl, ""))
	wantRoleRefused(t, "control client asking to sign",
		challenge(t, rig.open(t, ops), RoleSign, ""))
	if n := rig.attester.calls.Load(); n != 3 {
		t.Fatalf("evidence produced %d times, want 3 (refused clients get none)", n)
	}
}

// A verified certificate with the listed CommonName is refused when its
// subject carries any attribute besides that one CommonName.
func TestRemoteCommonNameRequiresCommonNameOnlySubject(t *testing.T) {
	t.Parallel()
	pki := newControlPKI(t)
	cn := []int{2, 5, 4, 3}
	dc := []int{0, 9, 2342, 19200300, 100, 1, 25}
	a := commonNamePool(t, []string{"producer-a"}, []string{"producer-a"})
	rig := pki.serve(t, a)
	for name, subject := range map[string]pkix.Name{
		"organization":        {CommonName: "producer-a", Organization: []string{"other"}},
		"organizational unit": {CommonName: "producer-a", OrganizationalUnit: []string{"ops"}},
		"country":             {CommonName: "producer-a", Country: []string{"US"}},
		"serial number":       {CommonName: "producer-a", SerialNumber: "1"},
		"domain component": {CommonName: "producer-a", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: dc, Value: "example"},
		}},
		"two common names": {ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: cn, Value: "someone"}, {Type: cn, Value: "producer-a"},
		}},
	} {
		client, _ := pki.subjectClient(subject)
		for _, role := range []string{RoleSign, RoleControl} {
			wantRoleRefused(t, name+" "+role, challenge(t, rig.open(t, client), role, ""))
		}
	}
	if n := rig.attester.calls.Load(); n != 0 {
		t.Fatalf("evidence produced %d times for refused clients", n)
	}
}

// A certificate from another CA never reaches the protocol, whatever its
// CommonName.
func TestRemoteCommonNameRefusesOtherCA(t *testing.T) {
	t.Parallel()
	pki := newControlPKI(t)
	other := newControlPKI(t)
	rogue, _ := other.subjectClient(pkix.Name{CommonName: "producer-a"})
	a := commonNamePool(t, []string{"producer-a"}, nil)
	rig := pki.serve(t, a)
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second}, "tcp", rig.addr,
		&tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{rogue},
			InsecureSkipVerify: true, //nolint:gosec // test server uses a throwaway CA
		},
	)
	if err != nil {
		return // refused during the handshake
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var hello Hello
	if err := readFrame(conn, &hello); err == nil {
		t.Fatal("client of another CA received a hello")
	}
}

// peerIdentity trusts only a chain the TLS stack verified: a listener that
// takes any client certificate yields no identity even for a listed
// CommonName.
func TestPeerIdentityNeedsVerifiedChain(t *testing.T) {
	t.Parallel()
	pki := newControlPKI(t)
	client, fp := pki.subjectClient(pkix.Name{CommonName: "producer-a"})
	pool := x509.NewCertPool()
	pool.AddCert(pki.ca)
	for name, tc := range map[string]struct {
		auth tls.ClientAuthType
		want *verifiedPeer
	}{
		"verified":   {tls.RequireAndVerifyClientCert, &verifiedPeer{spki: fp, commonName: "producer-a"}},
		"unverified": {tls.RequireAnyClientCert, nil},
	} {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pool,
			ClientAuth:   tc.auth,
		})
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan *verifiedPeer, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				got <- nil
				return
			}
			defer c.Close()
			_ = c.(*tls.Conn).Handshake()
			got <- peerIdentity(c)
		}()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{client},
			InsecureSkipVerify: true, //nolint:gosec // test server uses a throwaway CA
		})
		if err != nil {
			t.Fatalf("%s: dial: %v", name, err)
		}
		peer := <-got
		_ = conn.Close()
		_ = ln.Close()
		if (peer == nil) != (tc.want == nil) || (peer != nil && *peer != *tc.want) {
			t.Fatalf("%s: peerIdentity = %+v, want %+v", name, peer, tc.want)
		}
	}
}

// SPKI pins and CommonNames on one role admit either; an SPKI pin still
// admits a certificate whose subject the CommonName rule would refuse.
func TestRemoteCommonNameCoexistsWithSPKIPins(t *testing.T) {
	t.Parallel()
	pki := newControlPKI(t)
	pinned, pinnedFP := pki.subjectClient(pkix.Name{
		CommonName: "legacy", Organization: []string{"pool operator"},
	})
	named, _ := pki.subjectClient(pkix.Name{CommonName: "producer-a"})
	stranger, _ := pki.subjectClient(pkix.Name{CommonName: "producer-b"})
	cold := newColdKey(t)
	pc := profileOn(t, networkA, "pool", cold)
	pc.SignClientSPKI = []spki{pinnedFP}
	pc.SignClientCommonNames = []string{"producer-a"}
	a := newMultiAgent(t, pc)
	install(t, a, "pool", cold, 3, 52, 5)
	rig := pki.serve(t, a)

	admit(t, rig.open(t, pinned), RoleSign, "")
	admit(t, rig.open(t, named), RoleSign, "")
	wantRoleRefused(t, "unlisted", challenge(t, rig.open(t, stranger), RoleSign, ""))
}

func TestServeAttestedServiceRefusesCommonNamesWithoutClientCertVerification(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]AttestedServiceConfig{
		"plaintext":     {Plaintext: true},
		"cert optional": {ClientCertOptional: true},
	} {
		for role, lists := range map[string][2][]string{
			"sign":    {{"producer-a"}, nil},
			"control": {nil, {"ops"}},
		} {
			t.Run(name+" "+role, func(t *testing.T) {
				t.Parallel()
				a := commonNamePool(t, lists[0], lists[1])
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				cfg := cfg // shared by this loop's parallel subtests
				cfg.Provider = NoEvidenceProvider
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				err = a.ServeAttestedService(ctx, ln, cfg)
				if !errors.Is(err, ErrClientAuthorizationNeedsClientCert) {
					t.Fatalf("err = %v, want ErrClientAuthorizationNeedsClientCert", err)
				}
			})
		}
	}
}

// An identity source is asked for its key at each attestation, so a rotated
// key attests the next staged key with no call to the agent.
func TestGenStagedKeyAttestationFollowsIdentitySource(t *testing.T) {
	t.Parallel()
	cold := newColdKey(t)
	_, first, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[ed25519.PrivateKey]
	current.Store(&first)
	a := testAgent(t, ModeServeKey, cold, kes.CardanoKesDepth, atPeriod(5))
	a.SetStagedKeyIdentitySource(func() crypto.Signer { return *current.Load() })
	conn := startControl(t, a)

	spkiOf := func(k ed25519.PrivateKey) spki {
		der, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(der)
	}
	for _, key := range []ed25519.PrivateKey{first, second} {
		current.Store(&key)
		reply := request(t, conn, Command{Command: CmdGenStagedKey})
		assertAttests(t, reply, cold, DefaultProfileName)
		if got := reply.StagedKeyAttestation.SPKISHA256(); got != spkiOf(key) {
			t.Fatalf("attested by %x, want %x", got, spkiOf(key))
		}
	}

	a.SetStagedKeyIdentitySource(func() crypto.Signer { return nil })
	if reply := request(t, conn, Command{Command: CmdGenStagedKey}); !reply.Ok ||
		reply.StagedKeyAttestation != nil {
		t.Fatalf("source returning nil: %+v", reply)
	}
}
