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

//go:build unix

package main

import (
	"crypto"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/internal/config"
)

// A Kubernetes Secret volume names each file through a symlink into ..data,
// itself a symlink swapped on rotation. The key file may not be a symlink, so
// it is named through ..data; the listener follows the swap.
func TestAttestedListenerFollowsSecretVolumeKeyThroughDataLink(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	dir := t.TempDir()
	publish := func(version string, server reloadCert) {
		t.Helper()
		vdir := filepath.Join(dir, version)
		if err := os.Mkdir(vdir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{
			"tls.crt": server.certPEM, "tls.key": server.keyPEM, "ca.crt": p.newCA.certPEM,
		} {
			if err := os.WriteFile(filepath.Join(vdir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		link := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(version, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(link, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	publish("..v1", p.serverA)
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	kc := config.KESAgentConfig{
		AttestedListenAddress: "127.0.0.1:0",
		AttestedTLSCertFile:   filepath.Join(dir, "tls.crt"),
		AttestedTLSKeyFile:    filepath.Join(dir, "tls.key"),
		AttestedClientCAFile:  filepath.Join(dir, "ca.crt"),
	}
	if ln, _, err := attestedListener(kc, slog.New(slog.DiscardHandler)); err == nil {
		_ = ln.Close()
		t.Fatal("key file named by a symlink was accepted")
	}
	kc.AttestedTLSKeyFile = filepath.Join(dir, "..data", "tls.key")
	ln, _, err := attestedListener(kc, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("attestedListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	served, err := attestedHandshake(t, ln, p, &p.newClient)
	if err != nil || served != p.serverA.spki() {
		t.Fatalf("before swap: served %s err %v", served, err)
	}
	publish("..v2", p.serverB)
	served, err = attestedHandshake(t, ln, p, &p.newClient)
	if err != nil || served != p.serverB.spki() {
		t.Fatalf("after swap: served %s err %v, want %s", served, err, p.serverB.spki())
	}
}

// A replaced key file is held to the startup permission checks: a key that
// group or other can read is not loaded, and the last good pair, and its
// attestation key, stay in service.
func TestAttestedListenerReloadRejectsPermissiveKey(t *testing.T) {
	t.Parallel()
	p := newReloadPKI(t)
	f := writeReloadFiles(t, p.serverA, p.newCA)
	logs := &syncLog{}
	ln, attestedTLS, err := attestedListener(config.KESAgentConfig{
		AttestedListenAddress: "127.0.0.1:0",
		AttestedTLSCertFile:   f.cert,
		AttestedTLSKeyFile:    f.key,
		AttestedClientCAFile:  f.ca,
	}, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	source := stagedKeyAttestationSource(nil, attestedTLS)
	f.rotate(t, p.serverB)
	if err := os.Chmod(f.key, 0o644); err != nil {
		t.Fatal(err)
	}
	served, err := attestedHandshake(t, ln, p, &p.newClient)
	if err != nil || served != p.serverA.spki() {
		t.Fatalf("served %s err %v, want the previous pair %s", served, err, p.serverA.spki())
	}
	if !strings.Contains(logs.String(), "TLS certificate reload failed") ||
		!strings.Contains(logs.String(), "insecure") {
		t.Fatalf("permission refusal not logged:\n%s", logs)
	}
	if !source().Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(p.serverA.key.Public()) {
		t.Fatal("attestation key moved to a key file that failed the permission check")
	}
	if err := os.Chmod(f.key, 0o600); err != nil {
		t.Fatal(err)
	}
	served, err = attestedHandshake(t, ln, p, &p.newClient)
	if err != nil || served != p.serverB.spki() {
		t.Fatalf("after chmod 0600: served %s err %v, want %s", served, err, p.serverB.spki())
	}
}
