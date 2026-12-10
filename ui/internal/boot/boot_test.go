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
package boot

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBootValidatesConfig covers the cheap, no-node validation paths so a
// misconfiguration is reported synchronously by Boot (before any node is
// launched) rather than failing later.
func TestBootValidatesConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantSub string
	}{
		{
			name:    "missing network",
			cfg:     Config{DataDir: t.TempDir()},
			wantSub: "network is required",
		},
		{
			name:    "missing data dir",
			cfg:     Config{Network: "preview"},
			wantSub: "data dir is required",
		},
		{
			name:    "invalid network",
			cfg:     Config{Network: "bogus", DataDir: t.TempDir()},
			wantSub: "invalid network",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			app, err := Boot(context.Background(), tc.cfg)
			if app != nil {
				_ = app.Stop()
				t.Fatalf("expected nil App on error, got %v", app)
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf(
					"error %q does not contain %q",
					err.Error(),
					tc.wantSub,
				)
			}
		})
	}
}

// TestBootReturnsContextErrorWhenAlreadyCanceled covers the node-lifecycle
// leak fix for ui/mobile's cleanupLateStart (PR #561 review): a start
// superseded (or timed out) before Boot is even invoked must abort promptly
// with a context error and must never spin up — or hand back — a live App.
// This is what makes cleanupLateStart's unconditional wait for Boot's result
// safe: Boot is bounded and ctx-aware, so the wait cannot leak the watcher
// goroutine and cannot leave a node/socket running behind a caller that has
// already moved on.
func TestBootReturnsContextErrorWhenAlreadyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	app, err := Boot(ctx, Config{
		Network: "preview",
		DataDir: t.TempDir(),
		Addr:    "127.0.0.1:0",
	})
	elapsed := time.Since(start)

	if app != nil {
		_ = app.Stop()
		t.Fatalf("expected nil App when ctx is already canceled, got %v", app)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf(
			"Boot with an already-canceled ctx = %v, want context.Canceled",
			err,
		)
	}
	// The guard must fire before any node/network work, so this must return
	// almost instantly — a regression back to "ignore ctx" would still return
	// (fast, since nothing in Boot's synchronous path blocks) but with a live
	// App instead of this error, which the case above already catches; the
	// bound here guards against a future step becoming a genuine, unbounded
	// wait that ignores ctx.
	if elapsed > 2*time.Second {
		t.Fatalf(
			"Boot with an already-canceled ctx took %s; want a prompt abort",
			elapsed,
		)
	}
}

func TestPrepareNodeDataDir(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.DiscardHandler)

	t.Run("default stays under the wallet tree", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		got, err := prepareNodeDataDir(dataDir, "", logger)
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(dataDir, "db"); got != want {
			t.Fatalf("node dir = %q, want %q", got, want)
		}
	})

	t.Run(
		"separate directory is created outside the wallet tree",
		func(t *testing.T) {
			t.Parallel()
			dataDir, nodeDir := t.TempDir(), filepath.Join(t.TempDir(), "node")
			got, err := prepareNodeDataDir(dataDir, nodeDir, logger)
			if err != nil {
				t.Fatal(err)
			}
			if got != nodeDir {
				t.Fatalf("node dir = %q, want %q", got, nodeDir)
			}
			if fi, err := os.Stat(nodeDir); err != nil || !fi.IsDir() {
				t.Fatalf("node dir not created: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dataDir, "db")); err == nil {
				t.Fatal("wallet tree must not gain a db directory")
			}
		},
	)

	t.Run("existing database moves once", func(t *testing.T) {
		t.Parallel()
		dataDir, nodeDir := t.TempDir(), filepath.Join(t.TempDir(), "node")
		legacy := filepath.Join(dataDir, "db")
		if err := os.MkdirAll(legacy, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(legacy, "metadata.sqlite"), []byte("chain"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := prepareNodeDataDir(dataDir, nodeDir, logger); err != nil {
			t.Fatal(err)
		}
		moved, err := os.ReadFile(filepath.Join(nodeDir, "metadata.sqlite"))
		if err != nil || string(moved) != "chain" {
			t.Fatalf("database not moved: %q, %v", moved, err)
		}
		if _, err := os.Stat(legacy); err == nil {
			t.Fatal("legacy database directory still present")
		}
	})

	t.Run("populated node directory is not overwritten", func(t *testing.T) {
		t.Parallel()
		dataDir, nodeDir := t.TempDir(), t.TempDir()
		legacy := filepath.Join(dataDir, "db")
		if err := os.MkdirAll(legacy, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := prepareNodeDataDir(dataDir, nodeDir, logger); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(legacy); err != nil {
			t.Fatalf(
				"legacy directory removed although node dir existed: %v",
				err,
			)
		}
	})

	// Creating the node directory closes the one-time move for good, so a
	// legacy location that cannot be inspected must stop the boot rather than
	// strand a database there and resync.
	t.Run(
		"uninspectable legacy location fails without creating the node directory",
		func(t *testing.T) {
			t.Parallel()
			dataDir := filepath.Join(t.TempDir(), "wallet")
			if err := os.WriteFile(dataDir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			nodeDir := filepath.Join(t.TempDir(), "node")
			if _, err := prepareNodeDataDir(dataDir, nodeDir, logger); err == nil {
				t.Fatal(
					"want an error when the legacy database location cannot be inspected",
				)
			}
			if _, err := os.Stat(nodeDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf(
					"node dir created although the move could not be decided: %v",
					err,
				)
			}
		},
	)
}

func TestRemoteSubmissionTLSRequiresTLS13(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.NotFoundHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	tlsListener := tls.NewListener(ln, remoteSubmissionTLSConfig(certificate, false))
	go func() { _ = srv.Serve(tlsListener) }()
	t.Cleanup(func() { _ = srv.Close() })

	handshake := func(cfg *tls.Config) (tls.ConnectionState, error) {
		cfg.RootCAs = roots
		cfg.ServerName = "example.com"
		conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	_, err = handshake(&tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	if err == nil ||
		!strings.Contains(err.Error(), "protocol version not supported") {
		t.Fatalf("TLS 1.2 client: got %v, want protocol version alert", err)
	}

	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
		want   tls.CurveID
	}{
		{"default client uses hybrid", nil, tls.X25519MLKEM768},
		{"classical client still connects", []tls.CurveID{tls.X25519}, tls.X25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := handshake(&tls.Config{CurvePreferences: tc.curves})
			if err != nil {
				t.Fatal(err)
			}
			if state.Version != tls.VersionTLS13 || state.CurveID != tc.want {
				t.Fatalf(
					"negotiated %s with %s, want TLS 1.3 with %s",
					tls.VersionName(state.Version), state.CurveID, tc.want,
				)
			}
		})
	}
}

func TestRemoteSubmissionRequireHybridTLSRefusesClassicalOnlyClient(t *testing.T) {
	t.Parallel()

	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.NotFoundHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	tlsListener := tls.NewListener(
		ln,
		remoteSubmissionTLSConfig(fixture.TLS.Certificates[0], true),
	)
	go func() { _ = srv.Serve(tlsListener) }()
	t.Cleanup(func() { _ = srv.Close() })

	dial := func(curves []tls.CurveID) (tls.ConnectionState, error) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			RootCAs:          roots,
			ServerName:       "example.com",
			CurvePreferences: curves,
		})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	state, err := dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("hybrid client negotiated %s", state.CurveID)
	}
	_, err = dial([]tls.CurveID{tls.X25519})
	if err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("classical-only client: got %v, want handshake failure", err)
	}
}
