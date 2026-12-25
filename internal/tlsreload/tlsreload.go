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

// Package tlsreload serves a TLS server certificate, its private key and an
// optional client CA bundle from files that may be replaced while the server
// runs, and holds the client-subject rule its users share.
package tlsreload

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
)

// Config names the files a Reloader serves and the TLS settings it serves
// them with.
type Config struct {
	CertFile string
	KeyFile  string
	// ClientCAFile is the PEM bundle that verifies client certificates. Empty
	// means Base decides client authentication alone.
	ClientCAFile string
	// Base carries every setting other than the certificate and client CAs:
	// MinVersion, CurvePreferences, ClientAuth, NextProtos. It is cloned, not
	// kept.
	Base *tls.Config
	// ReadKey reads KeyFile. Nil uses os.ReadFile. The returned bytes are
	// cleared after parsing.
	ReadKey func(string) ([]byte, error)
	// LoadClientCAs builds the pool from ClientCAFile. Nil uses
	// LoadCertPoolStrict.
	LoadClientCAs func(string) (*x509.CertPool, error)
	// OnKeypair runs after each reload that replaced the served keypair,
	// before any handshake can use it. Calls are serialized under the reload
	// lock, so it must not block: every handshake waits for it.
	OnKeypair func(Keypair)
	Logger    *slog.Logger
}

// Keypair is the served certificate and its private key.
type Keypair struct {
	Certificate tls.Certificate
	Leaf        *x509.Certificate
	Signer      crypto.Signer
	// SPKISHA256 is the hex SHA-256 of the leaf's DER SubjectPublicKeyInfo.
	SPKISHA256 string
}

// fileStamp identifies one version of a file on disk. A nil info stands for a
// file that could not be stat'ed.
type fileStamp struct{ info os.FileInfo }

// same reports whether a and b are the same version of a file. os.Stat
// follows symlinks, so swapping a Kubernetes Secret's ..data link changes the
// file identity even when size and mtime match. A rewrite in place is seen
// when its size or mtime differs, and a chmod by its mode, so a key refused
// for its permissions is retried once they are fixed.
func (a fileStamp) same(b fileStamp) bool {
	if a.info == nil || b.info == nil {
		return a.info == nil && b.info == nil
	}
	return os.SameFile(a.info, b.info) &&
		a.info.Size() == b.info.Size() &&
		a.info.Mode() == b.info.Mode() &&
		a.info.ModTime().Equal(b.info.ModTime())
}

func stamp(path string) fileStamp {
	if path == "" {
		return fileStamp{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{info: info}
}

// stamps are the versions of the files a snapshot last tried to load, which
// may be newer than the versions it serves when that load failed.
type stamps struct{ cert, key, ca fileStamp }

func (r *Reloader) stampAll() stamps {
	return stamps{
		cert: stamp(r.cfg.CertFile),
		key:  stamp(r.cfg.KeyFile),
		ca:   stamp(r.cfg.ClientCAFile),
	}
}

type snapshot struct {
	tried   stamps
	keypair Keypair
	cas     *x509.CertPool
	tls     *tls.Config
}

// Reloader serves the files in its Config. Each handshake stats them and, when
// one has changed, loads it before the handshake continues, so a rotated file
// is served from the next handshake on with no watcher goroutine. A load that
// fails (a missing file, a key that does not match its certificate, a CA
// bundle written halfway) is logged once per file version, and the last good
// keypair and CA pool keep being served.
type Reloader struct {
	cfg     Config
	logger  *slog.Logger
	mu      sync.Mutex // serializes reloads and OnKeypair
	current atomic.Pointer[snapshot]
}

// New loads every file once. Unlike a later reload, a failure here is
// returned, so a misconfiguration stops the server at startup.
func New(cfg Config) (*Reloader, error) {
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, errors.New("tlsreload: certificate and key files are required")
	}
	if cfg.Base == nil {
		cfg.Base = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	if cfg.ReadKey == nil {
		cfg.ReadKey = os.ReadFile
	}
	if cfg.LoadClientCAs == nil {
		cfg.LoadClientCAs = LoadCertPoolStrict
	}
	r := &Reloader{cfg: cfg, logger: cfg.Logger}
	if r.logger == nil {
		r.logger = slog.Default()
	}
	tried := r.stampAll()
	kp, err := r.loadKeypair()
	if err != nil {
		return nil, err
	}
	var cas *x509.CertPool
	if cfg.ClientCAFile != "" {
		if cas, err = cfg.LoadClientCAs(cfg.ClientCAFile); err != nil {
			return nil, fmt.Errorf("load client CA %q: %w", cfg.ClientCAFile, err)
		}
	}
	r.current.Store(r.newSnapshot(tried, kp, cas))
	return r, nil
}

func (r *Reloader) newSnapshot(
	tried stamps,
	kp Keypair,
	cas *x509.CertPool,
) *snapshot {
	cfg := r.cfg.Base.Clone()
	cfg.Certificates = []tls.Certificate{kp.Certificate}
	cfg.GetCertificate = nil
	cfg.GetConfigForClient = nil
	if r.cfg.ClientCAFile != "" {
		cfg.ClientCAs = cas
	}
	return &snapshot{tried: tried, keypair: kp, cas: cas, tls: cfg}
}

func (r *Reloader) loadKeypair() (Keypair, error) {
	certPEM, err := os.ReadFile(r.cfg.CertFile)
	if err != nil {
		return Keypair{}, fmt.Errorf("read certificate: %w", err)
	}
	keyPEM, err := r.cfg.ReadKey(r.cfg.KeyFile)
	if err != nil {
		return Keypair{}, fmt.Errorf("read private key: %w", err)
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return Keypair{}, fmt.Errorf("load certificate and key: %w", err)
	}
	// X509KeyPair fills Leaf and has checked that the key matches it.
	leaf := cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return Keypair{}, fmt.Errorf("parse certificate: %w", err)
		}
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return Keypair{}, errors.New("private key cannot sign")
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return Keypair{
		Certificate: cert,
		Leaf:        leaf,
		Signer:      signer,
		SPKISHA256:  hex.EncodeToString(sum[:]),
	}, nil
}

// refresh loads whatever changed since the current snapshot and returns the
// snapshot to serve.
func (r *Reloader) refresh() *snapshot {
	cur := r.current.Load()
	now := r.stampAll()
	if now.cert.same(cur.tried.cert) && now.key.same(cur.tried.key) &&
		now.ca.same(cur.tried.ca) {
		return cur
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Another handshake may have reloaded while this one waited; restat so
	// the stamps recorded are no older than the files read below.
	cur = r.current.Load()
	now = r.stampAll()
	keypairChanged := !now.cert.same(cur.tried.cert) ||
		!now.key.same(cur.tried.key)
	caChanged := !now.ca.same(cur.tried.ca)
	if !keypairChanged && !caChanged {
		return cur
	}
	kp, cas := cur.keypair, cur.cas
	replaced := false
	if keypairChanged {
		next, err := r.loadKeypair()
		if err != nil {
			r.logger.Error(
				"TLS certificate reload failed; serving the previous certificate",
				"cert_file", r.cfg.CertFile,
				"key_file", r.cfg.KeyFile,
				"error", err,
			)
		} else {
			kp, replaced = next, true
		}
	}
	if caChanged && r.cfg.ClientCAFile != "" {
		next, err := r.cfg.LoadClientCAs(r.cfg.ClientCAFile)
		if err != nil {
			r.logger.Error(
				"client CA reload failed; verifying with the previous bundle",
				"ca_file", r.cfg.ClientCAFile,
				"error", err,
			)
		} else {
			cas = next
			r.logger.Info("client CA bundle reloaded", "ca_file", r.cfg.ClientCAFile)
		}
	}
	snap := r.newSnapshot(now, kp, cas)
	if replaced {
		r.logger.Info(
			"TLS certificate reloaded",
			"cert_file", r.cfg.CertFile,
			"spki_sha256", kp.SPKISHA256,
		)
		// Before the store: no handshake serves the new key until its
		// consumer has it.
		if r.cfg.OnKeypair != nil {
			r.cfg.OnKeypair(kp)
		}
	}
	r.current.Store(snap)
	return snap
}

// Keypair returns the keypair the next handshake will serve, loading changed
// files first.
func (r *Reloader) Keypair() Keypair {
	return r.refresh().keypair
}

// TLSConfig returns a server configuration that serves the current files. It
// carries Base's settings and resolves the certificate and client CAs per
// handshake through GetConfigForClient.
func (r *Reloader) TLSConfig() *tls.Config {
	cfg := r.cfg.Base.Clone()
	cfg.Certificates = nil
	cfg.GetCertificate = nil
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return r.refresh().tls, nil
	}
	return cfg
}

// LoadCertPoolStrict reads a PEM bundle of CA certificates. Unlike
// x509.CertPool.AppendCertsFromPEM it refuses a block that is not a
// CERTIFICATE, a certificate that does not parse, a block that does not
// decode, such as one cut off before its end line, and a bundle that ends in
// part of a BEGIN line, so a malformed or half-written bundle is an error
// rather than a pool missing some of its CAs. Other text outside PEM blocks is
// ignored, except that a line after the last block may not start with "-".
func LoadCertPoolStrict(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCertPoolStrict(data)
}

// ParseCertPoolStrict is LoadCertPoolStrict on a bundle already read.
func ParseCertPoolStrict(data []byte) (*x509.CertPool, error) {
	return parseCertPool(data, false)
}

// LoadCertPoolSkipOther is LoadCertPoolStrict for a bundle that may also hold
// blocks x509.CertPool.AppendCertsFromPEM skips: those that are not a
// CERTIFICATE or that carry PEM headers. Such a block is skipped only once it
// has decoded whole; every other check of LoadCertPoolStrict still applies.
func LoadCertPoolSkipOther(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCertPool(data, true)
}

func parseCertPool(data []byte, skipOther bool) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n, certs := 0, 0
	tail := data
	for {
		block, rest := pem.Decode(tail)
		if block == nil {
			break
		}
		tail = rest
		n++
		if skipOther && (block.Type != "CERTIFICATE" || len(block.Headers) != 0) {
			continue
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block %d is %q, not CERTIFICATE", n, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PEM block %d: %w", n, err)
		}
		pool.AddCert(cert)
		certs++
	}
	// pem.Decode skips a block it cannot decode and moves on to the next
	// BEGIN line, so a malformed or truncated block shows only as a BEGIN
	// line that produced no block.
	if begins := pemBeginLines(data); begins != n {
		return nil, fmt.Errorf(
			"%d of %d PEM blocks are truncated or malformed",
			begins-n, begins,
		)
	}
	// A bundle read while the next block's BEGIN line is still being written
	// ends in "-", "---" or "-----BEGIN", which pemBeginLines does not count
	// as a header and pem.Decode leaves in the tail.
	if dashLine(tail) {
		return nil, errors.New("PEM bundle ends in an incomplete block")
	}
	if certs == 0 {
		return nil, errors.New("no certificates found")
	}
	return pool, nil
}

// dashLine reports whether any line of data starts with "-".
func dashLine(data []byte) bool {
	return bytes.HasPrefix(data, []byte("-")) ||
		bytes.Contains(data, []byte("\n-"))
}

// pemBeginLines counts PEM BEGIN headers where pem.Decode looks for them: at
// the start of data or of a line. A "-----BEGIN" inside a line, as in a
// comment, is not a header.
func pemBeginLines(data []byte) int {
	n := bytes.Count(data, []byte("\n-----BEGIN "))
	if bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		n++
	}
	return n
}

// CommonNameOnlySubject reports whether cert's subject is a single non-empty
// CommonName attribute and nothing else. A principal taken from the CommonName
// is then the whole of what the subject asserts, so a certificate issued for a
// longer subject (one adding O, OU, C, DC, serialNumber or any other attribute)
// cannot pass as the bare CommonName. Subject alternative names are not
// examined.
func CommonNameOnlySubject(cert *x509.Certificate) bool {
	if cert == nil || len(cert.Subject.Names) != 1 {
		return false
	}
	// Subject.Names holds every attribute, including a second CN that
	// Subject.CommonName would hide by keeping only the last.
	atv := cert.Subject.Names[0]
	v, ok := atv.Value.(string)
	return atv.Type.Equal(oidCommonName) && ok && v != "" &&
		v == cert.Subject.CommonName
}

var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}
