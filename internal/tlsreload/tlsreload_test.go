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

package tlsreload

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type issued struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	keyPEM  []byte
	tls     tls.Certificate
}

func (c issued) spki() string {
	sum := sha256.Sum256(c.cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

var serial = struct {
	sync.Mutex
	n int64
}{}

func nextSerial() *big.Int {
	serial.Lock()
	defer serial.Unlock()
	serial.n++
	return big.NewInt(serial.n)
}

// issue signs tmpl with parent, or self-signs it when parent is nil.
func issue(t *testing.T, parent *issued, tmpl *x509.Certificate) issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = nextSerial()
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return issued{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		tls:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}
}

func newCA(t *testing.T, name string) issued {
	t.Helper()
	return issue(t, nil, &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	})
}

func newServer(t *testing.T, ca issued) issued {
	t.Helper()
	return issue(t, &ca, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "server"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

func newClient(t *testing.T, ca issued, subject pkix.Name) issued {
	t.Helper()
	return issue(t, &ca, &x509.Certificate{
		Subject:     subject,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
}

// replace writes data to a new file and renames it over path, the way
// cert-manager's CSI driver and most rotation tools publish a file.
func replace(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		t.Fatal(err)
	}
}

func bundle(certs ...issued) []byte {
	out := []byte{}
	for _, c := range certs {
		out = append(out, c.certPEM...)
	}
	return out
}

// lockedBuffer collects log output written from handshake goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type rig struct {
	dir       string
	cert, key string
	ca        string
	reloader  *Reloader
	logs      *lockedBuffer
	ln        net.Listener
	serverCA  issued
	onKeypair chan Keypair
}

// newRig serves server with a reloader; with clientCAs it requires and
// verifies client certificates against them.
func newRig(t *testing.T, serverCA, server issued, clientCAs []byte) *rig {
	t.Helper()
	r := &rig{
		dir:       t.TempDir(),
		logs:      &lockedBuffer{},
		serverCA:  serverCA,
		onKeypair: make(chan Keypair, 8),
	}
	r.cert = filepath.Join(r.dir, "tls.crt")
	r.key = filepath.Join(r.dir, "tls.key")
	replace(t, r.cert, server.certPEM)
	replace(t, r.key, server.keyPEM)
	base := &tls.Config{MinVersion: tls.VersionTLS13}
	cfg := Config{
		CertFile: r.cert,
		KeyFile:  r.key,
		Base:     base,
		Logger:   slog.New(slog.NewTextHandler(r.logs, nil)),
		OnKeypair: func(kp Keypair) {
			// Never block: OnKeypair runs under the reload lock.
			select {
			case r.onKeypair <- kp:
			default:
			}
		},
	}
	if clientCAs != nil {
		r.ca = filepath.Join(r.dir, "ca.crt")
		replace(t, r.ca, clientCAs)
		cfg.ClientCAFile = r.ca
		base.ClientAuth = tls.RequireAndVerifyClientCert
	}
	reloader, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.reloader = reloader
	ln, err := tls.Listen("tcp", "127.0.0.1:0", reloader.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r.ln = ln
	return r
}

type result struct {
	serverErr error
	clientErr error
	served    *x509.Certificate
	resumed   bool
	peer      tls.ConnectionState
}

// handshake runs one connection to completion on both sides. The server
// writes a byte after its handshake so the client reads any session ticket.
func (r *rig) handshake(t *testing.T, client *issued, cache tls.ClientSessionCache) result {
	t.Helper()
	server := make(chan result, 1)
	go func() {
		c, err := r.ln.Accept()
		if err != nil {
			server <- result{serverErr: err}
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			server <- result{serverErr: err}
			return
		}
		_, _ = tc.Write([]byte{1})
		server <- result{peer: tc.ConnectionState()}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(r.serverCA.cert)
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		RootCAs:            roots,
		ServerName:         "127.0.0.1",
		ClientSessionCache: cache,
	}
	if client != nil {
		cfg.Certificates = []tls.Certificate{client.tls}
	}
	var out result
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.ln.Addr().String(), cfg,
	)
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		state := conn.ConnectionState()
		out.served = state.PeerCertificates[0]
		out.resumed = state.DidResume
		// In TLS 1.3 a refused client certificate surfaces on the first read.
		_, out.clientErr = conn.Read(make([]byte, 1))
		_ = conn.Close()
	} else {
		out.clientErr = err
	}
	srv := <-server
	out.serverErr, out.peer = srv.serverErr, srv.peer
	return out
}

func (r *rig) wantServed(t *testing.T, client *issued, want issued) {
	t.Helper()
	res := r.handshake(t, client, nil)
	if res.serverErr != nil || res.clientErr != nil {
		t.Fatalf("handshake: server %v, client %v", res.serverErr, res.clientErr)
	}
	if !res.served.Equal(want.cert) {
		t.Fatalf("served %q (serial %s), want serial %s",
			res.served.Subject.CommonName, res.served.SerialNumber, want.cert.SerialNumber)
	}
}

func (r *rig) wantRefused(t *testing.T, client *issued) {
	t.Helper()
	res := r.handshake(t, client, nil)
	if res.serverErr == nil {
		t.Fatal("server accepted the client")
	}
}

func TestReloaderServesRotatedKeypair(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "server ca")
	a, b := newServer(t, ca), newServer(t, ca)
	r := newRig(t, ca, a, nil)
	r.wantServed(t, nil, a)

	replace(t, r.key, b.keyPEM)
	replace(t, r.cert, b.certPEM)
	// Keypair sees the rotation without a handshake.
	if got := r.reloader.Keypair(); got.SPKISHA256 != b.spki() ||
		!got.Leaf.Equal(b.cert) {
		t.Fatalf("Keypair = %s, want %s", got.SPKISHA256, b.spki())
	}
	select {
	case kp := <-r.onKeypair:
		if kp.SPKISHA256 != b.spki() {
			t.Fatalf("OnKeypair got %s, want %s", kp.SPKISHA256, b.spki())
		}
	default:
		t.Fatal("OnKeypair was not called for the rotation")
	}
	r.wantServed(t, nil, b)
	if len(r.onKeypair) != 0 {
		t.Fatal("OnKeypair called again without a change")
	}
}

// A certificate published before its key, a file that does not parse, and a
// missing file each leave the last good pair in service and log one error per
// file version, however many handshakes see it.
func TestReloaderKeepsLastGoodKeypair(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "server ca")
	a, b := newServer(t, ca), newServer(t, ca)
	r := newRig(t, ca, a, nil)

	replace(t, r.cert, b.certPEM) // key still a's
	r.wantServed(t, nil, a)
	r.wantServed(t, nil, a)
	if n := strings.Count(r.logs.String(), "TLS certificate reload failed"); n != 1 {
		t.Fatalf("logged %d reload failures for one mismatched pair, want 1:\n%s", n, r.logs)
	}
	replace(t, r.key, b.keyPEM)
	r.wantServed(t, nil, b)

	replace(t, r.cert, []byte("not a certificate"))
	r.wantServed(t, nil, b)
	if err := os.Remove(r.key); err != nil {
		t.Fatal(err)
	}
	r.wantServed(t, nil, b)
	if n := strings.Count(r.logs.String(), "TLS certificate reload failed"); n != 3 {
		t.Fatalf("logged %d reload failures, want 3:\n%s", n, r.logs)
	}
	if got := r.reloader.Keypair(); got.SPKISHA256 != b.spki() {
		t.Fatalf("Keypair = %s after failed loads, want %s", got.SPKISHA256, b.spki())
	}

	c := newServer(t, ca)
	replace(t, r.key, c.keyPEM)
	replace(t, r.cert, c.certPEM)
	r.wantServed(t, nil, c)
}

// A client CA bundle rotated from [old, new] to [new] admits clients of both
// CAs during the overlap and only the new CA's afterwards, including a client
// that tries to resume a session it opened under the old CA.
func TestReloaderRotatesClientCABundle(t *testing.T) {
	t.Parallel()
	serverCA := newCA(t, "server ca")
	server := newServer(t, serverCA)
	oldCA, newCAc := newCA(t, "old client ca"), newCA(t, "new client ca")
	oldClient := newClient(t, oldCA, pkix.Name{CommonName: "producer"})
	newClientc := newClient(t, newCAc, pkix.Name{CommonName: "producer"})
	r := newRig(t, serverCA, server, bundle(oldCA, newCAc))

	r.wantServed(t, &oldClient, server)
	r.wantServed(t, &newClientc, server)
	r.wantRefused(t, nil)

	cache := tls.NewLRUClientSessionCache(4)
	first := r.handshake(t, &oldClient, cache)
	if first.serverErr != nil || first.clientErr != nil {
		t.Fatalf("first: server %v, client %v", first.serverErr, first.clientErr)
	}
	// The resumption mechanism works while the CA is still trusted, so the
	// refusal below is the rotation's doing.
	again := r.handshake(t, &oldClient, cache)
	if again.serverErr != nil || !again.resumed {
		t.Fatalf("resumption before rotation: resumed=%v err=%v", again.resumed, again.serverErr)
	}

	replace(t, r.ca, bundle(newCAc))
	r.wantRefused(t, &oldClient)
	if res := r.handshake(t, &oldClient, cache); res.serverErr == nil {
		t.Fatalf("old-CA client admitted after rotation (resumed=%v)", res.resumed)
	}
	r.wantServed(t, &newClientc, server)
	if !strings.Contains(r.logs.String(), "client CA bundle reloaded") {
		t.Fatalf("rotation not logged:\n%s", r.logs)
	}
}

// A CA bundle cut off mid-write keeps the previous bundle in service.
func TestReloaderKeepsLastGoodClientCAs(t *testing.T) {
	t.Parallel()
	serverCA := newCA(t, "server ca")
	server := newServer(t, serverCA)
	oldCA, newCAc := newCA(t, "old client ca"), newCA(t, "new client ca")
	oldClient := newClient(t, oldCA, pkix.Name{CommonName: "producer"})
	r := newRig(t, serverCA, server, bundle(oldCA))

	full := bundle(newCAc, oldCA)
	replace(t, r.ca, full[:len(newCAc.certPEM)+40])
	r.wantServed(t, &oldClient, server)
	if !strings.Contains(r.logs.String(), "client CA reload failed") {
		t.Fatalf("truncated bundle not logged:\n%s", r.logs)
	}
	// The keypair is reloaded independently of a broken CA bundle.
	other := newServer(t, serverCA)
	replace(t, r.key, other.keyPEM)
	replace(t, r.cert, other.certPEM)
	r.wantServed(t, &oldClient, other)
}

// Kubernetes publishes a Secret volume as name -> ..data/name with ..data a
// symlink to a timestamped directory, and rotates by swapping ..data. The new
// files can have the old ones' size and mtime; the swap is still seen.
func TestReloaderFollowsSecretVolumeSwap(t *testing.T) {
	t.Parallel()
	serverCA := newCA(t, "server ca")
	a, b := newServer(t, serverCA), newServer(t, serverCA)
	clientCA := newCA(t, "client ca")
	client := newClient(t, clientCA, pkix.Name{CommonName: "producer"})
	dir := t.TempDir()
	publish := func(version string, server issued) {
		vdir := filepath.Join(dir, version)
		if err := os.Mkdir(vdir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{
			"tls.crt": server.certPEM, "tls.key": server.keyPEM, "ca.crt": clientCA.certPEM,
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
	publish("..v1", a)
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	base := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert}
	reloader, err := New(Config{
		CertFile:     filepath.Join(dir, "tls.crt"),
		KeyFile:      filepath.Join(dir, "tls.key"),
		ClientCAFile: filepath.Join(dir, "ca.crt"),
		Base:         base,
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", reloader.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &rig{ln: ln, serverCA: serverCA}
	r.wantServed(t, &client, a)
	publish("..v2", b)
	r.wantServed(t, &client, b)
}

// Concurrent handshakes and Keypair calls during rotations always see a
// certificate and key that belong together.
func TestReloaderConcurrentRotation(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "server ca")
	pairs := []issued{newServer(t, ca), newServer(t, ca), newServer(t, ca)}
	r := newRig(t, ca, pairs[0], nil)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				kp := r.reloader.Keypair()
				if !kp.Leaf.PublicKey.(*ecdsa.PublicKey).Equal(kp.Signer.Public()) {
					errs <- "Keypair returned a key that does not match its certificate"
					return
				}
				runtime.Gosched()
			}
		})
	}
	for i := 1; i < 12; i++ {
		p := pairs[i%len(pairs)]
		replace(t, r.key, p.keyPEM)
		replace(t, r.cert, p.certPEM)
		r.wantServed(t, nil, p)
	}
	close(stop)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

func TestNewRefusesBadFiles(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "server ca")
	a, b := newServer(t, ca), newServer(t, ca)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	certA, keyA, keyB := write("a.crt", a.certPEM), write("a.key", a.keyPEM), write("b.key", b.keyPEM)
	junkCA := write("junk.pem", []byte("no pem here"))
	for name, cfg := range map[string]Config{
		"mismatched key": {CertFile: certA, KeyFile: keyB},
		"missing cert":   {CertFile: filepath.Join(dir, "none"), KeyFile: keyA},
		"no cert file":   {KeyFile: keyA},
		"bad client CA":  {CertFile: certA, KeyFile: keyA, ClientCAFile: junkCA},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
}

func TestParseCertPoolStrict(t *testing.T) {
	t.Parallel()
	a, b := newCA(t, "a"), newCA(t, "b")
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	ok := map[string][]byte{
		"one":           a.certPEM,
		"overlap":       bundle(a, b),
		"with comments": append(append([]byte("# a\n"), a.certPEM...), []byte("# b\n"+string(b.certPEM))...),
		// A BEGIN marker inside a line is prose, not a PEM header.
		"begin marker in comment": append(append(append([]byte{}, a.certPEM...),
			[]byte("# replace the -----BEGIN CERTIFICATE----- block below\n")...),
			b.certPEM...),
		"crlf line endings": bytes.ReplaceAll(bundle(a, b), []byte("\n"), []byte("\r\n")),
	}
	for name, data := range ok {
		if _, err := ParseCertPoolStrict(data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string][]byte{
		"empty":             nil,
		"no blocks":         []byte("hello"),
		"private key block": append(append([]byte{}, a.certPEM...), keyBlock...),
		"unparseable cert":  append(append([]byte{}, a.certPEM...), badCert...),
		"truncated":         bundle(a, b)[:len(a.certPEM)+30],
		"trailing header only": append(append([]byte{}, bundle(a, b)...),
			[]byte("-----BEGIN CERTIFICATE-----\n")...),
		// pem.Decode skips this block and decodes the next one.
		"malformed middle block": append(append(append([]byte{}, a.certPEM...),
			[]byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")...),
			b.certPEM...),
	}
	// A bundle read while the next BEGIN line is being written: none of these
	// tails is a header pemBeginLines counts.
	for _, frag := range []string{"-", "---", "-----BEG", "-----BEGIN"} {
		bad["partial begin "+frag] = append(append([]byte{}, a.certPEM...), frag...)
		bad["partial begin crlf "+frag] = append(
			bytes.ReplaceAll(a.certPEM, []byte("\n"), []byte("\r\n")), frag...)
	}
	for name, data := range bad {
		if _, err := ParseCertPoolStrict(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Overlap verifies a leaf of either CA.
	pool, err := ParseCertPoolStrict(bundle(a, b))
	if err != nil {
		t.Fatal(err)
	}
	for _, ca := range []issued{a, b} {
		leaf := newClient(t, ca, pkix.Name{CommonName: "c"})
		if _, err := leaf.cert.Verify(x509.VerifyOptions{
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Errorf("leaf of %s: %v", ca.cert.Subject.CommonName, err)
		}
	}
}

// LoadCertPoolSkipOther skips the blocks AppendCertsFromPEM skips, but only
// once they decode whole, and still refuses every incomplete or unparsable
// certificate.
func TestLoadCertPoolSkipOther(t *testing.T) {
	t.Parallel()
	a, b := newCA(t, "a"), newCA(t, "b")
	crl := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{1, 2, 3}})
	withHeaders := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte{1, 2, 3},
	})
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	ok := map[string][]byte{
		"overlap":                 bundle(a, b),
		"crl block":               cat(a.certPEM, crl, b.certPEM),
		"key block":               cat(key, a.certPEM, b.certPEM),
		"certificate with header": cat(a.certPEM, withHeaders, b.certPEM),
	}
	bad := map[string][]byte{
		"empty":            nil,
		"only other block": crl,
		"unparseable cert": cat(a.certPEM, badCert),
		"truncated cert":   bundle(a, b)[:len(a.certPEM)+30],
		"truncated crl":    cat(a.certPEM, crl[:len(crl)-8], b.certPEM),
		"partial begin":    cat(a.certPEM, []byte("-----BEG")),
	}
	dir := t.TempDir()
	load := func(name string, data []byte) (*x509.CertPool, error) {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".pem")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadCertPoolSkipOther(path)
	}
	for name, data := range ok {
		pool, err := load(name, data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, ca := range []issued{a, b} {
			leaf := newClient(t, ca, pkix.Name{CommonName: "c"})
			if _, err := leaf.cert.Verify(x509.VerifyOptions{
				Roots:     pool,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}); err != nil {
				t.Errorf("%s: leaf of %s: %v", name, ca.cert.Subject.CommonName, err)
			}
		}
	}
	for name, data := range bad {
		if _, err := load(name, data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadCertPoolSkipOther(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("missing file: accepted")
	}
}

func TestCommonNameOnlySubject(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "ca")
	cn := asn1.ObjectIdentifier{2, 5, 4, 3}
	dc := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	private := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	cases := map[string]struct {
		subject pkix.Name
		want    bool
	}{
		"cn":                  {pkix.Name{CommonName: "producer"}, true},
		"cn and c":            {pkix.Name{CommonName: "producer", Country: []string{"US"}}, false},
		"cn and o":            {pkix.Name{CommonName: "producer", Organization: []string{"x"}}, false},
		"cn and ou":           {pkix.Name{CommonName: "producer", OrganizationalUnit: []string{"x"}}, false},
		"cn and dc":           {pkix.Name{CommonName: "producer", ExtraNames: []pkix.AttributeTypeAndValue{{Type: dc, Value: "example"}}}, false},
		"cn and serialNumber": {pkix.Name{CommonName: "producer", SerialNumber: "1"}, false},
		"cn and private oid":  {pkix.Name{CommonName: "producer", ExtraNames: []pkix.AttributeTypeAndValue{{Type: private, Value: "x"}}}, false},
		"no cn":               {pkix.Name{Country: []string{"US"}}, false},
		"empty cn":            {pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: cn, Value: ""}}}, false},
		"two cns":             {pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: cn, Value: "a"}, {Type: cn, Value: "b"}}}, false},
		"empty o list":        {pkix.Name{CommonName: "producer", Organization: []string{}}, true},
	}
	for name, tc := range cases {
		leaf := newClient(t, ca, tc.subject)
		if got := CommonNameOnlySubject(leaf.cert); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
	// Only the subject is judged; a SAN does not disqualify it.
	withSAN := issue(t, &ca, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "producer"},
		DNSNames:    []string{"producer.example"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if !CommonNameOnlySubject(withSAN.cert) {
		t.Error("cn with dns san: refused")
	}
	if CommonNameOnlySubject(nil) {
		t.Error("nil certificate passed")
	}
}
