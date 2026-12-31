package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/ui/internal/connector"
	"github.com/blinklabs-io/bursa/ui/internal/supervisor"
	"github.com/blinklabs-io/bursa/ui/internal/vault"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
)

// bindingID names the wallet and account a service is bound to; "" is unbound.
// A connector grant is scoped to one account, so the account index is part of
// the identity and a switch inside one wallet counts as a rebind.
func bindingID(walletID string, acct *wallet.Account) string {
	if walletID == "" || acct == nil {
		return ""
	}
	return fmt.Sprintf("%s/%d", walletID, acct.AccountIndex)
}

// bindingRecorder is a connector backend that records, each time the
// connector rebinds, which account the spend service was bound to then.
type bindingRecorder struct {
	fakeConnectorBackend
	sp    *hookSpender
	calls []bindingCall
}

// hookSpender runs afterSet once, right after the first time the spend service
// is bound to a wallet: the point where a rebind has moved the services and
// not yet restored the connector.
type hookSpender struct {
	*fakeSpender
	bound    string
	afterSet func()
}

func (s *hookSpender) SetAccount(id string, acct *wallet.Account) {
	s.fakeSpender.SetAccount(id, acct)
	s.bound = bindingID(id, acct)
	if id != "" && s.afterSet != nil {
		hook := s.afterSet
		s.afterSet = nil
		hook()
	}
}

// gateVault reports an activation once the vault has accepted it, which is the
// handler's last step before it rebinds the services.
type gateVault struct {
	*fakeVault
	onSetActive     func(id string)
	onSelectAccount func(id string, accountIndex uint32)
}

func (v *gateVault) SelectAccount(
	id string,
	accountIndex uint32,
) (vault.WalletMeta, error) {
	meta, err := v.fakeVault.SelectAccount(id, accountIndex)
	if v.onSelectAccount != nil {
		v.onSelectAccount(id, accountIndex)
	}
	return meta, err
}

func (v *gateVault) SetActive(id string) (vault.WalletMeta, error) {
	meta, err := v.fakeVault.SetActive(id)
	if v.onSetActive != nil {
		v.onSetActive(id)
	}
	return meta, err
}

type bindingCall struct{ connector, spend string }

func (b *bindingRecorder) SetAccount(walletID string, acct *wallet.Account) {
	b.calls = append(
		b.calls,
		bindingCall{connector: bindingID(walletID, acct), spend: b.sp.bound},
	)
}

func newBindingHandler(
	t *testing.T,
) (http.Handler, *bindingRecorder, *hookSpender, *gateVault) {
	t.Helper()
	first := sampleAccount("preview")
	second := sampleAccount("preview")
	second.AccountIndex = 1
	fv := &gateVault{fakeVault: &fakeVault{
		exists: true, locked: false,
		wallets: []vault.WalletMeta{
			{
				ID: "w1", Name: "one", Network: "preview",
				Account: first, Accounts: []*wallet.Account{first, second},
			},
			{ID: "w2", Name: "two", Network: "preview", Account: sampleAccount("preview")},
			{ID: "w3", Name: "three", Network: "preview"},
		},
	}}
	sp := &hookSpender{fakeSpender: &fakeSpender{}}
	rec := &bindingRecorder{sp: sp}
	h := NewHandler(
		testSessionToken,
		fakeStatuser{s: supervisor.Status{State: supervisor.StateReady}},
		fv,
		&fakeWallet{},
		sp,
		&fakeSettings{},
		&fakeContacts{},
		nil,
		&fakePoolOps{},
		nil,
		&fakeMultiSig{},
		"preview",
		http.NotFoundHandler(),
		WithConnector(connector.NewService(t.TempDir(), rec, nil)),
	)
	return h, rec, sp, fv
}

// A connector grant authorizes one account. While the connector still holds an
// account's identity, the services its operations call (addresses, signData,
// key export) must stay bound to that same account, or an existing grant
// briefly authorizes reads and signatures against the next one.
func TestConnectorIdentityNeverOutlivesTheServiceBinding(t *testing.T) {
	h, rec, _, _ := newBindingHandler(t)
	for _, step := range []struct{ path, body string }{
		{"/wallet/w1/activate", ""},
		{"/wallet/account/select", `{"account_index":1}`},
		{"/wallet/w2/activate", ""},
		{"/vault/lock", ""},
	} {
		var body io.Reader
		if step.body != "" {
			body = strings.NewReader(step.body)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localReq(http.MethodPost, step.path, body))
		if w.Code != http.StatusOK {
			t.Fatalf("POST %s = %d", step.path, w.Code)
		}
	}
	var held []string
	for _, call := range rec.calls {
		if call.connector != "" {
			held = append(held, call.connector)
		}
	}
	if want := []string{"w1/0", "w1/1", "w2/0"}; !slices.Equal(held, want) {
		t.Fatalf("connector identities = %v, want %v (calls %+v)", held, want, rec.calls)
	}
	for k := 1; k < len(rec.calls); k++ {
		held := rec.calls[k-1]
		if held.connector == "" {
			continue
		}
		if held.spend != held.connector || rec.calls[k].spend != held.connector {
			t.Fatalf(
				"connector held %q while spend moved %q -> %q (calls %+v)",
				held.connector, held.spend, rec.calls[k].spend, rec.calls,
			)
		}
	}
	// Lock is the last request, so the connector must end with no identity.
	if last := rec.calls[len(rec.calls)-1]; last.connector != "" {
		t.Fatalf("connector still holds %q after lock (calls %+v)", last.connector, rec.calls)
	}
}

// Two rebinds must not interleave. If a second activation could run while the
// first sits between moving the services and restoring the connector, the
// services would end on the second wallet and the connector on the first.
func TestConcurrentRebindsKeepConnectorAndSpendTogether(t *testing.T) {
	h, rec, sp, fv := newBindingHandler(t)
	post := func(path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localReq(http.MethodPost, path, nil))
		return w.Code
	}
	admitted := make(chan struct{})
	fv.onSetActive = func(id string) {
		if id == "w2" {
			close(admitted)
		}
	}
	second := make(chan int, 1)
	sp.afterSet = func() {
		go func() { second <- post("/wallet/w2/activate") }()
		// The vault has accepted the second activation, so its rebind is the
		// next thing it does. Only that step is timed: unserialized it
		// completes at once, serialized it is still waiting when this returns.
		<-admitted
		select {
		case code := <-second:
			second <- code
		case <-time.After(100 * time.Millisecond):
		}
	}
	if code := post("/wallet/w1/activate"); code != http.StatusOK {
		t.Fatalf("POST /wallet/w1/activate = %d", code)
	}
	if code := <-second; code != http.StatusOK {
		t.Fatalf("POST /wallet/w2/activate = %d", code)
	}
	if last := rec.calls[len(rec.calls)-1]; last.connector != sp.bound {
		t.Fatalf(
			"connector ended on %q, spend on %q (calls %+v)",
			last.connector, sp.bound, rec.calls,
		)
	}
}

// A wallet with no account to bind still replaces the previous wallet in the
// vault, so the connector must not keep the previous wallet's identity.
func TestActivatingWalletWithoutAccountClearsConnectorIdentity(t *testing.T) {
	t.Parallel()
	h, rec, _, _ := newBindingHandler(t)
	for _, path := range []string{"/wallet/w1/activate", "/wallet/w3/activate"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localReq(http.MethodPost, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("POST %s = %d", path, w.Code)
		}
	}
	if last := rec.calls[len(rec.calls)-1]; last.connector != "" {
		t.Fatalf(
			"connector still holds %q after activating a wallet with no account (calls %+v)",
			last.connector, rec.calls,
		)
	}
}

// stall holds one goroutine at a gap until release is called.
type stall struct {
	paused      chan struct{}
	release     chan struct{}
	pausedOnce  sync.Once
	releaseOnce sync.Once
}

func newStall() *stall {
	return &stall{paused: make(chan struct{}), release: make(chan struct{})}
}

func (s *stall) hold() {
	s.pausedOnce.Do(func() { close(s.paused) })
	<-s.release
}

func (s *stall) let() { s.releaseOnce.Do(func() { close(s.release) }) }

// A rebind can be held between the vault mutation and the binding. Once a
// newer request has moved the vault on, the held one must bind nothing.
func TestStalledRebindDoesNotOverrideNewerVaultState(t *testing.T) {
	t.Parallel()
	const selectOne = `{"account_index":1}`
	const selectZero = `{"account_index":0}`
	for _, tc := range []struct {
		name        string
		stalled     func(g *stall, fv *gateVault) (path, body string)
		newer       []struct{ path, body string }
		wantBinding string
	}{
		{
			name: "newer activation",
			stalled: func(g *stall, fv *gateVault) (string, string) {
				fv.onSetActive = func(id string) {
					if id == "w1" {
						g.hold()
					}
				}
				return "/wallet/w1/activate", ""
			},
			newer: []struct{ path, body string }{
				{"/wallet/w2/activate", ""},
			},
			wantBinding: "w2/0",
		},
		{
			name: "vault locked",
			stalled: func(g *stall, fv *gateVault) (string, string) {
				fv.onSetActive = func(id string) {
					if id == "w1" {
						g.hold()
					}
				}
				return "/wallet/w1/activate", ""
			},
			newer: []struct{ path, body string }{
				{"/vault/lock", ""},
			},
			wantBinding: "",
		},
		{
			name: "newer account selection",
			stalled: func(g *stall, fv *gateVault) (string, string) {
				fv.onSelectAccount = func(_ string, idx uint32) {
					if idx == 1 {
						g.hold()
					}
				}
				return "/wallet/account/select", selectOne
			},
			newer: []struct{ path, body string }{
				{"/wallet/account/select", selectZero},
			},
			wantBinding: "w1/0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, rec, sp, fv := newBindingHandler(t)
			post := func(path, body string) int {
				var r io.Reader
				if body != "" {
					r = strings.NewReader(body)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, localReq(http.MethodPost, path, r))
				return w.Code
			}
			if code := post("/wallet/w1/activate", ""); code != http.StatusOK {
				t.Fatalf("POST /wallet/w1/activate = %d", code)
			}
			g := newStall()
			defer g.let()
			path, body := tc.stalled(g, fv)
			done := make(chan int, 1)
			go func() { done <- post(path, body) }()
			select {
			case <-g.paused:
			case <-time.After(10 * time.Second):
				t.Fatal("stalled request never reached the gap")
			}
			// Cleared so the newer requests do not stall on the same gap.
			fv.onSetActive, fv.onSelectAccount = nil, nil
			for _, step := range tc.newer {
				if code := post(step.path, step.body); code != http.StatusOK {
					t.Fatalf("POST %s = %d", step.path, code)
				}
			}
			g.let()
			if code := <-done; code != http.StatusOK {
				t.Fatalf("stalled POST %s = %d", path, code)
			}
			last := rec.calls[len(rec.calls)-1]
			if last.connector != tc.wantBinding || sp.bound != tc.wantBinding {
				t.Fatalf(
					"connector bound %q, spend %q, want %q (calls %+v)",
					last.connector, sp.bound, tc.wantBinding, rec.calls,
				)
			}
		})
	}
}
