package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
	onSetActive func(id string)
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
