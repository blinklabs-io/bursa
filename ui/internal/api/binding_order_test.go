package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/blinklabs-io/bursa/ui/internal/connector"
	"github.com/blinklabs-io/bursa/ui/internal/supervisor"
	"github.com/blinklabs-io/bursa/ui/internal/vault"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
)

// bindingRecorder is a connector backend that records, each time the
// connector rebinds, which wallet the spend service was bound to then.
type bindingRecorder struct {
	fakeConnectorBackend
	sp    *fakeSpender
	calls []bindingCall
}

// hookSpender runs afterSet once, right after the first time the spend service
// is bound to a wallet: the point where a rebind has moved the services and
// not yet restored the connector.
type hookSpender struct {
	*fakeSpender
	afterSet func()
}

func (s *hookSpender) SetAccount(id string, acct *wallet.Account) {
	s.fakeSpender.SetAccount(id, acct)
	if id != "" && s.afterSet != nil {
		hook := s.afterSet
		s.afterSet = nil
		hook()
	}
}

type bindingCall struct{ connector, spend string }

func (b *bindingRecorder) SetAccount(walletID string, _ *wallet.Account) {
	b.calls = append(b.calls, bindingCall{connector: walletID, spend: b.sp.gotID})
}

func newBindingHandler(t *testing.T) (http.Handler, *bindingRecorder, *hookSpender) {
	t.Helper()
	fv := &fakeVault{
		exists: true, locked: false,
		wallets: []vault.WalletMeta{
			{ID: "w1", Name: "one", Network: "preview", Account: sampleAccount("preview")},
			{ID: "w2", Name: "two", Network: "preview", Account: sampleAccount("preview")},
		},
	}
	sp := &hookSpender{fakeSpender: &fakeSpender{}}
	rec := &bindingRecorder{sp: sp.fakeSpender}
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
	return h, rec, sp
}

// A connector grant authorizes one wallet. While the connector still holds a
// wallet's identity, the services its operations call (addresses, signData,
// key export) must stay bound to that same wallet, or an existing grant
// briefly authorizes reads and signatures against the next one.
func TestConnectorIdentityNeverOutlivesTheServiceBinding(t *testing.T) {
	h, rec, _ := newBindingHandler(t)
	for _, path := range []string{"/wallet/w1/activate", "/wallet/w2/activate", "/vault/lock"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localReq(http.MethodPost, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("POST %s = %d", path, w.Code)
		}
	}
	if len(rec.calls) == 0 {
		t.Fatal("connector was never rebound")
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
	h, rec, sp := newBindingHandler(t)
	post := func(path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, localReq(http.MethodPost, path, nil))
		return w.Code
	}
	second := make(chan int, 1)
	sp.afterSet = func() {
		go func() { second <- post("/wallet/w2/activate") }()
		// Give the second activation room to run to completion if nothing
		// stops it. Serialized, it is still waiting when this returns.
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
	if last := rec.calls[len(rec.calls)-1]; last.connector != sp.gotID {
		t.Fatalf(
			"connector ended on %q, spend on %q (calls %+v)",
			last.connector, sp.gotID, rec.calls,
		)
	}
}
