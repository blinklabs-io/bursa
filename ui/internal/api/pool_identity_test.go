package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/blinklabs-io/bursa/ui/internal/chain"
)

func TestPoolDirectoryIdentitySearchAndSort(t *testing.T) {
	pools := []chain.PoolInfo{
		{PoolID: "pool1unknown"},
		{PoolID: "pool1z", Metadata: &chain.PoolMetadata{Name: "Zebra Pool", Ticker: "ZEBRA", VerifiedByNode: true}},
		{PoolID: "pool1a", Metadata: &chain.PoolMetadata{Name: "Alpine Pool", Ticker: "ALP", VerifiedByNode: true}},
		{PoolID: "pool1spoof", Metadata: &chain.PoolMetadata{Name: "Alpine Spoof", Ticker: "ZEBRA"}},
	}
	lookup := &fakeLookup{pools: pools}
	h := NewHandler(testSessionToken, readyStatuser(), &fakeVault{}, &fakeWallet{}, &fakeSpender{}, &fakeSettings{}, &fakeContacts{}, lookup, &fakePoolOps{}, nil, &fakeMultiSig{}, "preview", http.NotFoundHandler())
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"?q=zEbRa", []string{"pool1z"}},
		{"?q=alpine", []string{"pool1a"}},
		{"?sort=ticker&count=2", []string{"pool1a", "pool1z"}},
		{"?sort=name&count=2", []string{"pool1a", "pool1z"}},
		{"?sort=pool_id&count=2", []string{"pool1a", "pool1spoof"}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, localReq(http.MethodGet, "/wallet/pools"+tc.query, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			got := decodePoolDirectory(t, rec)
			if len(got.Pools) != len(tc.want) {
				t.Fatalf("result = %+v", got)
			}
			for i, id := range tc.want {
				if got.Pools[i].PoolID != id {
					t.Fatalf("pool %d = %s, want %s", i, got.Pools[i].PoolID, id)
				}
			}
		})
	}
	if pools[0].PoolID != "pool1unknown" {
		t.Fatal("sorting mutated the shared node list")
	}
}
