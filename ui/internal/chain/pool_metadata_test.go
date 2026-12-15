package chain

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	dingoblockfrost "github.com/blinklabs-io/dingo/api/blockfrost"
)

func TestPoolsReadsNodeValidatedMetadata(t *testing.T) {
	ptr := func(s string) *string { return &s }
	metadata := &dingoblockfrost.PoolExtendedMetadataResponse{
		URL: ptr("https://pool.example/metadata.json"), Hash: ptr(strings.Repeat("ab", 32)),
		Name: ptr("Example Pool"), Ticker: ptr("EXMPL"), Description: ptr("An example pool"), Homepage: ptr("https://pool.example"),
	}
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v0/pools/extended" {
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode([]dingoblockfrost.PoolExtendedResponse{{PoolID: "pool1example", Metadata: metadata}})
	})
	for _, single := range []bool{false, true} {
		var got PoolInfo
		if single {
			var err error
			got, err = c.Pool(context.Background(), "pool1example")
			if err != nil {
				t.Fatal(err)
			}
		} else {
			pools, err := c.Pools(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got = pools[0]
		}
		if got.Metadata == nil || !got.Metadata.VerifiedByNode || got.Metadata.Name != "Example Pool" || got.Metadata.Ticker != "EXMPL" {
			t.Fatalf("pool metadata = %+v", got.Metadata)
		}
	}
}

func TestPoolsKeepsUnverifiedMetadataOutOfIdentity(t *testing.T) {
	anchor := `"url":"https://pool.example/meta.json","hash":"` + strings.Repeat("ab", 32) + `"`
	fields := `,"name":"Untrusted Name","ticker":"FAKE","description":"text","homepage":"https://pool.example"`
	for _, metadata := range []string{
		`{` + anchor + `}`,
		`{` + anchor + fields + `,"error":{"code":"HASH_MISMATCH","message":"bad hash"},"verified_by_node":true}`,
		`{"url":"https://pool.example/meta.json","hash":"invalid"` + fields + `}`,
		`{"name":"Untrusted Name","ticker":"FAKE","verified_by_node":true}`,
		`{` + anchor + `,"name":[],"ticker":"FAKE"}`,
		`{` + anchor + `,"name":"` + strings.Repeat("x", 51) + `","ticker":"FAKE","description":"text","homepage":"https://pool.example"}`,
	} {
		t.Run(metadata, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`[{"pool_id":"pool1example","metadata":` + metadata + `}]`))
			})
			pools, err := c.Pools(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			m := pools[0].Metadata
			if m != nil && (m.VerifiedByNode || m.Name != "" || m.Ticker != "") {
				t.Fatalf("exposed unverified identity: %+v", m)
			}
		})
	}
}

func TestPoolMetadataDropsUnsafeHomepage(t *testing.T) {
	var metadata PoolMetadata
	err := json.Unmarshal([]byte(`{"url":"https://pool.example/meta.json","hash":"`+strings.Repeat("ab", 32)+`","name":"Example","ticker":"EXMPL","description":"text","homepage":"javascript:alert(1)"}`), &metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !metadata.VerifiedByNode || metadata.Homepage != "" {
		t.Fatalf("metadata = %+v", metadata)
	}
}

func TestPoolMetadataDoesNotReuseIdentityAfterAnchorChange(t *testing.T) {
	var metadata PoolMetadata
	valid := `{"url":"https://pool.example/meta.json","hash":"` + strings.Repeat("ab", 32) + `","name":"Example","ticker":"EXMPL","description":"","homepage":"https://pool.example"}`
	if err := json.Unmarshal([]byte(valid), &metadata); err != nil {
		t.Fatal(err)
	}
	if !metadata.VerifiedByNode {
		t.Fatal("fixture should expose the verified identity")
	}
	if err := json.Unmarshal([]byte(`{"url":"https://pool.example/meta.json","hash":"`+strings.Repeat("cd", 32)+`"}`), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.VerifiedByNode || metadata.Name != "" || metadata.Ticker != "" {
		t.Fatalf("stale identity survived an unresolved anchor: %+v", metadata)
	}
}
