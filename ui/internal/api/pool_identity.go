package api

import (
	"slices"
	"strings"

	"github.com/blinklabs-io/bursa/ui/internal/chain"
)

func sortedPools(pools []chain.PoolInfo, sortBy string) []chain.PoolInfo {
	if sortBy != "ticker" && sortBy != "name" && sortBy != "pool_id" {
		return pools
	}
	key := func(pool chain.PoolInfo) string {
		if sortBy == "pool_id" {
			return pool.PoolID
		}
		if pool.Metadata == nil || !pool.Metadata.VerifiedByNode {
			return ""
		}
		if sortBy == "ticker" {
			return strings.ToLower(pool.Metadata.Ticker)
		}
		return strings.ToLower(pool.Metadata.Name)
	}
	out := slices.Clone(pools)
	slices.SortStableFunc(out, func(a, b chain.PoolInfo) int {
		ka, kb := key(a), key(b)
		if ka == "" && kb != "" {
			return 1
		}
		if kb == "" && ka != "" {
			return -1
		}
		if result := strings.Compare(ka, kb); result != 0 {
			return result
		}
		return strings.Compare(a.PoolID, b.PoolID)
	})
	return out
}
