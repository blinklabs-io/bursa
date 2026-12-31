package chain

import (
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"
)

// PoolMetadata is identity from the node's hash-verified pool metadata cache.
// Dingo v0.92.0 populates these fields only after its fetcher checks the raw
// document's blake2b-256 against the registered anchor. The wallet reads the
// existing loopback response; it never fetches the URL or re-hashes a decoded
// JSON object, whose serialization would not preserve the anchored bytes.
type PoolMetadata struct {
	URL            string `json:"url,omitempty"`
	Hash           string `json:"hash,omitempty"`
	Name           string `json:"name,omitempty"`
	Ticker         string `json:"ticker,omitempty"`
	Description    string `json:"description"`
	Homepage       string `json:"homepage"`
	VerifiedByNode bool   `json:"verified_by_node"`
}

// UnmarshalJSON keeps incomplete or failed node metadata out of the identity
// fields while allowing the pool's on-chain parameters to remain available.
func (m *PoolMetadata) UnmarshalJSON(data []byte) error {
	*m = decodePoolMetadata(data)
	return nil
}

// decodePoolMetadata has no error result on purpose: metadata the node could
// not verify degrades one pool to its ID instead of failing the whole list.
func decodePoolMetadata(data []byte) PoolMetadata {
	var m PoolMetadata
	var wire struct {
		URL         *string         `json:"url"`
		Hash        *string         `json:"hash"`
		Name        *string         `json:"name"`
		Ticker      *string         `json:"ticker"`
		Description *string         `json:"description"`
		Homepage    *string         `json:"homepage"`
		Error       json.RawMessage `json:"error"`
	}
	if len(data) > 4096 || json.Unmarshal(data, &wire) != nil {
		return m
	}
	if wire.URL == nil || *wire.URL == "" || len(*wire.URL) > 512 || wire.Hash == nil {
		return m
	}
	hash, err := hex.DecodeString(*wire.Hash)
	if err != nil || len(hash) != 32 {
		return m
	}
	m.URL, m.Hash = *wire.URL, strings.ToLower(*wire.Hash)
	if len(wire.Error) > 0 && string(wire.Error) != "null" {
		return m
	}
	if wire.Name == nil || wire.Ticker == nil || wire.Description == nil || wire.Homepage == nil {
		return m
	}
	nameLen, tickerLen := utf8.RuneCountInString(*wire.Name), utf8.RuneCountInString(*wire.Ticker)
	if nameLen < 1 || nameLen > 50 || tickerLen < 3 || tickerLen > 5 || utf8.RuneCountInString(*wire.Description) > 255 || len(*wire.Homepage) > 512 {
		return m
	}
	m.Name, m.Ticker, m.Description = *wire.Name, *wire.Ticker, *wire.Description
	m.VerifiedByNode = true
	if homepage, err := url.Parse(*wire.Homepage); err == nil && (homepage.Scheme == "https" || homepage.Scheme == "http") && homepage.Hostname() != "" && homepage.User == nil {
		m.Homepage = homepage.String()
	}
	return m
}
