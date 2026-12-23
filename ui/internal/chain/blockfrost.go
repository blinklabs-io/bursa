// Package chain reads state from the embedded Dingo node. It primarily uses
// the node's loopback Blockfrost REST API and may enrich fields from Dingo's
// local metadata DB when the compatibility API omits them. It never contacts
// any external service.
package chain

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blinklabs-io/dingo/database/models"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when the node reports the queried resource does not
// exist (HTTP 404) — e.g. an account/stake credential not yet seen on chain.
// Callers treat it as "empty" rather than a hard failure.
var ErrNotFound = errors.New("chain: resource not found")

var errPageLimitExceeded = errors.New("chain: pagination limit exceeded")

// Client talks to a Blockfrost-compatible API at BaseURL (the local node).
type Client struct {
	BaseURL      string
	http         *http.Client
	dingoDataDir string

	poolMu            sync.Mutex
	poolCache         map[string]PoolInfo
	poolCacheComplete bool
	poolCacheUntil    time.Time

	govMu         sync.Mutex
	govCache      []GovernanceAction
	govCacheUntil time.Time
	// govRefresh admits one metadata read at a time, so callers missing the
	// cache together wait for the first read instead of each scanning the DB.
	govRefresh chan struct{}
	// govRead replaces readGovernanceActions in tests.
	govRead func(context.Context) ([]GovernanceAction, error)
}

type ClientOption func(*Client)

// WithDingoDataDir enables read-only local metadata lookups for chain state
// that the embedded Blockfrost compatibility API does not expose.
func WithDingoDataDir(dir string) ClientOption {
	return func(c *Client) {
		c.dingoDataDir = dir
	}
}

// NewClient builds a client for the node's loopback Blockfrost port.
func NewClient(port uint, opts ...ClientOption) *Client {
	return NewClientURL(fmt.Sprintf("http://127.0.0.1:%d", port), opts...)
}

// NewClientURL builds a client for an explicit base URL (used in tests).
func NewClientURL(baseURL string, opts ...ClientOption) *Client {
	c := &Client{
		BaseURL:    baseURL,
		http:       &http.Client{Timeout: 10 * time.Second},
		govRefresh: make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// AccountInfo mirrors GET /api/v0/accounts/{stake_address}.
type AccountInfo struct {
	StakeAddress       string  `json:"stake_address"`
	Active             bool    `json:"active"`
	Registered         bool    `json:"registered"`
	ActiveEpoch        *int64  `json:"active_epoch"`
	ControlledAmount   string  `json:"controlled_amount"`
	RewardsSum         string  `json:"rewards_sum"`
	WithdrawableAmount string  `json:"withdrawable_amount"`
	PoolID             *string `json:"pool_id"`
	DRepID             *string `json:"drep_id"`
}

// Amount is one asset entry in a UTxO (unit "lovelace" or policy+hexname).
type Amount struct {
	Unit     string `json:"unit"`
	Quantity string `json:"quantity"`
}

// UTxO mirrors one entry of GET /api/v0/addresses/{address}/utxos.
//
// Note: the node's address-utxos endpoint does NOT populate InlineDatum (it is
// always nil there in dingo); only DataHash is set. To obtain a script UTxO's
// inline datum, fetch the transaction's outputs via TxOutputs and match by
// OutputIndex (the tx-utxos endpoint does populate InlineDatum).
type UTxO struct {
	Address     string   `json:"address"`
	TxHash      string   `json:"tx_hash"`
	OutputIndex int      `json:"output_index"`
	Amount      []Amount `json:"amount"`
	Block       string   `json:"block"`
	DataHash    *string  `json:"data_hash"`
	InlineDatum *string  `json:"inline_datum"`
}

// TxOutput mirrors one output of GET /api/v0/txs/{hash}/utxos. Unlike the
// address-utxos endpoint, this one carries the inline datum (hex-encoded CBOR)
// for script outputs, which the DEX pool parsers need.
type TxOutput struct {
	Address     string   `json:"address"`
	OutputIndex int      `json:"output_index"`
	Amount      []Amount `json:"amount"`
	DataHash    *string  `json:"data_hash"`
	InlineDatum *string  `json:"inline_datum"`
}

// txUTxOsResponse mirrors GET /api/v0/txs/{hash}/utxos.
type txUTxOsResponse struct {
	Hash    string     `json:"hash"`
	Outputs []TxOutput `json:"outputs"`
}

// AddressTx mirrors one entry of GET /api/v0/addresses/{address}/transactions.
type AddressTx struct {
	TxHash      string `json:"tx_hash"`
	TxIndex     int    `json:"tx_index"`
	BlockHeight uint64 `json:"block_height"`
	BlockTime   int64  `json:"block_time"`
}

// Delegation mirrors one entry of GET /api/v0/accounts/{stake}/delegations.
type Delegation struct {
	ActiveEpoch int32  `json:"active_epoch"`
	TxHash      string `json:"tx_hash"`
	Amount      string `json:"amount"`
	PoolID      string `json:"pool_id"`
}

// Reward mirrors one entry of GET /api/v0/accounts/{stake}/rewards. Type is the
// reward kind (e.g. "member"/"leader") when the node reports it; it is optional
// because not every reward source populates it.
type Reward struct {
	Epoch  int32  `json:"epoch"`
	Amount string `json:"amount"`
	PoolID string `json:"pool_id"`
	Type   string `json:"type"`
}

// PoolInfo describes a stake pool's on-chain parameters, as the wallet needs
// them to present a verified pool readout before delegation. dingo exposes pools
// only through the paginated GET /api/v0/pools/extended list (there is no
// per-pool lookup), so Pool fetches that list and filters by ID; the fields
// mirror one PoolExtendedResponse entry (margin_cost, declared_pledge,
// fixed_cost, live_stake, active_stake).
type PoolInfo struct {
	PoolID         string  `json:"pool_id"`
	Hex            string  `json:"hex"`
	VrfKey         string  `json:"vrf_key"`
	ActiveStake    string  `json:"active_stake"`
	LiveStake      string  `json:"live_stake"`
	DeclaredPledge string  `json:"declared_pledge"`
	FixedCost      string  `json:"fixed_cost"`
	MarginCost     float64 `json:"margin_cost"`
	// LiveSaturation is the pool's live stake as a fraction of the saturation
	// point (1.0 = fully saturated), as reported by /pools/extended. It is 0
	// when the node's list omits it.
	LiveSaturation float64       `json:"live_saturation"`
	Metadata       *PoolMetadata `json:"metadata,omitempty"`
}

// ProtocolParams holds the protocol parameters the wallet needs for delegation:
// the refundable deposits for stake-key registration (key_deposit) and DRep
// registration (drep_deposit). It mirrors the subset of dingo's
// GET /api/v0/epochs/latest/parameters that this feature uses; key_deposit and
// pool_deposit are always present, drep_deposit is null in pre-Conway eras.
type ProtocolParams struct {
	KeyDeposit  string  `json:"key_deposit"`
	PoolDeposit string  `json:"pool_deposit"`
	DRepDeposit *string `json:"drep_deposit"`
}

// DRepInfo describes a delegated representative as returned by
// GET /api/v0/governance/dreps/{drep_id}. It confirms the DRep exists on chain
// (the node 404s an unknown DRep, surfaced as ErrNotFound). There is no
// "registered" field on the wire; callers derive registration as !Retired,
// same as DRepListItem below.
type DRepInfo struct {
	DRepID          string  `json:"drep_id"`
	Hex             string  `json:"hex"`
	HasScript       bool    `json:"has_script"`
	Amount          string  `json:"amount"`
	Active          bool    `json:"active"`
	ActiveEpoch     *uint64 `json:"active_epoch"`
	Retired         bool    `json:"retired"`
	Expired         bool    `json:"expired"`
	LastActiveEpoch *uint64 `json:"last_active_epoch"`
}

// DRepListItem is one entry of GET /api/v0/governance/dreps, the node's
// paginated DRep directory. It is deliberately a separate type from DRepInfo:
// the list also resolves a CIP-119 anchor document, which the single-DRep
// lookup does not.
type DRepListItem struct {
	// DRepID is the CIP-129 bech32 drep1… identifier, encoded by the node. The
	// predefined targets appear as the literal strings "drep_always_abstain"
	// and "drep_always_no_confidence", with an empty Hex.
	DRepID string `json:"drep_id"`
	// Hex is the CIP-129 payload — the 1-byte header (0x22 key hash, 0x23
	// script hash) followed by the 28-byte credential — so a pasted bare
	// credential is a suffix of it, not the whole string.
	Hex             string        `json:"hex"`
	Amount          string        `json:"amount"`
	HasScript       bool          `json:"has_script"`
	Retired         bool          `json:"retired"`
	Expired         bool          `json:"expired"`
	LastActiveEpoch *uint64       `json:"last_active_epoch"`
	Metadata        *DRepMetadata `json:"metadata"`
}

// DRepMetadata is the DRep's resolved CIP-119 anchor document as reported by
// the node's list. Only the anchor's identity is decoded: the directory
// displays the URL (it never fetches it, so browsing stays node-local) and the
// hash identifies the document it belongs to. The document body the node also
// serves (json_metadata/bytes) is deliberately dropped here rather than
// carried through the wallet's own API for a screen that does not render it.
type DRepMetadata struct {
	URL  string `json:"url"`
	Hash string `json:"hash"`
}

// Genesis mirrors GET /api/v0/genesis: the network's immutable genesis
// parameters. SlotsPerKESPeriod and EpochLength drive the SPO KES-period and
// epoch math; both are served by the embedded node, never an external service.
type Genesis struct {
	EpochLength       int `json:"epoch_length"`
	SlotsPerKESPeriod int `json:"slots_per_kes_period"`
	SlotLength        int `json:"slot_length"`
	MaxKESEvolutions  int `json:"max_kes_evolutions"`
	NetworkMagic      int `json:"network_magic"`
}

// EpochInfo mirrors GET /api/v0/epochs/latest (the fields the wallet uses).
type EpochInfo struct {
	Epoch     uint64 `json:"epoch"`
	StartTime int64  `json:"start_time"`
	EndTime   int64  `json:"end_time"`
}

// AssetAddress mirrors one entry of GET /api/v0/assets/{asset}/addresses: an
// address currently holding some quantity of the asset. Used to resolve an
// ADA Handle NFT to its current holder (see internal/handle).
type AssetAddress struct {
	Address  string `json:"address"`
	Quantity string `json:"quantity"`
}

// AssetInfo mirrors GET /api/v0/assets/{asset}: a native asset's on-chain
// identity, plus whatever CIP-25/68-style on-chain metadata the node has
// indexed for it. OnchainMetadata is left as raw JSON (null when absent)
// rather than a typed struct, since the standard defines no fixed schema
// (name/image/decimals/etc. are all optional, standard-specific keys) —
// callers parse the fields they need defensively.
//
// Dingo v0.58's asset response leaves OnchainMetadata null. When a Dingo data
// directory is configured, Client.Asset fills that gap from the node's locally
// indexed CIP-25 (label 721) transaction metadata.
type AssetInfo struct {
	Asset           string          `json:"asset"`
	PolicyID        string          `json:"policy_id"`
	AssetName       string          `json:"asset_name"`
	AssetNameASCII  string          `json:"asset_name_ascii"`
	Fingerprint     string          `json:"fingerprint"`
	Quantity        string          `json:"quantity"`
	OnchainMetadata json.RawMessage `json:"onchain_metadata"`
	// Metadata is the CIP-26 off-chain token-registry entry the node serves
	// for this asset (name/description/ticker/url/logo/decimals; absent
	// properties are omitted, and the whole field is null when the registry
	// has nothing — the common case, since the node's registry sync is
	// opt-in). Left as raw JSON for the same reason as OnchainMetadata: every
	// property is optional, so callers parse defensively.
	Metadata json.RawMessage `json:"metadata"`
}

const cip25MetadataLabel = 721

type accountAddress struct {
	Address string `json:"address"`
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		c.BaseURL+path,
		nil,
	)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	if resp == nil {
		return fmt.Errorf("GET %s: nil response", path)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf(
			"GET %s: status %d: %s",
			path,
			resp.StatusCode,
			string(body),
		)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// pageSize is the node's maximum (and default) rows per list response.
const pageSize = 100

const maxPages = 1000

const poolCacheTTL = time.Minute

// getAllPages fetches every page of a list endpoint. The node caps pages at
// pageSize rows; a page with fewer rows is the last one.
func getAllPages[T any](
	ctx context.Context,
	c *Client,
	path string,
) ([]T, error) {
	return getAllPagesLimit[T](ctx, c, path, maxPages)
}

func getAllPagesLimit[T any](
	ctx context.Context,
	c *Client,
	path string,
	maxPages int,
) ([]T, error) {
	if maxPages < 1 {
		return nil, fmt.Errorf(
			"%w: invalid max page count %d",
			errPageLimitExceeded,
			maxPages,
		)
	}
	var all []T
	for page := 1; page <= maxPages; page++ {
		var rows []T
		paged := fmt.Sprintf("%s?count=%d&page=%d", path, pageSize, page)
		if err := c.get(ctx, paged, &rows); err != nil {
			return nil, err
		}
		all = append(all, rows...)
		if len(rows) < pageSize {
			return all, nil
		}
	}
	return nil, fmt.Errorf(
		"%w: %s exceeded %d pages",
		errPageLimitExceeded,
		path,
		maxPages,
	)
}

func (c *Client) Account(
	ctx context.Context,
	stakeAddr string,
) (AccountInfo, error) {
	var out AccountInfo
	err := c.get(ctx, "/api/v0/accounts/"+stakeAddr, &out)
	return out, err
}

const (
	dingoDRepTypeAddrKeyHash      = 0
	dingoDRepTypeScriptHash       = 1
	dingoDRepTypeAlwaysAbstain    = 2
	dingoDRepTypeNoConfidence     = 3
	dingoAccountCredentialKeyHash = 0
	dingoAccountCredentialScript  = 1
)

// AccountDRepID reads the account's current vote delegation from Dingo's local
// metadata DB. Dingo v0.58 does not include drep_id in its Blockfrost-compatible
// account response, but it persists the value in account.drep/account.drep_type.
func (c *Client) AccountDRepID(
	ctx context.Context,
	stakeAddr string,
) (*string, error) {
	if c.dingoDataDir == "" {
		return nil, nil
	}
	metadataPath := filepath.Join(c.dingoDataDir, "metadata.sqlite")
	if _, err := os.Stat(metadataPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("account drep metadata: %w", err)
	}
	credentialTag, stakingKey, err := stakeCredential(stakeAddr)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(metadataPath))
	if err != nil {
		return nil, fmt.Errorf("open account drep metadata: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	var drep nullableBytes
	var drepType sql.NullInt64
	err = db.QueryRowContext(
		ctx,
		`SELECT drep, drep_type FROM account WHERE credential_tag = ? AND staking_key = ? AND active = 1`,
		credentialTag,
		stakingKey,
	).Scan(&drep, &drepType)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query account drep metadata: %w", err)
	}
	if !drepType.Valid {
		return nil, nil
	}
	if drepType.Int64 < 0 {
		return nil, fmt.Errorf(
			"account drep metadata: unknown drep_type %d",
			drepType.Int64,
		)
	}
	id, ok, err := dingoDRepID(drep.Bytes, uint64(drepType.Int64))
	if err != nil || !ok {
		return nil, err
	}
	return &id, nil
}

func sqliteReadOnlyDSN(path string) string {
	u := url.URL{Scheme: "file", Path: sqliteURIPath(path)}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout(30000)")
	q.Add("_pragma", "foreign_keys(1)")
	u.RawQuery = q.Encode()
	return u.String()
}

// sqliteURIPath converts an OS path to the path form required by SQLite URI
// filenames. In particular, Windows drive-letter paths need forward slashes
// and a leading slash so that the drive is not interpreted as a URI host.
func sqliteURIPath(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	// Only an absolute drive path needs the extra slash. A colon in the first
	// segment of a relative POSIX path ("a:b/metadata.sqlite") is an ordinary
	// filename character, and prefixing it would name a different file.
	if len(path) >= 2 && path[1] == ':' && isDriveLetter(path[0]) &&
		(len(path) == 2 || path[2] == '/') {
		path = "/" + path
	}
	return path
}

func isDriveLetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func stakeCredential(stakeAddr string) (uint8, []byte, error) {
	addr, err := lcommon.NewAddress(stakeAddr)
	if err != nil {
		return 0, nil, fmt.Errorf("parse stake address: %w", err)
	}
	hash := addr.StakeKeyHash()
	if hash == lcommon.NewBlake2b224(nil) {
		return 0, nil, errors.New("parse stake address: no stake credential")
	}
	var credentialTag uint8
	switch addr.StakingPayload().(type) {
	case lcommon.AddressPayloadKeyHash:
		credentialTag = dingoAccountCredentialKeyHash
	case lcommon.AddressPayloadScriptHash:
		credentialTag = dingoAccountCredentialScript
	default:
		return 0, nil, errors.New("parse stake address: unsupported stake credential")
	}
	return credentialTag, hash.Bytes(), nil
}

func dingoDRepID(drep []byte, drepType uint64) (string, bool, error) {
	switch drepType {
	case dingoDRepTypeAddrKeyHash:
		if len(drep) == 0 {
			return "", false, nil
		}
		if len(drep) != lcommon.AddressHashSize {
			return "", false, fmt.Errorf(
				"account drep metadata: key hash has %d bytes",
				len(drep),
			)
		}
		return "drep-keyHash-" + hex.EncodeToString(drep), true, nil
	case dingoDRepTypeScriptHash:
		if len(drep) == 0 {
			return "", false, nil
		}
		if len(drep) != lcommon.AddressHashSize {
			return "", false, fmt.Errorf(
				"account drep metadata: script hash has %d bytes",
				len(drep),
			)
		}
		return "drep-scriptHash-" + hex.EncodeToString(drep), true, nil
	case dingoDRepTypeAlwaysAbstain:
		return "drep_abstain", true, nil
	case dingoDRepTypeNoConfidence:
		return "drep_no_confidence", true, nil
	default:
		return "", false, fmt.Errorf(
			"account drep metadata: unknown drep_type %d",
			drepType,
		)
	}
}

type nullableBytes struct {
	Bytes []byte
}

func (n *nullableBytes) Scan(value any) error {
	if value == nil {
		n.Bytes = nil
		return nil
	}
	switch v := value.(type) {
	case []byte:
		n.Bytes = append(n.Bytes[:0], v...)
		return nil
	case string:
		n.Bytes = append(n.Bytes[:0], v...)
		return nil
	default:
		return fmt.Errorf("cannot scan %T into nullableBytes", value)
	}
}

func (c *Client) AccountAddresses(
	ctx context.Context,
	stakeAddr string,
) ([]string, error) {
	rows, err := getAllPages[accountAddress](
		ctx,
		c,
		"/api/v0/accounts/"+stakeAddr+"/addresses",
	)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Address
	}
	return out, nil
}

func (c *Client) AddressUTxOs(
	ctx context.Context,
	addr string,
) ([]UTxO, error) {
	return getAllPages[UTxO](ctx, c, "/api/v0/addresses/"+addr+"/utxos")
}

func (c *Client) AddressTransactions(
	ctx context.Context,
	addr string,
) ([]AddressTx, error) {
	return getAllPages[AddressTx](
		ctx,
		c,
		"/api/v0/addresses/"+addr+"/transactions",
	)
}

// TxInfo mirrors the subset of GET /api/v0/txs/{hash} the wallet's transaction
// history needs: the authoritative fee and the transaction's block placement.
// An unknown hash yields ErrNotFound.
type TxInfo struct {
	Hash        string `json:"hash"`
	Block       string `json:"block"`
	BlockHeight uint64 `json:"block_height"`
	BlockTime   int64  `json:"block_time"`
	Index       int    `json:"index"`
	Fees        string `json:"fees"`
}

// Transaction fetches a transaction's summary (fee, block placement) from
// GET /api/v0/txs/{hash}.
func (c *Client) Transaction(ctx context.Context, hash string) (TxInfo, error) {
	var out TxInfo
	err := c.get(ctx, "/api/v0/txs/"+url.PathEscape(hash), &out)
	return out, err
}

// LabelMetadata is one transaction carrying metadata under a label: its hash
// and the CBOR of the value stored under that label.
type LabelMetadata struct {
	TxHash string
	CBOR   []byte
}

type labelMetadataRow struct {
	TxHash       string  `json:"tx_hash"`
	CBORMetadata *string `json:"cbor_metadata"`
}

// LabelPageSize is the number of rows a full MetadataByLabelPage page holds; a
// shorter page is the last one.
const LabelPageSize = pageSize

// MetadataByLabelPage reads one page (1-based) of the transactions carrying
// metadata under label, oldest first, from
// GET /api/v0/metadata/txs/labels/{label}/cbor.
func (c *Client) MetadataByLabelPage(
	ctx context.Context,
	label uint64,
	page int,
) ([]LabelMetadata, error) {
	if page < 1 {
		return nil, fmt.Errorf(
			"metadata label %d: invalid page %d",
			label,
			page,
		)
	}
	path := fmt.Sprintf(
		"/api/v0/metadata/txs/labels/%d/cbor?count=%d&page=%d",
		label,
		pageSize,
		page,
	)
	var rows []labelMetadataRow
	if err := c.get(ctx, path, &rows); err != nil {
		return nil, err
	}
	out := make([]LabelMetadata, len(rows))
	for i, r := range rows {
		if r.CBORMetadata == nil {
			return nil, fmt.Errorf(
				"metadata label %d tx %s: no cbor",
				label,
				r.TxHash,
			)
		}
		// Blockfrost prefixes its hex with \x; dingo does not.
		raw, err := hex.DecodeString(strings.TrimPrefix(*r.CBORMetadata, `\x`))
		if err != nil {
			return nil, fmt.Errorf(
				"metadata label %d tx %s: %w",
				label,
				r.TxHash,
				err,
			)
		}
		out[i] = LabelMetadata{TxHash: r.TxHash, CBOR: raw}
	}
	return out, nil
}

// RequiredSigners returns the key hashes (hex) in a transaction's
// required_signers field, from GET /api/v0/txs/{hash}/required_signers.
func (c *Client) RequiredSigners(
	ctx context.Context,
	hash string,
) ([]string, error) {
	var rows []struct {
		WitnessHash string `json:"witness_hash"`
	}
	if err := c.get(ctx, "/api/v0/txs/"+url.PathEscape(hash)+"/required_signers", &rows); err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.WitnessHash
	}
	return out, nil
}

// TxIO is one input or output of a transaction, as returned by
// GET /api/v0/txs/{hash}/utxos: the address it belongs to and its per-asset
// amounts (unit "lovelace" or policy+hexname, same shape as UTxO.Amount).
type TxIO struct {
	Address     string   `json:"address"`
	Amount      []Amount `json:"amount"`
	TxHash      string   `json:"tx_hash,omitempty"`
	OutputIndex int      `json:"output_index"`
}

// TxUTxOs mirrors GET /api/v0/txs/{hash}/utxos: a transaction's full set of
// inputs and outputs. The wallet diffs these against its own addresses to
// compute a transaction's direction and net amount, entirely from node data.
type TxUTxOs struct {
	Hash    string `json:"hash"`
	Inputs  []TxIO `json:"inputs"`
	Outputs []TxIO `json:"outputs"`
}

// TransactionUTxOs fetches a transaction's inputs and outputs from
// GET /api/v0/txs/{hash}/utxos.
func (c *Client) TransactionUTxOs(
	ctx context.Context,
	hash string,
) (TxUTxOs, error) {
	var out TxUTxOs
	err := c.get(ctx, "/api/v0/txs/"+url.PathEscape(hash)+"/utxos", &out)
	return out, err
}

// BlockTip is the subset of GET /api/v0/blocks/latest the wallet needs: the
// chain's current block height, used to compute a transaction's confirmation
// count (tip height minus the transaction's own block height).
type BlockTip struct {
	Height uint64 `json:"height"`
}

// LatestBlock fetches the chain tip from GET /api/v0/blocks/latest.
func (c *Client) LatestBlock(ctx context.Context) (BlockTip, error) {
	var out BlockTip
	err := c.get(ctx, "/api/v0/blocks/latest", &out)
	return out, err
}

// TxOutputs returns the outputs of a transaction, including each output's
// inline datum (hex CBOR) when present. Used to recover a script UTxO's inline
// datum, which the address-utxos endpoint does not expose.
func (c *Client) TxOutputs(
	ctx context.Context,
	txHash string,
) ([]TxOutput, error) {
	var out txUTxOsResponse
	if err := c.get(ctx, "/api/v0/txs/"+txHash+"/utxos", &out); err != nil {
		return nil, err
	}
	return out.Outputs, nil
}

func (c *Client) AccountDelegations(
	ctx context.Context,
	stakeAddr string,
) ([]Delegation, error) {
	return getAllPages[Delegation](
		ctx,
		c,
		"/api/v0/accounts/"+stakeAddr+"/delegations",
	)
}

func (c *Client) AccountRewards(
	ctx context.Context,
	stakeAddr string,
) ([]Reward, error) {
	return getAllPages[Reward](ctx, c, "/api/v0/accounts/"+stakeAddr+"/rewards")
}

// ProtocolParams returns the current protocol parameters subset the wallet needs
// for delegation (the refundable deposits). Backed by
// GET /api/v0/epochs/latest/parameters.
func (c *Client) ProtocolParams(ctx context.Context) (ProtocolParams, error) {
	var out ProtocolParams
	err := c.get(ctx, "/api/v0/epochs/latest/parameters", &out)
	return out, err
}

// Pool returns the on-chain parameters for poolID. dingo has no per-pool lookup
// endpoint; it exposes pools only via the paginated GET /api/v0/pools/extended
// list, so Pool scans pages until it finds the requested entry and keeps a
// short-lived index for repeated UI/build verification. A pool the node has not
// seen yields ErrNotFound — the wallet treats that as "not found by your node"
// and refuses to delegate.
func (c *Client) Pool(ctx context.Context, poolID string) (PoolInfo, error) {
	if pool, found, complete := c.cachedPool(poolID); found || complete {
		if found {
			return pool, nil
		}
		return PoolInfo{}, ErrNotFound
	}
	return c.scanPools(ctx, poolID)
}

// PoolUncached looks poolID up in the node's current pool list without
// consulting the short-lived index Pool answers from, so a pool registered
// since that index was filled is found. It refreshes the index with the pages
// it reads. Use it where a stale answer would change what a transaction pays.
func (c *Client) PoolUncached(
	ctx context.Context,
	poolID string,
) (PoolInfo, error) {
	return c.scanPools(ctx, poolID)
}

func (c *Client) scanPools(
	ctx context.Context,
	poolID string,
) (PoolInfo, error) {
	for page := 1; page <= maxPages; page++ {
		var rows []PoolInfo
		paged := fmt.Sprintf(
			"/api/v0/pools/extended?count=%d&page=%d",
			pageSize,
			page,
		)
		if err := c.get(ctx, paged, &rows); err != nil {
			return PoolInfo{}, err
		}
		complete := len(rows) < pageSize
		c.cachePools(rows, complete)
		for _, p := range rows {
			if p.PoolID == poolID {
				return p, nil
			}
		}
		if complete {
			return PoolInfo{}, ErrNotFound
		}
	}
	return PoolInfo{}, fmt.Errorf(
		"%w: /api/v0/pools/extended exceeded %d pages",
		errPageLimitExceeded,
		maxPages,
	)
}

// Pools returns the full stake-pool directory the node has indexed, drawn from
// the paginated GET /api/v0/pools/extended list (the same source Pool filters).
// It is used by the read-only pool-directory browser; the per-page cache Pool
// maintains is deliberately not consulted or populated here, since the directory
// wants the complete list rather than a single lookup.
func (c *Client) Pools(ctx context.Context) ([]PoolInfo, error) {
	return getAllPages[PoolInfo](ctx, c, "/api/v0/pools/extended")
}

func (c *Client) cachedPool(poolID string) (PoolInfo, bool, bool) {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.poolCache == nil || time.Now().After(c.poolCacheUntil) {
		c.poolCache = nil
		c.poolCacheComplete = false
		c.poolCacheUntil = time.Time{}
		return PoolInfo{}, false, false
	}
	pool, found := c.poolCache[poolID]
	return pool, found, c.poolCacheComplete
}

func (c *Client) cachePools(pools []PoolInfo, complete bool) {
	now := time.Now()
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.poolCache == nil || now.After(c.poolCacheUntil) {
		c.poolCache = make(map[string]PoolInfo)
		c.poolCacheComplete = false
		c.poolCacheUntil = now.Add(poolCacheTTL)
	}
	for _, p := range pools {
		if p.PoolID == "" {
			continue
		}
		c.poolCache[p.PoolID] = p
	}
	if complete {
		c.poolCacheComplete = true
	}
}

// DRep confirms a delegated representative exists on chain and returns its
// registration state. Backed by GET /api/v0/governance/dreps/{drep_id}; an
// unknown DRep yields ErrNotFound. drepID is the bech32 drep1… identifier (the
// node also accepts the predefined "drep_always_abstain" /
// "drep_always_no_confidence" forms, but those are never queried — they have no
// on-chain registration).
func (c *Client) DRep(ctx context.Context, drepID string) (DRepInfo, error) {
	var out DRepInfo
	err := c.get(ctx, "/api/v0/governance/dreps/"+url.PathEscape(drepID), &out)
	return out, err
}

// GovernanceAction is one on-chain Conway governance action (proposal) recorded
// in Dingo's local metadata DB, with the per-proposal vote tallies the node has
// counted. It backs the read-only governance-action browser.
type GovernanceAction struct {
	ActionID      string `json:"action_id"`
	TxHash        string `json:"tx_hash"`
	ActionIndex   uint32 `json:"action_index"`
	Type          string `json:"type"`
	ProposedEpoch uint64 `json:"proposed_epoch"`
	Status        string `json:"status"`
	YesVotes      int    `json:"yes_votes"`
	NoVotes       int    `json:"no_votes"`
	AbstainVotes  int    `json:"abstain_votes"`
}

// govActionTypeNames maps Dingo's stored action_type (the gouroboros
// GovActionType* enum) to the browser's short type labels.
var govActionTypeNames = map[uint8]string{
	uint8(lcommon.GovActionTypeParameterChange):    "param-change",
	uint8(lcommon.GovActionTypeHardForkInitiation): "hard-fork",
	uint8(lcommon.GovActionTypeTreasuryWithdrawal): "treasury-withdrawal",
	uint8(lcommon.GovActionTypeNoConfidence):       "no-confidence",
	uint8(lcommon.GovActionTypeUpdateCommittee):    "new-committee",
	uint8(lcommon.GovActionTypeNewConstitution):    "update-constitution",
	uint8(lcommon.GovActionTypeInfo):               "info",
}

// Governance vote choices as stored by Dingo (models.GovernanceVote.Vote).
// Taken from Dingo's own constants rather than redeclared, so a renumbering
// upstream is a compile error here instead of a silently mis-attributed tally.
const (
	dingoGovVoteNo      = models.VoteNo
	dingoGovVoteYes     = models.VoteYes
	dingoGovVoteAbstain = models.VoteAbstain
)

// GovernanceActions lists the Conway governance actions (proposals) the embedded
// node has recorded, newest first, with per-proposal Yes/No/Abstain tallies.
// Dingo v0.66 exposes no Blockfrost-compatible route for governance proposals,
// so this reads Dingo's local metadata DB directly (read-only) — the same
// node-local source AccountDRepID uses — never an external service. An absent
// data dir, missing metadata file, or a metadata DB without the governance
// tables yields an empty list rather than an error.
//
// The list is cached for poolCacheTTL: every search keystroke and page change
// asks for the whole list, and each uncached read scans every proposal and
// aggregates every vote while the node may be writing the same database.
// Concurrent misses share one read. Failed and canceled reads are not cached.
func (c *Client) GovernanceActions(
	ctx context.Context,
) ([]GovernanceAction, error) {
	if cached, ok := c.cachedGovernanceActions(); ok {
		return cached, nil
	}
	select {
	case c.govRefresh <- struct{}{}:
		defer func() { <-c.govRefresh }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if cached, ok := c.cachedGovernanceActions(); ok {
		return cached, nil
	}
	read := c.readGovernanceActions
	if c.govRead != nil {
		read = c.govRead
	}
	actions, err := read(ctx)
	if err != nil {
		return nil, err
	}
	if actions != nil {
		c.govMu.Lock()
		c.govCache, c.govCacheUntil = actions, time.Now().Add(poolCacheTTL)
		c.govMu.Unlock()
		return slices.Clone(actions), nil
	}
	return nil, nil
}

func (c *Client) cachedGovernanceActions() ([]GovernanceAction, bool) {
	c.govMu.Lock()
	defer c.govMu.Unlock()
	if c.govCache == nil || !time.Now().Before(c.govCacheUntil) {
		return nil, false
	}
	return slices.Clone(c.govCache), true
}

func (c *Client) readGovernanceActions(
	ctx context.Context,
) ([]GovernanceAction, error) {
	if c.dingoDataDir == "" {
		return nil, nil
	}
	metadataPath := filepath.Join(c.dingoDataDir, "metadata.sqlite")
	if _, err := os.Stat(metadataPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("governance actions metadata: %w", err)
	}

	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(metadataPath))
	if err != nil {
		return nil, fmt.Errorf("open governance actions metadata: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	hasTable, err := sqliteHasTable(ctx, db, "governance_proposal")
	if err != nil {
		return nil, err
	}
	if !hasTable {
		return nil, nil
	}

	tallies, err := governanceVoteTallies(ctx, db)
	if err != nil {
		return nil, err
	}

	rows, err := db.QueryContext(ctx, `
		SELECT id, tx_hash, action_index, action_type, proposed_epoch,
		       enacted_epoch, ratified_epoch, expired_epoch
		FROM governance_proposal
		WHERE deleted_slot IS NULL
		ORDER BY proposed_epoch DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("query governance proposals: %w", err)
	}
	defer rows.Close()

	actions := []GovernanceAction{}
	for rows.Next() {
		var (
			id            uint64
			txHash        nullableBytes
			actionIndex   uint32
			actionType    uint8
			proposedEpoch uint64
			enactedEpoch  sql.NullInt64
			ratifiedEpoch sql.NullInt64
			expiredEpoch  sql.NullInt64
		)
		if err := rows.Scan(
			&id, &txHash, &actionIndex, &actionType, &proposedEpoch,
			&enactedEpoch, &ratifiedEpoch, &expiredEpoch,
		); err != nil {
			return nil, fmt.Errorf("scan governance proposal: %w", err)
		}
		tally := tallies[id]
		actions = append(actions, GovernanceAction{
			ActionID:      govActionID(txHash.Bytes, actionIndex),
			TxHash:        hex.EncodeToString(txHash.Bytes),
			ActionIndex:   actionIndex,
			Type:          govActionTypeName(actionType),
			ProposedEpoch: proposedEpoch,
			Status: govActionStatus(
				enactedEpoch,
				ratifiedEpoch,
				expiredEpoch,
			),
			YesVotes:     tally.yes,
			NoVotes:      tally.no,
			AbstainVotes: tally.abstain,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate governance proposals: %w", err)
	}
	return actions, nil
}

// AnchorDocument is a governance action's anchor document as fetched and
// hash-verified by the embedded node.
type AnchorDocument struct {
	ActionID     string
	ExpiresEpoch uint64
	Content      []byte
}

// GovernanceAnchorDocuments returns the anchor documents the embedded node has
// already fetched for live governance actions. It reads Dingo's local metadata
// DB only (read-only); the wallet never fetches an anchor itself. An absent
// data dir, metadata file, or table yields no documents.
//
// Dingo keys a fetched document by (source, URL, hash), and two proposals can
// share an anchor URL with different hashes, so the join matches the hash too:
// a document is only attributed to the proposal whose anchor it verified.
func (c *Client) GovernanceAnchorDocuments(
	ctx context.Context,
) ([]AnchorDocument, error) {
	if c.dingoDataDir == "" {
		return nil, nil
	}
	metadataPath := filepath.Join(c.dingoDataDir, "metadata.sqlite")
	if _, err := os.Stat(metadataPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("governance anchor documents metadata: %w", err)
	}
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(metadataPath))
	if err != nil {
		return nil, fmt.Errorf("open governance anchor metadata: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	for _, table := range []string{"governance_proposal", "offchain_metadata"} {
		has, err := sqliteHasTable(ctx, db, table)
		if err != nil {
			return nil, err
		}
		if !has {
			return nil, nil
		}
	}
	rows, err := db.QueryContext(ctx, `
		SELECT p.tx_hash, p.action_index, p.expires_epoch, m.content
		FROM governance_proposal p
		JOIN offchain_metadata m ON m.url = p.anchor_url AND m.hash = p.anchor_hash
		WHERE p.deleted_slot IS NULL
		  AND m.source_type = 'gov_proposal'
		  AND m.status = 'fetched'
		ORDER BY p.id`)
	if err != nil {
		return nil, fmt.Errorf("query governance anchor documents: %w", err)
	}
	defer rows.Close()

	var docs []AnchorDocument
	for rows.Next() {
		var (
			txHash      nullableBytes
			actionIndex uint32
			expires     uint64
			content     []byte
		)
		if err := rows.Scan(&txHash, &actionIndex, &expires, &content); err != nil {
			return nil, fmt.Errorf("scan governance anchor document: %w", err)
		}
		docs = append(docs, AnchorDocument{
			ActionID:     govActionID(txHash.Bytes, actionIndex),
			ExpiresEpoch: expires,
			Content:      content,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate governance anchor documents: %w", err)
	}
	return docs, nil
}

type govVoteTally struct{ yes, no, abstain int }

// governanceVoteTallies aggregates each proposal's live (non-rolled-back) votes
// into Yes/No/Abstain counts, keyed by governance_proposal.id. A metadata DB
// without the vote table (partially backfilled) yields empty tallies, not an
// error.
func governanceVoteTallies(
	ctx context.Context,
	db *sql.DB,
) (map[uint64]govVoteTally, error) {
	tallies := map[uint64]govVoteTally{}
	hasTable, err := sqliteHasTable(ctx, db, "governance_vote")
	if err != nil {
		return nil, err
	}
	if !hasTable {
		return tallies, nil
	}
	rows, err := db.QueryContext(ctx, `
		SELECT proposal_id, vote, COUNT(*)
		FROM governance_vote
		WHERE deleted_slot IS NULL
		GROUP BY proposal_id, vote`)
	if err != nil {
		return nil, fmt.Errorf("query governance votes: %w", err)
	}
	defer rows.Close()
	unknownVotes := make(map[uint8]int)
	unknownVoteTotal := 0
	for rows.Next() {
		var (
			proposalID uint64
			vote       uint8
			count      int
		)
		if err := rows.Scan(&proposalID, &vote, &count); err != nil {
			return nil, fmt.Errorf("scan governance vote tally: %w", err)
		}
		t := tallies[proposalID]
		switch vote {
		case dingoGovVoteYes:
			t.yes += count
		case dingoGovVoteNo:
			t.no += count
		case dingoGovVoteAbstain:
			t.abstain += count
		default:
			// A vote choice this build does not know about — a Dingo that has
			// added one. Skip it rather than failing the query: this is a
			// read-only browser over node-local data, and erroring here turns
			// one unrecognized vote into a 503 that blanks the whole
			// governance screen. The tally under-reports that vote, which is
			// what every older client does with a newer chain, so it is logged
			// rather than hidden.
			unknownVotes[vote] += count
			unknownVoteTotal += count
			continue
		}
		tallies[proposalID] = t
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate governance votes: %w", err)
	}
	if len(unknownVotes) > 0 {
		slog.Warn(
			"skipping governance votes of unknown kinds",
			"unknown_vote_kinds", unknownVotes,
			"unknown_vote_total", unknownVoteTotal,
		)
	}
	return tallies, nil
}

// sqliteHasTable reports whether a table exists in Dingo's metadata database.
func sqliteHasTable(
	ctx context.Context,
	db *sql.DB,
	name string,
) (bool, error) {
	var exists int
	if err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?
		)`, name,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect %s table: %w", name, err)
	}
	return exists != 0, nil
}

func govActionTypeName(t uint8) string {
	if name, ok := govActionTypeNames[t]; ok {
		return name
	}
	return "unknown"
}

// govActionStatus derives the proposal's lifecycle status from the enacted/
// ratified/expired epoch columns, preferring the most advanced state.
func govActionStatus(enacted, ratified, expired sql.NullInt64) string {
	switch {
	case enacted.Valid:
		return "enacted"
	case expired.Valid:
		return "expired"
	case ratified.Valid:
		return "ratified"
	default:
		return "active"
	}
}

// govActionID renders the CIP-129 bech32 governance action identifier
// (gov_action1…) that explorers key on. It falls back to the txhash#index form
// when the identifier can't be encoded — a non-32-byte tx hash or an index
// beyond CIP-129's one-byte range.
func govActionID(txHash []byte, index uint32) string {
	if len(txHash) == 32 && index <= 255 {
		id := lcommon.GovActionId{GovActionIdx: index}
		copy(id.TransactionId[:], txHash)
		return id.String()
	}
	return fmt.Sprintf("%s#%d", hex.EncodeToString(txHash), index)
}

// DReps returns the delegated representatives the node has indexed, for the
// read-only DRep-directory browser — the governance analogue of Pools. It reads
// the node's paginated GET /api/v0/governance/dreps list over loopback, the
// same stable HTTP contract the rest of this client uses, rather than Dingo's
// private metadata schema. The list is the only source that reports CIP-1694
// retired/expired status and resolved CIP-119 anchor metadata, so the directory
// can tell a deregistered DRep from one that merely stopped voting.
func (c *Client) DReps(ctx context.Context) ([]DRepListItem, error) {
	return getAllPages[DRepListItem](ctx, c, "/api/v0/governance/dreps")
}

// Genesis fetches the network's genesis parameters from the embedded node.
func (c *Client) Genesis(ctx context.Context) (Genesis, error) {
	var out Genesis
	err := c.get(ctx, "/api/v0/genesis", &out)
	return out, err
}

// LatestEpoch fetches the current epoch info from the embedded node.
func (c *Client) LatestEpoch(ctx context.Context) (EpochInfo, error) {
	var out EpochInfo
	err := c.get(ctx, "/api/v0/epochs/latest", &out)
	return out, err
}

// AssetAddresses returns every address currently holding some quantity of
// asset — a Blockfrost-style unit (policy ID concatenated with the hex asset
// name). An asset the node has not seen yields ErrNotFound.
func (c *Client) AssetAddresses(
	ctx context.Context,
	asset string,
) ([]AssetAddress, error) {
	return getAllPages[AssetAddress](
		ctx,
		c,
		"/api/v0/assets/"+asset+"/addresses",
	)
}

// Asset fetches on-chain identity/metadata for a native asset — unit is the
// policy ID concatenated with the hex-encoded asset name, the same "unit"
// used in UTxO amounts — from the node's loopback Blockfrost-compatible API.
// An asset the node has not indexed (never minted, as far as this node has
// seen) yields ErrNotFound.
func (c *Client) Asset(ctx context.Context, unit string) (AssetInfo, error) {
	var out AssetInfo
	if err := c.get(ctx, "/api/v0/assets/"+url.PathEscape(unit), &out); err != nil {
		return out, err
	}
	if len(out.OnchainMetadata) != 0 && string(out.OnchainMetadata) != "null" {
		return out, nil
	}
	metadata, err := c.assetCIP25Metadata(ctx, out.PolicyID, out.AssetName)
	if err != nil {
		if errors.Is(err, context.Canceled) ||
			errors.Is(err, context.DeadlineExceeded) {
			return AssetInfo{}, err
		}
		// Metadata enrichment is optional. A core/partially-backfilled Dingo
		// database may not have the API-mode metadata index yet; that must not
		// turn an otherwise successful asset identity lookup into a failure.
		return out, nil
	}
	if len(metadata) != 0 {
		out.OnchainMetadata = metadata
	}
	return out, nil
}

// assetCIP25Metadata reads the initial mint transaction's label-721 entry for
// an asset from Dingo's local metadata index.
func (c *Client) assetCIP25Metadata(
	ctx context.Context,
	policyID string,
	assetNameHex string,
) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.dingoDataDir == "" {
		return nil, nil
	}
	metadataPath := filepath.Join(c.dingoDataDir, "metadata.sqlite")
	if _, err := os.Stat(metadataPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("asset CIP-25 metadata: %w", err)
	}

	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(metadataPath))
	if err != nil {
		return nil, fmt.Errorf("open asset CIP-25 metadata: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	for _, table := range []string{
		"asset_mint_burn",
		"transaction",
		"transaction_metadata_label",
	} {
		exists, err := sqliteHasTable(ctx, db, table)
		if err != nil {
			return nil, fmt.Errorf(
				"inspect asset CIP-25 metadata index: %w",
				err,
			)
		}
		if !exists {
			return nil, nil
		}
	}

	policyIDBytes, err := hex.DecodeString(policyID)
	if err != nil {
		return nil, fmt.Errorf(
			"decode asset metadata policy ID %q: %w",
			policyID,
			err,
		)
	}
	assetName, err := hex.DecodeString(assetNameHex)
	if err != nil {
		return nil, fmt.Errorf(
			"decode asset metadata name %q: %w",
			assetNameHex,
			err,
		)
	}

	// CIP-25 metadata belongs to the initial mint transaction. A transaction
	// that merely produces an output containing the asset has no authority to
	// replace it.
	var labelJSONString string
	err = db.QueryRowContext(ctx, `
		SELECT metadata.json_value
		FROM transaction_metadata_label AS metadata
		INNER JOIN "transaction" AS mint_tx
			ON mint_tx.id = metadata.transaction_id
		WHERE metadata.label = ? AND mint_tx.hash = (
			SELECT mint.tx_hash
			FROM asset_mint_burn AS mint
			WHERE mint.policy_id = ? AND mint.name = ?
			ORDER BY mint.slot ASC, mint.tx_index ASC, mint.id ASC
			LIMIT 1
		)
		LIMIT 1`,
		cip25MetadataLabel,
		policyIDBytes,
		assetName,
	).Scan(&labelJSONString)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query asset CIP-25 metadata: %w", err)
	}
	return extractCIP25AssetMetadata(
		json.RawMessage(labelJSONString),
		policyID,
		assetNameHex,
	), nil
}

func extractCIP25AssetMetadata(
	labelJSON json.RawMessage,
	policyID string,
	assetNameHex string,
) json.RawMessage {
	var label map[string]json.RawMessage
	if err := json.Unmarshal(labelJSON, &label); err != nil {
		return nil
	}
	var assets map[string]json.RawMessage
	if err := json.Unmarshal(label[policyID], &assets); err != nil {
		return nil
	}

	// CIP-25 v2 uses the asset-name bytes (rendered as hex by Dingo's metadata
	// codec); v1 commonly uses the UTF-8 asset name. Accept both spellings.
	candidates := []string{assetNameHex}
	if assetName, err := hex.DecodeString(assetNameHex); err == nil {
		candidates = append(candidates, string(assetName))
	}
	for _, candidate := range candidates {
		metadata := assets[candidate]
		if len(metadata) == 0 || string(metadata) == "null" {
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(metadata, &object) == nil {
			return append(json.RawMessage(nil), metadata...)
		}
	}
	return nil
}
