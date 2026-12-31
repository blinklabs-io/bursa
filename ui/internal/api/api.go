// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	bursa "github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/ui/internal/activity"
	"github.com/blinklabs-io/bursa/ui/internal/chain"
	"github.com/blinklabs-io/bursa/ui/internal/cip204"
	"github.com/blinklabs-io/bursa/ui/internal/connector"
	"github.com/blinklabs-io/bursa/ui/internal/contacts"
	"github.com/blinklabs-io/bursa/ui/internal/dex"
	"github.com/blinklabs-io/bursa/ui/internal/diagnostics"
	"github.com/blinklabs-io/bursa/ui/internal/handle"
	"github.com/blinklabs-io/bursa/ui/internal/keystore"
	"github.com/blinklabs-io/bursa/ui/internal/multisig"
	"github.com/blinklabs-io/bursa/ui/internal/nft"
	"github.com/blinklabs-io/bursa/ui/internal/poolops"
	"github.com/blinklabs-io/bursa/ui/internal/remotesubmit"
	"github.com/blinklabs-io/bursa/ui/internal/spend"
	"github.com/blinklabs-io/bursa/ui/internal/supervisor"
	"github.com/blinklabs-io/bursa/ui/internal/survey"
	"github.com/blinklabs-io/bursa/ui/internal/vault"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
)

// Statuser is the minimal view the API needs of the supervisor.
type Statuser interface {
	Status() supervisor.Status
}

// maxRequestBodyBytes bounds JSON requests handled by the loopback UI API.
// Transaction and witness payloads are represented as strings, so the limit
// is shared by the regular API and connector routes rather than guessed per
// handler.
const maxRequestBodyBytes = 1 << 20

// Wallet is the read-only wallet surface the API exposes: it serves views for
// the active wallet. SetAccount binds the active wallet's read-only account
// (pushed by the vault on unlock/activate/add).
type Wallet interface {
	// SetAccount(nil) clears the active account binding.
	SetAccount(acct *wallet.Account) error
	Balance(ctx context.Context) (wallet.Balance, error)
	// BalanceForAccount aggregates the balance of an explicitly supplied account
	// (not necessarily the bound one) — used to summarize each account in the
	// multi-account listing without rebinding.
	BalanceForAccount(
		ctx context.Context,
		acct *wallet.Account,
	) (wallet.Balance, error)
	// LocalAddresses returns the derived receive window without consulting the
	// node, so Receive remains available during startup and bootstrap.
	LocalAddresses() (wallet.AddressView, error)
	Addresses(ctx context.Context) (wallet.AddressView, error)
	Transactions(ctx context.Context) ([]wallet.Tx, error)
	// TransactionDetail returns the drill-down view (inputs/outputs, every
	// asset delta) of one transaction in the history; chain.ErrNotFound when
	// the node has no record of hash.
	TransactionDetail(ctx context.Context, hash string) (wallet.TxDetail, error)
	Delegation(ctx context.Context) (wallet.DelegationView, error)
	// Rewards returns the per-epoch stake-reward history for the active
	// wallet's stake address (read node-locally, like Delegation).
	Rewards(ctx context.Context) (wallet.RewardHistory, error)
}

// Spender is the spending surface the API exposes for the active wallet:
// building a send for preview, confirming it (decrypt seed → sign → submit),
// CIP-8/CIP-30 message signing, and building staking/governance delegation
// transactions (which Confirm signs + submits through the same path as a send).
// SetAccount binds the active wallet (pushed by the vault); the seed is
// decrypted via the vault under the wallet's spending password at confirm/sign
// time.
type Spender interface {
	// SetAccount("", nil) clears the active wallet binding and pending sends.
	SetAccount(id string, acct *wallet.Account)
	Build(ctx context.Context, req spend.SendRequest) (spend.Preview, error)
	Confirm(
		ctx context.Context,
		pendingID, password string,
	) (spend.TxResult, error)
	SignData(
		addr string,
		message []byte,
		password string,
	) (signatureHex, keyHex string, err error)
	VerifyData(
		signatureHex, keyHex string,
		message []byte,
		hashed bool,
		expectedAddress string,
	) (valid bool, address string, err error)
	ExportUnsigned(pendingID string) (spend.UnsignedTx, error)
	SignTx(
		unsignedTxCBOR, password string,
		requiredSigners []string,
	) (spend.Witness, error)
	SubmitSigned(
		ctx context.Context,
		unsignedTxCBOR, witnessCBOR string,
	) (spend.TxResult, error)
	BuildDelegation(
		ctx context.Context,
		req spend.DelegationRequest,
	) (spend.DelegationPreview, error)
	HardwareSignRequest(pendingID string) (spend.HardwareSignRequest, error)
	// SignDataHardwareRequest resolves the seedless CIP-1852 paths + network a
	// hardware device needs to sign a CIP-8 message for one of the wallet's own
	// receive addresses.
	SignDataHardwareRequest(addr string) (spend.HardwareSignDataRequest, error)
	// DecodeTx, CosignTx, and SubmitTxCbor back the "import transaction" flow:
	// a user pastes a full tx CBOR built elsewhere (e.g. by a DApp or another
	// wallet) to inspect it, add this wallet's witness(es), and broadcast it.
	DecodeTx(ctx context.Context, txCbor string) (spend.TxSummary, error)
	CosignTx(
		ctx context.Context,
		txCbor, password string,
		partialSign bool,
	) (spend.CosignResult, error)
	SubmitTxCbor(ctx context.Context, txCbor string) (spend.TxResult, error)
}

// NodeLookup is the node-backed verification/lookup surface the wallet uses to
// confirm a pasted pool or DRep ID exists, resolve ADA Handles, and read native
// asset identity/metadata. Handle fallback traffic uses the separate,
// consent-gated ExternalHandleResolver; *chain.Client satisfies this interface.
type NodeLookup interface {
	Pool(ctx context.Context, poolID string) (chain.PoolInfo, error)
	// Pools returns the node's full stake-pool directory (from
	// /pools/extended) for the read-only browse/search screen.
	Pools(ctx context.Context) ([]chain.PoolInfo, error)
	DRep(ctx context.Context, drepID string) (chain.DRepInfo, error)
	// GovernanceActions returns the Conway governance actions (proposals) the
	// node has recorded, for the read-only governance-action browser.
	GovernanceActions(ctx context.Context) ([]chain.GovernanceAction, error)
	// DReps returns the node's full DRep directory (its paginated
	// /governance/dreps list) for the read-only browse/search screen.
	DReps(ctx context.Context) ([]chain.DRepListItem, error)
	AssetAddresses(
		ctx context.Context,
		asset string,
	) ([]chain.AssetAddress, error)
	// Asset returns on-chain identity/metadata for a native asset (unit =
	// policy ID + hex asset name). Most assets have no indexed on-chain
	// metadata today (see chain.AssetInfo) — the Portfolio screen falls back
	// to the raw unit/quantity when it is absent.
	Asset(ctx context.Context, unit string) (chain.AssetInfo, error)
}

// Vault is the encrypted multi-wallet store the API drives. It owns the wallet
// list and the active-wallet selection; the API pushes the active wallet's
// account onto the Wallet/Spender services whenever it changes.
type Vault interface {
	Exists() bool
	Locked() bool
	WalletCount() int
	Create(vaultPassword string) error
	Unlock(vaultPassword string) ([]vault.WalletMeta, error)
	Lock()
	Wallets() ([]vault.WalletMeta, error)
	AddWallet(
		name, mnemonic, network, vaultPassword, spendPassword string,
		windowN int,
	) (vault.WalletMeta, error)
	ImportWallet(
		name, mnemonic, network, vaultPassword, spendPassword string,
		windowN int,
	) (vault.WalletMeta, error)
	ImportWalletMnemonicBytes(
		name string,
		mnemonic []byte,
		network, vaultPassword, spendPassword string,
		windowN int,
	) (vault.WalletMeta, error)
	AddHardwareWallet(
		name, accountXpubBech32, network, vaultPassword string,
		accountIndex uint32,
		windowN int,
	) (vault.WalletMeta, error)
	AddScriptWallet(
		id, name, network string,
		script vault.ScriptMeta,
		vaultPassword string,
	) (vault.WalletMeta, error)
	RemoveWallet(id, vaultPassword string) error
	SetActive(id string) (vault.WalletMeta, error)
	Active() (vault.WalletMeta, error)
	// Multi-account (BIP44 account switching) for the active/bound wallet.
	AddAccount(
		id, vaultPassword, spendPassword string,
		accountIndex uint32,
		windowN int,
	) (vault.WalletMeta, error)
	SelectAccount(id string, accountIndex uint32) (vault.WalletMeta, error)
	// TPM feature: machine-binding of the at-rest vault.
	TPMStatus() vault.TPMStatusInfo
	EnableTPM(vaultPassword string, pcrBound bool) error
	DisableTPM(vaultPassword string) error
}

// tpmStatusResponse is the GET /vault/tpm/status response.
type tpmStatusResponse struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	Enabled   bool   `json:"enabled"`
	PCRBound  bool   `json:"pcrBound"`
}

func toTPMStatusResponse(info vault.TPMStatusInfo) tpmStatusResponse {
	return tpmStatusResponse{
		Available: info.Available,
		Reason:    info.Reason,
		Enabled:   info.Enabled,
		PCRBound:  info.PCRBound,
	}
}

// LegacyKeystore is the old single-wallet encrypted mnemonic store. It is
// accepted only for explicit migration into the vault when vault.json is absent.
type LegacyKeystore interface {
	Exists() bool
	Unlock(password string) ([]byte, error)
}

// Diagnostics is the node-local diagnostics surface: a point-in-time report
// (versions, network, sync, peers, listen ports, uptime, log path) and a log
// export. It is entirely node-local (no external calls), so it needs no
// external-consent gate. May be nil, in which case the /diagnostics routes are
// not registered.
type Diagnostics interface {
	Report(ctx context.Context) diagnostics.Report
	// LogAvailable reports whether an exportable log file exists.
	LogAvailable() bool
	// WriteLogsZip streams the log file(s) as a zip archive to w.
	WriteLogsZip(w io.Writer) error
}

// Activity is the node-local wallet-activity detector the API polls: each call
// returns only the events (incoming funds / stake rewards) that appeared since
// the previous call for the active wallet. SetActive rebinds it to the active
// wallet (pushed by the same bind/clear points as the read services) so its
// dedup baseline follows the wallet in view. May be nil, in which case the
// /wallet/activity route is not registered.
type Activity interface {
	SetActive(walletID string)
	Poll(ctx context.Context) ([]activity.Event, error)
}

type handlerOptions struct {
	legacy          LegacyKeystore
	connector       *connector.Service
	approvals       *connector.Service
	remoteSubmit    *remotesubmit.Service
	nfts            NFTs
	diagnostics     Diagnostics
	migrateScripts  ScriptMigrator
	activity        Activity
	surveys         Surveys
	answers         GovernanceAnswers
	autoLockRuntime autoLockRuntime
	externalHandles ExternalHandleResolver
}

// ScriptMigrator moves saved multi-signature accounts out of the standalone
// store and into the vault, returning how many it moved.
//
// It runs on unlock, the only point where the vault password is in hand. It
// reports a count rather than an error on purpose: a migration that cannot run
// must never fail the unlock — the store is left intact and the accounts are
// still there to move next time, which beats refusing entry to a wallet over a
// housekeeping step. Reporting the failure is the migrator's own job, since it
// is constructed where a logger exists and this package has none.
type ScriptMigrator func(vaultPassword string) int

type HandlerOption func(*handlerOptions)

func WithLegacyKeystore(ks LegacyKeystore) HandlerOption {
	return func(o *handlerOptions) {
		o.legacy = ks
	}
}

// WithConnector enables the opt-in CIP-30/CIP-95 connector routes and keeps
// the connector backend bound to the currently active wallet.
func WithConnector(svc *connector.Service) HandlerOption {
	return func(o *handlerOptions) {
		o.connector = svc
	}
}

// WithRemoteSubmission enables the local control routes for a separately
// hosted, TLS-only transaction submission listener. approvals is the shared
// consent queue used by the wallet UI.
func WithRemoteSubmission(
	svc *remotesubmit.Service,
	approvals *connector.Service,
) HandlerOption {
	return func(o *handlerOptions) {
		o.remoteSubmit = svc
		o.approvals = approvals
	}
}

// WithNFTs enables the optional NFT discovery and media endpoints.
func WithNFTs(nfts NFTs) HandlerOption {
	return func(cfg *handlerOptions) { cfg.nfts = nfts }
}

// WithDiagnostics enables the node-local diagnostics + log-export endpoints.
func WithDiagnostics(d Diagnostics) HandlerOption {
	return func(cfg *handlerOptions) { cfg.diagnostics = d }
}

// WithScriptMigration runs the multi-signature store migration on unlock. The
// caller supplies the closure because only it knows both the vault and the
// store path.
func WithScriptMigration(m ScriptMigrator) HandlerOption {
	return func(cfg *handlerOptions) { cfg.migrateScripts = m }
}

// WithActivity enables the node-local wallet-activity polling endpoint
// (GET /wallet/activity) and keeps the detector bound to the active wallet.
func WithActivity(a Activity) HandlerOption {
	return func(cfg *handlerOptions) { cfg.activity = a }
}

// WithSurveys enables the CIP-179 survey routes.
func WithSurveys(sv Surveys) HandlerOption {
	return func(cfg *handlerOptions) { cfg.surveys = sv }
}

// WithGovernanceAnswers enables the CIP-204 holder answer route.
func WithGovernanceAnswers(a GovernanceAnswers) HandlerOption {
	return func(cfg *handlerOptions) { cfg.answers = a }
}

// WithExternalHandleResolver enables the fixed-service Handle fallback. The
// route still requires both the persisted opt-in and per-name consent.
func WithExternalHandleResolver(resolver ExternalHandleResolver) HandlerOption {
	return func(cfg *handlerOptions) { cfg.externalHandles = resolver }
}

// Handler serves the wallet control surface and owns its server-side vault
// idle deadline.
type Handler struct {
	http.Handler
	autoLock *autoLockController
}

// CheckAutoLock expires an idle deadline that elapsed while the process was
// suspended. Mobile lifecycle callbacks call this on foreground resume.
func (h *Handler) CheckAutoLock() {
	h.autoLock.Check()
}

// SettingsController is the user-facing app-settings surface. It exposes the
// persisted lean-node (history-expiry) profile and whether a node restart is
// still needed for the persisted value to take effect (history expiry is a
// node-construction option, applied only at node start), plus the idle
// auto-lock timeout. It is decoupled from the storage and supervisor packages
// so the API can be tested with a fake.
type SettingsController interface {
	HistoryExpiry() bool
	SetHistoryExpiry(enabled bool) error
	// HistoryExpiryRestartRequired reports whether the running node was built
	// with a different history-expiry value than what is now persisted (so the
	// change has not taken effect yet).
	HistoryExpiryRestartRequired() bool
	// AutoLockMinutes reports the persisted idle auto-lock timeout in minutes;
	// 0 means "Off" (auto-lock disabled). The control surface owns enforcement;
	// no node behaviour depends on it, so unlike history-expiry it never needs a
	// restart to take effect.
	AutoLockMinutes() int
	// SetAutoLockMinutes persists the idle auto-lock timeout. It rejects any
	// value outside the offered set (see settings.AutoLockOptions).
	SetAutoLockMinutes(minutes int) error
	// Notifications reports whether node-local wallet-activity notifications are
	// enabled (default off until the user opts in). Like auto-lock it is a pure
	// client-side/UI preference — no node behaviour depends on it.
	Notifications() bool
	// SetNotifications persists the wallet-activity notification preference.
	SetNotifications(enabled bool) error
	// ExternalHandleLookup controls whether the UI may offer the optional
	// external fallback. Every disclosed name requires separate consent.
	ExternalHandleLookup() bool
	SetExternalHandleLookup(enabled bool) error
	// RecoverNode removes only the embedded node's sync database and starts a
	// fresh sync. The implementation owns the node lifecycle and data boundary.
	RecoverNode() error
}

// ExternalHandleResolver is the narrow external lookup surface. Production
// uses handle.APIResolver; tests supply a fake without network access.
type ExternalHandleResolver interface {
	// Supports reports whether the service can answer for network, so the UI
	// never asks for consent to a lookup that is refused before it is sent.
	Supports(network string) bool
	Resolve(
		ctx context.Context,
		network, input string,
	) (name, address string, err error)
}

// autoLockOptions are the only accepted auto-lock timeouts (minutes; 0 = Off).
// Mirrors settings.AutoLockOptions — duplicated here (like the frontend's
// MIN_PASSWORD_LEN mirroring keystore.MinPasswordLen) so this package stays
// decoupled from the settings package and can be exercised with a fake. Also
// mirrored a third time in the frontend's AUTO_LOCK_OPTIONS
// (web/src/screens/Settings.tsx). TestAutoLockOptionsMatchesSettingsPackage in
// api_test.go guards this set against settings.AutoLockOptions drifting apart;
// keep the frontend list in sync by hand.
var autoLockOptions = map[int]bool{
	0:  true,
	1:  true,
	5:  true,
	15: true,
	30: true,
}

// Contacts is the local-only address-book surface: a per-instance store of
// saved recipient addresses (a friendly name, a Cardano address, and an
// optional note). It is pure on-device storage: CRUD only, no lookups against
// any external service. Upsert creates a new contact when Entry.ID is empty,
// or updates the contact with that ID when it matches an existing one.
type Contacts interface {
	List() []contacts.Entry
	Upsert(entry contacts.Entry) (contacts.Entry, error)
	Delete(id string) error
}

// PoolOps is the Stake Pool Operations surface the API exposes. Credential
// generation and seed-derived certificate/opcert building need the active
// wallet + spending password; the air-gap builders (pool ID, opcert payload /
// assembly, metadata, air-gap registration cert) need neither. Submission
// (registration, update, retirement) needs a synced node. It operates on the active wallet.
type PoolOps interface {
	// SetAccount binds the active wallet (both its ID and its read-only account)
	// so pool operations always derive credentials from the same wallet whose
	// account is in use. Passing an empty id and nil acct clears the binding.
	SetAccount(id string, acct *wallet.Account)
	Credentials(password string) (poolops.Credentials, error)
	KESPeriod(ctx context.Context) (poolops.KESPeriodInfo, error)
	IssueOpCert(
		password string,
		kesIndex uint32,
		issueNumber, kesPeriod uint64,
	) (poolops.OpCert, error)
	RotateKES(
		password string,
		newKESIndex uint32,
		prevIssueNumber, kesPeriod uint64,
	) (poolops.OpCert, error)
	OpCertPayload(
		kesVKeyHex string,
		issueNumber, kesPeriod uint64,
	) (poolops.OpCertPayload, error)
	AssembleOpCert(
		coldVKeyHex, kesVKeyHex, signatureHex string,
		issueNumber, kesPeriod uint64,
	) (poolops.OpCert, error)
	BuildMetadata(in poolops.MetadataInput) (poolops.MetadataResult, error)
	PoolIDFromColdVKey(coldVKeyHex string) (poolID, poolIDHex string, err error)
	BuildRegistrationFromSeed(
		password string,
		p poolops.RegistrationParams,
	) (poolops.CertResult, error)
	BuildRegistrationAirGap(
		p poolops.AirGapRegistrationParams,
	) (poolops.CertResult, error)
	BuildRetirementCert(
		password, coldVKeyHex string,
		epoch uint64,
	) (poolops.CertResult, error)
	SubmitRetirement(
		ctx context.Context,
		password string,
		epoch uint64,
	) (poolops.TxResult, error)
	SubmitRegistration(
		ctx context.Context,
		password string,
		p poolops.RegistrationParams,
	) (poolops.RegistrationTxResult, error)
}

// DexQuoter is the node-local DEX surface: pool prices and best-pool swap
// quotes, computed entirely from the embedded node (no external service).
type DexQuoter interface {
	Pools(ctx context.Context) ([]dex.Pool, error)
	Quote(
		ctx context.Context,
		assetIn, assetOut string,
		amountIn uint64,
	) (dex.Quote, error)
}

// MultiSig is the native multi-signature surface the API exposes: reading saved
// multi-sig accounts, composing a policy into a script, sharing the wallet's own
// CIP-1854 participant key, and the spend flow (balance/build/sign/submit)
// against an account's script address.
//
// Creating and removing accounts are NOT here: those accounts are vault wallets
// now, so they are added and removed through the vault's own wallet flows,
// which is also where the vault password legitimately lives.
type MultiSig interface {
	List() ([]multisig.Account, error)
	Get(id string) (multisig.Account, error)
	Compose(req multisig.CreateRequest) (multisig.Account, error)
	MyKey(password string) (multisig.MyKey, error)
	Balance(ctx context.Context, id string) (string, error)
	Build(
		ctx context.Context,
		id string,
		req multisig.BuildRequest,
	) (multisig.UnsignedTx, error)
	Sign(unsignedTxCBOR, password string) (multisig.Witness, error)
	Submit(
		ctx context.Context,
		id, unsignedTxCBOR string,
		witnessCBORs []string,
	) (multisig.TxResult, error)
	// InspectTx, CosignImported, and SubmitImported back the import-tx routes'
	// classification/dispatch (decode-tx/cosign-tx/submit-tx): see
	// importDecode, importCosign, and importSubmit below.
	InspectTx(txCbor string) (multisig.TxInfo, error)
	CosignImported(txCbor, password string) (multisig.CosignResult, error)
	SubmitImported(
		ctx context.Context,
		txCbor string,
	) (multisig.TxResult, error)
}

type decimalUint64 uint64

func (n *decimalUint64) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		return errors.New("expected unsigned integer")
	}
	if raw[0] == '"' {
		unquoted, err := strconv.Unquote(raw)
		if err != nil {
			return fmt.Errorf("invalid quoted unsigned integer: %w", err)
		}
		raw = strings.TrimSpace(unquoted)
	}
	if raw == "" {
		return errors.New("expected unsigned integer")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return errors.New("expected unsigned integer")
		}
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("unsigned integer out of range: %w", err)
	}
	*n = decimalUint64(v)
	return nil
}

type poolRegistrationRequest struct {
	Pledge        decimalUint64   `json:"pledge"`
	Cost          decimalUint64   `json:"cost"`
	MarginNum     int64           `json:"margin_num"`
	MarginDenom   int64           `json:"margin_denom"`
	RewardAddress string          `json:"reward_address,omitempty"`
	Owners        []string        `json:"owners,omitempty"`
	Relays        []poolops.Relay `json:"relays,omitempty"`
	MetadataURL   string          `json:"metadata_url,omitempty"`
	MetadataHash  string          `json:"metadata_hash,omitempty"`
	ColdVKeyHex   string          `json:"cold_vkey_hex,omitempty"`
}

func (r poolRegistrationRequest) params() poolops.RegistrationParams {
	return poolops.RegistrationParams{
		Pledge:        uint64(r.Pledge),
		Cost:          uint64(r.Cost),
		MarginNum:     r.MarginNum,
		MarginDenom:   r.MarginDenom,
		RewardAddress: r.RewardAddress,
		Owners:        r.Owners,
		Relays:        r.Relays,
		MetadataURL:   r.MetadataURL,
		MetadataHash:  r.MetadataHash,
		ColdVKeyHex:   r.ColdVKeyHex,
	}
}

type poolRegistrationSeedRequest struct {
	Password string `json:"password"`
	poolRegistrationRequest
}

type poolRegistrationAirGapRequest struct {
	poolRegistrationRequest
	VRFKeyHashHex string `json:"vrf_key_hash_hex"`
}

// handleInfo mirrors GET /wallet/handle/{name}: a node-verified ADA Handle
// resolution. Handle is the bare name (no leading '$'); Address is the
// bech32 payment address currently holding the handle NFT.
type handleInfo struct {
	Handle  string `json:"handle"`
	Address string `json:"address"`
	Source  string `json:"source,omitempty"`
}

// NFTs is the optional NFT discovery and media surface.
type NFTs interface {
	List(ctx context.Context) ([]nft.NFT, error)
	ServeImage(ctx context.Context, w http.ResponseWriter, unit string)
	Enabled() bool
	SetEnabled(enabled bool) error
}

// Surveys is the node-backed CIP-179 survey surface: discovery and tallies, and
// the builders that turn a response, a new survey or a cancellation into a
// pending transaction confirmed through the spend flow. *survey.Service
// satisfies it.
type Surveys interface {
	List(ctx context.Context) ([]survey.Summary, error)
	Get(ctx context.Context, id string) (survey.Detail, error)
	Respond(
		ctx context.Context,
		req survey.RespondRequest,
	) (spend.Preview, error)
	Create(ctx context.Context, req survey.CreateRequest) (spend.Preview, error)
	Cancel(ctx context.Context, req survey.CancelRequest) (spend.Preview, error)
	// Reveal unseals a sealed survey's responses with the drand beacon for its
	// reveal round. Fetching that beacon from a relay needs the caller's consent.
	Reveal(ctx context.Context, req survey.RevealRequest) (survey.Detail, error)
}

// GovernanceAnswers builds CIP-204 holder answers on governance actions into a
// pending transaction confirmed through the spend flow. *cip204.Service
// satisfies it.
type GovernanceAnswers interface {
	Build(ctx context.Context, req cip204.AnswerRequest) (spend.Preview, error)
}

const defaultWindow = 20

// statusResponse is the GET /status response: the supervisor's node snapshot
// plus the network the embedded node runs on. The node runs exactly one
// network, so the SPA sources it from here rather than letting the user pick.
type statusResponse struct {
	supervisor.Status
	Network string `json:"network"`
}

// vaultStatus is the GET /vault/status response.
type vaultStatus struct {
	Exists         bool `json:"exists"`
	Locked         bool `json:"locked"`
	WalletCount    int  `json:"wallet_count"`
	LegacyKeystore bool `json:"legacy_keystore"`
}

// walletView is the API representation of a vault wallet: the read-only fields a
// client needs to list and bind wallets. The encrypted seed is never exposed.
type walletView struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Network      string           `json:"network"`
	StakeAddress string           `json:"stake_address"`
	Addresses    []string         `json:"addresses"`
	Active       bool             `json:"active"`
	Type         vault.WalletType `json:"type"`
	// Accounts lists every derived BIP44 account of this wallet (index-ordered).
	// ActiveAccountIndex marks which one the read/spend endpoints are bound to.
	// StakeAddress/Addresses above reflect that active account.
	Accounts           []accountSummary `json:"accounts"`
	ActiveAccountIndex uint32           `json:"active_account_index"`
	// MultiSig is set only on a multi-signature wallet. The SPA needs the policy
	// and script address to build a spend from it, since that flow collects
	// co-signer witnesses rather than signing with a local seed.
	MultiSig *multisig.Account `json:"multisig,omitempty"`
	// Set instead of MultiSig when the stored policy will not decode, so the SPA
	// can state the record is corrupt rather than infer a spend flow that does
	// not exist.
	MultiSigError string `json:"multisig_error,omitempty"`
}

// accountSummary is the per-account entry in a wallet view / accounts listing:
// the CIP-1852 index, a display label, the account's stake address and first
// receive address, whether it is the active account, and (only in the balances
// listing) a balance summary.
type accountSummary struct {
	Index        uint32          `json:"index"`
	Label        string          `json:"label"`
	StakeAddress string          `json:"stake_address"`
	FirstAddress string          `json:"first_address"`
	Active       bool            `json:"active"`
	Balance      *wallet.Balance `json:"balance,omitempty"`
}

func accountLabel(index uint32) string {
	return fmt.Sprintf("Account #%d", index)
}

func toAccountSummary(acct *wallet.Account, activeIndex uint32) accountSummary {
	s := accountSummary{
		Index:        acct.AccountIndex,
		Label:        accountLabel(acct.AccountIndex),
		StakeAddress: acct.StakeAddress,
		Active:       acct.AccountIndex == activeIndex,
	}
	if len(acct.ReceiveAddresses) > 0 {
		s.FirstAddress = acct.ReceiveAddresses[0]
	}
	return s
}

func toWalletView(w vault.WalletMeta, activeID string) walletView {
	// Wallet records persisted before hardware-wallet support carry no type.
	// The vault only ever creates full or hardware wallets (both set the type
	// explicitly), so an absent type is always a legacy full (seed-backed)
	// wallet. Normalize it here — the single point where wallet metadata
	// becomes SPA-facing — so upgraded vaults keep Send/Sign enabled.
	walletType := w.Type
	if walletType == "" {
		walletType = vault.WalletTypeFull
	}
	v := walletView{
		ID:                 w.ID,
		Name:               w.Name,
		Network:            w.Network,
		Active:             w.ID == activeID,
		Type:               walletType,
		ActiveAccountIndex: w.ActiveAccountIndex,
		Accounts:           []accountSummary{},
	}
	// StakeAddress/Addresses reflect the ACTIVE account (multi-account switching)
	// so the SPA's address/stake views follow the selection.
	if active := w.ActiveAccount(); active != nil {
		v.StakeAddress = active.StakeAddress
		v.Addresses = active.ReceiveAddresses
	}
	if w.IsScript() {
		var policy multisig.Policy
		// A policy that will not parse is a corrupt record rather than a fatal
		// one: the wallet still lists and receives. But the SPA decides HOW to
		// spend from this field, so leaving it silently nil on a wallet still
		// typed multi_signature would send it down the seed-based flow. Say so
		// instead.
		if err := json.Unmarshal(w.Script.Policy, &policy); err != nil {
			v.MultiSigError = "This account's signing policy could not be read, so it cannot spend. Its funds are safe."
		} else {
			v.MultiSig = &multisig.Account{
				ID:            w.ID,
				Label:         w.Name,
				Network:       w.Network,
				Policy:        policy,
				ScriptCBOR:    w.Script.ScriptCBOR,
				ScriptAddress: w.Script.ScriptAddress,
			}
		}
	}
	for _, acct := range w.AccountList() {
		if acct == nil {
			continue
		}
		v.Accounts = append(
			v.Accounts,
			toAccountSummary(acct, w.ActiveAccountIndex),
		)
	}
	return v
}

// NewHandler returns the authenticated loopback control-surface mux. The
// non-empty sessionToken protects every control route; network is the network
// the embedded node runs on; wallet requests must match it (or omit it). vlt is
// the encrypted multi-wallet store; the API pushes the active wallet onto wl/sp
// whenever the selection changes. settings exposes user-facing app settings
// (the lean-node profile). cb is the local-only address-book store. lookup
// verifies pasted pool/DRep IDs, resolves ADA Handles, and reads native-asset
// metadata through the node (may be nil, in which case those endpoints report
// unavailable). po is the Stake
// Pool Operations surface. dx optionally enables node-local DEX routes. ms is
// the native multi-signature surface (may be nil, in which case the multi-sig
// routes are not registered). spa is the embedded SPA, registered as the
// catch-all so the specific API routes take precedence on the mux.
func NewHandler(
	sessionToken string,
	st Statuser,
	vlt Vault,
	wl Wallet,
	sp Spender,
	settings SettingsController,
	cb Contacts,
	lookup NodeLookup,
	po PoolOps,
	dx DexQuoter,
	ms MultiSig,
	network string,
	spa http.Handler,
	opts ...HandlerOption,
) *Handler {
	cfg := handlerOptions{}
	for _, opt := range opts {
		opt(&cfg)
	}
	nfts := cfg.nfts
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(
			w,
			http.StatusOK,
			statusResponse{Status: st.Status(), Network: network},
		)
	})

	// Node diagnostics + log export. Deliberately UNGATED (like /status): a
	// diagnostics view must work in every node state — especially while syncing,
	// bootstrapping, or after an error, which is exactly when a user reaches for
	// it. It is node-local only (no external calls), so there is no
	// external-consent gate; the control-session and same-origin guards wrapping
	// the whole mux still apply. Like /status, these routes are intentionally not
	// vault-unlock gated: they expose only node/process telemetry (never key
	// material), and must work before/without a wallet being unlocked. Registered
	// only when a Diagnostics provider is supplied.
	if cfg.diagnostics != nil {
		diag := cfg.diagnostics
		mux.HandleFunc(
			"GET /diagnostics",
			func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, http.StatusOK, diag.Report(r.Context()))
			},
		)
		// GET /diagnostics/logs streams the wallet's log file(s) as a zip for a
		// browser download. 404 when there is no log file to export (e.g. the
		// wallet is not configured to write logs to a file).
		mux.HandleFunc(
			"GET /diagnostics/logs",
			func(w http.ResponseWriter, _ *http.Request) {
				if !diag.LogAvailable() {
					writeJSON(
						w,
						http.StatusNotFound,
						map[string]string{"error": "log export unavailable"},
					)
					return
				}
				w.Header().Set("Content-Type", "application/zip")
				w.Header().
					Set("Content-Disposition", `attachment; filename="bursa-wallet-logs.zip"`)
				// Headers are committed before streaming; a mid-stream write error
				// (rare — existence was just checked) truncates the download rather
				// than rewriting the status, which is the best a stream can do.
				_ = diag.WriteLogsZip(w)
			},
		)
	}

	// bindMu serializes every rebind and clear. Each one touches the connector,
	// wallet, spend and pool services in sequence; two interleaved could leave
	// the services on one wallet and the connector identity on another.
	var bindMu sync.Mutex
	sameAccount := func(a, b *wallet.Account) bool {
		if a == nil || b == nil {
			return a == b
		}
		return a.AccountIndex == b.AccountIndex
	}
	// bindActive pushes the active wallet's read-only account onto the read and
	// spend services so existing endpoints operate on it. Called after unlock,
	// activate, and add.
	bindActive := func(w vault.WalletMeta) {
		// Bind the wallet's ACTIVE account (multi-account selection), not merely
		// the canonical index-0 account, so reads/spends follow the switch.
		acct := w.ActiveAccount()
		bindMu.Lock()
		defer bindMu.Unlock()
		// The vault was mutated before this call took bindMu, so a newer rebind
		// or lock may have run since. Binding a stale wallet would leave the
		// services on it while the vault is on another.
		if cur, err := vlt.Active(); err != nil || cur.ID != w.ID ||
			!sameAccount(cur.ActiveAccount(), acct) {
			return
		}
		// Connector operations call the wallet and spend services, so the
		// connector drops the old identity before they switch and takes the new
		// one after. Otherwise a grant for the previous wallet authorizes reads
		// and signatures against the next one in between. Clearing waits for
		// in-flight connector operations, which hold the identity read lock.
		if cfg.connector != nil {
			cfg.connector.SetActiveAccount("", nil)
		}
		if acct == nil {
			return
		}
		_ = wl.SetAccount(acct)
		sp.SetAccount(w.ID, acct)
		// Pool operations run on the same active wallet; attach both the wallet
		// ID and its account so the SPO toolkit always derives credentials from
		// the wallet whose account data is current.
		if po != nil {
			po.SetAccount(w.ID, acct)
		}
		if cfg.connector != nil {
			cfg.connector.SetActiveAccount(w.ID, acct)
		}
		// Rebind the activity detector so its dedup baseline follows the wallet
		// currently in view (a wallet switch re-primes against the new history).
		if cfg.activity != nil {
			cfg.activity.SetActive(w.ID)
		}
	}
	clearActive := func() {
		bindMu.Lock()
		defer bindMu.Unlock()
		if cfg.connector != nil {
			cfg.connector.SetActiveAccount("", nil)
		}
		_ = wl.SetAccount(nil)
		sp.SetAccount("", nil)
		if po != nil {
			po.SetAccount("", nil)
		}
		if cfg.activity != nil {
			cfg.activity.SetActive("")
		}
	}
	autoLockRuntime := cfg.autoLockRuntime
	if autoLockRuntime.now == nil || autoLockRuntime.afterFunc == nil {
		autoLockRuntime = defaultAutoLockRuntime()
	}
	autoLock := newAutoLockController(
		vlt,
		settings,
		clearActive,
		autoLockRuntime,
	)
	legacyAvailable := func() bool {
		return !vlt.Exists() && cfg.legacy != nil && cfg.legacy.Exists()
	}

	// --- Vault lifecycle -----------------------------------------------------

	mux.HandleFunc(
		"GET /vault/status",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, vaultStatus{
				Exists:         vlt.Exists(),
				Locked:         vlt.Locked(),
				WalletCount:    vlt.WalletCount(),
				LegacyKeystore: legacyAvailable(),
			})
		},
	)

	mux.HandleFunc("POST /vault", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(
				w,
				http.StatusBadRequest,
				map[string]string{"error": "invalid JSON body"},
			)
			return
		}
		if !requirePassword(w, req.Password) {
			return
		}
		if err := vlt.Create(req.Password); err != nil {
			serve(w, struct{}{}, err)
			return
		}
		clearActive()
		autoLock.Arm()
		writeJSON(
			w,
			http.StatusOK,
			vaultStatus{Exists: true, Locked: false, WalletCount: 0},
		)
	})

	mux.HandleFunc(
		"POST /vault/unlock",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			wallets, err := vlt.Unlock(req.Password)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			// Unlock is the only moment the vault password is available, so it is
			// where saved multi-signature accounts move out of their standalone
			// store and into the vault. Re-read the wallet list when any moved, so
			// the response already includes them.
			if cfg.migrateScripts != nil &&
				cfg.migrateScripts(req.Password) > 0 {
				if refreshed, rErr := vlt.Wallets(); rErr == nil {
					wallets = refreshed
				}
			}
			// Unlock auto-activates a sole wallet; bind it so reads work immediately.
			if active, err := vlt.Active(); err == nil {
				bindActive(active)
			}
			autoLock.Arm()
			writeJSON(w, http.StatusOK, walletList(wallets, vlt))
		},
	)

	mux.HandleFunc(
		"POST /vault/activity",
		func(w http.ResponseWriter, _ *http.Request) {
			if !autoLock.Activity() {
				writeJSON(
					w,
					http.StatusConflict,
					map[string]string{"error": "vault is locked"},
				)
				return
			}
			writeJSON(w, http.StatusOK, vaultStatus{
				Exists: vlt.Exists(), Locked: vlt.Locked(), WalletCount: vlt.WalletCount(),
			})
		},
	)

	mux.HandleFunc(
		"POST /vault/lock",
		func(w http.ResponseWriter, _ *http.Request) {
			autoLock.Stop()
			vlt.Lock()
			clearActive()
			writeJSON(w, http.StatusOK, vaultStatus{
				Exists: vlt.Exists(), Locked: true, WalletCount: vlt.WalletCount(),
			})
		},
	)

	// --- TPM vault binding ---------------------------------------------------

	// GET /vault/tpm/status returns a probe of TPM availability on this machine
	// and whether the vault is currently TPM-enrolled. No vault unlock needed.
	mux.HandleFunc(
		"GET /vault/tpm/status",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, toTPMStatusResponse(vlt.TPMStatus()))
		},
	)

	// POST /vault/tpm/enable adds a TPM protector to the vault. The vault
	// password is required to authenticate and recover the VEK. pcrBound is
	// optional (defaults to false); when true the seal additionally binds to PCR
	// 7 (firmware state). The password protector is always kept as recovery.
	mux.HandleFunc(
		"POST /vault/tpm/enable",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
				PCRBound bool   `json:"pcrBound"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if !requirePassword(w, req.Password) {
				return
			}
			if err := vlt.EnableTPM(req.Password, req.PCRBound); err != nil {
				serve(w, struct{}{}, err)
				return
			}
			writeJSON(w, http.StatusOK, toTPMStatusResponse(vlt.TPMStatus()))
		},
	)

	// POST /vault/tpm/disable removes the TPM protector and re-persists with
	// the password protector only. A no-op vault (no TPM enrolled) succeeds
	// silently.
	mux.HandleFunc(
		"POST /vault/tpm/disable",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if !requirePassword(w, req.Password) {
				return
			}
			if err := vlt.DisableTPM(req.Password); err != nil {
				serve(w, struct{}{}, err)
				return
			}
			writeJSON(w, http.StatusOK, toTPMStatusResponse(vlt.TPMStatus()))
		},
	)

	mux.HandleFunc(
		"POST /vault/migrate-legacy",
		func(w http.ResponseWriter, r *http.Request) {
			if vlt.Exists() {
				serve(w, struct{}{}, vault.ErrVaultExists)
				return
			}
			if cfg.legacy == nil || !cfg.legacy.Exists() {
				writeJSON(
					w,
					http.StatusNotFound,
					map[string]string{"error": "legacy keystore not found"},
				)
				return
			}
			var req struct {
				Name          string `json:"name"`
				VaultPassword string `json:"vault_password"`
				SpendPassword string `json:"spend_password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			if !requirePassword(w, req.VaultPassword) {
				return
			}
			if req.SpendPassword == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "spend_password is required"},
				)
				return
			}
			if !requirePassword(w, req.SpendPassword) {
				return
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = "Wallet"
			}
			mnemonic, err := cfg.legacy.Unlock(req.SpendPassword)
			if err != nil {
				if errors.Is(err, keystore.ErrDecryptFailed) {
					serve(
						w,
						struct{}{},
						fmt.Errorf("%w: %w", vault.ErrWrongPassword, err),
					)
					return
				}
				serve(w, struct{}{}, err)
				return
			}
			defer keystore.Zero(mnemonic)
			meta, err := vlt.ImportWalletMnemonicBytes(
				name,
				mnemonic,
				network,
				req.VaultPassword,
				req.SpendPassword,
				defaultWindow,
			)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			bindActive(meta)
			autoLock.Arm()
			writeJSON(w, http.StatusOK, toWalletView(meta, meta.ID))
		},
	)

	// --- Wallet management ---------------------------------------------------

	// POST /wallet adds a wallet to the vault: derive + encrypt seed under the
	// spending password, store read-only metadata under the vault password. The
	// new wallet becomes active. No synced node needed (derivation is offline).
	mux.HandleFunc(
		"POST /wallet",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Name          string `json:"name"`
				Mnemonic      string `json:"mnemonic"`
				Network       string `json:"network"`
				VaultPassword string `json:"vault_password"`
				SpendPassword string `json:"spend_password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			net, ok := resolveNetwork(w, req.Network, network)
			if !ok {
				return
			}
			// The spending password is required and floored at MinPasswordLen; the
			// vault password must be supplied to re-seal the index.
			if !requirePassword(w, req.SpendPassword) {
				return
			}
			if req.VaultPassword == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "vault_password is required"},
				)
				return
			}
			meta, err := vlt.AddWallet(
				req.Name,
				req.Mnemonic,
				net,
				req.VaultPassword,
				req.SpendPassword,
				defaultWindow,
			)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			bindActive(meta)
			writeJSON(w, http.StatusOK, toWalletView(meta, meta.ID))
		},
	)

	// POST /wallet/mnemonic/generate returns a freshly generated 24-word BIP39
	// mnemonic (256-bit entropy). The phrase is generated server-side so the
	// client never handles raw entropy. The endpoint is ungated because generation
	// needs neither a running node nor an unlocked vault. Its response must remain
	// non-cacheable because the phrase is a wallet recovery secret.
	mux.HandleFunc(
		"POST /wallet/mnemonic/generate",
		func(w http.ResponseWriter, _ *http.Request) {
			setSecretResponseHeaders(w)
			m, err := bursa.GenerateMnemonic()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, errBody(err))
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"mnemonic": m})
		},
	)

	// POST /wallet/hardware adds a hardware-backed (watch-only) wallet derived
	// from an account-level xpub supplied by the device. No mnemonic or spending
	// password is required — the hardware device holds the private key. The new
	// wallet becomes active.
	mux.HandleFunc(
		"POST /wallet/hardware",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Name          string `json:"name"`
				AccountXpub   string `json:"account_xpub"`
				AccountIndex  uint32 `json:"account_index"`
				Network       string `json:"network"`
				VaultPassword string `json:"vault_password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			if strings.TrimSpace(req.Name) == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "name is required"},
				)
				return
			}
			if strings.TrimSpace(req.AccountXpub) == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "account_xpub is required"},
				)
				return
			}
			if req.VaultPassword == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "vault_password is required"},
				)
				return
			}
			if req.AccountIndex >= 1<<31 {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{
						"error": "account_index must be less than 2147483648",
					},
				)
				return
			}
			net, ok := resolveNetwork(w, req.Network, network)
			if !ok {
				return
			}
			meta, err := vlt.AddHardwareWallet(
				req.Name,
				req.AccountXpub,
				net,
				req.VaultPassword,
				req.AccountIndex,
				defaultWindow,
			)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			bindActive(meta)
			writeJSON(w, http.StatusOK, toWalletView(meta, meta.ID))
		},
	)

	mux.HandleFunc(
		"POST /wallet/{id}/activate",
		func(w http.ResponseWriter, r *http.Request) {
			meta, err := vlt.SetActive(r.PathValue("id"))
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			bindActive(meta)
			writeJSON(w, http.StatusOK, toWalletView(meta, meta.ID))
		},
	)

	// --- Multi-account (BIP44 account switching) -----------------------------

	// GET /wallet/accounts lists the active wallet's derived BIP44 accounts, each
	// with its index, label, stake/first address, active flag, and a best-effort
	// balance summary (node-local). It is not gated: switching accounts must work
	// even before the node is synced, so a balance that cannot be computed yet is
	// simply omitted rather than failing the listing.
	mux.HandleFunc(
		"GET /wallet/accounts",
		func(w http.ResponseWriter, r *http.Request) {
			active, err := vlt.Active()
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			out := struct {
				Accounts           []accountSummary `json:"accounts"`
				ActiveAccountIndex uint32           `json:"active_account_index"`
			}{Accounts: []accountSummary{}, ActiveAccountIndex: active.ActiveAccountIndex}
			nodeReady := st.Status().State == supervisor.StateReady
			for _, acct := range active.AccountList() {
				if acct == nil {
					continue
				}
				summary := toAccountSummary(acct, active.ActiveAccountIndex)
				if nodeReady {
					if bal, err := wl.BalanceForAccount(r.Context(), acct); err == nil {
						b := bal
						summary.Balance = &b
					}
				}
				out.Accounts = append(out.Accounts, summary)
			}
			writeJSON(w, http.StatusOK, out)
		},
	)

	// POST /wallet/account/select sets the active BIP44 account index for the
	// active wallet and rebinds the read/spend/pool services to it. The selection
	// is persisted (cleartext, non-secret) so no password is required — like
	// switching the active wallet. The account must already be derived.
	mux.HandleFunc(
		"POST /wallet/account/select",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				AccountIndex uint32 `json:"account_index"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			active, err := vlt.Active()
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			meta, err := vlt.SelectAccount(active.ID, req.AccountIndex)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			bindActive(meta)
			writeJSON(w, http.StatusOK, toWalletView(meta, meta.ID))
		},
	)

	// POST /wallet/accounts derives and adds a new BIP44 account to the active
	// wallet. Deriving a hardened account needs the seed (spend_password); storing
	// its read-only material needs the vault_password (index re-seal). The new
	// account is not auto-selected — the client selects it afterward.
	mux.HandleFunc(
		"POST /wallet/accounts",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				AccountIndex  uint32 `json:"account_index"`
				VaultPassword string `json:"vault_password"`
				SpendPassword string `json:"spend_password"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if req.AccountIndex >= 1<<31 {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{
						"error": "account_index must be less than 2147483648",
					},
				)
				return
			}
			if req.VaultPassword == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "vault_password is required"},
				)
				return
			}
			if req.SpendPassword == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "spend_password is required"},
				)
				return
			}
			active, err := vlt.Active()
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			meta, err := vlt.AddAccount(
				active.ID,
				req.VaultPassword,
				req.SpendPassword,
				req.AccountIndex,
				defaultWindow,
			)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			writeJSON(w, http.StatusOK, toWalletView(meta, meta.ID))
		},
	)

	mux.HandleFunc(
		"DELETE /wallet/{id}",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				VaultPassword string `json:"vault_password"`
			}
			// A DELETE may carry a body for the vault password; tolerate an empty body.
			if r.Body != nil {
				_ = json.NewDecoder(r.Body).Decode(&req)
			}
			if req.VaultPassword == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "vault_password is required"},
				)
				return
			}
			if err := vlt.RemoveWallet(r.PathValue("id"), req.VaultPassword); err != nil {
				serve(w, struct{}{}, err)
				return
			}
			if active, err := vlt.Active(); err == nil {
				bindActive(active)
			} else {
				clearActive()
			}
			writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
		},
	)

	// --- Read-only views (active wallet) -------------------------------------

	mux.HandleFunc(
		"GET /wallet/balance",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := wl.Balance(r.Context())
			serve(w, v, err)
		}),
	)
	mux.HandleFunc(
		"GET /wallet/addresses",
		func(w http.ResponseWriter, r *http.Request) {
			var v wallet.AddressView
			var err error
			// A syncing node can answer reads, but its partial ledger view cannot
			// authoritatively classify an address as unused. Query usage only after the
			// node reaches the current chain tip; local derivation remains available in
			// every earlier lifecycle state.
			before := st.Status()
			if before.State == supervisor.StateReady {
				v, err = wl.Addresses(r.Context())
				// Do not publish a classification obtained across a Ready -> syncing
				// transition. The query result may reflect only the new partial view.
				after := st.Status()
				if err == nil && (after.State != supervisor.StateReady ||
					after.ReadinessGeneration != before.ReadinessGeneration) {
					v.Used = []string{}
					v.UsageKnown = false
					v.NextUnused = ""
				}
			} else {
				v, err = wl.LocalAddresses()
			}
			serve(w, v, err)
		},
	)
	mux.HandleFunc(
		"GET /wallet/transactions",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := wl.Transactions(r.Context())
			serve(w, v, err)
		}),
	)
	// Drill-down for one transaction in the history: full input/output
	// breakdown. Gated like the list above — it only needs the node serving
	// queries, not a full sync.
	mux.HandleFunc(
		"GET /wallet/transactions/{hash}",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := wl.TransactionDetail(r.Context(), r.PathValue("hash"))
			serve(w, v, err)
		}),
	)
	mux.HandleFunc(
		"GET /wallet/delegation",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := wl.Delegation(r.Context())
			serve(w, v, err)
		}),
	)
	// Read-only per-epoch stake-reward history for the active wallet, read from
	// the embedded node (same source as delegation) — no external calls, so no
	// consent gate; gated like other reads on a queryable node.
	mux.HandleFunc(
		"GET /wallet/rewards",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := wl.Rewards(r.Context())
			serve(w, v, err)
		}),
	)

	// Node-local wallet activity: the events (newly confirmed incoming funds,
	// new stake-reward epochs) that appeared since the SPA's previous poll for
	// the active wallet, used to raise desktop/browser notifications. It reads
	// only node-local wallet state (the same Transactions/Rewards paths as the
	// reads above), so there is no external-consent gate; gated like other reads
	// on a queryable node. Registered only when an Activity detector is supplied.
	if cfg.activity != nil {
		act := cfg.activity
		mux.HandleFunc(
			"GET /wallet/activity",
			gated(st, func(w http.ResponseWriter, r *http.Request) {
				if !requireSameOriginBrowserContext(w, r) {
					return
				}
				events, err := act.Poll(r.Context())
				if err != nil {
					serve(w, struct{}{}, err)
					return
				}
				if events == nil {
					events = []activity.Event{}
				}
				writeJSON(w, http.StatusOK, map[string]any{"events": events})
			}),
		)
	}

	// DEX swap quotes. These read ONLY from the embedded node (pool UTxOs at the
	// DEX script addresses), so there is deliberately NO external-consent gate —
	// nothing leaves 127.0.0.1. They are gated like other wallet reads: a node
	// that can serve queries (synced/syncing).
	if dx != nil {
		mux.HandleFunc(
			"GET /wallet/dex/pools",
			gated(st, func(w http.ResponseWriter, r *http.Request) {
				pools, err := dx.Pools(r.Context())
				serveDex(w, map[string]any{"pools": pools}, err)
			}),
		)

		mux.HandleFunc(
			"POST /wallet/dex/quote",
			gated(st, func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					AssetIn  string `json:"asset_in"`
					AssetOut string `json:"asset_out"`
					AmountIn string `json:"amount_in"`
				}
				if !decodeBody(w, r, &req) {
					return
				}
				amountIn, err := strconv.ParseUint(req.AmountIn, 10, 64)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{
						"error": "amount_in must be a positive integer (base unit, e.g. lovelace)",
					})
					return
				}
				q, err := dx.Quote(
					r.Context(),
					req.AssetIn,
					req.AssetOut,
					amountIn,
				)
				serveDex(w, q, err)
			}),
		)
	}

	// --- Spending (active wallet, spending password) -------------------------

	mux.HandleFunc(
		"POST /wallet/send",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req spend.SendRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			pv, err := sp.Build(r.Context(), req)
			serve(w, pv, err)
		}),
	)

	mux.HandleFunc(
		"POST /wallet/send/{id}/confirm",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			res, err := sp.Confirm(r.Context(), r.PathValue("id"), req.Password)
			serve(w, res, err)
		}),
	)

	// CIP-8 / CIP-30 message signing. Ungated: signing is fully offline (no node
	// needed) — it requires only the active wallet's spending password to decrypt
	// its seed.
	mux.HandleFunc(
		"POST /wallet/sign-data",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Address  string `json:"address"`
				Message  string `json:"message"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			sig, key, err := sp.SignData(
				req.Address,
				[]byte(req.Message),
				req.Password,
			)
			serve(w, map[string]string{"signature": sig, "key": key}, err)
		},
	)

	// CIP-8 hardware message signing: resolve the seedless signing metadata
	// (CIP-1852 paths + network) a hardware device needs to sign a message for one
	// of the wallet's own receive addresses. Ungated like sign-data — pure
	// derivation over the active account, no node and no keystore unlock.
	mux.HandleFunc(
		"GET /wallet/sign-data/hardware-request",
		func(w http.ResponseWriter, r *http.Request) {
			addr := r.URL.Query().Get("address")
			if addr == "" {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "address is required"},
				)
				return
			}
			req, err := sp.SignDataHardwareRequest(addr)
			serve(w, req, err)
		},
	)

	// App settings: the lean-node (history-expiry) profile. Ungated — it is a
	// config setting, not a node query, so it is readable/settable regardless of
	// sync state. History expiry is a node-construction option, so a change only
	// takes effect on the next node restart; restart_required surfaces that.
	mux.HandleFunc(
		"GET /wallet/settings/history-expiry",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]bool{
				"enabled":          settings.HistoryExpiry(),
				"restart_required": settings.HistoryExpiryRestartRequired(),
			})
		},
	)
	mux.HandleFunc(
		"PUT /wallet/settings/history-expiry",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			if req.Enabled == nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "enabled is required"},
				)
				return
			}
			if err := settings.SetHistoryExpiry(*req.Enabled); err != nil {
				writeJSON(w, http.StatusInternalServerError, errBody(err))
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{
				"enabled":          settings.HistoryExpiry(),
				"restart_required": settings.HistoryExpiryRestartRequired(),
			})
		},
	)

	// App settings: the idle auto-lock timeout. Ungated for the same reason as
	// history-expiry — it is a local wallet preference, not a node query. Unlike
	// history-expiry it takes effect immediately on the server-owned deadline,
	// so there is no restart_required field.
	mux.HandleFunc(
		"GET /wallet/settings/auto-lock",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(
				w,
				http.StatusOK,
				map[string]int{"minutes": settings.AutoLockMinutes()},
			)
		},
	)
	mux.HandleFunc(
		"PUT /wallet/settings/auto-lock",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Minutes *int `json:"minutes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			if req.Minutes == nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "minutes is required"},
				)
				return
			}
			if !autoLockOptions[*req.Minutes] {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid auto-lock timeout"},
				)
				return
			}
			if err := settings.SetAutoLockMinutes(*req.Minutes); err != nil {
				writeJSON(w, http.StatusInternalServerError, errBody(err))
				return
			}
			autoLock.Arm()
			writeJSON(
				w,
				http.StatusOK,
				map[string]int{"minutes": settings.AutoLockMinutes()},
			)
		},
	)

	// App settings: the wallet-activity notification preference. Ungated for the
	// same reason as auto-lock — it is a local UI preference, not a node query,
	// and takes effect immediately (the frontend's activity poller reads it
	// directly). Default off until the user opts in.
	mux.HandleFunc(
		"GET /wallet/settings/notifications",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(
				w,
				http.StatusOK,
				map[string]bool{"enabled": settings.Notifications()},
			)
		},
	)
	mux.HandleFunc(
		"PUT /wallet/settings/notifications",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			if req.Enabled == nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "enabled is required"},
				)
				return
			}
			if err := settings.SetNotifications(*req.Enabled); err != nil {
				writeJSON(w, http.StatusInternalServerError, errBody(err))
				return
			}
			writeJSON(
				w,
				http.StatusOK,
				map[string]bool{"enabled": settings.Notifications()},
			)
		},
	)

	// External Handle lookup is a two-part consent: this persisted setting lets
	// the UI offer the fallback, while every individual name disclosure must
	// still arrive through the explicit POST route below with consent=true.
	externalHandlesAvailable := cfg.externalHandles != nil &&
		cfg.externalHandles.Supports(network)
	mux.HandleFunc(
		"GET /wallet/settings/external-handle-lookup",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(
				w,
				http.StatusOK,
				map[string]bool{
					"enabled":   settings.ExternalHandleLookup(),
					"available": externalHandlesAvailable,
				},
			)
		},
	)
	mux.HandleFunc(
		"PUT /wallet/settings/external-handle-lookup",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Enabled *bool `json:"enabled"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if req.Enabled == nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "enabled is required"},
				)
				return
			}
			if err := settings.SetExternalHandleLookup(*req.Enabled); err != nil {
				writeJSON(w, http.StatusInternalServerError, errBody(err))
				return
			}
			writeJSON(
				w,
				http.StatusOK,
				map[string]bool{
					"enabled":   settings.ExternalHandleLookup(),
					"available": externalHandlesAvailable,
				},
			)
		},
	)

	// Failed-sync recovery is available only through an explicit confirmed
	// mutation. The controller enforces the failed-state precondition and owns
	// the exact node-only deletion boundary.
	mux.HandleFunc(
		"POST /wallet/settings/node/recover",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Confirmed *bool `json:"confirmed"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if req.Confirmed == nil || !*req.Confirmed {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "confirmation is required"},
				)
				return
			}
			if err := settings.RecoverNode(); err != nil {
				if errors.Is(err, supervisor.ErrRecoveryUnavailable) {
					writeJSON(w, http.StatusConflict, errBody(err))
					return
				}
				writeJSON(w, http.StatusInternalServerError, errBody(err))
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"started": true})
		},
	)

	// --- Address book (local-only, no network) -------------------------------
	// Pure on-device CRUD storage: ungated (no node needed) and never reaches
	// out to any external service.

	mux.HandleFunc(
		"GET /wallet/contacts",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, cb.List())
		},
	)
	mux.HandleFunc(
		"POST /wallet/contacts",
		func(w http.ResponseWriter, r *http.Request) {
			var req contacts.Entry
			if !decodeBody(w, r, &req) {
				return
			}
			entry, err := cb.Upsert(req)
			serve(w, entry, err)
		},
	)
	mux.HandleFunc(
		"DELETE /wallet/contacts/{id}",
		func(w http.ResponseWriter, r *http.Request) {
			if err := cb.Delete(r.PathValue("id")); err != nil {
				serve(w, struct{}{}, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
		},
	)

	// CIP-8 / CIP-30 message verification — the inverse of sign-data. Pure
	// crypto: ungated, no node, no keystore (a read-only wallet can verify too).
	mux.HandleFunc(
		"POST /wallet/verify-data",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Signature       string `json:"signature"`
				Key             string `json:"key"`
				Message         string `json:"message"`
				Hashed          bool   `json:"hashed"`
				ExpectedAddress string `json:"expected_address"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			valid, addr, err := sp.VerifyData(
				req.Signature,
				req.Key,
				[]byte(req.Message),
				req.Hashed,
				req.ExpectedAddress,
			)
			serve(w, map[string]any{"valid": valid, "address": addr}, err)
		},
	)

	// NFT discovery remains node-local. Image serving is same-origin and the
	// service enforces the off-by-default media consent gate.
	mux.HandleFunc(
		"GET /wallet/nft",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if nfts == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "nft media not available"},
				)
				return
			}
			v, err := nfts.List(r.Context())
			serveNFT(w, v, err)
		}),
	)
	mux.HandleFunc(
		"GET /wallet/nft/{asset}/image",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if !requireSameOriginBrowserContext(w, r) {
				return
			}
			if nfts == nil {
				http.Error(
					w,
					"nft media not available",
					http.StatusServiceUnavailable,
				)
				return
			}
			nfts.ServeImage(r.Context(), w, r.PathValue("asset"))
		}),
	)
	mux.HandleFunc(
		"GET /wallet/settings/nft-media",
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(
				w,
				http.StatusOK,
				map[string]bool{
					"enabled":   nfts != nil && nfts.Enabled(),
					"available": nfts != nil,
				},
			)
		},
	)
	mux.HandleFunc(
		"PUT /wallet/settings/nft-media",
		func(w http.ResponseWriter, r *http.Request) {
			if nfts == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "nft media not available"},
				)
				return
			}
			var req struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			if req.Enabled == nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "enabled is required"},
				)
				return
			}
			if err := nfts.SetEnabled(*req.Enabled); err != nil {
				writeJSON(
					w,
					http.StatusInternalServerError,
					map[string]string{"error": err.Error()},
				)
				return
			}
			writeJSON(
				w,
				http.StatusOK,
				map[string]bool{"enabled": nfts.Enabled(), "available": true},
			)
		},
	)

	// Air-gap step 1 (online instance): export the completed-but-unsigned tx for
	// a pending send + the key-hashes that must sign it. Built against a synced
	// node's UTxO view, so it shares the send flow's readyGate.
	mux.HandleFunc(
		"POST /wallet/send/{id}/export-unsigned",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := sp.ExportUnsigned(r.PathValue("id"))
			serve(w, v, err)
		}),
	)

	// Air-gap step 2 (offline instance): sign an unsigned tx with the active
	// wallet's key. Ungated like sign-data — pure crypto over the keystore, no
	// node needed; this is what the air-gapped machine runs.
	mux.HandleFunc(
		"POST /wallet/sign-tx",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				UnsignedTxCBOR  string   `json:"unsigned_tx_cbor"`
				Password        string   `json:"password"`
				RequiredSigners []string `json:"required_signers"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			v, err := sp.SignTx(
				req.UnsignedTxCBOR,
				req.Password,
				req.RequiredSigners,
			)
			serve(w, v, err)
		},
	)

	// Air-gap step 3 (online instance): attach the offline witness to the
	// unsigned tx and broadcast. Needs a synced node (readyGate).
	mux.HandleFunc(
		"POST /wallet/submit-signed",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				UnsignedTxCBOR string `json:"unsigned_tx_cbor"`
				WitnessCBOR    string `json:"witness_cbor"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			v, err := sp.SubmitSigned(
				r.Context(),
				req.UnsignedTxCBOR,
				req.WitnessCBOR,
			)
			serve(w, v, err)
		}),
	)

	// Import transaction: paste a full tx CBOR built elsewhere to inspect it
	// (decode-tx), add this wallet's witness(es) (cosign-tx), and broadcast the
	// result (submit-tx). decode-tx and cosign-tx are ungated like sign-tx; they
	// need no synced tip, but cosign-tx on either path refuses a transaction
	// whose inputs the chain cannot resolve. submit-tx needs a synced node like
	// submit-signed. Each handler classifies the pasted tx via
	// ms.InspectTx and routes native-script multisig txs to the multisig
	// service, ordinary vkey txs straight to the spender (see importDecode/
	// importCosign/importSubmit below).
	mux.HandleFunc(
		"POST /wallet/decode-tx",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				TxCBOR string `json:"tx_cbor"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := importDecode(r.Context(), sp, ms, req.TxCBOR)
			serve(w, v, err)
		},
	)

	mux.HandleFunc(
		"POST /wallet/cosign-tx",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				TxCBOR      string `json:"tx_cbor"`
				Password    string `json:"password"`
				PartialSign *bool  `json:"partial_sign,omitempty"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			partial := true
			if req.PartialSign != nil {
				partial = *req.PartialSign
			}
			v, err := importCosign(
				r.Context(),
				sp,
				ms,
				req.TxCBOR,
				req.Password,
				partial,
			)
			serve(w, v, err)
		},
	)

	mux.HandleFunc(
		"POST /wallet/submit-tx",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				TxCBOR string `json:"tx_cbor"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := importSubmit(r.Context(), sp, ms, req.TxCBOR)
			serve(w, v, err)
		}),
	)

	// Read-only stake-pool directory: browse/search the pools the node has
	// indexed (from /pools/extended) for delegation. Node-local like the DEX
	// pools list — nothing leaves 127.0.0.1 — so there is deliberately NO
	// external-consent gate; it is gated like other reads (a queryable node).
	// Search (q) and pagination (page/count) are applied server-side over the
	// node's list. This is a DIFFERENT surface from /wallet/dex/pools (AMM
	// liquidity pools).
	mux.HandleFunc(
		"GET /wallet/pools",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "pool directory unavailable"},
				)
				return
			}
			pools, err := lookup.Pools(r.Context())
			if err != nil {
				serveLookup(w, poolDirectoryResponse{}, err)
				return
			}
			q := r.URL.Query()
			writeJSON(w, http.StatusOK, filterAndPagePools(
				sortedPools(pools, q.Get("sort")), q.Get("q"), q.Get("page"), q.Get("count"),
			))
		}),
	)

	// Read-only governance-action (Conway proposal) browser: browse/search the
	// governance actions the node has recorded, with their type, lifecycle
	// status, and vote tallies. Node-local like the pool directory — the data is
	// read from the embedded node's local metadata DB, nothing leaves 127.0.0.1 —
	// so there is deliberately NO external-consent gate; it is gated like other
	// reads (a queryable node). Search (q) and pagination (page/count) are
	// applied server-side over the node's list.
	mux.HandleFunc(
		"GET /wallet/governance-actions",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{
						"error": "governance actions unavailable",
					},
				)
				return
			}
			actions, err := lookup.GovernanceActions(r.Context())
			if err != nil {
				serveLookup(w, governanceActionsResponse{}, err)
				return
			}
			q := r.URL.Query()
			writeJSON(w, http.StatusOK, filterAndPageGovernanceActions(
				actions, q.Get("q"), q.Get("page"), q.Get("count"),
			))
		}),
	)

	// Read-only DRep directory: browse/search the delegated representatives the
	// node has indexed, to inform vote-delegation. Node-local (the embedded
	// node's own list endpoint over loopback, nothing leaves 127.0.0.1) — so,
	// like the pool directory, there is deliberately NO external-consent gate. Search (q) and pagination
	// (page/count) are applied server-side over the node's list.
	mux.HandleFunc(
		"GET /wallet/dreps",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "drep directory unavailable"},
				)
				return
			}
			dreps, err := lookup.DReps(r.Context())
			if err != nil {
				serveLookup(w, drepDirectoryResponse{}, err)
				return
			}
			q := r.URL.Query()
			writeJSON(w, http.StatusOK, filterAndPageDReps(
				dreps, q.Get("q"), q.Get("page"), q.Get("count"),
			))
		}),
	)

	// Staking & governance. Pool/DRep lookups verify a pasted ID through the node
	// (gated like reads — they only need the node serving queries). Building a
	// delegation tx and confirming it are gated like sends (a fully synced node),
	// since they select UTxOs and submit.
	mux.HandleFunc(
		"GET /wallet/pool/{id}",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "pool lookup unavailable"},
				)
				return
			}
			info, err := lookup.Pool(r.Context(), r.PathValue("id"))
			serveLookup(w, info, err)
		}),
	)
	mux.HandleFunc(
		"GET /wallet/drep/{id}",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "drep lookup unavailable"},
				)
				return
			}
			info, err := lookup.DRep(r.Context(), r.PathValue("id"))
			serveLookup(w, info, err)
		}),
	)

	// ADA Handle ($name) resolution for the Send screen: resolve the on-chain
	// NFT to its current holding address through the node (never an external
	// service). A leading '$' is optional; handle.Resolve normalizes it. A
	// name on an unsupported network or with no on-chain holder reports as a
	// clean not-found (404). Conflicting holders are rejected rather than
	// selecting a recipient.
	mux.HandleFunc(
		"GET /wallet/handle/{name}",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "handle lookup unavailable"},
				)
				return
			}
			bare, addr, err := handle.Resolve(
				r.Context(),
				lookup,
				network,
				r.PathValue("name"),
			)
			serveHandleLookup(
				w,
				handleInfo{Handle: bare, Address: addr, Source: "node"},
				err,
			)
		}),
	)

	// The external fallback is POST-only because it discloses the requested
	// Handle name. It never runs automatically: the feature must be enabled and
	// the request must carry fresh consent for this exact disclosure. A final
	// node lookup keeps the embedded node primary; ambiguity never falls through
	// to a remote answer.
	mux.HandleFunc(
		"POST /wallet/handle/{name}/external",
		func(w http.ResponseWriter, r *http.Request) {
			if !settings.ExternalHandleLookup() {
				writeJSON(
					w,
					http.StatusForbidden,
					map[string]string{
						"error": "external handle lookup is disabled",
					},
				)
				return
			}
			var req struct {
				Consent *bool `json:"consent"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if req.Consent == nil || !*req.Consent {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "consent is required"},
				)
				return
			}
			if lookup != nil {
				bare, addr, err := handle.Resolve(
					r.Context(),
					lookup,
					network,
					r.PathValue("name"),
				)
				switch {
				case err == nil:
					writeJSON(
						w,
						http.StatusOK,
						handleInfo{Handle: bare, Address: addr, Source: "node"},
					)
					return
				case errors.Is(err, handle.ErrAmbiguousHolder):
					serveHandleLookup(w, handleInfo{}, err)
					return
				}
			}
			if !externalHandlesAvailable {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{
						"error": "external handle lookup unavailable",
					},
				)
				return
			}
			bare, addr, err := cfg.externalHandles.Resolve(
				r.Context(),
				network,
				r.PathValue("name"),
			)
			serveExternalHandleLookup(
				w,
				handleInfo{Handle: bare, Address: addr, Source: "external"},
				err,
			)
		},
	)

	// GET /wallet/assets/{unit} reads a native asset's on-chain
	// identity/metadata (unit = policy ID + hex asset name) through the node,
	// for the Portfolio screen's token name/ticker/decimals display. Gated
	// like the pool/DRep lookups above — it only needs the node serving
	// queries, not a full sync.
	mux.HandleFunc(
		"GET /wallet/assets/{unit}",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			if lookup == nil {
				writeJSON(
					w,
					http.StatusServiceUnavailable,
					map[string]string{"error": "asset lookup unavailable"},
				)
				return
			}
			info, err := lookup.Asset(r.Context(), r.PathValue("unit"))
			serveLookup(w, info, err)
		}),
	)

	mux.HandleFunc(
		"POST /wallet/delegation",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req spend.DelegationRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			pv, err := sp.BuildDelegation(r.Context(), req)
			serve(w, pv, err)
		}),
	)

	mux.HandleFunc(
		"POST /wallet/delegation/{id}/confirm",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			res, err := sp.Confirm(r.Context(), r.PathValue("id"), req.Password)
			serve(w, res, err)
		}),
	)

	if sv := cfg.surveys; sv != nil {
		registerSurveyRoutes(mux, st, sv)
	}
	if ga := cfg.answers; ga != nil {
		registerAnswerRoutes(mux, st, ga)
	}

	// GET /wallet/send/{id}/hardware-sign-request — structured signing request for Ledger.
	// The pending entry is NOT consumed — the user can still confirm online instead.
	mux.HandleFunc(
		"GET /wallet/send/{id}/hardware-sign-request",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := sp.HardwareSignRequest(r.PathValue("id"))
			serve(w, v, err)
		}),
	)

	// POST /wallet/send/{id}/submit-hardware — attach hardware (Ledger) witness and broadcast.
	// The witness CBOR is produced by the device; the unsigned tx comes from the pending entry.
	mux.HandleFunc(
		"POST /wallet/send/{id}/submit-hardware",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				WitnessCBOR string `json:"witness_cbor"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(
					w,
					http.StatusBadRequest,
					map[string]string{"error": "invalid JSON body"},
				)
				return
			}
			// Fetch the unsigned tx CBOR from the pending entry.
			unsigned, err := sp.ExportUnsigned(r.PathValue("id"))
			if err != nil {
				serve(w, spend.TxResult{}, err)
				return
			}
			v, err := sp.SubmitSigned(
				r.Context(),
				unsigned.UnsignedTxCBOR,
				req.WitnessCBOR,
			)
			serve(w, v, err)
		}),
	)

	if po != nil {
		registerPoolRoutes(mux, st, po)
	}

	if ms != nil {
		registerMultiSigRoutes(mux, st, vlt, sp, ms, network, bindActive)
	}

	if cfg.connector != nil {
		authorizePairingCode := func(password string) error {
			verifier, ok := vlt.(interface {
				VerifyPassword(string) error
			})
			if !ok {
				return errors.New("vault password verification unavailable")
			}
			return verifier.VerifyPassword(password)
		}
		registerConnector(
			mux,
			cfg.connector,
			withConnectorPairingCodeAuthorizer(authorizePairingCode),
		)
	} else if cfg.approvals != nil {
		registerApprovalRoutes(mux, cfg.approvals)
	}
	if cfg.remoteSubmit != nil {
		registerRemoteSubmission(mux, cfg.remoteSubmit)
	}

	// SPA catch-all: the specific API routes above take precedence on the mux;
	// everything else is served by the embedded frontend.
	mux.Handle("/", spa)

	// Wrap the whole mux in the same-origin / DNS-rebind guard. The /vault/* and
	// /wallet/* routes register directly on the mux with no per-handler origin
	// check, so this middleware is the single point that enforces it for them.
	return &Handler{
		Handler: sessionGuard(
			sessionToken,
			sameOriginGuard(limitRequestBody(mux)),
		),
		autoLock: autoLock,
	}
}

// limitRequestBody applies the request-body limit at the mux boundary. The
// Content-Length check rejects oversized requests before any handler work;
// MaxBytesReader also covers chunked or otherwise unknown-length requests.
// Handlers that decode a body will receive a bounded reader even when the
// request's length was not declared.
func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxRequestBodyBytes {
			if strings.HasPrefix(r.URL.Path, "/connector/") {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
					"error_code": -1,
					"info":       "request body too large",
				})
			} else {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
					"error": "request body too large",
				})
			}
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// sameOriginGuard wraps the API mux with a uniform same-origin / DNS-rebind
// guard for the non-connector routes.
//
// Because the server listens only on loopback, a malicious web page can reach
// these endpoints via DNS rebinding (it resolves its own hostname to 127.0.0.1,
// so the browser sends the request to us with a public Host header). The
// /vault/* and /wallet/* routes have no per-handler origin check, so this
// middleware is where that class of request is rejected.
//
// The /connector/* routes are skipped: they already carry their own guards — a
// signed challenges for the extension-facing routes and in-handler
// sameOrigin/strictSameOrigin for the SPA-facing ones — and an extension request
// legitimately carries a chrome-extension:// or moz-extension:// Origin that
// would fail strictSameOrigin here. Re-guarding them would break the connector.
//
// For every guarded request:
//   - The Host must be a loopback address (isLoopbackHost). A non-loopback Host
//     means a DNS-rebound cross-site page reached us; reject it. sameOrigin and
//     strictSameOrigin already enforce this, but checking it up front rejects
//     every method — including ones with no origin semantics — uniformly.
//   - State-changing methods (POST/PUT/DELETE/PATCH) require strictSameOrigin:
//     an Origin header that is present AND matches the server's own scheme+host.
//   - Other methods (GET/HEAD, plus the SPA's navigations and asset loads) use
//     sameOrigin, which additionally trusts the absent-Origin case that
//     same-origin browser GETs produce — but only over a loopback Host.
//     Ownership-dependent or state-consuming GETs require browser fetch
//     metadata at their route before reading wallet state.
//
// It reuses connector.go's sameOrigin/strictSameOrigin/isLoopbackHost verbatim
// so the SPA's own calls decide identically to the connector's SPA routes: in
// prod the SPA is served from 127.0.0.1:8090 (same origin as its fetches); in
// dev the vite proxy forwards to the backend preserving the browser's
// localhost:<port> Host and Origin (both loopback, and matching), so they pass.
func sameOriginGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Connector routes carry their own guards; do not double-guard.
		if strings.HasPrefix(r.URL.Path, "/connector/") {
			next.ServeHTTP(w, r)
			return
		}
		// Loopback Host is required for every guarded request.
		if !isLoopbackHost(r.Host) {
			writeJSON(
				w,
				http.StatusForbidden,
				map[string]string{"error": "cross-origin request refused"},
			)
			return
		}
		allowed := sameOrigin(r)
		switch r.Method {
		case http.MethodPost,
			http.MethodPut,
			http.MethodDelete,
			http.MethodPatch:
			// State-changing methods must carry a matching Origin.
			allowed = strictSameOrigin(r)
		}
		if !allowed {
			writeJSON(
				w,
				http.StatusForbidden,
				map[string]string{"error": "cross-origin request refused"},
			)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireSameOriginBrowserContext rejects subresource-capable GET requests
// unless they carry either a matching Origin or browser-controlled same-origin
// fetch metadata. Callers use it before reading or advancing private wallet
// state that a cross-site page could otherwise probe or consume.
func requireSameOriginBrowserContext(
	w http.ResponseWriter,
	r *http.Request,
) bool {
	allowed := false
	if r.Header.Get("Origin") != "" {
		allowed = sameOrigin(r)
	} else {
		allowed = isLoopbackHost(r.Host) && r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	if allowed {
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(
		w,
		http.StatusForbidden,
		map[string]string{"error": "cross-origin request refused"},
	)
	return false
}

// walletList maps vault metadata to the client-facing wallet views, marking the
// active wallet.
func walletList(wallets []vault.WalletMeta, vlt Vault) []walletView {
	activeID := ""
	if active, err := vlt.Active(); err == nil {
		activeID = active.ID
	}
	out := make([]walletView, 0, len(wallets))
	for _, w := range wallets {
		out = append(out, toWalletView(w, activeID))
	}
	return out
}

// requirePassword enforces the shared MinPasswordLen floor (counting runes, to
// match the server-side scrypt input). It writes a 400 and returns false when
// the password is too short.
func requirePassword(w http.ResponseWriter, password string) bool {
	if utf8.RuneCountInString(password) < keystore.MinPasswordLen {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf(
				"password must be at least %d characters",
				keystore.MinPasswordLen,
			),
		})
		return false
	}
	return true
}

// serveLookup writes a pool/DRep/asset lookup result, mapping the node's
// not-found to 404 (so the screen can show "not found by your node" inline)
// and other errors to 502 (the node query failed).
func serveLookup[T any](w http.ResponseWriter, v T, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, chain.ErrNotFound):
		writeJSON(
			w,
			http.StatusNotFound,
			map[string]string{"error": "not found by your node"},
		)
	default:
		writeJSON(w, http.StatusBadGateway, errBody(err))
	}
}

func serveHandleLookup(w http.ResponseWriter, v handleInfo, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, chain.ErrNotFound):
		writeJSON(
			w,
			http.StatusNotFound,
			map[string]string{"error": "handle not found by your node"},
		)
	case errors.Is(err, handle.ErrAmbiguousHolder):
		writeJSON(
			w,
			http.StatusConflict,
			map[string]string{"error": "handle holder is ambiguous"},
		)
	default:
		writeJSON(
			w,
			http.StatusBadGateway,
			map[string]string{"error": "handle lookup failed"},
		)
	}
}

func serveExternalHandleLookup(w http.ResponseWriter, v handleInfo, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, chain.ErrNotFound):
		writeJSON(
			w,
			http.StatusNotFound,
			map[string]string{"error": "handle not found"},
		)
	case errors.Is(err, handle.ErrAmbiguousHolder):
		writeJSON(
			w,
			http.StatusConflict,
			map[string]string{"error": "handle holder is ambiguous"},
		)
	default:
		writeJSON(
			w,
			http.StatusBadGateway,
			map[string]string{"error": "external handle service unavailable"},
		)
	}
}

// poolDirectoryResponse is the GET /wallet/pools response: one page of the
// node's stake-pool directory plus the total number of pools that matched the
// search, so the client can page through them.
type poolDirectoryResponse struct {
	Pools []chain.PoolInfo `json:"pools"`
	Total int              `json:"total"`
	Page  int              `json:"page"`
	Count int              `json:"count"`
}

const (
	poolDirDefaultCount = 50
	poolDirMaxCount     = 200
)

// filterAndPage applies a read-only directory's server-side search and
// pagination over a full item list. matches decides whether an item satisfies
// the (already lower-cased, trimmed) search needle. page is 1-based; count is
// clamped to [1, poolDirMaxCount]. Invalid/absent page or count fall back to
// their defaults rather than erroring. start/end are clamped on both sides so
// a very large page can't overflow the slice bounds and panic.
func filterAndPage[T any](
	items []T,
	q, pageStr, countStr string,
	matches func(T, string) bool,
) (pageItems []T, total, page, count int) {
	needle := strings.ToLower(strings.TrimSpace(q))
	matched := make([]T, 0, len(items))
	for _, item := range items {
		if needle == "" || matches(item, needle) {
			matched = append(matched, item)
		}
	}

	count = poolDirDefaultCount
	if n, err := strconv.Atoi(countStr); err == nil && n > 0 {
		count = n
	}
	if count > poolDirMaxCount {
		count = poolDirMaxCount
	}
	page = 1
	if n, err := strconv.Atoi(pageStr); err == nil && n > 1 {
		page = n
	}

	total = len(matched)
	// (page-1)*count can overflow to a negative int for a very large page, so
	// clamp start on both sides before slicing to avoid an out-of-range panic.
	start := (page - 1) * count
	if start < 0 || start > total {
		start = total
	}
	end := start + count
	if end < start || end > total {
		end = total
	}
	pageItems = matched[start:end]
	if pageItems == nil {
		pageItems = []T{}
	}
	return pageItems, total, page, count
}

// filterAndPagePools applies the read-only directory's server-side search and
// pagination over the node's full pool list. The search (q) is a
// case-insensitive substring match against the pool IDs and node-verified
// name/ticker. Pending or failed metadata never becomes searchable identity.
func filterAndPagePools(
	pools []chain.PoolInfo,
	q, pageStr, countStr string,
) poolDirectoryResponse {
	pageItems, total, page, count := filterAndPage(
		pools,
		q,
		pageStr,
		countStr,
		func(p chain.PoolInfo, needle string) bool {
			return strings.Contains(strings.ToLower(p.PoolID), needle) ||
				strings.Contains(strings.ToLower(p.Hex), needle) ||
				(p.Metadata != nil && p.Metadata.VerifiedByNode &&
					(strings.Contains(strings.ToLower(p.Metadata.Name), needle) ||
						strings.Contains(strings.ToLower(p.Metadata.Ticker), needle)))
		},
	)
	return poolDirectoryResponse{
		Pools: pageItems,
		Total: total,
		Page:  page,
		Count: count,
	}
}

// governanceActionsResponse is the GET /wallet/governance-actions response: one
// page of the node's recorded governance actions plus the total number that
// matched the search, so the client can page through them.
type governanceActionsResponse struct {
	Actions []chain.GovernanceAction `json:"actions"`
	Total   int                      `json:"total"`
	Page    int                      `json:"page"`
	Count   int                      `json:"count"`
}

// filterAndPageGovernanceActions applies the read-only browser's server-side
// search and pagination over the node's full governance-action list. The search
// (q) is a case-insensitive substring match against the action ID, tx hash, and
// type label. page is 1-based; count is clamped to [1, poolDirMaxCount].
// Invalid/absent page or count fall back to their defaults rather than erroring.
func filterAndPageGovernanceActions(
	actions []chain.GovernanceAction,
	q, pageStr, countStr string,
) governanceActionsResponse {
	pageItems, total, page, count := filterAndPage(
		actions,
		q,
		pageStr,
		countStr,
		func(a chain.GovernanceAction, needle string) bool {
			return strings.Contains(strings.ToLower(a.ActionID), needle) ||
				strings.Contains(strings.ToLower(a.TxHash), needle) ||
				strings.Contains(strings.ToLower(a.Type), needle)
		},
	)
	return governanceActionsResponse{
		Actions: pageItems,
		Total:   total,
		Page:    page,
		Count:   count,
	}
}

// drepDirectoryResponse is the GET /wallet/dreps response: one page of the
// node's DRep directory plus the total number of DReps that matched the search,
// so the client can page through them.
type drepDirectoryResponse struct {
	DReps []chain.DRepListItem `json:"dreps"`
	Total int                  `json:"total"`
	Page  int                  `json:"page"`
	Count int                  `json:"count"`
}

// filterAndPageDReps applies the read-only directory's server-side search and
// pagination over the node's full DRep list. The search (q) is a
// case-insensitive substring match against the DRep's bech32 id, CIP-129 hex
// payload, and metadata anchor URL. Matching hex as a substring is what lets a
// bare 28-byte credential — which is only the tail of the 29-byte CIP-129
// payload the node reports — still find its DRep.
func filterAndPageDReps(
	dreps []chain.DRepListItem,
	q, pageStr, countStr string,
) drepDirectoryResponse {
	pageItems, total, page, count := filterAndPage(
		dreps,
		q,
		pageStr,
		countStr,
		func(d chain.DRepListItem, needle string) bool {
			anchorURL := ""
			if d.Metadata != nil {
				anchorURL = d.Metadata.URL
			}
			return strings.Contains(strings.ToLower(d.DRepID), needle) ||
				strings.Contains(strings.ToLower(d.Hex), needle) ||
				strings.Contains(strings.ToLower(anchorURL), needle)
		},
	)
	return drepDirectoryResponse{
		DReps: pageItems,
		Total: total,
		Page:  page,
		Count: count,
	}
}

// registerPoolRoutes wires the Stake Pool Operations (SPO) endpoints under
// /wallet/pool/. Air-gap builders (pool ID, opcert payload/assembly, metadata,
// air-gap registration cert) are ungated and need no node — they are pure
// transforms over operator-supplied data. Seed-derived credential/cert/opcert
// building needs the active wallet + spending password but no node (offline).
// KES-period and retirement submission need a node (gated / readyGate).
func registerPoolRoutes(mux *http.ServeMux, st Statuser, po PoolOps) {
	// 1. Credentials (active wallet + password; offline).
	mux.HandleFunc(
		"POST /wallet/pool/credentials",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.Credentials(req.Password)
			serve(w, v, err)
		},
	)

	// 2. KES period (node tip + genesis; gated on a queryable node).
	mux.HandleFunc(
		"GET /wallet/pool/kes-period",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := po.KESPeriod(r.Context())
			serve(w, v, err)
		}),
	)

	// 2. Operational certificate: issue (seed).
	mux.HandleFunc(
		"POST /wallet/pool/opcert",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password    string `json:"password"`
				KESIndex    uint32 `json:"kes_index"`
				IssueNumber uint64 `json:"issue_number"`
				KESPeriod   uint64 `json:"kes_period"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.IssueOpCert(
				req.Password,
				req.KESIndex,
				req.IssueNumber,
				req.KESPeriod,
			)
			serve(w, v, err)
		},
	)

	// 2. Operational certificate: KES rotation (seed) — new KES key + counter bump.
	mux.HandleFunc(
		"POST /wallet/pool/opcert/rotate",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password        string `json:"password"`
				NewKESIndex     uint32 `json:"new_kes_index"`
				PrevIssueNumber uint64 `json:"prev_issue_number"`
				KESPeriod       uint64 `json:"kes_period"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.RotateKES(
				req.Password,
				req.NewKESIndex,
				req.PrevIssueNumber,
				req.KESPeriod,
			)
			serve(w, v, err)
		},
	)

	// Air-gap: opcert to-be-signed payload (no wallet needed).
	mux.HandleFunc(
		"POST /wallet/pool/opcert/payload",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				KESVKeyHex  string `json:"kes_vkey_hex"`
				IssueNumber uint64 `json:"issue_number"`
				KESPeriod   uint64 `json:"kes_period"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.OpCertPayload(
				req.KESVKeyHex,
				req.IssueNumber,
				req.KESPeriod,
			)
			serve(w, v, err)
		},
	)

	// Air-gap: assemble opcert from an externally-produced cold-key signature.
	mux.HandleFunc(
		"POST /wallet/pool/opcert/assemble",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ColdVKeyHex  string `json:"cold_vkey_hex"`
				KESVKeyHex   string `json:"kes_vkey_hex"`
				SignatureHex string `json:"signature_hex"`
				IssueNumber  uint64 `json:"issue_number"`
				KESPeriod    uint64 `json:"kes_period"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.AssembleOpCert(
				req.ColdVKeyHex,
				req.KESVKeyHex,
				req.SignatureHex,
				req.IssueNumber,
				req.KESPeriod,
			)
			serve(w, v, err)
		},
	)

	// 6. Metadata builder (pure transform; no wallet/node).
	mux.HandleFunc(
		"POST /wallet/pool/metadata",
		func(w http.ResponseWriter, r *http.Request) {
			var in poolops.MetadataInput
			if !decodeBody(w, r, &in) {
				return
			}
			v, err := po.BuildMetadata(in)
			serve(w, v, err)
		},
	)

	// Air-gap import: pool ID from an external cold vkey (pure transform).
	mux.HandleFunc(
		"POST /wallet/pool/id",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ColdVKeyHex string `json:"cold_vkey_hex"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			id, idHex, err := po.PoolIDFromColdVKey(req.ColdVKeyHex)
			serve(
				w,
				map[string]string{"pool_id": id, "pool_id_hex": idHex},
				err,
			)
		},
	)

	// 3/4. Registration / update certificate (seed): build the canonical cert.
	mux.HandleFunc(
		"POST /wallet/pool/registration",
		func(w http.ResponseWriter, r *http.Request) {
			var req poolRegistrationSeedRequest
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.BuildRegistrationFromSeed(req.Password, req.params())
			serve(w, v, err)
		},
	)

	// 3/4. Registration / update certificate (air-gap): build from imported keys.
	mux.HandleFunc(
		"POST /wallet/pool/registration/airgap",
		func(w http.ResponseWriter, r *http.Request) {
			var req poolRegistrationAirGapRequest
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.BuildRegistrationAirGap(
				poolops.AirGapRegistrationParams{
					RegistrationParams: req.params(),
					VRFKeyHashHex:      req.VRFKeyHashHex,
				},
			)
			serve(w, v, err)
		},
	)

	// 3/4. Registration / update transaction submission (seed; needs a fully
	// synced node). Locks the pool deposit only for a pool not yet registered.
	mux.HandleFunc(
		"POST /wallet/pool/registration/submit",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req poolRegistrationSeedRequest
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.SubmitRegistration(
				r.Context(),
				req.Password,
				req.params(),
			)
			serve(w, v, err)
		}),
	)

	// 5. Retirement certificate (seed or air-gap cold vkey).
	mux.HandleFunc(
		"POST /wallet/pool/retirement/cert",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password    string `json:"password"`
				ColdVKeyHex string `json:"cold_vkey_hex"`
				Epoch       uint64 `json:"epoch"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.BuildRetirementCert(
				req.Password,
				req.ColdVKeyHex,
				req.Epoch,
			)
			serve(w, v, err)
		},
	)

	// 5. Retirement transaction submission (seed; needs a fully synced node).
	mux.HandleFunc(
		"POST /wallet/pool/retirement/submit",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
				Epoch    uint64 `json:"epoch"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := po.SubmitRetirement(r.Context(), req.Password, req.Epoch)
			serve(w, v, err)
		}),
	)
}

// surveyListResponse is the GET /wallet/surveys response: one page of surveys
// plus the total that matched the search, status and linked filters.
type surveyListResponse struct {
	Surveys []survey.Summary `json:"surveys"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	Count   int              `json:"count"`
	Partial bool             `json:"partial,omitempty"`
}

// registerSurveyRoutes registers the CIP-179 routes. Reads come from the
// embedded node only. Building a response, survey or cancellation returns a
// pending transaction that POST /wallet/send/{id}/confirm signs and submits.
func registerSurveyRoutes(mux *http.ServeMux, st Statuser, sv Surveys) {
	mux.HandleFunc(
		"GET /wallet/surveys",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			list, err := sv.List(r.Context())
			partial := errors.Is(err, survey.ErrIndexing)
			if err != nil && !partial {
				serveSurvey(w, list, err)
				return
			}
			q := r.URL.Query()
			if status := q.Get("status"); status != "" {
				list = slices.DeleteFunc(
					slices.Clone(list),
					func(s survey.Summary) bool { return s.Status != status },
				)
			}
			// linked=true keeps only surveys a governance action links to, which is
			// all the governance browser needs.
			if q.Get("linked") == "true" {
				list = slices.DeleteFunc(
					slices.Clone(list),
					func(s survey.Summary) bool { return len(s.LinkedActions) == 0 },
				)
			}
			items, total, page, count := filterAndPage(
				list,
				q.Get("q"),
				q.Get("page"),
				q.Get("count"),
				func(s survey.Summary, needle string) bool {
					return strings.Contains(strings.ToLower(s.Title), needle) ||
						strings.Contains(
							strings.ToLower(s.Description),
							needle,
						) ||
						strings.Contains(strings.ToLower(s.ID), needle)
				},
			)
			writeJSON(
				w,
				http.StatusOK,
				surveyListResponse{
					Surveys: items,
					Total:   total,
					Page:    page,
					Count:   count,
					Partial: partial,
				},
			)
		}),
	)
	mux.HandleFunc(
		"GET /wallet/surveys/{id}",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			d, err := sv.Get(r.Context(), r.PathValue("id"))
			serveSurvey(w, d, err)
		}),
	)
	mux.HandleFunc(
		"POST /wallet/surveys/{id}/reveal",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			var req survey.RevealRequest
			if !decodeBody(w, r, &req) {
				return
			}
			req.Survey = r.PathValue("id")
			d, err := sv.Reveal(r.Context(), req)
			serveSurvey(w, d, err)
		}),
	)
	mux.HandleFunc(
		"POST /wallet/surveys/respond",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req survey.RespondRequest
			if !decodeBody(w, r, &req) {
				return
			}
			pv, err := sv.Respond(r.Context(), req)
			serveSurvey(w, pv, err)
		}),
	)
	mux.HandleFunc(
		"POST /wallet/surveys/create",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req survey.CreateRequest
			if !decodeBody(w, r, &req) {
				return
			}
			pv, err := sv.Create(r.Context(), req)
			serveSurvey(w, pv, err)
		}),
	)
	mux.HandleFunc(
		"POST /wallet/surveys/cancel",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req survey.CancelRequest
			if !decodeBody(w, r, &req) {
				return
			}
			pv, err := sv.Cancel(r.Context(), req)
			serveSurvey(w, pv, err)
		}),
	)
}

// registerAnswerRoutes registers the CIP-204 route. It returns a pending
// transaction that POST /wallet/send/{id}/confirm signs and submits.
func registerAnswerRoutes(mux *http.ServeMux, st Statuser, ga GovernanceAnswers) {
	mux.HandleFunc(
		"POST /wallet/governance/answers",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req cip204.AnswerRequest
			if !decodeBody(w, r, &req) {
				return
			}
			pv, err := ga.Build(r.Context(), req)
			serveAnswer(w, pv, err)
		}),
	)
}

// registerMultiSigRoutes wires the native multi-signature endpoints under
// /wallet/multisig. Account management (list/create/get/delete) and sharing the
// wallet's own participant key are local/offline; balance is a node read
// (gated); build and submit need a synced node (readyGate). sign is ungated,
// but it resolves the transaction's inputs through the chain before signing, so
// it fails while the node cannot answer UTxO lookups.
func registerMultiSigRoutes(
	mux *http.ServeMux,
	st Statuser,
	vlt Vault,
	sp Spender,
	ms MultiSig,
	network string,
	bindActive func(vault.WalletMeta),
) {
	// List saved multi-sig accounts.
	mux.HandleFunc(
		"GET /wallet/multisig",
		func(w http.ResponseWriter, _ *http.Request) {
			v, err := ms.List()
			serve(w, v, err)
		},
	)

	// Create a multi-signature account. It is a wallet now, so it is composed
	// from the policy and then stored in the vault, which is why this needs the
	// vault password like any other add-wallet call.
	mux.HandleFunc(
		"POST /wallet/multisig",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				multisig.CreateRequest
				VaultPassword string `json:"vault_password"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			net, ok := resolveNetwork(w, req.Network, network)
			if !ok {
				return
			}
			req.Network = net
			if !requirePassword(w, req.VaultPassword) {
				return
			}
			// Compose first: an invalid policy should be rejected before the vault is
			// touched at all.
			acct, err := ms.Compose(req.CreateRequest)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			policy, err := json.Marshal(acct.Policy)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			// Empty id: this is a new account, so the vault assigns one. Migration is
			// the only caller that supplies an existing id.
			meta, err := vlt.AddScriptWallet(
				"",
				acct.Label,
				acct.Network,
				vault.ScriptMeta{
					Policy:        policy,
					ScriptCBOR:    acct.ScriptCBOR,
					ScriptAddress: acct.ScriptAddress,
				},
				req.VaultPassword,
			)
			if err != nil {
				serve(w, struct{}{}, err)
				return
			}
			// Adding a wallet selects it, as the other add-wallet paths do. Without
			// this the response would claim the new wallet is active while balance
			// and send requests kept answering for the previous one.
			// When the selection fails the wallet is still created, so the response
			// says so with a truthful active flag rather than a failure status: a 5xx
			// would misdescribe a request that did create the resource, and a client
			// retrying it hits the duplicate-script check. The client reconciles from
			// `active` (see applyAdded) and can activate the wallet by id.
			activeID := ""
			if active, aErr := vlt.SetActive(meta.ID); aErr == nil {
				bindActive(active)
				meta = active
				activeID = meta.ID
			}
			serve(w, toWalletView(meta, activeID), nil)
		},
	)

	// The active wallet's own CIP-1854 multi-sig participant key, to share. Needs
	// the spending password to unlock the seed; ungated (pure crypto, no node).
	mux.HandleFunc(
		"POST /wallet/multisig/my-key",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Password string `json:"password"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := ms.MyKey(req.Password)
			serve(w, v, err)
		},
	)

	// Fetch one saved account.
	mux.HandleFunc(
		"GET /wallet/multisig/{id}",
		func(w http.ResponseWriter, r *http.Request) {
			v, err := ms.Get(r.PathValue("id"))
			serve(w, v, err)
		},
	)

	// Balance held at the account's script address.
	mux.HandleFunc(
		"GET /wallet/multisig/{id}/balance",
		gated(st, func(w http.ResponseWriter, r *http.Request) {
			v, err := ms.Balance(r.Context(), r.PathValue("id"))
			serve(w, map[string]string{"lovelace": v}, err)
		}),
	)

	// Build an unsigned spend from the account's script address.
	mux.HandleFunc(
		"POST /wallet/multisig/{id}/build",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req multisig.BuildRequest
			if !decodeBody(w, r, &req) {
				return
			}
			v, err := ms.Build(r.Context(), r.PathValue("id"), req)
			serve(w, v, err)
		}),
	)

	// Co-sign an unsigned multi-sig tx with the wallet's CIP-1854 key. Ungated
	// like sign-tx; the effect check needs chain UTxO lookups, not a synced tip.
	mux.HandleFunc(
		"POST /wallet/multisig/sign",
		func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				UnsignedTxCBOR string `json:"unsigned_tx_cbor"`
				Password       string `json:"password"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if err := requireCompleteEffects(r.Context(), sp, req.UnsignedTxCBOR); err != nil {
				serve(w, struct{}{}, err)
				return
			}
			v, err := ms.Sign(req.UnsignedTxCBOR, req.Password)
			serve(w, v, err)
		},
	)

	// Attach the script + collected witnesses and broadcast (threshold enforced).
	mux.HandleFunc(
		"POST /wallet/multisig/{id}/submit",
		readyGate(st, func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				UnsignedTxCBOR string   `json:"unsigned_tx_cbor"`
				Witnesses      []string `json:"witnesses"`
			}
			if !decodeBody(w, r, &req) {
				return
			}
			if err := requireCompleteEffects(r.Context(), sp, req.UnsignedTxCBOR); err != nil {
				serve(w, struct{}{}, err)
				return
			}
			v, err := ms.Submit(
				r.Context(),
				r.PathValue("id"),
				req.UnsignedTxCBOR,
				req.Witnesses,
			)
			serve(w, v, err)
		}),
	)
}

// importDecodeResponse is decode-tx's response: the vkey-path TxSummary with
// an optional multisig classification block merged in. When the pasted tx is
// a native-script multi-sig spend, Kind is overridden to "native_multisig"
// and MultiSig carries the policy/participant detail from ms.InspectTx.
type importDecodeResponse struct {
	spend.TxSummary
	MultiSig *multisig.TxInfo `json:"multisig,omitempty"`
}

// importDecode, importCosign, and importSubmit back the decode-tx/cosign-tx/
// submit-tx routes. Each classifies the pasted tx via ms.InspectTx first and
// routes native-script multi-sig transactions through the MultiSig service;
// everything else (vkey path) delegates to the Spender, unchanged from the
// prior (vkey-only) behavior.
func importDecode(
	ctx context.Context,
	sp Spender,
	ms MultiSig,
	txCbor string,
) (importDecodeResponse, error) {
	info, err := ms.InspectTx(txCbor)
	if err != nil {
		return importDecodeResponse{}, err
	}
	summary, err := sp.DecodeTx(ctx, txCbor)
	if err != nil {
		return importDecodeResponse{}, err
	}
	resp := importDecodeResponse{TxSummary: summary}
	if info.IsMultiSig {
		resp.Kind = "native_multisig"
		resp.MultiSig = &info
	}
	return resp, nil
}

// requireCompleteEffects applies the vkey path's signing gate to a
// transaction the multisig service is about to sign or broadcast: every input
// and collateral input must resolve and no effect may be unsupported. It runs
// before the multisig service so the keystore is never unlocked, and nothing is
// submitted, for a transaction whose effects the wallet cannot account for.
func requireCompleteEffects(
	ctx context.Context,
	sp Spender,
	txCbor string,
) error {
	summary, err := sp.DecodeTx(ctx, txCbor)
	if err != nil {
		return err
	}
	if err := summary.ValidateForSigning(); err != nil {
		return fmt.Errorf(
			"%w: transaction effects are incomplete: %w",
			spend.ErrInvalidTx,
			err,
		)
	}
	return nil
}

func importCosign(
	ctx context.Context,
	sp Spender,
	ms MultiSig,
	txCbor, password string,
	partial bool,
) (any, error) {
	info, err := ms.InspectTx(txCbor)
	if err != nil {
		return nil, err
	}
	if info.IsMultiSig {
		if err := requireCompleteEffects(ctx, sp, txCbor); err != nil {
			return nil, err
		}
		return ms.CosignImported(txCbor, password)
	}
	return sp.CosignTx(ctx, txCbor, password, partial)
}

func importSubmit(
	ctx context.Context,
	sp Spender,
	ms MultiSig,
	txCbor string,
) (any, error) {
	info, err := ms.InspectTx(txCbor)
	if err != nil {
		return nil, err
	}
	if info.IsMultiSig {
		if err := requireCompleteEffects(ctx, sp, txCbor); err != nil {
			return nil, err
		}
		return ms.SubmitImported(ctx, txCbor)
	}
	return sp.SubmitTxCbor(ctx, txCbor)
}

// decodeBody decodes a JSON request body into v, writing a 400 and returning
// false on malformed input.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]string{"error": "invalid JSON body"},
		)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(
			w,
			http.StatusBadRequest,
			map[string]string{"error": "invalid JSON body"},
		)
		return false
	}
	return true
}

// resolveNetwork returns the effective network for a wallet request, defaulting
// to the node's network and rejecting a mismatch (a wallet derived for a
// different network than the node always reads as empty). ok is false when it
// has already written an error response.
func resolveNetwork(
	w http.ResponseWriter,
	reqNet, nodeNet string,
) (string, bool) {
	if reqNet == "" {
		return nodeNet, true
	}
	if reqNet != nodeNet {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf(
				"network mismatch: node is running %s, request says %s",
				nodeNet,
				reqNet,
			),
		})
		return "", false
	}
	return reqNet, true
}

// gated blocks wallet reads until the node can serve queries (ready or syncing).
func gated(st Statuser, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state := st.Status().State
		if !nodeQueryable(state) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": "node not ready", "state": state,
			})
			return
		}
		next(w, r)
	}
}

func nodeQueryable(state supervisor.NodeState) bool {
	return state == supervisor.StateReady || state == supervisor.StateSyncing
}

// readyGate blocks spending until the node is fully synced (StateReady). It is
// stricter than gated (reads): a spend built against a partial UTxO view could
// select already-spent inputs.
func readyGate(st Statuser, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if state := st.Status().State; state != supervisor.StateReady {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": "node not fully synced", "state": state,
			})
			return
		}
		next(w, r)
	}
}

// serve writes a query result, or maps a known error to its HTTP status code
// (falling back to 500). The spend and vault sentinels carry the precise
// client-facing code so the caller can distinguish e.g. wrong-password from
// insufficient-funds or a locked vault.
func serve[T any](w http.ResponseWriter, v T, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, chain.ErrNotFound):
		writeJSON(
			w,
			http.StatusNotFound,
			errBody(err),
		) // 404: node has no record of this transaction
	case errors.Is(err, vault.ErrNoVault):
		writeJSON(w, http.StatusNotFound, errBody(err)) // 404: no vault yet
	case errors.Is(err, vault.ErrVaultExists):
		writeJSON(
			w,
			http.StatusConflict,
			errBody(err),
		) // 409: vault already exists
	case errors.Is(err, vault.ErrUnknownWallet),
		errors.Is(err, vault.ErrUnknownAccount):
		writeJSON(w, http.StatusNotFound, errBody(err)) // 404
	case errors.Is(err, vault.ErrDuplicateWallet),
		errors.Is(err, vault.ErrDuplicateAccount):
		writeJSON(w, http.StatusConflict, errBody(err)) // 409
	case errors.Is(err, vault.ErrNoSeed),
		errors.Is(err, bursa.ErrInvalidMnemonic):
		writeJSON(
			w,
			http.StatusBadRequest,
			errBody(err),
		) // 400: cannot derive an account without a valid seed
	case errors.Is(err, vault.ErrLocked),
		errors.Is(err, vault.ErrNoActiveWallet),
		errors.Is(err, wallet.ErrNoWallet),
		errors.Is(err, spend.ErrNoWallet),
		errors.Is(
			err,
			poolops.ErrNoWallet,
		),
		errors.Is(err, multisig.ErrNoKeystore):
		writeJSON(
			w,
			http.StatusConflict,
			errBody(err),
		) // 409: locked / no active wallet
	case errors.Is(err, spend.ErrWalletChanged):
		writeJSON(
			w,
			http.StatusConflict,
			errBody(err),
		) // 409: active wallet switched during build
	case errors.Is(err, vault.ErrTPMUnavailable):
		writeJSON(
			w,
			http.StatusConflict,
			errBody(err),
		) // 409: TPM not available on this machine
	case errors.Is(err, vault.ErrCommittedWrite):
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			errBody(err),
		) // 503: state committed, durability sync failed
	case errors.Is(err, keystore.ErrUnlockLimited):
		writeJSON(w, http.StatusTooManyRequests, errBody(err))
	case errors.Is(err, vault.ErrWrongPassword),
		errors.Is(err, spend.ErrWrongPassword),
		errors.Is(
			err,
			poolops.ErrWrongPassword,
		),
		errors.Is(err, multisig.ErrWrongPassword):
		writeJSON(w, http.StatusUnauthorized, errBody(err)) // 401
	case errors.Is(err, spend.ErrInvalidRequest),
		errors.Is(err, spend.ErrInvalidTx),
		errors.Is(err, spend.ErrInvalidWitness),
		errors.Is(err, poolops.ErrInvalidRequest),
		errors.Is(err, multisig.ErrInvalidRequest), errors.Is(err, multisig.ErrInvalidTx),
		errors.Is(err, multisig.ErrInvalidWitness),
		errors.Is(err, contacts.ErrInvalidRequest):
		writeJSON(w, http.StatusBadRequest, errBody(err)) // 400
	case errors.Is(err, contacts.ErrNotFound),
		errors.Is(err, spend.ErrUnknownPending), errors.Is(err, multisig.ErrUnknownAccount):
		writeJSON(w, http.StatusNotFound, errBody(err)) // 404
	case errors.Is(err, contacts.ErrPersistenceUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, errBody(err))
	case errors.Is(err, spend.ErrExpiredPending):
		writeJSON(w, http.StatusGone, errBody(err)) // 410
	case errors.Is(err, spend.ErrInsufficientFunds),
		errors.Is(err, spend.ErrSubmitRejected),
		errors.Is(
			err,
			spend.ErrNoChange,
		),
		errors.Is(err, poolops.ErrSubmitRejected),
		errors.Is(
			err,
			multisig.ErrInsufficientFunds,
		),
		errors.Is(err, multisig.ErrSubmitRejected):
		// 422: the request was understood but cannot be fulfilled; the node's
		// structured rejection reason (for submit), the funding shortfall, or the
		// "already in the requested state" note rides along in the message.
		writeJSON(w, http.StatusUnprocessableEntity, errBody(err))
	case errors.Is(err, spend.ErrSubmitUnknown),
		errors.Is(err, multisig.ErrSubmitUnknown),
		errors.Is(err, poolops.ErrSubmitUnknown):
		writeJSON(w, http.StatusServiceUnavailable, errBody(err))
	default:
		writeJSON(w, http.StatusInternalServerError, errBody(err))
	}
}

// serveDex maps DEX errors to HTTP statuses (the generic serve only knows the
// wallet/spend sentinels).
func serveDex[T any](w http.ResponseWriter, v T, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, dex.ErrInvalidRequest):
		writeJSON(w, http.StatusBadRequest, errBody(err)) // 400
	case errors.Is(err, dex.ErrNoRoute):
		writeJSON(
			w,
			http.StatusNotFound,
			errBody(err),
		) // 404: no pool for the pair
	case errors.Is(err, dex.ErrNotMainnet):
		// 422: understood, but unavailable on this network (pools are mainnet-only).
		writeJSON(w, http.StatusUnprocessableEntity, errBody(err))
	default:
		writeJSON(w, http.StatusInternalServerError, errBody(err))
	}
}

// serveSurvey maps survey errors to HTTP statuses and leaves the rest (spend
// and wallet sentinels) to serve.
func serveSurvey[T any](w http.ResponseWriter, v T, err error) {
	switch {
	case errors.Is(err, survey.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody(err))
	case errors.Is(err, survey.ErrInvalid):
		writeJSON(w, http.StatusBadRequest, errBody(err))
	case errors.Is(err, survey.ErrConsentRequired):
		writeJSON(w, http.StatusForbidden, errBody(err))
	case errors.Is(err, survey.ErrIndexing),
		errors.Is(err, survey.ErrHistoryTooLarge):
		writeJSON(w, http.StatusServiceUnavailable, errBody(err))
	default:
		serve(w, v, err)
	}
}

// serveAnswer maps CIP-204 builder errors to HTTP statuses and leaves the rest
// (spend and wallet sentinels) to serve.
func serveAnswer[T any](w http.ResponseWriter, v T, err error) {
	switch {
	case errors.Is(err, cip204.ErrActionNotFound):
		writeJSON(w, http.StatusNotFound, errBody(err))
	case errors.Is(err, cip204.ErrActionClosed),
		errors.Is(err, cip204.ErrCredentialIneligible):
		writeJSON(w, http.StatusUnprocessableEntity, errBody(err))
	case errors.Is(err, cip204.ErrWindowUnknown),
		errors.Is(err, chain.ErrAnswerHistoryUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, errBody(err))
	default:
		serve(w, v, err)
	}
}

func serveNFT[T any](w http.ResponseWriter, v T, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, nft.ErrNoWallet):
		writeJSON(w, http.StatusConflict, errBody(err))
	default:
		writeJSON(w, http.StatusInternalServerError, errBody(err))
	}
}

func errBody(err error) map[string]string {
	return map[string]string{"error": err.Error()}
}

func setSecretResponseHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(
			w,
			"internal error encoding response",
			http.StatusInternalServerError,
		)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}
