// Package spend builds and holds unsigned Cardano send transactions using the
// Apollo tx-builder. A two-step Build→Confirm flow lets the caller preview the
// transaction before committing the spend password to decrypt the signing keys.
package spend

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	apollo "github.com/Salvionied/apollo/v2"
	"github.com/Salvionied/apollo/v2/backend"
	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/bip32"
	"github.com/blinklabs-io/bursa/ui/internal/cardanonet"
	"github.com/blinklabs-io/bursa/ui/internal/keystore"
	"github.com/blinklabs-io/bursa/ui/internal/submissionctx"
	"github.com/blinklabs-io/bursa/ui/internal/submissionerror"
	"github.com/blinklabs-io/bursa/ui/internal/txwitness"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
	"github.com/blinklabs-io/gouroboros/cbor"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"
)

// ErrNoWallet is returned when Build is called without a wallet account configured.
// Sentinel errors. The API layer maps these to HTTP status codes; callers can
// match them with errors.Is. Service methods wrap them with context.
var (
	// ErrNoWallet: no spending wallet configured yet (→ 409).
	ErrNoWallet = errors.New("no wallet set")
	// ErrInvalidRequest: a malformed recipient, amount, or asset (→ 400).
	ErrInvalidRequest = errors.New("invalid send request")
	// ErrInsufficientFunds: coin selection / balancing could not fund the send (→ 422).
	ErrInsufficientFunds = errors.New("insufficient funds")
	// ErrWrongPassword: keystore authentication failed with the supplied password (→ 401).
	ErrWrongPassword = errors.New("incorrect spending password")
	// ErrUnknownPending: no pending transaction for the given id (→ 404).
	ErrUnknownPending = errors.New("unknown pending id")
	// ErrExpiredPending: the pending transaction existed but its TTL elapsed (→ 410).
	ErrExpiredPending = errors.New("expired pending id")
	// ErrSubmitRejected: the node rejected the signed transaction; the wrapped
	// message carries its structured reason (→ 422).
	ErrSubmitRejected = errors.New("transaction rejected by node")
	// ErrSubmitUnknown: broadcast outcome was not known before its deadline (→ 503).
	ErrSubmitUnknown = errors.New("transaction submission outcome unknown")
	// ErrWalletChanged: the active wallet changed while a transaction was being
	// built, so the preview is discarded instead of storing a stale pending send.
	ErrWalletChanged = errors.New("wallet changed while building transaction")
	// ErrInvalidTx: a supplied transaction CBOR is malformed or could not be
	// loaded (→ 400). Used by the air-gap sign/submit endpoints.
	ErrInvalidTx = errors.New("invalid transaction")
	// ErrInvalidWitness: a supplied witness CBOR is malformed, or none of its
	// witnesses match the transaction's required signers (→ 400).
	ErrInvalidWitness = errors.New("invalid witness")
)

// pendingTTL bounds how long a built-but-unconfirmed transaction is held. After
// it elapses the preview's UTxOs/params may be stale, so Confirm rejects it.
const pendingTTL = 5 * time.Minute

// Asset represents a native asset unit + quantity within a send request or output.
type Asset struct {
	Unit string `json:"unit"` // policyId (56 hex chars) + assetName (hex)
	// Quantity is a decimal string, not a JSON number, so uint64 values beyond
	// the JS safe-integer range (2^53) survive the round-trip to the browser
	// without precision loss — matching the read-side balance API.
	Quantity string `json:"quantity"`
}

// SendRequest is the caller-supplied parameters for a single send.
type SendRequest struct {
	To       string  `json:"to"`
	Lovelace string  `json:"lovelace"` // decimal lovelace string; see Asset.Quantity
	Assets   []Asset `json:"assets,omitempty"`
}

// Output is one output as presented in the preview.
type Output struct {
	Address  string  `json:"address"`
	Lovelace string  `json:"lovelace"` // decimal lovelace string; see Asset.Quantity
	Assets   []Asset `json:"assets,omitempty"`
}

// Preview is returned from Build: all data the caller needs to present a
// confirmation screen. PendingID is the opaque token to pass to Confirm.
type Preview struct {
	PendingID string   `json:"pending_id"`
	Inputs    []string `json:"inputs"` // "txhash#index" of selected inputs
	Outputs   []Output `json:"outputs"`
	Fee       string   `json:"fee"`    // decimal lovelace string; see Asset.Quantity
	Change    string   `json:"change"` // decimal lovelace string ("0" if absorbed as fee)
}

// TxResult is returned from Confirm after successful submission.
type TxResult struct {
	TxHash string `json:"tx_hash"`
}

// TxSummaryOutput is one output (or reward withdrawal) as presented in a
// decoded transaction summary.
type TxSummaryOutput struct {
	Address  string  `json:"address"`
	Lovelace string  `json:"lovelace"` // decimal lovelace string; see Asset.Quantity
	Assets   []Asset `json:"assets,omitempty"`
}

// TxSummaryInput identifies a consumed input and includes its chain value when
// resolution succeeds. Resolved remains false when DecodeTx is used offline or
// the referenced UTxO is unavailable, so callers never mistake a bare reference
// for a verified value.
type TxSummaryInput struct {
	TxHash   string  `json:"tx_hash"`
	Index    uint32  `json:"index"`
	Resolved bool    `json:"resolved"`
	Address  string  `json:"address,omitempty"`
	Lovelace string  `json:"lovelace,omitempty"`
	Assets   []Asset `json:"assets,omitempty"`
}

// TxSummarySigner identifies a vkey witness (present or still needed) by its
// Blake2b-224 key hash. Role is only populated in WalletCanAdd, where it tells
// the caller which of the wallet's own keys (payment/stake/drep) would
// produce that witness.
type TxSummarySigner struct {
	KeyHash string `json:"key_hash"`
	Role    string `json:"role,omitempty"` // "payment"|"stake"|"drep" (only in wallet_can_add)
}

// TxSummaryCredential identifies a public ledger credential without exposing
// any key material.
type TxSummaryCredential struct {
	Type string `json:"type"` // "key_hash"|"script_hash"
	Hash string `json:"hash"`
}

// TxSummaryDRep identifies a vote-delegation destination. Hash is absent for
// the two predefined destinations.
type TxSummaryDRep struct {
	Type string `json:"type"` // "key_hash"|"script_hash"|"abstain"|"no_confidence"|"unknown"
	Hash string `json:"hash,omitempty"`
}

// TxSummaryPoolRelay is one relay announced by a pool registration. Type is
// "single_host_addr", "single_host_name", "multi_host_name", or "unknown".
type TxSummaryPoolRelay struct {
	Type     string  `json:"type"`
	Port     *uint32 `json:"port,omitempty"`
	IPv4     string  `json:"ipv4,omitempty"`
	IPv6     string  `json:"ipv6,omitempty"`
	Hostname string  `json:"hostname,omitempty"`
}

// TxSummaryPoolMetadata is the off-chain metadata anchor of a pool.
type TxSummaryPoolMetadata struct {
	URL  string `json:"url"`
	Hash string `json:"hash"`
}

// TxSummaryPoolParams carries the terms a pool registration commits the
// operator to. The margin is an exact rational. Relays is always present and
// Metadata is null when the certificate has none, so absence is explicit.
type TxSummaryPoolParams struct {
	Pledge            string                 `json:"pledge_lovelace"`
	Cost              string                 `json:"cost_lovelace"`
	MarginNumerator   string                 `json:"margin_numerator"`
	MarginDenominator string                 `json:"margin_denominator"`
	VrfKeyHash        string                 `json:"vrf_key_hash"`
	LeiosPublicKey    string                 `json:"leios_public_key,omitempty"`
	Relays            []TxSummaryPoolRelay   `json:"relays"`
	Metadata          *TxSummaryPoolMetadata `json:"metadata"`
}

// TxSummaryAnchor is a governance metadata anchor: a URL and the hash of the
// document it should serve.
type TxSummaryAnchor struct {
	URL  string `json:"url"`
	Hash string `json:"hash"`
}

// TxSummaryCertificate describes the public ledger identities and value
// affected by a transaction certificate.
type TxSummaryCertificate struct {
	Kind            string               `json:"kind"`
	StakeCredential *TxSummaryCredential `json:"stake_credential,omitempty"`
	PoolID          string               `json:"pool_id,omitempty"`
	DRep            *TxSummaryDRep       `json:"drep,omitempty"`
	DRepCredential  *TxSummaryCredential `json:"drep_credential,omitempty"`
	Deposit         string               `json:"deposit_lovelace,omitempty"`
	Refund          string               `json:"refund_lovelace,omitempty"`
	// DepositImplicit and RefundImplicit mark legacy stake certificates, whose
	// deposit is the protocol key deposit rather than an amount in the
	// certificate. DecodeTx has no protocol parameters to resolve it.
	DepositImplicit         bool                 `json:"deposit_implicit,omitempty"`
	RefundImplicit          bool                 `json:"refund_implicit,omitempty"`
	RewardAccount           *TxSummaryCredential `json:"reward_account,omitempty"`
	PoolOwners              []string             `json:"pool_owners,omitempty"`
	PoolParams              *TxSummaryPoolParams `json:"pool_params,omitempty"`
	RetirementEpoch         *uint64              `json:"retirement_epoch,omitempty"`
	CommitteeColdCredential *TxSummaryCredential `json:"committee_cold_credential,omitempty"`
	CommitteeHotCredential  *TxSummaryCredential `json:"committee_hot_credential,omitempty"`
	// Anchor is the off-chain metadata a DRep registration, DRep update or
	// committee resignation points to. The body commits to it, so it is shown.
	Anchor *TxSummaryAnchor `json:"anchor,omitempty"`
}

// TxSummaryMetadatum is one transaction metadata label and its value in CBOR
// diagnostic notation. Label is a string because labels range to 2^64-1.
type TxSummaryMetadatum struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// TxSummary is a no-password, human-readable preview of a pasted transaction,
// produced by DecodeTx. It classifies the transaction (vkey vs. native
// multisig vs. already complete) and reports which of the wallet's own keys
// could still add a required signature.
type TxSummary struct {
	Kind               string                 `json:"kind"` // "vkey"|"native_multisig"
	Inputs             []TxSummaryInput       `json:"inputs"`
	Outputs            []TxSummaryOutput      `json:"outputs"`
	Fee                string                 `json:"fee"`
	TTL                uint64                 `json:"ttl,omitempty"`
	ValidityStart      uint64                 `json:"validity_start,omitempty"`
	Certificates       []TxSummaryCertificate `json:"certificates,omitempty"`
	Withdrawals        []TxSummaryOutput      `json:"withdrawals,omitempty"` // Address=reward addr
	Mint               []Asset                `json:"mint,omitempty"`
	AuxiliaryDataHash  string                 `json:"auxiliary_data_hash,omitempty"`
	Metadata           []TxSummaryMetadatum   `json:"metadata,omitempty"`
	ScriptDataHash     string                 `json:"script_data_hash,omitempty"`
	CollateralInputs   []TxSummaryInput       `json:"collateral_inputs,omitempty"`
	CollateralReturn   *TxSummaryOutput       `json:"collateral_return,omitempty"`
	TotalCollateral    *string                `json:"total_collateral,omitempty"`
	ReferenceInputs    []TxSummaryInput       `json:"reference_inputs,omitempty"`
	VotingCount        int                    `json:"voting_count,omitempty"`
	ProposalCount      int                    `json:"proposal_count,omitempty"`
	CurrentTreasury    *string                `json:"current_treasury_value,omitempty"`
	TreasuryDonation   string                 `json:"treasury_donation,omitempty"`
	UnsupportedEffects []string               `json:"unsupported_effects,omitempty"`
	NetworkID          *int                   `json:"network_id,omitempty"`
	RequiredSigners    []string               `json:"required_signers,omitempty"`
	ExistingSignatures []TxSummarySigner      `json:"existing_signatures"`
	WalletCanAdd       []TxSummarySigner      `json:"wallet_can_add"`
	IsComplete         bool                   `json:"is_complete"`
}

// ValidateForSigning rejects summaries that cannot account for every effect a
// wallet approval must authorize. DecodeTx itself remains usable offline and
// represents unavailable UTxOs as unresolved references.
func (s TxSummary) ValidateForSigning() error {
	for _, input := range s.Inputs {
		if !input.Resolved {
			return fmt.Errorf(
				"input %s#%d could not be resolved",
				input.TxHash,
				input.Index,
			)
		}
	}
	for _, input := range s.CollateralInputs {
		if !input.Resolved {
			return fmt.Errorf(
				"collateral input %s#%d could not be resolved",
				input.TxHash,
				input.Index,
			)
		}
	}
	if len(s.CollateralInputs) != 0 && s.TotalCollateral == nil {
		return errors.New("collateral inputs have no total collateral bound")
	}
	if len(s.UnsupportedEffects) != 0 {
		return fmt.Errorf(
			"unsupported transaction effects: %s",
			strings.Join(s.UnsupportedEffects, ", "),
		)
	}
	return nil
}

// InspectTx decodes a transaction for an interactive signing approval. It
// applies the live ledger transaction-size limit before any per-input chain
// lookups, then requires a complete effect summary.
func (s *Service) InspectTx(
	ctx context.Context,
	txCbor string,
) (TxSummary, error) {
	txBytes, err := hex.DecodeString(txCbor)
	if err != nil {
		return TxSummary{}, fmt.Errorf("%w: tx hex: %w", ErrInvalidTx, err)
	}
	pp, err := backend.ProtocolParamsContext(ctx, s.chain)
	if err != nil {
		return TxSummary{}, fmt.Errorf("protocol params: %w", err)
	}
	if pp.MaxTxSize <= 0 {
		return TxSummary{}, errors.New(
			"protocol params: invalid max transaction size",
		)
	}
	if len(txBytes) > pp.MaxTxSize {
		return TxSummary{}, fmt.Errorf(
			"transaction size %d exceeds ledger maximum %d",
			len(txBytes),
			pp.MaxTxSize,
		)
	}
	summary, err := s.DecodeTx(ctx, txCbor)
	if err != nil {
		return TxSummary{}, err
	}
	if err := summary.ValidateForSigning(); err != nil {
		return TxSummary{}, fmt.Errorf(
			"transaction effects are incomplete: %w",
			err,
		)
	}
	return summary, nil
}

// UnsignedTx is returned from ExportUnsigned: the completed-but-unsigned
// transaction CBOR (hex) plus the key-hashes that must witness it. It is the
// hand-off artifact carried (file or copy/paste) to an offline, keyed instance
// for signing.
type UnsignedTx struct {
	// UnsignedTxCBOR is the hex-encoded CBOR of the completed Conway tx with an
	// empty witness set.
	UnsignedTxCBOR string `json:"unsigned_tx_cbor"`
	// RequiredSigners are the hex-encoded key-hashes (Blake2b-224) that must
	// witness the transaction.
	RequiredSigners []string `json:"required_signers"`
}

// Witness is returned from SignTx: the vkey witness(es) produced offline for an
// unsigned tx. WitnessCBOR is a hex-encoded CBOR array of common.VkeyWitness
// (one per distinct signing key) ready to be attached by SubmitSigned.
type Witness struct {
	WitnessCBOR string `json:"witness_cbor"`
}

// Keystore is the minimal interface satisfied by *keystore.Keystore. It is
// accepted as an interface so the service can be constructed with a nil keystore
// when only Build is needed, and faked in tests.
type Keystore interface {
	Exists() bool
	Create(mnemonic, password string) error
	Unlock(password string) (mnemonic []byte, err error)
}

type walletSeedStore interface {
	UnlockFor(walletID, password string) (mnemonic []byte, err error)
}

// addressWindow is the number of external (receive) addresses derived for a
// spending account. It matches the read-only wallet's default window so the
// derived addresses (and their indices) line up for signing.
const addressWindow = 20

// feePaddingLovelace is a small safety margin on Apollo's estimated fee. The
// air-gap path embeds required signers before fee estimation; this padding is
// only a conservative buffer for serialization/provider variance.
const feePaddingLovelace = 1000

// pending holds a completed but unsigned tx while awaiting Confirm.
type pending struct {
	tx        *apollo.Apollo
	utxoAddr  map[string]string       // "txhash#index" → bech32 address (for signing)
	utxoValue map[string]hwInputValue // "txhash#index" → resolved input value (hardware display); nil for cert txs
	created   time.Time
	walletID  string
	account   *wallet.Account
	certKinds []CertKind // non-nil for delegation txs; drives stake/DRep witness addition at Confirm
	signer    SignerKind // set for metadata txs: the wallet key whose credential the tx proves
}

// hwInputValue is a resolved input UTxO's value, retained at build time so the
// hardware sign request can show each input's amount (+ native assets) on the
// device. A Cardano input references only (txid, index) — its value is NOT in
// the tx body — so an air-gapped signer (Keystone QR) cannot display the inputs
// or compute the fee without it being supplied out of band.
type hwInputValue struct {
	lovelace uint64
	assets   []HWAsset
}

// hwInputValueOf resolves a loaded UTxO into its lovelace + native-asset value.
func hwInputValueOf(u lcommon.Utxo) hwInputValue {
	v := hwInputValue{lovelace: u.Output.Amount().Uint64()}
	if ma := u.Output.Assets(); ma != nil {
		for _, pol := range ma.Policies() {
			for _, name := range ma.Assets(pol) {
				qty := ma.Asset(pol, name)
				if qty != nil && qty.Sign() > 0 {
					v.assets = append(v.assets, HWAsset{
						PolicyIDHex:  hex.EncodeToString(pol.Bytes()),
						AssetNameHex: hex.EncodeToString(name),
						Amount:       qty.String(),
					})
				}
			}
		}
	}
	return v
}

// Service builds and holds pending send transactions.
type Service struct {
	chain    backend.ChainContext
	keys     Keystore // may be nil for build-only usage
	account  *wallet.Account
	walletID string
	gen      uint64
	chainQ   chainQuerier     // node-backed pool/DRep/account/params queries (delegation); may be nil
	mkID     func() string    // pending id generator; injectable for tests
	now      func() time.Time // injectable for tests

	mu      sync.Mutex
	pending map[string]*pending
}

// NewService constructs a Service. ks may be nil if only Build (not Confirm) is needed.
func NewService(
	cc backend.ChainContext,
	ks Keystore,
	acct *wallet.Account,
) *Service {
	return &Service{
		chain:   cc,
		keys:    ks,
		account: cloneAccount(acct),
		pending: make(map[string]*pending),
		mkID:    randID,
		now:     time.Now,
	}
}

// SetWallet enables spending: it derives the CIP-1852 account for the mnemonic
// and network, encrypts the mnemonic into the keystore under password, and
// records the account so Build/Confirm can run. If a keystore already exists
// (e.g. after a restart) it is not overwritten - the password must unlock it
// and the supplied mnemonic must match before re-attaching to the existing wallet.
// The derived account is returned for display.
func (s *Service) SetWallet(
	mnemonic, network, password string,
) (*wallet.Account, error) {
	if s.keys == nil {
		return nil, errors.New("no keystore configured")
	}
	var acct *wallet.Account
	if s.keys.Exists() {
		mn, err := s.keys.Unlock(password)
		if err != nil {
			return nil, err
		}
		defer func() {
			for i := range mn {
				mn[i] = 0
			}
		}()
		match, err := sameMnemonic(mn, mnemonic)
		if err != nil {
			return nil, err
		}
		if !match {
			return nil, errors.New("mnemonic does not match existing keystore")
		}
		acct, err = wallet.Derive(string(mn), network, addressWindow)
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		acct, err = wallet.Derive(mnemonic, network, addressWindow)
		if err != nil {
			return nil, err
		}
		if err := s.keys.Create(mnemonic, password); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	s.account = cloneAccount(acct)
	s.walletID = ""
	s.gen++
	s.pending = make(map[string]*pending)
	s.mu.Unlock()
	return acct, nil
}

// sameMnemonic reports whether stored and entered decode to the same root key,
// so equivalent Unicode forms of one phrase compare equal.
func sameMnemonic(stored []byte, entered string) (bool, error) {
	enteredBytes := []byte(entered)
	defer keystore.Zero(enteredBytes)
	a, err := bursa.GetRootKeyFromMnemonicBytes(stored, "")
	if err != nil {
		return false, err
	}
	defer keystore.Zero(a)
	b, err := bursa.GetRootKeyFromMnemonicBytes(enteredBytes, "")
	if err != nil {
		return false, err
	}
	defer keystore.Zero(b)
	return subtle.ConstantTimeCompare(a, b) == 1, nil
}

// SetAccount sets the active spending account directly, without creating a
// keystore. The vault owns seed encryption now: the active wallet's account is
// pushed here on unlock/activate, and the keystore adapter routes Unlock to that
// wallet's vault-encrypted seed. Pending sends are cleared so a preview built
// against a previous wallet can't be confirmed under the new one.
func (s *Service) SetAccount(walletID string, acct *wallet.Account) {
	s.mu.Lock()
	s.account = cloneAccount(acct)
	if acct == nil {
		s.walletID = ""
	} else {
		s.walletID = walletID
	}
	s.gen++
	s.pending = make(map[string]*pending)
	s.mu.Unlock()
}

// currentBinding returns a stable snapshot of the active account binding.
func (s *Service) currentBinding() (string, *wallet.Account, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.walletID, cloneAccount(s.account), s.gen
}

// BindingGeneration advances on every SetAccount, so a changed value means the
// active account was rebound since it was last read.
func (s *Service) BindingGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// currentAccount returns a snapshot of the active account under lock (nil if
// none is set). Used by the delegation flow.
func (s *Service) currentAccount() *wallet.Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneAccount(s.account)
}

// Build runs coin selection and fee estimation for req using Apollo, stores the
// incomplete tx under a new pending id, and returns a Preview for user approval.
func (s *Service) Build(ctx context.Context, req SendRequest) (Preview, error) {
	walletID, acct, gen := s.currentBinding()
	if acct == nil {
		return Preview{}, ErrNoWallet
	}
	if len(acct.ReceiveAddresses) == 0 {
		return Preview{}, errors.New("account has no receive addresses")
	}

	// Parse the change address (first receive address is used for change).
	changeAddr, err := lcommon.NewAddress(acct.ReceiveAddresses[0])
	if err != nil {
		return Preview{}, fmt.Errorf("change address: %w", err)
	}

	// Load spendable UTxOs from every receive address; record txref→address for
	// later signing. We pre-load them so Apollo's coin selection can see them
	// without needing a live chain query inside Complete().
	utxoAddr := make(map[string]string)
	utxoValue := make(map[string]hwInputValue)
	var loaded []lcommon.Utxo
	for _, addrStr := range acct.ReceiveAddresses {
		addr, err := lcommon.NewAddress(addrStr)
		if err != nil {
			return Preview{}, fmt.Errorf("address %q: %w", addrStr, err)
		}
		utxos, err := backend.UtxosContext(ctx, s.chain, addr)
		if err != nil {
			return Preview{}, fmt.Errorf("utxos for %s: %w", addrStr, err)
		}
		if len(utxos) > 0 {
			loaded = append(loaded, utxos...)
			for _, u := range utxos {
				ref := makeUtxoRef(u)
				utxoAddr[ref] = addrStr
				utxoValue[ref] = hwInputValueOf(u)
			}
		}
	}

	// Add the recipient payment.
	recvAddr, err := lcommon.NewAddress(req.To)
	if err != nil {
		return Preview{}, fmt.Errorf(
			"%w: recipient %q: %w",
			ErrInvalidRequest,
			req.To,
			err,
		)
	}
	units, err := assetsToUnits(req.Assets)
	if err != nil {
		return Preview{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	lovelace, err := parseAmount(req.Lovelace)
	if err != nil {
		return Preview{}, fmt.Errorf("%w: lovelace: %w", ErrInvalidRequest, err)
	}
	// Complete with the selected input payment key hashes embedded as Conway
	// required signers (the first pass discovers selected inputs; later passes
	// rebuild the tx with that signer set so fee estimation covers the bound body).
	//
	// A send that would leave change just below the min-UTxO floor puts Apollo in
	// the "dust-change dead-zone": adding a change output raises the fee estimate,
	// which drops the change below the floor, which removes the output, which
	// lowers the fee — Apollo's evaluation loop oscillates and Complete() reports
	// "evaluation transaction did not converge". When that happens, retry forcing
	// a growing, largest-first prefix of the loaded UTxOs in as explicit inputs
	// until the combined change clears the floor (see completeForcingPrefix). This
	// pulls in only the minimum extra inputs needed — usually one, matching the
	// legacy builder's "silently pull in another input" behaviour — rather than
	// forcing the whole wallet, which would blow past MaxTxSize on large wallets.
	addrCount := len(acct.ReceiveAddresses)
	a, err := s.completeSend(
		ctx,
		changeAddr,
		recvAddr,
		lovelace,
		units,
		loaded,
		utxoAddr,
		addrCount,
		false,
	)
	if err != nil {
		if !isNonConvergenceError(err) {
			return Preview{}, mapCompleteErr(err)
		}
		a, err = s.completeForcingPrefix(
			ctx,
			changeAddr,
			recvAddr,
			lovelace,
			units,
			loaded,
			utxoAddr,
			addrCount,
		)
		if err != nil {
			return Preview{}, err
		}
	} else {
		// Apollo v2.1.1 absorbs a dust change into the fee instead of returning
		// its former non-convergence error. Treat that absorbed remainder like the
		// legacy dead-zone so an available second input can preserve the user's
		// funds rather than silently becoming fee.
		dust, dustErr := s.isDustChange(ctx, a)
		if dustErr != nil {
			return Preview{}, dustErr
		}
		if dust {
			a, err = s.completeForcingPrefix(ctx, changeAddr, recvAddr, lovelace, units, loaded, utxoAddr, addrCount)
			if err != nil {
				return Preview{}, err
			}
		}
	}

	// Reject locally if signing this would exceed the chain's MaxTxSize, turning a
	// would-be submit-time rejection into a clear, pre-approval error. This covers
	// BOTH paths: the forced-prefix retry can consume extra inputs, but an
	// ordinary coin-selected send of a large amount can select enough inputs to
	// cross the limit on its own without ever entering the dead-zone.
	if err := s.guardTxSize(ctx, a, utxoAddr); err != nil {
		return Preview{}, err
	}

	// Store the pending entry (sweeping any that have outlived their TTL first).
	id := s.mkID()
	s.mu.Lock()
	if s.gen != gen || s.walletID != walletID {
		s.mu.Unlock()
		return Preview{}, ErrWalletChanged
	}
	s.sweepExpiredLocked()
	s.pending[id] = &pending{
		tx:        a,
		utxoAddr:  utxoAddr,
		utxoValue: utxoValue,
		created:   s.now(),
		walletID:  walletID,
		account:   cloneAccount(acct),
	}
	s.mu.Unlock()

	return toPreview(id, a), nil
}

// completeSend runs Apollo coin selection + fee estimation for a single payment,
// iterating until the Conway required-signer set (derived from the selected
// inputs) is stable so fee estimation covers the fully-bound body.
//
// When forceInputs is false, Apollo selects inputs from the loaded pool. When it
// is true, every UTxO in loaded is added as an explicit input and no coin
// selection runs — the caller (completeForcingPrefix) passes a bounded,
// largest-first prefix of the wallet's UTxOs to escape the min-UTxO dust-change
// dead-zone so the combined change clears the min-UTxO floor.
func (s *Service) completeSend(
	ctx context.Context,
	changeAddr, recvAddr lcommon.Address,
	lovelace uint64,
	units []apollo.Unit,
	loaded []lcommon.Utxo,
	utxoAddr map[string]string,
	addrCount int,
	forceInputs bool,
) (*apollo.Apollo, error) {
	var required []lcommon.Blake2b224
	// The loop reruns Complete() until the Conway required-signer set stops
	// growing. That set is discovered from the selected inputs, so it grows by at
	// least one distinct payment-key hash per iteration and is bounded by the
	// distinct signers, which cannot exceed either the number of loaded UTxOs
	// (signers ≤ inputs ≤ len(loaded)) or the number of derived receive addresses
	// (every input's key hash comes from one of them). Bounding by the smaller of
	// the two keeps the worst case tight — a 400-UTxO / 20-address wallet caps at
	// 22 Complete() calls, not 402. +2 covers a full convergence plus a final
	// confirming pass. (addrCount ≤ 0 falls back to the loaded-count bound.)
	bound := len(loaded)
	if addrCount > 0 && addrCount < bound {
		bound = addrCount
	}
	maxAttempts := bound + 2
	for attempt := 0; attempt < maxAttempts; attempt++ {
		next := apollo.New(s.chain).
			SetWallet(apollo.NewExternalWallet(changeAddr)).
			SetChangeAddress(changeAddr).
			SetFeePadding(feePaddingLovelace).
			SetTransactionBodySetTagPolicy(apollo.TransactionBodySetTagPolicyUntagged)
		if forceInputs {
			for _, u := range loaded {
				next = next.AddInput(u)
			}
		} else {
			next = next.AddLoadedUTxOs(loaded...)
		}
		for _, kh := range required {
			next = next.AddRequiredSigner(kh)
		}
		amount := int64(lovelace) //nolint:gosec // validated by parseAmount
		next = next.PayToAddress(
			recvAddr,
			amount,
			units...)

		next, err := next.WithContext(ctx).Complete()
		if err != nil {
			return nil, err
		}
		tx := next.GetTx()
		if tx == nil {
			return nil, errors.New("completed tx is nil")
		}
		actual, err := requiredPaymentKeyHashesForInputs(
			tx.Body.Inputs(),
			utxoAddr,
		)
		if err != nil {
			return nil, err
		}
		if sameKeyHashSet(required, actual) {
			return next, nil
		}
		required = actual
	}
	return nil, errors.New("required signer set did not converge")
}

// vkeyWitnessSizeEstimate is the CBOR size of one vkey witness: a 2-element
// array of a 32-byte verification key and a 64-byte Ed25519 signature —
// array(2) header (1) + bytes(32) (2+32) + bytes(64) (2+64) = 101 bytes, rounded
// up to 102 to cover the per-element set overhead. Complete() leaves the witness
// set empty (witnesses are attached later at Confirm/Sign time), so the size
// guard projects the SIGNED size by adding one such witness per distinct signer.
const vkeyWitnessSizeEstimate = 102

// witnessSetOverhead covers the one-time CBOR framing that appears when the
// empty witness set gains its first vkey-witness field: the witness-set map key
// plus the vkey-witness array header. It is added once (not per witness), so a
// transaction sitting a few bytes under MaxTxSize is not projected as fitting
// when the signed form would just exceed it. 8 bytes is conservative — enough to
// cover a multi-byte array-length header for large witness counts.
const witnessSetOverhead = 8

// completeForcingPrefix escapes the min-UTxO dust-change dead-zone by forcing a
// growing, largest-first prefix of the wallet's UTxOs as explicit inputs,
// stopping at the SMALLEST prefix that converges. Going largest-first means the
// converging prefix is usually just one extra input, so inputs, fee, tx size,
// and address linkage all stay bounded to the minimum needed instead of forcing
// the whole wallet (which crosses MaxTxSize on large wallets).
//
// It sorts a COPY of loaded so the caller's slice — and the utxoAddr/utxoValue
// maps keyed off the same UTxO references — are left untouched.
func (s *Service) completeForcingPrefix(
	ctx context.Context,
	changeAddr, recvAddr lcommon.Address,
	lovelace uint64,
	units []apollo.Unit,
	loaded []lcommon.Utxo,
	utxoAddr map[string]string,
	addrCount int,
) (*apollo.Apollo, error) {
	sorted := make([]lcommon.Utxo, len(loaded))
	copy(sorted, loaded)
	// Order by lovelace descending. Output.Amount() is lovelace only (native
	// assets live in Assets()), so for a token send the prefix grows by lovelace
	// until it reaches the UTxO holding the asset — bounded by the
	// asset-underflow arm of isInsufficientFundsError and by guardTxSize, not a
	// correctness issue, just larger prefixes for token sends than ADA sends.
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Output.Amount().
			Uint64() >
			sorted[j].Output.Amount().
				Uint64()
	})

	for k := 1; k <= len(sorted); k++ {
		a, err := s.completeSend(
			ctx,
			changeAddr,
			recvAddr,
			lovelace,
			units,
			sorted[:k],
			utxoAddr,
			addrCount,
			true,
		)
		if err != nil {
			// Insufficient funds: the forced prefix does not yet cover payment+fee.
			// Non-convergence: still inside the dust-change dead-zone. Either way,
			// grow the prefix by one more (larger-first) UTxO and retry.
			if isInsufficientFundsError(err) || isNonConvergenceError(err) {
				continue
			}
			return nil, mapCompleteErr(err)
		}
		dust, dustErr := s.isDustChange(ctx, a)
		if dustErr != nil {
			return nil, dustErr
		}
		if dust {
			continue
		}
		// Converged on the minimal forced set. The MaxTxSize check lives in Build
		// so it covers the coin-selected path too; growing the prefix further
		// would only add inputs, so there is nothing to gain by checking here.
		return a, nil
	}

	return nil, fmt.Errorf(
		"%w: the amount leaves change below the minimum UTxO and no additional inputs are available to cover it",
		ErrInsufficientFunds,
	)
}

// guardTxSize rejects a completed tx whose projected SIGNED size exceeds the
// chain's MaxTxSize protocol parameter. Complete() produces a body with an empty
// witness set (vkey witnesses are attached at Confirm/Sign time), so the signed
// size is projected as the completed CBOR plus the witnesses Confirm will add.
// Confirm signs once per DISTINCT input address (see the distinct-address loop
// in Confirm), not once per input, so the projection counts distinct signing
// addresses via utxoAddr — inputs sharing an address share one witness. An input
// whose address is unknown is conservatively assumed to need its own witness.
func (s *Service) guardTxSize(
	ctx context.Context,
	a *apollo.Apollo,
	utxoAddr map[string]string,
) error {
	pp, err := backend.ProtocolParamsContext(ctx, s.chain)
	if err != nil {
		return fmt.Errorf("protocol params: %w", err)
	}
	if pp.MaxTxSize <= 0 {
		return nil // no size limit configured; nothing to guard against
	}
	cborBytes, err := a.GetTxCbor()
	if err != nil {
		return fmt.Errorf("encode tx for size check: %w", err)
	}
	tx := a.GetTx()
	numSigners, existingWitnesses := 0, 0
	if tx != nil {
		// One vkey witness per distinct input address (not per input).
		seen := make(map[string]bool)
		for _, inp := range tx.Body.Inputs() {
			if addr, ok := utxoAddr[inputRef(inp)]; ok {
				seen[addr] = true
			} else {
				numSigners++ // unknown input: assume its own witness
			}
		}
		numSigners += len(seen)
		existingWitnesses = len(tx.WitnessSet.VkeyWitnesses.Items())
	}
	missingWitnesses := numSigners - existingWitnesses
	if missingWitnesses < 0 {
		missingWitnesses = 0
	}
	signedSize := len(cborBytes)
	if missingWitnesses > 0 {
		signedSize += missingWitnesses * vkeyWitnessSizeEstimate
		// The one-time witness-set framing is only NEW when the completed tx has
		// no vkey witnesses yet. If it already carries some, that framing is
		// already inside cborBytes and adding it again would double-count.
		// Complete() always leaves the set empty today, so this is a guard
		// against the projection drifting if that ever changes.
		if existingWitnesses == 0 {
			signedSize += witnessSetOverhead
		}
	}
	if signedSize > pp.MaxTxSize {
		return fmt.Errorf(
			"%w: transaction would exceed the maximum size (%d/%d bytes); reduce the amount or consolidate UTxOs",
			ErrInsufficientFunds,
			signedSize,
			pp.MaxTxSize,
		)
	}
	return nil
}

// mapCompleteErr maps a completeSend error to the caller-facing Build error for
// the arms shared between the first attempt and the forced-prefix retry: an
// Apollo insufficient-funds error becomes ErrInsufficientFunds; anything else is
// wrapped as "complete transaction". Non-convergence is handled separately by
// the caller (it drives the forced-input retry) and is never passed here.
func mapCompleteErr(err error) error {
	if isInsufficientFundsError(err) {
		return fmt.Errorf("%w: %w", ErrInsufficientFunds, err)
	}
	return fmt.Errorf("complete transaction: %w", err)
}

// isNonConvergenceError reports whether err is Apollo's fee/evaluation
// non-convergence error. It surfaces in the min-UTxO dust-change dead-zone,
// where leaving change just under the min-UTxO floor makes Apollo's fee estimate
// oscillate across the boundary.
//
// The exact phrase "evaluation transaction did not converge" was verified
// against apollo v2.0.0-20260729192515-7fa2cfd06025 (see ui/go.mod); recheck it
// on every apollo bump, as this is a string-coupled match. It MUST keep the full
// phrase and never be shortened to "did not converge": completeSend's own
// "required signer set did not converge" error also contains that substring, so
// a shortened matcher would misread bursa's signer-convergence failure as the
// Apollo dust dead-zone and trigger a spurious forced-input retry.
func isNonConvergenceError(err error) bool {
	return err != nil &&
		strings.Contains(err.Error(), "evaluation transaction did not converge")
}

// isDustChange reports whether Apollo completed a payment by absorbing a
// non-emittable change remainder into the fee. Apollo v2.1.1 now converges on
// that shape instead of returning its historical non-convergence error, but a
// wallet with additional UTxOs should still retry so the remainder is not
// silently charged as a fee.
func (s *Service) isDustChange(
	ctx context.Context,
	a *apollo.Apollo,
) (bool, error) {
	tx := a.GetTx()
	if tx == nil || len(tx.Body.Outputs()) != 1 {
		return false, nil
	}
	pp, err := backend.ProtocolParamsContext(ctx, s.chain)
	if err != nil {
		return false, fmt.Errorf(
			"protocol params for dust-change check: %w",
			err,
		)
	}
	if pp.MinFeeCoefficient <= 0 || pp.MinFeeConstant <= 0 {
		return false, nil
	}
	// Match Apollo's estimator: it encodes the completed body with a placeholder
	// maximum fee and prices one baseline witness plus each required signer.
	maxFee, feeErr := backend.MaxTxFeeContext(ctx, s.chain)
	if feeErr != nil || maxFee == 0 {
		maxFee = 2_000_000
	}
	witnessCount := 1 + len(tx.Body.RequiredSigners())
	fakeWitnesses := make([]lcommon.VkeyWitness, witnessCount)
	for i := range fakeWitnesses {
		fakeWitnesses[i] = lcommon.VkeyWitness{
			Vkey:      make([]byte, 32),
			Signature: make([]byte, 64),
		}
	}
	probe := conway.ConwayTransaction{
		Body:       tx.Body,
		WitnessSet: tx.WitnessSet,
		TxIsValid:  tx.TxIsValid,
		TxMetadata: tx.TxMetadata,
	}
	probe.Body.TxFee = maxFee
	probe.WitnessSet.VkeyWitnesses = cbor.NewSetType(fakeWitnesses, true)
	encoded, encodeErr := cbor.Encode(&probe)
	if encodeErr != nil {
		return false, fmt.Errorf("encode fee estimate: %w", encodeErr)
	}
	if pp.MinFeeCoefficient < 0 || pp.MinFeeConstant < 0 {
		return false, nil
	}
	expectedFee := uint64(
		len(encoded),
	)*uint64(
		pp.MinFeeCoefficient,
	) + uint64(
		pp.MinFeeConstant,
	) + feePaddingLovelace
	return tx.Body.TxFee > expectedFee, nil
}

// SignData signs an arbitrary message with the wallet key for one of the
// wallet's own addresses, producing a CIP-8 / CIP-30 signData result: a
// COSE_Sign1 signature and the COSE_Key, both hex-encoded. It requires the
// spending password (to unlock the keystore) but no node — message signing is
// fully offline. The address must be within the wallet's derived address window
// so the matching signing key can be derived; the COSE wrapping itself lives in
// the bursa keys layer (bursa.SignData).
func (s *Service) SignData(
	addrStr string,
	message []byte,
	password string,
) (signatureHex, keyHex string, err error) {
	if s.keys == nil {
		return "", "", errors.New("no keystore configured")
	}
	walletID, acct, _ := s.currentBinding()
	if acct == nil {
		return "", "", ErrNoWallet
	}
	// The address must be one this wallet owns: a derived receive address (signed
	// by the payment key at its window index) or the account's reward/stake
	// address (signed by the staking key). CIP-30 signData is used with both, and
	// bursa.SignData validates the address-vs-vkey correspondence either way.
	idx := -1
	for i, a := range acct.ReceiveAddresses {
		if a == addrStr {
			idx = i
			break
		}
	}
	isStake := addrStr == acct.StakeAddress
	if idx < 0 && !isStake {
		return "", "", fmt.Errorf(
			"%w: address %q is not one this wallet owns",
			ErrInvalidRequest, addrStr,
		)
	}
	addr, err := lcommon.NewAddress(addrStr)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	addrBytes, err := addr.Bytes()
	if err != nil {
		return "", "", fmt.Errorf(
			"%w: address bytes: %w",
			ErrInvalidRequest,
			err,
		)
	}

	mnemonicBytes, err := s.unlockSeed(walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return "", "", fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return "", "", fmt.Errorf("unlock keystore: %w", err)
	}
	// The mnemonic and the derived XPrvs (bip32.XPrv is []byte) all hold secret
	// material; zero them on every exit, including the error paths below. lk.SKey
	// aliases signKey, so this also clears the key handed to bursa.SignData.
	var rootKey, acctKey, signKey bip32.XPrv
	defer func() {
		for _, k := range []bip32.XPrv{rootKey, acctKey, signKey} {
			for i := range k {
				k[i] = 0
			}
		}
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()

	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return "", "", fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return "", "", fmt.Errorf("account key: %w", err)
	}
	if isStake {
		signKey, err = bursa.GetStakeKey(acctKey, 0)
	} else {
		signKey, err = bursa.GetPaymentKey(acctKey, uint32(idx)) //nolint:gosec // bounded by window size
	}
	if err != nil {
		return "", "", fmt.Errorf("derive signing key: %w", err)
	}
	// signerForKey accepts a 96-byte bip32 XPrv as SKey.
	lk := &bursa.LoadedKey{SKey: []byte(signKey)}
	return bursa.SignData(addrBytes, message, lk)
}

// HardwareSignDataRequest is the neutral, seedless request the SPA hands to a
// hardware device so it can sign a CIP-8 / CIP-30 message for one of the wallet's
// own receive addresses. Unlike SignData it requires no password: it derives only
// public path metadata (the CIP-1852 payment + stake paths and the network) from
// the active account, so it works for a watch-only hardware wallet. The message
// payload is carried to the device separately by the SPA; the device assembles
// (or returns the pieces of) the COSE_Sign1 / COSE_Key itself.
type HardwareSignDataRequest struct {
	AddressBech32 string `json:"address_bech32"`
	AddressHex    string `json:"address_hex"`
	// SigningPath is the CIP-1852 payment-key path of the chosen address
	// ("1852'/1815'/<account>'/0/<index>").
	SigningPath string `json:"signing_path"`
	// StakePath is the account's CIP-1852 stake-key path
	// ("1852'/1815'/<account>'/2/0"). The device needs it to recognise the base
	// address as its own when it builds the COSE address header on-device.
	StakePath string `json:"stake_path"`
	// NetworkID is 1 for mainnet, 0 for the testnets.
	NetworkID int `json:"network_id"`
	// ProtocolMagic disambiguates the testnets (preprod=1, preview=2, musashi=164, dijkstra=6); the device
	// uses it together with NetworkID when it renders the address.
	ProtocolMagic uint32 `json:"protocol_magic"`
}

// networkParams returns the address network id (1 mainnet, 0 testnets) and the
// protocol magic a hardware device needs for the named network. An unknown
// network is an error: guessing a magic would sign for the wrong network.
func networkParams(name string) (int, uint32, error) {
	id, err := cardanonet.AddressNetworkID(name)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	magic, err := cardanonet.ProtocolMagic(name)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return int(id), magic, nil
}

// SignDataHardwareRequest resolves the seedless signing metadata a hardware
// device needs to sign a CIP-8 message for one of the wallet's own receive
// addresses. It returns ErrInvalidRequest if addrStr is not a derived receive
// address of the active wallet, and ErrNoWallet if no wallet is bound. No seed or
// password is required — only public path metadata is derived from the account.
func (s *Service) SignDataHardwareRequest(
	addrStr string,
) (HardwareSignDataRequest, error) {
	_, acct, _ := s.currentBinding()
	if acct == nil {
		return HardwareSignDataRequest{}, ErrNoWallet
	}
	idx := -1
	for i, a := range acct.ReceiveAddresses {
		if a == addrStr {
			idx = i
			break
		}
	}
	if idx < 0 {
		return HardwareSignDataRequest{}, fmt.Errorf(
			"%w: address %q is not a receive address this wallet owns",
			ErrInvalidRequest, addrStr,
		)
	}
	addr, err := lcommon.NewAddress(addrStr)
	if err != nil {
		return HardwareSignDataRequest{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidRequest,
			err,
		)
	}
	addrBytes, err := addr.Bytes()
	if err != nil {
		return HardwareSignDataRequest{}, fmt.Errorf(
			"%w: address bytes: %w",
			ErrInvalidRequest,
			err,
		)
	}
	networkID, protocolMagic, err := networkParams(acct.Network)
	if err != nil {
		return HardwareSignDataRequest{}, err
	}
	accountNum := acct.AccountIndex
	return HardwareSignDataRequest{
		AddressBech32: addrStr,
		AddressHex:    hex.EncodeToString(addrBytes),
		SigningPath:   fmt.Sprintf("1852'/%d'/%d'/0/%d", 1815, accountNum, idx),
		StakePath:     fmt.Sprintf("1852'/%d'/%d'/2/0", 1815, accountNum),
		NetworkID:     networkID,
		ProtocolMagic: protocolMagic,
	}, nil
}

// PubDRepKey unlocks the keystore with the given password, derives the DRep key
// (CIP-0105, derivation role 3: m/1852'/1815'/0'/3/0), and returns the raw
// 32-byte Ed25519 public key. The private key material is zeroed before returning.
func (s *Service) PubDRepKey(password string) ([]byte, error) {
	if s.keys == nil {
		return nil, errors.New("no keystore configured")
	}

	// Bind to the active wallet's seed (not merely the active vault default) so
	// the derived key always matches the account the approval was issued for,
	// even if the active selection changes between approval and unlock.
	walletID, acct, _ := s.currentBinding()
	if acct == nil {
		return nil, ErrNoWallet
	}
	mnemonicBytes, err := s.unlockSeed(walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return nil, fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return nil, fmt.Errorf("unlock keystore: %w", err)
	}
	defer func() {
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()

	var rootKey, acctKey, drepKey bip32.XPrv
	defer func() {
		for _, k := range []bip32.XPrv{rootKey, acctKey, drepKey} {
			for i := range k {
				k[i] = 0
			}
		}
	}()

	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return nil, fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}
	drepKey, err = bursa.GetDRepKey(acctKey, 0)
	if err != nil {
		return nil, fmt.Errorf("drep key: %w", err)
	}

	// Return a copy of the public key before zeroing drepKey.
	pub := bip32.XPrv(drepKey).Public().PublicKey()
	out := make([]byte, len(pub))
	copy(out, pub)
	return out, nil
}

// PubStakeKey unlocks the keystore with the given password, derives the stake key
// (CIP-1852, derivation role 2: m/1852'/1815'/0'/2/0), and returns the raw
// 32-byte Ed25519 public key. The private key material is zeroed before returning.
func (s *Service) PubStakeKey(password string) ([]byte, error) {
	if s.keys == nil {
		return nil, errors.New("no keystore configured")
	}

	// Bind to the active wallet's seed (see PubDRepKey) so the derived stake key
	// matches the account the approval was issued for.
	walletID, acct, _ := s.currentBinding()
	if acct == nil {
		return nil, ErrNoWallet
	}
	mnemonicBytes, err := s.unlockSeed(walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return nil, fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return nil, fmt.Errorf("unlock keystore: %w", err)
	}
	defer func() {
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()

	var rootKey, acctKey, stakeKey bip32.XPrv
	defer func() {
		for _, k := range []bip32.XPrv{rootKey, acctKey, stakeKey} {
			for i := range k {
				k[i] = 0
			}
		}
	}()

	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return nil, fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}
	stakeKey, err = bursa.GetStakeKey(acctKey, 0)
	if err != nil {
		return nil, fmt.Errorf("stake key: %w", err)
	}

	// Return a copy of the public key before zeroing stakeKey.
	pub := bip32.XPrv(stakeKey).Public().PublicKey()
	out := make([]byte, len(pub))
	copy(out, pub)
	return out, nil
}

// sweepExpiredLocked drops pending entries past their TTL. Callers hold s.mu.
func (s *Service) sweepExpiredLocked() {
	now := s.now()
	for id, p := range s.pending {
		if now.Sub(p.created) > pendingTTL {
			delete(s.pending, id)
		}
	}
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

// makeUtxoRef returns the canonical "txhash#index" reference for a UTxO.
// This mirrors apollo's private utxoRef function.
func makeUtxoRef(u lcommon.Utxo) string {
	return hex.EncodeToString(
		u.Id.Id().Bytes(),
	) + "#" + strconv.Itoa(
		int(u.Id.Index()),
	)
}

func inputRef(inp lcommon.TransactionInput) string {
	return hex.EncodeToString(
		inp.Id().Bytes(),
	) + "#" + strconv.Itoa(
		int(inp.Index()),
	)
}

func requiredPaymentKeyHashesForInputs(
	inputs []lcommon.TransactionInput,
	utxoAddr map[string]string,
) ([]lcommon.Blake2b224, error) {
	seen := make(map[lcommon.Blake2b224]bool)
	signers := make([]lcommon.Blake2b224, 0, len(inputs))
	for _, inp := range inputs {
		ref := inputRef(inp)
		addrStr, found := utxoAddr[ref]
		if !found {
			return nil, fmt.Errorf("input %s not in utxoAddr map", ref)
		}
		addr, err := lcommon.NewAddress(addrStr)
		if err != nil {
			return nil, fmt.Errorf("parse address %s: %w", addrStr, err)
		}
		kh := addr.PaymentKeyHash()
		if !seen[kh] {
			seen[kh] = true
			signers = append(signers, kh)
		}
	}
	return signers, nil
}

func parseRequiredSignerHashes(
	requiredSigners []string,
) ([]lcommon.Blake2b224, error) {
	seen := make(map[lcommon.Blake2b224]bool, len(requiredSigners))
	signers := make([]lcommon.Blake2b224, 0, len(requiredSigners))
	for _, signer := range requiredSigners {
		signer = strings.ToLower(strings.TrimSpace(signer))
		if signer == "" {
			continue
		}
		b, err := hex.DecodeString(signer)
		if err != nil || len(b) != lcommon.Blake2b224Size {
			return nil, fmt.Errorf(
				"%w: required signer %q is not a 28-byte key hash hex",
				ErrInvalidRequest, signer,
			)
		}
		var kh lcommon.Blake2b224
		copy(kh[:], b)
		if !seen[kh] {
			seen[kh] = true
			signers = append(signers, kh)
		}
	}
	return signers, nil
}

func sameKeyHashSet(a, b []lcommon.Blake2b224) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[lcommon.Blake2b224]bool, len(a))
	for _, kh := range a {
		seen[kh] = true
	}
	if len(seen) != len(a) {
		return false
	}
	for _, kh := range b {
		if !seen[kh] {
			return false
		}
	}
	return true
}

func keyHashSetContainsAll(set, subset []lcommon.Blake2b224) bool {
	seen := make(map[lcommon.Blake2b224]bool, len(set))
	for _, kh := range set {
		seen[kh] = true
	}
	for _, kh := range subset {
		if !seen[kh] {
			return false
		}
	}
	return true
}

func keyHashesHex(signers []lcommon.Blake2b224) []string {
	ret := make([]string, 0, len(signers))
	for _, kh := range signers {
		ret = append(ret, hex.EncodeToString(kh.Bytes()))
	}
	return ret
}

// assetsToUnits converts the service's Asset slice to Apollo Unit values.
func assetsToUnits(assets []Asset) ([]apollo.Unit, error) {
	if len(assets) == 0 {
		return nil, nil
	}
	units := make([]apollo.Unit, 0, len(assets))
	for _, a := range assets {
		if len(a.Unit) < 56 {
			return nil, fmt.Errorf(
				"asset unit %q is too short (expected ≥56 hex chars)",
				a.Unit,
			)
		}
		policyHex := a.Unit[:56]
		nameHex := a.Unit[56:]
		if _, err := hex.DecodeString(policyHex); err != nil {
			return nil, fmt.Errorf(
				"asset policy id %q is not valid hex: %w",
				policyHex,
				err,
			)
		}
		if _, err := hex.DecodeString(nameHex); err != nil {
			return nil, fmt.Errorf(
				"asset name %q is not valid hex: %w",
				nameHex,
				err,
			)
		}
		qty, err := parseAmount(a.Quantity)
		if err != nil {
			return nil, fmt.Errorf("asset quantity: %w", err)
		}
		quantity := int64(qty) //nolint:gosec // validated by parseAmount
		units = append(
			units,
			apollo.NewUnit(policyHex, nameHex, quantity),
		)
	}
	return units, nil
}

// parseAmount parses a decimal uint64 amount string (lovelace or asset quantity)
// supplied in a request, rejecting non-numeric input and values beyond the int64
// range Apollo accepts.
func parseAmount(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a valid amount", s)
	}
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("amount %s exceeds int64 range", s)
	}
	return v, nil
}

func isInsufficientFundsError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "insufficient UTxOs to cover required value"):
		return true
	case strings.Contains(msg, "insufficient funds: coin underflow"):
		return true
	case strings.Contains(msg, "insufficient funds: asset underflow"):
		return true
	case strings.Contains(msg, "insufficient funds: need ") &&
		strings.Contains(msg, " more lovelace for change output min UTxO"):
		return true
	case strings.Contains(msg, "insufficient assets in inputs to cover burn"):
		return true
	default:
		return false
	}
}

// toPreview extracts human-readable preview data from a completed Apollo builder.
func toPreview(id string, a *apollo.Apollo) Preview {
	tx := a.GetTx()
	if tx == nil {
		return Preview{PendingID: id}
	}

	// Enumerate selected inputs from the built tx body.
	var inputs []string
	for _, inp := range tx.Body.TxInputs.Items() {
		ref := hex.EncodeToString(
			inp.TxId.Bytes(),
		) + "#" + strconv.Itoa(
			int(inp.OutputIndex),
		)
		inputs = append(inputs, ref)
	}

	// Enumerate outputs. Amounts are emitted as decimal strings (see the struct
	// docs); lastLov keeps the final output's raw lovelace for the change heuristic.
	var outputs []Output
	var lastLov uint64
	for _, out := range tx.Body.TxOutputs {
		lov := out.OutputAmount.Amount
		lastLov = lov
		var assets []Asset
		if out.OutputAmount.Assets != nil {
			for _, pol := range out.OutputAmount.Assets.Policies() {
				for _, name := range out.OutputAmount.Assets.Assets(pol) {
					qty := out.OutputAmount.Assets.Asset(pol, name)
					if qty != nil && qty.Sign() > 0 {
						assets = append(assets, Asset{
							Unit: hex.EncodeToString(
								pol.Bytes(),
							) + hex.EncodeToString(
								name,
							),
							// big.Int.String() preserves the full uint64 range.
							Quantity: qty.String(),
						})
					}
				}
			}
		}
		outputs = append(outputs, Output{
			Address:  out.OutputAddress.String(),
			Lovelace: strconv.FormatUint(lov, 10),
			Assets:   assets,
		})
	}
	// Apollo puts change last; only label it as change when it differs from the
	// first payment output address. This is a display-only heuristic.
	var changeLov uint64
	if len(outputs) > 1 &&
		outputs[len(outputs)-1].Address != outputs[0].Address {
		changeLov = lastLov
	}

	return Preview{
		PendingID: id,
		Inputs:    inputs,
		Outputs:   outputs,
		Fee:       strconv.FormatUint(tx.Body.TxFee, 10),
		Change:    strconv.FormatUint(changeLov, 10),
	}
}

// Confirm signs the held unsigned transaction for every distinct input address and
// submits it to the chain. The pending entry is consumed: a second call with the
// same pendingID will return an error.
//
// Flow:
//  1. Look up and consume the pending entry (error if unknown).
//  2. Unlock the keystore to obtain the mnemonic (auth failure — nothing is signed).
//  3. Derive the account key from the mnemonic.
//  4. Build an index-lookup table from account.ReceiveAddresses.
//  5. Enumerate the distinct input addresses from the held tx via utxoAddr.
//  6. For each distinct address, derive its payment key, set it as the wallet, and call Sign().
//     Sign() APPENDs a VkeyWitness to the existing set (apollo.go:1432-1436) so iterative
//     calls accumulate witnesses — one per distinct signing key.
//  7. Submit the signed tx.
func (s *Service) Confirm(
	ctx context.Context,
	pendingID, password string,
) (TxResult, error) {
	// --- step 1: look up and consume the pending entry (reject unknown / TTL-expired) ---
	s.mu.Lock()
	p, ok := s.pending[pendingID]
	var expired bool
	if ok {
		expired = s.now().Sub(p.created) > pendingTTL
		delete(s.pending, pendingID)
	}
	s.mu.Unlock()
	if !ok {
		return TxResult{}, fmt.Errorf("%w: %q", ErrUnknownPending, pendingID)
	}
	if expired {
		return TxResult{}, fmt.Errorf("%w: %q", ErrExpiredPending, pendingID)
	}

	// --- step 2: unlock keystore (auth failure returns here; nothing signed) ---
	if s.keys == nil {
		return TxResult{}, errors.New("no keystore configured")
	}
	mnemonicBytes, err := s.unlockSeed(p.walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return TxResult{}, fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return TxResult{}, fmt.Errorf("unlock keystore: %w", err)
	}
	// rootKey and acctKey hold the account master secret; declare them up front so
	// the deferred cleanup below zeroes them on every exit path (including the
	// derivation errors here), matching the other signing methods.
	var rootKey, acctKey bip32.XPrv
	defer func() {
		// Zero the decrypted mnemonic and derived account keys as best-effort cleanup.
		for _, k := range []bip32.XPrv{rootKey, acctKey} {
			for i := range k {
				k[i] = 0
			}
		}
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()

	// --- step 3: derive account key (at the pending send's account index) ---
	acct := p.account
	if acct == nil {
		return TxResult{}, ErrNoWallet
	}
	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return TxResult{}, fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return TxResult{}, fmt.Errorf("account key: %w", err)
	}

	// --- step 4: build address → derivation-index lookup ---
	idxOf := make(map[string]uint32, len(acct.ReceiveAddresses))
	for i, addrStr := range acct.ReceiveAddresses {
		idxOf[addrStr] = uint32(i) //nolint:gosec // bounded by window size
	}

	// --- step 5: enumerate distinct input addresses ---
	tx := p.tx.GetTx()
	if tx == nil {
		return TxResult{}, errors.New("pending tx is nil")
	}
	seen := make(map[string]bool)
	var distinctAddrs []string
	for _, inp := range tx.Body.TxInputs.Items() {
		ref := hex.EncodeToString(
			inp.TxId.Bytes(),
		) + "#" + strconv.Itoa(
			int(inp.OutputIndex),
		)
		addrStr, found := p.utxoAddr[ref]
		if !found {
			return TxResult{}, fmt.Errorf("input %s not in utxoAddr map", ref)
		}
		if !seen[addrStr] {
			seen[addrStr] = true
			distinctAddrs = append(distinctAddrs, addrStr)
		}
	}

	// A metadata tx proves control of its signer's credential even when none of
	// its inputs sit at that key's address, so the payment key signs regardless.
	if p.signer == SignerPayment {
		if first := acct.ReceiveAddresses[0]; !seen[first] {
			distinctAddrs = append(distinctAddrs, first)
		}
	}

	// --- step 6: sign once per distinct address ---
	a := p.tx
	for _, addrStr := range distinctAddrs {
		idx, inWindow := idxOf[addrStr]
		if !inWindow {
			return TxResult{}, fmt.Errorf(
				"input address %s is outside the derived address window",
				addrStr,
			)
		}
		payKey, err := bursa.GetPaymentKey(acctKey, idx)
		if err != nil {
			return TxResult{}, fmt.Errorf("payment key idx %d: %w", idx, err)
		}
		if err := func() error {
			defer func() {
				// Zero the payment key as best-effort cleanup.
				for i := range payKey {
					payKey[i] = 0
				}
			}()
			addr, err := lcommon.NewAddress(addrStr)
			if err != nil {
				return fmt.Errorf("parse address %s: %w", addrStr, err)
			}
			kw, err := apollo.NewKeyPairWallet(addr, payKey)
			if err != nil {
				return fmt.Errorf("key pair wallet idx %d: %w", idx, err)
			}
			a = a.SetWallet(kw)
			a, err = a.Sign()
			if err != nil {
				return fmt.Errorf("sign idx %d: %w", idx, err)
			}
			return nil
		}(); err != nil {
			return TxResult{}, err
		}
	}

	// --- step 6b: add stake / DRep key witnesses for delegation certificates ---
	// Cardano requires a vkey witness from the stake key for any cert that touches
	// the stake credential (stake registration, stake delegation, vote delegation,
	// and reward withdrawal). It also requires a witness from the DRep key for a
	// DRep registration. These are in addition to the payment-key witnesses above.
	needsStakeWitness, needsDRepWitness := certKindsRequireWitnesses(
		p.certKinds,
	)
	needsStakeWitness = needsStakeWitness || p.signer == SignerStake
	needsDRepWitness = needsDRepWitness || p.signer == SignerDRep
	if needsStakeWitness {
		stakeKey, err := bursa.GetStakeKey(acctKey, 0)
		if err != nil {
			return TxResult{}, fmt.Errorf("stake key: %w", err)
		}
		a, err = a.SignWithSkey([]byte(stakeKey))
		for i := range stakeKey {
			stakeKey[i] = 0
		}
		if err != nil {
			return TxResult{}, fmt.Errorf("sign stake key: %w", err)
		}
	}
	if needsDRepWitness {
		drepKey, err := bursa.GetDRepKey(acctKey, 0)
		if err != nil {
			return TxResult{}, fmt.Errorf("drep key: %w", err)
		}
		a, err = a.SignWithSkey([]byte(drepKey))
		for i := range drepKey {
			drepKey[i] = 0
		}
		if err != nil {
			return TxResult{}, fmt.Errorf("sign drep key: %w", err)
		}
	}

	// --- step 7: submit ---
	// The node's structured rejection reason (the failing ledger rule, via the
	// utxorpc backend) rides along in the wrapped message.
	//
	// Detach from the request context: the pending entry has already been
	// consumed and the tx signed, so a client disconnect here must not cancel the
	// broadcast and strand a transaction that can no longer be replayed.
	submissionContext, cancel := submissionctx.New(ctx)
	defer cancel()
	txHash, err := a.WithContext(submissionContext).Submit()
	if err != nil {
		return TxResult{}, submissionerror.Wrap(
			err,
			ErrSubmitUnknown,
			ErrSubmitRejected,
		)
	}

	return TxResult{TxHash: hex.EncodeToString(txHash.Bytes())}, nil
}

func (s *Service) unlockSeed(walletID, password string) ([]byte, error) {
	if walletID == "" {
		return s.keys.Unlock(password)
	}
	ks, ok := s.keys.(walletSeedStore)
	if !ok {
		return nil, fmt.Errorf(
			"wallet-bound seed unlock requires UnlockFor support for wallet %q",
			walletID,
		)
	}
	return ks.UnlockFor(walletID, password)
}

func cloneAccount(acct *wallet.Account) *wallet.Account {
	if acct == nil {
		return nil
	}
	cp := *acct
	cp.ReceiveAddresses = append([]string(nil), acct.ReceiveAddresses...)
	cp.ChangeAddresses = append([]string(nil), acct.ChangeAddresses...)
	return &cp
}

func (s *Service) VerifyData(
	signatureHex, keyHex string,
	message []byte,
	hashed bool,
	expectedAddress string,
) (valid bool, address string, err error) {
	signatureHashed, err := bursa.SignaturePayloadHashed(signatureHex)
	if err != nil {
		return false, "", fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if signatureHashed != hashed {
		return false, "", fmt.Errorf(
			"%w: hashed flag %t does not match COSE hashed header %t",
			ErrInvalidRequest, hashed, signatureHashed,
		)
	}
	// bursa.VerifyDataWithAddress treats the COSE "hashed" header as the source
	// of truth when rebuilding the Sig_structure. The UI flag is validated above
	// so request shape mistakes do not silently verify.
	valid, address, err = bursa.VerifyDataWithAddress(
		signatureHex,
		keyHex,
		message,
	)
	if err != nil {
		return false, "", fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if expectedAddress != "" && address != expectedAddress {
		// The signature may itself be cryptographically valid, but it does not
		// attest the address the caller expected: report it as not valid.
		return false, address, nil
	}
	return valid, address, nil
}

// ExportUnsigned returns the completed-but-UNSIGNED transaction CBOR for a
// pending send plus the payment key-hashes that must witness it. It is the first
// step of the air-gap flow: the returned artifact is carried to an offline, keyed
// instance (file download or copy/paste) which produces the witness via SignTx.
//
// Unlike Confirm it does NOT consume the pending entry — the user may still
// Confirm online instead, or re-export — but it is subject to the same TTL.
func (s *Service) ExportUnsigned(pendingID string) (UnsignedTx, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[pendingID]
	if !ok {
		return UnsignedTx{}, fmt.Errorf("%w: %q", ErrUnknownPending, pendingID)
	}
	if expired := s.now().Sub(p.created) > pendingTTL; expired {
		return UnsignedTx{}, fmt.Errorf("%w: %q", ErrExpiredPending, pendingID)
	}

	tx := p.tx.GetTx()
	if tx == nil {
		return UnsignedTx{}, errors.New("pending tx is nil")
	}
	// Payment signer hashes are derived from the same utxoAddr map Confirm uses.
	// Delegation transactions may also bind stake/DRep certificate signers in the
	// body; export the full body-bound signer set after confirming the selected
	// payment keys are represented.
	paymentSignerHashes, err := requiredPaymentKeyHashesForInputs(
		tx.Body.Inputs(),
		p.utxoAddr,
	)
	if err != nil {
		return UnsignedTx{}, err
	}
	bodySignerHashes := tx.Body.RequiredSigners()
	if !keyHashSetContainsAll(bodySignerHashes, paymentSignerHashes) {
		return UnsignedTx{}, fmt.Errorf(
			"%w: unsigned tx required signers do not include selected input signers",
			ErrInvalidTx,
		)
	}
	cborBytes, err := p.tx.GetTxCbor()
	if err != nil {
		return UnsignedTx{}, fmt.Errorf("encode unsigned tx: %w", err)
	}

	return UnsignedTx{
		UnsignedTxCBOR:  hex.EncodeToString(cborBytes),
		RequiredSigners: keyHashesHex(bodySignerHashes),
	}, nil
}

// SignTx is the air-gapped step: it decrypts the seed with the spending password,
// derives the wallet's signing keys, and produces vkey witness(es) over the
// supplied unsigned transaction's body. The result is a CBOR array of
// common.VkeyWitness (one per derived key) which SubmitSigned attaches to the
// same unsigned tx on the online instance.
//
// It needs only the unsigned tx CBOR, the required signer key hashes exported
// with that tx, and the password - no node, no UTxO set. The signer list is
// accepted only as redundancy for the hand-off artifact: it must exactly match
// the required signer set embedded in the transaction body before any key is
// unlocked. SignTx then derives the wallet's address window but emits only
// witnesses whose vkey hash is in the body-bound signer set.
func (s *Service) SignTx(
	unsignedTxCBOR, password string,
	requiredSigners []string,
) (Witness, error) {
	if s.keys == nil {
		return Witness{}, errors.New("no keystore configured")
	}
	walletID, acct, _ := s.currentBinding()
	if acct == nil {
		return Witness{}, ErrNoWallet
	}

	// Preserve the exact body bytes from the supplied transaction. Apollo may
	// decode and re-encode the body using canonical CBOR, which can change the
	// signing hash for valid non-canonical input.
	txBytes, err := hex.DecodeString(strings.TrimSpace(unsignedTxCBOR))
	if err != nil {
		return Witness{}, fmt.Errorf("%w: tx hex: %w", ErrInvalidTx, err)
	}
	bodyCbor, err := extractTxBodyCbor(txBytes)
	if err != nil {
		return Witness{}, err
	}

	// Load the unsigned tx for semantic validation and signer derivation.
	loader, err := apollo.New(s.chain).LoadTxCbor(unsignedTxCBOR)
	if err != nil {
		return Witness{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}
	tx := loader.GetTx()
	if tx == nil {
		return Witness{}, fmt.Errorf("%w: no transaction body", ErrInvalidTx)
	}
	if err := txwitness.RejectImportedAuxiliaryData(&tx.Body); err != nil {
		return Witness{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}
	bodyHash := lcommon.Blake2b256Hash(bodyCbor)

	bodyRequired := tx.Body.RequiredSigners()
	if len(bodyRequired) == 0 {
		return Witness{}, fmt.Errorf(
			"%w: unsigned tx does not declare required signers",
			ErrInvalidTx,
		)
	}
	requested, err := parseRequiredSignerHashes(requiredSigners)
	if err != nil {
		return Witness{}, err
	}
	if len(requested) == 0 {
		return Witness{}, fmt.Errorf(
			"%w: required_signers is required",
			ErrInvalidRequest,
		)
	}
	if !sameKeyHashSet(requested, bodyRequired) {
		return Witness{}, fmt.Errorf(
			"%w: required_signers does not match the unsigned transaction body",
			ErrInvalidRequest,
		)
	}
	summary, err := s.DecodeTx(context.Background(), unsignedTxCBOR)
	if err != nil {
		return Witness{}, err
	}
	if err := summary.ValidateForSigning(); err != nil {
		return Witness{}, fmt.Errorf(
			"%w: transaction effects are incomplete: %w",
			ErrInvalidTx,
			err,
		)
	}

	needed := make(map[string]bool, len(bodyRequired))
	for _, signer := range bodyRequired {
		needed[hex.EncodeToString(signer.Bytes())] = true
	}

	mnemonicBytes, err := s.unlockSeed(walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return Witness{}, fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return Witness{}, fmt.Errorf("unlock keystore: %w", err)
	}
	var rootKey, acctKey bip32.XPrv
	defer func() {
		for _, k := range []bip32.XPrv{rootKey, acctKey} {
			for i := range k {
				k[i] = 0
			}
		}
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()

	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return Witness{}, fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return Witness{}, fmt.Errorf("account key: %w", err)
	}

	// Walk the same derived keys as the former candidate loop, but only sign and
	// emit keys whose vkey hash is required by the exported tx.
	seenKeyHash := make(map[string]bool)
	var witnesses []lcommon.VkeyWitness
	addCandidate := func(signKey bip32.XPrv) error {
		defer func() {
			for i := range signKey {
				signKey[i] = 0
			}
		}()
		kh := hex.EncodeToString(
			lcommon.Blake2b224Hash(signKey.PublicKey()).Bytes(),
		)
		if !needed[kh] || seenKeyHash[kh] {
			return nil
		}
		w, err := apollo.NewVkeyWitnessFromSkey(bodyHash, []byte(signKey))
		if err != nil {
			return err
		}
		seenKeyHash[kh] = true
		witnesses = append(witnesses, w)
		return nil
	}
	for i := range acct.ReceiveAddresses {
		payKey, err := bursa.GetPaymentKey(
			acctKey,
			uint32(i),
		) //nolint:gosec // bounded by window size
		if err != nil {
			return Witness{}, fmt.Errorf("payment key idx %d: %w", i, err)
		}
		if err := addCandidate(payKey); err != nil {
			return Witness{}, fmt.Errorf("witness payment idx %d: %w", i, err)
		}
	}
	if stakeKey, err := bursa.GetStakeKey(acctKey, 0); err == nil {
		if err := addCandidate(stakeKey); err != nil {
			return Witness{}, fmt.Errorf("witness stake key: %w", err)
		}
	}
	if drepKey, err := bursa.GetDRepKey(acctKey, 0); err == nil {
		if err := addCandidate(drepKey); err != nil {
			return Witness{}, fmt.Errorf("witness drep key: %w", err)
		}
	}
	if len(witnesses) == 0 {
		return Witness{}, fmt.Errorf(
			"%w: none of this wallet's keys match the transaction's required signers",
			ErrInvalidWitness,
		)
	}
	if len(witnesses) < len(needed) {
		return Witness{}, fmt.Errorf(
			"%w: transaction needs %d distinct signers but this wallet produced %d",
			ErrInvalidWitness,
			len(needed),
			len(witnesses),
		)
	}

	encoded, err := cbor.Encode(witnesses)
	if err != nil {
		return Witness{}, fmt.Errorf("encode witnesses: %w", err)
	}
	return Witness{WitnessCBOR: hex.EncodeToString(encoded)}, nil
}

// SubmitSigned is the final air-gap step, run on the online instance: it loads
// the unsigned tx, decodes the witness array produced offline by SignTx, attaches
// only the witnesses the transaction's inputs actually require (resolved against
// the chain), and submits. The tx body is never mutated, so the body hash the
// witnesses signed still matches the submitted transaction.
func (s *Service) SubmitSigned(
	ctx context.Context,
	unsignedTxCBOR, witnessCBOR string,
) (TxResult, error) {
	a, err := apollo.New(s.chain).LoadTxCbor(unsignedTxCBOR)
	if err != nil {
		return TxResult{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}
	tx := a.GetTx()
	if tx == nil {
		return TxResult{}, fmt.Errorf("%w: no transaction body", ErrInvalidTx)
	}

	witBytes, err := hex.DecodeString(witnessCBOR)
	if err != nil {
		return TxResult{}, fmt.Errorf(
			"%w: witness hex: %w",
			ErrInvalidWitness,
			err,
		)
	}
	var witnesses []lcommon.VkeyWitness
	if _, err := cbor.Decode(witBytes, &witnesses); err != nil {
		return TxResult{}, fmt.Errorf("%w: %w", ErrInvalidWitness, err)
	}
	if len(witnesses) == 0 {
		return TxResult{}, fmt.Errorf(
			"%w: no witnesses supplied",
			ErrInvalidWitness,
		)
	}

	// Determine which key-hashes the transaction requires: input payment hashes
	// resolved against the chain plus any hashes explicitly required by the body.
	needed := make(map[string]bool)
	for _, signer := range tx.Body.RequiredSigners() {
		needed[hex.EncodeToString(signer.Bytes())] = true
	}
	for _, inp := range tx.Body.Inputs() {
		u, err := backend.UtxoByRefContext(ctx, s.chain, inp.Id(), inp.Index())
		if err != nil {
			return TxResult{}, fmt.Errorf("resolve input %s#%d: %w",
				hex.EncodeToString(inp.Id().Bytes()), inp.Index(), err)
		}
		if u == nil || u.Output == nil {
			return TxResult{}, fmt.Errorf(
				"%w: input %s#%d not found on chain (already spent?)",
				ErrInvalidTx,
				hex.EncodeToString(inp.Id().Bytes()),
				inp.Index(),
			)
		}
		inAddr := u.Output.Address() // addressable copy: PaymentKeyHash has a pointer receiver
		needed[hex.EncodeToString(inAddr.PaymentKeyHash().Bytes())] = true
	}

	// Attach only the witnesses whose vkey hashes a required signer, deduped.
	attached := make(map[string]bool)
	count := 0
	for _, w := range witnesses {
		kh := hex.EncodeToString(lcommon.Blake2b224Hash(w.Vkey).Bytes())
		if !needed[kh] || attached[kh] {
			continue
		}
		attached[kh] = true
		if a, err = a.AddVerificationKeyWitness(w); err != nil {
			return TxResult{}, fmt.Errorf("attach witness: %w", err)
		}
		count++
	}
	if count == 0 {
		return TxResult{}, fmt.Errorf(
			"%w: none of the supplied witnesses match the transaction's required signers",
			ErrInvalidWitness,
		)
	}
	if count < len(needed) {
		return TxResult{}, fmt.Errorf(
			"%w: transaction needs %d distinct signers but only %d were supplied",
			ErrInvalidWitness,
			len(needed),
			count,
		)
	}

	// LoadTxCbor cached the decoded transaction's raw CBOR; ConwayTransaction
	// (and its witness set) re-emit that cache on encode, which would drop the
	// witnesses we just attached. Clear the transaction-level and witness-set
	// caches so SubmitContext re-serializes from the mutated struct. The BODY
	// cache is deliberately left intact: the witnesses signed over the original
	// body bytes, so re-encoding the body must reproduce them exactly.
	tx.SetCbor(nil)
	tx.WitnessSet.SetCbor(nil)

	// Detach from the request context: once submitted the inputs are consumed, so
	// a client disconnect must not strand a broadcast (mirrors Confirm).
	submissionContext, cancel := submissionctx.New(ctx)
	defer cancel()
	txHash, err := a.WithContext(submissionContext).Submit()
	if err != nil {
		return TxResult{}, submissionerror.Wrap(
			err,
			ErrSubmitUnknown,
			ErrSubmitRejected,
		)
	}
	return TxResult{TxHash: hex.EncodeToString(txHash.Bytes())}, nil
}

// certKindsRequireWitnesses returns which additional witnesses a delegation tx
// needs beyond the payment-input witnesses. Stake-touching certs (registration,
// stake delegation, vote delegation, withdrawal) each require the stake key to
// be a witness; DRep registration requires the DRep key.
func certKindsRequireWitnesses(kinds []CertKind) (needsStake, needsDRep bool) {
	for _, k := range kinds {
		switch k {
		case CertStakeRegistration,
			CertStakeDelegation,
			CertVoteDelegation,
			CertWithdrawal:
			needsStake = true
		case CertDRepRegistration:
			needsDRep = true
		}
	}
	return
}

// Submit submits a fully-signed transaction (raw CBOR bytes) to the chain.
// It returns the tx hash as a hex string. This is the SubmitTx path for
// externally-signed transactions (CIP-30 connector); it reuses the same
// backend.ChainContext the spend service uses for its own Confirm flow.
func (s *Service) Submit(ctx context.Context, txBytes []byte) (string, error) {
	// Detach from the request context: the tx is already signed, so a client
	// disconnect must not cancel the node broadcast and strand it.
	submissionContext, cancel := submissionctx.New(ctx)
	defer cancel()
	return s.submit(submissionContext, txBytes)
}

func (s *Service) submit(ctx context.Context, txBytes []byte) (string, error) {
	txHash, err := backend.SubmitTxContext(ctx, s.chain, txBytes)
	if err != nil {
		return "", submissionerror.Wrap(
			err,
			ErrSubmitUnknown,
			ErrSubmitRejected,
		)
	}
	return hex.EncodeToString(txHash.Bytes()), nil
}

// SubmitTxCbor hex-decodes a full (already-signed) tx CBOR and broadcasts it
// with the same detached lifetime policy as Submit. It does not sign or hold
// key material.
func (s *Service) SubmitTxCbor(
	ctx context.Context,
	txCbor string,
) (TxResult, error) {
	submissionContext, cancel := submissionctx.New(ctx)
	defer cancel()
	return s.submitTxCbor(submissionContext, txCbor)
}

// SubmitTxCborContext broadcasts a full, already-signed transaction while
// honoring ctx. The caller owns the context lifetime, including any detachment
// from an initiating request and any cancellation policy layered on top.
func (s *Service) SubmitTxCborContext(
	ctx context.Context,
	txCbor string,
) (TxResult, error) {
	return s.submitTxCbor(ctx, txCbor)
}

func (s *Service) submitTxCbor(
	ctx context.Context,
	txCbor string,
) (TxResult, error) {
	txBytes, err := hex.DecodeString(strings.TrimSpace(txCbor))
	if err != nil {
		return TxResult{}, fmt.Errorf("%w: tx hex: %w", ErrInvalidTx, err)
	}
	hashHex, err := s.submit(ctx, txBytes)
	if err != nil {
		return TxResult{}, err
	}
	return TxResult{TxHash: hashHex}, nil
}

// DecodeTx decodes a full tx CBOR into a no-password summary and classifies it as
// an ordinary vkey tx. (The api layer upgrades kind to "native_multisig" when the
// tx carries a native script.) wallet_can_add is derived from the active account's
// public key hashes — no seed required, and nothing here signs or mutates the tx.
func (s *Service) DecodeTx(
	ctx context.Context,
	txCbor string,
) (TxSummary, error) {
	txBytes, err := hex.DecodeString(strings.TrimSpace(txCbor))
	if err != nil {
		return TxSummary{}, fmt.Errorf("%w: tx hex: %w", ErrInvalidTx, err)
	}
	// The witnesses sign blake2b-256 of the raw body element, preserved exactly
	// as supplied (see extractTxBodyCbor). We need it to verify existing
	// witnesses below so a malformed signature is not counted as covering a
	// required credential.
	bodyCbor, err := extractTxBodyCbor(txBytes)
	if err != nil {
		return TxSummary{}, err
	}
	bodyHash := lcommon.Blake2b256Hash(bodyCbor)
	var bodyFields map[uint64]cbor.RawMessage
	if _, err := cbor.Decode(bodyCbor, &bodyFields); err != nil {
		return TxSummary{}, fmt.Errorf(
			"%w: decode transaction body fields: %w",
			ErrInvalidTx,
			err,
		)
	}
	var tx conway.ConwayTransaction
	if _, err := cbor.Decode(txBytes, &tx); err != nil {
		return TxSummary{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}

	out := TxSummary{
		Kind:               "vkey",
		Fee:                strconv.FormatUint(tx.Body.TxFee, 10),
		Outputs:            []TxSummaryOutput{},
		ExistingSignatures: []TxSummarySigner{},
		WalletCanAdd:       []TxSummarySigner{},
	}
	if !tx.TxIsValid {
		out.UnsupportedEffects = append(
			out.UnsupportedEffects,
			"transaction marked invalid (collateral path)",
		)
	}
	knownBodyFields := map[uint64]bool{
		0: true, 1: true, 2: true, 3: true, 4: true, 5: true, 7: true,
		8: true, 9: true, 11: true, 13: true, 14: true, 15: true,
		16: true, 17: true, 18: true, 19: true, 20: true, 21: true, 22: true,
	}
	for field := range bodyFields {
		if field == 6 {
			out.UnsupportedEffects = append(
				out.UnsupportedEffects,
				"protocol parameter update",
			)
		} else if !knownBodyFields[field] {
			out.UnsupportedEffects = append(out.UnsupportedEffects, fmt.Sprintf("transaction body field %d", field))
		}
	}
	if ttl := tx.Body.TTL(); ttl != 0 {
		out.TTL = ttl
	}
	out.ValidityStart = tx.Body.TxValidityIntervalStart
	if nid := tx.Body.NetworkId(); nid != nil {
		v := int(*nid)
		out.NetworkID = &v
	}
	for _, signer := range tx.Body.RequiredSigners() {
		out.RequiredSigners = append(
			out.RequiredSigners,
			hex.EncodeToString(signer.Bytes()),
		)
	}
	sort.Strings(out.RequiredSigners)
	for i, o := range tx.Body.Outputs() {
		out.Outputs = append(out.Outputs, TxSummaryOutput{
			Address:  o.Address().String(),
			Lovelace: o.Amount().String(),
			Assets:   assetsFromOutput(o),
		})
		out.UnsupportedEffects = appendUnsupportedOutputEffects(
			out.UnsupportedEffects,
			o,
			fmt.Sprintf("output %d", i),
		)
	}
	if tx.Body.TxAuxDataHash != nil {
		out.AuxiliaryDataHash = hex.EncodeToString(
			tx.Body.TxAuxDataHash.Bytes(),
		)
		metadata, unsupported := auxiliaryDataSummary(txBytes, *tx.Body.TxAuxDataHash)
		out.Metadata = metadata
		if unsupported != "" {
			out.UnsupportedEffects = append(out.UnsupportedEffects, unsupported)
		}
	} else if hasUnhashedAuxiliaryData(txBytes) {
		out.UnsupportedEffects = append(
			out.UnsupportedEffects,
			"auxiliary data without a body hash",
		)
	}
	if tx.Body.TxScriptDataHash != nil {
		out.ScriptDataHash = hex.EncodeToString(
			tx.Body.TxScriptDataHash.Bytes(),
		)
	}
	out.Mint = assetsFromMint(tx.Body.TxMint)
	for _, procedures := range tx.Body.TxVotingProcedures {
		out.VotingCount += len(procedures)
	}
	out.ProposalCount = len(tx.Body.TxProposalProcedures)
	if _, ok := bodyFields[21]; ok {
		value := strconv.FormatUint(tx.Body.TxCurrentTreasuryValue, 10)
		out.CurrentTreasury = &value
	}
	if _, ok := bodyFields[22]; ok {
		out.TreasuryDonation = strconv.FormatUint(tx.Body.TxDonation, 10)
	}
	for _, c := range tx.Body.Certificates() {
		out.Certificates = append(out.Certificates, certificateSummary(c))
	}
	out.UnsupportedEffects = certificateUnsupportedEffects(out.Certificates, out.UnsupportedEffects)
	if out.VotingCount != 0 {
		out.UnsupportedEffects = append(
			out.UnsupportedEffects,
			"governance vote details",
		)
	}
	if out.ProposalCount != 0 {
		out.UnsupportedEffects = append(
			out.UnsupportedEffects,
			"governance proposal details",
		)
	}
	// TxWithdrawals is a Go map (randomized iteration); collect then sort by
	// reward address so out.Withdrawals is deterministic.
	for addr, amount := range tx.Body.TxWithdrawals {
		if addr == nil {
			continue
		}
		out.Withdrawals = append(out.Withdrawals, TxSummaryOutput{
			Address:  addr.String(),
			Lovelace: strconv.FormatUint(amount, 10),
		})
	}
	sort.Slice(out.Withdrawals, func(i, j int) bool {
		return out.Withdrawals[i].Address < out.Withdrawals[j].Address
	})

	// Existing signatures already present in the witness set. A witness counts
	// toward `present` (the "already covered" set used for wallet_can_add and
	// completeness) only when its signature actually verifies over the body
	// bytes — otherwise a pasted tx could carry a bogus witness for a required
	// key and appear complete, or hide the fact that this wallet can still add
	// the real one. Every attached witness is still listed for display.
	present := map[string]bool{}
	for _, w := range tx.WitnessSet.VkeyWitnesses.Items() {
		kh := hex.EncodeToString(lcommon.Blake2b224Hash(w.Vkey).Bytes())
		out.ExistingSignatures = append(
			out.ExistingSignatures,
			TxSummarySigner{KeyHash: kh},
		)
		if txwitness.Valid(w, bodyHash.Bytes()) {
			present[kh] = true
		}
	}

	// wallet_can_add: match the active account's known key hashes against the
	// credentials this tx needs witnessed that it hasn't already. needed starts
	// with key-14 required signers plus certificate/withdrawal credentials, then
	// is augmented with each resolvable input's payment key hash — a pasted tx
	// need not list its input signers as required signers, so without this an
	// unsigned ordinary spend would look complete.
	_, acct, _ := s.currentBinding()
	needed := neededKeyHashes(&tx)
	var resolvedAllInputs bool
	out.Inputs, resolvedAllInputs = s.resolveSummaryInputs(
		ctx,
		tx.Body.Inputs(),
		needed,
	)
	out.CollateralInputs, _ = s.resolveSummaryInputs(
		ctx,
		tx.Body.Collateral(),
		nil,
	)
	out.ReferenceInputs, _ = s.resolveSummaryInputs(
		ctx,
		tx.Body.ReferenceInputs(),
		nil,
	)
	if collateralReturn := tx.Body.CollateralReturn(); collateralReturn != nil {
		out.CollateralReturn = &TxSummaryOutput{
			Address:  collateralReturn.Address().String(),
			Lovelace: collateralReturn.Amount().String(),
			Assets:   assetsFromOutput(collateralReturn),
		}
		out.UnsupportedEffects = appendUnsupportedOutputEffects(
			out.UnsupportedEffects,
			collateralReturn,
			"collateral return",
		)
	}
	if _, ok := bodyFields[17]; ok {
		value := strconv.FormatUint(tx.Body.TxTotalCollateral, 10)
		out.TotalCollateral = &value
	}
	sort.Strings(out.UnsupportedEffects)
	if acct != nil {
		seen := map[string]bool{}
		addCanAdd := func(khHex, role string) {
			khHex = strings.ToLower(khHex)
			if needed[khHex] && !present[khHex] && !seen[khHex] {
				seen[khHex] = true
				out.WalletCanAdd = append(
					out.WalletCanAdd,
					TxSummarySigner{KeyHash: khHex, Role: role},
				)
			}
		}
		for _, kh := range walletPaymentKeyHashes(acct) {
			addCanAdd(hex.EncodeToString(kh.Bytes()), "payment")
		}
		// CosignTx can also derive this wallet's stake and DRep witnesses, so
		// surface them when a delegation / DRep tx needs them — otherwise such an
		// import would show no addable wallet signer at all.
		if acct.StakeAddress != "" {
			if sa, err := lcommon.NewAddress(acct.StakeAddress); err == nil {
				addCanAdd(
					hex.EncodeToString(sa.StakeKeyHash().Bytes()),
					"stake",
				)
			}
		}
		if acct.DRepKeyHash != "" {
			addCanAdd(acct.DRepKeyHash, "drep")
		}
	}

	// A tx is only complete when there is nothing this wallet can add, every
	// needed credential is already validly witnessed, AND we could resolve every
	// input (so no unseen input credential is silently assumed satisfied). When
	// inputs cannot be resolved — no node, or an already-spent input — treat
	// completeness as unknown (false) rather than risk submitting an unsigned tx.
	out.IsComplete = len(out.WalletCanAdd) == 0 &&
		coversAllNeeded(needed, present) &&
		resolvedAllInputs
	return out, nil
}

// resolveSummaryInputs resolves inputs (best-effort, via the chain) and, when
// needed is non-nil, adds each key-hash-locked input's payment credential to
// it. It returns whether every input was resolved: a script-locked input needs
// no vkey witness and still counts as resolved, but an input the chain cannot
// return leaves the tx's witness requirements only partially known. Without a
// chain, inputs are unresolvable and completeness must stay unknown.
func (s *Service) resolveSummaryInputs(
	ctx context.Context,
	inputs []lcommon.TransactionInput,
	needed map[string]bool,
) ([]TxSummaryInput, bool) {
	if len(inputs) == 0 {
		return nil, true
	}
	ret := summaryInputRefs(inputs)
	resolvedAll := true
	for i, inp := range inputs {
		if s.chain == nil {
			resolvedAll = false
			continue
		}
		u, err := backend.UtxoByRefContext(ctx, s.chain, inp.Id(), inp.Index())
		if err != nil || u == nil || u.Output == nil {
			resolvedAll = false
			continue
		}
		ret[i].Resolved = true
		ret[i].Address = u.Output.Address().String()
		ret[i].Lovelace = u.Output.Amount().String()
		ret[i].Assets = assetsFromOutput(u.Output)
		addr := u.Output.Address()
		if needed != nil {
			if p, ok := addr.PayloadPayload().(lcommon.AddressPayloadKeyHash); ok {
				needed[hex.EncodeToString(p.Hash.Bytes())] = true
			}
		}
	}
	return ret, resolvedAll
}

// diagnosticTruncated is the suffix gouroboros appends to a diagnostic
// rendering that exceeded its output cap.
const diagnosticTruncated = "... (output truncated)"

// hasUnhashedAuxiliaryData reports whether the transaction carries auxiliary
// data although its body commits to none, so the data is unsigned and unshown.
func hasUnhashedAuxiliaryData(txBytes []byte) bool {
	var parts []cbor.RawMessage
	if _, err := cbor.Decode(txBytes, &parts); err != nil || len(parts) < 4 {
		return false
	}
	return !bytes.Equal(parts[3], []byte{0xf6})
}

// auxiliaryDataSummary renders the metadata a witness commits to. The body
// carries only the auxiliary data hash, so the bytes must be present and match
// it: otherwise a dApp could display one payload and later submit another
// under the same signature. Anything other than plain metadata (scripts) is
// reported as unsupported rather than shown partially.
func auxiliaryDataSummary(
	txBytes []byte,
	hash lcommon.Blake2b256,
) ([]TxSummaryMetadatum, string) {
	var parts []cbor.RawMessage
	if _, err := cbor.Decode(txBytes, &parts); err != nil ||
		len(parts) < 4 || bytes.Equal(parts[3], []byte{0xf6}) {
		return nil, "auxiliary data not included"
	}
	raw := []byte(parts[3])
	if lcommon.Blake2b256Hash(raw) != hash {
		return nil, "auxiliary data does not match its hash"
	}
	aux, err := lcommon.DecodeAuxiliaryData(raw)
	if err != nil {
		return nil, "undecodable auxiliary data"
	}
	native, err1 := aux.NativeScripts()
	v1, err2 := aux.PlutusV1Scripts()
	v2, err3 := aux.PlutusV2Scripts()
	v3, err4 := aux.PlutusV3Scripts()
	v4, err5 := aux.PlutusV4Scripts()
	if errors.Join(err1, err2, err3, err4, err5) != nil ||
		len(native)+len(v1)+len(v2)+len(v3)+len(v4) != 0 {
		return nil, "auxiliary scripts"
	}
	md, err := aux.Metadata()
	if err != nil {
		return nil, "undecodable auxiliary data"
	}
	labels, ok := md.(lcommon.MetaMap)
	if !ok {
		if md == nil {
			return nil, ""
		}
		return nil, "undecodable auxiliary data"
	}
	out := make([]TxSummaryMetadatum, 0, len(labels.Pairs))
	for _, pair := range labels.Pairs {
		label, ok := pair.Key.(lcommon.MetaInt)
		if !ok || label.Value == nil {
			return nil, "undecodable auxiliary data"
		}
		node, err := cbor.ParseDiagnostic(pair.Value.Cbor())
		if err != nil {
			return nil, "undecodable auxiliary data"
		}
		// Both renderers cut off at their output cap with a marker instead
		// of failing, so a deeply nested value would be shown only in part.
		// Compact notation has no per-level indentation and fits where the
		// indented form does not.
		value := node.FormatDiagnosticPretty(cbor.DiagnosticOptions{IndentString: "  "})
		if strings.HasSuffix(value, diagnosticTruncated) {
			value = node.FormatDiagnostic(cbor.DiagnosticOptions{})
		}
		if strings.HasSuffix(value, diagnosticTruncated) {
			return nil, "auxiliary metadata too large to display"
		}
		out = append(out, TxSummaryMetadatum{
			Label: label.Value.String(),
			Value: value,
		})
	}
	return out, ""
}

func summaryInputRefs(inputs []lcommon.TransactionInput) []TxSummaryInput {
	ret := make([]TxSummaryInput, len(inputs))
	for i, inp := range inputs {
		ret[i] = TxSummaryInput{
			TxHash: hex.EncodeToString(inp.Id().Bytes()),
			Index:  inp.Index(),
		}
	}
	return ret
}

// ExtractTxBodyCbor returns the raw CBOR bytes of the transaction body (element
// [0] of the outer transaction array), preserving them exactly as supplied so the
// signing hash (blake2b-256 of the body) matches what the node computes. It does
// NOT re-encode the decoded struct. This is the canonical implementation shared
// with the connector package (CIP-30 signing); spend's own call sites use the
// private extractTxBodyCbor below, which wraps these errors with ErrInvalidTx.
func ExtractTxBodyCbor(txBytes []byte) ([]byte, error) {
	var outer []cbor.RawMessage
	if _, err := cbor.Decode(txBytes, &outer); err != nil {
		return nil, fmt.Errorf("decode tx as CBOR array: %w", err)
	}
	if len(outer) < 1 {
		return nil, errors.New(
			"transaction CBOR array is empty (no body element)",
		)
	}
	body := []byte(outer[0])
	if len(body) == 0 {
		return nil, errors.New("transaction body element is empty")
	}
	return body, nil
}

// extractTxBodyCbor wraps ExtractTxBodyCbor's errors with ErrInvalidTx so
// spend's internal call sites keep their existing error classification.
func extractTxBodyCbor(txBytes []byte) ([]byte, error) {
	body, err := ExtractTxBodyCbor(txBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}
	return body, nil
}

// CosignResult is returned from CosignTx: the merged transaction CBOR (this
// wallet's witnesses plus any co-signers' witnesses already present in the
// pasted tx), the witnesses this call added, and a fresh no-password summary
// of the updated transaction.
type CosignResult struct {
	TxCBOR  string            `json:"tx_cbor"`
	Added   []TxSummarySigner `json:"added"`
	Summary TxSummary         `json:"summary"`
}

// CosignTx derives this wallet's witnesses for a pasted transaction and MERGES
// them into its existing witness set, preserving any co-signers' witnesses
// already present (e.g. a native-multisig or shared-wallet transaction someone
// else has partially signed). Unlike SubmitSigned/SignTx (the air-gap pair),
// CosignTx keeps the wallet's own keystore local: it unlocks with password,
// derives the account key, and calls deriveWitnesses exactly as WitnessTx does,
// then attaches the resulting witnesses to the loaded tx via apollo and
// re-serializes. It does not submit; the caller decides when to broadcast.
//
// Merging is idempotent and dedupes by vkey key-hash: re-cosigning an
// already-signed tx adds zero duplicate witnesses.
func (s *Service) CosignTx(
	ctx context.Context,
	txCbor, password string,
	partialSign bool,
) (CosignResult, error) {
	if s.keys == nil {
		return CosignResult{}, errors.New("no keystore configured")
	}
	walletID, acct, _ := s.currentBinding()
	if acct == nil {
		return CosignResult{}, ErrNoWallet
	}
	trimmed := strings.TrimSpace(txCbor)
	txBytes, err := hex.DecodeString(trimmed)
	if err != nil {
		return CosignResult{}, fmt.Errorf("%w: tx hex: %w", ErrInvalidTx, err)
	}
	bodyCbor, err := extractTxBodyCbor(txBytes)
	if err != nil {
		return CosignResult{}, err
	}
	var tx conway.ConwayTransaction
	if _, err := cbor.Decode(txBytes, &tx); err != nil {
		return CosignResult{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}
	if err := txwitness.RejectImportedAuxiliaryData(&tx.Body); err != nil {
		return CosignResult{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}

	// Resolve and validate the exact transaction summary before unlocking the
	// keystore. A cosignature must not authorize effects the preview cannot
	// account for, including unresolved inputs and collateral.
	summary, err := s.DecodeTx(ctx, trimmed)
	if err != nil {
		return CosignResult{}, err
	}
	if err := summary.ValidateForSigning(); err != nil {
		return CosignResult{}, fmt.Errorf(
			"%w: transaction effects are incomplete: %w",
			ErrInvalidTx,
			err,
		)
	}

	var inputAddrs []string
	for _, input := range summary.Inputs {
		if input.Address != "" {
			inputAddrs = append(inputAddrs, input.Address)
		}
	}

	// Unlock + derive account key (zeroing on exit), same pattern as WitnessTx.
	mnemonicBytes, err := s.unlockSeed(walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return CosignResult{}, fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return CosignResult{}, fmt.Errorf("unlock keystore: %w", err)
	}
	var rootKey, acctKey bip32.XPrv
	defer func() {
		for _, k := range []bip32.XPrv{rootKey, acctKey} {
			for i := range k {
				k[i] = 0
			}
		}
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()
	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return CosignResult{}, fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return CosignResult{}, fmt.Errorf("account key: %w", err)
	}

	bodyHash := lcommon.Blake2b256Hash(bodyCbor)
	witnesses, err := s.deriveWitnesses(
		acctKey,
		bodyHash,
		tx.Body.RequiredSigners(),
		&tx.Body,
		inputAddrs,
		acct,
		partialSign,
	)
	if err != nil {
		return CosignResult{}, err
	}

	a, err := apollo.New(s.chain).LoadTxCbor(trimmed)
	if err != nil {
		return CosignResult{}, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}
	lt := a.GetTx()
	if lt == nil {
		return CosignResult{}, fmt.Errorf(
			"%w: no transaction body",
			ErrInvalidTx,
		)
	}
	// Rebuild the witness set from only the existing witnesses whose signature
	// verifies over the preserved body bytes, deduped by key-hash. A pasted tx
	// can carry a malformed or foreign witness — including one bearing THIS
	// wallet's own pubkey — and keying dedupe off key-hash alone would preserve
	// that invalid witness and skip our valid replacement, getting the tx
	// rejected at the node. Dropping non-verifying witnesses lets the valid one
	// (ours below, or a later co-signer's) take its place.
	present := map[string]bool{}
	kept := make(
		[]lcommon.VkeyWitness,
		0,
		len(lt.WitnessSet.VkeyWitnesses.Items()),
	)
	for _, w := range lt.WitnessSet.VkeyWitnesses.Items() {
		if !txwitness.Valid(w, bodyHash.Bytes()) {
			continue
		}
		kh := hex.EncodeToString(lcommon.Blake2b224Hash(w.Vkey).Bytes())
		if present[kh] {
			continue
		}
		present[kh] = true
		kept = append(kept, w)
	}
	var added []TxSummarySigner
	for _, w := range witnesses {
		kh := hex.EncodeToString(lcommon.Blake2b224Hash(w.Vkey).Bytes())
		if present[kh] {
			continue
		}
		present[kh] = true
		kept = append(kept, w)
		added = append(added, TxSummarySigner{KeyHash: kh})
	}
	lt.WitnessSet.VkeyWitnesses = cbor.NewSetType(kept, true)

	// Clear tx/witness-set caches (keep the body cache) so re-serialization
	// includes the rebuilt witness set over the unchanged body bytes -- the
	// SubmitSigned pattern (spend.go SubmitSigned, above).
	lt.SetCbor(nil)
	lt.WitnessSet.SetCbor(nil)
	mergedBytes, err := a.GetTxCbor()
	if err != nil {
		return CosignResult{}, fmt.Errorf("encode merged tx: %w", err)
	}
	mergedHex := hex.EncodeToString(mergedBytes)
	summary, err = s.DecodeTx(ctx, mergedHex)
	if err != nil {
		return CosignResult{}, err
	}
	return CosignResult{TxCBOR: mergedHex, Added: added, Summary: summary}, nil
}

func appendUnsupportedOutputEffects(
	effects []string,
	output lcommon.TransactionOutput,
	label string,
) []string {
	if output.DatumHash() != nil {
		effects = append(effects, label+" datum")
	}
	if output.ScriptRef() != nil {
		effects = append(effects, label+" reference script")
	}
	return effects
}

// assetsFromOutput enumerates a transaction output's native assets as decimal
// quantities, mirroring the loop toPreview uses for Apollo-built outputs.
func assetsFromOutput(o lcommon.TransactionOutput) []Asset {
	ma := o.Assets()
	if ma == nil {
		return nil
	}
	var assets []Asset
	for _, pol := range ma.Policies() {
		for _, name := range ma.Assets(pol) {
			qty := ma.Asset(pol, name)
			if qty != nil && qty.Sign() > 0 {
				assets = append(assets, Asset{
					Unit: hex.EncodeToString(
						pol.Bytes(),
					) + hex.EncodeToString(
						name,
					),
					Quantity: qty.String(),
				})
			}
		}
	}
	sort.Slice(
		assets,
		func(i, j int) bool { return assets[i].Unit < assets[j].Unit },
	)
	return assets
}

func assetsFromMint(
	ma *lcommon.MultiAsset[lcommon.MultiAssetTypeMint],
) []Asset {
	if ma == nil {
		return nil
	}
	var assets []Asset
	for _, pol := range ma.Policies() {
		for _, name := range ma.Assets(pol) {
			qty := ma.Asset(pol, name)
			if qty != nil && qty.Sign() != 0 {
				assets = append(assets, Asset{
					Unit: hex.EncodeToString(
						pol.Bytes(),
					) + hex.EncodeToString(
						name,
					),
					Quantity: qty.String(),
				})
			}
		}
	}
	sort.Slice(
		assets,
		func(i, j int) bool { return assets[i].Unit < assets[j].Unit },
	)
	return assets
}

// certLabel returns a stable snake_case label for a certificate's kind, for
// display in a decoded tx summary.
func certLabel(c lcommon.Certificate) string {
	switch c.(type) {
	case *lcommon.StakeRegistrationCertificate:
		return "stake_registration"
	case *lcommon.StakeDeregistrationCertificate:
		return "stake_deregistration"
	case *lcommon.StakeDelegationCertificate:
		return "stake_delegation"
	case *lcommon.PoolRegistrationCertificate:
		return "pool_registration"
	case *lcommon.PoolRetirementCertificate:
		return "pool_retirement"
	case *lcommon.GenesisKeyDelegationCertificate:
		return "genesis_key_delegation"
	case *lcommon.MoveInstantaneousRewardsCertificate:
		return "move_instantaneous_rewards"
	case *lcommon.RegistrationCertificate:
		return "registration"
	case *lcommon.DeregistrationCertificate:
		return "deregistration"
	case *lcommon.VoteDelegationCertificate:
		return "vote_delegation"
	case *lcommon.StakeVoteDelegationCertificate:
		return "stake_vote_delegation"
	case *lcommon.StakeRegistrationDelegationCertificate:
		return "stake_registration_delegation"
	case *lcommon.VoteRegistrationDelegationCertificate:
		return "vote_registration_delegation"
	case *lcommon.StakeVoteRegistrationDelegationCertificate:
		return "stake_vote_registration_delegation"
	case *lcommon.AuthCommitteeHotCertificate:
		return "auth_committee_hot"
	case *lcommon.ResignCommitteeColdCertificate:
		return "resign_committee_cold"
	case *lcommon.RegistrationDrepCertificate:
		return "registration_drep"
	case *lcommon.DeregistrationDrepCertificate:
		return "deregistration_drep"
	case *lcommon.UpdateDrepCertificate:
		return "update_drep"
	default:
		return "unknown"
	}
}

func credentialSummary(credential lcommon.Credential) *TxSummaryCredential {
	credentialType := "key_hash"
	if credential.CredType == lcommon.CredentialTypeScriptHash {
		credentialType = "script_hash"
	}
	return &TxSummaryCredential{
		Type: credentialType,
		Hash: hex.EncodeToString(credential.Credential.Bytes()),
	}
}

func drepSummary(drep lcommon.Drep) *TxSummaryDRep {
	ret := &TxSummaryDRep{}
	switch drep.Type {
	case lcommon.DrepTypeAddrKeyHash:
		ret.Type = "key_hash"
	case lcommon.DrepTypeScriptHash:
		ret.Type = "script_hash"
	case lcommon.DrepTypeAbstain:
		ret.Type = "abstain"
	case lcommon.DrepTypeNoConfidence:
		ret.Type = "no_confidence"
	default:
		ret.Type = "unknown"
	}
	if drep.Type == lcommon.DrepTypeAddrKeyHash ||
		drep.Type == lcommon.DrepTypeScriptHash {
		ret.Hash = hex.EncodeToString(drep.Credential)
	}
	return ret
}

func certificateSummary(c lcommon.Certificate) TxSummaryCertificate {
	ret := TxSummaryCertificate{Kind: certLabel(c)}
	setStake := func(credential lcommon.Credential) {
		ret.StakeCredential = credentialSummary(credential)
	}
	setPool := func(poolID lcommon.PoolKeyHash) {
		ret.PoolID = hex.EncodeToString(poolID.Bytes())
	}
	setDeposit := func(amount uint64) {
		ret.Deposit = strconv.FormatUint(amount, 10)
	}
	setRefund := func(amount uint64) {
		ret.Refund = strconv.FormatUint(amount, 10)
	}

	switch cert := c.(type) {
	case *lcommon.StakeRegistrationCertificate:
		setStake(cert.StakeCredential)
		ret.DepositImplicit = true
	case *lcommon.StakeDeregistrationCertificate:
		setStake(cert.StakeCredential)
		ret.RefundImplicit = true
	case *lcommon.StakeDelegationCertificate:
		if cert.StakeCredential != nil {
			setStake(*cert.StakeCredential)
		}
		setPool(cert.PoolKeyHash)
	case *lcommon.PoolRegistrationCertificate:
		setPool(cert.Operator)
		ret.RewardAccount = credentialSummary(cert.RewardAccountCredential())
		for _, owner := range cert.PoolOwners {
			ret.PoolOwners = append(ret.PoolOwners, hex.EncodeToString(owner.Bytes()))
		}
		ret.PoolParams = poolParamsSummary(cert)
	case *lcommon.PoolRetirementCertificate:
		setPool(cert.PoolKeyHash)
		epoch := cert.Epoch
		ret.RetirementEpoch = &epoch
	case *lcommon.AuthCommitteeHotCertificate:
		ret.CommitteeColdCredential = credentialSummary(cert.ColdCredential)
		ret.CommitteeHotCredential = credentialSummary(cert.HotCredential)
	case *lcommon.ResignCommitteeColdCertificate:
		ret.CommitteeColdCredential = credentialSummary(cert.ColdCredential)
		ret.Anchor = anchorSummary(cert.Anchor)
	case *lcommon.RegistrationCertificate:
		setStake(cert.StakeCredential)
		setDeposit(cert.Amount)
	case *lcommon.DeregistrationCertificate:
		setStake(cert.StakeCredential)
		setRefund(cert.Amount)
	case *lcommon.VoteDelegationCertificate:
		setStake(cert.StakeCredential)
		ret.DRep = drepSummary(cert.Drep)
	case *lcommon.StakeVoteDelegationCertificate:
		setStake(cert.StakeCredential)
		setPool(cert.PoolKeyHash)
		ret.DRep = drepSummary(cert.Drep)
	case *lcommon.StakeRegistrationDelegationCertificate:
		setStake(cert.StakeCredential)
		setPool(cert.PoolKeyHash)
		setDeposit(cert.Amount)
	case *lcommon.VoteRegistrationDelegationCertificate:
		setStake(cert.StakeCredential)
		ret.DRep = drepSummary(cert.Drep)
		setDeposit(cert.Amount)
	case *lcommon.StakeVoteRegistrationDelegationCertificate:
		setStake(cert.StakeCredential)
		setPool(cert.PoolKeyHash)
		ret.DRep = drepSummary(cert.Drep)
		setDeposit(cert.Amount)
	case *lcommon.RegistrationDrepCertificate:
		ret.DRepCredential = credentialSummary(cert.DrepCredential)
		setDeposit(cert.Amount)
		ret.Anchor = anchorSummary(cert.Anchor)
	case *lcommon.DeregistrationDrepCertificate:
		ret.DRepCredential = credentialSummary(cert.DrepCredential)
		setRefund(cert.Amount)
	case *lcommon.UpdateDrepCertificate:
		ret.DRepCredential = credentialSummary(cert.DrepCredential)
		ret.Anchor = anchorSummary(cert.Anchor)
	}
	return ret
}

func anchorSummary(anchor *lcommon.GovAnchor) *TxSummaryAnchor {
	if anchor == nil {
		return nil
	}
	return &TxSummaryAnchor{URL: anchor.Url, Hash: hex.EncodeToString(anchor.DataHash[:])}
}

func poolParamsSummary(cert *lcommon.PoolRegistrationCertificate) *TxSummaryPoolParams {
	params := &TxSummaryPoolParams{
		Pledge:            strconv.FormatUint(cert.Pledge, 10),
		Cost:              strconv.FormatUint(cert.Cost, 10),
		MarginNumerator:   "0",
		MarginDenominator: "1",
		VrfKeyHash:        hex.EncodeToString(cert.VrfKeyHash[:]),
		Relays:            []TxSummaryPoolRelay{},
	}
	if cert.Margin.Rat != nil {
		params.MarginNumerator = cert.Margin.Num().String()
		params.MarginDenominator = cert.Margin.Denom().String()
	}
	if cert.LeiosKey != nil {
		params.LeiosPublicKey = hex.EncodeToString(cert.LeiosKey.PublicKey)
	}
	for _, relay := range cert.Relays {
		r := TxSummaryPoolRelay{Port: relay.Port}
		switch relay.Type {
		case lcommon.PoolRelayTypeSingleHostAddress:
			r.Type = "single_host_addr"
		case lcommon.PoolRelayTypeSingleHostName:
			r.Type = "single_host_name"
		case lcommon.PoolRelayTypeMultiHostName:
			r.Type = "multi_host_name"
		default:
			r.Type = "unknown"
		}
		if relay.Ipv4 != nil {
			r.IPv4 = relay.Ipv4.String()
		}
		if relay.Ipv6 != nil {
			r.IPv6 = ledgerIPv6(*relay.Ipv6).String()
		}
		if relay.Hostname != nil {
			r.Hostname = *relay.Hostname
		}
		params.Relays = append(params.Relays, r)
	}
	if cert.PoolMetadata != nil {
		params.Metadata = &TxSummaryPoolMetadata{
			URL:  cert.PoolMetadata.Url,
			Hash: hex.EncodeToString(cert.PoolMetadata.Hash),
		}
	}
	return params
}

// ledgerIPv6 converts a pool relay IPv6 between wire and network byte order.
// The ledger writes the address as four little-endian 32-bit words
// (ipv6ToBytes in cardano-ledger-binary), while gouroboros keeps the raw wire
// bytes, so reading them as a net.IP would show a different address than the
// one the certificate registers. Reversing each word is its own inverse.
func ledgerIPv6(wire net.IP) net.IP {
	if len(wire) != net.IPv6len {
		return wire
	}
	out := make(net.IP, net.IPv6len)
	for i := 0; i < net.IPv6len; i += 4 {
		binary.BigEndian.PutUint32(out[i:i+4], binary.LittleEndian.Uint32(wire[i:i+4]))
	}
	return out
}

// certificateUnsupportedEffects flags certificate terms the summary cannot
// represent, so ValidateForSigning refuses them rather than approving a
// witness over terms the user was never shown.
func certificateUnsupportedEffects(certs []TxSummaryCertificate, effects []string) []string {
	for _, cert := range certs {
		if cert.PoolParams == nil {
			continue
		}
		for _, relay := range cert.PoolParams.Relays {
			if relay.Type == "unknown" {
				return append(effects, "pool registration relay of unknown type")
			}
		}
	}
	return effects
}

// neededKeyHashes builds the set of addr-key-hash credentials (hex-encoded)
// that must witness tx: key-14 required signers plus certificate and reward
// withdrawal credentials. This mirrors the reqSet construction in
// deriveWitnesses/WitnessTx so the two stay consistent — a hash this wallet
// can witness for signing is also one DecodeTx should report as addable.
func neededKeyHashes(tx *conway.ConwayTransaction) map[string]bool {
	needed := make(map[string]bool)
	addHash := func(kh lcommon.Blake2b224) {
		needed[hex.EncodeToString(kh.Bytes())] = true
	}
	for _, kh := range tx.Body.RequiredSigners() {
		addHash(kh)
	}
	addCredential := func(cred *lcommon.Credential) {
		if cred != nil && cred.CredType == lcommon.CredentialTypeAddrKeyHash {
			addHash(cred.Credential)
		}
	}
	for _, cert := range tx.Body.Certificates() {
		switch c := cert.(type) {
		case *lcommon.StakeRegistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeDeregistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeDelegationCertificate:
			addCredential(c.StakeCredential)
		case *lcommon.RegistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.DeregistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.VoteDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeVoteDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeRegistrationDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.VoteRegistrationDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeVoteRegistrationDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.RegistrationDrepCertificate:
			addCredential(&c.DrepCredential)
		case *lcommon.DeregistrationDrepCertificate:
			addCredential(&c.DrepCredential)
		case *lcommon.UpdateDrepCertificate:
			addCredential(&c.DrepCredential)
		case *lcommon.AuthCommitteeHotCertificate:
			addCredential(&c.ColdCredential)
		case *lcommon.ResignCommitteeColdCertificate:
			addCredential(&c.ColdCredential)
		}
	}
	for addr := range tx.Body.TxWithdrawals {
		if addr == nil {
			continue
		}
		if payload, ok := addr.StakingPayload().(lcommon.AddressPayloadKeyHash); ok {
			addHash(payload.Hash)
		}
	}
	return needed
}

// walletPaymentKeyHashes returns the payment key hashes for every address
// (receive and change) the active account has derived.
func walletPaymentKeyHashes(acct *wallet.Account) []lcommon.Blake2b224 {
	hashes := make(
		[]lcommon.Blake2b224,
		0,
		len(acct.ReceiveAddresses)+len(acct.ChangeAddresses),
	)
	for _, addrStr := range acct.ReceiveAddresses {
		addr, err := lcommon.NewAddress(addrStr)
		if err != nil {
			continue
		}
		hashes = append(hashes, addr.PaymentKeyHash())
	}
	for _, addrStr := range acct.ChangeAddresses {
		addr, err := lcommon.NewAddress(addrStr)
		if err != nil {
			continue
		}
		hashes = append(hashes, addr.PaymentKeyHash())
	}
	return hashes
}

// coversAllNeeded reports whether every hex-encoded key hash in needed is
// already present (already witnessed).
func coversAllNeeded(needed, present map[string]bool) bool {
	for kh := range needed {
		if !present[kh] {
			return false
		}
	}
	return true
}

// WitnessTx derives the wallet's signing keys and builds a CBOR witness set
// for an external transaction.  The caller provides:
//   - txBodyCbor: the raw CBOR of the transaction body (used to compute the hash
//     that is signed; must equal the body embedded in the original tx).
//   - requiredSignerHashes: the Blake2b224 key hashes from the tx body's
//     required-signers field (key 14). WitnessTx also reads the body directly
//     for certificate and withdrawal credentials.
//   - inputAddrs: the bech32 addresses of the transaction's inputs that the
//     wallet may own (resolved by the caller using its address window).
//   - password: unlocks the keystore.
//   - partialSign: when false, WitnessTx returns an error if any explicitly
//     required key credential cannot be matched; when true, a partial or empty
//     witness set is acceptable.
//
// Returns the CBOR-encoded ConwayTransactionWitnessSet containing only the
// VkeyWitnesses this wallet can provide.
func (s *Service) WitnessTx(
	walletID string,
	txBodyCbor []byte,
	requiredSignerHashes []lcommon.Blake2b224,
	inputAddrs []string,
	password string,
	partialSign bool,
) ([]byte, error) {
	if s.keys == nil {
		return nil, errors.New("no keystore configured")
	}
	curWalletID, acct, _ := s.currentBinding()
	if acct == nil {
		return nil, ErrNoWallet
	}
	// walletID is the binding the caller (connector.WalletBackend.SignTx)
	// captured when it resolved inputAddrs/requiredSignerHashes. If the active
	// wallet has since changed (e.g. the user switched wallets while a dApp
	// signing approval was pending), fail closed instead of deriving witnesses
	// from the newly active wallet against a transaction resolved under the old
	// one.
	if curWalletID != walletID {
		return nil, ErrWalletChanged
	}

	var txBody conway.ConwayTransactionBody
	if _, err := cbor.Decode(txBodyCbor, &txBody); err != nil {
		return nil, fmt.Errorf(
			"%w: decode transaction body: %w",
			ErrInvalidTx,
			err,
		)
	}
	// Unlock the active wallet's seed (walletID-bound), not merely the active
	// vault default, so the witnesses are produced from the same account whose
	// address window was used to resolve which keys to sign with.
	mnemonicBytes, err := s.unlockSeed(walletID, password)
	if err != nil {
		if errors.Is(err, keystore.ErrDecryptFailed) {
			return nil, fmt.Errorf("%w: %w", ErrWrongPassword, err)
		}
		return nil, fmt.Errorf("unlock keystore: %w", err)
	}
	defer func() {
		for i := range mnemonicBytes {
			mnemonicBytes[i] = 0
		}
	}()

	// Derive account key.
	var rootKey, acctKey bip32.XPrv
	defer func() {
		for _, k := range []bip32.XPrv{rootKey, acctKey} {
			for i := range k {
				k[i] = 0
			}
		}
	}()

	rootKey, err = bursa.GetRootKeyFromMnemonicBytes(mnemonicBytes, "")
	if err != nil {
		return nil, fmt.Errorf("root key: %w", err)
	}
	acctKey, err = bursa.GetAccountKey(rootKey, acct.AccountIndex)
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}

	// Hash the tx body to get the signing target.
	txBodyHash := lcommon.Blake2b256Hash(txBodyCbor)

	witnesses, err := s.deriveWitnesses(
		acctKey,
		txBodyHash,
		requiredSignerHashes,
		&txBody,
		inputAddrs,
		acct,
		partialSign,
	)
	if err != nil {
		return nil, err
	}

	// Encode witness set as CBOR using the ConwayTransactionWitnessSet type,
	// which serialises as a map with integer keys (key 0 = vkey witnesses).
	ws := conway.ConwayTransactionWitnessSet{}
	if len(witnesses) > 0 {
		ws.VkeyWitnesses = cbor.NewSetType(witnesses, true)
	}
	wsCbor, err := cbor.Encode(ws)
	if err != nil {
		return nil, fmt.Errorf("encode witness set: %w", err)
	}
	return wsCbor, nil
}

// deriveWitnesses derives the vkey witnesses this wallet can provide for a
// transaction, given the already-derived account key. It matches required
// signers (key-14 plus certificate/withdrawal credentials) and owned input
// addresses to the wallet's payment/stake/DRep keys, deriving each candidate
// key from acctKey and zeroing it locally once it has served its purpose.
// Both WitnessTx and CosignTx call this so the derivation logic never drifts
// between the two entry points.
func (s *Service) deriveWitnesses(
	acctKey bip32.XPrv,
	txBodyHash lcommon.Blake2b256,
	requiredSignerHashes []lcommon.Blake2b224,
	txBody *conway.ConwayTransactionBody,
	inputAddrs []string,
	acct *wallet.Account,
	partialSign bool,
) ([]lcommon.VkeyWitness, error) {
	// Build a map from every owned payment address to its CIP-1852 role/index.
	// Receive addresses use role 0 and change addresses use role 1. An address
	// absent from this map MUST NOT be signed — defaulting to role/index 0 would
	// attach a witness from the wrong key.
	type paymentKeyPath struct {
		role  uint32
		index uint32
	}
	pathOf := make(
		map[string]paymentKeyPath,
		len(acct.ReceiveAddresses)+len(acct.ChangeAddresses),
	)
	for i, addrStr := range acct.ReceiveAddresses {
		pathOf[addrStr] = paymentKeyPath{
			role:  0,
			index: uint32(i), //nolint:gosec // bounded by window size
		}
	}
	for i, addrStr := range acct.ChangeAddresses {
		pathOf[addrStr] = paymentKeyPath{
			role:  1,
			index: uint32(i), //nolint:gosec // bounded by window size
		}
	}

	// Build the complete set of explicit key credentials that require witnesses:
	// key-14 required signers plus credentials referenced by certificates and
	// reward withdrawals. The latter are not redundantly required to appear in
	// key 14.
	reqSet := make(map[lcommon.Blake2b224]bool, len(requiredSignerHashes))
	for _, h := range requiredSignerHashes {
		reqSet[h] = true
	}
	for _, h := range txBody.RequiredSigners() {
		reqSet[h] = true
	}
	addCredential := func(cred *lcommon.Credential) {
		if cred != nil && cred.CredType == lcommon.CredentialTypeAddrKeyHash {
			reqSet[cred.Credential] = true
		}
	}
	for _, cert := range txBody.Certificates() {
		switch c := cert.(type) {
		case *lcommon.StakeRegistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeDeregistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeDelegationCertificate:
			addCredential(c.StakeCredential)
		case *lcommon.RegistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.DeregistrationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.VoteDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeVoteDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeRegistrationDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.VoteRegistrationDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.StakeVoteRegistrationDelegationCertificate:
			addCredential(&c.StakeCredential)
		case *lcommon.RegistrationDrepCertificate:
			addCredential(&c.DrepCredential)
		case *lcommon.DeregistrationDrepCertificate:
			addCredential(&c.DrepCredential)
		case *lcommon.UpdateDrepCertificate:
			addCredential(&c.DrepCredential)
		case *lcommon.AuthCommitteeHotCertificate:
			// Authorising a committee hot key is witnessed by the member's cold
			// credential. The wallet does not derive committee keys, so a key-hash
			// cold credential remains unmatched below and, with partialSign=false,
			// correctly fails the completeness check rather than returning a
			// witness set that silently omits the required committee witness.
			addCredential(&c.ColdCredential)
		case *lcommon.ResignCommitteeColdCertificate:
			// Resigning is witnessed by the member's cold credential.
			addCredential(&c.ColdCredential)
		}
	}
	for addr := range txBody.TxWithdrawals {
		if addr == nil {
			continue
		}
		if payload, ok := addr.StakingPayload().(lcommon.AddressPayloadKeyHash); ok {
			reqSet[payload.Hash] = true
		}
	}

	// Collect each payment derivation path we must sign for. Only addresses
	// present in pathOf are eligible (no silent role/index-0 fallback):
	// - Inputs at addresses the wallet owns.
	// - Addresses whose payment key matches a required signer.
	signPaths := make(map[paymentKeyPath]bool)
	for _, addrStr := range inputAddrs {
		if path, owned := pathOf[addrStr]; owned {
			signPaths[path] = true
		}
	}
	signStake := false
	signDRep := false

	derivePaymentKey := func(path paymentKeyPath) (bip32.XPrv, error) {
		switch path.role {
		case 0:
			return bursa.GetPaymentKey(acctKey, path.index)
		case 1:
			if path.index >= 0x80000000 {
				return nil, fmt.Errorf(
					"invalid change key index %d",
					path.index,
				)
			}
			roleKey := acctKey.Derive(1)
			defer func() {
				for i := range roleKey {
					roleKey[i] = 0
				}
			}()
			return roleKey.Derive(path.index), nil
		default:
			return nil, fmt.Errorf("unsupported payment key role %d", path.role)
		}
	}

	// For required signers: iterate all owned signing keys to find matches. This
	// includes receive/change payment keys plus non-payment wallet witnesses such
	// as stake and DRep keys.
	if len(reqSet) > 0 {
		for _, path := range pathOf {
			payKey, err := derivePaymentKey(path)
			if err != nil {
				continue
			}
			vkeyHash := lcommon.Blake2b224Hash(
				bip32.XPrv(payKey).Public().PublicKey(),
			)
			if reqSet[vkeyHash] {
				signPaths[path] = true
				delete(reqSet, vkeyHash)
			}
			for j := range payKey {
				payKey[j] = 0
			}
		}
		stakeKey, err := bursa.GetStakeKey(acctKey, 0)
		if err != nil {
			return nil, fmt.Errorf("stake key: %w", err)
		}
		stakeVkeyHash := lcommon.Blake2b224Hash(
			bip32.XPrv(stakeKey).Public().PublicKey(),
		)
		if reqSet[stakeVkeyHash] {
			signStake = true
			delete(reqSet, stakeVkeyHash)
		}
		for j := range stakeKey {
			stakeKey[j] = 0
		}

		drepKey, err := bursa.GetDRepKey(acctKey, 0)
		if err != nil {
			return nil, fmt.Errorf("drep key: %w", err)
		}
		drepVkeyHash := lcommon.Blake2b224Hash(
			bip32.XPrv(drepKey).Public().PublicKey(),
		)
		if reqSet[drepVkeyHash] {
			signDRep = true
			delete(reqSet, drepVkeyHash)
		}
		for j := range drepKey {
			drepKey[j] = 0
		}
	}

	if len(reqSet) > 0 && !partialSign {
		return nil, fmt.Errorf(
			"%w: wallet cannot provide %d required key witness(es)",
			ErrInvalidRequest,
			len(reqSet),
		)
	}
	if len(signPaths) == 0 && !signStake && !signDRep && !partialSign {
		return nil, fmt.Errorf(
			"%w: no wallet key matches any required signer or input address in this transaction",
			ErrInvalidRequest,
		)
	}

	// Build vkey witnesses for all matched addresses using each address's own
	// derivation index.
	var witnesses []lcommon.VkeyWitness
	appendWitness := func(key bip32.XPrv) {
		witnesses = append(witnesses, lcommon.VkeyWitness{
			Vkey:      bip32.XPrv(key).Public().PublicKey(),
			Signature: bip32.XPrv(key).Sign(txBodyHash.Bytes()),
		})
	}
	for path := range signPaths {
		payKey, err := derivePaymentKey(path)
		if err != nil {
			return nil, fmt.Errorf(
				"payment key role %d idx %d: %w",
				path.role,
				path.index,
				err,
			)
		}
		func() {
			defer func() {
				for j := range payKey {
					payKey[j] = 0
				}
			}()
			appendWitness(payKey)
		}()
	}
	if signStake {
		stakeKey, err := bursa.GetStakeKey(acctKey, 0)
		if err != nil {
			return nil, fmt.Errorf("stake key: %w", err)
		}
		func() {
			defer func() {
				for j := range stakeKey {
					stakeKey[j] = 0
				}
			}()
			appendWitness(stakeKey)
		}()
	}
	if signDRep {
		drepKey, err := bursa.GetDRepKey(acctKey, 0)
		if err != nil {
			return nil, fmt.Errorf("drep key: %w", err)
		}
		func() {
			defer func() {
				for j := range drepKey {
					drepKey[j] = 0
				}
			}()
			appendWitness(drepKey)
		}()
	}

	return witnesses, nil
}

// HardwareSignRequest is the structured signing request the SPA passes to a
// hardware device. It contains decoded tx fields (NOT raw CBOR) so the device
// can display them to the user and sign without parsing CBOR.
//
// Scope: payment transactions plus the signer data staking / governance /
// multisig transactions need. Beyond inputs/outputs/fee/ttl/change it also
// carries the wallet's own derivation paths for the keys that must witness the
// transaction's certificates, reward withdrawals, and governance votes, one
// entry per change output, and any extra (e.g. CIP-1854 multisig) signer paths.
// These fields are device-agnostic: a device that only signs payments ignores
// them. Features a device genuinely cannot express (native-asset outputs,
// scripts, minting, proposals, …) still set Unsupported, and the caller MUST
// check it before signing.
type HardwareSignRequest struct {
	// Network: "mainnet", "preprod", "preview", "musashi", or "dijkstra".
	Network string `json:"network"`
	// NetworkID: 1 for mainnet, 0 for testnet.
	NetworkID int `json:"network_id"`
	// ProtocolMagic: 764824073 for mainnet, 1 for preprod, 2 for preview, 164 for
	// musashi, 6 for dijkstra.
	ProtocolMagic uint32 `json:"protocol_magic"`
	// Inputs: one entry per tx input the wallet owns.
	Inputs []HWInput `json:"inputs"`
	// Outputs: all tx outputs.
	Outputs []HWOutput `json:"outputs"`
	// ChangeOutputs identifies, by their index in Outputs, the outputs that pay
	// back to this wallet, with the derivation path of the change address, so a
	// device can verify the change is genuinely ours. Empty for a tx with no
	// wallet-owned outputs.
	ChangeOutputs []HWChangeOutput `json:"change_outputs,omitempty"`
	// CertificateSigners are the wallet's own derivation paths for the keys that
	// must witness the transaction's certificates (stake registration/
	// delegation, DRep vote-delegation, DRep registration, and — for a self-owned
	// pool — the pool owner). One entry per (certificate, owned key) pair; empty
	// for a tx with no certificates the wallet signs.
	CertificateSigners []HWCertSigner `json:"certificate_signers,omitempty"`
	// WithdrawalSigners are the wallet's stake-key paths that must witness reward
	// withdrawals, one entry per reward account the wallet owns.
	WithdrawalSigners []HWWithdrawalSigner `json:"withdrawal_signers,omitempty"`
	// VoteSigners are the wallet's own paths for the keys that must witness the
	// transaction's governance votes (a Conway DRep vote is an ordinary tx; the
	// DRep key is expressed here as a signer path).
	VoteSigners []HWVoteSigner `json:"vote_signers,omitempty"`
	// ExtraSigners are wallet-owned keys the transaction requires as explicit
	// signers (body key 14) that are not already covered by an input — notably
	// the participating key of a CIP-1854 native-multisig spend. Script-locked
	// inputs carry no path (their HWInput.Path is empty). The XFP is filled in by
	// the client from its per-wallet fingerprint store before the request reaches
	// the device.
	ExtraSigners []HWExtraSigner `json:"extra_signers,omitempty"`
	// Fee: lovelace as decimal string.
	Fee string `json:"fee"`
	// TTL: slot number as decimal string, empty if absent.
	TTL string `json:"ttl,omitempty"`
	// RequiredSigners are the key hashes embedded in the transaction body. The
	// Ledger request must include the identical set or it will sign a different
	// body from UnsignedTxCBOR.
	RequiredSigners []string `json:"required_signers"`
	// BodySetTagPolicy is the uniform CBOR set policy used for body keys 0, 13,
	// 14, and 18. Structured hardware signers must use the same policy.
	BodySetTagPolicy string `json:"body_set_tag_policy"`
	// IncludeNetworkID preserves body key 15 when it was present in the pending
	// transaction, so Ledger reconstructs and signs the identical body.
	IncludeNetworkID bool `json:"include_network_id,omitempty"`
	// UnsignedTxCBOR: the raw tx hex, used by SubmitSigned.
	UnsignedTxCBOR string `json:"unsigned_tx_cbor"`
	// Unsupported: non-empty means this tx cannot be signed on hardware yet.
	// The SPA MUST show this message and refuse to sign.
	Unsupported string `json:"unsupported,omitempty"`
}

// HWInput is one transaction input in the hardware sign request.
type HWInput struct {
	TxHashHex   string `json:"tx_hash_hex"`
	OutputIndex uint32 `json:"output_index"`
	// Path is the CIP-1852 derivation path ("1852'/1815'/0'/0/3") for the
	// payment key that must sign this input, or "" if the input is not ours.
	Path string `json:"path,omitempty"`
	// Lovelace is the input UTxO's ADA value (decimal string), resolved from the
	// coin-selection inputs at build time. A Cardano input references only
	// (txid, index), so an air-gapped signer (Keystone QR) needs this to display
	// the inputs and compute the fee on-device. Empty when the value is unknown.
	Lovelace string `json:"lovelace,omitempty"`
	// AddressBech32 is the input UTxO's address, for on-device display.
	AddressBech32 string `json:"address_bech32,omitempty"`
	// Assets are the input UTxO's native assets (informational; the Keystone UTxO
	// registry carries lovelace + address only, so these are display metadata for
	// devices that can use them). Empty for ADA-only inputs.
	Assets []HWAsset `json:"assets,omitempty"`
}

// HWOutput is one transaction output in the hardware sign request.
type HWOutput struct {
	// AddressHex is the hex-encoded address bytes. It is used by the SPA for
	// third-party outputs; device-owned outputs are reconstructed from paths.
	AddressHex string `json:"address_hex"`
	// AddressBech32 for display.
	AddressBech32 string `json:"address_bech32"`
	// Lovelace as decimal string.
	Lovelace string `json:"lovelace"`
	// PaymentPath and StakePath identify an output owned by this wallet. They
	// are both set for our base addresses and omitted for third-party outputs.
	PaymentPath string `json:"payment_path,omitempty"`
	StakePath   string `json:"stake_path,omitempty"`
	// Assets: native assets (NOT SUPPORTED yet — guard triggers if non-empty).
	Assets []HWAsset `json:"assets,omitempty"`
}

// HWAsset is a native asset within an output.
type HWAsset struct {
	PolicyIDHex  string `json:"policy_id_hex"`
	AssetNameHex string `json:"asset_name_hex"`
	Amount       string `json:"amount"` // decimal string
}

// HWChangeOutput points at a wallet-owned output (by its index in Outputs) and
// gives the derivation path of its change address so a device can confirm the
// change returns to this wallet without re-deriving every output.
type HWChangeOutput struct {
	// Index is the position of the output in the Outputs slice.
	Index int `json:"index"`
	// Path is the CIP-1852 payment-key path of the change address.
	Path string `json:"path"`
	// StakePath is the CIP-1852 stake-key path of the change address (base
	// addresses only).
	StakePath string `json:"stake_path,omitempty"`
}

// HWCertSigner is one wallet-owned key that must witness a certificate.
type HWCertSigner struct {
	// CertKind is the certificate's snake_case kind (e.g. "stake_delegation",
	// "registration_drep", "pool_registration").
	CertKind string `json:"cert_kind"`
	// Role is the CIP-1852 role of the required key: "stake" or "drep".
	Role string `json:"role"`
	// Path is the CIP-1852 derivation path of the key.
	Path string `json:"path"`
	// KeyHashHex is the hex-encoded key hash the certificate references.
	KeyHashHex string `json:"key_hash_hex"`
}

// HWWithdrawalSigner is the wallet's stake key that must witness a reward
// withdrawal.
type HWWithdrawalSigner struct {
	// RewardAddressBech32 is the reward (stake) address the withdrawal drains.
	RewardAddressBech32 string `json:"reward_address_bech32,omitempty"`
	// Role is always "stake".
	Role string `json:"role"`
	// Path is the CIP-1852 stake-key path.
	Path string `json:"path"`
	// KeyHashHex is the hex-encoded stake key hash.
	KeyHashHex string `json:"key_hash_hex"`
}

// HWVoteSigner is the wallet's key that must witness a governance vote.
type HWVoteSigner struct {
	// Voter is the voter role: "drep" (the only self-signable voter kind for a
	// wallet — committee and pool voters are not derived here).
	Voter string `json:"voter"`
	// Role is the CIP-1852 role of the required key ("drep").
	Role string `json:"role"`
	// Path is the CIP-1852 derivation path of the key.
	Path string `json:"path"`
	// KeyHashHex is the hex-encoded voter key hash.
	KeyHashHex string `json:"key_hash_hex"`
}

// HWExtraSigner is a wallet-owned key required as an explicit signer (body key
// 14) but not already covered by an input — e.g. a CIP-1854 native-multisig
// participant. XFP is the 4-byte master-key fingerprint (hex); it is left empty
// here and filled in client-side from the per-wallet fingerprint store.
type HWExtraSigner struct {
	XFP        string `json:"xfp,omitempty"`
	Role       string `json:"role"`
	Path       string `json:"path"`
	KeyHashHex string `json:"key_hash_hex"`
}

// HardwareSignRequest returns the structured signing request the SPA passes to
// the Ledger device. It decodes the pending transaction into discrete fields so
// the device can display and sign them without parsing raw CBOR.
//
// Unlike Confirm it does NOT consume the pending entry — it is subject to the
// same TTL. When an unsupported feature is detected the struct is still returned
// with Unsupported set (and UnsignedTxCBOR populated) so the SPA can show the
// user what was attempted.
func (s *Service) HardwareSignRequest(
	pendingID string,
) (HardwareSignRequest, error) {
	// Held for the whole function (like ExportUnsigned) so every structured
	// field and UnsignedTxCBOR are read from the same consistent snapshot of
	// the pending entry - not released partway through and re-read after a
	// concurrent Confirm/sweep could touch it.
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[pendingID]
	if !ok {
		return HardwareSignRequest{}, fmt.Errorf(
			"%w: %q",
			ErrUnknownPending,
			pendingID,
		)
	}
	if expired := s.now().Sub(p.created) > pendingTTL; expired {
		return HardwareSignRequest{}, fmt.Errorf(
			"%w: %q",
			ErrExpiredPending,
			pendingID,
		)
	}

	tx := p.tx.GetTx()
	if tx == nil {
		return HardwareSignRequest{}, errors.New("pending tx is nil")
	}

	cborBytes, err := p.tx.GetTxCbor()
	if err != nil {
		return HardwareSignRequest{}, fmt.Errorf("encode unsigned tx: %w", err)
	}
	unsignedTxCBOR := hex.EncodeToString(cborBytes)

	// Determine network parameters.
	acct := p.account
	if acct == nil {
		return HardwareSignRequest{}, ErrNoWallet
	}
	networkName := acct.Network
	networkID, protocolMagic, err := networkParams(networkName)
	if err != nil {
		return HardwareSignRequest{}, err
	}

	result := HardwareSignRequest{
		Network:          networkName,
		NetworkID:        networkID,
		ProtocolMagic:    protocolMagic,
		RequiredSigners:  keyHashesHex(tx.Body.RequiredSigners()),
		BodySetTagPolicy: "untagged",
		UnsignedTxCBOR:   unsignedTxCBOR,
		IncludeNetworkID: tx.Body.TxNetworkId != nil,
	}
	if tx.Body.TxNetworkId != nil && int(*tx.Body.TxNetworkId) != networkID {
		result.Unsupported = "transaction network id does not match the active wallet"
		return result, nil
	}

	// Guard unsupported features — still populate UnsignedTxCBOR so the SPA can
	// show the user what was attempted. Certificates, reward withdrawals, and
	// governance votes are NOT guarded: the wallet's signer paths for them are
	// resolved below (resolveSignerData) so staking / governance / multisig txs
	// can be signed on hardware. Features a device cannot express are still
	// rejected.
	// Note: TxWithdrawals is a map[*Address]uint64; len works on nil maps (returns 0).
	var unsupportedBodyFeature string
	// No protocol-update case: Conway moved protocol parameter changes out of the
	// transaction body and into governance proposal procedures, which the
	// proposal-procedures case below rejects. A body carrying the old field 6
	// now fails to decode upstream, so a guard here could never fire.
	switch {
	case tx.Body.TxAuxDataHash != nil:
		unsupportedBodyFeature = "auxiliary data"
	case tx.Body.TxValidityIntervalStart != 0:
		unsupportedBodyFeature = "validity interval start"
	case tx.Body.TxMint != nil:
		unsupportedBodyFeature = "minting"
	case tx.Body.TxScriptDataHash != nil:
		unsupportedBodyFeature = "script data"
	case len(tx.Body.TxCollateral.Items()) > 0:
		unsupportedBodyFeature = "collateral inputs"
	case tx.Body.TxCollateralReturn != nil:
		unsupportedBodyFeature = "collateral return"
	case tx.Body.TxTotalCollateral != 0:
		unsupportedBodyFeature = "total collateral"
	case len(tx.Body.TxReferenceInputs.Items()) > 0:
		unsupportedBodyFeature = "reference inputs"
	case len(tx.Body.TxProposalProcedures) > 0:
		unsupportedBodyFeature = "proposal procedures"
	case tx.Body.TxCurrentTreasuryValue != 0:
		unsupportedBodyFeature = "current treasury value"
	case tx.Body.TxDonation != 0:
		unsupportedBodyFeature = "treasury donation"
	}
	if unsupportedBodyFeature != "" {
		result.Unsupported = unsupportedBodyFeature + " is not supported on hardware yet"
		return result, nil
	}

	// Guard: native assets in outputs are not supported yet. Check before
	// building inputs so no signing paths are leaked.
	for _, out := range tx.Body.TxOutputs {
		if out.OutputAmount.Assets != nil {
			result.Unsupported = "outputs with native assets are not supported on hardware yet"
			return result, nil
		}
		if out.DatumOption != nil || out.TxOutScriptRef != nil {
			result.Unsupported = "outputs with datum or script references are not supported on hardware yet"
			return result, nil
		}
	}

	// Build address → derivation path lookups for input signing and owned
	// outputs. Although Build currently sends change to receive address 0, keep
	// both roles here so future change-address selection remains correctly
	// represented to the device.
	accountNum := acct.AccountIndex
	idxOf := make(map[string]int, len(acct.ReceiveAddresses))
	pathOf := make(
		map[string]string,
		len(acct.ReceiveAddresses)+len(acct.ChangeAddresses),
	)
	for i, addr := range acct.ReceiveAddresses {
		idxOf[addr] = i
		pathOf[addr] = fmt.Sprintf("1852'/%d'/%d'/0/%d", 1815, accountNum, i)
	}
	for i, addr := range acct.ChangeAddresses {
		pathOf[addr] = fmt.Sprintf("1852'/%d'/%d'/1/%d", 1815, accountNum, i)
	}
	stakePath := fmt.Sprintf("1852'/%d'/%d'/2/0", 1815, accountNum)

	// Build inputs with paths.
	// Every owned input gets its correct derivation path; the Ledger tolerates
	// repeated paths. Dedup of witnessPathsNumeric happens on the SPA side.
	inputs := make([]HWInput, 0, len(tx.Body.TxInputs.Items()))
	for _, inp := range tx.Body.TxInputs.Items() {
		ref := hex.EncodeToString(
			inp.TxId.Bytes(),
		) + "#" + strconv.Itoa(
			int(inp.OutputIndex),
		)
		hwInp := HWInput{
			TxHashHex:   hex.EncodeToString(inp.TxId.Bytes()),
			OutputIndex: inp.OutputIndex,
		}
		addrStr, found := p.utxoAddr[ref]
		if found {
			hwInp.AddressBech32 = addrStr
			if idx, owned := idxOf[addrStr]; owned {
				hwInp.Path = fmt.Sprintf(
					"1852'/%d'/%d'/0/%d",
					1815,
					accountNum,
					idx,
				)
			}
		}
		// Per-input amount + assets, resolved from coin-selection at build time.
		// The air-gapped device shows these and derives the fee from them.
		if val, ok := p.utxoValue[ref]; ok {
			hwInp.Lovelace = strconv.FormatUint(val.lovelace, 10)
			hwInp.Assets = val.assets
		}
		inputs = append(inputs, hwInp)
	}
	result.Inputs = inputs

	// Build outputs. Every wallet-owned output is also recorded in ChangeOutputs
	// (by its index) so a device can verify the change returns to this wallet.
	outputs := make([]HWOutput, 0, len(tx.Body.TxOutputs))
	var changeOutputs []HWChangeOutput
	for i, out := range tx.Body.TxOutputs {
		addr := out.OutputAddress
		addrBytes, bytesErr := addr.Bytes()
		if bytesErr != nil {
			return HardwareSignRequest{}, fmt.Errorf(
				"output address bytes: %w",
				bytesErr,
			)
		}
		hwOut := HWOutput{
			AddressHex:    hex.EncodeToString(addrBytes),
			AddressBech32: addr.String(),
			Lovelace:      strconv.FormatUint(out.OutputAmount.Amount, 10),
		}
		if paymentPath, owned := pathOf[addr.String()]; owned {
			hwOut.PaymentPath = paymentPath
			hwOut.StakePath = stakePath
			changeOutputs = append(changeOutputs, HWChangeOutput{
				Index:     i,
				Path:      paymentPath,
				StakePath: stakePath,
			})
		}
		outputs = append(outputs, hwOut)
	}
	result.Outputs = outputs
	result.ChangeOutputs = changeOutputs

	// Resolve the wallet's own signer paths for certificates, reward
	// withdrawals, governance votes, and any extra required signers (e.g. a
	// CIP-1854 multisig participant). A device that only signs payments ignores
	// these; staking / governance / multisig flows use them to derive the exact
	// keys that must witness the transaction.
	resolveSignerData(tx, acct, &result)

	// Fee and TTL.
	result.Fee = strconv.FormatUint(tx.Body.TxFee, 10)
	if tx.Body.Ttl > 0 {
		result.TTL = strconv.FormatUint(tx.Body.Ttl, 10)
	}

	return result, nil
}

// Reasons set on HardwareSignRequest.Unsupported when a required certificate,
// withdrawal, or vote witness has no resolvable wallet path. They are per-
// category (not per-credential) so the value is deterministic regardless of Go
// map iteration order.
const (
	unsupportedCertReason       = "certificate requires a key this wallet cannot derive"
	unsupportedWithdrawalReason = "reward withdrawal requires a key this wallet cannot derive"
	unsupportedVoteReason       = "governance vote requires a key this wallet cannot derive"
)

// resolveSignerData populates the request's certificate, withdrawal, vote, and
// extra-signer paths by matching the credentials in the transaction body
// against the wallet's own key hashes. It is derived entirely from the real tx
// being signed and the account's derived keys — nothing is fabricated.
//
// A REQUIRED witness the wallet cannot derive (a script-hash or foreign-key
// certificate/withdrawal credential, or a non-DRep-key voter) sets
// result.Unsupported and returns: the device could never produce that witness,
// so the request must not be presented as signable with the missing signer
// silently absent. An explicit body-key-14 required signer this wallet does not
// own is different — in a native-multisig spend that is a co-signer's key,
// legitimately signed on their own device — so it is skipped, not flagged.
func resolveSignerData(
	tx *conway.ConwayTransaction,
	acct *wallet.Account,
	result *HardwareSignRequest,
) {
	accountNum := acct.AccountIndex
	stakePath := fmt.Sprintf("1852'/%d'/%d'/2/0", 1815, accountNum)
	drepPath := fmt.Sprintf("1852'/%d'/%d'/3/0", 1815, accountNum)

	// The wallet's own key hashes, keyed by hex, mapped to their role + path.
	// Payment key hashes cover every derived receive/change address, so an extra
	// required signer that is one of the wallet's payment keys is resolvable too.
	// Population order (receive → change → stake → DRep) is intentional: the four
	// roles derive to distinct key hashes so they do not collide, and the later
	// stake/DRep writes deliberately take precedence over any earlier entry if a
	// hash ever coincided — a cert/withdrawal/vote must resolve to its stake or
	// DRep role, never be masked by a payment entry.
	type roleKey struct{ role, path string }
	owned := make(map[string]roleKey)
	for i, addrStr := range acct.ReceiveAddresses {
		if addr, err := lcommon.NewAddress(addrStr); err == nil {
			owned[hex.EncodeToString(addr.PaymentKeyHash().Bytes())] = roleKey{
				role: "payment",
				path: fmt.Sprintf("1852'/%d'/%d'/0/%d", 1815, accountNum, i),
			}
		}
	}
	for i, addrStr := range acct.ChangeAddresses {
		if addr, err := lcommon.NewAddress(addrStr); err == nil {
			owned[hex.EncodeToString(addr.PaymentKeyHash().Bytes())] = roleKey{
				role: "payment",
				path: fmt.Sprintf("1852'/%d'/%d'/1/%d", 1815, accountNum, i),
			}
		}
	}
	var stakeKeyHashHex string
	if len(acct.ReceiveAddresses) > 0 {
		if addr, err := lcommon.NewAddress(acct.ReceiveAddresses[0]); err == nil {
			stakeKeyHashHex = hex.EncodeToString(addr.StakeKeyHash().Bytes())
			owned[stakeKeyHashHex] = roleKey{role: "stake", path: stakePath}
		}
	}
	drepKeyHashHex := strings.ToLower(acct.DRepKeyHash)
	if drepKeyHashHex != "" {
		owned[drepKeyHashHex] = roleKey{role: "drep", path: drepPath}
	}

	hexHash := func(kh lcommon.Blake2b224) string { return hex.EncodeToString(kh.Bytes()) }

	// Certificates: every certificate whose signing credential is a stake- or
	// DRep-key credential MUST be witnessed by that key. If the credential is a
	// script hash, or a key hash this wallet does not own (a co-signer's key),
	// the device can never produce the witness — flag the whole request
	// Unsupported rather than returning a signer slice that silently omits it,
	// which the SPA would present as signable. Certificate types keyed on a
	// non-CIP-1852 key (pool cold key, committee, genesis, MIR) fall through to
	// owned-key-hash resolution below (e.g. a self-owned pool owner witness) and
	// are not flagged here.
	for _, cert := range tx.Body.Certificates() {
		kind := certLabel(cert)
		if cred, isKeyCert := certSigningCredential(cert); isKeyCert {
			if cred.CredType != lcommon.CredentialTypeAddrKeyHash {
				result.Unsupported = unsupportedCertReason
				return
			}
			khHex := hex.EncodeToString(cred.Credential[:])
			rk, owns := owned[khHex]
			if !owns || (rk.role != "stake" && rk.role != "drep") {
				result.Unsupported = unsupportedCertReason
				return
			}
			result.CertificateSigners = append(
				result.CertificateSigners,
				HWCertSigner{
					CertKind:   kind,
					Role:       rk.role,
					Path:       rk.path,
					KeyHashHex: khHex,
				},
			)
			continue
		}
		// Non-key-credential certificate (e.g. pool registration): surface each
		// wallet-owned addr-key-hash credential it references (self-owned pool
		// owner / reward account). Foreign key hashes here belong to co-owners or
		// the pool operator's cold key and are simply not this wallet's to sign.
		for _, khHex := range certRequiredKeyHashes(cert) {
			rk, ok := owned[khHex]
			if !ok || rk.role == "payment" {
				continue
			}
			result.CertificateSigners = append(
				result.CertificateSigners,
				HWCertSigner{
					CertKind:   kind,
					Role:       rk.role,
					Path:       rk.path,
					KeyHashHex: khHex,
				},
			)
		}
	}

	// Reward withdrawals: every withdrawal MUST be witnessed by its reward
	// account's stake key. A script-hash reward account or a foreign stake key is
	// not wallet-derivable — flag Unsupported rather than dropping it silently.
	// TxWithdrawals is a Go map (randomized iteration); collect then sort by
	// KeyHashHex so WithdrawalSigners is deterministic.
	var withdrawalSigners []HWWithdrawalSigner
	for addr := range tx.Body.TxWithdrawals {
		if addr == nil {
			continue
		}
		payload, ok := addr.StakingPayload().(lcommon.AddressPayloadKeyHash)
		if !ok {
			result.Unsupported = unsupportedWithdrawalReason
			return
		}
		khHex := hexHash(payload.Hash)
		rk, owns := owned[khHex]
		if !owns || rk.role != "stake" {
			result.Unsupported = unsupportedWithdrawalReason
			return
		}
		withdrawalSigners = append(withdrawalSigners, HWWithdrawalSigner{
			RewardAddressBech32: addr.String(),
			Role:                rk.role,
			Path:                rk.path,
			KeyHashHex:          khHex,
		})
	}
	sort.Slice(withdrawalSigners, func(i, j int) bool {
		return withdrawalSigners[i].KeyHashHex < withdrawalSigners[j].KeyHashHex
	})
	result.WithdrawalSigners = withdrawalSigners

	// Governance votes: every voting procedure MUST be witnessed by its voter.
	// Only a DRep key-hash voter that is this wallet's DRep key is wallet-
	// derivable (CIP-1852 role 3); constitutional-committee-hot voters, stake-
	// pool voters, and DRep script hashes are witnessed by keys/scripts this
	// wallet cannot derive — flag Unsupported instead of returning no signer.
	// VotingProcedures is a Go map (randomized iteration); collect then sort by
	// KeyHashHex so VoteSigners is deterministic.
	var voteSigners []HWVoteSigner
	for voter := range tx.Body.VotingProcedures() {
		if voter == nil {
			continue
		}
		if voter.Type != lcommon.VoterTypeDRepKeyHash {
			result.Unsupported = unsupportedVoteReason
			return
		}
		khHex := hex.EncodeToString(voter.Hash[:])
		rk, owns := owned[khHex]
		if !owns || rk.role != "drep" {
			result.Unsupported = unsupportedVoteReason
			return
		}
		voteSigners = append(voteSigners, HWVoteSigner{
			Voter:      "drep",
			Role:       rk.role,
			Path:       rk.path,
			KeyHashHex: khHex,
		})
	}
	sort.Slice(voteSigners, func(i, j int) bool {
		return voteSigners[i].KeyHashHex < voteSigners[j].KeyHashHex
	})
	result.VoteSigners = voteSigners

	// Extra signers: explicit required signers (body key 14) that this wallet
	// owns but that are not already covered by an input path — notably the
	// participating key of a CIP-1854 native-multisig spend, where the input is
	// script-locked (and so carries no path of its own). A payment key that is
	// already an input signer is not repeated here.
	//
	// Dedup is by derivation path. That is correct for the single-account request
	// this builds (one account's keys derive to distinct paths); a future multi-
	// account request that could surface two accounts' keys with the same relative
	// path would need key-hash dedup instead — out of scope here.
	coveredPath := make(map[string]bool, len(result.Inputs))
	for _, inp := range result.Inputs {
		if inp.Path != "" {
			coveredPath[inp.Path] = true
		}
	}
	for _, kh := range tx.Body.RequiredSigners() {
		khHex := hexHash(kh)
		rk, owns := owned[khHex]
		if !owns || coveredPath[rk.path] {
			continue
		}
		result.ExtraSigners = append(result.ExtraSigners, HWExtraSigner{
			Role:       rk.role,
			Path:       rk.path,
			KeyHashHex: khHex,
		})
	}
}

// certSigningCredential returns the single stake- or DRep-key credential that a
// certificate must be witnessed by, for the certificate types a CIP-1852 wallet
// signs directly. The bool is false for certificate types whose required
// witness is not one such credential — pool registration/retirement (operator
// cold key + owner key hashes), committee auth/resign, genesis-key delegation,
// and MIR — which resolveSignerData resolves through their owned addr-key-hash
// credentials (e.g. a self-owned pool owner) instead.
func certSigningCredential(
	cert lcommon.Certificate,
) (lcommon.Credential, bool) {
	switch c := cert.(type) {
	case *lcommon.StakeRegistrationCertificate:
		return c.StakeCredential, true
	case *lcommon.StakeDeregistrationCertificate:
		return c.StakeCredential, true
	case *lcommon.StakeDelegationCertificate:
		if c.StakeCredential == nil {
			return lcommon.Credential{}, false
		}
		return *c.StakeCredential, true
	case *lcommon.RegistrationCertificate:
		return c.StakeCredential, true
	case *lcommon.DeregistrationCertificate:
		return c.StakeCredential, true
	case *lcommon.VoteDelegationCertificate:
		return c.StakeCredential, true
	case *lcommon.StakeVoteDelegationCertificate:
		return c.StakeCredential, true
	case *lcommon.StakeRegistrationDelegationCertificate:
		return c.StakeCredential, true
	case *lcommon.VoteRegistrationDelegationCertificate:
		return c.StakeCredential, true
	case *lcommon.StakeVoteRegistrationDelegationCertificate:
		return c.StakeCredential, true
	case *lcommon.RegistrationDrepCertificate:
		return c.DrepCredential, true
	case *lcommon.DeregistrationDrepCertificate:
		return c.DrepCredential, true
	case *lcommon.UpdateDrepCertificate:
		return c.DrepCredential, true
	default:
		return lcommon.Credential{}, false
	}
}

// certRequiredKeyHashes returns the hex-encoded addr-key-hash credentials a
// certificate needs witnessed. Script-hash credentials are omitted (a device
// derives only key paths). It mirrors the credential extraction in
// neededKeyHashes and adds the pool-owner / reward-account key hashes of a pool
// registration so a self-owned pool's owner witness resolves.
func certRequiredKeyHashes(cert lcommon.Certificate) []string {
	var out []string
	add := func(cred *lcommon.Credential) {
		if cred != nil && cred.CredType == lcommon.CredentialTypeAddrKeyHash {
			out = append(out, hex.EncodeToString(cred.Credential[:]))
		}
	}
	switch c := cert.(type) {
	case *lcommon.StakeRegistrationCertificate:
		add(&c.StakeCredential)
	case *lcommon.StakeDeregistrationCertificate:
		add(&c.StakeCredential)
	case *lcommon.StakeDelegationCertificate:
		add(c.StakeCredential)
	case *lcommon.RegistrationCertificate:
		add(&c.StakeCredential)
	case *lcommon.DeregistrationCertificate:
		add(&c.StakeCredential)
	case *lcommon.VoteDelegationCertificate:
		add(&c.StakeCredential)
	case *lcommon.StakeVoteDelegationCertificate:
		add(&c.StakeCredential)
	case *lcommon.StakeRegistrationDelegationCertificate:
		add(&c.StakeCredential)
	case *lcommon.VoteRegistrationDelegationCertificate:
		add(&c.StakeCredential)
	case *lcommon.StakeVoteRegistrationDelegationCertificate:
		add(&c.StakeCredential)
	case *lcommon.RegistrationDrepCertificate:
		add(&c.DrepCredential)
	case *lcommon.DeregistrationDrepCertificate:
		add(&c.DrepCredential)
	case *lcommon.UpdateDrepCertificate:
		add(&c.DrepCredential)
	case *lcommon.PoolRegistrationCertificate:
		for _, owner := range c.PoolOwners {
			out = append(out, hex.EncodeToString(owner.Bytes()))
		}
		out = append(out, hex.EncodeToString(c.RewardAccount.Bytes()))
	case *lcommon.PoolRetirementCertificate:
		// The pool cold key is not a CIP-1852 wallet key, so nothing to resolve.
	}
	return out
}

// randID generates a 16-byte random hex string for pending IDs.
func randID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
