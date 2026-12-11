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

// Package boot wires the Bursa full-node wallet stack — the supervised embedded
// Dingo node, the loopback Blockfrost-backed wallet/spend services, the
// persisted app settings, and the HTTP control surface that serves the API plus
// the embedded SPA. It is the single source of truth for "how the wallet boots"
// so every front end (the desktop binary in cmd/bursa-wallet and the gomobile
// binding in ui/mobile) brings up an identical stack on a loopback listener.
package boot

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Salvionied/apollo/v2/backend/utxorpc"
	"github.com/blinklabs-io/bursa/ui/internal/activity"
	"github.com/blinklabs-io/bursa/ui/internal/api"
	"github.com/blinklabs-io/bursa/ui/internal/cardanonet"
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
	"github.com/blinklabs-io/bursa/ui/internal/settings"
	"github.com/blinklabs-io/bursa/ui/internal/spend"
	"github.com/blinklabs-io/bursa/ui/internal/submissionctx"
	"github.com/blinklabs-io/bursa/ui/internal/supervisor"
	"github.com/blinklabs-io/bursa/ui/internal/survey"
	"github.com/blinklabs-io/bursa/ui/internal/vault"
	"github.com/blinklabs-io/bursa/ui/internal/wallet"
	"github.com/blinklabs-io/bursa/ui/internal/webui"
)

// vaultKeystore adapts the encrypted vault to the spend service's Keystore
// interface. The vault owns seed encryption and the active-wallet selection, so
// Unlock decrypts the ACTIVE wallet's seed under the supplied spending password;
// Create is unsupported (wallets are added via the vault) and Exists is true
// whenever a wallet is active.
// scriptVault adapts the vault to the narrow surface the multi-signature
// migration needs. The dependency runs this way round on purpose: the vault
// must not learn what a multi-signature policy is, so it stores the policy
// opaquely and this bridges the two types.
type scriptVault struct{ v *vault.Vault }

func (s scriptVault) AddScriptWallet(
	id, name, network string,
	w multisig.ScriptWallet,
	vaultPassword string,
) error {
	_, err := s.v.AddScriptWallet(id, name, network, vault.ScriptMeta{
		Policy:        w.Policy,
		ScriptCBOR:    w.ScriptCBOR,
		ScriptAddress: w.ScriptAddress,
	}, vaultPassword)
	return err
}

func (s scriptVault) ScriptWallets() ([]multisig.ScriptWalletRecord, error) {
	metas, err := s.v.Wallets()
	if err != nil {
		return nil, err
	}
	wallets := make([]multisig.ScriptWalletRecord, 0, len(metas))
	for _, m := range metas {
		if !m.IsScript() {
			continue
		}
		wallets = append(wallets, multisig.ScriptWalletRecord{
			ID:            m.ID,
			Name:          m.Name,
			Network:       m.Network,
			Policy:        m.Script.Policy,
			ScriptCBOR:    m.Script.ScriptCBOR,
			ScriptAddress: m.Script.ScriptAddress,
		})
	}
	return wallets, nil
}

// scriptAccounts reads saved multi-signature accounts back out of the vault for
// the multisig service, which spends from them but no longer stores them. The
// wallet ID is the account ID, so links and requests survive the move.
type scriptAccounts struct{ v *vault.Vault }

func (s scriptAccounts) List() ([]multisig.Account, error) {
	metas, err := s.v.Wallets()
	if err != nil {
		return nil, err
	}
	out := make([]multisig.Account, 0, len(metas))
	for _, m := range metas {
		if !m.IsScript() {
			continue
		}
		acct, err := scriptAccountFromMeta(m)
		if err != nil {
			return nil, err
		}
		out = append(out, acct)
	}
	return out, nil
}

func (s scriptAccounts) Get(id string) (multisig.Account, error) {
	metas, err := s.v.Wallets()
	if err != nil {
		return multisig.Account{}, err
	}
	for _, m := range metas {
		if m.ID == id && m.IsScript() {
			return scriptAccountFromMeta(m)
		}
	}
	return multisig.Account{}, multisig.ErrUnknownAccount
}

func scriptAccountFromMeta(m vault.WalletMeta) (multisig.Account, error) {
	var policy multisig.Policy
	if err := json.Unmarshal(m.Script.Policy, &policy); err != nil {
		return multisig.Account{}, fmt.Errorf(
			"wallet %q: decode multi-signature policy: %w",
			m.Name,
			err,
		)
	}
	return multisig.Account{
		ID:            m.ID,
		Label:         m.Name,
		Network:       m.Network,
		Policy:        policy,
		ScriptCBOR:    m.Script.ScriptCBOR,
		ScriptAddress: m.Script.ScriptAddress,
	}, nil
}

type vaultKeystore struct{ v *vault.Vault }

func (k vaultKeystore) Exists() bool { return k.v.ActiveID() != "" }

func (k vaultKeystore) Create(string, string) error {
	return errors.New("wallets are added through the vault, not the keystore")
}

func (k vaultKeystore) Unlock(password string) ([]byte, error) {
	return k.v.UnlockSeed(password)
}

func (k vaultKeystore) UnlockFor(walletID, password string) ([]byte, error) {
	return k.v.UnlockSeedFor(walletID, password)
}

// Loopback node ports. These are fixed loopback ports the embedded node binds
// for its UTxO-RPC and Blockfrost endpoints; the wallet/spend services and the
// supervisor's tip poller reach the node over these. Only the control surface
// (the HTTP API + SPA) uses an OS-assigned port (see Config.Addr).
const (
	utxorpcPort    uint = 5555
	blockfrostPort uint = 5556
)

// Config controls a wallet boot. The zero value is not usable: Network and
// DataDir are required.
type Config struct {
	// Network is the Cardano network the embedded node runs on
	// ("preview" | "preprod" | "mainnet").
	Network string
	// DataDir is the per-network data directory (db, node socket, settings,
	// keystore). It is created (0700) if missing.
	DataDir string
	// NodeDataDir is the node database directory. It defaults to <DataDir>/db.
	// Setting it keeps the chain database out of the wallet tree so the two can
	// carry different backup and protection policies. A database left at the
	// default location by an earlier run is moved here when this directory does
	// not exist yet.
	NodeDataDir string
	// ContactsPersistenceDisabled keeps the address book in memory and refuses
	// mutations. Mobile platforms set it when they cannot guarantee that the
	// wallet data directory is excluded from device backups.
	ContactsPersistenceDisabled bool
	// Addr is the control-surface listen address. Use "127.0.0.1:8090" for the
	// fixed desktop port or "127.0.0.1:0" to let the OS assign a free loopback
	// port (mobile); the bound port is reported by App.Addr after Start.
	Addr string
	// Logger receives node + control-surface logs. Defaults to a stderr text
	// logger when nil.
	Logger *slog.Logger
	// MithrilEnabled bootstraps a fresh node DB from a Mithril snapshot before
	// serving (faster first sync). The zero value is false (genesis sync).
	MithrilEnabled bool
	// LeanDefault seeds the first-run default for the lean-node (history-expiry)
	// profile. It only takes effect when no value has been persisted yet; once a
	// user toggles the Settings screen, the persisted value is the source of
	// truth and this seed is ignored. Mobile builds pass true.
	LeanDefault bool
	// ConnectorEnabled opts into the local CIP-30/CIP-95 dApp connector.
	// It is disabled by default so the extension-facing routes are absent unless
	// the caller explicitly enables them.
	ConnectorEnabled bool
	// RemoteSubmission configures a separate TLS listener that accepts only
	// fully signed transaction CBOR. The listener remains disabled until the
	// user enables it in Settings.
	RemoteSubmission RemoteSubmissionConfig
	// LogFilePath is the file the Logger also writes to. When set, the
	// diagnostics screen exposes it and the /diagnostics/logs endpoint can
	// export it. Empty (the default, e.g. mobile / stderr-only) disables log
	// export; the caller owns the file's lifecycle.
	LogFilePath string
}

// RemoteSubmissionConfig describes the explicitly configured network and TLS
// boundary for remote transaction submission. All fields are required when
// any field except RequireHybridTLS is set; RequireHybridTLS alone is refused
// as an incomplete configuration.
type RemoteSubmissionConfig struct {
	Addr        string
	PublicURL   string
	TLSCertFile string
	TLSKeyFile  string
	// RequireHybridTLS makes the listener offer only the X25519MLKEM768 key
	// exchange, so a client without it is refused instead of negotiating a
	// classical exchange.
	RequireHybridTLS bool
}

// App is a booted wallet stack: a running supervised node and an HTTP control
// surface listening on a loopback port. It is returned by Boot and torn down by
// Stop. It is the shared runtime both the desktop binary and the mobile binding
// drive.
type App struct {
	srv          *http.Server
	remoteSrv    *http.Server
	handler      interface{ CheckAutoLock() }
	listener     net.Listener
	sup          *supervisor.Supervisor
	nft          *nft.Service
	logger       *slog.Logger
	sessionToken string

	// ctx is the parent context supplied to Boot; it is forwarded to
	// supervisor.Reconnect so the re-dial is cancelled if the app is torn down.
	ctx context.Context
	// stop cancels the node/supervisor context; srvErr surfaces a control-surface
	// ListenAndServe failure to the caller (and to awaitUI on the desktop).
	stop   context.CancelFunc
	srvErr chan error
	// stopped guards against concurrent Stop calls. 0 = running, 1 = stopped.
	// Accessed via atomic load/store so Stop is safe under concurrent lifecycle
	// calls (e.g. mobile deinit racing with an OS background-termination signal).
	stopped atomic.Int32
}

// TLS 1.3 is a precondition for Go's X25519MLKEM768 hybrid key exchange, which
// CurvePreferences left unset enables by default. It does not guarantee it: a
// TLS 1.3 client without ML-KEM support still negotiates a classical exchange.
// requireHybrid offers only the hybrid group, which refuses such a client.
func remoteSubmissionTLSConfig(
	certificate tls.Certificate,
	requireHybrid bool,
) *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
	}
	if requireHybrid {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return cfg
}

// Boot brings up the full wallet stack described by cfg and starts serving on a
// loopback listener. It returns once the node goroutine is launched and the
// control surface is accepting connections (readiness — the node finishing sync
// — is reported separately via the /status API). The caller owns the returned
// App and must call Stop to tear it down.
//
// Boot is the single wiring path shared by cmd/bursa-wallet (desktop) and
// ui/mobile (the gomobile binding) so both front ends boot an identical stack.
//
// ctx cancellation: every step Boot takes to get here is local, bounded work
// (config validation, small file reads, in-process construction) — nothing
// waits on the network or on node readiness, so Boot itself cannot hang. It is
// still not ctx-aware by default (none of those steps consult ctx), so Boot
// checks ctx.Err() at its two natural checkpoints — before doing any work, and
// again right after the node/control surface are launched — and tears down
// anything it already started rather than handing back a live App the caller
// has already given up on (see ui/mobile's cleanupLateStart, which relies on
// this to make its unconditional wait for Boot's result safe).
func Boot(ctx context.Context, cfg Config) (*App, error) {
	startedAt := time.Now()
	if cfg.Network == "" {
		return nil, errors.New("boot: network is required")
	}
	if cfg.DataDir == "" {
		return nil, errors.New("boot: data dir is required")
	}
	// A start superseded before Boot did any work (a rapid-fire supersede or a
	// timeout that already fired) must not spend effort on — or spin up — a
	// node the caller has already abandoned.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	remoteConfigured := cfg.RemoteSubmission != (RemoteSubmissionConfig{})
	if remoteConfigured &&
		(cfg.RemoteSubmission.Addr == "" || cfg.RemoteSubmission.PublicURL == "" ||
			cfg.RemoteSubmission.TLSCertFile == "" || cfg.RemoteSubmission.TLSKeyFile == "") {
		return nil, errors.New(
			"remote submission requires address, public URL, TLS certificate, and TLS key",
		)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	sessionToken, err := api.NewSessionToken()
	if err != nil {
		return nil, err
	}

	netID, err := cardanonet.AddressNetworkID(cfg.Network)
	if err != nil {
		return nil, fmt.Errorf(
			"invalid network %q: must be one of %s",
			cfg.Network, cardanonet.SupportedNetworks(),
		)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir %q: %w", cfg.DataDir, err)
	}

	// The lean-node (history-expiry) profile is a persisted, user-facing setting
	// (the source of truth). LeanDefault only seeds the first-run default; once a
	// value is persisted it is honored and the seed is ignored.
	settingsStore, err := settings.Load(
		filepath.Join(cfg.DataDir, "settings.json"),
	)
	if err != nil {
		return nil, fmt.Errorf("load settings: %w", err)
	}
	if err := settingsStore.SeedDefault(cfg.LeanDefault); err != nil {
		return nil, fmt.Errorf("seed lean-node default: %w", err)
	}

	// The address book is local-only, per-instance storage. It is non-essential:
	// a corrupt contacts file should not brick startup, so boot with an empty
	// in-memory book and leave the bad file untouched for manual recovery.
	contactsStore := contacts.NewPersistenceDisabled()
	if !cfg.ContactsPersistenceDisabled {
		var contactsWarn error
		contactsStore, contactsWarn = contacts.LoadOrEmpty(
			filepath.Join(cfg.DataDir, "contacts.json"),
		)
		if contactsWarn != nil {
			logger.Warn(
				"address book could not be loaded; continuing with an empty one",
				"error",
				contactsWarn,
			)
		}
	}

	nodeDataDir, err := prepareNodeDataDir(cfg.DataDir, cfg.NodeDataDir, logger)
	if err != nil {
		return nil, err
	}
	sup := supervisor.New(supervisor.Config{
		Network:        cfg.Network,
		DataDir:        nodeDataDir,
		WalletDataDir:  cfg.DataDir,
		SocketPath:     filepath.Join(cfg.DataDir, "node.socket"),
		UtxorpcPort:    utxorpcPort,
		BlockfrostPort: blockfrostPort,
		Logger:         logger,
		MithrilEnabled: cfg.MithrilEnabled,
		// Read the persisted setting fresh at each node Start, so a toggle in the
		// Settings screen takes effect on the next node restart.
		HistoryExpiry: settingsStore.HistoryExpiry,
	})

	// The wallet queries the node's own loopback Blockfrost endpoint. The same
	// client also verifies pasted pool/DRep IDs and reads protocol params for the
	// staking flow.
	chainClient := chain.NewClient(
		blockfrostPort,
		chain.WithDingoDataDir(nodeDataDir),
	)
	walletSvc := wallet.NewService(chainClient)

	// Node-local wallet-activity detector: diffs the active wallet's confirmed
	// incoming transactions and stake-reward epochs on each SPA poll to surface
	// desktop/browser notifications. It reads only walletSvc's node-local views,
	// so it makes no external calls.
	activitySvc := activity.New(walletSvc)

	// The vault is the encrypted multi-wallet store: a single file under the data
	// dir holding the wallet index (encrypted under the vault password) and each
	// wallet's seed (encrypted under its own spending password). It replaces the
	// old single plaintext/keystore model — no plaintext seeds at rest. The legacy
	// keystore is accepted only for explicit migration into the vault.
	vlt := vault.New(filepath.Join(cfg.DataDir, "vault.json"))
	legacyKeyStore := keystore.New(filepath.Join(cfg.DataDir, "keystore.json"))

	// Spending builds/signs/submits through the node's loopback UTxO-RPC
	// endpoint; the active wallet's seed is decrypted from the vault on demand.
	utxorpcURL := fmt.Sprintf("http://127.0.0.1:%d", utxorpcPort)
	chainCtx := newBoundedUTxORPCChainContext(
		utxorpc.NewUtxoRpcChainContext(utxorpcURL, netID, nil),
		utxorpcURL,
		chainCallTimeout,
	)
	spendSvc := spend.NewService(chainCtx, vaultKeystore{v: vlt}, nil)
	spendSvc.SetChainQuerier(chainClient)

	// Stake Pool Operations derives cold/VRF/KES credentials and builds/submits
	// pool certificates on the active wallet, sharing the spend chain context for
	// submission. Genesis and tip data come from the node's loopback surfaces.
	poolGenesis := chain.NewClient(blockfrostPort)
	poolSvc := poolops.NewService(
		chainCtx, vaultKeystore{v: vlt},
		genesisAdapter{c: poolGenesis},
		tipAdapter{sup: sup},
	)
	poolSvc.SetPoolRegistry(poolRegistryAdapter{c: poolGenesis})

	// DEX swap quotes read pool UTxOs from the node's loopback Blockfrost
	// endpoint and compute prices/quotes locally. The service returns a clean
	// ErrNotMainnet on non-mainnet networks.
	dexSvc := dex.NewService(chainClient, cfg.Network)

	// Native multi-sig accounts are persisted under the data dir; signing uses
	// the active wallet's CIP-1854 key, decrypted from the vault on demand.
	multisigStorePath := filepath.Join(cfg.DataDir, "multisig.json")
	multisigSvc := multisig.NewService(
		chainCtx,
		vaultKeystore{v: vlt},
		scriptAccounts{v: vlt},
	)

	// Multi-signature accounts predate the vault and were kept in a plain file
	// beside it. Move them in on unlock, so they are behind the vault password
	// and appear as wallets. The migration verifies the vault holds them before
	// removing the file; a failure leaves it alone and is retried next unlock,
	// which is why this reports a count and logs its own trouble rather than
	// propagating an error that would block entry to the wallet.
	migrateScripts := func(vaultPassword string) int {
		n, err := multisig.MigrateStoreToVault(
			multisigStorePath,
			scriptVault{v: vlt},
			vaultPassword,
		)
		if err != nil {
			logger.Warn(
				"multi-signature accounts not migrated into the vault; the store is intact and this will retry",
				"error",
				err,
			)
		} else if n > 0 {
			logger.Info("migrated multi-signature accounts into the vault", "count", n)
		}
		return n
	}

	var connectorSvc *connector.Service
	if cfg.ConnectorEnabled || remoteConfigured {
		connectorBackend := connector.NewWalletBackendWithReadiness(
			walletSvc,
			spendSvc,
			nil,
			cfg.Network,
			chainClient,
			func() connector.ReadinessSnapshot {
				status := sup.Status()
				return connector.ReadinessSnapshot{
					Ready:      status.State == supervisor.StateReady,
					Generation: status.ReadinessGeneration,
				}
			},
		)
		connectorSvc = connector.NewService(cfg.DataDir, connectorBackend, nil)
	}
	var remoteSubmitSvc *remotesubmit.Service
	if remoteConfigured {
		remoteSubmitSvc, err = remotesubmit.New(
			filepath.Join(cfg.DataDir, "remote-submission.json"),
			cfg.RemoteSubmission.PublicURL,
			spendSvc,
			connectorSvc,
		)
		if err != nil {
			return nil, fmt.Errorf("configure remote submission: %w", err)
		}
	}

	// NFT discovery reads native-asset units from the active wallet and metadata
	// from the embedded node. The IPFS client remains off until explicit consent.
	nftUnits := func(ctx context.Context) ([]string, error) {
		bal, err := walletSvc.Balance(ctx)
		if err != nil {
			if errors.Is(err, wallet.ErrNoWallet) {
				return nil, nft.ErrNoWallet
			}
			return nil, err
		}
		units := make([]string, 0, len(bal.Assets))
		for _, asset := range bal.Assets {
			units = append(units, asset.Unit)
		}
		return units, nil
	}
	var nftSvc *nft.Service
	if nft.MediaAvailable() {
		var nftErr error
		nftSvc, nftErr = nft.NewService(ctx, nft.Config{
			Chain: chainClient, Units: nftUnits, DataDir: cfg.DataDir, Logger: logger,
		})
		if nftErr != nil {
			logger.Warn(
				"nft: service unavailable, NFT media disabled",
				"err",
				nftErr,
			)
		}
	}

	// CIP-179 surveys are read from the embedded node's label-17 history; the
	// wallet's spend service builds responses, new surveys and cancellations.
	surveySvc := survey.NewService(chainClient, cfg.Network)
	surveySvc.SetBuilder(spendSvc)

	// CIP-204 holder answers are checked against the embedded node's ledger
	// history and built into a metadata transaction by the wallet's spend service.
	answerSvc := cip204.NewService(spendSvc, cip204.FromNode(chainClient))

	// Bind the control-surface listener BEFORE starting the node so an
	// OS-assigned port (127.0.0.1:0) is known to the caller the moment Boot
	// returns — the mobile WebView needs the concrete port to load the SPA.
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		if nftSvc != nil {
			_ = nftSvc.Close()
		}
		return nil, fmt.Errorf("bind control surface %q: %w", cfg.Addr, err)
	}
	var remoteListener net.Listener
	if remoteConfigured {
		certificate, certErr := tls.LoadX509KeyPair(
			cfg.RemoteSubmission.TLSCertFile,
			cfg.RemoteSubmission.TLSKeyFile,
		)
		if certErr != nil {
			_ = listener.Close()
			if nftSvc != nil {
				_ = nftSvc.Close()
			}
			return nil, fmt.Errorf(
				"load remote submission TLS identity: %w",
				certErr,
			)
		}
		plainListener, listenErr := net.Listen("tcp", cfg.RemoteSubmission.Addr)
		if listenErr != nil {
			_ = listener.Close()
			if nftSvc != nil {
				_ = nftSvc.Close()
			}
			return nil, fmt.Errorf(
				"bind remote submission %q: %w",
				cfg.RemoteSubmission.Addr,
				listenErr,
			)
		}
		remoteListener = tls.NewListener(
			plainListener,
			remoteSubmissionTLSConfig(
				certificate,
				cfg.RemoteSubmission.RequireHybridTLS,
			),
		)
	}

	runCtx, cancel := context.WithCancel(ctx)
	if err := sup.Start(runCtx); err != nil {
		cancel()
		_ = listener.Close()
		if remoteListener != nil {
			_ = remoteListener.Close()
		}
		if nftSvc != nil {
			_ = nftSvc.Close()
		}
		return nil, fmt.Errorf("start node: %w", err)
	}
	// sup.Start only launches the node/poll-loop goroutines; it does not wait
	// on readiness, so it returns promptly and this check runs shortly after
	// the node was launched. Re-checking ctx here catches a cancellation that
	// landed anywhere in the synchronous setup above and tears the
	// just-started node down (sup.Stop blocks until it has fully exited)
	// instead of proceeding to build the control surface and return a live App
	// nobody asked for anymore.
	if err := ctx.Err(); err != nil {
		sup.Stop()
		cancel()
		_ = listener.Close()
		if remoteListener != nil {
			_ = remoteListener.Close()
		}
		if nftSvc != nil {
			_ = nftSvc.Close()
		}
		return nil, err
	}

	// Node-local diagnostics: versions/network/sync/peers/ports/uptime + log
	// export. Everything it reports is node-local, so it needs no consent gate.
	diagSvc := diagnostics.New(sup, diagnostics.Config{
		Network:        cfg.Network,
		ControlAddr:    func() string { return listener.Addr().String() },
		BlockfrostPort: blockfrostPort,
		UtxorpcPort:    utxorpcPort,
		NodeSocket:     filepath.Join(cfg.DataDir, "node.socket"),
		LogPath:        cfg.LogFilePath,
		StartedAt:      startedAt,
		Chain:          diagChain{c: chainClient},
	})

	handlerOpts := []api.HandlerOption{
		api.WithLegacyKeystore(legacyKeyStore),
		api.WithDiagnostics(diagSvc),
		api.WithScriptMigration(migrateScripts),
		api.WithActivity(activitySvc),
		api.WithSurveys(surveySvc),
		api.WithGovernanceAnswers(answerSvc),
		api.WithExternalHandleResolver(handle.NewAPIResolver()),
	}
	if cfg.ConnectorEnabled {
		handlerOpts = append(handlerOpts, api.WithConnector(connectorSvc))
	}
	if remoteSubmitSvc != nil {
		handlerOpts = append(
			handlerOpts,
			api.WithRemoteSubmission(remoteSubmitSvc, connectorSvc),
		)
	}
	if nftSvc != nil {
		handlerOpts = append(handlerOpts, api.WithNFTs(nftSvc))
	}
	handler := api.NewHandler(
		sessionToken,
		sup, vlt, walletSvc, spendSvc,
		&settingsController{store: settingsStore, sup: sup, ctx: runCtx},
		contactsStore,
		chainClient,
		poolSvc,
		dexSvc,
		multisigSvc,
		cfg.Network, webui.Handler(), handlerOpts...,
	)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	srvErr := make(chan error, 1)
	go func() {
		logger.Info(
			"control surface listening",
			"addr",
			listener.Addr().String(),
		)
		if err := srv.Serve(listener); err != nil &&
			!errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
	}()
	var remoteSrv *http.Server
	if remoteSubmitSvc != nil {
		remoteSrv = &http.Server{
			Handler:           remoteSubmitSvc,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      130 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			logger.Info(
				"remote submission listener ready",
				"addr",
				remoteListener.Addr().String(),
			)
			if err := remoteSrv.Serve(remoteListener); err != nil &&
				!errors.Is(err, http.ErrServerClosed) {
				srvErr <- err
			}
		}()
	}

	return &App{
		srv:          srv,
		remoteSrv:    remoteSrv,
		handler:      handler,
		listener:     listener,
		sup:          sup,
		nft:          nftSvc,
		logger:       logger,
		sessionToken: sessionToken,
		ctx:          ctx,
		stop:         cancel,
		srvErr:       srvErr,
	}, nil
}

// Addr returns the control surface's bound listen address (host:port). With a
// "127.0.0.1:0" config this is the concrete OS-assigned loopback port.
func (a *App) Addr() string { return a.listener.Addr().String() }

// URL returns the authenticated launch URL for a WebView or browser. The
// capability stays in the fragment, which is not included in HTTP requests.
func (a *App) URL() string { return "http://" + a.Addr() + "/#session=" + a.sessionToken }

// Port returns the control surface's bound TCP port.
func (a *App) Port() int {
	if tcp, ok := a.listener.Addr().(*net.TCPAddr); ok {
		return tcp.Port
	}
	return 0
}

// Err returns the channel that surfaces a fatal control-surface error (a failed
// Serve). It is buffered (size 1); a clean Stop never sends on it.
func (a *App) Err() <-chan error { return a.srvErr }

// Stop tears the stack down: it shuts the control surface down gracefully
// (draining in-flight requests up to a timeout), then cancels the node context
// so the embedded node and supervisor wind down. It is safe to call
// concurrently; only the first caller performs the shutdown.
func (a *App) Stop() error {
	if !a.stopped.CompareAndSwap(0, 1) {
		return nil
	}
	a.logger.Info("shutting down")
	// A detached submission can run for up to submissionctx.Timeout after its
	// request is gone; draining must outlast it, or Shutdown gives up on a
	// broadcast that is still bounded and about to finish.
	shutdownCtx, cancel := context.WithTimeout(
		context.Background(),
		submissionctx.Timeout+5*time.Second,
	)
	defer cancel()
	var err error
	if a.remoteSrv != nil {
		err = a.remoteSrv.Shutdown(shutdownCtx)
	}
	err = errors.Join(err, a.srv.Shutdown(shutdownCtx))
	// Cancel the node context AFTER the control surface drains so in-flight API
	// calls don't see the node yanked out from under them mid-request.
	a.stop()
	a.sup.Stop()
	if a.nft != nil {
		_ = a.nft.Close()
	}
	return err
}

// OnNetworkChanged re-dials the embedded node's peers after a host network
// change (e.g. WiFi↔cellular, loss→regain). It delegates to
// supervisor.Reconnect which performs a Stop-then-relaunch cycle on the node,
// re-establishing all peer connections while preserving the synced DataDir.
//
// It is a safe no-op when called before Boot or after Stop.
func (a *App) OnNetworkChanged() error {
	return a.reconnect()
}

// OnResume re-dials the embedded node's peers after the app returns from the
// background. Peers go stale during suspension (the OS may have torn down TCP
// connections), so a Reconnect cycle re-establishes them without data loss (the
// synced DataDir is preserved; Mithril bootstrap is skipped).
//
// It is a safe no-op when called before Boot or after Stop.
func (a *App) OnResume() error {
	if a.stopped.Load() != 0 {
		return nil
	}
	if a.handler != nil {
		a.handler.CheckAutoLock()
	}
	return a.reconnect()
}

func (a *App) reconnect() error {
	if a.stopped.Load() != 0 {
		return nil
	}
	if a.sup == nil {
		return nil
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return a.sup.Reconnect(ctx)
}

// settingsController adapts the persisted settings store + the supervisor to the
// api.SettingsController surface. The store is the source of truth for the
// lean-node profile; the supervisor reports what the running node was actually
// built with, so a change can be flagged as needing a node restart.
type settingsController struct {
	store *settings.Store
	sup   *supervisor.Supervisor
	ctx   context.Context
}

func (c *settingsController) HistoryExpiry() bool { return c.store.HistoryExpiry() }

func (c *settingsController) SetHistoryExpiry(enabled bool) error {
	return c.store.SetHistoryExpiry(enabled)
}

// HistoryExpiryRestartRequired reports whether the persisted value differs from
// what the running node was launched with. History expiry is a node-construction
// option, so it only takes effect on the next node start: if no node has been
// launched yet (ran=false), there is nothing to restart, so it is not required.
func (c *settingsController) HistoryExpiryRestartRequired() bool {
	applied, ran := c.sup.AppliedHistoryExpiry()
	if !ran {
		return false
	}
	return applied != c.store.HistoryExpiry()
}

// AutoLockMinutes and SetAutoLockMinutes pass straight through to the
// persisted settings store. The control surface applies changes immediately to
// its server-owned idle deadline, with no node-construction dependency.
func (c *settingsController) AutoLockMinutes() int { return c.store.AutoLockMinutes() }

func (c *settingsController) SetAutoLockMinutes(minutes int) error {
	return c.store.SetAutoLockMinutes(minutes)
}

// Notifications and SetNotifications pass straight through to the persisted
// settings store: like auto-lock, the wallet-activity notification preference
// is a pure client-side/UI setting with no node-construction dependency.
func (c *settingsController) Notifications() bool { return c.store.Notifications() }

func (c *settingsController) SetNotifications(enabled bool) error {
	return c.store.SetNotifications(enabled)
}

func (c *settingsController) ExternalHandleLookup() bool {
	return c.store.ExternalHandleLookup()
}

func (c *settingsController) SetExternalHandleLookup(enabled bool) error {
	return c.store.SetExternalHandleLookup(enabled)
}

func (c *settingsController) RecoverNode() error {
	return c.sup.Recover(c.ctx)
}

// diagChain adapts the loopback Blockfrost chain client to the diagnostics
// ChainQuery surface (current epoch + tip block height). Both are best-effort:
// diagnostics omits the field when the lookup fails (e.g. the node is not yet
// serving queries), so these never fabricate a value.
type diagChain struct{ c *chain.Client }

func (d diagChain) LatestEpoch(ctx context.Context) (uint64, error) {
	info, err := d.c.LatestEpoch(ctx)
	if err != nil {
		return 0, err
	}
	return info.Epoch, nil
}

func (d diagChain) LatestBlockHeight(ctx context.Context) (uint64, error) {
	tip, err := d.c.LatestBlock(ctx)
	if err != nil {
		return 0, err
	}
	return tip.Height, nil
}

// genesisAdapter adapts the loopback Blockfrost chain client to the genesis
// subset the SPO toolkit's KES-period math needs.
type genesisAdapter struct{ c *chain.Client }

func (g genesisAdapter) Genesis(ctx context.Context) (poolops.Genesis, error) {
	gen, err := g.c.Genesis(ctx)
	if err != nil {
		return poolops.Genesis{}, err
	}
	return poolops.Genesis{
		SlotsPerKESPeriod: gen.SlotsPerKESPeriod,
		MaxKESEvolutions:  gen.MaxKESEvolutions,
		EpochLength:       gen.EpochLength,
	}, nil
}

// poolRegistryAdapter tells the SPO toolkit whether the node already knows a
// pool, so registration submits lock the pool deposit only for a new pool. It
// reads the node directly rather than the cached pool list, which can miss a
// pool registered within the cache lifetime and so add a deposit to an update.
type poolRegistryAdapter struct{ c *chain.Client }

func (p poolRegistryAdapter) PoolRegistered(
	ctx context.Context,
	poolID string,
) (bool, error) {
	_, err := p.c.PoolUncached(ctx, poolID)
	if errors.Is(err, chain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// tipAdapter exposes the supervisor's current tip slot to the SPO toolkit.
// TipSlot returns an error when the node has not yet caught up to the chain
// tip so that KES-period calculations do not silently use a stale slot.
type tipAdapter struct{ sup *supervisor.Supervisor }

func (t tipAdapter) TipSlot() (uint64, error) {
	st := t.sup.Status()
	if st.State != supervisor.StateReady {
		return 0, fmt.Errorf(
			"node is not synced (state: %s); wait for it to reach 'ready' before issuing opcerts",
			st.State,
		)
	}
	return st.Tip, nil
}

// prepareNodeDataDir resolves the node database directory and creates it.
// When a separate directory is requested for the first time, a database an
// earlier run left at <dataDir>/db is renamed into it so a synced chain is not
// abandoned. A rename failure (for example across volumes) leaves the old copy
// in place and starts the node from an empty directory, which resyncs. Either
// location failing to stat is an error instead: creating the node directory
// would end the one-time move, so the decision is left to a later start.
func prepareNodeDataDir(
	dataDir, nodeDir string,
	logger *slog.Logger,
) (string, error) {
	legacy := filepath.Join(dataDir, "db")
	if nodeDir == "" || nodeDir == legacy {
		return legacy, nil
	}
	_, err := os.Stat(nodeDir)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		_, legacyErr := os.Stat(legacy)
		switch {
		case legacyErr == nil:
			if err := os.MkdirAll(filepath.Dir(nodeDir), 0o700); err != nil {
				return "", fmt.Errorf(
					"create node data dir parent %q: %w",
					nodeDir,
					err,
				)
			}
			if err := os.Rename(legacy, nodeDir); err != nil {
				logger.Warn(
					"could not move the node database to its own directory; it will resync",
					"from",
					legacy,
					"to",
					nodeDir,
					"error",
					err,
				)
			}
		case !errors.Is(legacyErr, os.ErrNotExist):
			return "", fmt.Errorf(
				"inspect legacy node database %q: %w",
				legacy,
				legacyErr,
			)
		}
	default:
		return "", fmt.Errorf("inspect node data dir %q: %w", nodeDir, err)
	}
	if err := os.MkdirAll(nodeDir, 0o700); err != nil {
		return "", fmt.Errorf("create node data dir %q: %w", nodeDir, err)
	}
	return nodeDir, nil
}
