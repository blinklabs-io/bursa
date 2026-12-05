export type NodeState = "stopped" | "starting" | "bootstrapping" | "syncing" | "ready" | "error";

export interface BootstrapProgress {
  phase: string;
  percent: number;
  // Snapshot-download phase.
  bytes_downloaded?: number;
  total_bytes?: number;
  bytes_per_second?: number;
  // Block-replay phases (copy / gap-fill / backfill): how far through the chain.
  current_slot?: number;
  tip_slot?: number;
  count?: number;
  total?: number;
  description?: string;
  // done marks the phase's end. The node signals the end with a report that
  // carries no measurements, so this is the only way to tell a phase that
  // finished from one that has just started at 0%.
  done?: boolean;
}

export interface Status {
  state: NodeState;
  tip: number;
  latestBlockTime?: string;
  caughtUp: boolean;
  bootstrap?: BootstrapProgress;
  // bootstrap_phases holds the latest progress of each piece of work the
  // bootstrap has reported, in first-seen order. The node runs work in parallel
  // at two levels — two downloads at once during the download phase, then the
  // ledger import alongside the chain copy — and reports all of it through one
  // field, so `bootstrap` alone alternates between unrelated percentages over
  // unrelated totals. Render from this instead. Entries within one phase are
  // separate downloads, told apart by their size.
  bootstrap_phases?: BootstrapProgress[];
  error?: string;
  // The network the embedded node runs on ("preview" | "preprod" | "mainnet").
  // The node runs exactly one network; wallet flows derive it from here.
  network: string;
}

export interface Account {
  network: string;
  stake_address: string;
  receive_addresses: string[];
}

// wallet reads: quantity is a STRING
export interface AssetBalance {
  unit: string;
  quantity: string;
}

export interface Balance {
  lovelace: string;
  assets: AssetBalance[];
}

export interface AddressView {
  receive: string[];
  used: string[];
  usage_known?: boolean;
  next_unused: string;
}

export type TxDirection = "received" | "sent" | "self" | "";

// AssetDelta is a signed per-native-asset quantity change (decimal STRING;
// negative means the wallet's holdings of that asset decreased).
export interface AssetDelta {
  unit: string;
  quantity: string;
}

// Tx is one entry of the transaction history, enriched with its direction,
// net ADA/asset deltas, fee, and confirmation count relative to the active
// wallet's own addresses. direction/net_lovelace/fee are empty and
// asset_deltas is null when the node no longer has a record of the
// transaction (e.g. pruned under lean-node history-expiry) — the backend's Go
// nil slice serializes to JSON `null`, not `[]` —
// block_height/block_time/confirmations still hold.
export interface Tx {
  tx_hash: string;
  tx_index: number;
  block_height: number;
  block_time: number;
  direction: TxDirection;
  net_lovelace: string; // signed decimal STRING
  asset_deltas: AssetDelta[] | null;
  fee: string;
  confirmations: number;
  pending: boolean;
}

// TxIO is one input or output of a transaction detail view.
export interface TxIO {
  address: string;
  lovelace: string;
  assets: AssetBalance[];
  is_mine: boolean;
}

// TxDetail is the drill-down view of a single transaction: its Tx summary
// plus the full input/output breakdown.
export interface TxDetail extends Tx {
  inputs: TxIO[];
  outputs: TxIO[];
}

export interface DelegationView {
  pool_id: string | null;
  active: boolean;
  rewards_sum: string;
  withdrawable_amount: string;
  provisional: boolean;
  note: string;
}

// One epoch's stake reward (amount is a decimal lovelace STRING; type is
// "member"/"leader" when the node reports it).
export interface RewardEntry {
  epoch: number;
  amount: string;
  pool_id: string;
  type?: string;
}

export interface RewardHistory {
  rewards: RewardEntry[];
  provisional: boolean;
  note: string;
}

// spend: quantity / lovelace are decimal STRINGS (uint64 server-side), matching
// the read side — so values beyond the JS safe-integer range (2^53) survive the
// JSON round-trip without being silently rounded.
export interface SendAsset {
  unit: string;
  quantity: string;
}

export interface SendRequest {
  to: string;
  lovelace: string;
  assets?: SendAsset[];
}

export interface Output {
  address: string;
  lovelace: string;
  assets?: SendAsset[];
}

export interface Preview {
  pending_id: string;
  inputs: string[];
  outputs: Output[];
  fee: string;
  change: string;
}

export interface TxResult {
  tx_hash: string;
}

// POST /wallet/pool/registration/submit: update is true when the pool was
// already registered (no deposit locked).
export interface PoolRegistrationTxResult {
  tx_hash: string;
  update: boolean;
}

// ADA Handle ($name) resolution: GET /wallet/handle/{name} resolves the
// on-chain handle NFT to its current holding (payment) address through the
// node. Handle is the bare name (no leading '$').
export interface HandleInfo {
  handle: string;
  address: string;
  source?: "node" | "external";
}

export interface ExternalHandleLookupSetting {
  enabled: boolean;
  // False when the service cannot answer for the wallet's network.
  available?: boolean;
}

// CIP-8/CIP-30 signData: sign an arbitrary message with a wallet address's key.
export interface SignDataRequest {
  address: string;
  message: string;
  password: string;
}

export interface SignDataResult {
  signature: string; // COSE_Sign1, hex
  key: string; // COSE_Key, hex
}

// Vault: the encrypted, multi-wallet store. A single vault password unlocks the
// instance (read-only across all wallets); spending additionally needs the
// active wallet's own spending password.
export interface VaultStatus {
  exists: boolean;
  locked: boolean;
  wallet_count: number;
  legacy_keystore?: boolean;
}

// App settings: the lean-node (history-expiry) profile. restart_required is true
// when the persisted value differs from what the running node was built with —
// history expiry is a node-construction option, so it only takes effect on the
// next node restart.
export interface HistoryExpirySetting {
  enabled: boolean;
  restart_required: boolean;
}

// App setting: the idle auto-lock timeout, in minutes. 0 means "Off" (never
// auto-lock). Takes effect immediately — no restart_required.
export interface AutoLockSetting {
  minutes: 0 | 1 | 5 | 15 | 30;
}

// CIP-8/CIP-30 verification: the inverse of signData. expected_address is
// optional; when set, a signature whose signer differs is reported invalid.
export interface VerifyDataRequest {
  signature: string; // COSE_Sign1, hex
  key: string; // COSE_Key, hex
  message: string;
  hashed?: boolean;
  expected_address?: string;
}

export interface VerifyDataResult {
  valid: boolean;
  address: string; // the bech32 address carried in the COSE protected header
}

// Air-gap signing. CBOR fields are hex strings carried (file/copy-paste)
// between an online instance (export + submit) and an offline keyed instance
// (sign).
export interface UnsignedTx {
  unsigned_tx_cbor: string;
  required_signers: string[]; // payment key-hashes (hex) that must witness the tx
}

export interface WitnessResult {
  witness_cbor: string;
}

export interface SignTxRequest {
  unsigned_tx_cbor: string;
  password: string;
  required_signers: string[];
}

export interface SubmitSignedRequest {
  unsigned_tx_cbor: string;
  witness_cbor: string;
}

// --- staking & governance ---

// PoolInfo mirrors GET /wallet/pool/{id} and one entry of the GET /wallet/pools
// directory: a node-verified stake pool readout. margin_cost / live_saturation
// are fractions (0.02 = 2%, 1.0 = fully saturated); the lovelace fields are
// decimal strings.
export interface PoolInfo {
  pool_id: string;
  hex: string;
  vrf_key: string;
  active_stake: string;
  live_stake: string;
  declared_pledge: string;
  fixed_cost: string;
  margin_cost: number;
  live_saturation: number;
  metadata?: PoolMetadata | null;
}

export interface PoolMetadata {
  url?: string;
  hash?: string;
  name?: string;
  ticker?: string;
  description?: string;
  homepage?: string;
  verified_by_node: boolean;
}

export type PoolSort = "ticker" | "name" | "pool_id";

// PoolDirectoryResponse mirrors GET /wallet/pools: one page of the node's
// stake-pool directory (from /pools/extended) plus the total number of pools
// matching the search, for the read-only browse/search screen. This is the
// stake-pool directory for delegation — distinct from the DEX AMM pools
// (DexPoolsResponse).
export interface PoolDirectoryResponse {
  pools: PoolInfo[];
  total: number;
  page: number;
  count: number;
}

// GovernanceAction mirrors one entry in GET /wallet/governance-actions: a Conway
// governance action (proposal) the embedded node has recorded, with its
// lifecycle status and Yes/No/Abstain vote tallies. Read from the node's local
// metadata DB — no external service is contacted. action_id is the CIP-129
// bech32 gov_action1… identifier (falling back to txhash#index if it can't be
// encoded).
export interface GovernanceAction {
  action_id: string;
  tx_hash: string;
  action_index: number;
  type: string;
  proposed_epoch: number;
  status: string;
  yes_votes: number;
  no_votes: number;
  abstain_votes: number;
}

// GovernanceActionsResponse mirrors GET /wallet/governance-actions: one page of
// the node's recorded governance actions plus the total matching the search,
// for the read-only browse/search screen.
export interface GovernanceActionsResponse {
  actions: GovernanceAction[];
  total: number;
  page: number;
  count: number;
}

// DRepInfo mirrors GET /wallet/drep/{id}: a node-verified readout of a single
// DRep, used to confirm a pasted id before delegating. amount is the DRep's
// voting power as a decimal lovelace string.
export interface DRepInfo {
  drep_id: string;
  hex: string;
  has_script: boolean;
  amount: string;
  active: boolean;
  retired: boolean;
}

// DRepMetadata is the DRep's resolved CIP-119 anchor document as reported by
// the node. Only its identity is carried: the directory displays the URL (it
// never fetches it) and the hash names the document.
export interface DRepMetadata {
  url: string;
  hash: string;
}

// DRepListItem is one entry of the GET /wallet/dreps directory, which the
// wallet reads from the node's own paginated DRep list. It is NOT DRepInfo:
// there is no single "active" flag here. CIP-1694 status is two independent
// facts — retired (deregistered) and expired (registered, but silent past the
// node's DRep inactivity period) — plus the epoch the DRep last acted in.
//
// hex is the CIP-129 payload: a 1-byte header (0x22 key hash / 0x23 script
// hash) followed by the 28-byte credential, so a bare credential is its
// suffix. The predefined targets ("drep_always_abstain",
// "drep_always_no_confidence") appear with an empty hex and no metadata.
export interface DRepListItem {
  drep_id: string;
  hex: string;
  amount: string;
  has_script: boolean;
  retired: boolean;
  expired: boolean;
  last_active_epoch: number | null;
  metadata: DRepMetadata | null;
}

// DRepDirectoryResponse mirrors GET /wallet/dreps: one page of the node's DRep
// directory (read node-locally from the embedded node's list endpoint) plus the
// total number of DReps matching the search, for the read-only browse/search
// screen.
export interface DRepDirectoryResponse {
  dreps: DRepListItem[];
  total: number;
  page: number;
  count: number;
}

// AssetInfo mirrors GET /wallet/assets/{unit}: a native asset's on-chain
// identity, read from the embedded node (never an external token registry).
// quantity here is the asset's total on-chain supply — NOT this wallet's
// balance of it (see Balance/AssetBalance for that). onchain_metadata has no
// fixed schema (CIP-25/68 define optional, standard-specific keys). The
// current dingo adapter always returns null; callers must read it defensively
// (see ../tokenMeta.ts) and fall back to the raw unit/quantity until adapter
// support lands.
export interface AssetInfo {
  asset: string;
  policy_id: string;
  asset_name: string;
  asset_name_ascii: string;
  fingerprint: string;
  quantity: string;
  onchain_metadata: Record<string, unknown> | null;
  // metadata is the CIP-26 off-chain token-registry entry (curated: name,
  // description, ticker, url, logo, decimals). Null when the registry has
  // nothing for the asset, which is the common case — the node's registry
  // sync is opt-in. Read defensively via ../tokenMeta.ts.
  metadata: Record<string, unknown> | null;
}

export type VoteType = "abstain" | "no_confidence" | "drep" | "register_self";

export interface VoteAnchor {
  url: string;
  hash: string; // hex-encoded 32-byte blake2b-256 digest
}

export type DelegationVote =
  | { type: "abstain"; drep_id?: never; anchor?: never }
  | { type: "no_confidence"; drep_id?: never; anchor?: never }
  | { type: "drep"; drep_id: string; anchor?: never }
  | { type: "register_self"; drep_id?: never; anchor?: VoteAnchor };

export interface DelegationRequest {
  pool_id?: string; // omitted = leave stake delegation unchanged
  vote?: DelegationVote;
  withdraw?: boolean; // sweep withdrawable rewards
}

export type CertKind =
  | "stake_registration"
  | "stake_delegation"
  | "vote_delegation"
  | "drep_registration"
  | "withdrawal";

// Cert is one itemized line in a delegation preview: a summary plus, where
// applicable, the refundable deposit it locks or the amount it moves.
export interface Cert {
  kind: CertKind;
  summary: string;
  deposit_lovelace?: string;
  amount_lovelace?: string;
}

export interface DelegationPreview {
  pending_id: string;
  certs: Cert[];
  fee: string;
  deposit: string; // total refundable deposit, decimal lovelace
  withdrawal?: string; // total withdrawn, decimal lovelace
  total: string; // net cost (fee + deposits − withdrawals), decimal lovelace
}

// --- Stake Pool Operations (SPO) ---

export interface PoolKeyInfo {
  vkey_hex: string;
  vkey_bech32?: string;
  hash_hex: string;
}

export interface PoolCredentials {
  network: string;
  pool_id: string;
  pool_id_hex: string;
  cold: PoolKeyInfo;
  vrf: PoolKeyInfo;
  kes: PoolKeyInfo;
  cold_index: number;
  vrf_index: number;
  kes_index: number;
}

export interface KESPeriodInfo {
  current_period: number;
  tip_slot: number;
  slots_per_kes_period: number;
  max_kes_evolutions: number;
}

export interface OpCert {
  kes_vkey_hex: string;
  issue_number: number;
  kes_period: number;
  cold_signature_hex: string;
  kes_index: number;
}

export interface OpCertPayload {
  payload_hex: string;
  kes_vkey_hex: string;
  issue_number: number;
  kes_period: number;
}

export interface PoolMetadataInput {
  name: string;
  ticker: string;
  homepage: string;
  description: string;
}

export interface PoolMetadataResult {
  json: string;
  hash_hex: string;
}

export interface PoolRelayInput {
  type: "single_host_address" | "single_host_name" | "multi_host_name";
  ipv4?: string;
  ipv6?: string;
  hostname?: string;
  port?: number;
}

// RegistrationParams mirrors the backend poolops.RegistrationParams. cold_vkey_hex
// is only set in the air-gap path (then vrf_key_hash_hex is required too).
export interface PoolRegistrationParams {
  pledge: string;
  cost: string;
  margin_num: number;
  margin_denom: number;
  reward_address?: string;
  owners?: string[];
  relays?: PoolRelayInput[];
  metadata_url?: string;
  metadata_hash?: string;
  cold_vkey_hex?: string;
}

export interface PoolCertResult {
  pool_id: string;
  cbor_hex: string;
}

export interface PoolIDResult {
  pool_id: string;
  pool_id_hex: string;
}

// NFT media. Discovery is node-local (the embedded node's asset metadata);
// images are fetched by an embedded IPFS client only when the user has enabled
// NFT media (off by default).
export interface NFT {
  unit: string; // asset id (policy + hex asset name)
  name: string;
  description?: string;
  image_cid?: string; // IPFS CID of the image, or absent if none/unsupported
  cached: boolean; // whether the image bytes are already on disk
}

export interface NftMediaSetting {
  enabled: boolean;
  available?: boolean;
}

// App setting: whether node-local wallet-activity notifications (incoming funds
// / stake rewards) are enabled. Default off until the user opts in. Takes effect
// immediately client-side.
export interface NotificationsSetting {
  enabled: boolean;
}

// One node-local wallet-activity occurrence, as returned by GET /wallet/activity.
// kind is "received" (a newly confirmed incoming transaction) or "reward" (a new
// per-epoch stake reward). lovelace is the decimal amount received / rewarded.
// id is a stable dedup key ("tx:<hash>" or "reward:<epoch>").
export interface ActivityEvent {
  id: string;
  kind: "received" | "reward";
  lovelace: string;
  tx_hash?: string;
  epoch?: number;
}

export interface ActivityResponse {
  events: ActivityEvent[];
}

// A wallet as listed by the vault: read-only fields plus whether it's active.
// The encrypted seed is never exposed.
export type WalletType = "full" | "read_only" | "multi_signature" | "hardware";

// AccountSummary is one BIP44 account of a wallet: its CIP-1852 index, a display
// label ("Account #N"), the account's stake address and first receive address,
// whether it is the wallet's active account, and (only in the GET
// /wallet/accounts listing, when the node is ready) a node-local balance summary.
export interface AccountSummary {
  index: number;
  label: string;
  stake_address: string;
  first_address: string;
  active: boolean;
  balance?: Balance;
}

export interface WalletView {
  id: string;
  name: string;
  network: string;
  // stake_address / addresses reflect the ACTIVE account (multi-account switch).
  stake_address: string;
  addresses: string[];
  active: boolean;
  type: WalletType;
  // Every derived BIP44 account of this wallet, and which one is active. The
  // server always populates both; they are optional here only so pre-existing
  // WalletView fixtures/mocks remain valid, and the UI reads them defensively.
  accounts?: AccountSummary[];
  active_account_index?: number;
  // Set only on a multi-signature wallet: the policy and script address needed
  // to build a spend, which collects co-signer witnesses rather than signing
  // with a local seed.
  multisig?: MultiSigAccount;
  // Set instead of multisig when the stored policy will not decode. The wallet
  // still lists and receives; it just cannot spend.
  multisig_error?: string;
}

// GET /wallet/accounts response: the active wallet's accounts (with best-effort
// balances) plus the selected index.
export interface AccountsResponse {
  accounts: AccountSummary[];
  active_account_index: number;
}

// Deriving a new BIP44 account: needs the seed (spend password) to derive the
// hardened account, and the vault password to store its read-only material.
export interface AddAccountRequest {
  account_index: number;
  vault_password: string;
  spend_password: string;
}

// Hardware signing request — structured tx fields for the Ledger device.
// The device uses these to display the transaction to the user and sign it
// without parsing raw CBOR.
export interface HWInput {
  tx_hash_hex: string;
  output_index: number;
  path?: string; // CIP-1852 path, e.g. "1852'/1815'/0'/0/0"
  // lovelace + address_bech32 are the resolved value of the input UTxO. A
  // Cardano input references only (tx_hash, output_index), so an air-gapped
  // signer (Keystone QR) needs these to display the inputs and compute the fee
  // on-device. Omitted when the backend could not resolve the input's value.
  lovelace?: string; // decimal string
  address_bech32?: string;
  // Native assets on the input UTxO (informational). The Keystone UTxO registry
  // carries lovelace + address only, so these are display metadata.
  assets?: { policy_id_hex: string; asset_name_hex: string; amount: string }[];
}

export interface HWOutput {
  address_hex: string;
  address_bech32: string;
  lovelace: string;
  payment_path?: string; // present for a wallet-owned base address
  stake_path?: string; // present with payment_path for a wallet-owned base address
  assets?: { policy_id_hex: string; asset_name_hex: string; amount: string }[];
}

// HWChangeOutput identifies a wallet-owned output (by its index in outputs)
// with the derivation path of its change address, so a device can verify the
// change returns to this wallet without re-deriving every output.
export interface HWChangeOutput {
  index: number; // position in the outputs array
  path: string; // CIP-1852 payment-key path of the change address
  stake_path?: string; // CIP-1852 stake-key path (base addresses only)
}

// HWCertSigner is one wallet-owned key that must witness a certificate.
export interface HWCertSigner {
  // cert_kind carries the Go certLabel vocabulary (e.g. "stake_delegation",
  // "registration_drep", "pool_registration"), NOT the exported CertKind union —
  // keep it typed string.
  cert_kind: string;
  role: string; // CIP-1852 role of the key: "stake" | "drep"
  path: string; // CIP-1852 derivation path
  key_hash_hex: string;
}

// HWWithdrawalSigner is the wallet's stake key that must witness a reward
// withdrawal.
export interface HWWithdrawalSigner {
  reward_address_bech32?: string;
  role: string; // "stake"
  path: string;
  key_hash_hex: string;
}

// HWVoteSigner is the wallet's key that must witness a governance vote.
export interface HWVoteSigner {
  voter: string; // "drep"
  role: string; // "drep"
  path: string;
  key_hash_hex: string;
}

// HWExtraSigner is a wallet-owned key required as an explicit signer (body key
// 14) that is not already an input signer — e.g. a CIP-1854 native-multisig
// participant. xfp (4-byte master-key fingerprint, hex) is filled in
// client-side from the per-wallet fingerprint store before reaching the device.
export interface HWExtraSigner {
  xfp?: string;
  role: string;
  path: string;
  key_hash_hex: string;
}

export interface HardwareSignResponse {
  network: string;
  network_id: number;
  include_network_id?: boolean;
  protocol_magic: number;
  inputs: HWInput[];
  outputs: HWOutput[];
  // change_outputs, certificate_signers, withdrawal_signers, vote_signers, and
  // extra_signers carry the wallet's own derivation paths for the keys that
  // staking / governance / multisig transactions must witness. A device that
  // only signs payments ignores them.
  change_outputs?: HWChangeOutput[];
  certificate_signers?: HWCertSigner[];
  withdrawal_signers?: HWWithdrawalSigner[];
  vote_signers?: HWVoteSigner[];
  extra_signers?: HWExtraSigner[];
  fee: string;
  ttl?: string;
  required_signers: string[];
  body_set_tag_policy: "untagged" | "tagged";
  unsigned_tx_cbor: string;
  unsupported?: string; // non-empty = this tx type cannot be signed on hardware yet
}

// CIP-8 hardware message signing: the seedless signing metadata a hardware
// device needs to sign a message for one of the wallet's own receive addresses.
// Returned by GET /wallet/sign-data/hardware-request; the message payload is
// carried to the device separately by the SPA.
export interface HardwareSignDataRequest {
  address_bech32: string;
  address_hex: string;
  signing_path: string; // CIP-1852 payment-key path, e.g. "1852'/1815'/0'/0/0"
  stake_path: string; // CIP-1852 stake-key path, e.g. "1852'/1815'/0'/2/0"
  network_id: number; // 1 = mainnet, 0 = testnets
  protocol_magic: number; // mainnet 764824073, preprod 1, preview 2
}

export interface CreateVaultRequest {
  password: string; // vault password
}

export interface UnlockVaultRequest {
  password: string; // vault password
}

// Adding a wallet: the mnemonic + spending password (to encrypt the seed) plus
// the vault password (to re-seal the index).
export interface AddWalletRequest {
  name: string;
  mnemonic: string;
  network: string;
  vault_password: string;
  spend_password: string;
}

export interface MigrateLegacyKeystoreRequest {
  name: string;
  vault_password: string;
  spend_password: string;
}

// TPM vault binding: machine-binding of the at-rest vault to a TPM 2.0 device.
// This protects the vault key at rest (it does NOT protect the signing key).
// The password protector is always kept as recovery — TPM loss never bricks the vault.
export interface TPMStatus {
  available: boolean;
  reason?: string;
  enabled: boolean;
  pcrBound: boolean;
}

export interface EnableTPMRequest {
  password: string;
  pcrBound?: boolean;
}

export interface DisableTPMRequest {
  password: string;
}

// Address book: local-only saved contacts (a friendly name, a Cardano
// address, and an optional note). Pure on-device storage.
export interface Contact {
  id: string;
  name: string;
  address: string;
  note?: string;
}

// UpsertContactRequest creates a new contact when id is omitted, or updates
// the contact with that id when supplied.
export interface UpsertContactRequest {
  id?: string;
  name: string;
  address: string;
  note?: string;
}

export interface DexPool {
  protocol: string;
  pool_id: string;
  asset_x: string; // unit: "lovelace" or policy+hexname
  asset_y: string;
  reserve_x: string;
  reserve_y: string;
  price_xy: number; // Y per X
  price_yx: number; // X per Y
  effective_fee: number;
  tx_hash: string;
  tx_index: number;
}
export interface DexPoolsResponse {
  pools: DexPool[];
}
export interface DexQuoteRequest {
  asset_in: string;
  asset_out: string;
  amount_in: string; // base-unit (e.g. lovelace) uint64 as a decimal string
}
export interface DexQuote {
  protocol: string;
  pool_id: string;
  asset_in: string;
  asset_out: string;
  amount_in: string;
  amount_out: string;
  price_impact_pct: number;
  effective_fee: number;
  route: string;
}

// --- Native multi-signature -------------------------------------------------

// A signer in a multi-sig policy. key_hash_hex (Blake2b-224 of the CIP-1854
// multi-sig vkey) is what the script needs; vkey_hex is carried for sharing.
export interface MultiSigParticipant {
  label?: string;
  key_hash_hex: string;
  vkey_hex?: string;
}

// The spending rule: a threshold of M participants, optionally inside a slot
// validity interval (time-lock). Slots are numbers; if they ever exceed 2^53
// they would be sent as strings, but Cardano slots stay well within range.
export interface MultiSigPolicy {
  threshold: number;
  participants: MultiSigParticipant[];
  invalid_before?: number;
  invalid_after?: number;
}

// A saved multi-sig account: label + policy, plus the derived script + address.
export interface MultiSigAccount {
  id: string;
  label: string;
  network: string;
  policy: MultiSigPolicy;
  script_cbor: string;
  script_address: string;
}

export interface CreateMultiSigRequest {
  label: string;
  network?: string;
  policy: MultiSigPolicy;
  // A multi-signature account is a vault wallet now, so composing one is a
  // vault write and needs the vault password like any other add-wallet call.
  vault_password: string;
}

// The wallet's own CIP-1854 participant identity, to share with co-signers.
export interface MultiSigMyKey {
  vkey_hex: string;
  key_hash_hex: string;
}

// The unsigned multi-sig spend plus the data needed to collect signatures.
export interface MultiSigUnsignedTx {
  unsigned_tx_cbor: string;
  required_signers: string[]; // candidate participant key-hashes (hex)
  threshold: number; // how many must sign
}

export interface MultiSigBuildRequest {
  to: string;
  lovelace: string;
}

export interface MultiSigBalance {
  lovelace: string;
}

export interface MultiSigSignRequest {
  unsigned_tx_cbor: string;
  password: string;
}

export interface MultiSigSubmitRequest {
  unsigned_tx_cbor: string;
  witnesses: string[];
}

// CIP-30 connector types.
export interface ConnectorState {
  paired: boolean;
  extension_id: string;
  origins: string[];
}

export interface RemoteSubmissionStatus {
  available: boolean;
  enabled: boolean;
  endpoint?: string;
}

export interface ConnectorRequest {
  id: string;
  origin: string;
  method: string;
  params?: unknown;
  effects?: TxSummary;
  created: string; // RFC3339 timestamp
}

export interface PendingPairing {
  extension_id: string;
  code?: string;
}

// Adding a hardware wallet: the account xpub is derived from the device; no
// spending password is needed (the device signs every transaction directly).
export interface AddHardwareWalletRequest {
  name: string;
  account_xpub: string;
  account_index: number;
  network: string;
  vault_password: string;
}

// --- Import transaction (decode / cosign / submit) --------------------------
// Backend: spend.TxSummary, multisig.TxInfo, spend.CosignResult (vkey path) /
// multisig.CosignResult (native-script path). All amounts are decimal STRINGS
// (uint64 server-side), matching the rest of the API.

export interface TxSummarySigner {
  key_hash: string;
  role?: string;
}

export interface TxSummaryOutput {
  address: string;
  lovelace: string;
  assets?: { unit: string; quantity: string }[];
}

export interface TxSummaryInput {
  tx_hash: string;
  index: number;
  resolved: boolean;
  address?: string;
  lovelace?: string;
  assets?: { unit: string; quantity: string }[];
}

export interface TxSummaryMultiSigParticipant {
  key_hash: string;
  label?: string;
  signed: boolean;
}

export interface TxSummaryCredential {
  type: "key_hash" | "script_hash";
  hash: string;
}

export interface TxSummaryDRep {
  type: "key_hash" | "script_hash" | "abstain" | "no_confidence" | "unknown";
  hash?: string;
}

export interface TxSummaryPoolRelay {
  type: "single_host_addr" | "single_host_name" | "multi_host_name" | "unknown";
  port?: number;
  ipv4?: string;
  ipv6?: string;
  hostname?: string;
}

export interface TxSummaryPoolParams {
  pledge_lovelace: string;
  cost_lovelace: string;
  margin_numerator: string;
  margin_denominator: string;
  vrf_key_hash: string;
  leios_public_key?: string;
  relays: TxSummaryPoolRelay[];
  metadata: { url: string; hash: string } | null;
}

export interface TxSummaryCertificate {
  kind: string;
  stake_credential?: TxSummaryCredential;
  pool_id?: string;
  drep?: TxSummaryDRep;
  drep_credential?: TxSummaryCredential;
  deposit_lovelace?: string;
  refund_lovelace?: string;
  deposit_implicit?: boolean;
  refund_implicit?: boolean;
  reward_account?: TxSummaryCredential;
  pool_owners?: string[];
  pool_params?: TxSummaryPoolParams;
  retirement_epoch?: number;
  committee_cold_credential?: TxSummaryCredential;
  committee_hot_credential?: TxSummaryCredential;
  anchor?: { url: string; hash: string };
}

// multisig.TxInfo
export interface TxSummaryMultiSig {
  is_multisig: boolean;
  label?: string;
  script_hash?: string;
  threshold?: number;
  participants?: TxSummaryMultiSigParticipant[];
  signed_count: number;
  script_embedded: boolean;
}

// spend.TxSummary, with the api-layer's optional multisig.TxInfo attached.
export interface TxSummary {
  kind: "vkey" | "native_multisig";
  inputs?: TxSummaryInput[];
  outputs: TxSummaryOutput[];
  fee: string;
  ttl?: number;
  validity_start?: number;
  certificates?: TxSummaryCertificate[];
  withdrawals?: TxSummaryOutput[];
  mint?: { unit: string; quantity: string }[];
  auxiliary_data_hash?: string;
  // Present only when the auxiliary data matched its hash; value is CBOR
  // diagnostic notation.
  metadata?: { label: string; value: string }[];
  script_data_hash?: string;
  collateral_inputs?: TxSummaryInput[];
  collateral_return?: TxSummaryOutput;
  total_collateral?: string;
  reference_inputs?: TxSummaryInput[];
  voting_count?: number;
  proposal_count?: number;
  current_treasury_value?: string;
  treasury_donation?: string;
  unsupported_effects?: string[];
  network_id?: number;
  required_signers?: string[];
  existing_signatures: TxSummarySigner[];
  wallet_can_add: TxSummarySigner[];
  is_complete: boolean;
  multisig?: TxSummaryMultiSig;
}

// CosignResult accommodates both response shapes returned by POST
// /wallet/cosign-tx: the vkey path (spend.CosignResult: added is the list of
// signers just added, plus a fresh summary) and the native-multisig path
// (multisig.CosignResult: added is a bool — whether this cosign added a new
// witness — plus signed_count/threshold). `added`'s type differs between the
// two Go structs, hence the union.
export interface CosignResult {
  tx_cbor: string;
  // vkey path
  added?: TxSummarySigner[] | boolean;
  summary?: TxSummary;
  // multisig path
  signed_count?: number;
  threshold?: number;
}

// --- Node diagnostics (GET /diagnostics) -------------------------------------
// Mirrors ui/internal/diagnostics.Report. Everything here is node-local (no
// external calls). Optional fields are omitted by the backend when a value is
// not obtainable (e.g. epoch/blockHeight while the node cannot serve queries,
// or a library version in an unversioned dev build) — never fabricated.

export interface DiagnosticsNode {
  network: string;
  dingoVersion?: string;
  gouroborosVersion?: string;
  goVersion?: string;
}

export interface DiagnosticsSync {
  state: NodeState;
  tip: number;
  epoch?: number;
  blockHeight?: number;
  latestBlockTime?: string;
  caughtUp: boolean;
  secondsBehind?: number;
  bootstrapPercent?: number;
  bootstrapPhase?: string;
  error?: string;
}

// ConfiguredPeer is one outbound access point from the node's topology
// (bootstrap / local-root / public-root). It is a CONFIGURED peer, not proof of
// a live connection — the embedded node's public API exposes no per-peer live
// connection list, so the live signal is the aggregate counts above.
export interface ConfiguredPeer {
  address: string;
  port: number;
  source: string;
}

export interface DiagnosticsPeers {
  available: boolean;
  total: number;
  inbound: number;
  outbound: number;
  duplex: number;
  fullDuplex: number;
  unidirectional: number;
  configured: ConfiguredPeer[];
}

export interface DiagnosticsListen {
  controlSurface: string;
  blockfrostPort: number;
  utxorpcPort: number;
  nodeSocket: string;
}

export interface DiagnosticsUptime {
  startedAt: string;
  seconds: number;
}

export interface DiagnosticsLog {
  available: boolean;
  path?: string;
  dir?: string;
}

export interface Diagnostics {
  node: DiagnosticsNode;
  sync: DiagnosticsSync;
  peers: DiagnosticsPeers;
  listen: DiagnosticsListen;
  uptime: DiagnosticsUptime;
  log: DiagnosticsLog;
}

// --- CIP-179 surveys ---

// Role codes of a survey response, as on the wire: 0 DRep, 1 SPO, 2 CC,
// 3 Stakeholder, 4 Keyholder.
export type SurveyRole = 0 | 1 | 2 | 3 | 4;

// Question/answer kind codes: 0 custom, 1 single-choice, 2 multi-select,
// 3 ranking, 4 numeric-range, 5 points-allocation, 6 rating.
export type SurveyKind = 0 | 1 | 2 | 3 | 4 | 5 | 6;

export type SurveyStatus = "open" | "closed" | "cancelled";

// SurveySummary mirrors one entry of GET /wallet/surveys.
export interface SurveySummary {
  // "<tx hash>:<index>"
  id: string;
  tx_hash: string;
  index: number;
  title: string;
  description: string;
  owner: string;
  owner_script: boolean;
  roles: SurveyRole[];
  end_epoch: number;
  status: SurveyStatus;
  sealed: boolean;
  questions: number;
  // Governance actions whose CIP-108 anchor links to this survey.
  linked_actions: string[];
  // Owned by the active wallet's payment key (the only key that can cancel it).
  owned: boolean;
}

export interface SurveysResponse {
  surveys: SurveySummary[];
  total: number;
  page: number;
  count: number;
  partial?: boolean;
}

export interface SurveyRange {
  min: number | string;
  max: number | string;
  step?: number | string;
}

// Exactly one of grid, labels or levels is set.
export type SurveyScale =
  | { grid: SurveyRange; labels?: never; levels?: never }
  | { labels: string[]; grid?: never; levels?: never }
  | { levels: number; grid?: never; labels?: never };

export interface SurveyAnchor {
  uri: string;
  // 32-byte blake2b-256 hash, hex.
  hash: string;
}

// SurveyQuestion carries only the fields its kind uses. Options hold inline
// labels; option_count stands in when a definition keeps its labels off-chain.
export interface SurveyQuestion {
  kind: SurveyKind;
  prompt: string;
  options?: string[];
  option_count?: number;
  min?: number;
  max?: number;
  budget?: number;
  range?: SurveyRange;
  scale?: SurveyScale;
  require_all?: boolean;
  anchor?: SurveyAnchor;
  required?: boolean;
}

export interface SurveyMode {
  sealed: boolean;
  // Drand quicknet round at which sealed responses can be opened.
  round?: number;
  padding_size?: number;
}

export interface SurveyDefinition {
  title: string;
  description: string;
  roles: SurveyRole[];
  end_epoch: number;
  mode: SurveyMode;
  questions: SurveyQuestion[];
  anchor?: SurveyAnchor;
}

export interface SurveyAnswerPair {
  option: number;
  value: number | string;
}

// SurveyAnswer holds the value field its kind uses: custom_cbor (custom),
// choice (single-choice), indices (multi-select, ranking), number (numeric),
// pairs (points, rating).
export interface SurveyAnswer {
  kind: SurveyKind;
  question: number;
  choice?: number;
  indices?: number[];
  number?: number | string;
  pairs?: SurveyAnswerPair[];
  custom_cbor?: string;
}

export interface SurveyOptionTally {
  count: number;
  first?: number;
  sum?: number;
}

export interface SurveyQuestionTally {
  answered: number;
  abstained: number;
  options?: SurveyOptionTally[];
  numeric?: { sum: number; min: number; max: number };
}

export interface SurveyRoleTally {
  role: SurveyRole;
  responses: number;
  // Counted responses whose answers are still sealed.
  sealed?: number;
  questions: SurveyQuestionTally[];
}

export interface SurveyExclusion {
  tx_hash: string;
  role: SurveyRole;
  credential: string;
  reason: string;
}

export interface SurveyTally {
  roles: SurveyRoleTally[];
  excluded: SurveyExclusion[];
}

// SurveyDetail mirrors GET /wallet/surveys/{id}. The tally is absent for a
// cancelled survey, which is never tallied.
export interface SurveyDetail extends SurveySummary {
  definition: SurveyDefinition;
  tally?: SurveyTally;
}

export interface SurveyRespondRequest {
  survey: string;
  role: SurveyRole;
  answers: SurveyAnswer[];
}

export interface SurveyCreateRequest {
  title: string;
  description: string;
  roles: SurveyRole[];
  end_epoch: number;
  questions: SurveyQuestion[];
  // Optional longer presentation of the survey, published by the author at
  // anchor_uri; its hash goes on chain.
  anchor_uri?: string;
  anchor_document?: string;
  seal?: { round: number; padding_size: number };
}

// SurveyRevealRequest unseals a sealed survey. consent allows fetching the
// drand beacon from a public relay; a pasted beacon needs no fetch.
export interface SurveyRevealRequest {
  consent?: boolean;
  beacon?: string;
}
