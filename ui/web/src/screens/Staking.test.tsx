import { act, render, screen, fireEvent, waitFor } from "@testing-library/react";
import { Staking } from "./Staking";
import * as client from "../api/client";
import * as hooks from "../api/hooks";
import type {
  DelegationPreview,
  TxResult,
  PoolInfo,
  DRepInfo,
  HardwareSignResponse,
} from "../api/types";

// Mock the hardware factory so the SeedSigner staking path signs via a stubbed
// session rather than driving a real QR exchange. Software tests never call it.
const { mockSeedSignerSignTx, mockConnectDevice } = vi.hoisted(() => ({
  mockSeedSignerSignTx: vi.fn(),
  mockConnectDevice: vi.fn(),
}));
vi.mock("../hw", () => ({ connectDevice: mockConnectDevice }));

const MOCK_POOL: PoolInfo = {
  pool_id: "pool1abc",
  hex: "abc",
  vrf_key: "vrf",
  active_stake: "4800000000",
  live_stake: "12410000000000",
  declared_pledge: "100000000000",
  fixed_cost: "340000000",
  margin_cost: 0.02,
  live_saturation: 0.42,
};

const MOCK_DREP: DRepInfo = {
  drep_id: "drep1abc",
  hex: "abc",
  has_script: false,
  amount: "500000000",
  active: true,
  retired: false,
};

const MOCK_PREVIEW: DelegationPreview = {
  pending_id: "del-pending-1",
  certs: [
    { kind: "stake_registration", summary: "Register stake key", deposit_lovelace: "2000000" },
    { kind: "stake_delegation", summary: "Delegate stake to pool1abc" },
    { kind: "vote_delegation", summary: "Delegate voting power to Always Abstain" },
  ],
  fee: "174000",
  deposit: "2000000",
  total: "2174000",
};

const MOCK_TX_RESULT: TxResult = {
  tx_hash: "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface",
};

// mockDelegation controls the status panel / active-vs-fresh branch.
function mockDelegation(
  overrides: Partial<{
    pool_id: string | null;
    active: boolean;
    rewards_sum: string;
    withdrawable_amount: string;
    provisional: boolean;
    note: string;
  }> = {},
) {
  vi.spyOn(hooks, "useDelegation").mockReturnValue({
    data: {
      pool_id: null,
      active: false,
      rewards_sum: "0",
      withdrawable_amount: "0",
      provisional: false,
      note: "",
      ...overrides,
    },
    error: null,
    loading: false,
    refresh: vi.fn(),
  } as never);
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

afterEach(() => {
  vi.restoreAllMocks();
});

// --- fresh wallet: pool paste → verified readout ---

test("(a) pasting a pool ID verifies it against the node and shows the readout", async () => {
  mockDelegation({ active: false });
  const getPool = vi.spyOn(client, "getPool").mockResolvedValue(MOCK_POOL);

  render(<Staking />);

  const poolInput = screen.getByPlaceholderText(/pool1\.\.\./i);
  fireEvent.change(poolInput, { target: { value: "pool1abc" } });
  fireEvent.blur(poolInput);

  await waitFor(() => expect(getPool).toHaveBeenCalledWith("pool1abc"));

  // Verified readout shows the node-verification tick (its own span) and the
  // margin parsed from the pool params.
  await waitFor(() =>
    expect(screen.getByText("✓ Verified by your node")).toBeInTheDocument(),
  );
  expect(screen.getByText(/margin 2\.0%/i)).toBeInTheDocument();
});

test("(b) an unknown pool ID shows 'not found by your node' inline", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "getPool").mockRejectedValue(new client.ApiError(404, "not found by your node"));

  render(<Staking />);

  const poolInput = screen.getByPlaceholderText(/pool1\.\.\./i);
  fireEvent.change(poolInput, { target: { value: "pool1bad" } });
  fireEvent.blur(poolInput);

  await waitFor(() => expect(screen.getByText(/not found by your node/i)).toBeInTheDocument());
});

test("the delegation readout keeps the node-verified pool name and ticker", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "getPool").mockResolvedValue({ ...MOCK_POOL, metadata: { name: "Alpine Pool", ticker: "ALP", verified_by_node: true } });
  render(<Staking />);
  const input = screen.getByPlaceholderText(/pool1\.\.\./i);
  fireEvent.change(input, { target: { value: "pool1abc" } });
  fireEvent.blur(input);
  expect(await screen.findByText("ALP · Alpine Pool")).toBeInTheDocument();
});

test("stale pool verification responses are ignored after the pool input changes", async () => {
  mockDelegation({ active: false });
  const pending = deferred<PoolInfo>();
  const getPool = vi.spyOn(client, "getPool").mockReturnValue(pending.promise);

  render(<Staking />);

  const poolInput = screen.getByLabelText(/stake pool/i);
  fireEvent.change(poolInput, { target: { value: "pool1old" } });
  fireEvent.blur(poolInput);

  await waitFor(() => expect(getPool).toHaveBeenCalledWith("pool1old"));

  fireEvent.change(poolInput, { target: { value: "pool1new" } });

  await act(async () => {
    pending.resolve(MOCK_POOL);
    await pending.promise;
  });

  expect(screen.queryByText("✓ Verified by your node")).not.toBeInTheDocument();
});

test("stale DRep verification responses are ignored after the DRep input changes", async () => {
  mockDelegation({ active: false });
  const pending = deferred<DRepInfo>();
  const getDRep = vi.spyOn(client, "getDRep").mockReturnValue(pending.promise);

  render(<Staking />);

  fireEvent.click(screen.getByLabelText(/a specific drep/i));
  const drepInput = screen.getByLabelText(/drep id/i);
  fireEvent.change(drepInput, { target: { value: "drep1old" } });
  fireEvent.blur(drepInput);

  await waitFor(() => expect(getDRep).toHaveBeenCalledWith("drep1old"));

  fireEvent.change(drepInput, { target: { value: "drep1new" } });

  await act(async () => {
    pending.resolve(MOCK_DREP);
    await pending.promise;
  });

  expect(screen.queryByText("✓ Verified by your node")).not.toBeInTheDocument();
});

// --- compose → itemized preview ---

test("(c) Review delegation builds the request and shows the itemized confirm", async () => {
  mockDelegation({ active: false });
  const build = vi.spyOn(client, "buildDelegation").mockResolvedValue(MOCK_PREVIEW);

  render(<Staking />);

  fireEvent.change(screen.getByPlaceholderText(/pool1\.\.\./i), { target: { value: "pool1abc" } });
  // Pick "Always Abstain" (first vote option).
  fireEvent.click(screen.getByLabelText(/always abstain/i));

  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() =>
    expect(build).toHaveBeenCalledWith({ pool_id: "pool1abc", vote: { type: "abstain" } }),
  );

  // Itemized confirm: each cert summary plus the 2 ADA deposit and total.
  await waitFor(() => expect(screen.getByText(/register stake key/i)).toBeInTheDocument());
  expect(screen.getByText(/delegate stake to pool1abc/i)).toBeInTheDocument();
  expect(screen.getByText(/2 ADA deposit/)).toBeInTheDocument(); // 2000000 lovelace
  expect(screen.getByText(/2\.174 ADA/)).toBeInTheDocument(); // total 2174000 lovelace
});

// --- 4-way voting-power picker ---

test("(d) the voting-power picker offers all four targets", () => {
  mockDelegation({ active: false });
  render(<Staking />);

  expect(screen.getByLabelText(/always abstain/i)).toBeInTheDocument();
  expect(screen.getByLabelText(/always no confidence/i)).toBeInTheDocument();
  expect(screen.getByLabelText(/a specific drep/i)).toBeInTheDocument();
  expect(screen.getByLabelText(/register myself as a drep/i)).toBeInTheDocument();
});

test("(e) choosing 'register self' reveals the optional anchor fields + deposit note", () => {
  mockDelegation({ active: false });
  render(<Staking />);

  fireEvent.click(screen.getByLabelText(/register myself as a drep/i));

  expect(screen.getByPlaceholderText(/example\.org\/my-drep/i)).toBeInTheDocument();
  expect(screen.getByText(/exact deposit amounts are read from your node/i)).toBeInTheDocument();
  expect(screen.queryByText(/500 ADA deposit/i)).not.toBeInTheDocument();
  expect(screen.queryByText(/2 ADA stake-key deposit/i)).not.toBeInTheDocument();
});

test("register-self metadata hash without a URL blocks Review", async () => {
  mockDelegation({ active: false });
  const build = vi.spyOn(client, "buildDelegation");

  render(<Staking />);

  fireEvent.click(screen.getByLabelText(/register myself as a drep/i));
  fireEvent.change(screen.getByLabelText(/metadata hash/i), {
    target: { value: "ab".repeat(32) },
  });
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/metadata URL/i));
  expect(build).not.toHaveBeenCalled();
});

test("(f) choosing 'a specific DRep' without an ID blocks Review with an error", async () => {
  mockDelegation({ active: false });
  const build = vi.spyOn(client, "buildDelegation");
  render(<Staking />);

  fireEvent.click(screen.getByLabelText(/a specific drep/i));
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() => expect(screen.getByRole("alert")).toBeInTheDocument());
  expect(build).not.toHaveBeenCalled();
});

// --- preview → confirm (success) ---

test("(g) confirm signs + submits via confirmDelegation; tx hash shown on success", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "buildDelegation").mockResolvedValue(MOCK_PREVIEW);
  const confirm = vi.spyOn(client, "confirmDelegation").mockResolvedValue(MOCK_TX_RESULT);

  render(<Staking />);

  fireEvent.change(screen.getByPlaceholderText(/pool1\.\.\./i), { target: { value: "pool1abc" } });
  fireEvent.click(screen.getByLabelText(/always abstain/i));
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() => expect(screen.getByText(/register stake key/i)).toBeInTheDocument());

  const password = screen.getByLabelText(/spending password/i);
  fireEvent.change(password, { target: { value: "s3cr3t" } });
  fireEvent.click(screen.getByRole("button", { name: /confirm & sign/i }));

  await waitFor(() => expect(confirm).toHaveBeenCalledWith("del-pending-1", "s3cr3t"));
  await waitFor(() =>
    expect(screen.getByText(new RegExp(MOCK_TX_RESULT.tx_hash))).toBeInTheDocument(),
  );
});

// --- error path: confirm error keeps preview ---

test("(h) a confirm error keeps the preview so the user can retry", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "buildDelegation").mockResolvedValue(MOCK_PREVIEW);
  vi.spyOn(client, "confirmDelegation").mockRejectedValue(
    new client.ApiError(401, "incorrect spending password"),
  );

  render(<Staking />);

  fireEvent.change(screen.getByPlaceholderText(/pool1\.\.\./i), { target: { value: "pool1abc" } });
  fireEvent.click(screen.getByLabelText(/always abstain/i));
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() => expect(screen.getByText(/register stake key/i)).toBeInTheDocument());

  fireEvent.change(screen.getByLabelText(/spending password/i), { target: { value: "wrong" } });
  fireEvent.click(screen.getByRole("button", { name: /confirm & sign/i }));

  await waitFor(() => expect(screen.getByText(/incorrect spending password/i)).toBeInTheDocument());
  // Still on preview: the password field is still present.
  expect(screen.getByLabelText(/spending password/i)).toBeInTheDocument();
});

// --- active state: withdraw + change ---

test("(i) active wallet shows withdraw + change; Withdraw builds a withdraw-only request", async () => {
  mockDelegation({
    active: true,
    pool_id: "pool1active",
    withdrawable_amount: "14207000",
  });
  const build = vi.spyOn(client, "buildDelegation").mockResolvedValue({
    pending_id: "wd-1",
    certs: [{ kind: "withdrawal", summary: "Withdraw staking rewards", amount_lovelace: "14207000" }],
    fee: "170000",
    deposit: "0",
    withdrawal: "14207000",
    total: "-14037000",
  });

  render(<Staking />);

  // Status shows Registered + the withdrawable amount.
  expect(screen.getByText(/registered/i)).toBeInTheDocument();
  expect(screen.getByText(/14\.207 ADA/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /withdraw rewards/i }));

  await waitFor(() => expect(build).toHaveBeenCalledWith({ withdraw: true }));
  // Lands on the itemized confirm for the withdrawal.
  await waitFor(() => expect(screen.getByText(/withdraw staking rewards/i)).toBeInTheDocument());
});

test("(j) active wallet 'Change delegation' switches to the set-up form", () => {
  mockDelegation({ active: true, pool_id: "pool1active", withdrawable_amount: "0" });

  render(<Staking />);

  fireEvent.click(screen.getByRole("button", { name: /change delegation/i }));

  // Set-up form is now shown.
  expect(screen.getByRole("button", { name: /review delegation/i })).toBeInTheDocument();
});

test("(k) withdraw button is disabled when there are no withdrawable rewards", () => {
  mockDelegation({ active: true, pool_id: "pool1active", withdrawable_amount: "0" });

  render(<Staking />);

  expect(screen.getByRole("button", { name: /withdraw rewards/i })).toBeDisabled();
});

// --- build error stays on compose ---

// --- external explorer links (pool + DRep) ---

test("(m) pasting a verified pool ID renders an explorer link scoped to the wallet's network", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "getPool").mockResolvedValue(MOCK_POOL);

  render(<Staking network="preprod" />);

  const poolInput = screen.getByPlaceholderText(/pool1\.\.\./i);
  fireEvent.change(poolInput, { target: { value: "pool1abc" } });
  fireEvent.blur(poolInput);

  await waitFor(() => expect(screen.getByText("✓ Verified by your node")).toBeInTheDocument());

  const link = screen.getByRole("link");
  expect(link).toHaveAttribute("href", "https://preprod.cardanoscan.io/pool/pool1abc");
  expect(link).toHaveAttribute("target", "_blank");
  expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
});

test("(n) verifying a DRep ID renders an explorer link scoped to the wallet's network", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "getDRep").mockResolvedValue(MOCK_DREP);

  render(<Staking network="mainnet" />);

  fireEvent.click(screen.getByLabelText(/a specific drep/i));
  const drepInput = screen.getByLabelText(/drep id/i);
  fireEvent.change(drepInput, { target: { value: "drep1abc" } });
  fireEvent.blur(drepInput);

  await waitFor(() => expect(screen.getByText("✓ Verified by your node")).toBeInTheDocument());

  const link = screen.getByRole("link");
  expect(link).toHaveAttribute("href", "https://cardanoscan.io/drep/drep1abc");
});

test("(o) an active delegation's pool ID in the status panel links out to the explorer", () => {
  mockDelegation({ active: true, pool_id: "pool1active", withdrawable_amount: "0" });

  render(<Staking network="preview" />);

  const link = screen.getByRole("link");
  expect(link).toHaveAttribute("href", "https://preview.cardanoscan.io/pool/pool1active");
});

test("(p) an active delegation with a null pool_id (e.g. DRep-only vote delegation) shows the muted dash and renders NO pool explorer link", () => {
  mockDelegation({ active: true, pool_id: null, withdrawable_amount: "0" });

  render(<Staking network="preview" />);

  // Registered (stake key active) but no delegated pool: muted placeholder,
  // not a literal "null" or a broken /pool/null link.
  expect(screen.getByText(/registered/i)).toBeInTheDocument();
  expect(screen.getByText("—")).toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
});

test("(l) a buildDelegation error (e.g. no change) is shown inline on the form", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "buildDelegation").mockRejectedValue(
    new client.ApiError(422, "requested state matches current state; nothing to do"),
  );

  render(<Staking />);

  fireEvent.change(screen.getByPlaceholderText(/pool1\.\.\./i), { target: { value: "pool1abc" } });
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() => expect(screen.getByText(/nothing to do/i)).toBeInTheDocument());
  // Still on the set-up form.
  expect(screen.getByRole("button", { name: /review delegation/i })).toBeInTheDocument();
});

// --- SeedSigner hardware delegation (air-gapped QR) ---

const MOCK_HW_SIGN_RESP: HardwareSignResponse = {
  network: "preview",
  network_id: 0,
  protocol_magic: 2,
  inputs: [{ tx_hash_hex: "deadbeef", output_index: 0, path: "1852'/1815'/0'/0/0" }],
  outputs: [],
  change_outputs: [{ index: 0, path: "1852'/1815'/0'/1/0" }],
  certificate_signers: [
    { cert_kind: "stake_delegation", role: "stake", path: "1852'/1815'/0'/2/0", key_hash_hex: "aa" },
  ],
  fee: "174000",
  required_signers: [],
  body_set_tag_policy: "untagged",
  unsigned_tx_cbor: "84a4deadbeef",
};

test("(m) SeedSigner hardware wallet signs the delegation air-gapped and submits the witness", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "buildDelegation").mockResolvedValue(MOCK_PREVIEW);
  const getReq = vi.spyOn(client, "getHardwareSignRequest").mockResolvedValue(MOCK_HW_SIGN_RESP);
  const submit = vi.spyOn(client, "submitHardware").mockResolvedValue(MOCK_TX_RESULT);
  localStorage.clear();
  // A valid stored fingerprint means no recovery prompt — signing can proceed.
  localStorage.setItem("bursa.hw.keystoneXfp", JSON.stringify({ "hw-stk": "52744703" }));
  mockSeedSignerSignTx.mockReset().mockResolvedValue("81825820aabb");
  mockConnectDevice.mockReset().mockResolvedValue({
    kind: "seedsigner",
    capabilities: { send: true, staking: true, governance: true, multisig: true, poolReg: false },
    getAccountXpub: vi.fn(),
    signTx: mockSeedSignerSignTx,
    close: vi.fn().mockResolvedValue(undefined),
  });

  render(<Staking isHardware walletId="hw-stk" />);

  fireEvent.change(screen.getByPlaceholderText(/pool1\.\.\./i), { target: { value: "pool1abc" } });
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  // A hardware wallet has no spending-password field — it signs on the device.
  await waitFor(() => expect(screen.getByText(/register stake key/i)).toBeInTheDocument());
  expect(screen.queryByPlaceholderText(/spending password/i)).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /confirm on seedsigner/i }));

  await waitFor(() => {
    expect(mockConnectDevice.mock.calls[0][0]).toBe("seedsigner");
    expect(getReq).toHaveBeenCalledWith("del-pending-1");
    // The NEUTRAL backend request is passed straight to the device signer.
    expect(mockSeedSignerSignTx).toHaveBeenCalledWith(MOCK_HW_SIGN_RESP);
    expect(submit).toHaveBeenCalledWith("del-pending-1", "81825820aabb");
  });
  await waitFor(() =>
    expect(screen.getByText(new RegExp(MOCK_TX_RESULT.tx_hash))).toBeInTheDocument(),
  );

  localStorage.clear();
});

test("(n) SeedSigner staking with a missing fingerprint prompts a re-import, no device connect", async () => {
  mockDelegation({ active: false });
  vi.spyOn(client, "buildDelegation").mockResolvedValue(MOCK_PREVIEW);
  localStorage.clear();
  mockConnectDevice.mockReset();

  render(<Staking isHardware walletId="hw-stk-noxfp" />);

  fireEvent.change(screen.getByPlaceholderText(/pool1\.\.\./i), { target: { value: "pool1abc" } });
  fireEvent.click(screen.getByRole("button", { name: /review delegation/i }));

  await waitFor(() => expect(screen.getByText(/register stake key/i)).toBeInTheDocument());
  // A missing fingerprint shows the re-import prompt, never a confirm button, and
  // never starts a device connection with a fabricated zero fingerprint.
  expect(screen.getByRole("button", { name: /scan account qr/i })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /confirm on seedsigner/i })).not.toBeInTheDocument();
  expect(mockConnectDevice).not.toHaveBeenCalled();

  localStorage.clear();
});
