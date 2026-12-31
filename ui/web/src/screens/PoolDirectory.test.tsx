import { render, screen, fireEvent, waitFor, createEvent } from "@testing-library/react";
import { PoolDirectory } from "./PoolDirectory";
import * as client from "../api/client";
import type { PoolInfo, PoolDirectoryResponse } from "../api/types";

const POOL_A: PoolInfo = {
  pool_id: "pool1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0001",
  hex: "aa",
  vrf_key: "",
  active_stake: "4800000000",
  live_stake: "5000000000",
  declared_pledge: "100000000",
  fixed_cost: "340000000",
  margin_cost: 0.05,
  live_saturation: 0.42,
};

const POOL_B: PoolInfo = {
  pool_id: "pool1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0002",
  hex: "bb",
  vrf_key: "",
  active_stake: "8800000000",
  live_stake: "9000000000",
  declared_pledge: "200000000",
  fixed_cost: "170000000",
  margin_cost: 0.02,
  live_saturation: 0.9,
};

function directory(pools: PoolInfo[], overrides?: Partial<PoolDirectoryResponse>): PoolDirectoryResponse {
  return { pools, total: pools.length, page: 1, count: 50, ...overrides };
}

afterEach(() => {
  vi.restoreAllMocks();
  delete (window as { bursaOpenExternal?: unknown }).bursaOpenExternal;
});

test("lists stake pools read from the node with formatted margin/pledge/saturation", async () => {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([POOL_A, POOL_B]));

  render(<PoolDirectory network="preview" />);

  // margin 0.05 → 5.0%, saturation 0.42 → 42.0%, pledge/live in ADA.
  expect(await screen.findByText("5.0%")).toBeInTheDocument();
  expect(screen.getByText("42.0%")).toBeInTheDocument();
  expect(screen.getByText("100")).toBeInTheDocument(); // 100000000 lovelace pledge → 100 ADA
  expect(screen.getByText("5,000")).toBeInTheDocument(); // 5000000000 → 5000 ADA
  // Copy affordance carries the full (untruncated) pool id.
  expect(
    screen.getByRole("button", { name: `Copy pool id ${POOL_A.pool_id}` }),
  ).toBeInTheDocument();
});

test("search box queries the node server-side with the typed term", async () => {
  const getPoolDirectory = vi
    .spyOn(client, "getPoolDirectory")
    .mockResolvedValue(directory([POOL_A, POOL_B]));

  render(<PoolDirectory network="preview" />);
  await screen.findByText("5.0%");

  getPoolDirectory.mockResolvedValue(directory([POOL_B]));
  fireEvent.change(screen.getByLabelText(/search by pool id/i), {
    target: { value: "bbb" },
  });

  await waitFor(() =>
    expect(getPoolDirectory).toHaveBeenLastCalledWith({ q: "bbb", page: 1, sort: "ticker" }),
  );
  await waitFor(() =>
    expect(
      screen.getByRole("button", { name: `Copy pool id ${POOL_B.pool_id}` }),
    ).toBeInTheDocument(),
  );
});

test("shows an empty-search message when nothing matches", async () => {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([], { total: 0 }));

  render(<PoolDirectory network="preview" />);
  // With no query typed, the generic empty state shows.
  expect(await screen.findByText(/no pools found/i)).toBeInTheDocument();
});

test("surfaces an API error", async () => {
  vi.spyOn(client, "getPoolDirectory").mockRejectedValue(
    new client.ApiError(503, "node not ready"),
  );

  render(<PoolDirectory network="preview" />);
  expect(await screen.findByRole("alert")).toHaveTextContent(/node not ready/i);
});


test("shows fixed costs and active stake alongside saturation", async () => {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([POOL_A]));
  render(<PoolDirectory network="preview" />);
  expect(await screen.findByText("340")).toBeInTheDocument();
  expect(screen.getByText("4,800")).toBeInTheDocument();
  expect(screen.getByRole("meter")).toHaveAttribute("aria-valuenow", "42");
});

test("shows node-verified names and tickers with the authoritative pool ID", async () => {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([{ ...POOL_A, metadata: { name: "Alpine Pool", ticker: "ALP", description: "Community pool", homepage: "https://pool.example", hash: "ab".repeat(32), url: "https://pool.example/meta.json", verified_by_node: true } }]));
  render(<PoolDirectory network="preview" />);
  expect(await screen.findByText("Alpine Pool")).toBeInTheDocument();
  expect(screen.getByText("ALP")).toBeInTheDocument();
  expect(screen.getByText("Verified by your node")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: `Copy pool id ${POOL_A.pool_id}` })).toBeInTheDocument();
  const details = screen.getByText("About ALP").closest("details");
  expect(details).not.toHaveAttribute("open");
  fireEvent.click(screen.getByText("About ALP"));
  expect(details).toHaveAttribute("open");
  expect(screen.getByRole("link", { name: "Pool website" })).toHaveAttribute("href", "https://pool.example");
});

test("keeps the pool ID fallback when metadata has not been verified", async () => {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([{ ...POOL_A, metadata: { name: "Spoof Pool", ticker: "SPOOF", verified_by_node: false } }]));
  render(<PoolDirectory network="preview" />);
  await screen.findByText("5.0%");
  expect(screen.queryByText("Spoof Pool")).not.toBeInTheDocument();
  expect(screen.getByText("Metadata unavailable")).toBeInTheDocument();
});

test("sorts by name through the server so pagination stays consistent", async () => {
  const read = vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([POOL_A]));
  render(<PoolDirectory network="preview" />);
  await screen.findByText("5.0%");
  fireEvent.change(screen.getByLabelText("Sort pools"), { target: { value: "name" } });
  await waitFor(() => expect(read).toHaveBeenLastCalledWith({ q: "", page: 1, sort: "name" }));
});

test("retries a failed directory read without changing the search", async () => {
  const read = vi.spyOn(client, "getPoolDirectory").mockRejectedValueOnce(new client.ApiError(503, "node not ready")).mockResolvedValue(directory([POOL_A]));
  render(<PoolDirectory network="preview" />);
  fireEvent.change(screen.getByLabelText(/search by pool id/i), { target: { value: "alp" } });
  await screen.findByRole("alert");
  expect(read).toHaveBeenLastCalledWith({ q: "alp", page: 1, sort: "ticker" });
  expect(screen.queryByText("No pools match your search.")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Retry pool directory" }));
  expect(await screen.findByText("5.0%")).toBeInTheDocument();
  expect(read).toHaveBeenCalledTimes(2);
  expect(read).toHaveBeenLastCalledWith({ q: "alp", page: 1, sort: "ticker" });
  expect(screen.getByLabelText(/search by pool id/i)).toHaveValue("alp");
});

test("failed searches remove stale pool identities and delegation actions", async () => {
  const read = vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([POOL_A]));
  render(<PoolDirectory network="preview" onDelegate={vi.fn()} />);
  await screen.findByText("5.0%");
  read.mockRejectedValue(new client.ApiError(503, "node unavailable"));
  fireEvent.change(screen.getByLabelText(/search by pool id/i), { target: { value: "another pool" } });
  await screen.findByRole("alert");
  expect(screen.queryByRole("button", { name: "Delegate" })).not.toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

test.each([
  "javascript:alert(1)",
  "ftp://pool.example",
  "https://user:secret@pool.example",
])("renders metadata as text and offers no website link for %s", async (homepage) => {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([{ ...POOL_A, metadata: { name: "<script>pool</script>", ticker: "SAFE", description: "text", homepage, verified_by_node: true } }]));
  render(<PoolDirectory network="preview" />);
  expect(await screen.findByText("<script>pool</script>")).toBeInTheDocument();
  fireEvent.click(screen.getByText("About SAFE"));
  expect(screen.queryByText("Pool website")).not.toBeInTheDocument();
});

const VERIFIED_POOL: PoolInfo = {
  ...POOL_A,
  metadata: {
    name: "Alpine Pool",
    ticker: "ALP",
    description: "Community pool",
    homepage: "https://pool.example",
    hash: "ab".repeat(32),
    url: "https://pool.example/meta.json",
    verified_by_node: true,
  },
};

async function clickPoolWebsite() {
  vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([VERIFIED_POOL]));
  render(<PoolDirectory network="preview" />);
  fireEvent.click(await screen.findByText("About ALP"));
  const link = screen.getByRole("link", { name: "Pool website" });
  const clickEvent = createEvent.click(link);
  const preventDefault = vi.spyOn(clickEvent, "preventDefault");
  fireEvent(link, clickEvent);
  return preventDefault;
}

// The desktop webview has no tab strip, so a plain target="_blank" click cannot
// open the pool's site there. The link hands the URL to the webview bridge when
// it is present and to window.open otherwise, as ExplorerLink does.
test("opens the pool website through the desktop bridge when it is present", async () => {
  const bridge = vi.fn();
  (window as { bursaOpenExternal?: (url: string) => void }).bursaOpenExternal = bridge;
  const openSpy = vi.spyOn(window, "open").mockImplementation(() => null);

  const preventDefault = await clickPoolWebsite();

  expect(preventDefault).toHaveBeenCalled();
  expect(bridge).toHaveBeenCalledWith("https://pool.example");
  expect(openSpy).not.toHaveBeenCalled();
});

test("opens the pool website in a new browser tab when there is no desktop bridge", async () => {
  const openSpy = vi.spyOn(window, "open").mockImplementation(() => null);

  const preventDefault = await clickPoolWebsite();

  expect(preventDefault).toHaveBeenCalled();
  expect(openSpy).toHaveBeenCalledWith("https://pool.example", "_blank", "noopener,noreferrer");
});

// Table keys its rows by position, so without a key per pool the native
// <details> element in a row would stay open for whichever pool lands there
// after a sort or a search.
test("an expanded pool does not leave the next pool in its row expanded", async () => {
  const betaPool: PoolInfo = {
    ...POOL_B,
    metadata: {
      name: "Beta Pool",
      ticker: "BETA",
      description: "Second pool",
      homepage: "https://beta.example",
      hash: "cd".repeat(32),
      url: "https://beta.example/meta.json",
      verified_by_node: true,
    },
  };
  const read = vi.spyOn(client, "getPoolDirectory").mockResolvedValue(directory([VERIFIED_POOL, betaPool]));
  render(<PoolDirectory network="preview" />);
  fireEvent.click(await screen.findByText("About ALP"));
  expect(screen.getByText("About ALP").closest("details")).toHaveAttribute("open");

  read.mockResolvedValue(directory([betaPool, VERIFIED_POOL]));
  fireEvent.change(screen.getByLabelText("Sort pools"), { target: { value: "name" } });
  await waitFor(() => {
    const firstPoolRow = screen.getAllByRole("row")[1];
    expect(firstPoolRow).toHaveTextContent("Beta Pool");
  });

  expect(screen.getByText("About BETA").closest("details")).not.toHaveAttribute("open");
});
