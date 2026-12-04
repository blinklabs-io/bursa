import {
  apiDelete,
  apiGet,
  ApiError,
  generateMnemonic,
  decodeTx,
  cosignTx,
  submitTx,
  getSurveys,
  getSurvey,
  respondToSurvey,
  createSurvey,
  cancelSurvey,
  revealSurvey,
  resolveHandleExternal,
  setExternalHandleLookup,
  getPoolDirectory,
} from "./client";

function mockFetch(status: number, body: unknown) {
  const fn = vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    text: async () => JSON.stringify(body),
  });
  globalThis.fetch = fn as unknown as typeof fetch;
  return fn;
}

test("pool directory serializes sorting with search and pagination", async () => {
  const fetch = mockFetch(200, { pools: [], total: 0, page: 2, count: 10 });
  await getPoolDirectory({ q: "ALP & co", page: 2, count: 10, sort: "name" });
  expect(lastRequest(fetch)).toEqual({ url: "/wallet/pools?q=ALP+%26+co&page=2&count=10&sort=name", method: "GET", body: undefined });
});

// lastRequest returns the (url, init) the mocked fetch was called with, so a
// test can assert the endpoint, HTTP method, and serialized body actually sent
// — otherwise a wrong URL/method/payload would still pass, since the mock
// accepts every request.
function lastRequest(fn: ReturnType<typeof vi.fn>): { url: string; method: string; body: unknown } {
  expect(fn).toHaveBeenCalledTimes(1);
  const [url, init] = fn.mock.calls[0] as [string, RequestInit];
  return {
    url,
    method: init.method ?? "GET",
    body: init.body ? JSON.parse(init.body as string) : undefined,
  };
}

test("apiGet returns the parsed body on 200", async () => {
  mockFetch(200, { lovelace: "1500000", assets: [] });
  await expect(apiGet("/wallet/balance")).resolves.toEqual({ lovelace: "1500000", assets: [] });
});

test("apiGet throws ApiError with the server message + status on failure", async () => {
  mockFetch(409, { error: "no wallet set" });
  await expect(apiGet("/wallet/balance")).rejects.toMatchObject({ status: 409, message: "no wallet set" });
  await expect(apiGet("/wallet/balance")).rejects.toBeInstanceOf(ApiError);
});

test("generateMnemonic bypasses browser caches", async () => {
  const fn = mockFetch(200, { mnemonic: "test mnemonic" });
  await expect(generateMnemonic()).resolves.toBe("test mnemonic");
  expect(fn).toHaveBeenCalledTimes(1);
  const [url, init] = fn.mock.calls[0] as [string, RequestInit];
  expect(url).toBe("/wallet/mnemonic/generate");
  expect(init.method).toBe("POST");
  expect(init.cache).toBe("no-store");
});

test("external Handle lookup uses POST with one-use consent", async () => {
  const lookup = mockFetch(200, { handle: "chris", address: "addr1external", source: "external" });
  await resolveHandleExternal("$chris");
  expect(lastRequest(lookup)).toEqual({
    url: "/wallet/handle/%24chris/external",
    method: "POST",
    body: { consent: true },
  });

  const setting = mockFetch(200, { enabled: true });
  await setExternalHandleLookup(true);
  expect(lastRequest(setting)).toEqual({
    url: "/wallet/settings/external-handle-lookup",
    method: "PUT",
    body: { enabled: true },
  });
});

// --- Retry / backoff tests ---------------------------------------------------

test("a flaky fetch (rejects once with TypeError then resolves) is retried and succeeds", async () => {
  let calls = 0;
  globalThis.fetch = vi.fn().mockImplementation(async () => {
    calls++;
    if (calls === 1) throw new TypeError("Failed to fetch");
    return {
      ok: true,
      status: 200,
      json: async () => ({ lovelace: "1000000", assets: [] }),
    };
  }) as unknown as typeof fetch;

  const result = await apiGet("/wallet/balance");
  expect(result).toEqual({ lovelace: "1000000", assets: [] });
  expect(calls).toBe(2);
});

test("a fetch returning HTTP 500 is NOT retried — one call, error surfaced immediately", async () => {
  let calls = 0;
  globalThis.fetch = vi.fn().mockImplementation(async () => {
    calls++;
    return {
      ok: false,
      status: 500,
      json: async () => ({ error: "internal server error" }),
    };
  }) as unknown as typeof fetch;

  await expect(apiGet("/wallet/balance")).rejects.toMatchObject({ status: 500 });
  expect(calls).toBe(1);
});

test("a persistent network error (TypeError every attempt) exhausts retries and throws", async () => {
  let calls = 0;
  globalThis.fetch = vi.fn().mockImplementation(async () => {
    calls++;
    throw new TypeError("Failed to fetch");
  }) as unknown as typeof fetch;

  await expect(apiGet("/wallet/balance")).rejects.toBeInstanceOf(ApiError);
  // RETRY_ATTEMPTS=3: 1 initial + 2 retries = 3 total calls.
  expect(calls).toBe(3);
});

test("apiDelete is not retried after a network error", async () => {
  let calls = 0;
  globalThis.fetch = vi.fn().mockImplementation(async () => {
    calls++;
    throw new TypeError("Failed to fetch");
  }) as unknown as typeof fetch;

  await expect(apiDelete("/wallet/test-wallet")).rejects.toBeInstanceOf(ApiError);
  expect(calls).toBe(1);
});

// --- Import-transaction (decode / cosign / submit) --------------------------

test("decodeTx POSTs tx_cbor to /wallet/decode-tx and returns the parsed TxSummary", async () => {
  const fn = mockFetch(200, {
    kind: "vkey",
    outputs: [],
    fee: "170000",
    existing_signatures: [],
    wallet_can_add: [],
    is_complete: false,
  });
  await expect(decodeTx("84a4")).resolves.toEqual({
    kind: "vkey",
    outputs: [],
    fee: "170000",
    existing_signatures: [],
    wallet_can_add: [],
    is_complete: false,
  });
  expect(lastRequest(fn)).toEqual({
    url: "/wallet/decode-tx",
    method: "POST",
    body: { tx_cbor: "84a4" },
  });
});

test("cosignTx POSTs tx_cbor + password to /wallet/cosign-tx and returns a CosignResult", async () => {
  const fn = mockFetch(200, { tx_cbor: "84beef", added: [{ key_hash: "abc" }] });
  await expect(cosignTx({ tx_cbor: "84a4", password: "pw" })).resolves.toEqual({
    tx_cbor: "84beef",
    added: [{ key_hash: "abc" }],
  });
  expect(lastRequest(fn)).toEqual({
    url: "/wallet/cosign-tx",
    method: "POST",
    body: { tx_cbor: "84a4", password: "pw" },
  });
});

test("submitTx POSTs tx_cbor to /wallet/submit-tx and returns a TxResult", async () => {
  const fn = mockFetch(200, { tx_hash: "abc123" });
  await expect(submitTx("84beef")).resolves.toEqual({ tx_hash: "abc123" });
  expect(lastRequest(fn)).toEqual({
    url: "/wallet/submit-tx",
    method: "POST",
    body: { tx_cbor: "84beef" },
  });
});

// --- CIP-179 surveys ---------------------------------------------------------

test("getSurveys sends only the filters that are set", async () => {
  const fn = mockFetch(200, { surveys: [], total: 0, page: 1, count: 50 });
  await getSurveys();
  expect(lastRequest(fn)).toEqual({ url: "/wallet/surveys", method: "GET", body: undefined });

  const withFilters = mockFetch(200, { surveys: [], total: 0, page: 3, count: 20 });
  await getSurveys({ q: "fund", status: "open", page: 3, count: 20 });
  expect(lastRequest(withFilters).url).toBe("/wallet/surveys?q=fund&status=open&page=3&count=20");

  // Page 1 is the default and an empty status means all, so neither is sent.
  const defaults = mockFetch(200, { surveys: [], total: 0, page: 1, count: 50 });
  await getSurveys({ q: "", status: "", page: 1 });
  expect(lastRequest(defaults).url).toBe("/wallet/surveys");
});

test("a survey id is escaped into the path, colon and all", async () => {
  const fn = mockFetch(200, {});
  await getSurvey("abcd:3");
  expect(lastRequest(fn)).toEqual({ url: "/wallet/surveys/abcd%3A3", method: "GET", body: undefined });

  const reveal = mockFetch(200, {});
  await revealSurvey("abcd:3", { consent: true });
  expect(lastRequest(reveal)).toEqual({
    url: "/wallet/surveys/abcd%3A3/reveal",
    method: "POST",
    body: { consent: true },
  });
});

test("the survey builders post to their own routes", async () => {
  const respond = mockFetch(200, {});
  await respondToSurvey({ survey: "ab:0", role: 3, answers: [{ kind: 1, question: 0, choice: 1 }] });
  expect(lastRequest(respond)).toEqual({
    url: "/wallet/surveys/respond",
    method: "POST",
    body: { survey: "ab:0", role: 3, answers: [{ kind: 1, question: 0, choice: 1 }] },
  });

  const create = mockFetch(200, {});
  const req = { title: "t", description: "d", roles: [0 as const], end_epoch: 9, questions: [] };
  await createSurvey(req);
  expect(lastRequest(create)).toEqual({ url: "/wallet/surveys/create", method: "POST", body: req });

  const cancel = mockFetch(200, {});
  await cancelSurvey("ab:0");
  expect(lastRequest(cancel)).toEqual({ url: "/wallet/surveys/cancel", method: "POST", body: { survey: "ab:0" } });
});
