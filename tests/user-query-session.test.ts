/**
 * Handler tests for user_start_query_session (src/tools/user-query.ts): the
 * data store and dataset lists it reads page by page, since both endpoints
 * return 5 records unless pageSize is set (GET /api/v1/datastore and GET
 * /api/v1/dataset/access-details in docs/satori_api_052026.yaml), and what it
 * says when a list can't be read completely. The tool runs on the real
 * SatoriClient against a stubbed fetch, so the requests are pinned exactly.
 * Nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

import type { ToolRegistrar } from "../src/tool-policy.js";
import { SatoriClient } from "../src/satori-client.js";
import { registerUserQueryTools } from "../src/tools/user-query.js";

const ACCOUNT = "acct-session";
const realFetch = globalThis.fetch;

type Rec = Record<string, unknown>;
type Handler = (args: Rec, extra?: { signal?: AbortSignal }) => Promise<{ content: { text: string }[]; isError?: boolean }>;

/** Answers for one list: every record, how many Satori reports, and the most it sends per page. */
interface FakeList {
  records: Rec[];
  /** Satori's count; the number of records unless set. null leaves count out. */
  count?: number | null;
  /** The most records Satori puts on a page, whatever pageSize asks for. */
  cap?: number;
  /** Answer every page with this body instead. */
  body?: unknown;
  /** Answer with this HTTP status instead. */
  status?: number;
  /** Answer this page and the ones after it with HTTP failStatus and failBody. */
  failFrom?: number;
  failStatus?: number;
  failBody?: string;
  /** Called with each page number before it is answered. */
  onPage?: (page: number) => void;
}

function page(list: FakeList, params: URLSearchParams): Response {
  if (list.status) return new Response("refused", { status: list.status });
  if (list.body !== undefined) return json(list.body);
  const p = Number(params.get("page") ?? 0);
  list.onPage?.(p);
  if (list.failFrom !== undefined && p >= list.failFrom) {
    return new Response(list.failBody ?? "unavailable", { status: list.failStatus ?? 503 });
  }
  const size = Number(params.get("pageSize") ?? 5);
  const per = Math.min(size, list.cap ?? size);
  const records = list.records.slice(p * size, p * size + per);
  return json(list.count === null ? { records } : { records, count: list.count ?? list.records.length });
}

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

function setup(lists: { stores: FakeList; datasets: FakeList }) {
  const sent: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    sent.push(`${url.pathname}${url.search}`);
    if (url.pathname === "/api/v1/datastore") return page(lists.stores, url.searchParams);
    if (url.pathname === "/api/v1/dataset/access-details") return page(lists.datasets, url.searchParams);
    return new Response("unexpected", { status: 404 });
  }) as typeof fetch;
  const client = new SatoriClient({
    baseUrl: "https://satori.example.invalid",
    accountId: ACCOUNT,
    userToken: randomUUID(),
  });
  const handlers: Record<string, Handler> = {};
  const descriptions: Record<string, string> = {};
  const server = {
    tool: (name: string, description: string, _shape: unknown, handler: Handler) => {
      handlers[name] = handler;
      descriptions[name] = description;
    },
  };
  registerUserQueryTools(server as unknown as ToolRegistrar, client);
  const run = async (args: Rec, extra?: { signal?: AbortSignal }) => {
    const res = await handlers.user_start_query_session(args, extra);
    return { isError: res.isError === true, text: res.content[0].text, json: res.isError ? null : JSON.parse(res.content[0].text) };
  };
  return { sent, run, descriptions };
}

const stores = (n: number, type = "MYSQL", from = 0) =>
  Array.from({ length: n }, (_, i) => ({ id: `store-${from + i}`, name: `Store ${from + i}`, type }));
const datasets = (n: number, extra: Rec = {}, from = 0) =>
  Array.from({ length: n }, (_, i) => ({ id: `ds-${from + i}`, name: `Dataset ${from + i}`, hasPermission: false, canRequest: true, ...extra }));

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("user_start_query_session reads whole lists", () => {
  test("asks for 100 records per page, starting at page 0, with the search", async () => {
    const { sent, run } = setup({ stores: { records: stores(2) }, datasets: { records: datasets(2) } });
    const out = await run({ intent: "orders", search: "orders" });
    assert.equal(out.isError, false, out.text);
    assert.deepEqual(sent.sort(), [
      `/api/v1/dataset/access-details?accountId=${ACCOUNT}&search=orders&page=0&pageSize=100`,
      `/api/v1/datastore?accountId=${ACCOUNT}&search=orders&page=0&pageSize=100`,
    ]);
    assert.equal(out.json.totalDataStores, 2);
    assert.equal(out.json.notes, undefined);
  });

  test("pages on until Satori's count is read, so a match on a later page is found", async () => {
    const all = [...stores(130, "MYSQL"), ...stores(1, "POSTGRESQL", 130)];
    const { sent, run } = setup({
      stores: { records: all },
      datasets: { records: [...datasets(140), { id: "ds-mine", name: "Mine", hasPermission: true }] },
    });
    const out = await run({ intent: "postgres", dataStoreType: "postgres" });
    assert.deepEqual(
      sent.filter((s) => s.startsWith("/api/v1/datastore")),
      [
        `/api/v1/datastore?accountId=${ACCOUNT}&page=0&pageSize=100`,
        `/api/v1/datastore?accountId=${ACCOUNT}&page=1&pageSize=100`,
      ]
    );
    assert.deepEqual(out.json.matchingDataStores, [{ id: "store-130", name: "Store 130", type: "POSTGRESQL" }]);
    assert.equal(out.json.totalDataStores, 1);
    assert.equal(out.json.totalAccessible, 1);
    assert.equal(out.json.yourAccessibleDatasets[0].id, "ds-mine");
    assert.equal(out.json.notes, undefined);
    assert.match(out.json.nextSteps, /You have active access/);
  });

  test("stops at 500 records and says the totals cover only those; no claim that you lack access", async () => {
    const { sent, run } = setup({ stores: { records: stores(700) }, datasets: { records: datasets(900) } });
    const out = await run({ intent: "anything" });
    assert.equal(sent.filter((s) => s.startsWith("/api/v1/datastore")).length, 5);
    assert.equal(sent.filter((s) => s.startsWith("/api/v1/dataset/access-details")).length, 5);
    assert.equal(out.json.totalDataStores, 500);
    assert.deepEqual(out.json.notes, [
      "Only 500 of 900 datasets were read, so the datasets and totals in this result cover only those. Narrow the search to see the rest.",
      "Only 500 of 700 data stores were read, so the data stores and totals in this result cover only those. Narrow the search to see the rest.",
    ]);
    assert.doesNotMatch(out.json.nextSteps, /You don't have active access/);
    assert.match(out.json.nextSteps, /doesn't show that you lack access/);
  });

  test("a page shorter than asked while count says more exist stops the read, marked incomplete", async () => {
    // Satori sends at most 50 per page: asking for page 1 of 100 would skip records 50-99.
    const { sent, run } = setup({ stores: { records: stores(3) }, datasets: { records: datasets(120), cap: 50 } });
    const out = await run({ intent: "x" });
    assert.deepEqual(
      sent.filter((s) => s.startsWith("/api/v1/dataset/access-details")),
      [`/api/v1/dataset/access-details?accountId=${ACCOUNT}&page=0&pageSize=100`]
    );
    assert.deepEqual(out.json.notes, [
      "Only 50 of 120 datasets were read, so the datasets and totals in this result cover only those. Narrow the search to see the rest.",
    ]);
    assert.match(out.json.nextSteps, /doesn't show that you lack access/);
  });

  test("without a count, a short page ends the list", async () => {
    const { sent, run } = setup({ stores: { records: stores(3), count: null }, datasets: { records: datasets(2), count: null } });
    const out = await run({ intent: "x" });
    assert.equal(sent.length, 2);
    assert.equal(out.json.notes, undefined);
    assert.match(out.json.nextSteps, /You don't have active access to any matching datasets/);
    assert.equal(out.json.requestableDatasets.length, 2);
  });

  test("an answer with no list is reported, not read as an empty account", async () => {
    const { run } = setup({ stores: { records: stores(1) }, datasets: { records: [], body: { unexpected: true } } });
    const out = await run({ intent: "x" });
    assert.deepEqual(out.json.notes, [
      "Satori answered the datasets list in an unexpected form after 0 datasets, so the datasets and totals in this result cover only those. Try again, or narrow the search.",
    ]);
    assert.match(out.json.nextSteps, /doesn't show that you lack access/);
  });

  test("a data consumer who can't list data stores gets them from the datasets, with a note when those are partial", async () => {
    const ds = datasets(600, { dataStores: [{ id: "store-a", name: "A", type: "POSTGRESQL" }] });
    const { run } = setup({ stores: { records: [], status: 403 }, datasets: { records: ds } });
    const out = await run({ intent: "x" });
    assert.deepEqual(out.json.matchingDataStores, [{ id: "store-a", name: "A", type: "POSTGRESQL" }]);
    assert.deepEqual(out.json.notes, [
      "Only 500 of 600 datasets were read, so the datasets and totals in this result cover only those. Narrow the search to see the rest.",
      "matchingDataStores come from the datasets that were read, so they may be incomplete too.",
    ]);
  });

  test("a later page that fails keeps the records already read, with a note that says why", async () => {
    const { sent, run } = setup({
      stores: { records: stores(3) },
      datasets: { records: datasets(250), failFrom: 1, failStatus: 503 },
    });
    const out = await run({ intent: "x" });
    assert.equal(out.isError, false, out.text);
    assert.equal(sent.filter((s) => s.startsWith("/api/v1/dataset/access-details")).length, 2);
    assert.equal(out.json.requestableDatasets.length, 10);
    assert.deepEqual(out.json.notes, [
      "Reading the datasets list stopped after 100 of 250 datasets, because the next page failed (Satori API " +
        "error 503 on GET /api/v1/dataset/access-details: unavailable), so the datasets and totals in this " +
        "result cover only those. Try again, or narrow the search.",
    ]);
    assert.match(out.json.nextSteps, /doesn't show that you lack access/);
  });

  test("a data consumer's data store list that fails on a later page keeps its own records", async () => {
    const ds = datasets(2, { dataStores: [{ id: "store-from-dataset", name: "D", type: "POSTGRESQL" }] });
    const { run } = setup({
      stores: { records: stores(150), failFrom: 1, failStatus: 429 },
      datasets: { records: ds },
    });
    const out = await run({ intent: "x" });
    assert.equal(out.isError, false, out.text);
    assert.equal(out.json.totalDataStores, 100);
    assert.equal(out.json.matchingDataStores[0].id, "store-0");
    assert.equal(out.json.notes.length, 1);
    assert.match(out.json.notes[0], /^Reading the data stores list stopped after 100 of 150 data stores, because the next page failed \(Satori API error 429/);
  });

  test("the reason quoted for a failed page is one line of at most 300 characters", async () => {
    // Satori's message is cut to 300 characters by the client; the request line before it makes the error longer.
    const message = `Too many requests \n\n  try again later ${"z".repeat(400)}`;
    const { run } = setup({
      stores: { records: stores(3) },
      datasets: { records: datasets(250), failFrom: 1, failStatus: 429, failBody: JSON.stringify({ message }) },
    });
    const out = await run({ intent: "x" });
    assert.equal(out.isError, false, out.text);
    const reason = /because the next page failed \((.*)\), so the datasets/.exec(out.json.notes[0])![1];
    assert.equal(reason.length, 301);
    assert.ok(reason.endsWith("…"));
    assert.ok(reason.startsWith("Satori API error 429 on GET /api/v1/dataset/access-details: Too many requests try again later zzz"), reason);
  });

  test("a failing first page still fails the call", async () => {
    const { run } = setup({ stores: { records: stores(3) }, datasets: { records: datasets(5), failFrom: 0, failStatus: 500 } });
    const out = await run({ intent: "x" });
    assert.equal(out.isError, true);
    assert.match(out.text, /Satori API error 500/);
  });

  test("a call cancelled while a later page is read fails instead of returning part of the list", async () => {
    const controller = new AbortController();
    const { run } = setup({
      stores: { records: stores(3) },
      datasets: { records: datasets(250), failFrom: 1, onPage: (p) => p === 1 && controller.abort() },
    });
    const out = await run({ intent: "x" }, { signal: controller.signal });
    assert.equal(out.isError, true);
  });

  test("the description says how much is read and that the notes flag a partial read", () => {
    const { descriptions } = setup({ stores: { records: [] }, datasets: { records: [] } });
    assert.match(descriptions.user_start_query_session, /It reads up to 500 data stores and 500 datasets/);
    assert.match(descriptions.user_start_query_session, /the result's notes say so/);
  });
});
