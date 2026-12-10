/**
 * Handler tests for the audit, analytics and CSV export tools
 * (src/tools/admin-audit.ts) and for the shared paging and time arguments
 * (src/tools/shared.ts). The tools run on the real SatoriClient against a
 * stubbed fetch, so each test pins the exact request Satori gets. Nothing
 * connects anywhere.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import {
  createPolicyRegistrar,
  DEFAULT_POLICY_OPTIONS,
  shapeResult,
  type PolicyOptions,
  type ToolRegistrar,
} from "../src/tool-policy.js";
import { SatoriClient } from "../src/satori-client.js";
import {
  registerAdminAuditTools,
  csvRecordCount,
  csvRecordEnds,
  fitExportPage,
  DEFAULT_WINDOW_DAYS,
  EXPORT_DEFAULT_PAGE_SIZE,
  OUTPUT_RESERVE,
} from "../src/tools/admin-audit.js";
import { pageParams, timeParams, pagedList } from "../src/tools/shared.js";

const ACCOUNT = "acct-audit";
const DAY_MS = 86_400_000;
const realFetch = globalThis.fetch;

type ToolResult = { content: { type: string; text: string }[]; isError?: boolean };
type Handler = (args: Record<string, unknown>) => Promise<ToolResult>;

interface Sent {
  method: string;
  path: string;
  params: URLSearchParams;
  query: string;
}

/**
 * Register the audit tools on a real client whose fetch answers every
 * request with `answer`, recording each request.
 */
function setup(answer: (sent: Sent) => Response = () => json({ records: [], count: 0 })) {
  const sent: Sent[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const s = { method: init?.method ?? "GET", path: url.pathname, params: url.searchParams, query: url.search };
    sent.push(s);
    return answer(s);
  }) as typeof fetch;
  const client = new SatoriClient({
    baseUrl: "https://satori.example.invalid",
    accountId: ACCOUNT,
    userToken: randomUUID(),
  });
  const handlers: Record<string, Handler> = {};
  const shapes: Record<string, z.ZodRawShape> = {};
  const descriptions: Record<string, string> = {};
  const server = {
    tool: (name: string, description: string, shape: z.ZodRawShape, handler: Handler) => {
      handlers[name] = handler;
      shapes[name] = shape;
      descriptions[name] = description;
    },
  };
  registerAdminAuditTools(server as unknown as ToolRegistrar, client);

  const parse = (name: string, args: Record<string, unknown>) => z.object(shapes[name]).safeParse(args);
  /** Validate the arguments as the MCP SDK does, then call the handler. */
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const parsed = parse(name, args);
    if (!parsed.success) throw new Error(`schema rejected ${name} args: ${parsed.error.message}`);
    return handlers[name](parsed.data as Record<string, unknown>);
  };
  const run = async (name: string, args: Record<string, unknown> = {}) => {
    const res = await call(name, args);
    const text = res.content[res.content.length - 1].text;
    return { isError: res.isError === true, text, json: res.isError ? null : tryJson(text), res };
  };
  return { sent, run, call, parse, descriptions, shapes };
}

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

function csv(body: string): Response {
  return new Response(body, { status: 200, headers: { "content-type": "text/csv" } });
}

function tryJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

/** The data-flow reads other than the audit log query, with their paths. */
const AGGREGATES: [string, string][] = [
  ["admin_get_dashboard_metrics", `/api/data-flow/${ACCOUNT}/metrics`],
  ["admin_get_violation_summary", `/api/data-flow/analytics/${ACCOUNT}/actions`],
  ["admin_get_data_flow_counters", `/api/data-flow/analytics/${ACCOUNT}/counters`],
  ["admin_get_tools_breakdown", `/api/data-flow/analytics/${ACCOUNT}/tools`],
];

describe("data-flow time window (from and to are required by every data-flow endpoint)", () => {
  for (const [name, path] of [["admin_query_audit_log", `/api/data-flow/${ACCOUNT}/query`], ...AGGREGATES, ["admin_export_audit_log", "/api/export/data-flow"]]) {
    test(`${name} sends the last ${DEFAULT_WINDOW_DAYS} days when from and to are left out`, async () => {
      const { sent, run } = setup();
      const before = Date.now();
      const out = await run(name);
      const after = Date.now();
      assert.equal(out.isError, false, out.text);
      assert.equal(sent.length, 1);
      assert.equal(sent[0].method, "GET");
      assert.equal(sent[0].path, path);
      const to = Number(sent[0].params.get("to"));
      const from = Number(sent[0].params.get("from"));
      assert.ok(to >= before && to <= after, `to ${to} is the time of the call`);
      assert.equal(from, to - DEFAULT_WINDOW_DAYS * DAY_MS);
    });

    test(`${name} sends from and to as given`, async () => {
      const { sent, run } = setup();
      await run(name, { from: 1_796_083_200_000, to: 1_796_169_600_000 });
      assert.equal(sent[0].params.get("from"), "1796083200000");
      assert.equal(sent[0].params.get("to"), "1796169600000");
    });

    test(`${name} fills in only the end of the window that is left out`, async () => {
      const { sent, run } = setup();
      const before = Date.now();
      await run(name, { from: 1_796_083_200_000 });
      assert.equal(sent[0].params.get("from"), "1796083200000");
      assert.ok(Number(sent[0].params.get("to")) >= before);
      await run(name, { to: 1_796_169_600_000 });
      assert.equal(sent[1].params.get("from"), String(1_796_169_600_000 - DEFAULT_WINDOW_DAYS * DAY_MS));
      assert.equal(sent[1].params.get("to"), "1796169600000");
      // The default start never goes below 0.
      await run(name, { to: 1000 });
      assert.equal(sent[2].params.get("from"), "0");
    });

    test(`${name} refuses a from later than to and sends nothing`, async () => {
      const { sent, run } = setup();
      const out = await run(name, { from: 2_000, to: 1_000 });
      assert.equal(out.isError, true);
      assert.match(out.text, /later than to/);
      assert.match(out.text, /Nothing was queried/);
      assert.equal(sent.length, 0);
    });

    test(`${name} takes from and to only as whole, non-negative epoch milliseconds`, () => {
      const { parse } = setup();
      for (const bad of [-1, 1.5, "1796083200000", Number.MAX_SAFE_INTEGER + 2]) {
        assert.equal(parse(name, { from: bad }).success, false, `from ${String(bad)}`);
        assert.equal(parse(name, { to: bad }).success, false, `to ${String(bad)}`);
      }
      assert.equal(parse(name, { from: 0, to: 1_796_083_200_000 }).success, true);
    });

    test(`${name} describes the default window`, () => {
      const { descriptions } = setup();
      assert.match(descriptions[name], /to is the time of the call and from 7 days before to/);
    });
  }
});

describe("admin_query_audit_log", () => {
  test("the first page carries an empty nextPageToken, as the spec asks, and the result shows the window", async () => {
    const token = randomUUID();
    const { sent, run } = setup(() => json({ records: [{ id: "r1" }], count: 3, nextPageToken: token }));
    const out = await run("admin_query_audit_log", { from: 1_796_083_200_000, to: 1_796_169_600_000 });
    assert.equal(sent[0].query, "?from=1796083200000&to=1796169600000&nextPageToken=");
    assert.deepEqual(out.json, {
      records: [{ id: "r1" }],
      count: 3,
      nextPageToken: token,
      timeWindow: {
        from: 1_796_083_200_000,
        to: 1_796_169_600_000,
        fromUtc: "2026-12-01T00:00:00.000Z",
        toUtc: "2026-12-02T00:00:00.000Z",
      },
    });
  });

  test("a later page sends the token with the same window", async () => {
    const token = randomUUID();
    const { sent, run } = setup();
    await run("admin_query_audit_log", { from: 10, to: 20, nextPageToken: token, pageSize: 1000 });
    assert.equal(sent[0].query, `?from=10&to=20&pageSize=1000&nextPageToken=${token}`);
  });

  test("a token without the window it belongs to is refused, and nothing is sent", async () => {
    for (const args of [{ nextPageToken: "t" }, { nextPageToken: "t", from: 10 }, { nextPageToken: "t", to: 20 }]) {
      const { sent, run } = setup();
      const out = await run("admin_query_audit_log", args);
      assert.equal(out.isError, true);
      assert.match(out.text, /pass that query's from and to/);
      assert.match(out.text, /Nothing was queried/);
      assert.equal(sent.length, 0);
    }
  });

  test("every filter goes out under the spec's name, arrays as repeated keys", async () => {
    const { sent, run } = setup();
    await run("admin_query_audit_log", {
      from: 1,
      to: 2,
      dataStoreIdsFilter: ["ds-1", "ds-2"],
      userNamesFilter: ["someone@example.com"],
      toolsFilter: ["dbt"],
      actionTypesFilter: ["ACTION_BLOCK", "ACTION_ORCH_ROW_FILTER_POLICY_EXECUTED"],
      tagsFilter: ["EMAIL"],
      countriesFilter: ["Germany"],
      ipsFilter: ["10.0.0.1"],
      governedQueries: ["GOVERNED", "UNGOVERNED"],
      datasetsFilter: ["dset-1"],
      securityPoliciesFilter: ["pol-1"],
      hasIncidentsFilter: true,
      pageSize: 50,
    });
    assert.equal(
      sent[0].query,
      "?from=1&to=2&dataStoreIdsFilter=ds-1&dataStoreIdsFilter=ds-2&userNamesFilter=someone%40example.com" +
        "&toolsFilter=dbt&actionTypesFilter=ACTION_BLOCK&actionTypesFilter=ACTION_ORCH_ROW_FILTER_POLICY_EXECUTED" +
        "&tagsFilter=EMAIL&countriesFilter=Germany&ipsFilter=10.0.0.1&governedQueries=GOVERNED" +
        "&governedQueries=UNGOVERNED&datasetsFilter=dset-1&securityPoliciesFilter=pol-1&hasIncidentsFilter=true" +
        "&pageSize=50&nextPageToken="
    );
  });

  test("action types and governed values must be the spec's enums", () => {
    const { parse } = setup();
    for (const bad of ["BLOCK", "action_block", "ACTION_DENY"]) {
      assert.equal(parse("admin_query_audit_log", { actionTypesFilter: [bad] }).success, false, bad);
    }
    assert.equal(parse("admin_query_audit_log", { governedQueries: ["governed"] }).success, false);
    assert.equal(parse("admin_query_audit_log", { governedQueries: ["ALL"] }).success, false);
    assert.equal(parse("admin_get_violation_summary", { actionTypesFilter: ["MASK"] }).success, false);
    assert.equal(parse("admin_export_audit_log", { actionTypesFilter: ["ALERT"] }).success, false);
    assert.equal(parse("admin_get_violation_summary", { actionTypesFilter: ["ACTION_MASK"] }).success, true);
  });

  test("pageSize is a whole number from 1 to 1000, the spec's range", () => {
    const { parse } = setup();
    for (const bad of [0, 1001, 2.5, -1]) assert.equal(parse("admin_query_audit_log", { pageSize: bad }).success, false, String(bad));
    for (const ok of [1, 100, 1000]) assert.equal(parse("admin_query_audit_log", { pageSize: ok }).success, true, String(ok));
  });

  test("the description lists the filters the tool has and the paging protocol, with no promise of more", () => {
    const { descriptions } = setup();
    const d = descriptions.admin_query_audit_log;
    assert.doesNotMatch(d, /30\+/);
    assert.doesNotMatch(d, /NONE\/ALERT/);
    assert.match(d, /countries, client IP addresses/);
    assert.match(d, /security policies/);
    assert.match(d, /leave nextPageToken out on the first call/);
  });

  test("a bare-array answer is returned as it is", async () => {
    const { run } = setup(() => json([{ id: "r1" }]));
    const out = await run("admin_query_audit_log", { from: 1, to: 2 });
    assert.deepEqual(out.json, [{ id: "r1" }]);
  });
});

describe("admin_export_audit_log", () => {
  test("uses /api/export/data-flow with accountId, never the deprecated /api/data-flow/{accountId}/export", async () => {
    const { sent, run } = setup(() => csv("flow_timestamp,identity.name\n1,a\n"));
    const out = await run("admin_export_audit_log", {
      from: 1,
      to: 2,
      dataStoreIdsFilter: ["ds-1"],
      userNamesFilter: ["someone@example.com"],
      actionTypesFilter: ["ACTION_MASK"],
      governedQueries: ["GOVERNED"],
    });
    assert.equal(out.isError, false);
    assert.deepEqual(out.json, { csv: "flow_timestamp,identity.name\n1,a\n" });
    assert.equal(sent.length, 1);
    assert.equal(sent[0].path, "/api/export/data-flow");
    assert.equal(
      sent[0].query,
      `?accountId=${ACCOUNT}&from=1&to=2&dataStoreIdsFilter=ds-1&userNamesFilter=someone%40example.com` +
        "&actionTypesFilter=ACTION_MASK&governedQueries=GOVERNED"
    );
  });
});

describe("aggregate reads send only their own filters", () => {
  test("each sends from, to and the filters it takes", async () => {
    const { sent, run } = setup(() => json({}));
    await run("admin_get_dashboard_metrics", { from: 1, to: 2, dataStoreIdsFilter: ["a"], userNamesFilter: ["b"] });
    await run("admin_get_violation_summary", {
      from: 1,
      to: 2,
      dataStoreIdsFilter: ["a"],
      userNamesFilter: ["b"],
      actionTypesFilter: ["ACTION_BLOCK"],
      datasetsFilter: ["c"],
    });
    await run("admin_get_data_flow_counters", { from: 1, to: 2, dataStoreIdsFilter: ["a"] });
    await run("admin_get_tools_breakdown", { from: 1, to: 2, dataStoreIdsFilter: ["a"] });
    assert.deepEqual(
      sent.map((s) => `${s.path}${s.query}`),
      [
        `/api/data-flow/${ACCOUNT}/metrics?from=1&to=2&dataStoreIdsFilter=a&userNamesFilter=b`,
        `/api/data-flow/analytics/${ACCOUNT}/actions?from=1&to=2&dataStoreIdsFilter=a&userNamesFilter=b` +
          "&actionTypesFilter=ACTION_BLOCK&datasetsFilter=c",
        `/api/data-flow/analytics/${ACCOUNT}/counters?from=1&to=2&dataStoreIdsFilter=a`,
        `/api/data-flow/analytics/${ACCOUNT}/tools?from=1&to=2&dataStoreIdsFilter=a`,
      ]
    );
  });

  test("admin_get_tools_breakdown passes Satori's list through unchanged", async () => {
    const { run } = setup(() => json([{ name: "dbt", count: 3 }]));
    const out = await run("admin_get_tools_breakdown");
    assert.deepEqual(out.json, [{ name: "dbt", count: 3 }]);
  });
});

/** The four CSV exports and their paths (page and pageSize: 6982, 6870, 6748, 6510). */
const EXPORTS: [string, string][] = [
  ["admin_export_access_rules", "/api/export/data-access-rule-overview"],
  ["admin_export_access_rule_history", "/api/export/data-access-rule-history"],
  ["admin_export_access_requests", "/api/export/data-access-request-overview"],
  ["admin_export_asset_inventory", "/api/export/asset"],
];

describe("CSV exports page through Satori's results", () => {
  for (const [name, path] of EXPORTS) {
    test(`${name} asks for page 0 and ${EXPORT_DEFAULT_PAGE_SIZE} rows when paging is left out`, async () => {
      const { sent, run } = setup(() => csv("a,b\n1,2\n"));
      const out = await run(name);
      assert.equal(out.isError, false);
      assert.deepEqual(out.json, { csv: "a,b\n1,2\n" });
      assert.equal(sent[0].path, path);
      assert.equal(sent[0].query, `?accountId=${ACCOUNT}&page=0&pageSize=${EXPORT_DEFAULT_PAGE_SIZE}`);
    });

    test(`${name} sends the page and pageSize given`, async () => {
      const { sent, run } = setup(() => csv("a\n"));
      await run(name, { page: 3, pageSize: 20 });
      assert.equal(sent[0].query, `?accountId=${ACCOUNT}&page=3&pageSize=20`);
    });

    test(`${name} notes that the export may continue when the CSV fills the page`, async () => {
      // Two rows below the header, one with a quoted line break.
      const body = 'name,description\r\nfirst,"two\nlines"\r\nsecond,"say ""hi"""\r\n';
      const { run, call } = setup(() => csv(body));
      const res = await call(name, { page: 4, pageSize: 2 });
      assert.equal(res.content.length, 2);
      assert.match(res.content[0].text, /holds 2 rows below its header, as many as pageSize/);
      assert.match(res.content[0].text, /page: 5 and pageSize: 2/);
      assert.deepEqual(JSON.parse(res.content[1].text), { csv: body });
      // Through the policy layer the CSV still comes back as the file itself, after the note.
      const shaped = shapeResult(name, res as never, DEFAULT_POLICY_OPTIONS) as unknown as ToolResult;
      assert.match(shaped.content[0].text, /may continue/);
      assert.equal(shaped.content[1].text, body);
      // A shorter page is most likely the last one, but Satori may cap pageSize, so the note says how to check.
      const short = await call(name, { page: 4, pageSize: 3 });
      assert.equal(short.content.length, 2);
      assert.match(short.content[0].text, /holds 2 rows below its header, fewer than pageSize \(3\), so it is most likely the export's last page/);
      assert.match(short.content[0].text, /call again with page: 5 and pageSize: 3\. A CSV with only its header line means the export ended/);
      assert.deepEqual(JSON.parse(short.content[1].text), { csv: body });
      // An empty page gets no note.
      const empty = await (setup(() => csv("name,description\r\n")).run)(name, { page: 5, pageSize: 3 });
      assert.equal(empty.res.content.length, 1);
    });

    test(`${name} takes page from 0 and pageSize from 1, whole numbers only`, () => {
      const { parse } = setup();
      for (const bad of [{ page: -1 }, { page: 1.5 }, { pageSize: 0 }, { pageSize: 2.5 }, { pageSize: 2_147_483_648 }]) {
        assert.equal(parse(name, bad).success, false, JSON.stringify(bad));
      }
      assert.equal(parse(name, { page: 0, pageSize: 1 }).success, true);
    });

    test(`${name} describes zero-based pages and how to tell more rows exist`, () => {
      const { descriptions } = setup();
      assert.match(descriptions[name], /pages are zero-based/);
      assert.match(descriptions[name], /exactly pageSize rows below its header line/);
      // A short page is not promised to be the last one, and a cut's page is not promised to start right after it.
      assert.match(descriptions[name], /Fewer rows most likely mean the last page, but Satori may return fewer rows than pageSize asks for/);
      assert.match(descriptions[name], /read on from there without skipping rows/);
      assert.match(descriptions[name], /may repeat rows shown before \(the note says how many\)/);
      assert.doesNotMatch(descriptions[name], /right after that row/);
    });
  }

  test("an error is returned as it is, with no note", async () => {
    const { run } = setup(() => new Response("nope", { status: 500 }));
    const out = await run("admin_export_access_rules");
    assert.equal(out.isError, true);
    assert.equal(out.res.content.length, 1);
    assert.match(out.text, /Satori API error 500/);
  });
});

describe("csvRecordCount", () => {
  test("counts records, not line breaks inside quoted fields, and skips empty lines", () => {
    assert.equal(csvRecordCount(""), 0);
    assert.equal(csvRecordCount("a,b"), 1);
    assert.equal(csvRecordCount("a,b\n"), 1);
    assert.equal(csvRecordCount("a,b\r\n1,2\r\n"), 2);
    assert.equal(csvRecordCount("a\n\n1\n\n"), 2);
    assert.equal(csvRecordCount('a,b\n"x\ny",2\n"say ""hi""",3'), 3);
    assert.equal(csvRecordCount('a\n"\r\n"\n'), 2);
  });
});

describe("shared paging and time arguments", () => {
  const page = z.object(pageParams);
  const time = z.object(timeParams);

  test("page is a zero-based int32 and pageSize an int32 from 1", () => {
    for (const ok of [{}, { page: 0 }, { page: 2_147_483_647 }, { pageSize: 1 }, { pageSize: 2_147_483_647 }]) {
      assert.equal(page.safeParse(ok).success, true, JSON.stringify(ok));
    }
    for (const bad of [{ page: -1 }, { page: 0.5 }, { page: 2_147_483_648 }, { pageSize: 0 }, { pageSize: 1.5 }, { pageSize: 2_147_483_648 }]) {
      assert.equal(page.safeParse(bad).success, false, JSON.stringify(bad));
    }
  });

  test("the descriptions say pages start at 0 and Satori's default page size; only pagedList says what count is", () => {
    assert.match(pageParams.page.description ?? "", /Zero-based page number: 0 \(the default\) is the first page/);
    assert.match(pageParams.pageSize.description ?? "", /Satori returns 5 when this is left out/);
    // Not every tool that takes pageSize gets a count of all matches back (direct-children counts only when
    // asked), so the shared argument says nothing about count; the tool descriptions do.
    assert.doesNotMatch(pageParams.pageSize.description ?? "", /count/);
    assert.match(pagedList("rules"), /count in the result is the total number of rules/);
    // Some tools that use it take no filters (user_my_db_access takes only page and pageSize).
    assert.match(pagedList("rules"), /ask for the next page \(page \+ 1, with the other arguments unchanged\)\./);
    assert.doesNotMatch(pagedList("rules"), /filters/);
  });

  test("from and to say that values in seconds and a from later than to are refused", () => {
    for (const k of ["from", "to"] as const) {
      assert.match(timeParams[k].description ?? "", /A value that looks like seconds \(10 or 11 digits\) is refused/, k);
    }
    assert.match(timeParams.from.description ?? "", /and so is a from later than to/);
  });

  test("from and to are optional whole, non-negative epoch milliseconds", () => {
    assert.equal(time.safeParse({}).success, true);
    assert.equal(time.safeParse({ from: 0, to: 1_796_083_200_000 }).success, true);
    for (const bad of [{ from: -1 }, { to: 1.5 }, { from: "1" }]) {
      assert.equal(time.safeParse(bad).success, false, JSON.stringify(bad));
    }
  });
});

// ── Through the policy layer: results longer than the output limit ──

/**
 * Register the audit tools through the real policy registrar, as index.ts
 * does, with fetch answering every request with `answer`. call() validates
 * the arguments against the registered schema, then runs the policy handler.
 */
function policySetup(answer: (sent: Sent) => Response, options: Partial<PolicyOptions> = {}) {
  const opts: PolicyOptions = {
    ...DEFAULT_POLICY_OPTIONS,
    ratePerMinute: { read: 10_000, write: 10_000, query: 10_000 },
    ...options,
  };
  const sent: Sent[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const s = { method: init?.method ?? "GET", path: url.pathname, params: url.searchParams, query: url.search };
    sent.push(s);
    return answer(s);
  }) as typeof fetch;
  const client = new SatoriClient({ baseUrl: "https://satori.example.invalid", accountId: ACCOUNT, userToken: randomUUID() });
  const tools = new Map<string, { shape: z.ZodRawShape; handler: (a: unknown, e: object) => Promise<ToolResult> }>();
  const server = {
    registerTool: (name: string, config: { inputSchema: z.ZodRawShape }, handler: never) => {
      tools.set(name, { shape: config.inputSchema, handler });
      return {} as never;
    },
  } as unknown as Parameters<typeof createPolicyRegistrar>[0];
  const { registrar } = createPolicyRegistrar(server, opts);
  registerAdminAuditTools(registrar, client, opts);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const t = tools.get(name)!;
    return t.handler(z.object(t.shape).parse(args), {});
  };
  return { sent, call, opts };
}

const total = (res: ToolResult) => res.content.reduce((n, c) => n + c.text.length, 0);

/**
 * How a fake export caps pageSize: at most `rows` rows per page, with the
 * page's first row at page × the capped size ("cap") or at page × the
 * pageSize asked for ("pageSize").
 */
interface ExportCap {
  rows: number;
  offsetBy: "cap" | "pageSize";
}

/** A CSV export of `rows` rows of varying length, each starting with its index, served as Satori would page it. */
function pagedExport(rows: number, rowChars: (i: number) => number, honoursPaging = true, cap?: ExportCap) {
  const header = "row,id,detail\n";
  const line = (i: number) => {
    const head = `${i},${randomUUID()},`;
    return `${head}${"x".repeat(Math.max(1, rowChars(i) - head.length - 1))}\n`;
  };
  const all = Array.from({ length: rows }, (_, i) => line(i));
  return (sent: Sent) => {
    if (!honoursPaging) return csv(header + all.join(""));
    const page = Number(sent.params.get("page"));
    const size = Number(sent.params.get("pageSize"));
    const per = cap ? Math.min(size, cap.rows) : size;
    const start = page * (cap?.offsetBy === "cap" ? per : size);
    return csv(header + all.slice(start, start + per).join(""));
  };
}

/** The row indexes in a CSV returned by the tool (its header excluded). */
function rowIndexes(text: string): number[] {
  return text
    .split("\n")
    .slice(1)
    .filter((l) => l !== "")
    .map((l) => Number(l.split(",")[0]));
}

describe("CSV exports longer than the output limit", () => {
  test("a full page that doesn't fit stops after a whole row and says where the next rows are, not page + 1", async () => {
    // 1,000 rows of 137 characters: 137,014 characters, more than the 100,000 limit.
    const { call, sent, opts } = policySetup(pagedExport(5_000, () => 137));
    const res = await call("admin_export_access_rules", { page: 0, pageSize: 1000 });
    assert.equal(sent[0].query, `?accountId=${ACCOUNT}&page=0&pageSize=1000`);
    assert.ok(total(res) <= opts.maxOutputChars, `returned ${total(res)} characters`);
    assert.ok(!res.content.some((c) => /Output truncated/.test(c.text)), "the policy layer cut nothing more");
    const shown = rowIndexes(res.content[1].text);
    const kept = shown.length;
    assert.ok(kept > 600 && kept < 1000, `kept ${kept}`);
    assert.deepEqual(shown, Array.from({ length: kept }, (_, i) => i));
    assert.ok(res.content[1].text.endsWith("\n"), "ends on a whole row");
    const note = res.content[0].text;
    assert.match(note, new RegExp(`Only the first ${kept} of the 1000 rows of this page fit`));
    assert.match(note, /are not on page 1\./);
    // Page 0 cut after row k: page 1 of size k starts exactly at row k.
    assert.match(note, new RegExp(`call again with page: 1 and pageSize: ${kept}, and keep that pageSize`));
    assert.doesNotMatch(note, /repeat/);
  });

  for (const [label, limit, rowChars] of [
    ["the default limit, rows of 80 to 400 characters", DEFAULT_POLICY_OPTIONS.maxOutputChars, (i: number) => 80 + ((i * 37) % 320)],
    ["a 10,000 character limit, rows of 60 to 260 characters", 10_000, (i: number) => 60 + ((i * 53) % 200)],
  ] as const) {
    test(`following the notes reads every row in order, with no gap (${label})`, async () => {
      const ROWS = 2_345;
      const { call, opts } = policySetup(pagedExport(ROWS, rowChars), { maxOutputChars: limit });
      let args: Record<string, unknown> = {};
      let next = 0; // the first row not yet seen
      for (let calls = 0; next < ROWS; calls++) {
        assert.ok(calls < 200, "too many calls");
        const res = await call("admin_export_asset_inventory", args);
        assert.ok(total(res) <= opts.maxOutputChars);
        assert.ok(!res.content.some((c) => /Output truncated/.test(c.text)));
        const csvItem = res.content.find((c) => c.text.startsWith("row,id,detail"))!;
        const shown = rowIndexes(csvItem.text);
        if (shown.length > 0) {
          assert.ok(shown[0] <= next, `rows ${next} to ${shown[0] - 1} were skipped`);
          next = Math.max(next, shown[shown.length - 1] + 1);
        }
        const m = res.content[0].text.match(/page: (\d+) and pageSize: (\d+)/);
        if (!m) break;
        args = { page: Number(m[1]), pageSize: Number(m[2]) };
      }
      assert.equal(next, ROWS, "every row was read");
    });
  }

  test("an export that ignores pageSize is cut with a pointer to the Satori console, not to another page", async () => {
    const { call, opts } = policySetup(pagedExport(3_000, () => 120, false));
    const res = await call("admin_export_access_requests", {});
    assert.ok(total(res) <= opts.maxOutputChars);
    const note = res.content[0].text;
    assert.match(note, new RegExp(`Satori returned 3000 rows below the header although pageSize was ${EXPORT_DEFAULT_PAGE_SIZE}`));
    // Several CSV rows per record would also explain it, so the note doesn't state either as fact.
    assert.match(note, /so this export ignores pageSize, or counts it in records that take more than one CSV row each/);
    assert.match(note, /Which page and pageSize would return the rows after it can't be told/);
    assert.doesNotMatch(note, /won't reach/);
    assert.match(note, /download it from the Satori console/);
    assert.doesNotMatch(note, /page: \d/);
  });

  test("an export that ignores pageSize but fits is returned whole, with a note saying so", async () => {
    const { call } = policySetup(pagedExport(30, () => 50, false));
    const res = await call("admin_export_access_rule_history", { pageSize: 10 });
    assert.match(res.content[0].text, /Satori returned 30 rows below the header although pageSize was 10/);
    // An export that pages by record could have more: the note says how to tell.
    assert.match(res.content[0].text, /To tell whether more rows exist, call again with page: 1 and pageSize: 10/);
    assert.match(res.content[0].text, /the same rows again mean the export ignores paging and this CSV is all of it/);
    assert.match(res.content[0].text, /a CSV with only its header line means the export ended, and other rows continue it/);
    assert.equal(rowIndexes(res.content[1].text).length, 30);
  });

  test("a first row longer than the limit leaves only the header, and the note points to the console", () => {
    const body = `a,b\n1,${"y".repeat(50_000)}\n2,z\n`;
    const out = fitExportPage(body, { page: 0, pageSize: 2 }, 10_000);
    assert.equal(out.csv, "a,b\n");
    assert.match(out.note!, /first row of this page is longer than this server's output limit/);
    assert.match(out.note!, /Satori console/);
  });

  test("a later page cut short continues at the page of that size that holds the first row not shown", () => {
    // Page 1 of 10 rows (rows 10 to 19), of which 3 fit: row 13 comes next.
    // With pageSize 3 it is on page 4 (rows 12 to 14), whose first row (12) was shown.
    const rows = Array.from({ length: 10 }, (_, i) => `${10 + i},${"x".repeat(20)}\n`);
    const body = `h\n${rows.join("")}`;
    const room = 2 + rows[0].length * 3 + 5;
    const out = fitExportPage(body, { page: 1, pageSize: 10 }, room);
    assert.deepEqual(rowIndexes(out.csv), [10, 11, 12]);
    assert.match(out.note!, /call again with page: 4 and pageSize: 3, and keep that pageSize/);
    assert.match(out.note!, /the first 1 rows of that page repeat rows shown here/);
  });

  test("a CSV that fits is returned whole: a full page gets the next-page note, a short one a note on how to check", () => {
    assert.deepEqual(fitExportPage("h\n1\n2\n", { page: 2, pageSize: 2 }, 1_000), {
      csv: "h\n1\n2\n",
      note:
        "This CSV holds 2 rows below its header, as many as pageSize, so the export may continue: call again with " +
        "page: 3 and pageSize: 2 for the next rows. If that call returns these same rows again, the export ignores " +
        "page, so the rows after these can't be reached page by page: download the whole export from the Satori " +
        "console.",
    });
    // On page 0 the check asks for the rows returned as pageSize, which reads on right after them under a cap too.
    assert.deepEqual(fitExportPage("h\n1\n", { page: 0, pageSize: 2 }, 1_000), {
      csv: "h\n1\n",
      note:
        "This CSV holds 1 rows below its header, fewer than pageSize (2), so it is most likely the export's last " +
        "page. Satori may return fewer rows than pageSize asks for without saying so, though. To make sure, call " +
        "again with page: 1 and pageSize: 1, and keep that pageSize for the pages after it. A CSV with only its " +
        "header line means the export ended, and other rows continue it. If that call returns these same rows " +
        "again, the export ignores paging and this CSV is all of it.",
    });
    // A later page keeps its pageSize: the full pages before it rule a cap out.
    assert.match(fitExportPage("h\n1\n", { page: 3, pageSize: 2 }, 1_000).note!, /call again with page: 4 and pageSize: 2\. A CSV/);
    assert.deepEqual(fitExportPage("h\n", { page: 1, pageSize: 2 }, 1_000), { csv: "h\n" });
    assert.deepEqual(fitExportPage("", { page: 0, pageSize: 2 }, 1_000), { csv: "" });
  });

  test("the cut never splits a quoted field that holds a line break", () => {
    const body = 'h\n1,"a\nb"\n2,"c\nd"\n';
    const ends = csvRecordEnds(body);
    assert.deepEqual(ends, [2, 10, 18]);
    const out = fitExportPage(body, { page: 0, pageSize: 2 }, 12);
    assert.equal(out.csv, 'h\n1,"a\nb"\n');
  });

  test(`the default page size is ${EXPORT_DEFAULT_PAGE_SIZE} and the reserve leaves room for the notes`, () => {
    assert.equal(EXPORT_DEFAULT_PAGE_SIZE, 500);
    assert.ok(OUTPUT_RESERVE >= 3_000);
  });
});

/**
 * Call an export tool from `args` and follow each note's "page: N and
 * pageSize: M", as a model would, until a result has none. Returns the first
 * row never seen (every row before it was seen) and the first note.
 */
async function followNotes(
  call: (name: string, args: Record<string, unknown>) => Promise<ToolResult>,
  name: string,
  rows: number,
  args: Record<string, unknown> = {}
) {
  let next = 0;
  let firstNote: string | undefined;
  for (let calls = 0; ; calls++) {
    assert.ok(calls < 200, "too many calls");
    const res = await call(name, args);
    assert.ok(!res.content.some((c) => /Output truncated/.test(c.text)));
    const csvItem = res.content.find((c) => c.text.startsWith("row,id,detail"))!;
    const shown = rowIndexes(csvItem.text);
    if (shown.length > 0) {
      assert.ok(shown[0] <= next, `rows ${next} to ${shown[0] - 1} were skipped`);
      next = Math.max(next, shown[shown.length - 1] + 1);
    }
    const note = res.content.length > 1 ? res.content[0].text : "";
    firstNote ??= note;
    const m = note.match(/page: (\d+) and pageSize: (\d+)/);
    if (!m || next >= rows + 1) break;
    args = { page: Number(m[1]), pageSize: Number(m[2]) };
  }
  return { next, firstNote: firstNote ?? "" };
}

describe("CSV exports when Satori returns fewer rows than pageSize", () => {
  for (const offsetBy of ["cap", "pageSize"] as const) {
    test(`a page cut short by a pageSize cap is not taken as the last: following the notes reads every row (offset by ${offsetBy})`, async () => {
      // 1,000 rows, at most 100 per page, whatever pageSize asks for.
      const { call } = policySetup(pagedExport(1_000, () => 50, true, { rows: 100, offsetBy }));
      const { next, firstNote } = await followNotes(call, "admin_export_access_rules", 1_000);
      assert.match(firstNote, new RegExp(`holds 100 rows below its header, fewer than pageSize \\(${EXPORT_DEFAULT_PAGE_SIZE}\\), so it is most likely the export's last page`));
      assert.match(firstNote, /Satori may return fewer rows than pageSize asks for without saying so/);
      assert.match(firstNote, /call again with page: 1 and pageSize: 100, and keep that pageSize/);
      assert.equal(next, 1_000, "every row was read");
    });

    test(`a capped page that is also cut reads on with no gap (offset by ${offsetBy})`, async () => {
      const { call } = policySetup(pagedExport(2_345, (i) => 60 + ((i * 53) % 200), true, { rows: 300, offsetBy }), {
        maxOutputChars: 10_000,
      });
      const { next } = await followNotes(call, "admin_export_asset_inventory", 2_345);
      assert.equal(next, 2_345, "every row was read");
    });
  }

  test("a short last page ends the export after one check that returns only the header", async () => {
    const { call, sent } = policySetup(pagedExport(1_234, () => 50));
    const { next } = await followNotes(call, "admin_export_access_requests", 1_234);
    assert.equal(next, 1_234);
    assert.deepEqual(
      sent.map((s) => s.query.replace(`?accountId=${ACCOUNT}&`, "")),
      ["page=0&pageSize=500", "page=1&pageSize=500", "page=2&pageSize=500", "page=3&pageSize=500"]
    );
  });

  test("a full page that comes back again for the next page is not taken as the whole export", async () => {
    // Honours pageSize as a limit but ignores page: rows 500 to 999 are never on any page.
    const all = pagedExport(1_000, () => 50);
    const { call } = policySetup((sent) => {
      const params = new URLSearchParams(sent.params);
      params.set("page", "0");
      return all({ ...sent, params });
    });
    const first = await call("admin_export_access_rules", {});
    assert.match(first.content[0].text, /holds 500 rows below its header, as many as pageSize, so the export may continue: call again with page: 1 and pageSize: 500/);
    const again = await call("admin_export_access_rules", { page: 1, pageSize: 500 });
    assert.equal(again.content[1].text, first.content[1].text, "the same rows came back");
    // What the note says that means: the rows after these exist but no page reaches them.
    assert.match(
      again.content[0].text,
      /If that call returns these same rows again, the export ignores page, so the rows after these can't be reached page by page: download the whole export from the Satori console\./
    );
    assert.doesNotMatch(again.content[0].text, /all of it/);
  });

  test("an export that ignores paging and returns fewer rows than pageSize is told apart by the same rows again", async () => {
    const { call } = policySetup(pagedExport(30, () => 50, false));
    const res = await call("admin_export_access_rule_history", {});
    assert.match(res.content[0].text, /call again with page: 1 and pageSize: 30/);
    assert.match(res.content[0].text, /If that call returns these same rows again, the export ignores paging and this CSV is all of it/);
  });

  test("a later page with fewer rows than pageSize that is cut also gives the page for a capped export", () => {
    // Page 1 asked for 1,000 rows and got 800 (rows 800 to 1599 if Satori caps
    // pageSize at 800), of which 300 fit. As a last page, row 1300 is next: page
    // 4 of 300 (rows 1200 to 1499). Under a cap of 800, row 1100 is next, and
    // page 4 would skip rows 1100 to 1199: page 3 (rows 900 to 1199) skips none.
    const rows = Array.from({ length: 800 }, (_, i) => `${800 + i},${"x".repeat(20)}\n`);
    const body = `h\n${rows.join("")}`;
    const room = csvRecordEnds(body)[300] + 5; // the header and 300 rows
    const out = fitExportPage(body, { page: 1, pageSize: 1000 }, room);
    assert.equal(rowIndexes(out.csv).length, 300);
    assert.match(out.note!, /call again with page: 4 and pageSize: 300, and keep that pageSize/);
    assert.match(out.note!, /the first 100 rows of that page repeat rows shown here/);
    assert.match(out.note!, /This page has fewer rows than pageSize \(1000\)\. That is expected on the export's last page/);
    assert.match(out.note!, /Satori may return at most 800 rows per page: then use page 3 instead, with the same pageSize \(300\)/);
    // Rows 900 to 1099 were shown here under the cap; as a last page, rows 900 to 1299 were shown before.
    assert.match(
      out.note!,
      /Its first 200 rows repeat rows shown here if Satori caps pageSize; if this is the export's last page, the first 400 rows from there on repeat rows shown before\.$/
    );
    assert.ok(3 * 300 <= 800 + 300, "page 3 starts at or before the first row not shown under the cap");
    // A full later page, or a short page 0, needs no such alternative.
    assert.doesNotMatch(fitExportPage(`h\n${rows.slice(0, 500).join("")}`, { page: 1, pageSize: 500 }, room).note!, /instead/);
    assert.doesNotMatch(fitExportPage(body, { page: 0, pageSize: 1000 }, room).note!, /instead/);
  });
});

describe("admin_export_audit_log longer than the output limit", () => {
  test("is cut after a whole record, never inside a query that spans several lines", async () => {
    // Each record's query spans three lines in a quoted field.
    const header = "flow_timestamp,identity.name,query.original_query\n";
    const record = (i: number) =>
      `${i},someone-${i}@example.com,"SELECT id\n${"  , col".repeat(250)}\nFROM orders WHERE n = ${i}"\n`;
    const body = header + Array.from({ length: 60 }, (_, i) => record(i)).join("");
    const ends = csvRecordEnds(body);
    for (const limit of [20_000, 23_456, 31_000]) {
      const { call } = policySetup(() => csv(body), { maxOutputChars: limit });
      const res = await call("admin_export_audit_log", { from: 1, to: 2 });
      assert.ok(total(res) <= limit, `${limit}: returned ${total(res)} characters`);
      const shown = res.content[0].text;
      assert.ok(shown.length < body.length && body.startsWith(shown), `${limit}: not a prefix of the export`);
      assert.ok(ends.includes(shown.length), `${limit}: ends inside a record, at ${shown.length}`);
      assert.match(res.content.find((c) => c.text.startsWith("Output truncated"))!.text, /download it from the Satori console/);
    }
  });

  test("the description says the export has no paging and is cut after a whole record", () => {
    const { descriptions } = setup();
    assert.match(descriptions.admin_export_audit_log, /This export has no paging/);
    assert.match(descriptions.admin_export_audit_log, /cut after the last whole record that fits/);
  });
});

describe("admin_query_audit_log pages longer than the output limit", () => {
  /** An audit record of about 1,200 characters. */
  const record = (i: number) => ({
    id: randomUUID(),
    flow_timestamp: 1_796_083_200_000 + i,
    identity: { name: `someone-${i}@example.com` },
    data_store: { id: randomUUID(), name: "Orders DB", type: "POSTGRESQL" },
    query: { original_query: `SELECT ${"col, ".repeat(200)}id FROM orders WHERE n = ${i}`, query_type: "SELECT" },
    actions: [{ type: "ACTION_MASK", policy_names: ["PII masking"] }],
  });

  test("keeps the records that fit, drops the token that would skip the others, and says how to read on", async () => {
    const token = randomUUID();
    const body = { records: Array.from({ length: 100 }, (_, i) => record(i)), count: 640, nextPageToken: token };
    const { call, opts } = policySetup(() => json(body));
    const res = await call("admin_query_audit_log", { from: 1_796_083_200_000, to: 1_796_169_600_000 });
    assert.ok(total(res) <= opts.maxOutputChars, `returned ${total(res)} characters`);
    assert.ok(!res.content.some((c) => /Output truncated|Only the first \d+ of \d+ entries/.test(c.text)));
    const page = JSON.parse(res.content[0].text);
    const kept = page.records.length;
    assert.ok(kept > 0 && kept < 100, `kept ${kept}`);
    assert.deepEqual(page.records.map((r: { flow_timestamp: number }) => r.flow_timestamp - 1_796_083_200_000), [...Array(kept).keys()]);
    assert.equal("nextPageToken" in page, false);
    assert.ok(!res.content[0].text.includes(token), "the token is not returned");
    assert.equal(page.count, 640);
    assert.equal(page.timeWindow.fromUtc, "2026-12-01T00:00:00.000Z");
    assert.match(page.nextSteps, new RegExp(`Only the first ${kept} of the 100 records of this page fit`));
    assert.match(page.nextSteps, /so is nextPageToken: following it would skip them/);
    assert.match(page.nextSteps, new RegExp(`no nextPageToken, and pageSize: ${Math.floor((kept * 3) / 4)}, and keep that pageSize`));
  });

  test("measures records as the policy layer returns them: long values shortened count at their shortened length", async () => {
    // Three records with 60,000-character queries: 180,000 characters as sent,
    // about 60,000 once the policy layer caps each value at 20,000.
    const token = randomUUID();
    const big = (i: number) => ({ id: `r${i}`, query: { original_query: "q".repeat(60_000) } });
    const { call } = policySetup(() => json({ records: [big(0), big(1), big(2)], count: 9, nextPageToken: token }));
    const res = await call("admin_query_audit_log", { from: 1_796_083_200_000, to: 1_796_169_600_000 });
    const page = JSON.parse(res.content[0].text);
    assert.equal(page.records.length, 3);
    assert.equal(page.nextPageToken, token);
    assert.equal(page.nextSteps, undefined);
    assert.ok(res.content.some((c) => /3 long value\(s\) were shortened/.test(c.text)));
  });

  test("a last page that doesn't fit has no token to drop, and still says how to read on", async () => {
    const body = { records: Array.from({ length: 100 }, (_, i) => record(i)), count: 100, nextPageToken: "" };
    const { call } = policySetup(() => json(body));
    const res = await call("admin_query_audit_log", { from: 1_796_083_200_000, to: 1_796_169_600_000 });
    const page = JSON.parse(res.content[0].text);
    assert.ok(page.records.length < 100);
    assert.doesNotMatch(page.nextSteps, /nextPageToken: following it/);
    assert.match(page.nextSteps, /start again/);
  });

  test("a page that fits keeps its token and gets no nextSteps", async () => {
    const token = randomUUID();
    const { call } = policySetup(() => json({ records: [record(0)], count: 2, nextPageToken: token }));
    const res = await call("admin_query_audit_log", { from: 1_796_083_200_000, to: 1_796_169_600_000 });
    const page = JSON.parse(res.content[0].text);
    assert.equal(page.nextPageToken, token);
    assert.equal(page.nextSteps, undefined);
  });

  test("the description says a page that was cut has no nextPageToken", () => {
    const { descriptions } = setup();
    assert.match(descriptions.admin_query_audit_log, /keeps only the records that fit and has no nextPageToken/);
  });
});

describe("from and to in seconds are refused", () => {
  for (const name of ["admin_query_audit_log", "admin_get_violation_summary", "admin_export_audit_log"]) {
    test(`${name} refuses a 10-digit from or to and sends nothing`, async () => {
      for (const args of [{ from: 1_796_083_200 }, { to: 1_796_169_600 }, { from: 1_796_083_200, to: 1_796_169_600 }]) {
        const { sent, run } = setup();
        const out = await run(name, args);
        assert.equal(out.isError, true, JSON.stringify(args));
        assert.match(out.text, /looks like seconds since 1970, not milliseconds/);
        assert.match(out.text, /Nothing was queried/);
        assert.equal(sent.length, 0);
      }
      const { run } = setup();
      const out = await run(name, { from: 1_796_083_200 });
      assert.match(out.text, /as milliseconds it is 1970-01-21T/);
      assert.match(out.text, /1796083200000 if you meant 2026-12-01T00:00:00.000Z/);
    });
  }

  test("values outside the seconds range are sent", async () => {
    const { sent, run } = setup();
    await run("admin_get_data_flow_counters", { from: 999_999_999, to: 100_000_000_000 });
    assert.equal(sent[0].params.get("from"), "999999999");
    assert.equal(sent[0].params.get("to"), "100000000000");
  });

  test("a default from that falls in the seconds range is not refused: only given values are checked", async () => {
    // to is just above the seconds range, so the default from (7 days before) is below it; the caller didn't
    // pass it, so it can't be a value given in seconds.
    const { sent, run } = setup();
    const out = await run("admin_get_data_flow_counters", { to: 100_000_000_001 });
    assert.equal(out.isError, false, out.text);
    assert.equal(sent[0].params.get("from"), String(100_000_000_001 - DEFAULT_WINDOW_DAYS * DAY_MS));
  });

  test("a from later than now with to left out is refused as an empty window", async () => {
    const { sent, run } = setup();
    const out = await run("admin_get_data_flow_counters", { from: Date.now() + DAY_MS });
    assert.equal(out.isError, true);
    assert.match(out.text, /is later than to \(\d+\), so the time window is empty\. Nothing was queried\./);
    assert.equal(sent.length, 0);
  });

  test("both ends of the window are described in milliseconds with the 13-digit hint", () => {
    const { descriptions } = setup();
    assert.match(descriptions.admin_get_tools_breakdown, /13 digits for current dates; values that look like seconds are refused/);
    assert.match(timeParams.to.description ?? "", /13 digits for current dates/);
  });
});

describe("filters the API doesn't describe", () => {
  test("securityPoliciesFilter and hasIncidentsFilter don't state guesses as fact", () => {
    const { shapes } = setup();
    for (const name of ["admin_query_audit_log", "admin_export_audit_log"]) {
      const policies = (shapes[name].securityPoliciesFilter as z.ZodType).description ?? "";
      assert.match(policies, /Pass security policy IDs, from admin_list_security_policies/);
      assert.match(policies, /without saying whether it takes IDs or names/);
      const incidents = (shapes[name].hasIncidentsFilter as z.ZodType).description ?? "";
      assert.match(incidents, /which the API doesn't describe; true most likely keeps only queries that raised incidents/);
    }
  });
});
