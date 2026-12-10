/**
 * Tests for the wiring in src/index.ts: the server is started over stdio, as
 * an MCP client would start it, and its tools are listed and called under
 * each policy setting, persona and kind of credentials. Satori is a
 * placeholder address that is never called, or a fake on 127.0.0.1; nothing
 * else is reached.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { homedir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";

import type { SatoriClient } from "../src/satori-client.js";
import {
  TOOL_POLICIES,
  DEFAULT_POLICY_OPTIONS,
  annotationsFor,
  createPolicyRegistrar,
  type PolicyOptions,
} from "../src/tool-policy.js";
import { registerEveryModule } from "./support/tool-harness.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SERVER_ARGS = ["--import", "tsx", "src/index.ts"];

/** Only what the server needs. The SDK adds its own short list (HOME, LOGNAME,
 * PATH, SHELL, TERM, USER); no SATORI_* setting of this process reaches it.
 * The .invalid address can't resolve, so a change that made startup or
 * tools/list call Satori fails here instead of reaching a real host. */
function serverEnv(extra: Record<string, string> = {}): Record<string, string> {
  return {
    PATH: process.env.PATH ?? "",
    HOME: process.env.HOME ?? homedir(),
    SATORI_BASE_URL: "https://satori.example.invalid",
    SATORI_ACCOUNT_ID: "placeholder-account",
    ...extra,
  };
}

/** Start the server with these settings, run `use` against it and shut it down. */
async function withServer<T>(
  extra: Record<string, string>,
  use: (client: Client, stderr: () => string) => Promise<T>
): Promise<T> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: SERVER_ARGS,
    cwd: ROOT,
    env: serverEnv(extra),
    stderr: "pipe",
  });
  let stderr = "";
  transport.stderr?.on("data", (chunk) => (stderr += chunk));
  const client = new Client({ name: "entry-point-test", version: "0.0.0" });
  try {
    await client.connect(transport);
    return await use(client, () => stderr);
  } catch (err) {
    throw new Error(`${(err as Error).message}\nserver stderr:\n${stderr}`);
  } finally {
    await client.close();
  }
}

/**
 * The tools a server lists, with `registered`: the tool count in its startup
 * line, which is how many tools src/index.ts's policy registrar registered,
 * or undefined if the line never came.
 */
type Listing = Map<string, Tool> & { registered: number | undefined };

/** How long to wait for the startup line once tools/list has answered. */
const STARTUP_LINE_MS = 10_000;

async function listTools(client: Client, stderr: () => string): Promise<Listing> {
  const { tools } = await client.listTools();
  // The server writes the line once connected, but stderr is a separate pipe,
  // so the line can arrive after the list.
  const deadline = Date.now() + STARTUP_LINE_MS;
  let line: RegExpExecArray | null;
  while (!(line = /running \(.*\btools: (\d+),/.exec(stderr())) && Date.now() < deadline) await delay(10);
  return Object.assign(new Map(tools.map((t) => [t.name, t])), { registered: line ? Number(line[1]) : undefined });
}

const textOf = (result: CallToolResult) =>
  result.content.map((item) => (item.type === "text" ? item.text : "")).join("\n");

/** The tools the policy registrar lets through with the default settings. */
function defaultToolNames(): string[] {
  const names: string[] = [];
  const server = { registerTool: (name: string) => (names.push(name), {} as never) };
  const { registrar } = createPolicyRegistrar(server, DEFAULT_POLICY_OPTIONS);
  registerEveryModule(registrar, {} as SatoriClient);
  return names.sort();
}

/**
 * The tools a persona should list with admin writes off: sign-in, plus the
 * admin reads for "admin" or the data consumer's tools for "user".
 */
function personaToolNames(persona: "admin" | "user"): string[] {
  return Object.entries(TOOL_POLICIES)
    .filter(([, p]) =>
      p.scope === "auth" || (persona === "admin" ? p.scope === "admin" && p.effect === "read" : p.scope !== "admin")
    )
    .map(([name]) => name)
    .sort();
}

const isAdminWrite = (name: string) => TOOL_POLICIES[name].scope === "admin" && TOOL_POLICIES[name].effect !== "read";

function assertReadOnlyQuery(tools: Map<string, Tool>) {
  const query = tools.get("user_execute_query");
  assert.ok(query, "user_execute_query is not listed");
  assert.equal(query.annotations?.readOnlyHint, true);
  assert.equal(query.annotations?.destructiveHint, false);
  assert.match(query.description ?? "", /Read-only mode is on/);
  assert.doesNotMatch(query.description ?? "", /Read-only mode is off/);
}

/** Calls allowed per minute by default (DEFAULT_POLICY_OPTIONS.ratePerMinute). */
const READS_PER_MINUTE = 120;
const WRITES_PER_MINUTE = 20;
const QUERIES_PER_MINUTE = 30;

/** Call a tool `times` times in a row. */
async function callRepeatedly(client: Client, name: string, args: Record<string, unknown>, times: number) {
  const results: CallToolResult[] = [];
  for (let i = 0; i < times; i++) results.push((await client.callTool({ name, arguments: args })) as CallToolResult);
  return results;
}

/** The read tools called once the read budget is spent: one from each module that lists reads. */
const OTHER_READS = ["admin_list_datasets", "admin_query_audit_log", "user_browse_datasets"];

/** Exactly the last call is refused, with the limit of its class. */
function assertLastRefused(calls: CallToolResult[], limit: number, cls: string) {
  const refused = calls.filter((r) => /Rate limit reached/.test(textOf(r)));
  assert.equal(refused.length, 1, `${refused.length} of ${calls.length} calls were refused`);
  const last = calls.at(-1)!;
  assert.equal(last.isError, true);
  assert.match(textOf(last), new RegExp(`at most ${limit} ${cls} calls per minute`));
}

/** How long a server that should stop at startup may take, under load, before it is killed. */
const EXIT_BACKSTOP_MS = 45_000;

/** Start the server with these settings and no client, and wait for it to exit. */
async function startupExit(extra: Record<string, string>) {
  const child = spawn(process.execPath, SERVER_ARGS, {
    cwd: ROOT,
    env: serverEnv(extra),
    // No stdin, so a server that did start exits too instead of waiting for a client.
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => (stderr += chunk));
  const timer = setTimeout(() => child.kill("SIGKILL"), EXIT_BACKSTOP_MS);
  const [code, signal] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
    child.on("error", reject);
    child.on("exit", (c, s) => resolve([c, s]));
  }).finally(() => clearTimeout(timer));
  return { code, signal, stderr };
}

/**
 * SATORI_ACCOUNT_ID values pathSegment refuses, with the reason it gives.
 * ("../x" is accepted: it is sent percent-encoded, as one path segment.)
 */
const INVALID_ACCOUNT_IDS: Array<[string, RegExp]> = [
  ["..", /"\." and "\.\." are not allowed/],
  [".", /"\." and "\.\." are not allowed/],
  ["x".repeat(257), /must be 1-256 characters/],
  ["placeholder\u0007account", /control characters are not allowed/],
];

/** Total characters per result, set through SATORI_MAX_OUTPUT_CHARS for the capped servers. */
const OUTPUT_CAP = 50_000;
/** Characters kept per string value by default (DEFAULT_POLICY_OPTIONS.maxValueChars). */
const VALUE_CAP = 20_000;
const LONG_VALUE = 30_000;

/** The call is refused by the rate limit of its class. */
function assertRefused(result: CallToolResult, limit: number, cls: string, label: string) {
  assert.equal(result.isError, true, `${label} was not refused: ${textOf(result)}`);
  assert.match(textOf(result), new RegExp(`at most ${limit} ${cls} calls per minute`), label);
}

/**
 * List the tools, spend the read budget with user_auth_status, which answers
 * locally, then call `next`, a read from one of the persona's own modules.
 */
function listAndSpendReads(next: string) {
  return async (client: Client, stderr: () => string) => {
    const tools = await listTools(client, stderr);
    const reads = await callRepeatedly(client, "user_auth_status", {}, READS_PER_MINUTE + 1);
    const after = (await client.callTool({ name: next, arguments: {} })) as CallToolResult;
    return [tools, { reads, next, after }] as const;
  };
}

type SpentReads = { reads: CallToolResult[]; next: string; after: CallToolResult };

/**
 * SATORI_MAX_OUTPUT_CHARS for the audit log server: low enough that its page
 * (about 65,000 characters) must be cut, and far below the default 100,000.
 */
const AUDIT_CAP = 20_000;
const AUDIT_TOKEN = randomUUID();
/** One audit log page: 100 records of about 650 characters, with a token for the next page. */
const AUDIT_PAGE = {
  records: Array.from({ length: 100 }, (_, i) => ({
    id: `fake-record-${i}`,
    flow_timestamp: 1_796_083_200_000 + i,
    identity: { name: `someone-${i}@example.com` },
    query: { original_query: `SELECT ${"col, ".repeat(100)}id FROM orders WHERE n = ${i}` },
  })),
  count: 640,
  nextPageToken: AUDIT_TOKEN,
};

/**
 * A fake Satori on 127.0.0.1 that answers every request with `body`: by
 * default a dataset with values longer than the value cap, more of them than fit.
 */
async function fakeSatori(
  body: string = JSON.stringify({
    id: "fake-dataset",
    records: Array.from({ length: 8 }, (_, i) => ({ id: `fake-location-${i}`, description: "x".repeat(LONG_VALUE) })),
  })
) {
  const seen: string[] = [];
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${new URL(req.url ?? "/", "http://127.0.0.1").pathname}`);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    seen,
    stop: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

describe("src/index.ts over stdio", () => {
  let defaults: Listing;
  let rateLimited: {
    reads: CallToolResult[];
    writes: CallToolResult[];
    queries: CallToolResult[];
    otherReads: Array<[string, CallToolResult]>;
    otherWrite: CallToolResult;
  };
  let readWriteSql: Listing;
  let adminWrites: Listing;
  let capped: Array<[string, CallToolResult]>;
  let adminPersona: Listing;
  let adminPersonaReads: SpentReads;
  let userPersona: Listing;
  let userPersonaReads: SpentReads;
  let withUserToken: Listing;
  let withServiceAccount: Listing;
  let writesOff: Listing;
  let badAccountIds: Awaited<ReturnType<typeof startupExit>>[];
  let auditCapped: CallToolResult;
  let satori: Awaited<ReturnType<typeof fakeSatori>>;
  let auditSatori: Awaited<ReturnType<typeof fakeSatori>>;

  before(
    async () => {
      satori = await fakeSatori();
      auditSatori = await fakeSatori(JSON.stringify(AUDIT_PAGE));
      [
        [defaults, rateLimited],
        readWriteSql,
        adminWrites,
        capped,
        [adminPersona, adminPersonaReads],
        [userPersona, userPersonaReads],
        withUserToken,
        withServiceAccount,
        writesOff,
        badAccountIds,
        auditCapped,
      ] = await Promise.all([
        withServer({}, async (client, stderr) => {
          const tools = await listTools(client, stderr);
          // Each of these fails locally, with no credentials and the placeholder
          // address, so each can be called past its class's limit.
          const [reads, writes, queries] = await Promise.all([
            callRepeatedly(client, "user_auth_status", {}, READS_PER_MINUTE + 1),
            callRepeatedly(client, "user_login", {}, WRITES_PER_MINUTE + 1),
            callRepeatedly(
              client,
              "user_execute_query",
              { datasetId: "fake-dataset", sql: "SELECT 1" },
              QUERIES_PER_MINUTE + 1
            ),
          ]);
          // Then one more read from each module, and a write from the data
          // consumer's module after the sign-in tool spent the write budget. A
          // module with a budget of its own would let its call through.
          const otherReads: Array<[string, CallToolResult]> = [];
          for (const name of OTHER_READS) {
            otherReads.push([name, (await client.callTool({ name, arguments: {} })) as CallToolResult]);
          }
          const otherWrite = (await client.callTool({
            name: "user_request_access",
            arguments: { dataAccessRuleId: randomUUID(), datasetId: "fake-dataset" },
          })) as CallToolResult;
          return [tools, { reads, writes, queries, otherReads, otherWrite }] as const;
        }),
        withServer({ SATORI_SQL_READ_ONLY: "false" }, listTools),
        withServer({ SATORI_ENABLE_ADMIN_WRITES: "true" }, listTools),
        // The same dataset read on the default server and on each persona's,
        // so caps that depend on the persona fail.
        Promise.all(
          (
            [
              ["default", {}, "admin_get_dataset"],
              ["SATORI_PERSONA=admin", { SATORI_PERSONA: "admin" }, "admin_get_dataset"],
              ["SATORI_PERSONA=user", { SATORI_PERSONA: "user" }, "user_get_dataset_info"],
            ] as const
          ).map(([label, extra, name]) =>
            withServer(
              {
                ...extra,
                SATORI_BASE_URL: satori.url,
                SATORI_USER_TOKEN: randomUUID(),
                SATORI_MAX_OUTPUT_CHARS: String(OUTPUT_CAP),
              },
              async (client) =>
                [
                  label,
                  (await client.callTool({ name, arguments: { id: "fake-dataset" } })) as CallToolResult,
                ] as [string, CallToolResult]
            )
          )
        ),
        // The headless admin setup from the header of src/index.ts.
        withServer(
          {
            SATORI_PERSONA: "admin",
            SATORI_SERVICE_ACCOUNT_ID: randomUUID(),
            SATORI_SERVICE_ACCOUNT_KEY: randomUUID(),
          },
          listAndSpendReads("admin_list_datasets")
        ),
        // The analyst setup from the same header.
        withServer(
          { SATORI_PERSONA: "user", SATORI_USER_TOKEN: randomUUID() },
          listAndSpendReads("user_browse_datasets")
        ),
        withServer({ SATORI_USER_TOKEN: randomUUID() }, listTools),
        // A service account with the default persona, which also lists the data consumer's tools.
        withServer({ SATORI_SERVICE_ACCOUNT_ID: randomUUID(), SATORI_SERVICE_ACCOUNT_KEY: randomUUID() }, listTools),
        withServer({ SATORI_ENABLE_ADMIN_WRITES: "false" }, listTools),
        Promise.all(INVALID_ACCOUNT_IDS.map(([id]) => startupExit({ SATORI_ACCOUNT_ID: id }))),
        // An audit log page longer than a SATORI_MAX_OUTPUT_CHARS below the default.
        withServer(
          {
            SATORI_PERSONA: "admin",
            SATORI_BASE_URL: auditSatori.url,
            SATORI_USER_TOKEN: randomUUID(),
            SATORI_MAX_OUTPUT_CHARS: String(AUDIT_CAP),
          },
          async (client) =>
            (await client.callTool({
              name: "admin_query_audit_log",
              arguments: { from: 1_796_083_200_000, to: 1_796_169_600_000 },
            })) as CallToolResult
        ),
      ]);
    },
    { timeout: 60_000 }
  );
  after(async () => {
    await satori?.stop();
    await auditSatori?.stop();
  });

  /** Every server that lists its tools, with the policy settings it runs with. */
  const listings = (): Array<[string, Listing, PolicyOptions]> => [
    ["default", defaults, DEFAULT_POLICY_OPTIONS],
    ["SATORI_SQL_READ_ONLY=false", readWriteSql, { ...DEFAULT_POLICY_OPTIONS, readOnlySql: false }],
    ["SATORI_ENABLE_ADMIN_WRITES=true", adminWrites, { ...DEFAULT_POLICY_OPTIONS, allowAdminWrites: true }],
    ["SATORI_PERSONA=admin", adminPersona, DEFAULT_POLICY_OPTIONS],
    ["SATORI_PERSONA=user", userPersona, DEFAULT_POLICY_OPTIONS],
    ["user token", withUserToken, DEFAULT_POLICY_OPTIONS],
    ["service account", withServiceAccount, DEFAULT_POLICY_OPTIONS],
    ["SATORI_ENABLE_ADMIN_WRITES=false", writesOff, DEFAULT_POLICY_OPTIONS],
  ];

  test("by default no admin write tool is listed", () => {
    assert.deepEqual([...defaults.keys()].sort(), defaultToolNames());
    assert.deepEqual([...defaults.keys()].filter(isAdminWrite), []);
    assert.ok(defaults.has("admin_list_datasets"));
    assert.equal(defaults.has("admin_delete_dataset"), false);
  });

  test("every listed tool carries the policy's annotations, on every server", () => {
    // A tool registered on the server directly, past the policy registrar, has
    // none. Each persona registers its own modules, so each list is checked.
    for (const [label, tools, options] of listings()) {
      for (const [name, tool] of tools) {
        const policy = TOOL_POLICIES[name];
        assert.ok(policy, `${label}: ${name} has no policy`);
        assert.deepEqual(tool.annotations, annotationsFor(name, policy, options), `${label}: ${name}`);
      }
    }
  });

  test("the startup line counts every listed tool, on every server", () => {
    // The startup line counts the tools src/index.ts's registrar registered.
    // A module given a registrar of its own keeps its annotations but is left
    // out of that count. One whose tools are added to the count gets a rate
    // budget of its own, which the shared-budget tests below catch.
    for (const [label, tools] of listings()) {
      assert.equal(
        tools.registered,
        tools.size,
        `${label}: ${tools.size} tools listed, ${tools.registered ?? "no count"} in the startup line`
      );
    }
  });

  test("by default user_execute_query is read-only", () => {
    assertReadOnlyQuery(defaults);
  });

  test("SATORI_PERSONA=admin with a service account lists sign-in and the admin reads only", () => {
    assert.deepEqual([...adminPersona.keys()].filter(isAdminWrite), []);
    assert.deepEqual([...adminPersona.keys()].sort(), personaToolNames("admin"));
    assert.equal(adminPersona.has("user_execute_query"), false);
  });

  test("SATORI_PERSONA=user with a user token lists sign-in and the data consumer's tools only", () => {
    assert.deepEqual([...userPersona.keys()].filter((name) => name.startsWith("admin_")), []);
    assert.deepEqual([...userPersona.keys()].sort(), personaToolNames("user"));
    assertReadOnlyQuery(userPersona);
  });

  test("a user token turns on neither admin writes nor read-write SQL", () => {
    assert.deepEqual([...withUserToken.keys()].filter(isAdminWrite), []);
    assert.deepEqual([...withUserToken.keys()].sort(), defaultToolNames());
    assertReadOnlyQuery(withUserToken);
  });

  test("a service account turns on neither admin writes nor read-write SQL", () => {
    assert.deepEqual([...withServiceAccount.keys()].filter(isAdminWrite), []);
    assert.deepEqual([...withServiceAccount.keys()].sort(), defaultToolNames());
    assertReadOnlyQuery(withServiceAccount);
  });

  test("SATORI_ENABLE_ADMIN_WRITES=false keeps admin writes off", () => {
    assert.deepEqual([...writesOff.keys()].filter(isAdminWrite), []);
    assert.deepEqual([...writesOff.keys()].sort(), defaultToolNames());
    assertReadOnlyQuery(writesOff);
  });

  test("SATORI_SQL_READ_ONLY=false makes user_execute_query read-write", () => {
    const query = readWriteSql.get("user_execute_query")!;
    assert.equal(query.annotations?.readOnlyHint, false);
    assert.equal(query.annotations?.destructiveHint, true);
    assert.match(query.description ?? "", /Read-only mode is off/);
    assert.deepEqual([...readWriteSql.keys()].filter(isAdminWrite), []);
  });

  test("SATORI_ENABLE_ADMIN_WRITES=true lists the admin write tools", () => {
    assert.deepEqual([...adminWrites.keys()].sort(), Object.keys(TOOL_POLICIES).sort());
    assert.ok(adminWrites.has("admin_delete_dataset"));
    assert.ok(adminWrites.has("admin_approve_request"));
  });

  test("read calls are rate limited as the policy says", () => {
    assertLastRefused(rateLimited.reads, READS_PER_MINUTE, "read");
  });

  test("write calls are rate limited as the policy says", () => {
    // The calls before the limit reached the tool, which refused the placeholder address.
    assert.match(textOf(rateLimited.writes[0]), /works only when SATORI_BASE_URL is/);
    assertLastRefused(rateLimited.writes, WRITES_PER_MINUTE, "write");
  });

  test("every module shares the server's one read budget and one write budget", () => {
    for (const [name, result] of rateLimited.otherReads) assertRefused(result, READS_PER_MINUTE, "read", name);
    assertRefused(rateLimited.otherWrite, WRITES_PER_MINUTE, "write", "user_request_access");
  });

  test("the persona servers are rate limited as the policy says", () => {
    for (const [label, spent] of [
      ["SATORI_PERSONA=admin", adminPersonaReads],
      ["SATORI_PERSONA=user", userPersonaReads],
    ] as const) {
      assertLastRefused(spent.reads, READS_PER_MINUTE, "read");
      assertRefused(spent.after, READS_PER_MINUTE, "read", `${label}: ${spent.next}`);
    }
  });

  test("query calls are rate limited as the policy says", () => {
    // The calls before the limit reached the tool, which found nobody signed in.
    assert.match(textOf(rateLimited.queries[0]), /requires user authentication/);
    assertLastRefused(rateLimited.queries, QUERIES_PER_MINUTE, "query");
  });

  test("results are capped as the policy says, on the default and persona servers", () => {
    // Each tool reached the fake and nothing else.
    assert.deepEqual(satori.seen, Array(capped.length).fill("GET /api/v1/dataset/fake-dataset"));
    for (const [label, result] of capped) {
      assert.notEqual(result.isError, true, `${label}: ${textOf(result)}`);
      const texts = result.content.map((item) => (item.type === "text" ? item.text : ""));
      // Each long value is cut to the value cap...
      assert.match(texts[0], new RegExp(`… \\[truncated ${LONG_VALUE - VALUE_CAP} characters\\]`), label);
      // ...and the whole result to SATORI_MAX_OUTPUT_CHARS, notes included.
      assert.ok(texts.some((t) => t.startsWith("Output truncated: ")), `${label}: no truncation note`);
      const total = texts.reduce((n, t) => n + t.length, 0);
      assert.ok(total <= OUTPUT_CAP, `${label}: ${total} characters returned`);
    }
  });

  test("the audit tools fit a long page to SATORI_MAX_OUTPUT_CHARS themselves, so no record is skipped", () => {
    // src/index.ts passes the policy settings to registerAdminAuditTools. Without
    // them, the tool fits pages to the default 100,000 characters, this page
    // passes as it is, and the policy layer cuts it with its own note instead.
    assert.deepEqual(auditSatori.seen, ["GET /api/data-flow/placeholder-account/query"]);
    assert.notEqual(auditCapped.isError, true, textOf(auditCapped));
    const texts = auditCapped.content.map((item) => (item.type === "text" ? item.text : ""));
    const total = texts.reduce((n, t) => n + t.length, 0);
    assert.ok(total <= AUDIT_CAP, `${total} characters returned`);
    assert.ok(!texts.some((t) => t.startsWith("Output truncated")), "the policy layer cut the page");
    assert.ok(!texts.some((t) => t.includes(AUDIT_TOKEN)), "the token that would skip the cut records is returned");
    const page = JSON.parse(texts[0]);
    assert.ok(page.records.length > 0 && page.records.length < 100, `${page.records.length} records`);
    assert.equal("nextPageToken" in page, false);
    assert.match(page.nextSteps, new RegExp(`Only the first ${page.records.length} of the 100 records of this page fit`));
  });

  test("an invalid SATORI_ACCOUNT_ID stops the server with an error", () => {
    INVALID_ACCOUNT_IDS.forEach(([id, reason], i) => {
      const { code, signal, stderr } = badAccountIds[i];
      const label = JSON.stringify(id.length > 20 ? `${id.slice(0, 20)}…` : id);
      assert.equal(signal, null, `${label}: the server was still running after ${EXIT_BACKSTOP_MS / 1000} s\n${stderr}`);
      assert.notEqual(code, 0, `${label}: ${stderr}`);
      assert.match(stderr, /Invalid SATORI_ACCOUNT_ID/, `${label}: ${stderr}`);
      assert.match(stderr, reason, `${label}: ${stderr}`);
    });
  });
});
