/**
 * Wire-level tests for the PostgreSQL / Amazon Redshift executor. A fake
 * Postgres-wire server on localhost speaks TLS with a throwaway self-signed
 * certificate (trusted through SATORI_TLS_CA, so verification stays on),
 * records what the client sends, and answers like Redshift: SELECT completes
 * with no row count. It speaks both the simple and the extended query
 * protocol, and like PostgreSQL it refuses more than one statement in an
 * extended-protocol Parse. Nothing connects outside this machine.
 *
 * The last tests run user_execute_query itself against the fake server, with
 * a stub Satori client, to show that the handler's read-only setting and the
 * request's abort signal reach the database connection.
 *
 * Needs the openssl command to make the certificate; skipped without it.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import tls from "node:tls";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";

import { executeQuery, type QueryResult } from "../src/query-executors.js";
import { registerUserQueryTools } from "../src/tools/user-query.js";
import type { SatoriClient } from "../src/satori-client.js";

function haveOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

// ── Fake server ──────────────────────────────────────────────────────

type Behaviour =
  | "normal"
  | "refuse-set"
  | "refuse-begin"
  | "hang-set"
  | "hang-query"
  | "drop-query"
  | "deny-query"
  | "no-tls";

interface Seen {
  sni: string | null;
  startup: Record<string, string> | null;
  passwordMatched: boolean | null;
  /** Every statement, in order: simple Query text and extended Parse text. */
  queries: string[];
  /** Statements that came through the extended protocol (Parse). */
  parsed: string[];
  /** Set when the client's connection closes. */
  closed: boolean;
}

const freshSeen = (): Seen => ({ sni: null, startup: null, passwordMatched: null, queries: [], parsed: [], closed: false });

/** Statements the executor sends around the user's SQL; answered whatever the behaviour. */
const CONTROL = /^(SET |BEGIN|ROLLBACK$|SELECT 1$)/i;

const i32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};
const i16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeInt16BE(n);
  return b;
};
const msg = (type: string, body: Buffer) => Buffer.concat([Buffer.from(type), i32(body.length + 4), body]);
const cstr = (s: string) => Buffer.from(s + "\0");
const READY = msg("Z", Buffer.from("I"));

const COLUMNS: [string, number][] = [
  ["d", 1082], // date
  ["ts", 1114], // timestamp
  ["f", 701], // float8
  ["n", 23], // int4
];
const ROW = ["2024-01-01", "2024-01-01 00:00:00.123456", "NaN", "7"];

function rowDescription(): Buffer {
  return msg(
    "T",
    Buffer.concat([
      i16(COLUMNS.length),
      ...COLUMNS.map(([name, oid]) => Buffer.concat([cstr(name), i32(0), i16(0), i32(oid), i16(-1), i32(-1), i16(0)])),
    ])
  );
}

/** Data rows and a row-count-free CommandComplete, as Redshift sends for SELECT. */
function rowsAndComplete(rows: number): Buffer {
  const row = Buffer.concat([
    i16(ROW.length),
    ...ROW.map((v) => Buffer.concat([i32(Buffer.byteLength(v)), Buffer.from(v)])),
  ]);
  return Buffer.concat([...Array.from({ length: rows }, () => msg("D", row)), msg("C", cstr("SELECT"))]);
}

function resultSet(rows: number): Buffer {
  return Buffer.concat([rowDescription(), rowsAndComplete(rows), READY]);
}

const errorResponse = (code: string, message: string) =>
  msg("E", Buffer.from(`SERROR\0C${code}\0M${message}\0\0`));
/** How the Satori proxy refuses data the user holds no grant to (yet). */
const proxyDenial = () => errorResponse("42501", "Access to unauthorized data denied");

class FakeServer {
  behaviour: Behaviour = "normal";
  seen: Seen = freshSeen();
  private server: net.Server;
  private sockets = new Set<net.Socket>();

  constructor(private key: Buffer, private cert: Buffer, private password: string) {
    this.server = net.createServer((raw) => this.accept(raw));
  }

  listen(): Promise<number> {
    return new Promise((resolve) =>
      this.server.listen(0, "127.0.0.1", () => resolve((this.server.address() as net.AddressInfo).port))
    );
  }

  reset(behaviour: Behaviour): void {
    this.behaviour = behaviour;
    this.seen = freshSeen();
  }

  close(): Promise<void> {
    for (const s of this.sockets) s.destroy();
    return new Promise((resolve) => this.server.close(() => resolve()));
  }

  private accept(raw: net.Socket): void {
    this.sockets.add(raw);
    const seen = this.seen;
    raw.on("close", () => {
      this.sockets.delete(raw);
      seen.closed = true;
    });
    raw.on("error", () => {});
    raw.once("data", (first) => {
      if (first.length < 8 || first.readInt32BE(4) !== 80877103) {
        raw.destroy();
        return;
      }
      if (this.behaviour === "no-tls") {
        raw.write("N");
        raw.once("data", () => raw.destroy());
        return;
      }
      raw.write("S");
      const sock = new tls.TLSSocket(raw, { isServer: true, key: this.key, cert: this.cert });
      sock.on("secure", () => {
        this.seen.sni = (sock as tls.TLSSocket & { servername?: string }).servername || null;
      });
      sock.on("error", () => {});
      this.speak(sock);
    });
  }

  private speak(sock: tls.TLSSocket): void {
    let buf = Buffer.alloc(0);
    let started = false;
    // Extended protocol: after an error the server skips messages until Sync;
    // once a statement hangs it answers nothing more
    let skipping = false;
    let hung = false;
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        if (!started) {
          if (buf.length < 4 || buf.length < buf.readInt32BE(0)) return;
          const len = buf.readInt32BE(0);
          const parts = buf.subarray(8, len).toString("utf8").split("\0");
          const kv: Record<string, string> = {};
          for (let i = 0; i + 1 < parts.length; i += 2) if (parts[i]) kv[parts[i]] = parts[i + 1];
          this.seen.startup = kv;
          buf = buf.subarray(len);
          started = true;
          sock.write(msg("R", i32(3))); // AuthenticationCleartextPassword
          continue;
        }
        if (buf.length < 5 || buf.length < 1 + buf.readInt32BE(1)) return;
        const type = String.fromCharCode(buf[0]);
        const len = buf.readInt32BE(1);
        const body = buf.subarray(5, 1 + len);
        buf = buf.subarray(1 + len);
        if (type === "p") {
          this.seen.passwordMatched = body.toString("utf8").replace(/\0$/, "") === this.password;
          sock.write(Buffer.concat([msg("R", i32(0)), msg("K", Buffer.concat([i32(1), i32(2)])), READY]));
        } else if (type === "Q") {
          const sql = body.toString("utf8").replace(/\0$/, "");
          this.seen.queries.push(sql);
          if (/^SET /i.test(sql)) {
            if (this.behaviour === "hang-set") continue;
            sock.write(
              this.behaviour === "refuse-set"
                ? Buffer.concat([errorResponse("42501", "set not allowed"), READY])
                : Buffer.concat([msg("C", cstr("SET")), READY])
            );
          } else if (/^BEGIN/i.test(sql)) {
            sock.write(
              this.behaviour === "refuse-begin"
                ? Buffer.concat([errorResponse("0A000", "read-only transactions are not supported here"), READY])
                : Buffer.concat([msg("C", cstr("BEGIN")), READY])
            );
          } else if (/^ROLLBACK$/i.test(sql)) {
            sock.write(Buffer.concat([msg("C", cstr("ROLLBACK")), READY]));
          } else if (CONTROL.test(sql)) {
            sock.write(resultSet(1));
          } else if (this.behaviour === "hang-query") {
            continue;
          } else if (this.behaviour === "drop-query") {
            sock.destroy();
            return;
          } else if (this.behaviour === "deny-query") {
            sock.write(Buffer.concat([proxyDenial(), READY]));
          } else {
            sock.write(resultSet(3));
          }
        } else if (type === "P") {
          // Parse: statement name, query text, parameter types
          const nameEnd = body.indexOf(0);
          const textEnd = body.indexOf(0, nameEnd + 1);
          const sql = body.subarray(nameEnd + 1, textEnd).toString("utf8");
          this.seen.queries.push(sql);
          this.seen.parsed.push(sql);
          if (skipping || hung) continue;
          if (sql.replace(/;\s*$/, "").includes(";")) {
            // PostgreSQL's own refusal
            sock.write(errorResponse("42601", "cannot insert multiple commands into a prepared statement"));
            skipping = true;
          } else if (this.behaviour === "drop-query") {
            sock.destroy();
            return;
          } else if (this.behaviour === "deny-query") {
            sock.write(proxyDenial());
            skipping = true;
          } else {
            sock.write(msg("1", Buffer.alloc(0))); // ParseComplete
          }
        } else if (type === "B") {
          if (!skipping && !hung) sock.write(msg("2", Buffer.alloc(0))); // BindComplete
        } else if (type === "D") {
          if (!skipping && !hung) sock.write(rowDescription());
        } else if (type === "E") {
          if (skipping || hung) continue;
          if (this.behaviour === "hang-query") {
            hung = true;
            continue;
          }
          sock.write(rowsAndComplete(3));
        } else if (type === "S") {
          if (hung) continue;
          skipping = false;
          sock.write(READY);
        } else if (type === "X") {
          sock.end();
          return;
        }
      }
    });
  }
}

// ── Tests ────────────────────────────────────────────────────────────

describe("PostgreSQL / Redshift over the wire", { skip: haveOpenssl() ? false : "openssl not available" }, () => {
  const password = randomUUID();
  const creds = { username: "wire-user", password };
  let dir: string;
  let server: FakeServer;
  let port: number;
  let savedCa: string | undefined;
  let savedConsoleError: typeof console.error;
  const stderr: string[] = [];

  before(async () => {
    dir = mkdtempSync(join(tmpdir(), "pg-wire-"));
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"),
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
      ],
      { stdio: "ignore" }
    );
    server = new FakeServer(readFileSync(join(dir, "key.pem")), readFileSync(join(dir, "cert.pem")), password);
    port = await server.listen();
    savedCa = process.env.SATORI_TLS_CA;
    process.env.SATORI_TLS_CA = join(dir, "cert.pem");
    savedConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      stderr.push(args.map(String).join(" "));
    };
  });

  after(async () => {
    console.error = savedConsoleError;
    if (savedCa === undefined) delete process.env.SATORI_TLS_CA;
    else process.env.SATORI_TLS_CA = savedCa;
    await server.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const store = (type: string, extra: Record<string, unknown> = {}) => ({
    type,
    satoriHostname: "localhost",
    port,
    ...extra,
  });

  const RW = { readOnly: false } as const;
  const RO = { readOnly: true } as const;

  /** Poll until check() is true, or fail after ms. */
  async function until(check: () => boolean, ms = 3_000): Promise<void> {
    const start = Date.now();
    while (!check()) {
      if (Date.now() - start > ms) throw new Error("condition not reached");
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  // ── Read-write mode: today's behaviour ──

  test("Redshift: TLS with SNI, no startup timeout, SET first, values as text", async () => {
    server.reset("normal");
    const r = (await executeQuery(store("REDSHIFT", { database: "sales" }), creds, "SELECT d, ts, f, n FROM t", 2, RW)) as QueryResult;
    assert.equal(server.seen.sni, "localhost");
    assert.equal(server.seen.startup?.database, "sales");
    assert.equal(server.seen.startup?.user, "wire-user");
    assert.equal(server.seen.passwordMatched, true);
    assert.equal("statement_timeout" in (server.seen.startup ?? {}), false);
    assert.deepEqual(server.seen.queries, ["SET statement_timeout TO 60000", "SELECT d, ts, f, n FROM t"]);
    assert.deepEqual(server.seen.parsed, [], "read-write mode keeps the simple protocol");
    assert.equal(r.dataStore, "Amazon Redshift");
    assert.deepEqual(r.rows[0], { d: "2024-01-01", ts: "2024-01-01 00:00:00.123456", f: "NaN", n: 7 });
    assert.deepEqual([r.rowCount, r.returned, r.truncated], [3, 2, true]);
  });

  test("Redshift: a refused SET still runs the query", async () => {
    server.reset("refuse-set");
    stderr.length = 0;
    const r = (await executeQuery(store("REDSHIFT"), creds, "SELECT n FROM t", 10, RW)) as QueryResult;
    assert.equal(r.returned, 3);
    assert.equal(server.seen.startup?.database, "dev");
    assert.ok(stderr.some((l) => l.includes("refused SET statement_timeout")));
  });

  test("PostgreSQL: startup timeout, default database, no SET", async () => {
    server.reset("normal");
    const r = (await executeQuery(store("POSTGRESQL"), creds, "SELECT n FROM t", 10, RW)) as QueryResult;
    assert.equal(server.seen.startup?.statement_timeout, "60000");
    assert.equal(server.seen.startup?.database, "postgres");
    assert.deepEqual(server.seen.queries, ["SELECT n FROM t"]);
    assert.equal(r.dataStore, "PostgreSQL");
    assert.equal(r.rows[0].d, "2024-01-01");
  });

  test("a query that never answers times out and says the statement may still run", { timeout: 10_000 }, async () => {
    server.reset("hang-query");
    await assert.rejects(
      executeQuery(store("REDSHIFT"), creds, "SELECT pg_sleep(600)", 10, { ...RW, clientTimeoutMs: 300 }),
      /timed out after 0\.3 seconds.*may still be running.*writes may already have been applied/s
    );
  });

  test("a SET that never answers is covered by the same deadline", { timeout: 10_000 }, async () => {
    server.reset("hang-set");
    await assert.rejects(
      executeQuery(store("REDSHIFT"), creds, "SELECT n FROM t", 10, { ...RW, clientTimeoutMs: 300 }),
      /timed out/
    );
    assert.deepEqual(server.seen.queries, ["SET statement_timeout TO 60000"]);
  });

  test("a dropped connection fails the query without crashing the process", { timeout: 10_000 }, async () => {
    server.reset("drop-query");
    await assert.rejects(executeQuery(store("POSTGRESQL"), creds, "SELECT n FROM t", 10, RW));
    await new Promise((r) => setTimeout(r, 50)); // let any late 'error' event fire
  });

  test("a server that won't do TLS is refused", async () => {
    server.reset("no-tls");
    await assert.rejects(executeQuery(store("REDSHIFT"), creds, "SELECT n FROM t", 10, RO), /SSL|TLS/i);
    assert.equal(server.seen.startup, null);
  });

  test("read-write: cancelling mid-query warns that writes may have applied", { timeout: 10_000 }, async () => {
    server.reset("hang-query");
    const controller = new AbortController();
    const run = executeQuery(store("POSTGRESQL"), creds, "SELECT pg_sleep(600)", 10, { ...RW, signal: controller.signal });
    await until(() => server.seen.queries.includes("SELECT pg_sleep(600)"));
    controller.abort();
    await assert.rejects(run, /^Error: Query cancelled\. .*writes may already have been applied/s);
    await until(() => server.seen.closed);
  });

  // ── Read-only mode ──

  test("PostgreSQL read-only: BEGIN READ ONLY, SELECT 1, the SQL over the extended protocol, ROLLBACK", async () => {
    server.reset("normal");
    const sql = "SELECT d, ts, f, n FROM t";
    const r = (await executeQuery(store("POSTGRESQL", { database: "sales" }), creds, sql, 2, RO)) as QueryResult;
    assert.equal(server.seen.sni, "localhost");
    assert.equal(server.seen.passwordMatched, true);
    assert.deepEqual(server.seen.queries, ["BEGIN READ ONLY", "SELECT 1", sql, "ROLLBACK"]);
    assert.deepEqual(server.seen.parsed, [sql], "the user's SQL goes through Parse");
    // Rows still stream through the type parsers, and the row cap still holds
    assert.equal(r.dataStore, "PostgreSQL");
    assert.deepEqual(r.rows[0], { d: "2024-01-01", ts: "2024-01-01 00:00:00.123456", f: "NaN", n: 7 });
    assert.deepEqual(r.fields, ["d", "ts", "f", "n"]);
    assert.deepEqual([r.rowCount, r.returned, r.truncated], [3, 2, true]);
  });

  test("Redshift read-only: SET, BEGIN READ ONLY, the SQL over the extended protocol, ROLLBACK", async () => {
    server.reset("normal");
    const r = (await executeQuery(store("REDSHIFT"), creds, "SELECT n FROM t", 10, RO)) as QueryResult;
    assert.deepEqual(server.seen.queries, ["SET statement_timeout TO 60000", "BEGIN READ ONLY", "SELECT n FROM t", "ROLLBACK"]);
    assert.deepEqual(server.seen.parsed, ["SELECT n FROM t"]);
    assert.equal(r.returned, 3);
  });

  test("Redshift read-only: a refused SET is still tolerated", async () => {
    server.reset("refuse-set");
    const r = (await executeQuery(store("REDSHIFT"), creds, "SELECT n FROM t", 10, RO)) as QueryResult;
    assert.equal(r.returned, 3);
    assert.deepEqual(server.seen.queries, ["SET statement_timeout TO 60000", "BEGIN READ ONLY", "SELECT n FROM t", "ROLLBACK"]);
  });

  test("read-only: a multi-statement string is refused by the server", async () => {
    server.reset("normal");
    const sql = "SELECT 1; DELETE FROM t";
    await assert.rejects(
      executeQuery(store("POSTGRESQL"), creds, sql, 10, RO),
      /cannot insert multiple commands into a prepared statement/
    );
    assert.deepEqual(server.seen.parsed, [sql]);
    assert.deepEqual(server.seen.queries, ["BEGIN READ ONLY", "SELECT 1", sql, "ROLLBACK"]);
  });

  for (const type of ["POSTGRESQL", "REDSHIFT"]) {
    test(`${type} read-only: a refused BEGIN READ ONLY refuses the query`, async () => {
      server.reset("refuse-begin");
      await assert.rejects(
        executeQuery(store(type), creds, "SELECT n FROM t", 10, RO),
        /refused BEGIN READ ONLY \(read-only transactions are not supported here\), so the query was not run/
      );
      assert.deepEqual(server.seen.parsed, [], "the user's SQL is never sent");
      assert.equal(server.seen.queries.at(-1), "BEGIN READ ONLY");
    });
  }

  test("read-only: a timeout says the statement can't change data", { timeout: 10_000 }, async () => {
    server.reset("hang-query");
    await assert.rejects(
      executeQuery(store("POSTGRESQL"), creds, "SELECT pg_sleep(600)", 10, { ...RO, clientTimeoutMs: 300 }),
      /timed out after 0\.3 seconds.*until the server's own timeout stops it, but it runs in a read-only transaction, so it can't change data.*Narrow the query/s
    );
  });

  test("read-only: aborting mid-query closes the connection and rejects quickly", { timeout: 10_000 }, async () => {
    server.reset("hang-query");
    const controller = new AbortController();
    const sql = "SELECT pg_sleep(600)";
    const run = executeQuery(store("POSTGRESQL"), creds, sql, 10, { ...RO, signal: controller.signal });
    run.catch(() => {});
    await until(() => server.seen.parsed.includes(sql));
    const abortedAt = Date.now();
    controller.abort();
    await assert.rejects(run, /^Error: Query cancelled\. .*until the server's own timeout stops it, but it runs in a read-only transaction, so it can't change data/s);
    assert.ok(Date.now() - abortedAt < 1_000, `took ${Date.now() - abortedAt} ms`);
    await until(() => server.seen.closed);
    assert.ok(!server.seen.queries.includes("ROLLBACK"), "nothing more is sent on the hung connection");
  });

  test("an already-aborted signal never opens a connection (executor)", async () => {
    server.reset("normal");
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      executeQuery(store("POSTGRESQL"), creds, "SELECT n FROM t", 10, { ...RO, signal: controller.signal }),
      /cancelled before it was sent/
    );
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(server.seen.startup, null);
    assert.equal(server.seen.sni, null);
  });

  // ── user_execute_query end to end ──

  const DATASET = "00000000-0000-4000-8000-0000000000e1";
  type Handler = (
    args: Record<string, unknown>,
    extra: { signal?: AbortSignal }
  ) => Promise<{ content: { text: string }[]; isError?: boolean }>;

  /**
   * user_execute_query registered against a stub Satori client whose only
   * data store is the fake server. options is passed through as given, so
   * undefined exercises the default. sinceRequestMs is how long ago access
   * was requested (null: never), which decides whether denials are retried.
   */
  function userExecuteQuery(options?: { readOnlySql: boolean }, sinceRequestMs: number | null = null) {
    const client = {
      getCurrentUserId: async () => "user-1",
      getDatasetAccessDetails: async () => ({
        name: "Demo",
        availableAccessRules: [],
        pendingRequest: null,
        instantAccessRule: { accessLevel: "READ_ONLY", timeLimit: { shouldExpire: false } },
      }),
      getDatasetConnectionDetails: async () => ({
        id: DATASET,
        dataStores: [store("POSTGRESQL", { id: "store-pg", database: "sales" })],
        includeLocations: [],
      }),
      getUserCredentials: async () => creds,
      msSinceAccessRequested: () => sinceRequestMs,
    };
    let handler: Handler | undefined;
    const registrar = {
      tool: (name: string, ...rest: unknown[]) => {
        if (name === "user_execute_query") handler = rest[rest.length - 1] as Handler;
      },
    };
    const register = registerUserQueryTools as (...args: unknown[]) => void;
    register(registrar, client as unknown as SatoriClient, ...(options === undefined ? [] : [options]));
    return async (sql: string, signal?: AbortSignal) => {
      const res = await handler!({ datasetId: DATASET, sql }, { signal });
      return { isError: res.isError === true, text: res.content[0].text };
    };
  }

  for (const options of [undefined, { readOnlySql: true }]) {
    test(`handler: ${options ? "readOnlySql true" : "the default"} runs the SQL in a read-only transaction`, async () => {
      server.reset("normal");
      const sql = "SELECT d, ts, f, n FROM t";
      const r = await userExecuteQuery(options)(sql);
      assert.equal(r.isError, false, r.text);
      assert.equal(JSON.parse(r.text).returned, 3);
      assert.equal(server.seen.startup?.database, "sales");
      assert.deepEqual(server.seen.queries, ["BEGIN READ ONLY", "SELECT 1", sql, "ROLLBACK"]);
      assert.deepEqual(server.seen.parsed, [sql], "the SQL goes through the extended protocol");
    });
  }

  test("handler: readOnlySql false sends only the SQL, over the simple protocol", async () => {
    server.reset("normal");
    const sql = "SELECT n FROM t";
    const r = await userExecuteQuery({ readOnlySql: false })(sql);
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(server.seen.queries, [sql]);
    assert.deepEqual(server.seen.parsed, []);
  });

  test("handler: refused SQL never reaches the database", async () => {
    server.reset("normal");
    const r = await userExecuteQuery()("SELECT 1; DELETE FROM t");
    assert.equal(r.isError, true);
    assert.match(r.text, /This SQL was not run: it has more than one statement/);
    assert.equal(server.seen.startup, null, "no connection was opened");
  });

  test("handler: cancelling the tool call closes the connection", { timeout: 10_000 }, async () => {
    server.reset("hang-query");
    const controller = new AbortController();
    const sql = "SELECT n FROM big_view";
    const result = userExecuteQuery()(sql, controller.signal);
    await until(() => server.seen.parsed.includes(sql));
    const abortedAt = Date.now();
    controller.abort();
    const r = await result;
    assert.equal(r.isError, true);
    assert.match(r.text, /Query cancelled\. .*read-only transaction, so it can't change data/s);
    assert.ok(Date.now() - abortedAt < 1_000, `took ${Date.now() - abortedAt} ms`);
    await until(() => server.seen.closed);
  });

  // A fresh grant makes the handler retry the proxy's denial every 2 seconds;
  // a cancel during that wait must end the call there, not at the next attempt
  test("handler: cancelling while a fresh grant's denial is retried stops at once", { timeout: 10_000 }, async () => {
    server.reset("deny-query");
    const controller = new AbortController();
    const sql = "SELECT n FROM t";
    const result = userExecuteQuery(undefined, 1_000)(sql, controller.signal);
    // The first attempt was denied and its connection closed: now it waits
    await until(() => server.seen.parsed.includes(sql) && server.seen.closed);
    const abortedAt = Date.now();
    controller.abort();
    const r = await result;
    assert.equal(r.isError, true);
    assert.match(r.text, /Access to unauthorized data denied/);
    assert.ok(Date.now() - abortedAt < 1_000, `took ${Date.now() - abortedAt} ms`);
    assert.deepEqual(server.seen.parsed, [sql], "no second attempt");
  });
});
