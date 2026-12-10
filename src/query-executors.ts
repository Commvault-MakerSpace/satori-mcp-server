/**
 * SQL query executors for the data store types this server connects to
 * directly through the Satori proxy: PostgreSQL, Amazon Redshift, MySQL /
 * MariaDB and SQL Server. Snowflake and Databricks are not queried here — see
 * vendor-mcp.ts, which hands those off to the vendors' own MCP servers.
 *
 * Each executor receives the raw connection-details and credentials objects
 * returned by the Satori API (getDatasetConnectionDetails + getUserCredentials)
 * and resolves field names defensively, since the exact shape can vary.
 *
 * All results are normalised to the same QueryResult shape so callers don't
 * need to care which backend ran the query.
 *
 * Memory safety: every executor streams rows and keeps at most maxRows, so a
 * large result set cannot exhaust server memory. PostgreSQL, Redshift and
 * MySQL read every row and discard those past maxRows, so rowCount is the
 * total. Only SQL Server stops reading at the cap; its rowCount is then null.
 *
 * TLS: certificate verification is ON by default. If the Satori proxy
 * presents a certificate your Node trust store doesn't know, either point
 * SATORI_TLS_CA at the proxy's CA bundle (PEM file) or set
 * SATORI_TLS_INSECURE to 1, true or yes (in any case) to turn verification off.
 *
 * Read-only mode (QueryOptions.readOnly): the statement runs inside a
 * read-only transaction that is always rolled back, on one connection:
 *   PostgreSQL  BEGIN READ ONLY; SELECT 1; the SQL; ROLLBACK
 *   Redshift    BEGIN READ ONLY; the SQL; ROLLBACK
 *   MySQL       SET SESSION TRANSACTION READ ONLY; START TRANSACTION READ ONLY;
 *               the SQL; ROLLBACK
 *   SQL Server  BEGIN TRANSACTION; SET XACT_ABORT ON; the SQL; ROLLBACK
 * SQL Server has no read-only transaction, so there it is only a rollback
 * guard; the statement check in sql-guard.ts is the main control. PostgreSQL
 * and Redshift get the SQL through the extended protocol, and MySQL with
 * multipleStatements off, so the database refuses a second statement. If
 * any setup step fails, the query is not run.
 *
 * Cancellation (QueryOptions.signal): the call rejects at once and the
 * connection is closed. SQL Server is also sent a cancel for the statement.
 *
 * Timeouts (QueryOptions.clientTimeoutMs): PostgreSQL and Redshift get a 60 s
 * statement timeout on the server and a 70 s deadline here behind it. MySQL
 * gets no server-side timeout, so a 60 s deadline here is the limit. When a
 * deadline passes, the call rejects and the connection is closed.
 */

import { readFileSync } from "fs";
import pg from "pg";
import type { ClientConfig, CustomTypesConfig, QueryConfig } from "pg";
import mysql from "mysql2";
import type { ConnectionOptions as MySqlConnectionOptions } from "mysql2";
import mssql from "mssql";

import { quoteServerValue } from "./tools/shared.js";

const { Client: PgClient, Query: PgQuery } = pg;

// ── Shared types ─────────────────────────────────────────────────────

export const MAX_ROWS_HARD_LIMIT = 500;

export interface QueryResult {
  dataStore: string;
  /** Total rows produced by the query; null when unknown (stream stopped early). */
  rowCount: number | null;
  returned: number;
  truncated: boolean;
  fields: string[];
  rows: Record<string, unknown>[];
}

export interface UnsupportedResult {
  error: string;
  detectedType: string;
  connectionDetails: Record<string, unknown>;
}

/** Options for one query run. Exported for tests. */
export interface QueryOptions {
  /**
   * Run the statement in a read-only transaction (a rolled-back transaction
   * on SQL Server) and refuse it if that can't be set up.
   */
  readOnly: boolean;
  /** Aborting it stops the query: the call rejects and the connection closes. */
  signal?: AbortSignal;
  /**
   * How long the call waits before giving up: 70 s by default on PostgreSQL
   * and Redshift, 60 s on MySQL. SQL Server uses its own request timeout.
   */
  clientTimeoutMs?: number;
}

// ── Stopping a query ─────────────────────────────────────────────────

const CANCELLED_BEFORE_SEND = "Query cancelled before it was sent to the database.";

/** What happened to a statement this server stopped waiting for. */
function stopCaution(readOnly: boolean, kind: ExecutorKind): string {
  if (kind === "mssql") {
    return readOnly
      ? "This server asked SQL Server to stop the statement and closed the connection. The " +
          "statement passed the read-only check and its transaction is rolled back, so it can't change data."
      : "This server asked SQL Server to stop the statement and closed the connection, but any " +
          "writes made before it stopped may already have been applied. Check before retrying.";
  }
  // PostgreSQL and Redshift stop it at their statement_timeout; MySQL gets none
  const until = kind === "mysql" ? "until it finishes" : "until the server's own timeout stops it";
  return readOnly
    ? "This server stopped waiting and closed the connection. The statement may keep running " +
        `on the server ${until}, but it runs in a read-only transaction, so it can't change data.`
    : "This server stopped waiting and closed the connection, but the statement may still be " +
        "running on the server, and any writes may already have been applied. Check before retrying.";
}

function cancelledError(readOnly: boolean, kind: ExecutorKind): Error {
  return new Error(`Query cancelled. ${stopCaution(readOnly, kind)}`);
}

/**
 * A promise that rejects when the signal aborts (at once if it already has)
 * and otherwise never settles. dispose() removes the listener. The promise
 * is always handled, so a rejection nobody races is not reported as unhandled.
 */
function whenAborted(
  signal: AbortSignal | undefined,
  makeError: () => Error,
  onAbort?: () => void
): { promise: Promise<never>; dispose: () => void } {
  let dispose = () => {};
  const promise = new Promise<never>((_, reject) => {
    if (!signal) return;
    const listener = () => {
      try {
        onAbort?.();
      } finally {
        reject(makeError());
      }
    };
    if (signal.aborted) {
      listener();
      return;
    }
    signal.addEventListener("abort", listener, { once: true });
    dispose = () => signal.removeEventListener("abort", listener);
  });
  promise.catch(() => {});
  return { promise, dispose };
}

/**
 * A call's deadline: a promise that rejects with a timeout error once ms have
 * passed, after calling onTimeout, and otherwise never settles. dispose()
 * clears the timer. Like whenAborted, the promise is always handled. The
 * server may not have stopped the statement, so the error says so.
 */
function whenTimedOut(
  ms: number,
  readOnly: boolean,
  kind: ExecutorKind,
  onTimeout?: () => void
): { promise: Promise<never>; dispose: () => void } {
  let timer: NodeJS.Timeout | undefined;
  const promise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      try {
        onTimeout?.();
      } finally {
        const next = readOnly ? " Narrow the query (add filters or a LIMIT) before retrying." : "";
        reject(new Error(`Query timed out after ${ms / 1000} seconds. ${stopCaution(readOnly, kind)}${next}`));
      }
    }, ms);
  });
  promise.catch(() => {});
  return { promise, dispose: () => clearTimeout(timer) };
}

/** Wait for a promise, but no longer than ms; it keeps running after that. */
async function settleWithin(promise: Promise<unknown>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([
    promise.then(
      () => {},
      () => {}
    ),
    new Promise<void>((resolve) => {
      timer = setTimeout(resolve, ms);
    }),
  ]);
  clearTimeout(timer);
}

/** The error for a read-only setup step that failed: the query is not run. */
function readOnlySetupError(
  store: string,
  step: string,
  err: unknown,
  guard = "a read-only transaction"
): Error {
  const detail = err instanceof Error ? err.message : String(err);
  return new Error(
    `${store} refused ${step} (${detail}), so the query was not run: in read-only mode this ` +
      `server runs SQL only inside ${guard}. Try again; if it keeps failing, ask a Satori admin ` +
      "to check this data store's proxy settings."
  );
}

// ── TLS configuration ────────────────────────────────────────────────

export interface TlsConfig {
  rejectUnauthorized: boolean;
  ca?: string;
}

let warnedInsecure = false;

/**
 * Resolve TLS settings from the environment. Verification is ON by default.
 *   SATORI_TLS_CA        — path to a PEM CA bundle to trust (for proxies
 *                          with a private CA)
 *   SATORI_TLS_INSECURE  — 1, true or yes, in any case, turns certificate
 *                          verification off; any other value leaves it on
 * Exported for tests; pass a custom env to avoid touching process.env.
 */
export function resolveTlsConfig(
  env: Record<string, string | undefined> = process.env
): TlsConfig {
  const insecure = /^(1|true|yes)$/i.test(env.SATORI_TLS_INSECURE ?? "");
  let ca: string | undefined;
  if (env.SATORI_TLS_CA) {
    try {
      ca = readFileSync(env.SATORI_TLS_CA, "utf8");
    } catch (err) {
      throw new Error(
        `Cannot read SATORI_TLS_CA file '${env.SATORI_TLS_CA}': ${(err as Error).message}`
      );
    }
  }
  if (insecure && !warnedInsecure) {
    warnedInsecure = true;
    console.error(
      "[satori-mcp] WARNING: SATORI_TLS_INSECURE is set — TLS certificate " +
        "verification for database connections is disabled."
    );
  }
  return { rejectUnauthorized: !insecure, ca };
}

// ── Field-name resolution helpers ────────────────────────────────────

function str(conn: Record<string, unknown>, ...keys: string[]): string {
  for (const k of keys) {
    if (conn[k] != null && conn[k] !== "") return String(conn[k]);
  }
  return "";
}

function num(conn: Record<string, unknown>, fallback: number, ...keys: string[]): number {
  for (const k of keys) {
    const v = Number(conn[k]);
    if (!isNaN(v) && v > 0) return v;
  }
  return fallback;
}

export function resolveUser(creds: Record<string, unknown>): string {
  return str(creds, "dbUser", "username", "user", "login");
}

export function resolvePassword(creds: Record<string, unknown>): string {
  return str(creds, "dbPassword", "password", "pass", "token");
}

export function resolveHost(conn: Record<string, unknown>): string {
  return str(conn, "satoriHostname", "host", "proxyHost", "satoriFqdn", "server", "hostname");
}

export function resolveDatabase(conn: Record<string, unknown>): string {
  return str(conn, "database", "db", "dbName", "catalog", "initialCatalog");
}

/** The data store's type, upper-cased; "" when none of the known fields is set. */
export function resolveDataStoreType(conn: Record<string, unknown>): string {
  return str(conn, "type", "dataStoreType", "dbType", "datastoreType").toUpperCase();
}

/**
 * The databases a dataset covers on one data store, read from the include
 * locations in its connection details. Empty when the dataset covers the whole
 * data store or its locations name no database. Pure; exported for tests.
 */
export function databasesInScope(envelope: Record<string, unknown>, dataStoreId: unknown): string[] {
  const locations = Array.isArray(envelope.includeLocations) ? envelope.includeLocations : [];
  const names = new Set<string>();
  for (const raw of locations) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const loc = raw as Record<string, unknown>;
    if (loc.dataStoreId !== dataStoreId) continue;
    const path = Array.isArray(loc.locationPath) && loc.locationPath.length > 0 ? loc.locationPath : null;
    const legacy =
      loc.location && typeof loc.location === "object" && !Array.isArray(loc.location)
        ? (loc.location as Record<string, unknown>)
        : null;
    if (!path && !legacy) return []; // a location with no path covers the whole data store
    const first = path?.[0] as Record<string, unknown> | undefined;
    if (first && String(first.type ?? "").toUpperCase() === "DATABASE") {
      if (typeof first.name === "string" && first.name) names.add(first.name);
    } else if (!path && typeof legacy?.db === "string" && legacy.db) {
      names.add(legacy.db);
    }
  }
  return [...names];
}

// ── PostgreSQL and Amazon Redshift ────────────────────────────────────
// Redshift speaks the Postgres wire protocol, so both use the pg driver. They
// differ in their defaults and in how the statement timeout is set.

export type PgDialect = "postgres" | "redshift";

const STATEMENT_TIMEOUT_MS = 60_000;
/** Client-side backstop in case the server-side statement timeout never took effect. */
const CLIENT_TIMEOUT_MS = 70_000;

const PG_DIALECTS: Record<PgDialect, { port: number; database: string; label: string }> = {
  postgres: { port: 5432, database: "postgres", label: "PostgreSQL" },
  // Redshift's own defaults, for provisioned clusters and Serverless alike
  redshift: { port: 5439, database: "dev", label: "Amazon Redshift" },
};

/** The database a connection uses when nothing names one. */
export function defaultPgDatabase(dialect: PgDialect): string {
  return PG_DIALECTS[dialect].database;
}

// pg turns DATE and TIMESTAMP values into JavaScript Dates in this host's
// local time zone, so they shift in the JSON result, and it cuts microseconds.
// Return them as the database's own text instead. Floats that aren't finite
// (NaN, Infinity) would become null in JSON, so they stay as text too, and
// NUMERIC arrays stay as text like scalar NUMERIC so they keep their precision.
const RAW_TEXT_OIDS = new Set([
  1082, // date
  1114, // timestamp
  1184, // timestamptz
]);
const TEXT_ARRAY_OIDS = new Set([
  1182, // date[]
  1115, // timestamp[]
  1185, // timestamptz[]
  1231, // numeric[]
]);
const FLOAT_OIDS = new Set([700, 701]); // float4, float8
const FLOAT_ARRAY_OIDS = new Set([1021, 1022]); // float4[], float8[]

function parseFiniteFloat(value: string): number | string {
  const n = parseFloat(value);
  return Number.isFinite(n) ? n : value;
}

function mapFloats(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(mapFloats);
  return typeof value === "string" ? parseFiniteFloat(value) : value;
}

/** Type parsers for every pg client this server opens. Exported for tests. */
export const pgTypeParsers: CustomTypesConfig = {
  getTypeParser: ((oid: number, format?: "text" | "binary") => {
    if (format !== "binary") {
      // pg's text[] (OID 1009) parser splits an array literal into its elements
      // as text; the typings only list scalar type ids, hence the cast
      const textArray = (
        pg.types.getTypeParser as unknown as (oid: number, format: string) => (v: string) => unknown
      )(1009, "text");
      if (RAW_TEXT_OIDS.has(oid)) return (value: string) => value;
      if (TEXT_ARRAY_OIDS.has(oid)) return textArray;
      if (FLOAT_OIDS.has(oid)) return parseFiniteFloat;
      if (FLOAT_ARRAY_OIDS.has(oid)) return (value: string) => mapFloats(textArray(value));
    }
    return pg.types.getTypeParser(oid, format ?? "text");
  }) as CustomTypesConfig["getTypeParser"],
};

/**
 * The pg client settings for one connection. Exported for tests; pass tls to
 * avoid reading the environment.
 */
export function buildPgConfig(
  conn: Record<string, unknown>,
  creds: Record<string, unknown>,
  dialect: PgDialect,
  tls: TlsConfig = resolveTlsConfig()
): ClientConfig {
  const d = PG_DIALECTS[dialect];
  return {
    host: resolveHost(conn),
    port: num(conn, d.port, "port", "proxyPort"),
    // Default when neither the data store nor the dataset names a database
    database: resolveDatabase(conn) || d.database,
    user: resolveUser(creds),
    password: resolvePassword(creds),
    ssl: { rejectUnauthorized: tls.rejectUnauthorized, ...(tls.ca ? { ca: tls.ca } : {}) },
    connectionTimeoutMillis: 15_000,
    // PostgreSQL takes the timeout as a startup parameter. Redshift documents
    // it as a session (SET) or parameter-group setting, not as a startup
    // parameter, so prepareSession sets it after connecting instead.
    ...(dialect === "postgres" ? { statement_timeout: STATEMENT_TIMEOUT_MS } : {}),
    types: pgTypeParsers,
  };
}

/**
 * Session setup right after connecting. On Redshift this sets the statement
 * timeout with SET. If the proxy or cluster refuses it, the query still runs,
 * and the client-side deadline still limits how long the call waits.
 * Exported for tests.
 */
export async function prepareSession(
  client: { query(sql: string): Promise<unknown> },
  dialect: PgDialect
): Promise<void> {
  if (dialect !== "redshift") return;
  try {
    await client.query(`SET statement_timeout TO ${STATEMENT_TIMEOUT_MS}`);
  } catch (err) {
    console.error(
      `[satori-mcp] Redshift refused SET statement_timeout (${(err as Error).message}); ` +
        "relying on the client-side timeout."
    );
  }
}

/** End a pg client without letting a stuck server hold up the result. */
async function endPgClient(client: pg.Client): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([
    client.end().catch(() => {}),
    new Promise<void>((resolve) => {
      timer = setTimeout(resolve, 2_000);
    }),
  ]);
  clearTimeout(timer);
}

/** The part of a pg client a session uses. Exported for tests. */
export interface PgSessionClient {
  query(text: string): Promise<unknown>;
  query(query: InstanceType<typeof PgQuery>): unknown;
}

/**
 * Start the read-only transaction, before the user's SQL. On PostgreSQL the
 * SELECT 1 takes the transaction's first snapshot, after which it can no
 * longer be switched to read-write. Any failure refuses the query.
 * Exported for tests.
 */
export async function beginReadOnlyPg(client: PgSessionClient, dialect: PgDialect): Promise<void> {
  const steps = dialect === "postgres" ? ["BEGIN READ ONLY", "SELECT 1"] : ["BEGIN READ ONLY"];
  for (const step of steps) {
    try {
      await client.query(step);
    } catch (err) {
      throw readOnlySetupError(PG_DIALECTS[dialect].label, step, err);
    }
  }
}

/**
 * Run the user's SQL as one streamed query. In "extended" mode it goes
 * through the extended protocol, where the server refuses more than one
 * statement.
 */
function streamPgQuery(
  client: PgSessionClient,
  dialect: PgDialect,
  sql: string,
  maxRows: number,
  mode: "simple" | "extended"
): Promise<QueryResult> {
  // Submittable Query with a 'row' listener: pg then emits rows instead of
  // accumulating them internally, so memory stays bounded at maxRows. (pg's
  // own query_timeout would set a callback and switch accumulation back on,
  // hence the deadline in executePg.)
  return new Promise<QueryResult>((resolve, reject) => {
    const rows: Record<string, unknown>[] = [];
    let seen = 0;
    // pg supports queryMode but its type definitions don't list it
    const extended: QueryConfig & { queryMode: "extended" } = { text: sql, queryMode: "extended" };
    const query = mode === "extended" ? new PgQuery(extended) : new PgQuery(sql);
    query.on("row", (row) => {
      seen++;
      if (seen <= maxRows) rows.push(row as Record<string, unknown>);
    });
    query.on("error", reject);
    // For multi-statement SQL (simple protocol only) pg passes an array here;
    // the ?? fallbacks then report combined row counts and first-statement
    // fields. Redshift sends no row count for SELECT, so rowCount falls back
    // to the rows seen.
    query.on("end", (result) => {
      resolve({
        dataStore: PG_DIALECTS[dialect].label,
        rowCount: result?.rowCount ?? seen,
        returned: rows.length,
        truncated: seen > maxRows,
        fields: result?.fields?.map((f) => f.name) ?? (rows[0] ? Object.keys(rows[0]) : []),
        rows,
      });
    });
    client.query(query);
  });
}

/**
 * Everything sent on one connected pg client: the session setup, the read-only
 * transaction when asked for, the user's SQL, and the ROLLBACK. Exported for
 * tests.
 */
export async function runPgSession(
  client: PgSessionClient,
  dialect: PgDialect,
  sql: string,
  maxRows: number,
  readOnly: boolean
): Promise<QueryResult> {
  await prepareSession(client, dialect);
  if (!readOnly) return streamPgQuery(client, dialect, sql, maxRows, "simple");
  await beginReadOnlyPg(client, dialect);
  try {
    return await streamPgQuery(client, dialect, sql, maxRows, "extended");
  } finally {
    // The connection is closed right after, which also ends the transaction,
    // so a failed ROLLBACK (on a connection already closed) changes nothing
    await client.query("ROLLBACK").catch(() => {});
  }
}

async function executePg(
  dialect: PgDialect,
  conn: Record<string, unknown>,
  creds: Record<string, unknown>,
  sql: string,
  maxRows: number,
  { readOnly, signal, clientTimeoutMs = CLIENT_TIMEOUT_MS }: QueryOptions
): Promise<QueryResult> {
  if (signal?.aborted) throw new Error(CANCELLED_BEFORE_SEND);
  const config = buildPgConfig(conn, creds, dialect);
  if (!config.host || !config.user || !config.password) {
    // The host, database and user come from Satori's answers (the database may be the caller's): quoted, as
    // the tools quote Satori's values, and cut at 256 characters, as IDs and database names are.
    const shown = (v: unknown) => (v === undefined || v === null || v === "" ? "(none)" : quoteServerValue(v, 256));
    throw new Error(
      `Incomplete connection info — host=${shown(config.host)}, database=${shown(config.database)}, ` +
        `user=${shown(config.user)}. Ensure the dataset is accessible and valid credentials exist.`
    );
  }

  const client = new PgClient(config);
  // A connection dropped outside a query surfaces as a client 'error' event;
  // without a listener it would crash the whole server. Queries in flight
  // still get the error through their own listeners.
  client.on("error", (err) =>
    console.error(`[satori-mcp] ${PG_DIALECTS[dialect].label} connection error: ${err.message}`)
  );
  const cancelled = whenAborted(signal, () => cancelledError(readOnly, dialect));
  try {
    const connecting = client.connect();
    connecting.catch(() => {});
    await Promise.race([connecting, cancelled.promise]);
  } catch (err) {
    cancelled.dispose();
    // Cancelled while connecting: close the half-open connection
    if (signal?.aborted) await endPgClient(client);
    throw err;
  }

  // One deadline covers the session setup and the query. When it passes, the
  // call stops waiting and the connection is closed (pg sends no cancel).
  const deadline = whenTimedOut(clientTimeoutMs, readOnly, dialect);

  try {
    const session = runPgSession(client, dialect, sql, maxRows, readOnly);
    // Keeps running after a timeout or cancel until the closed connection fails it
    session.catch(() => {});
    return await Promise.race([session, deadline.promise, cancelled.promise]);
  } finally {
    cancelled.dispose();
    deadline.dispose();
    await endPgClient(client);
  }
}

// ── MySQL / MariaDB ───────────────────────────────────────────────────
// Uses the callback API: the promise wrapper buffers whole result sets,
// while query() as an event emitter streams rows one at a time.

/**
 * How long a MySQL call waits, from start to finish, before giving up. Not
 * mysql2's own query timeout: that only reports an error and leaves the
 * statement at the head of the connection's queue, so a ROLLBACK or COM_QUIT
 * sent after it would wait until the server finished it.
 */
const MYSQL_TIMEOUT_MS = 60_000;

/** A streamed mysql2 query, as far as a session uses it. */
interface MySqlQueryEmitter {
  on(event: string, listener: (...args: never[]) => void): MySqlQueryEmitter;
}

/** The part of a mysql2 connection a session uses. Exported for tests. */
export interface MySqlSessionConnection {
  query(sql: string, callback: (err: Error | null) => void): unknown;
  query(options: { sql: string }): MySqlQueryEmitter;
}

/** Run one statement of our own and wait for it. */
function mysqlStatement(connection: MySqlSessionConnection, sql: string): Promise<void> {
  return new Promise((resolve, reject) => {
    connection.query(sql, (err) => (err ? reject(err) : resolve()));
  });
}

function streamMySqlQuery(connection: MySqlSessionConnection, sql: string, maxRows: number): Promise<QueryResult> {
  return new Promise<QueryResult>((resolve, reject) => {
    const rows: Record<string, unknown>[] = [];
    let fields: string[] = [];
    let seen = 0;
    // Note: for SQL errors mysql2 emits 'error' AND then 'end' on the query
    // emitter — the code below relies on first-settle-wins. No per-query
    // timeout: runMySqlConnection's deadline bounds the whole call.
    connection
      .query({ sql })
      .on("fields", (flds: unknown) => {
        // mysql2 types this as a single FieldPacket, but the runtime emits the
        // field-packet array per result set (undefined for OK-packet results)
        const list = (flds as { name: string }[] | undefined) ?? [];
        fields = list.map((f) => f.name);
      })
      .on("result", (row: unknown) => {
        // Non-SELECT statements emit a single OkPacket here rather than rows
        seen++;
        if (seen <= maxRows) rows.push(row as Record<string, unknown>);
      })
      .on("error", reject)
      .on("end", () =>
        resolve({
          dataStore: "MySQL / MariaDB",
          rowCount: seen,
          returned: rows.length,
          truncated: seen > maxRows,
          fields,
          rows,
        })
      );
  });
}

/**
 * Everything sent on one MySQL connection: the read-only setup when asked
 * for, the user's SQL, and the ROLLBACK. The session setting keeps the
 * session read-only even after a statement that commits implicitly; the
 * transaction setting covers the statement itself. Nothing here times out;
 * runMySqlConnection's deadline bounds it. Exported for tests.
 */
export async function runMySqlSession(
  connection: MySqlSessionConnection,
  sql: string,
  maxRows: number,
  readOnly: boolean
): Promise<QueryResult> {
  if (!readOnly) return streamMySqlQuery(connection, sql, maxRows);
  for (const step of ["SET SESSION TRANSACTION READ ONLY", "START TRANSACTION READ ONLY"]) {
    try {
      await mysqlStatement(connection, step);
    } catch (err) {
      // A dead connection is reported as itself, not as a refusal
      if ((err as { fatal?: boolean }).fatal) throw err;
      throw readOnlySetupError("MySQL / MariaDB", step, err);
    }
  }
  try {
    return await streamMySqlQuery(connection, sql, maxRows);
  } finally {
    // Reached only once the statement has stopped running (it has no timeout
    // of its own), so the ROLLBACK never queues behind it. The connection is
    // closed right after, which also ends the transaction.
    await mysqlStatement(connection, "ROLLBACK").catch(() => {});
  }
}

/**
 * The mysql2 connection settings for one connection. Exported for tests; pass
 * tls to avoid reading the environment.
 */
export function buildMySqlConfig(
  conn: Record<string, unknown>,
  creds: Record<string, unknown>,
  tls: TlsConfig = resolveTlsConfig()
): MySqlConnectionOptions {
  return {
    host: resolveHost(conn),
    port: num(conn, 3306, "port", "proxyPort"),
    database: resolveDatabase(conn) || undefined,
    user: resolveUser(creds),
    password: resolvePassword(creds),
    ssl: {
      rejectUnauthorized: tls.rejectUnauthorized,
      // mysql2 skips hostname verification unless verifyIdentity is set —
      // chain-of-trust alone would accept any cert from a trusted CA
      verifyIdentity: tls.rejectUnauthorized,
      ...(tls.ca ? { ca: tls.ca } : {}),
    },
    // The Satori proxy authenticates with mysql_clear_password; safe here
    // because the ssl option above makes mysql2 refuse non-TLS connections
    enableCleartextPlugin: true,
    connectTimeout: 15_000,
    // One statement per query: the server refuses 'SELECT 1; DELETE ...'.
    // This is mysql2's default; it is set here so it stays that way.
    multipleStatements: false,
  };
}

/** The part of a mysql2 connection one call uses. Exported for tests. */
export interface MySqlCallConnection extends MySqlSessionConnection {
  on(event: "error", listener: (err: Error) => void): unknown;
  destroy(): void;
  end(callback: () => void): void;
  /** The socket. mysql2 sets it, but its typings leave it out. */
  stream?: { destroy(): void };
}

/**
 * Close a mysql2 connection at once, sending nothing more. mysql2's destroy()
 * only half-closes the socket: until the other side closes too (a server
 * busy with the statement, or a proxy that keeps it open), the socket stays
 * open and rows the server still sends keep being read. Destroying the
 * socket as well closes it here and now.
 */
function closeMySqlNow(connection: MySqlCallConnection): void {
  connection.destroy();
  connection.stream?.destroy();
}

/**
 * One call on a mysql2 connection that is open or opening: the session, raced
 * against connection errors, cancellation and the deadline, then the
 * connection closed. Exported for tests.
 */
export async function runMySqlConnection(
  connection: MySqlCallConnection,
  sql: string,
  maxRows: number,
  {
    readOnly,
    signal,
    clientTimeoutMs = MYSQL_TIMEOUT_MS,
  }: Pick<QueryOptions, "readOnly" | "signal" | "clientTimeoutMs">
): Promise<QueryResult> {
  // Fatal connection-level errors (refused, TLS rejection, handshake
  // failure, connection lost) surface on the Connection, not the query
  // emitter — without this listener they crash the process.
  const failed = new Promise<never>((_, reject) => connection.on("error", reject));
  failed.catch(() => {});
  // mysql2 has no cancel; closing the connection is all it can do
  const cancelled = whenAborted(signal, () => cancelledError(readOnly, "mysql"), () => closeMySqlNow(connection));
  // One deadline covers connecting, the read-only setup, the query and the
  // ROLLBACK. mysql2 runs one command at a time, so on a timeout the
  // connection is closed rather than ended: nothing more is sent, and in
  // read-only mode closing it ends the transaction without a commit.
  const deadline = whenTimedOut(clientTimeoutMs, readOnly, "mysql", () => closeMySqlNow(connection));

  try {
    const session = runMySqlSession(connection, sql, maxRows, readOnly);
    session.catch(() => {});
    return await Promise.race([session, failed, cancelled.promise, deadline.promise]);
  } finally {
    cancelled.dispose();
    deadline.dispose();
    // end() calls back once COM_QUIT is sent, which waits for any command
    // still running (at once if the connection is already closed); don't let
    // cleanup hold the result
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        closeMySqlNow(connection);
        resolve();
      }, 2_000);
      connection.end(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

async function executeMySql(
  conn: Record<string, unknown>,
  creds: Record<string, unknown>,
  sql: string,
  maxRows: number,
  options: QueryOptions
): Promise<QueryResult> {
  if (options.signal?.aborted) throw new Error(CANCELLED_BEFORE_SEND);
  const connection = mysql.createConnection(buildMySqlConfig(conn, creds));
  return runMySqlConnection(connection, sql, maxRows, options);
}

// ── SQL Server ────────────────────────────────────────────────────────

/** A streamed mssql request, as far as a session uses it. */
export interface MssqlSessionRequest {
  stream: boolean;
  on(event: string, listener: (...args: any[]) => void): unknown;
  query(sql: string): unknown;
  batch(sql: string): Promise<unknown>;
  cancel(): unknown;
}

/** An mssql Transaction, as far as a session uses it. */
export interface MssqlSessionTransaction {
  begin(): Promise<unknown>;
  request(): MssqlSessionRequest;
  rollback(): Promise<unknown>;
}

/** Where a session gets its requests: the connection pool. Exported for tests. */
export interface MssqlSessionTarget {
  request(): MssqlSessionRequest;
  transaction(): MssqlSessionTransaction;
}

/**
 * Stream the user's batch. Settles only once the request is done, also
 * after a cancel, so a transaction can be rolled back right after.
 */
function streamMssqlQuery(
  request: MssqlSessionRequest,
  sql: string,
  maxRows: number,
  readOnly: boolean,
  signal: AbortSignal | undefined
): Promise<QueryResult> {
  return new Promise<QueryResult>((resolve, reject) => {
    if (signal?.aborted) {
      reject(cancelledError(readOnly, "mssql"));
      return;
    }
    request.stream = true;

    const rows: Record<string, unknown>[] = [];
    let fields: string[] = [];
    let seen = 0;
    let recordsets = 0;
    let failure: Error | null = null;
    let cancelReason: "row-cap" | "multi-result" | "abort" | null = null;

    const cancelOnce = (reason: "row-cap" | "multi-result" | "abort") => {
      if (!cancelReason) {
        cancelReason = reason;
        request.cancel();
      }
    };
    // A cancel sends SQL Server an Attention, which stops the statement
    const onAbort = () => cancelOnce("abort");
    signal?.addEventListener("abort", onAbort, { once: true });

    request.on("recordset", (columns: Record<string, unknown>) => {
      recordsets++;
      if (recordsets === 1) {
        fields = Object.keys(columns);
      } else {
        // Only the first result set is returned — rows from later sets
        // would share one fields list and corrupt the metadata
        cancelOnce("multi-result");
      }
    });
    request.on("row", (row: Record<string, unknown>) => {
      if (recordsets > 1) return;
      seen++;
      if (seen <= maxRows) {
        rows.push(row);
      } else {
        cancelOnce("row-cap"); // stop the stream — we already have a full page
      }
    });
    request.on("error", (err: Error & { code?: string }) => {
      if (!cancelReason) {
        failure ??= err;
      } else if (err.code !== "ECANCEL") {
        // Our own cancel() surfaces as ECANCEL; anything else after cancel
        // is a real connection problem — log it, but the collected page is
        // still valid
        console.error(`[satori-mcp] mssql error after cancel: ${err.message}`);
      }
    });
    // In stream mode mssql emits 'done' after every request, failed or not
    request.on("done", () => {
      signal?.removeEventListener("abort", onAbort);
      if (cancelReason === "abort") {
        reject(cancelledError(readOnly, "mssql"));
      } else if (failure) {
        reject(failure);
      } else {
        resolve({
          dataStore: "SQL Server",
          // After a row-cap cancel the total is unknown; a multi-result
          // cancel happens at the set boundary, so seen is set 1's full count
          rowCount: cancelReason === "row-cap" ? null : seen,
          returned: rows.length,
          // multi-result counts as truncated: a whole second result set was dropped
          truncated: seen > maxRows || cancelReason === "multi-result",
          fields,
          rows,
        });
      }
    });
    request.query(sql);
  });
}

/**
 * Everything sent for one SQL Server query. In read-only mode the batch runs
 * on one connection held by a transaction, with XACT_ABORT on, and the
 * transaction is always rolled back. SQL Server has no read-only
 * transaction, so this only undoes changes; the statement check is the main
 * control. Settles once the request is done and rolled back. Exported for tests.
 */
export async function runMssqlSession(
  target: MssqlSessionTarget,
  sql: string,
  maxRows: number,
  { readOnly, signal }: Pick<QueryOptions, "readOnly" | "signal">
): Promise<QueryResult> {
  if (!readOnly) return streamMssqlQuery(target.request(), sql, maxRows, readOnly, signal);
  const guard = "a transaction that is always rolled back";
  const tx = target.transaction();
  try {
    await tx.begin();
  } catch (err) {
    throw readOnlySetupError("SQL Server", "BEGIN TRANSACTION", err, guard);
  }
  try {
    try {
      await tx.request().batch("SET XACT_ABORT ON");
    } catch (err) {
      throw readOnlySetupError("SQL Server", "SET XACT_ABORT ON", err, guard);
    }
    return await streamMssqlQuery(tx.request(), sql, maxRows, readOnly, signal);
  } finally {
    // After an error or a cancel, XACT_ABORT may already have rolled it back
    await tx.rollback().catch(() => {});
  }
}

/** The part of an mssql ConnectionPool one call uses. Exported for tests. */
export interface MssqlCallPool extends MssqlSessionTarget {
  connect(): Promise<unknown>;
  close(): Promise<unknown>;
}

/**
 * One call on a per-call mssql pool: connect, the session, both raced
 * against cancellation, then the pool closed. Exported for tests.
 */
export async function runMssqlPool(
  pool: MssqlCallPool,
  sql: string,
  maxRows: number,
  { readOnly, signal }: Pick<QueryOptions, "readOnly" | "signal">
): Promise<QueryResult> {
  const cancelled = whenAborted(signal, () => cancelledError(readOnly, "mssql"));
  const connecting = pool.connect();
  connecting.catch(() => {});
  try {
    await Promise.race([connecting, cancelled.promise]);
  } catch (err) {
    cancelled.dispose();
    // Cancelled while connecting: a pool can't be closed mid-connect, so close it after
    if (signal?.aborted) connecting.then(() => pool.close()).catch(() => {});
    throw err;
  }

  const session = runMssqlSession(pool, sql, maxRows, { readOnly, signal });
  session.catch(() => {});
  try {
    return await Promise.race([session, cancelled.promise]);
  } finally {
    cancelled.dispose();
    // The pool closes once the session has finished (after a cancel, once SQL
    // Server has acknowledged it); don't hold the result for long waiting
    await settleWithin(
      session.then(
        () => pool.close(),
        () => pool.close()
      ),
      2_000
    );
  }
}

async function executeMssql(
  conn: Record<string, unknown>,
  creds: Record<string, unknown>,
  sql: string,
  maxRows: number,
  options: QueryOptions
): Promise<QueryResult> {
  if (options.signal?.aborted) throw new Error(CANCELLED_BEFORE_SEND);
  const tls = resolveTlsConfig();
  // Per-call pool — mssql.connect() would reuse a module-global pool, which
  // silently ignores a second caller's config and breaks under concurrency.
  const pool = new mssql.ConnectionPool({
    server: resolveHost(conn),
    port: num(conn, 1433, "port", "proxyPort"),
    database: resolveDatabase(conn),
    user: resolveUser(creds),
    password: resolvePassword(creds),
    options: {
      encrypt: true,
      trustServerCertificate: !tls.rejectUnauthorized,
      connectTimeout: 15_000,
      requestTimeout: 60_000,
      ...(tls.ca ? { cryptoCredentialsDetails: { ca: tls.ca } } : {}),
    },
  });
  return runMssqlPool(
    {
      connect: () => pool.connect(),
      close: () => pool.close(),
      request: () => pool.request(),
      transaction: () => new mssql.Transaction(pool),
    },
    sql,
    maxRows,
    options
  );
}

// ── Dispatcher ────────────────────────────────────────────────────────

export type ExecutorKind = "postgres" | "redshift" | "mysql" | "mssql";

/** Map a raw Satori data-store type string onto an executor. Pure — exported for tests. */
export function classifyDataStoreType(raw: string): ExecutorKind | null {
  // Normalise separators so POSTGRESQL, POSTGRE_SQL, etc. all match
  const t = raw.toUpperCase().replace(/[_\s-]/g, "");
  if (t.includes("REDSHIFT")) return "redshift";
  if (t.includes("POSTGRES") || t === "PG") return "postgres";
  if (t.includes("MYSQL") || t.includes("MARIADB")) return "mysql";
  if (
    t.includes("MSSQL") ||
    t.includes("SQLSERVER") ||
    t.includes("MICROSOFTSQLSERVER") ||
    t.includes("AZURESQL")
  ) {
    return "mssql";
  }
  return null;
}

const EXECUTORS: Record<
  ExecutorKind,
  (
    conn: Record<string, unknown>,
    creds: Record<string, unknown>,
    sql: string,
    maxRows: number,
    options: QueryOptions
  ) => Promise<QueryResult>
> = {
  postgres: (conn, creds, sql, maxRows, options) =>
    executePg("postgres", conn, creds, sql, maxRows, options),
  redshift: (conn, creds, sql, maxRows, options) =>
    executePg("redshift", conn, creds, sql, maxRows, options),
  mysql: executeMySql,
  mssql: executeMssql,
};

const SUPPORTED_TYPES = ["PostgreSQL", "Amazon Redshift", "MySQL / MariaDB", "SQL Server"];

export const SUPPORTED_TYPES_STRING = SUPPORTED_TYPES.join(", ");

/** The Satori proxy's denial for data the caller holds no grant to. */
const PROXY_DENIAL_RE = /Access to unauthorized data denied/i;

/**
 * The Satori proxy learns about a new grant a few seconds after it's issued
 * and denies queries in between. Retry that denial while the grant is fresh;
 * any other error, or a denial on an older grant, surfaces at once.
 */
export async function retryWhileGrantPropagates<T>(
  run: () => Promise<T>,
  grantIsFresh: boolean,
  { attempts = 5, delayMs = 2_000, signal }: { attempts?: number; delayMs?: number; signal?: AbortSignal } = {}
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await run();
    } catch (err) {
      const denied = err instanceof Error && PROXY_DENIAL_RE.test(err.message);
      if (!grantIsFresh || !denied || attempt >= attempts || signal?.aborted) throw err;
      // Wait before the next attempt, unless the call is cancelled meanwhile
      const stop = whenAborted(signal, () => err as Error);
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([new Promise((resolve) => (timer = setTimeout(resolve, delayMs))), stop.promise]);
      } finally {
        clearTimeout(timer);
        stop.dispose();
      }
    }
  }
}

export async function executeQuery(
  conn: Record<string, unknown>,
  creds: Record<string, unknown>,
  sql: string,
  maxRows: number,
  // Read-only unless the caller says otherwise
  options: QueryOptions = { readOnly: true }
): Promise<QueryResult | UnsupportedResult> {
  const kind = classifyDataStoreType(resolveDataStoreType(conn));
  if (kind) {
    return EXECUTORS[kind](conn, creds, sql, maxRows, options);
  }
  return unsupportedStoreResult(conn);
}

/**
 * The answer for a data store type with no executor here. Runs nothing. The
 * type comes from Satori's answer, so the message quotes it on one line and
 * cut, as the tools quote Satori's values (quoteServerValue).
 */
export function unsupportedStoreResult(conn: Record<string, unknown>): UnsupportedResult {
  const raw = resolveDataStoreType(conn);
  return {
    error:
      `Data store type ${raw ? quoteServerValue(raw) : "(unknown)"} is not supported for direct query execution. ` +
      `Supported types: ${SUPPORTED_TYPES_STRING}. ` +
      "To query it, connect with your own client: user_my_connection_details gives the host and port, " +
      "and the Satori data portal shows your temporary username and password.",
    detectedType: raw,
    connectionDetails: conn,
  };
}
