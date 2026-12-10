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
import mysql from "mysql2";
import mssql from "mssql";
import { quoteServerValue } from "./tools/shared.js";
const { Client: PgClient, Query: PgQuery } = pg;
// ── Shared types ─────────────────────────────────────────────────────
export const MAX_ROWS_HARD_LIMIT = 500;
// ── Stopping a query ─────────────────────────────────────────────────
const CANCELLED_BEFORE_SEND = "Query cancelled before it was sent to the database.";
/** What happened to a statement this server stopped waiting for. */
function stopCaution(readOnly, kind) {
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
function cancelledError(readOnly, kind) {
    return new Error(`Query cancelled. ${stopCaution(readOnly, kind)}`);
}
/**
 * A promise that rejects when the signal aborts (at once if it already has)
 * and otherwise never settles. dispose() removes the listener. The promise
 * is always handled, so a rejection nobody races is not reported as unhandled.
 */
function whenAborted(signal, makeError, onAbort) {
    let dispose = () => { };
    const promise = new Promise((_, reject) => {
        if (!signal)
            return;
        const listener = () => {
            try {
                onAbort?.();
            }
            finally {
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
    promise.catch(() => { });
    return { promise, dispose };
}
/**
 * A call's deadline: a promise that rejects with a timeout error once ms have
 * passed, after calling onTimeout, and otherwise never settles. dispose()
 * clears the timer. Like whenAborted, the promise is always handled. The
 * server may not have stopped the statement, so the error says so.
 */
function whenTimedOut(ms, readOnly, kind, onTimeout) {
    let timer;
    const promise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            try {
                onTimeout?.();
            }
            finally {
                const next = readOnly ? " Narrow the query (add filters or a LIMIT) before retrying." : "";
                reject(new Error(`Query timed out after ${ms / 1000} seconds. ${stopCaution(readOnly, kind)}${next}`));
            }
        }, ms);
    });
    promise.catch(() => { });
    return { promise, dispose: () => clearTimeout(timer) };
}
/** Wait for a promise, but no longer than ms; it keeps running after that. */
async function settleWithin(promise, ms) {
    let timer;
    await Promise.race([
        promise.then(() => { }, () => { }),
        new Promise((resolve) => {
            timer = setTimeout(resolve, ms);
        }),
    ]);
    clearTimeout(timer);
}
/** The error for a read-only setup step that failed: the query is not run. */
function readOnlySetupError(store, step, err, guard = "a read-only transaction") {
    const detail = err instanceof Error ? err.message : String(err);
    return new Error(`${store} refused ${step} (${detail}), so the query was not run: in read-only mode this ` +
        `server runs SQL only inside ${guard}. Try again; if it keeps failing, ask a Satori admin ` +
        "to check this data store's proxy settings.");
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
export function resolveTlsConfig(env = process.env) {
    const insecure = /^(1|true|yes)$/i.test(env.SATORI_TLS_INSECURE ?? "");
    let ca;
    if (env.SATORI_TLS_CA) {
        try {
            ca = readFileSync(env.SATORI_TLS_CA, "utf8");
        }
        catch (err) {
            throw new Error(`Cannot read SATORI_TLS_CA file '${env.SATORI_TLS_CA}': ${err.message}`);
        }
    }
    if (insecure && !warnedInsecure) {
        warnedInsecure = true;
        console.error("[satori-mcp] WARNING: SATORI_TLS_INSECURE is set — TLS certificate " +
            "verification for database connections is disabled.");
    }
    return { rejectUnauthorized: !insecure, ca };
}
// ── Field-name resolution helpers ────────────────────────────────────
function str(conn, ...keys) {
    for (const k of keys) {
        if (conn[k] != null && conn[k] !== "")
            return String(conn[k]);
    }
    return "";
}
function num(conn, fallback, ...keys) {
    for (const k of keys) {
        const v = Number(conn[k]);
        if (!isNaN(v) && v > 0)
            return v;
    }
    return fallback;
}
export function resolveUser(creds) {
    return str(creds, "dbUser", "username", "user", "login");
}
export function resolvePassword(creds) {
    return str(creds, "dbPassword", "password", "pass", "token");
}
export function resolveHost(conn) {
    return str(conn, "satoriHostname", "host", "proxyHost", "satoriFqdn", "server", "hostname");
}
export function resolveDatabase(conn) {
    return str(conn, "database", "db", "dbName", "catalog", "initialCatalog");
}
/** The data store's type, upper-cased; "" when none of the known fields is set. */
export function resolveDataStoreType(conn) {
    return str(conn, "type", "dataStoreType", "dbType", "datastoreType").toUpperCase();
}
/**
 * The databases a dataset covers on one data store, read from the include
 * locations in its connection details. Empty when the dataset covers the whole
 * data store or its locations name no database. Pure; exported for tests.
 */
export function databasesInScope(envelope, dataStoreId) {
    const locations = Array.isArray(envelope.includeLocations) ? envelope.includeLocations : [];
    const names = new Set();
    for (const raw of locations) {
        if (!raw || typeof raw !== "object" || Array.isArray(raw))
            continue;
        const loc = raw;
        if (loc.dataStoreId !== dataStoreId)
            continue;
        const path = Array.isArray(loc.locationPath) && loc.locationPath.length > 0 ? loc.locationPath : null;
        const legacy = loc.location && typeof loc.location === "object" && !Array.isArray(loc.location)
            ? loc.location
            : null;
        if (!path && !legacy)
            return []; // a location with no path covers the whole data store
        const first = path?.[0];
        if (first && String(first.type ?? "").toUpperCase() === "DATABASE") {
            if (typeof first.name === "string" && first.name)
                names.add(first.name);
        }
        else if (!path && typeof legacy?.db === "string" && legacy.db) {
            names.add(legacy.db);
        }
    }
    return [...names];
}
const STATEMENT_TIMEOUT_MS = 60_000;
/** Client-side backstop in case the server-side statement timeout never took effect. */
const CLIENT_TIMEOUT_MS = 70_000;
const PG_DIALECTS = {
    postgres: { port: 5432, database: "postgres", label: "PostgreSQL" },
    // Redshift's own defaults, for provisioned clusters and Serverless alike
    redshift: { port: 5439, database: "dev", label: "Amazon Redshift" },
};
/** The database a connection uses when nothing names one. */
export function defaultPgDatabase(dialect) {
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
function parseFiniteFloat(value) {
    const n = parseFloat(value);
    return Number.isFinite(n) ? n : value;
}
function mapFloats(value) {
    if (Array.isArray(value))
        return value.map(mapFloats);
    return typeof value === "string" ? parseFiniteFloat(value) : value;
}
/** Type parsers for every pg client this server opens. Exported for tests. */
export const pgTypeParsers = {
    getTypeParser: ((oid, format) => {
        if (format !== "binary") {
            // pg's text[] (OID 1009) parser splits an array literal into its elements
            // as text; the typings only list scalar type ids, hence the cast
            const textArray = pg.types.getTypeParser(1009, "text");
            if (RAW_TEXT_OIDS.has(oid))
                return (value) => value;
            if (TEXT_ARRAY_OIDS.has(oid))
                return textArray;
            if (FLOAT_OIDS.has(oid))
                return parseFiniteFloat;
            if (FLOAT_ARRAY_OIDS.has(oid))
                return (value) => mapFloats(textArray(value));
        }
        return pg.types.getTypeParser(oid, format ?? "text");
    }),
};
/**
 * The pg client settings for one connection. Exported for tests; pass tls to
 * avoid reading the environment.
 */
export function buildPgConfig(conn, creds, dialect, tls = resolveTlsConfig()) {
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
export async function prepareSession(client, dialect) {
    if (dialect !== "redshift")
        return;
    try {
        await client.query(`SET statement_timeout TO ${STATEMENT_TIMEOUT_MS}`);
    }
    catch (err) {
        console.error(`[satori-mcp] Redshift refused SET statement_timeout (${err.message}); ` +
            "relying on the client-side timeout.");
    }
}
/** End a pg client without letting a stuck server hold up the result. */
async function endPgClient(client) {
    let timer;
    await Promise.race([
        client.end().catch(() => { }),
        new Promise((resolve) => {
            timer = setTimeout(resolve, 2_000);
        }),
    ]);
    clearTimeout(timer);
}
/**
 * Start the read-only transaction, before the user's SQL. On PostgreSQL the
 * SELECT 1 takes the transaction's first snapshot, after which it can no
 * longer be switched to read-write. Any failure refuses the query.
 * Exported for tests.
 */
export async function beginReadOnlyPg(client, dialect) {
    const steps = dialect === "postgres" ? ["BEGIN READ ONLY", "SELECT 1"] : ["BEGIN READ ONLY"];
    for (const step of steps) {
        try {
            await client.query(step);
        }
        catch (err) {
            throw readOnlySetupError(PG_DIALECTS[dialect].label, step, err);
        }
    }
}
/**
 * Run the user's SQL as one streamed query. In "extended" mode it goes
 * through the extended protocol, where the server refuses more than one
 * statement.
 */
function streamPgQuery(client, dialect, sql, maxRows, mode) {
    // Submittable Query with a 'row' listener: pg then emits rows instead of
    // accumulating them internally, so memory stays bounded at maxRows. (pg's
    // own query_timeout would set a callback and switch accumulation back on,
    // hence the deadline in executePg.)
    return new Promise((resolve, reject) => {
        const rows = [];
        let seen = 0;
        // pg supports queryMode but its type definitions don't list it
        const extended = { text: sql, queryMode: "extended" };
        const query = mode === "extended" ? new PgQuery(extended) : new PgQuery(sql);
        query.on("row", (row) => {
            seen++;
            if (seen <= maxRows)
                rows.push(row);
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
export async function runPgSession(client, dialect, sql, maxRows, readOnly) {
    await prepareSession(client, dialect);
    if (!readOnly)
        return streamPgQuery(client, dialect, sql, maxRows, "simple");
    await beginReadOnlyPg(client, dialect);
    try {
        return await streamPgQuery(client, dialect, sql, maxRows, "extended");
    }
    finally {
        // The connection is closed right after, which also ends the transaction,
        // so a failed ROLLBACK (on a connection already closed) changes nothing
        await client.query("ROLLBACK").catch(() => { });
    }
}
async function executePg(dialect, conn, creds, sql, maxRows, { readOnly, signal, clientTimeoutMs = CLIENT_TIMEOUT_MS }) {
    if (signal?.aborted)
        throw new Error(CANCELLED_BEFORE_SEND);
    const config = buildPgConfig(conn, creds, dialect);
    if (!config.host || !config.user || !config.password) {
        // The host, database and user come from Satori's answers (the database may be the caller's): quoted, as
        // the tools quote Satori's values, and cut at 256 characters, as IDs and database names are.
        const shown = (v) => (v === undefined || v === null || v === "" ? "(none)" : quoteServerValue(v, 256));
        throw new Error(`Incomplete connection info — host=${shown(config.host)}, database=${shown(config.database)}, ` +
            `user=${shown(config.user)}. Ensure the dataset is accessible and valid credentials exist.`);
    }
    const client = new PgClient(config);
    // A connection dropped outside a query surfaces as a client 'error' event;
    // without a listener it would crash the whole server. Queries in flight
    // still get the error through their own listeners.
    client.on("error", (err) => console.error(`[satori-mcp] ${PG_DIALECTS[dialect].label} connection error: ${err.message}`));
    const cancelled = whenAborted(signal, () => cancelledError(readOnly, dialect));
    try {
        const connecting = client.connect();
        connecting.catch(() => { });
        await Promise.race([connecting, cancelled.promise]);
    }
    catch (err) {
        cancelled.dispose();
        // Cancelled while connecting: close the half-open connection
        if (signal?.aborted)
            await endPgClient(client);
        throw err;
    }
    // One deadline covers the session setup and the query. When it passes, the
    // call stops waiting and the connection is closed (pg sends no cancel).
    const deadline = whenTimedOut(clientTimeoutMs, readOnly, dialect);
    try {
        const session = runPgSession(client, dialect, sql, maxRows, readOnly);
        // Keeps running after a timeout or cancel until the closed connection fails it
        session.catch(() => { });
        return await Promise.race([session, deadline.promise, cancelled.promise]);
    }
    finally {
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
/** Run one statement of our own and wait for it. */
function mysqlStatement(connection, sql) {
    return new Promise((resolve, reject) => {
        connection.query(sql, (err) => (err ? reject(err) : resolve()));
    });
}
function streamMySqlQuery(connection, sql, maxRows) {
    return new Promise((resolve, reject) => {
        const rows = [];
        let fields = [];
        let seen = 0;
        // Note: for SQL errors mysql2 emits 'error' AND then 'end' on the query
        // emitter — the code below relies on first-settle-wins. No per-query
        // timeout: runMySqlConnection's deadline bounds the whole call.
        connection
            .query({ sql })
            .on("fields", (flds) => {
            // mysql2 types this as a single FieldPacket, but the runtime emits the
            // field-packet array per result set (undefined for OK-packet results)
            const list = flds ?? [];
            fields = list.map((f) => f.name);
        })
            .on("result", (row) => {
            // Non-SELECT statements emit a single OkPacket here rather than rows
            seen++;
            if (seen <= maxRows)
                rows.push(row);
        })
            .on("error", reject)
            .on("end", () => resolve({
            dataStore: "MySQL / MariaDB",
            rowCount: seen,
            returned: rows.length,
            truncated: seen > maxRows,
            fields,
            rows,
        }));
    });
}
/**
 * Everything sent on one MySQL connection: the read-only setup when asked
 * for, the user's SQL, and the ROLLBACK. The session setting keeps the
 * session read-only even after a statement that commits implicitly; the
 * transaction setting covers the statement itself. Nothing here times out;
 * runMySqlConnection's deadline bounds it. Exported for tests.
 */
export async function runMySqlSession(connection, sql, maxRows, readOnly) {
    if (!readOnly)
        return streamMySqlQuery(connection, sql, maxRows);
    for (const step of ["SET SESSION TRANSACTION READ ONLY", "START TRANSACTION READ ONLY"]) {
        try {
            await mysqlStatement(connection, step);
        }
        catch (err) {
            // A dead connection is reported as itself, not as a refusal
            if (err.fatal)
                throw err;
            throw readOnlySetupError("MySQL / MariaDB", step, err);
        }
    }
    try {
        return await streamMySqlQuery(connection, sql, maxRows);
    }
    finally {
        // Reached only once the statement has stopped running (it has no timeout
        // of its own), so the ROLLBACK never queues behind it. The connection is
        // closed right after, which also ends the transaction.
        await mysqlStatement(connection, "ROLLBACK").catch(() => { });
    }
}
/**
 * The mysql2 connection settings for one connection. Exported for tests; pass
 * tls to avoid reading the environment.
 */
export function buildMySqlConfig(conn, creds, tls = resolveTlsConfig()) {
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
/**
 * Close a mysql2 connection at once, sending nothing more. mysql2's destroy()
 * only half-closes the socket: until the other side closes too (a server
 * busy with the statement, or a proxy that keeps it open), the socket stays
 * open and rows the server still sends keep being read. Destroying the
 * socket as well closes it here and now.
 */
function closeMySqlNow(connection) {
    connection.destroy();
    connection.stream?.destroy();
}
/**
 * One call on a mysql2 connection that is open or opening: the session, raced
 * against connection errors, cancellation and the deadline, then the
 * connection closed. Exported for tests.
 */
export async function runMySqlConnection(connection, sql, maxRows, { readOnly, signal, clientTimeoutMs = MYSQL_TIMEOUT_MS, }) {
    // Fatal connection-level errors (refused, TLS rejection, handshake
    // failure, connection lost) surface on the Connection, not the query
    // emitter — without this listener they crash the process.
    const failed = new Promise((_, reject) => connection.on("error", reject));
    failed.catch(() => { });
    // mysql2 has no cancel; closing the connection is all it can do
    const cancelled = whenAborted(signal, () => cancelledError(readOnly, "mysql"), () => closeMySqlNow(connection));
    // One deadline covers connecting, the read-only setup, the query and the
    // ROLLBACK. mysql2 runs one command at a time, so on a timeout the
    // connection is closed rather than ended: nothing more is sent, and in
    // read-only mode closing it ends the transaction without a commit.
    const deadline = whenTimedOut(clientTimeoutMs, readOnly, "mysql", () => closeMySqlNow(connection));
    try {
        const session = runMySqlSession(connection, sql, maxRows, readOnly);
        session.catch(() => { });
        return await Promise.race([session, failed, cancelled.promise, deadline.promise]);
    }
    finally {
        cancelled.dispose();
        deadline.dispose();
        // end() calls back once COM_QUIT is sent, which waits for any command
        // still running (at once if the connection is already closed); don't let
        // cleanup hold the result
        await new Promise((resolve) => {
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
async function executeMySql(conn, creds, sql, maxRows, options) {
    if (options.signal?.aborted)
        throw new Error(CANCELLED_BEFORE_SEND);
    const connection = mysql.createConnection(buildMySqlConfig(conn, creds));
    return runMySqlConnection(connection, sql, maxRows, options);
}
/**
 * Stream the user's batch. Settles only once the request is done, also
 * after a cancel, so a transaction can be rolled back right after.
 */
function streamMssqlQuery(request, sql, maxRows, readOnly, signal) {
    return new Promise((resolve, reject) => {
        if (signal?.aborted) {
            reject(cancelledError(readOnly, "mssql"));
            return;
        }
        request.stream = true;
        const rows = [];
        let fields = [];
        let seen = 0;
        let recordsets = 0;
        let failure = null;
        let cancelReason = null;
        const cancelOnce = (reason) => {
            if (!cancelReason) {
                cancelReason = reason;
                request.cancel();
            }
        };
        // A cancel sends SQL Server an Attention, which stops the statement
        const onAbort = () => cancelOnce("abort");
        signal?.addEventListener("abort", onAbort, { once: true });
        request.on("recordset", (columns) => {
            recordsets++;
            if (recordsets === 1) {
                fields = Object.keys(columns);
            }
            else {
                // Only the first result set is returned — rows from later sets
                // would share one fields list and corrupt the metadata
                cancelOnce("multi-result");
            }
        });
        request.on("row", (row) => {
            if (recordsets > 1)
                return;
            seen++;
            if (seen <= maxRows) {
                rows.push(row);
            }
            else {
                cancelOnce("row-cap"); // stop the stream — we already have a full page
            }
        });
        request.on("error", (err) => {
            if (!cancelReason) {
                failure ??= err;
            }
            else if (err.code !== "ECANCEL") {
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
            }
            else if (failure) {
                reject(failure);
            }
            else {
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
export async function runMssqlSession(target, sql, maxRows, { readOnly, signal }) {
    if (!readOnly)
        return streamMssqlQuery(target.request(), sql, maxRows, readOnly, signal);
    const guard = "a transaction that is always rolled back";
    const tx = target.transaction();
    try {
        await tx.begin();
    }
    catch (err) {
        throw readOnlySetupError("SQL Server", "BEGIN TRANSACTION", err, guard);
    }
    try {
        try {
            await tx.request().batch("SET XACT_ABORT ON");
        }
        catch (err) {
            throw readOnlySetupError("SQL Server", "SET XACT_ABORT ON", err, guard);
        }
        return await streamMssqlQuery(tx.request(), sql, maxRows, readOnly, signal);
    }
    finally {
        // After an error or a cancel, XACT_ABORT may already have rolled it back
        await tx.rollback().catch(() => { });
    }
}
/**
 * One call on a per-call mssql pool: connect, the session, both raced
 * against cancellation, then the pool closed. Exported for tests.
 */
export async function runMssqlPool(pool, sql, maxRows, { readOnly, signal }) {
    const cancelled = whenAborted(signal, () => cancelledError(readOnly, "mssql"));
    const connecting = pool.connect();
    connecting.catch(() => { });
    try {
        await Promise.race([connecting, cancelled.promise]);
    }
    catch (err) {
        cancelled.dispose();
        // Cancelled while connecting: a pool can't be closed mid-connect, so close it after
        if (signal?.aborted)
            connecting.then(() => pool.close()).catch(() => { });
        throw err;
    }
    const session = runMssqlSession(pool, sql, maxRows, { readOnly, signal });
    session.catch(() => { });
    try {
        return await Promise.race([session, cancelled.promise]);
    }
    finally {
        cancelled.dispose();
        // The pool closes once the session has finished (after a cancel, once SQL
        // Server has acknowledged it); don't hold the result for long waiting
        await settleWithin(session.then(() => pool.close(), () => pool.close()), 2_000);
    }
}
async function executeMssql(conn, creds, sql, maxRows, options) {
    if (options.signal?.aborted)
        throw new Error(CANCELLED_BEFORE_SEND);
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
    return runMssqlPool({
        connect: () => pool.connect(),
        close: () => pool.close(),
        request: () => pool.request(),
        transaction: () => new mssql.Transaction(pool),
    }, sql, maxRows, options);
}
/** Map a raw Satori data-store type string onto an executor. Pure — exported for tests. */
export function classifyDataStoreType(raw) {
    // Normalise separators so POSTGRESQL, POSTGRE_SQL, etc. all match
    const t = raw.toUpperCase().replace(/[_\s-]/g, "");
    if (t.includes("REDSHIFT"))
        return "redshift";
    if (t.includes("POSTGRES") || t === "PG")
        return "postgres";
    if (t.includes("MYSQL") || t.includes("MARIADB"))
        return "mysql";
    if (t.includes("MSSQL") ||
        t.includes("SQLSERVER") ||
        t.includes("MICROSOFTSQLSERVER") ||
        t.includes("AZURESQL")) {
        return "mssql";
    }
    return null;
}
const EXECUTORS = {
    postgres: (conn, creds, sql, maxRows, options) => executePg("postgres", conn, creds, sql, maxRows, options),
    redshift: (conn, creds, sql, maxRows, options) => executePg("redshift", conn, creds, sql, maxRows, options),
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
export async function retryWhileGrantPropagates(run, grantIsFresh, { attempts = 5, delayMs = 2_000, signal } = {}) {
    for (let attempt = 1;; attempt++) {
        try {
            return await run();
        }
        catch (err) {
            const denied = err instanceof Error && PROXY_DENIAL_RE.test(err.message);
            if (!grantIsFresh || !denied || attempt >= attempts || signal?.aborted)
                throw err;
            // Wait before the next attempt, unless the call is cancelled meanwhile
            const stop = whenAborted(signal, () => err);
            let timer;
            try {
                await Promise.race([new Promise((resolve) => (timer = setTimeout(resolve, delayMs))), stop.promise]);
            }
            finally {
                clearTimeout(timer);
                stop.dispose();
            }
        }
    }
}
export async function executeQuery(conn, creds, sql, maxRows, 
// Read-only unless the caller says otherwise
options = { readOnly: true }) {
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
export function unsupportedStoreResult(conn) {
    const raw = resolveDataStoreType(conn);
    return {
        error: `Data store type ${raw ? quoteServerValue(raw) : "(unknown)"} is not supported for direct query execution. ` +
            `Supported types: ${SUPPORTED_TYPES_STRING}. ` +
            "To query it, connect with your own client: user_my_connection_details gives the host and port, " +
            "and the Satori data portal shows your temporary username and password.",
        detectedType: raw,
        connectionDetails: conn,
    };
}
