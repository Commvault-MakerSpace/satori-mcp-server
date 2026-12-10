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
import type { ClientConfig, CustomTypesConfig } from "pg";
import type { ConnectionOptions as MySqlConnectionOptions } from "mysql2";
declare const PgQuery: typeof import("pg").Query;
export declare const MAX_ROWS_HARD_LIMIT = 500;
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
export interface TlsConfig {
    rejectUnauthorized: boolean;
    ca?: string;
}
/**
 * Resolve TLS settings from the environment. Verification is ON by default.
 *   SATORI_TLS_CA        — path to a PEM CA bundle to trust (for proxies
 *                          with a private CA)
 *   SATORI_TLS_INSECURE  — 1, true or yes, in any case, turns certificate
 *                          verification off; any other value leaves it on
 * Exported for tests; pass a custom env to avoid touching process.env.
 */
export declare function resolveTlsConfig(env?: Record<string, string | undefined>): TlsConfig;
export declare function resolveUser(creds: Record<string, unknown>): string;
export declare function resolvePassword(creds: Record<string, unknown>): string;
export declare function resolveHost(conn: Record<string, unknown>): string;
export declare function resolveDatabase(conn: Record<string, unknown>): string;
/** The data store's type, upper-cased; "" when none of the known fields is set. */
export declare function resolveDataStoreType(conn: Record<string, unknown>): string;
/**
 * The databases a dataset covers on one data store, read from the include
 * locations in its connection details. Empty when the dataset covers the whole
 * data store or its locations name no database. Pure; exported for tests.
 */
export declare function databasesInScope(envelope: Record<string, unknown>, dataStoreId: unknown): string[];
export type PgDialect = "postgres" | "redshift";
/** The database a connection uses when nothing names one. */
export declare function defaultPgDatabase(dialect: PgDialect): string;
/** Type parsers for every pg client this server opens. Exported for tests. */
export declare const pgTypeParsers: CustomTypesConfig;
/**
 * The pg client settings for one connection. Exported for tests; pass tls to
 * avoid reading the environment.
 */
export declare function buildPgConfig(conn: Record<string, unknown>, creds: Record<string, unknown>, dialect: PgDialect, tls?: TlsConfig): ClientConfig;
/**
 * Session setup right after connecting. On Redshift this sets the statement
 * timeout with SET. If the proxy or cluster refuses it, the query still runs,
 * and the client-side deadline still limits how long the call waits.
 * Exported for tests.
 */
export declare function prepareSession(client: {
    query(sql: string): Promise<unknown>;
}, dialect: PgDialect): Promise<void>;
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
export declare function beginReadOnlyPg(client: PgSessionClient, dialect: PgDialect): Promise<void>;
/**
 * Everything sent on one connected pg client: the session setup, the read-only
 * transaction when asked for, the user's SQL, and the ROLLBACK. Exported for
 * tests.
 */
export declare function runPgSession(client: PgSessionClient, dialect: PgDialect, sql: string, maxRows: number, readOnly: boolean): Promise<QueryResult>;
/** A streamed mysql2 query, as far as a session uses it. */
interface MySqlQueryEmitter {
    on(event: string, listener: (...args: never[]) => void): MySqlQueryEmitter;
}
/** The part of a mysql2 connection a session uses. Exported for tests. */
export interface MySqlSessionConnection {
    query(sql: string, callback: (err: Error | null) => void): unknown;
    query(options: {
        sql: string;
    }): MySqlQueryEmitter;
}
/**
 * Everything sent on one MySQL connection: the read-only setup when asked
 * for, the user's SQL, and the ROLLBACK. The session setting keeps the
 * session read-only even after a statement that commits implicitly; the
 * transaction setting covers the statement itself. Nothing here times out;
 * runMySqlConnection's deadline bounds it. Exported for tests.
 */
export declare function runMySqlSession(connection: MySqlSessionConnection, sql: string, maxRows: number, readOnly: boolean): Promise<QueryResult>;
/**
 * The mysql2 connection settings for one connection. Exported for tests; pass
 * tls to avoid reading the environment.
 */
export declare function buildMySqlConfig(conn: Record<string, unknown>, creds: Record<string, unknown>, tls?: TlsConfig): MySqlConnectionOptions;
/** The part of a mysql2 connection one call uses. Exported for tests. */
export interface MySqlCallConnection extends MySqlSessionConnection {
    on(event: "error", listener: (err: Error) => void): unknown;
    destroy(): void;
    end(callback: () => void): void;
    /** The socket. mysql2 sets it, but its typings leave it out. */
    stream?: {
        destroy(): void;
    };
}
/**
 * One call on a mysql2 connection that is open or opening: the session, raced
 * against connection errors, cancellation and the deadline, then the
 * connection closed. Exported for tests.
 */
export declare function runMySqlConnection(connection: MySqlCallConnection, sql: string, maxRows: number, { readOnly, signal, clientTimeoutMs, }: Pick<QueryOptions, "readOnly" | "signal" | "clientTimeoutMs">): Promise<QueryResult>;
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
 * Everything sent for one SQL Server query. In read-only mode the batch runs
 * on one connection held by a transaction, with XACT_ABORT on, and the
 * transaction is always rolled back. SQL Server has no read-only
 * transaction, so this only undoes changes; the statement check is the main
 * control. Settles once the request is done and rolled back. Exported for tests.
 */
export declare function runMssqlSession(target: MssqlSessionTarget, sql: string, maxRows: number, { readOnly, signal }: Pick<QueryOptions, "readOnly" | "signal">): Promise<QueryResult>;
/** The part of an mssql ConnectionPool one call uses. Exported for tests. */
export interface MssqlCallPool extends MssqlSessionTarget {
    connect(): Promise<unknown>;
    close(): Promise<unknown>;
}
/**
 * One call on a per-call mssql pool: connect, the session, both raced
 * against cancellation, then the pool closed. Exported for tests.
 */
export declare function runMssqlPool(pool: MssqlCallPool, sql: string, maxRows: number, { readOnly, signal }: Pick<QueryOptions, "readOnly" | "signal">): Promise<QueryResult>;
export type ExecutorKind = "postgres" | "redshift" | "mysql" | "mssql";
/** Map a raw Satori data-store type string onto an executor. Pure — exported for tests. */
export declare function classifyDataStoreType(raw: string): ExecutorKind | null;
export declare const SUPPORTED_TYPES_STRING: string;
/**
 * The Satori proxy learns about a new grant a few seconds after it's issued
 * and denies queries in between. Retry that denial while the grant is fresh;
 * any other error, or a denial on an older grant, surfaces at once.
 */
export declare function retryWhileGrantPropagates<T>(run: () => Promise<T>, grantIsFresh: boolean, { attempts, delayMs, signal }?: {
    attempts?: number;
    delayMs?: number;
    signal?: AbortSignal;
}): Promise<T>;
export declare function executeQuery(conn: Record<string, unknown>, creds: Record<string, unknown>, sql: string, maxRows: number, options?: QueryOptions): Promise<QueryResult | UnsupportedResult>;
/**
 * The answer for a data store type with no executor here. Runs nothing. The
 * type comes from Satori's answer, so the message quotes it on one line and
 * cut, as the tools quote Satori's values (quoteServerValue).
 */
export declare function unsupportedStoreResult(conn: Record<string, unknown>): UnsupportedResult;
export {};
