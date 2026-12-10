/**
 * End-user: direct SQL execution with the JIT access gate, and the guided session.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import { SatoriClient } from "../satori-client.js";
import { safeCall, quoteServerValue } from "./shared.js";
import {
  executeQuery,
  retryWhileGrantPropagates,
  MAX_ROWS_HARD_LIMIT,
  SUPPORTED_TYPES_STRING,
  resolveDataStoreType,
  resolveDatabase,
  classifyDataStoreType,
  databasesInScope,
  defaultPgDatabase,
  unsupportedStoreResult,
} from "../query-executors.js";
import { buildVendorHandoff, classifyVendorPlatform } from "../vendor-mcp.js";
import { checkReadOnlySql, explainRejection } from "../sql-guard.js";

/** How long after an access request a proxy denial is treated as grant lag. */
const GRANT_PROPAGATION_WINDOW_MS = 60_000;

export interface UserQueryOptions {
  /** Accept only read statements and run them read-only (SATORI_SQL_READ_ONLY). */
  readOnlySql: boolean;
}

const READ_ONLY_SENTENCE =
  "Read-only mode is on: each call takes one read statement (SELECT, WITH, SHOW, EXPLAIN and " +
  "the like), which runs inside a read-only transaction where the database supports one. ";
const READ_WRITE_SENTENCE =
  "Read-only mode is off: statements that change data run as written, within your database " +
  "permissions. ";

export function registerUserQueryTools(
  server: ToolRegistrar,
  client: SatoriClient,
  { readOnlySql }: UserQueryOptions = { readOnlySql: true }
): void {
  // ── Direct Query Execution ──────────────────────────────────────

  server.tool(
    "user_execute_query",
    "Query a dataset as the logged-in user (call user_login first). " +
      (readOnlySql ? READ_ONLY_SENTENCE : READ_WRITE_SENTENCE) +
      "Follows the just-in-time access flow: if you don't yet have access to the dataset, " +
      "this returns its configured access options (self-service or approval-required) instead " +
      "of failing — present them to the user and proceed via user_request_access. " +
      `For ${SUPPORTED_TYPES_STRING}, it runs the SQL through the Satori proxy using your own ` +
      "temporary data-portal credentials internally, so the proxy's governance policies " +
      "(masking, row filters, audit logging) apply; results are capped at maxRows " +
      "(default 100, max 500). " +
      "Snowflake and Databricks are not queried here: after the same access check, this " +
      "returns a handoff to the vendor's own MCP server (no rows, no database credentials), with the " +
      "dataset's scope, the row cap to apply there, and a governance warning to show the user " +
      "when Satori's proxy controls may not apply. The user signs in to the vendor MCP server " +
      "with their own Snowflake or Databricks credentials. The database argument doesn't apply to them.",
    {
      datasetId: z.string().describe("Dataset ID to query against"),
      sql: z.string().describe("SQL query to execute"),
      dataStoreId: z
        .string()
        .optional()
        .describe("Target a specific data store by ID when the dataset contains multiple. If omitted, the first data store is used."),
      database: z
        .string()
        .optional()
        .describe(
          "Database to connect to. For PostgreSQL and Amazon Redshift it defaults to the " +
            "dataset's database on that data store when the dataset names exactly one, else to " +
            "the server default (postgres, or dev on Redshift); it is required when the dataset " +
            "spans several databases there and the server default isn't one of them. For MySQL " +
            "and SQL Server it sets the connection's default database; MySQL connects with none " +
            "when it is omitted, so pass it or qualify table names. Not used for Snowflake or " +
            "Databricks."
        ),
      maxRows: z
        .number()
        .optional()
        .describe(`Maximum rows to return (default 100, max ${MAX_ROWS_HARD_LIMIT})`),
    },
    async (args, extra) =>
      safeCall(async () => {
        const signal = extra?.signal;
        const maxRows = Math.min(args.maxRows ?? 100, MAX_ROWS_HARD_LIMIT);
        const userId = await client.getCurrentUserId();

        // JIT gate: check the caller's live access before touching credentials.
        // The access-details endpoint self-scopes when no userId is passed.
        const access = (await client.getDatasetAccessDetails(
          args.datasetId
        )) as Record<string, unknown>;
        let accessGranted = hasActiveAccess(access);
        if (!accessGranted) {
          const rules = Array.isArray(access.availableAccessRules)
            ? access.availableAccessRules.length
            : 0;
          if (rules > 0 || access.pendingRequest) {
            const rec = await findMyAccessRecord(client, args.datasetId, access.name);
            if (rec?.hasPermission !== true) {
              return buildAccessOptions(client, args.datasetId, access);
            }
            accessGranted = true;
          }
          // No configured rules and no explicit grant: owner/implicit access
          // never appears in these catalogs — let the proxy (or, for a vendor
          // handoff, the platform's own permissions) be the authority.
        }

        const connDetails = await client.getDatasetConnectionDetails(args.datasetId);

        // The API returns a DatasetConnectionDetailsOutput envelope; the actual
        // per-data-store connection info (type, satoriHostname, port) lives in
        // dataStores[]. Pick by dataStoreId when provided, else fall back to [0].
        const envelope = connDetails as Record<string, unknown>;
        const stores = Array.isArray(envelope.dataStores) ? envelope.dataStores : [];
        if (stores.length === 0) {
          throw new Error(
            "No data store connection details found in the dataset. " +
              "Verify the dataset exists and you have access, then try again."
          );
        }
        const conn = (
          args.dataStoreId
            ? (stores as Record<string, unknown>[]).find((s) => s.id === args.dataStoreId) ??
              (() => {
                throw new Error(
                  `Data store ${args.dataStoreId} not found in dataset. Available IDs: ` +
                    (stores as Record<string, unknown>[]).map((s) => quoteServerValue(s.id, 256)).join(", ")
                );
              })()
            : stores[0]
        ) as Record<string, unknown>;

        const sinceRequest = client.msSinceAccessRequested(args.datasetId);
        const grantIsFresh = sinceRequest !== null && sinceRequest < GRANT_PROPAGATION_WINDOW_MS;

        // Snowflake and Databricks: no driver here — hand off to the vendor's
        // own MCP server. No credentials are fetched for these stores.
        const platform = classifyVendorPlatform(resolveDataStoreType(conn));
        if (platform) {
          if (readOnlySql) {
            const check = checkReadOnlySql(args.sql, "generic");
            if (!check.ok) {
              throw new Error(
                `This SQL was not handed off: ${explainRejection(check.reason, "generic")} ` +
                  "Run reads with the vendor's read-only SQL tool (for Databricks, execute_sql_read_only)."
              );
            }
          }
          return buildVendorHandoff({
            platform,
            store: conn,
            envelope,
            datasetId: args.datasetId,
            sql: args.sql,
            maxRows,
            accessGranted,
            accessLevel: grantedAccessLevel(access),
            grantIsFresh,
          });
        }

        // Unsupported store types run nothing and fetch no credentials. For the
        // rest, check the SQL as soon as the type is known, so refused SQL never
        // fetches credentials either.
        const kind = classifyDataStoreType(resolveDataStoreType(conn));
        if (!kind) return unsupportedStoreResult(conn);
        if (readOnlySql) {
          const check = checkReadOnlySql(args.sql, kind);
          if (!check.ok) throw new Error(`This SQL was not run: ${explainRejection(check.reason, kind)}`);
        }

        // The connection details carry no database name. PostgreSQL and Redshift
        // need one to connect, so take it from the dataset's own locations on
        // this data store when the caller doesn't name one.
        let connWithDb = conn;
        if (args.database) {
          connWithDb = { ...conn, database: args.database };
        } else if (!resolveDatabase(conn)) {
          if (kind === "postgres" || kind === "redshift") {
            const dbs = databasesInScope(envelope, conn.id);
            if (dbs.length === 1) {
              connWithDb = { ...conn, database: dbs[0] };
            } else if (dbs.length > 1 && !dbs.includes(defaultPgDatabase(kind))) {
              // Several databases and the server default isn't one of them:
              // there is no sensible default, so ask. (When the default is in
              // scope, the connection uses it, as it always has.) A name is
              // cut at 256 characters, as an ID is, since it is passed back
              // as the database argument (some engines allow 128).
              throw new Error(
                "This dataset covers several databases on this data store " +
                  `(${dbs.map((d) => quoteServerValue(d, 256)).join(", ")}). ` +
                  "Pass the database argument to choose one."
              );
            }
          }
        }

        const credentials = await client.getUserCredentials(userId);

        try {
          return await retryWhileGrantPropagates(
            () =>
              executeQuery(connWithDb, credentials as Record<string, unknown>, args.sql, maxRows, {
                readOnly: readOnlySql,
                signal,
              }),
            grantIsFresh,
            { signal }
          );
        } catch (err) {
          // Satori's temporary credentials only work on data stores where an
          // admin has enabled Satori authentication.
          if (conn.satoriAuthEnabled === false && err instanceof Error && !signal?.aborted) {
            throw new Error(
              `${err.message} Note: Satori authentication is not enabled for this data store ` +
                "(satoriAuthEnabled is false), so the proxy may not accept your Satori temporary " +
                "credentials. A Satori admin can enable it in the data store's settings."
            );
          }
          throw err;
        }
      })
  );

  // ── Guided Session ──────────────────────────────────────────────

  server.tool(
    "user_start_query_session",
    "Start a guided data query session. Discovers what data stores match your need, " +
      "checks your current access, and tells you exactly what to do next — " +
      "whether that's executing a query immediately or requesting access first. " +
      "Use this as the entry point when you want to query data but don't know dataset IDs yet. " +
      `It reads up to ${SESSION_PAGE_SIZE * SESSION_MAX_PAGES} data stores and ${SESSION_PAGE_SIZE * SESSION_MAX_PAGES} ` +
      "datasets that match search; when there are more, or a list can't be read completely, the result's notes " +
      "say so and its lists and totals cover only what was read, so narrow the search.",
    {
      intent: z
        .string()
        .describe("What you want to do — e.g. 'query production Postgres orders table'"),
      dataStoreType: z
        .string()
        .optional()
        .describe(
          "Keep only data stores whose type contains this text, ignoring case: POSTGRESQL, MYSQL, SNOWFLAKE, " +
            "DATABRICKS, etc. It narrows matchingDataStores only, not the datasets"
        ),
      search: z.string().optional().describe("Search data stores and datasets by name"),
    },
    async (args, extra) =>
      safeCall(async () => {
        const search = args.search;
        const signal = extra?.signal;
        const [storesRes, accessRes] = await Promise.allSettled([
          readSessionList((page, pageSize) => client.listDataStores({ search, page, pageSize }), signal),
          readSessionList((page, pageSize) => client.getAllDatasetAccess({ search, page, pageSize }), signal),
        ]);
        if (accessRes.status === "rejected") throw accessRes.reason;
        const access = accessRes.value;
        const accessList = access.records;
        const notes: string[] = [];
        if (!access.complete) notes.push(partialListNote("datasets", access));

        let allStores: Record<string, unknown>[];
        if (storesRes.status === "fulfilled") {
          allStores = storesRes.value.records;
          if (!storesRes.value.complete) notes.push(partialListNote("data stores", storesRes.value));
        } else if (client.getAuthStatus().mode === "user-token") {
          // Data consumers can't list data stores — collect them from the datasets instead
          const byId = new Map<unknown, Record<string, unknown>>();
          for (const ds of accessList) {
            for (const s of (ds.dataStores ?? []) as Record<string, unknown>[]) byId.set(s.id, s);
          }
          allStores = [...byId.values()];
          if (!access.complete) {
            notes.push("matchingDataStores come from the datasets that were read, so they may be incomplete too.");
          }
        } else {
          throw storesRes.reason;
        }

        const filtered = args.dataStoreType
          ? allStores.filter(
              (s) =>
                String(s.type ?? s.dataStoreType ?? "")
                  .toUpperCase()
                  .includes(args.dataStoreType!.toUpperCase())
            )
          : allStores;

        const accessible = accessList.filter(
          (a) =>
            a.hasPermission === true ||
            a.hasAccess === true ||
            a.accessLevel ||
            a.status === "ACTIVE"
        );
        const requestable = accessList.filter((a) => !accessible.includes(a) && a.canRequest === true);

        const nextSteps =
          accessible.length > 0
            ? "You have active access to datasets. Call user_execute_query with a datasetId and your SQL to query immediately, or user_my_connection_details to get a connection string. " +
              "For Snowflake and Databricks datasets, user_execute_query returns a handoff to the vendor's own MCP server instead of rows."
            : !access.complete
            ? "No dataset you can access was found among the datasets that were read, but the dataset list could not " +
              "be read completely (see notes), so this doesn't show that you lack access. Call again with a " +
              "narrower search, or page through user_my_dataset_access."
            : "You don't have active access to any matching datasets. Call user_execute_query with a " +
              "datasetId from requestableDatasets anyway — it returns the dataset's configured access " +
              "options (self-service for instant access, or approval-required) so the user can choose " +
              "how to proceed.";

        return {
          intent: args.intent,
          matchingDataStores: filtered.slice(0, 10),
          totalDataStores: filtered.length,
          yourAccessibleDatasets: accessible.slice(0, 10),
          totalAccessible: accessible.length,
          requestableDatasets: requestable.slice(0, 10),
          ...(notes.length ? { notes } : {}),
          nextSteps,
        };
      })
  );
}

// ── Guided session helpers ──────────────────────────────────────────

/**
 * Page size and page limit of the lists user_start_query_session reads. Both
 * list endpoints return 5 records unless pageSize is set (GET
 * /api/v1/datastore and GET /api/v1/dataset/access-details in
 * docs/satori_api_052026.yaml: page is zero-based, pageSize defaults to 5).
 */
const SESSION_PAGE_SIZE = 100;
const SESSION_MAX_PAGES = 5;

interface SessionList {
  records: Record<string, unknown>[];
  /** Satori's count of matching records, when the answer had one. */
  count?: number;
  /** False when the records may not be the whole list. */
  complete: boolean;
  /** True when an answer had no list of records at all. */
  unexpected?: boolean;
  /** Why a later page could not be read, when one failed. */
  failed?: string;
}

/** Longest error message quoted in a note. */
const MAX_FAILURE_CHARS = 300;

/**
 * Read a { records, count } list page by page (zero-based) until count
 * records are read, a page comes back short, or SESSION_MAX_PAGES pages are
 * read. A short page while count says more exist means Satori sent fewer
 * than asked for; asking for the next page could then skip records, so the
 * read stops there, marked incomplete, as it is when an answer has no list.
 * When a later page fails (a 429 or 5xx, say), the records already read are
 * returned, marked incomplete, with the reason; a failing first page, or a
 * call that was cancelled, fails the read.
 */
async function readSessionList(
  readPage: (page: number, pageSize: number) => Promise<unknown>,
  signal?: AbortSignal
): Promise<SessionList> {
  const records: Record<string, unknown>[] = [];
  let count: number | undefined;
  for (let page = 0; page < SESSION_MAX_PAGES; page++) {
    let res: unknown;
    try {
      res = await readPage(page, SESSION_PAGE_SIZE);
    } catch (err) {
      if (page === 0 || signal?.aborted) throw err;
      const message = String((err as Error)?.message ?? err).replace(/\s+/g, " ").trim();
      const failed = message.length > MAX_FAILURE_CHARS ? `${message.slice(0, MAX_FAILURE_CHARS)}…` : message;
      return { records, count, complete: false, failed };
    }
    const body = (typeof res === "object" && res !== null && !Array.isArray(res) ? res : {}) as Record<string, unknown>;
    const batch = body.records ?? body.items ?? body.data;
    if (!Array.isArray(batch)) return { records, count, complete: false, unexpected: true };
    for (const r of batch) {
      if (typeof r === "object" && r !== null && !Array.isArray(r)) records.push(r as Record<string, unknown>);
    }
    if (typeof body.count === "number") count = body.count;
    if (count !== undefined && records.length >= count) return { records, count, complete: true };
    if (batch.length < SESSION_PAGE_SIZE) return { records, count, complete: count === undefined };
  }
  return { records, count, complete: false };
}

/** The note for a list user_start_query_session could not read completely. */
function partialListNote(what: string, list: SessionList): string {
  if (list.failed !== undefined) {
    const of = list.count !== undefined && list.count > list.records.length ? ` of ${list.count}` : "";
    return (
      `Reading the ${what} list stopped after ${list.records.length}${of} ${what}, because the next page failed ` +
      `(${list.failed}), so the ${what} and totals in this result cover only those. Try again, or narrow the search.`
    );
  }
  if (list.unexpected) {
    return (
      `Satori answered the ${what} list in an unexpected form after ${list.records.length} ${what}, so the ${what} ` +
      "and totals in this result cover only those. Try again, or narrow the search."
    );
  }
  const of = list.count !== undefined && list.count > list.records.length ? ` of ${list.count}` : "";
  return (
    `Only ${list.records.length}${of} ${what} were read, so the ${what} and totals in this result cover only ` +
    "those. Narrow the search to see the rest."
  );
}

// ── JIT access helpers (user persona) ───────────────────────────────

/** True when the dataset access-details response shows a live grant for the caller. */
function hasActiveAccess(details: Record<string, unknown>): boolean {
  const grant = details.instantAccessRule as
    | { timeLimit?: { shouldExpire?: boolean; expiration?: number } }
    | null
    | undefined;
  if (grant) {
    // Satori keeps listing a grant for a short while after it expires
    const { shouldExpire, expiration } = grant.timeLimit ?? {};
    return !(shouldExpire && typeof expiration === "number" && expiration <= Date.now());
  }
  // Defensive: some responses expose the current grant directly
  if (details.hasAccess === true || details.accessLevel) return true;
  return false;
}

/** The access level of the caller's live grant, when the access details report one. */
function grantedAccessLevel(details: Record<string, unknown>): string | undefined {
  const grant = details.instantAccessRule as { accessLevel?: unknown } | null | undefined;
  const level = grant?.accessLevel ?? details.accessLevel;
  return typeof level === "string" && level ? level : undefined;
}

/** The caller's record for this dataset in the account-wide access list —
 * rule-based grants surface here as hasPermission: true. Owner-implicit
 * access appears in NEITHER catalog, so a missing record proves nothing. */
async function findMyAccessRecord(
  client: SatoriClient,
  datasetId: string,
  name?: unknown
): Promise<Record<string, unknown> | null> {
  const lookup = async (params?: { search?: string; pageSize?: number }) => {
    const res = (await client.getAllDatasetAccess(params)) as Record<string, unknown>;
    const records = (res.records ?? res.items ?? []) as Record<string, unknown>[];
    return records.find((r) => r.id === datasetId) ?? null;
  };
  try {
    if (typeof name === "string" && name) {
      const bySearch = await lookup({ search: name, pageSize: 100 });
      if (bySearch) return bySearch;
    }
    // Name search can miss (renames, partial matching) — one unfiltered retry
    return await lookup({ pageSize: 200 });
  } catch {
    return null;
  }
}

/**
 * No-access response for the JIT flow: surface the dataset's configured
 * access options (self-service vs approval-required) so the model prompts
 * the user to choose, instead of failing.
 */
async function buildAccessOptions(
  client: SatoriClient,
  datasetId: string,
  details: Record<string, unknown>
) {
  const rules = (Array.isArray(details.availableAccessRules)
    ? (details.availableAccessRules as Record<string, unknown>[])
    : []
  ).filter((r) => r.requestable !== false); // only offer rules the caller can actually use
  const selfService = rules.filter((r) => r.type === "SELF_SERVICE");
  const approvalRequired = rules.filter(
    (r) => r.type === "ACCESS_REQUEST" || r.type === "INSTANCE_REQUEST"
  );

  let purposes: unknown;
  if (approvalRequired.length > 0) {
    try {
      purposes = await client.getPreDefinedDataAccessPurposes();
    } catch {
      // purposes are a nicety — the request flow works without them
    }
  }

  const pending = details.pendingRequest ?? null;
  const nextSteps = pending
    ? "An access request for this dataset is already pending approval — check it with " +
      "user_get_request_status and wait for the approver, or cancel it with user_cancel_request." +
      (selfService.length > 0
        ? " A self-service rule is also available and would grant access instantly without waiting."
        : "")
    : selfService.length > 0 || approvalRequired.length > 0
    ? "You don't have access to this dataset yet. Present the access options to the user and let " +
      "them choose. Self-service rules grant access instantly — call user_request_access with the " +
      "rule id and this datasetId, then retry the query. Approval-required rules route to the " +
      "approvers — include a purpose (see `purposes` for the configured options and whether a " +
      "reason is required) and track with user_get_request_status."
    : "You don't have access, and this dataset has no self-service or request rules configured. " +
      "Contact the dataset owner or a Satori admin.";

  return {
    access: "none",
    datasetId,
    dataset: details.name ?? datasetId,
    pendingRequest: pending,
    accessOptions: { selfService, approvalRequired },
    ...(purposes !== undefined ? { purposes } : {}),
    nextSteps,
  };
}
