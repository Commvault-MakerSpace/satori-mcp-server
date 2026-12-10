/**
 * End-user: catalog discovery, my-access views, credentials, and access requests.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import { SatoriClient, ASSET_TYPES, normalizeEmail, trimAscii } from "../satori-client.js";
import {
  safeCall,
  pageParams,
  searchParam,
  withPortalFallback,
  pagedList,
  updateProfileNames,
  CUT_PAGE_HELP,
} from "./shared.js";

export function registerUserCatalogTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Data Catalog & Discovery ────────────────────────────────────

  server.tool(
    "user_browse_datasets",
    "Browse available datasets in the data catalog. Use this to discover what data is available before requesting access. " +
      pagedList("datasets"),
    { ...searchParam, ...pageParams },
    async (args) =>
      safeCall(() =>
        withPortalFallback(
          client,
          () => client.listDatasets(args),
          () => client.getAllDatasetAccess(args)
        )
      )
  );

  server.tool(
    "user_get_dataset_info",
    "Get details about a specific dataset: what data it contains, its description, and metadata.",
    { id: z.string().describe("Dataset ID") },
    async (args) =>
      safeCall(() =>
        withPortalFallback(
          client,
          () => client.getDataset(args.id),
          () => client.getDatasetAccessDetails(args.id)
        )
      )
  );

  server.tool(
    "user_search_data_assets",
    "Search for tables, columns, schemas and other data assets across all data stores. Example: " +
      "'Where is customer email stored?' → search 'email' with assetTypes ['COLUMN'], or tags ['EMAIL']; " +
      "'Where is personal data?' → categories ['pii']. " +
      "Each result has its id, dataStoreId and tags; pass its dataStoreId, and its id as parentId, to " +
      "user_browse_data_hierarchy to list what is below it. page starts at 0; pageSize defaults to 5. " +
      "A response may carry nextPageToken: pass it back as nextPageToken, with the same filters and " +
      "pageSize, for the results after it. A page cut to fit this server's output limit has no " +
      "nextPageToken, even when more results follow; its note says how to read on.",
    {
      ...searchParam,
      tags: z
        .array(z.string().min(1))
        .optional()
        .describe(
          "Classifier IDs to filter by, e.g. EMAIL for a built-in classifier. A custom classifier is " +
            "filtered by its ID, a UUID from the admin's custom taxonomy"
        ),
      categories: z
        .array(z.string().min(1))
        .optional()
        .describe(
          "Category IDs to filter by, e.g. pii for a built-in category. A custom category is filtered by " +
            "its ID, a UUID from the admin's custom taxonomy"
        ),
      dataStoreIds: z
        .array(z.string().min(1))
        .optional()
        .describe(
          "Data store IDs to search in (from user_my_connection_details, user_my_dataset_access or " +
            "user_my_db_access)"
        ),
      datasetIds: z
        .array(z.string().min(1))
        .optional()
        .describe("Dataset IDs to search in (id from user_browse_datasets or user_my_dataset_access)"),
      assetTypes: z
        .array(z.enum(ASSET_TYPES))
        .optional()
        .describe("Asset types to return, e.g. ['COLUMN'] or ['TABLE', 'VIEW']"),
      ...pageParams,
      nextPageToken: z
        .string()
        .min(1)
        .optional()
        .describe("The nextPageToken of the previous response, to get the results after it"),
    },
    async (args) =>
      safeCall(() =>
        client.searchAssets({
          search: args.search,
          dataStoreId: args.dataStoreIds,
          datasetId: args.datasetIds,
          tag: args.tags,
          category: args.categories,
          assetType: args.assetTypes,
          page: args.page,
          pageSize: args.pageSize,
          nextPageToken: args.nextPageToken,
        })
      )
  );

  server.tool(
    "user_browse_data_hierarchy",
    "List the direct children of an asset in a data store's asset tree (e.g. database → schema → table → " +
      "column). dataStoreId is required: get it from user_my_connection_details (dataStores[].id, or a " +
      "location's dataStoreId in includeLocations), user_my_dataset_access (a dataset's dataStores[].id), " +
      "user_my_db_access (dataStoreDetails[].id), or the dataStoreId of an asset from " +
      "user_search_data_assets or user_get_asset_detail. parentId is the asset whose children to list; pass " +
      "a returned record's id as parentId to go one level further down. To find where to start, search the " +
      "data store's top-level assets with user_search_data_assets (dataStoreIds [the data store's id] and " +
      "assetTypes such as ['DATABASE'], ['CATALOG'] or ['BUCKET']) and use one's id as parentId. The API " +
      "makes parentId optional but doesn't document what it lists without one. Satori returns 5 children " +
      "unless pageSize is set (e.g. 100 for a table's columns), and page 0 (the default) is the first page. " +
      "count in the result is the total number of children (this tool asks Satori to count them), so more " +
      `pages exist while (page + 1) × pageSize is less than count. ${CUT_PAGE_HELP}`,
    {
      dataStoreId: z.string().min(1).describe("ID of the data store to browse"),
      parentId: z
        .string()
        .min(1)
        .optional()
        .describe(
          "ID of the asset whose direct children to list: a record id from this tool, " +
            "user_search_data_assets or user_get_asset_detail"
        ),
      ...pageParams,
    },
    async (args) =>
      safeCall(() =>
        client.getAssetChildren({
          dataStoreId: args.dataStoreId,
          parentId: args.parentId,
          page: args.page,
          pageSize: args.pageSize,
          // Without it the API doesn't say what count holds; the description promises the total.
          calculateTotalCount: true,
        })
      )
  );

  server.tool(
    "user_get_asset_detail",
    "Get details about a specific data asset (table, column) including classification tags.",
    { id: z.string().describe("Asset ID") },
    async (args) => safeCall(() => client.getAsset(args.id))
  );

  // ── My Access ───────────────────────────────────────────────────

  server.tool(
    "user_my_dataset_access",
    "List datasets with your access to each: hasPermission (true: you have access now), canRequest (true: you " +
      "can request access) and hasPendingRequest (true: a request of yours is waiting), with each dataset's id, " +
      "name, description and data stores. Datasets you can't access are listed too, so only hasPermission: true " +
      "means access. The list has no access level, rule type or expiry; user_my_access_to_dataset shows one " +
      `dataset's rules. favorites and recent narrow it to your favorite or recently used datasets. ${pagedList("datasets")}`,
    {
      ...searchParam,
      favorites: z.boolean().optional().describe("Show only favorites"),
      recent: z.boolean().optional().describe("Show recently accessed"),
      ...pageParams,
    },
    async (args) => safeCall(() => client.getAllDatasetAccess(args))
  );

  server.tool(
    "user_my_access_to_dataset",
    "Your access to one dataset (ID from user_my_dataset_access or user_browse_datasets): the dataset's access " +
      "rules available to you (availableAccessRules, each with its id, type, accessLevel, security policy names, " +
      "approvers, whether you can request it, and whether access under it expires: timeLimit.shouldExpire, " +
      "without the time it ends), an instant access rule (instantAccessRule), your pending request if there is " +
      "one (pendingRequest), and the dataset's administrators and approvers.",
    { id: z.string().describe("Dataset ID") },
    async (args) => safeCall(() => client.getDatasetAccessDetails(args.id))
  );

  server.tool(
    "user_my_connection_details",
    "Get connection strings and proxy host/port for a dataset you have access to. " +
      "For PostgreSQL, Amazon Redshift, MySQL and SQL Server, user_execute_query uses your " +
      "temporary credentials " +
      "automatically; view the password in the Satori data portal if you need it for an " +
      "external client. Snowflake and Databricks are queried through the vendor's own MCP " +
      "server with your own platform credentials instead.",
    { id: z.string().describe("Dataset ID") },
    async (args) => safeCall(() => client.getDatasetConnectionDetails(args.id))
  );

  server.tool(
    "user_my_db_access",
    "Your access at the data store level: records are datasets (id, name, description, dataStoreIds) and " +
      "dataStoreDetails the data stores behind them (id, name, type, satoriHostname, port and databases in dbs). " +
      pagedList("datasets"),
    { ...pageParams },
    async (args) => safeCall(() => client.getDataStoreAccessDetails({ page: args.page, pageSize: args.pageSize }))
  );

  // ── Access Requests ─────────────────────────────────────────────

  server.tool(
    "user_my_access_requests",
    "List your own access requests: your pending requests, and your past requests when your " +
      "email address is known. Only requests you made are returned. Acts on the logged-in user " +
      "(call user_login first).",
    {},
    async () =>
      safeCall(async () => {
        requireOwnSignIn(client);
        return listOwnAccessRequests(client);
      })
  );

  server.tool(
    "user_get_request_status",
    "Check the status of one of your own access requests (pending, approved, rejected). " +
      "Requests made by other people are refused. Acts on the logged-in user (call user_login first).",
    { id: z.string().describe("Request ID") },
    async (args) =>
      safeCall(async () => {
        requireOwnSignIn(client);
        return getOwnAccessRequest(client, args.id);
      })
  );

  // ── Self-Service Access ─────────────────────────────────────────

  server.tool(
    "user_list_self_service_rules",
    "See a dataset's self-service access rules: access you can get at once, without approval. " +
      pagedList("rules"),
    { parentId: z.string().describe("Dataset or policy ID"), ...pageParams },
    async (args) => safeCall(() => client.listSelfServiceRules(args))
  );

  server.tool(
    "user_get_self_service_rule",
    "Get details of a specific self-service access rule.",
    { id: z.string().describe("Self-service rule ID") },
    async (args) => safeCall(() => client.getSelfServiceRule(args.id))
  );

  // ── Credentials ─────────────────────────────────────────────────

  server.tool(
    "user_my_credentials",
    "Get the status of your Satori temporary database credentials — username and expiry. " +
      "The password is never returned here: user_execute_query uses it internally for " +
      "PostgreSQL, Amazon Redshift, MySQL and SQL Server, and the " +
      "Satori data portal shows it when you need it for an external client. " +
      "Acts on the logged-in user (call user_login first).",
    {},
    async () =>
      safeCall(async () => client.getUserCredentialsMetadata(await client.getCurrentUserId()))
  );

  server.tool(
    "user_regenerate_credentials",
    "Regenerate your Satori temporary database credentials. " +
      "Use this if your credentials have expired or you need to rotate them. " +
      "The new credentials replace the old ones immediately. Acts on the logged-in user. " +
      "The new password is not shown here — view it in the Satori data portal if you need it " +
      "for an external client; user_execute_query picks it up automatically for PostgreSQL, " +
      "Amazon Redshift, MySQL and SQL Server.",
    {},
    async () =>
      safeCall(async () => {
        const res = (await client.regenerateCredentials(
          await client.getCurrentUserId()
        )) as Record<string, unknown>;
        if (res && typeof res === "object") delete res.password;
        return res;
      })
  );

  server.tool(
    "user_update_profile",
    "Change your own first name, last name or both in Satori. Satori takes both names together, so a name you " +
      "leave out is read from your Satori profile and sent back unchanged; if it can't be read, nothing is " +
      "changed and you need to pass both. Acts on the logged-in user (call user_login first).",
    {
      firstName: z.string().min(1).optional().describe("Your new first name. Leave out to keep the current one."),
      lastName: z.string().min(1).optional().describe("Your new last name. Leave out to keep the current one."),
    },
    async (args) =>
      safeCall(() =>
        updateProfileNames(client, () => client.getCurrentUserId(), args, "your Satori user", { ownProfile: true })
      )
  );

  // ── Access Requests (write) ─────────────────────────────────────

  server.tool(
    "user_cancel_request",
    "Cancel (withdraw) a pending data access request you submitted yourself. " +
      "Only works on your own requests that have not yet been approved or rejected; " +
      "requests made by other people are refused. Acts on the logged-in user (call user_login first).",
    {
      id: z.string().describe("Access request ID to cancel"),
      note: z.string().optional().describe("Optional note explaining why you're cancelling"),
    },
    async (args) =>
      safeCall(async () => {
        requireOwnSignIn(client);
        // The DELETE is the same call an approver uses to reject a request, so
        // it is only sent once the request is confirmed to be the caller's.
        await getOwnAccessRequest(client, args.id);
        return client.cancelAccessRequest(args.id, args.note);
      })
  );

  server.tool(
    "user_list_access_request_rules",
    "List the access request rules for a dataset — what access you can request, at what level, " +
      "and who approves it. Use the returned rule ID with user_request_access. " +
      pagedList("rules"),
    { datasetId: z.string().describe("Dataset ID to list request rules for"), ...pageParams },
    async (args) =>
      safeCall(() =>
        client.listAccessRequestRules({
          parentId: args.datasetId,
          page: args.page,
          pageSize: args.pageSize,
        })
      )
  );

  server.tool(
    "user_request_access",
    "Request access to a dataset by submitting against one of its configured access rules. " +
      "Works for both rule types: SELF_SERVICE rules grant access instantly with no approval; " +
      "ACCESS_REQUEST rules route to the configured approvers (include a purpose — some purposes " +
      "require a reason). Find rule IDs via user_execute_query's no-access response, " +
      "user_list_access_request_rules, or user_list_self_service_rules. " +
      "Track approval-required requests with user_get_request_status.",
    {
      dataAccessRuleId: z.string().describe("Access rule ID (self-service or access-request rule)"),
      message: z
        .string()
        .optional()
        .describe(
          "Message to the approver explaining why you need access. Satori requires one on every " +
            "request, self-service included; defaults to the purpose when omitted"
        ),
      purpose: z.string().optional().describe("Business purpose / justification"),
      dataAccessLevel: z
        .enum(["READ_ONLY", "READ_WRITE", "OWNER"])
        .optional()
        .describe("Requested access level (default is whatever the rule allows)"),
      datasetId: z
        .string()
        .describe("Dataset the rule belongs to — Satori files the request under its data policy"),
    },
    async (args) =>
      safeCall(async () => {
        // A request filed with a service-account token would be the service
        // account's, and a self-service rule would grant it the access.
        requireOwnSignIn(client, "files an access request for you");
        // Satori rejects requests without the data policy as parentId (404 on /parentId)
        const parentId = await client.getDatasetDataPolicyId(args.datasetId);
        if (!parentId) {
          throw new Error(`Dataset ${args.datasetId} has no data policy to file the request under.`);
        }
        const result = await client.createAccessRequest(
          {
            dataAccessRuleId: args.dataAccessRuleId,
            // Satori rejects requests without a message (400 on /message)
            message: args.message ?? args.purpose ?? "Requested through the Satori MCP server",
            purpose: args.purpose,
            dataAccessLevel: args.dataAccessLevel,
          },
          parentId
        );
        client.noteAccessRequested(args.datasetId);
        return result;
      })
  );
}

// ── Own access requests ─────────────────────────────────────────────
//
// Data consumers may only see and act on their own access requests. The
// account-wide request list (GET /api/data-access-request/by-account-id) and
// GET/DELETE /api/data-access-request/{id} answer for any request the token
// can read, and an approver can read other people's. So every record is tied
// to the caller before it is returned or deleted, and anything that can't be
// tied is left out.

/** Datasets with a pending request whose details are read, at most. */
export const PENDING_DATASET_CAP = 25;
/** Dataset detail calls in flight at once. */
export const PENDING_CONCURRENCY = 5;
/** Datasets read in the one call that looks for pending requests. */
export const PENDING_LIST_PAGE_SIZE = 50;
/** Past requests read in one call (the API's default page size is 5). */
export const HISTORY_PAGE_SIZE = 50;

type Rec = Record<string, unknown>;

/** The signed-in user as far as it could be determined; either part may be unknown. */
export interface Caller {
  id: string | null;
  email: string | null;
}

export interface PendingRequest {
  datasetId: string;
  datasetName?: string;
  requestId?: string;
  message?: string;
  purpose?: string;
}

function asRecord(v: unknown): Rec | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Rec) : null;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

/** These tools act on the signed-in person's own requests, so they need a
 * user sign-in: a service account has no requests of its own. */
function requireOwnSignIn(client: SatoriClient, what = "works only on your own access requests"): void {
  if (client.getAuthStatus().mode !== "user-token") {
    throw new Error(
      `This tool ${what}, so it needs your own Satori sign-in. ` +
        "Call user_login to sign in as yourself, then try again."
    );
  }
}

async function currentCaller(client: SatoriClient): Promise<Caller> {
  let id: string | null = null;
  let email: string | null = null;
  try {
    id = await client.getCurrentUserId();
  } catch {
    id = null;
  }
  try {
    email = await client.getCurrentUserEmail();
  } catch {
    email = null;
  }
  return {
    id: (id && trimAscii(id)) || null,
    email: (email && trimAscii(email)) || null,
  };
}

/**
 * True only when the record provably names the caller as its requester.
 *
 * Spec (docs/satori_api_052026.yaml):
 * - user is a plain string on DataAccessRequestOutput only (9324-9325), the
 *   record GET /api/data-access-request/{id} returns, and the only field of
 *   its own that names a person (the endpoint's description lists "the user
 *   name" among what it returns, 874-876). When it is present it
 *   decides alone: it counts when it equals the caller's email or user id,
 *   and a user field naming anyone else (or not a string at all) means the
 *   record isn't the caller's, whatever identity says.
 * - identity is a DataAccessIdentityOutput {identityType, identity, id,
 *   displayName} (9012-9034). On DataAccessRequestOutput it comes from
 *   DataAccessRuleOutput through allOf (9318-9319, 13450-13451), so it names
 *   who the access is for, not necessarily who asked. It is the only
 *   requester field on DataAccessRequestOverviewOutput, the by-account-id
 *   record (9405-9406), so it is used only when user is absent or blank. It
 *   counts when its type is USER and its identity is the caller's email.
 *
 * Emails are compared with normalizeEmail (ASCII-only case folding).
 * Anything else is not the caller's: another user, a group or role identity,
 * or a record with no requester fields at all.
 */
export function isRequestedBy(record: unknown, caller: Caller): boolean {
  const r = asRecord(record);
  if (!r) return false;
  const email = (caller.email && normalizeEmail(caller.email)) || null;
  const id = (caller.id && trimAscii(caller.id)) || null;
  const userAbsent =
    r.user === undefined || r.user === null || (typeof r.user === "string" && trimAscii(r.user) === "");
  if (!userAbsent) {
    if (typeof r.user !== "string") return false;
    const user = trimAscii(r.user);
    return (!!email && normalizeEmail(user) === email) || (!!id && user === id);
  }
  const identity = asRecord(r.identity);
  return (
    !!email &&
    identity?.identityType === "USER" &&
    typeof identity.identity === "string" &&
    normalizeEmail(identity.identity) === email
  );
}

/**
 * Read an access request (GET /api/data-access-request/{id}, spec 869-898,
 * DataAccessRequestOutput) and return it only if it is the caller's own.
 * Throws otherwise, so nothing about someone else's request is shown and no
 * DELETE is sent for it.
 */
async function getOwnAccessRequest(client: SatoriClient, id: string): Promise<unknown> {
  const record = await client.getAccessRequest(id);
  const caller = await currentCaller(client);
  if (!isRequestedBy(record, caller)) {
    throw new Error(
      `Access request ${id} is not one of your own requests, or its owner couldn't be confirmed. ` +
        "These tools only show and cancel requests you made yourself; manage this request in " +
        "the Satori data portal."
    );
  }
  return record;
}

/** Run fn over items with at most `limit` calls in flight; never rejects. */
async function mapWithLimit<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>
): Promise<Array<{ ok: true; value: R } | { ok: false; error: unknown }>> {
  const results: Array<{ ok: true; value: R } | { ok: false; error: unknown }> = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      try {
        results[i] = { ok: true, value: await fn(items[i]) };
      } catch (error) {
        results[i] = { ok: false, error };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/**
 * The caller's pending requests, from endpoints the server scopes to the
 * signed-in user (no userId is sent: "If not specified, the API is based on
 * the current user"):
 * - GET /api/v1/dataset/access-details with hasPendingRequest=true (spec
 *   5767-5871; filter 5846-5849) lists datasets as DatasetAccessDetailsMinimalOutput,
 *   which carries hasPendingRequest (12159-12177);
 * - GET /api/v1/dataset/{id}/access-details (5687-5726) returns
 *   DatasetAccessDetailsOutput.pendingRequest {id, message, purpose}
 *   (11953-11954, 11970-11980).
 */
async function listOwnPendingRequests(client: SatoriClient, notes: string[]): Promise<PendingRequest[]> {
  const res = asRecord(
    await client.getAllDatasetAccess({ hasPendingRequest: true, pageSize: PENDING_LIST_PAGE_SIZE })
  );
  if (!res || !Array.isArray(res.records)) {
    notes.push(
      "Satori's list of your datasets came back in an unexpected shape, so pending requests " +
        "could not be listed. Try again, or check them in the Satori data portal."
    );
    return [];
  }
  const records = res.records as unknown[];
  if (typeof res.count === "number" && res.count > records.length) {
    notes.push(
      `Only ${records.length} of your ${res.count} datasets were checked for pending requests. ` +
        "Check the rest in the Satori data portal."
    );
  }
  // Re-check the flag in case the server ignores the filter
  const datasets = records
    .map(asRecord)
    .filter((d): d is Rec => !!d && d.hasPendingRequest === true && !!str(d.id));
  const checked = datasets.slice(0, PENDING_DATASET_CAP);
  if (datasets.length > checked.length) {
    notes.push(
      `You have pending requests on ${datasets.length} datasets; details are shown for the first ` +
        `${checked.length}. Check the rest in the Satori data portal.`
    );
  }

  const results = await mapWithLimit(checked, PENDING_CONCURRENCY, (d) =>
    client.getDatasetAccessDetails(d.id as string)
  );
  const pending: PendingRequest[] = [];
  let failed = 0;
  results.forEach((r, i) => {
    if (!r.ok) {
      failed++;
      return;
    }
    const details = asRecord(r.value);
    const request = asRecord(details?.pendingRequest);
    if (!request) return;
    pending.push({
      datasetId: checked[i].id as string,
      datasetName: str(details?.name) ?? str(checked[i].name),
      requestId: str(request.id),
      message: str(request.message),
      purpose: str(request.purpose),
    });
  });
  if (failed > 0) {
    notes.push(
      `The pending request on ${failed} dataset(s) could not be read. Try again, or check them ` +
        "in the Satori data portal."
    );
  }
  return pending;
}

/** The fields of a DataAccessRequestOverviewOutput (spec 9387-9436) worth showing. */
function historyEntry(r: Rec) {
  const dataset = asRecord(r.dataset);
  return {
    requestId: str(r.id),
    datasetId: str(dataset?.id),
    datasetName: str(dataset?.name),
    accessLevel: str(r.accessLevel),
    message: str(r.message),
    purpose: str(r.purpose),
    createdAt: str(r.createdAt),
    updatedAt: str(r.updatedAt),
  };
}

/**
 * The caller's past requests from GET /api/data-access-request/by-account-id
 * (spec 985-1083), asked for with identity=[email] and identityType=[USER]
 * (1029-1052) and a bounded page size, then filtered here record by record
 * with isRequestedBy — the server-side filter is not relied on. Returns
 * undefined (with a note) when the caller's email is unknown or the list
 * can't be read.
 */
async function listOwnRequestHistory(
  client: SatoriClient,
  caller: Caller,
  seen: Set<string>,
  notes: string[]
): Promise<ReturnType<typeof historyEntry>[] | undefined> {
  if (!caller.email) {
    notes.push(
      "Past requests are not shown: your email address could not be determined from your " +
        "sign-in, so they can't be matched to you. Check them in the Satori data portal."
    );
    return undefined;
  }
  let res: Rec | null;
  try {
    res = asRecord(
      await client.getAllAccessRequests({
        identity: [caller.email],
        identityType: ["USER"],
        pageSize: HISTORY_PAGE_SIZE,
      })
    );
  } catch (err) {
    notes.push(
      `Past requests could not be read (${(err as Error).message}). Try again, or check them ` +
        "in the Satori data portal."
    );
    return undefined;
  }
  if (!res || !Array.isArray(res.records)) {
    notes.push(
      "Past requests came back in an unexpected shape and are not shown. Check them in the " +
        "Satori data portal."
    );
    return undefined;
  }
  const records = res.records as unknown[];
  if (typeof res.count === "number" && res.count > records.length) {
    notes.push(
      "More past requests may exist than were checked here. See the full list in the Satori data portal."
    );
  }
  const history: ReturnType<typeof historyEntry>[] = [];
  for (const record of records) {
    if (!isRequestedBy(record, caller)) continue;
    const r = record as Rec;
    const id = str(r.id);
    if (id) {
      if (seen.has(id)) continue;
      seen.add(id);
    }
    history.push(historyEntry(r));
  }
  return history;
}

/** user_my_access_requests: the caller's own pending and past requests, nothing else. */
async function listOwnAccessRequests(client: SatoriClient) {
  const notes: string[] = [];
  const seen = new Set<string>();
  const pending = (await listOwnPendingRequests(client, notes)).filter((p) => {
    if (!p.requestId) return true;
    if (seen.has(p.requestId)) return false;
    seen.add(p.requestId);
    return true;
  });
  const caller = await currentCaller(client);
  const history = await listOwnRequestHistory(client, caller, seen, notes);
  return {
    scope: "Only requests you made are listed.",
    pending,
    ...(history ? { history } : {}),
    ...(notes.length ? { notes } : {}),
  };
}
