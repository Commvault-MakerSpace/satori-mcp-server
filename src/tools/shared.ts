/**
 * Shared helpers for tool registration: zod parameter fragments, the paging
 * text of the list tools' descriptions, the error wrapper that converts
 * thrown errors into MCP error results, the approver argument and merge used
 * by the access-request rules and the datasets, the data store locations of
 * datasets and custom classifiers, the network policy rules of network
 * policies and data stores, the time window check, the quoting of Satori's
 * values in this server's errors and notes, the read that starts every
 * read-modify-write update, and the profile-name update that the admin and
 * user profile tools share.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import { z } from "zod";
import {
  DATA_STORE_TYPES,
  APPROVER_TYPES,
  NODE_LOCATION_TYPES,
  LEGACY_LOCATION_TYPES,
  type ApproverIdentity,
  type DataStoreLocationInput,
  type NetworkPolicyInput,
  type NetworkPolicyRule,
  type NodeLocation,
  type SatoriClient,
} from "../satori-client.js";

/** Largest int32: page and pageSize are int32 on every list endpoint of the spec. */
export const INT32_MAX = 2_147_483_647;

/**
 * Paging of the list endpoints. In the spec page is a zero-based int32 that
 * defaults to 0, and pageSize an int32 that defaults to 5 on every list
 * endpoint but the audit log query (e.g. GET /api/v1/dataset, /api/users,
 * /api/v1/datastore). What count holds isn't the same on every endpoint
 * (GET .../direct-children counts the total only when asked to), so the
 * pageSize description doesn't say; a tool whose count is the total says so
 * in its description (pagedList).
 */
export const pageParams = {
  page: z
    .number()
    .int()
    .min(0)
    .max(INT32_MAX)
    .optional()
    .describe("Zero-based page number: 0 (the default) is the first page, 1 the second"),
  pageSize: z
    .number()
    .int()
    .min(1)
    .max(INT32_MAX)
    .optional()
    .describe(
      "Results per page, from 1. Satori returns 5 when this is left out. A page cut to fit this server's " +
        "output limit says in its note how to read on"
    ),
};

/**
 * How to read on from a page that the policy layer cut to fit the output
 * limit (src/tool-policy.ts), for the descriptions of the tools that page by
 * number. Such a page is shorter than Satori sent it, so it looks like the
 * last, and page + 1 skips the entries cut from it. Its note gives the page
 * and pageSize that read on; where no smaller page can, it says why, and then
 * to narrow the request if the tool takes something that narrows it, or else
 * where to view the rest (the Satori console or data portal).
 */
export const CUT_PAGE_HELP =
  "A page cut to fit this server's output limit has an `Output truncated:` note, however few entries it " +
  "shows: follow that note instead of asking for page + 1, which would skip the entries cut from the page.";

/**
 * How the spec's page/pageSize lists are paged (int32, defaults 0 and 5), for
 * tool descriptions.
 */
export function pagedList(what: string): string {
  return (
    `Satori returns one page of ${what} at a time: page 0 (the default) is the first, with 5 per page unless ` +
    `pageSize is set. count in the result is the total number of ${what}; while it is larger than the number ` +
    `returned so far, ask for the next page (page + 1, with the other arguments unchanged). ${CUT_PAGE_HELP}`
  );
}

export const searchParam = {
  search: z.string().optional().describe("Search by name or keyword"),
};

/**
 * An optional time window in epoch milliseconds (int64 in the spec). The tool
 * runs checkWindow on it before anything is sent.
 */
export const timeParams = {
  from: z
    .number()
    .int()
    .min(0)
    .optional()
    .describe(
      "Start of the time window, in milliseconds since 1970-01-01T00:00:00Z (13 digits for current dates). A " +
        "value that looks like seconds (10 or 11 digits) is refused, and so is a from later than to"
    ),
  to: z
    .number()
    .int()
    .min(0)
    .optional()
    .describe(
      "End of the time window, in milliseconds since 1970-01-01T00:00:00Z (13 digits for current dates). A " +
        "value that looks like seconds (10 or 11 digits) is refused"
    ),
};

// ── Spec enums and objects shared by several tool modules ───────────
// The enums themselves live in satori-client.ts, beside the request body
// types that use them.

export { DATA_STORE_TYPES, APPROVER_TYPES };

export type Json = Record<string, unknown>;

export function isRecord(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Throw an error whose message the tool returns as it is. */
export function fail(message: string): never {
  throw new Error(message);
}

// ── Satori's values in this server's errors and notes ──────────────

/** Longest value from Satori's answer that an error or a note of this server repeats. */
export const MAX_QUOTED_CHARS = 80;

/**
 * A value from Satori's answer as this server's own errors and notes repeat
 * it: on one line (control characters, NEL and the Unicode line and paragraph
 * separators become a space), cut to max characters with an ellipsis, and
 * JSON-quoted. Satori's records hold text that people write (group names,
 * purposes) and that can say anything, so a value is never repeated whole and
 * always reads as a quoted value, not as part of the server's own sentence.
 */
export function quoteServerValue(v: unknown, max = MAX_QUOTED_CHARS): string {
  const line = Array.from(String(v).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " "));
  return JSON.stringify(line.length > max ? `${line.slice(0, max).join("")}…` : line.join(""));
}

// ── Time windows ────────────────────────────────────────────────────

/**
 * Epoch values from 10^9 up to 10^11 are 1970-01-12 to 1973-03-03 in
 * milliseconds, but 2001 to 5138 in seconds: a time window given in seconds.
 */
const SECONDS_LIKE_MIN = 1e9;
const SECONDS_LIKE_MAX = 1e11;

function isoTime(ms: number): string | undefined {
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/** Refuse a from or to that is almost certainly in seconds, not milliseconds. */
function refuseSeconds(name: "from" | "to", value: number | undefined): void {
  if (value === undefined || value < SECONDS_LIKE_MIN || value >= SECONDS_LIKE_MAX) return;
  fail(
    `${name} (${value}) looks like seconds since 1970, not milliseconds: as milliseconds it is ` +
      `${isoTime(value)}. Pass epoch milliseconds, 13 digits for current dates (${value * 1000} if you meant ` +
      `${isoTime(value * 1000)}). Nothing was queried.`
  );
}

/**
 * Check a time window in epoch milliseconds before it is sent: a from or to
 * that looks like seconds is refused, and so is a from later than to when
 * both are given. Fills in nothing.
 */
export function checkWindow(from: number | undefined, to: number | undefined): void {
  refuseSeconds("from", from);
  refuseSeconds("to", to);
  if (from !== undefined && to !== undefined) refuseEmptyWindow(from, to);
}

/** Refuse a window whose from is later than its to (checkWindow does this when both are given). */
export function refuseEmptyWindow(from: number, to: number): void {
  if (from <= to) return;
  fail(
    `from (${from}) is later than to (${to}), so the time window is empty. Nothing was queried. ` +
      "Pass a from earlier than to, both in epoch milliseconds."
  );
}

// ── Lists an update replaces ────────────────────────────────────────

/** How many of the entries an update drops or adds its result lists. */
export const MAX_LISTED_ENTRIES = 50;

/** Entries of a list as a write's result reports them: how many, and the first MAX_LISTED_ENTRIES. */
export interface ListedEntries {
  count: number;
  first: unknown[];
}

/** Entries as a write's result reports them. */
export function listedEntries(entries: readonly unknown[]): ListedEntries {
  return { count: entries.length, first: entries.slice(0, MAX_LISTED_ENTRIES) };
}

/**
 * The entries of before that after doesn't have, compared by key, as a
 * write's result reports them (each shown as show gives it).
 */
export function droppedEntries<T>(
  before: readonly T[],
  after: readonly T[],
  key: (x: T) => string,
  show: (x: T) => unknown = (x) => x
): ListedEntries {
  const kept = new Set(after.map(key));
  return listedEntries(before.filter((x) => !kept.has(key(x))).map(show));
}

/**
 * The sentence for an update's description about a list it replaces whole:
 * a list read from a result that was cut to fit this server's output limit is
 * not complete, and passing it back would remove what the cut left out.
 */
export function cutListWarning(lists: string, readTool: string): string {
  return (
    `If ${readTool}'s result has an \`Output truncated:\` note, the ${lists} it shows may be incomplete: don't ` +
    "pass them back, since entries it left out would be removed."
  );
}

/**
 * Approver keys other than type and id, as the error names them: the keys,
 * and the approver by its type and its id cut to 64 characters, when it has
 * them.
 */
function unknownApproverKeys(keys: readonly PropertyKey[], approver: unknown): string {
  const a = isRecord(approver) ? approver : {};
  const type = (APPROVER_TYPES as readonly unknown[]).includes(a.type) ? ` ${String(a.type)}` : "";
  const id = typeof a.id === "string" ? ` ${JSON.stringify(a.id.length > 64 ? `${a.id.slice(0, 64)}…` : a.id)}` : "";
  const names = keys.map((k) => JSON.stringify(String(k))).join(", ");
  return `Unknown key${keys.length > 1 ? "s" : ""} ${names} in the${type} approver${id}, which takes only type and id`;
}

/**
 * What each approver type takes, for the approvers of the access request
 * rules and the datasets. GroupApproverIdentity and DirectoryApproverIdentity
 * are both { id } with no description (11771-11816), so which kind of group
 * each takes is left to the existing approvers or the user.
 */
export const APPROVERS_HELP =
  'Each approver is { type, id }, e.g. [{ "type": "USER", "id": "<user id>" }] or [{ "type": "MANAGER" }]. ' +
  "USER takes a user ID from admin_list_users. GROUP and DIRECTORY take a group ID: admin_list_groups lists " +
  "Satori directory groups and admin_list_idp_groups identity provider groups, and the API doesn't document " +
  "which kind each type takes, so follow the types existing approvers show (admin_get_dataset, " +
  "admin_list_access_request_rules) or ask the user. MANAGER is the requester's manager: it takes no id (one " +
  "given is not sent) and is sent once even if listed more than once. Keys other than type and id are refused";

/**
 * An array of ApproverIdentity (User/Group/Directory/ManagerApproverIdentity,
 * 11771-11816). The spec's reads list approvers in the same shape
 * (DataSetOutput and DataAccessRequestRuleOutput list ApproverIdentity), so
 * it has no output-only keys to accept: a key other than type and id is
 * refused, not dropped, as in the other request objects, and the error names
 * the key and the approver. The JSON Schema says so (additionalProperties:
 * false). A tool that describes the list itself keeps APPROVERS_HELP in its
 * own description.
 */
export const approversArg = z
  .array(
    z
      .strictObject(
        {
          type: z.enum(APPROVER_TYPES).describe("USER, GROUP, DIRECTORY or MANAGER (the requester's manager)"),
          id: z
            .string()
            .min(1)
            .max(256)
            .optional()
            .describe("User, group or directory ID; leave out for MANAGER, which takes none (one given is not sent)"),
        },
        {
          error: (iss) => (iss.code === "unrecognized_keys" ? unknownApproverKeys(iss.keys, iss.input) : undefined),
        }
      )
      .refine((a) => a.type === "MANAGER" || a.id !== undefined, {
        message: "id is required for USER, GROUP and DIRECTORY approvers",
      })
  )
  .describe(`Who approves access requests. ${APPROVERS_HELP}`);

export type ApproverArg = ApproverIdentity;

/** ApproverIdentity is {type, id} (11619-11630, 11771-11816), and
 * ManagerApproverIdentity (11805-11808) has no id: an id on a MANAGER
 * approver, or any other key a current approver read back has (the spec's
 * reads list none, but a live answer may), is not sent back. Works on
 * unchecked records too, for comparing before and after in the form the
 * update sends. */
export function approverFields(a: Json | ApproverIdentity): Json {
  const out: Json = { type: a.type };
  if (a.type !== "MANAGER" && typeof a.id === "string") out.id = a.id;
  return out;
}

/** An approver as the ApproverIdentity the API takes: its type, and its id
 * unless it is MANAGER, whose subtype has none (11805-11808). */
export function approverIdentity(a: ApproverIdentity): ApproverIdentity {
  return a.type !== "MANAGER" && typeof a.id === "string" ? { type: a.type, id: a.id } : { type: a.type };
}

/** A list of approvers as the ApproverIdentity list to send. Without its id
 * every MANAGER approver is the same { type: "MANAGER" }, so one is sent
 * however many are listed, at the place of the first. */
export function approverIdentities(list: readonly ApproverIdentity[]): ApproverIdentity[] {
  const out: ApproverIdentity[] = [];
  for (const a of list) {
    if (a.type === "MANAGER" && out.some((b) => b.type === "MANAGER")) continue;
    out.push(approverIdentity(a));
  }
  return out;
}

/** A current approver that can be sent back as it is: a known type, and an
 * ID unless it is MANAGER (User/Group/DirectoryApproverIdentity, 11771-11816). */
function isCompleteApprover(x: unknown): x is ApproverIdentity {
  if (!isRecord(x) || typeof x.type !== "string") return false;
  if (!(APPROVER_TYPES as readonly string[]).includes(x.type)) return false;
  return x.type === "MANAGER" || (typeof x.id === "string" && x.id !== "");
}

/**
 * The approvers to send in a read-modify-write update: the requested ones, or
 * the current ones, as ApproverIdentity (approverIdentities). None currently:
 * left out. Current approvers that can't be sent back as they are stop the
 * update.
 */
export function mergeApprovers(
  label: string,
  cur: Json,
  requested: ApproverArg[] | undefined
): ApproverIdentity[] | undefined {
  if (requested !== undefined) return approverIdentities(requested);
  const v = cur.approvers;
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || !v.every(isCompleteApprover)) {
    fail(
      `The current approvers of ${label} could not be read completely (each needs a type, and an id unless it is ` +
        "MANAGER), so they can't be kept. Nothing was changed. Ask the user who should approve requests and pass " +
        'approvers explicitly, e.g. [{ "type": "USER", "id": "<user id>" }].'
    );
  }
  return approverIdentities(v);
}

/**
 * A copy without null values. Satori's answers carry null for fields that are
 * not set, and a null field and a missing one mean the same in a request
 * body, so a value copied from a read is checked and sent without its nulls.
 */
export function withoutNulls(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(withoutNulls);
  if (!isRecord(v)) return v;
  const out: Json = {};
  for (const [k, x] of Object.entries(v)) if (x !== null) out[k] = withoutNulls(x);
  return out;
}

// ── Data store locations (datasets and custom classifier scopes) ────

/** RelationalSemiPathField (10232-10240): a JSON path inside a column. */
const semiPathArg = z.strictObject({
  value: z.string().min(1).describe("JSON path inside the column, e.g. $.address.city"),
  type: z.enum(["JSON"]).optional(),
});

const legacyField = () => z.string().min(1).optional();

/**
 * The fields that name where a deprecated location is, its outermost level;
 * a location needs one of them. Athena's catalog may be left out (db alone
 * names the database); an asset is named by its name or its locationParts.
 */
const LEGACY_ANCHORS: Record<(typeof LEGACY_LOCATION_TYPES)[number], readonly string[]> = {
  RELATIONAL_LOCATION: ["db"],
  MYSQL_LOCATION: ["db"],
  ATHENA_LOCATION: ["catalog", "db"],
  DATABRICKS_LOCATION: ["catalog"],
  MONGO_LOCATION: ["db"],
  S3_LOCATION: ["bucket"],
  DATABRICKS_EXTERNAL_LOCATION: ["name", "url"],
  GRAPHQL_LOCATION: ["endpoint"],
  SNOWFLAKE_WAREHOUSE_LOCATION: ["name"],
  ASSET_LOCATION: ["name", "locationParts"],
};

/**
 * The deprecated AbstractLocationDto (10025-10046), one strict object per
 * subtype (RelationalLocationDto 10216, MySqlLocationDto 10202,
 * AthenaLocationDto 10106, DatabricksLocationDto 10132, MongoLocationDto
 * 10192, S3LocationDto 10241, DatabricksExternalLocationDto 10122,
 * GraphQLLocationDto 10148, SnowflakeWorkhouseLocationDto 10251,
 * AssetLocationDto 10046). The spec's discriminator has no mapping; each type
 * is matched to the subtype of the same name. A misspelled field, or a field
 * of another subtype, is refused: Satori would ignore it and could read the
 * location as the whole database or data store. For the same reason a
 * location must name its outermost level (LEGACY_ANCHORS): a semiPath,
 * assetType or parentTypes alone names no database, bucket or asset.
 *
 * It is applied as a refinement of locationArg rather than exposed as the
 * field's schema, which keeps the tools' JSON Schema small (ten subtypes, in
 * every location list of every tool that takes one).
 */
const legacyLocationCheck = z
  .discriminatedUnion("type", [
    z.strictObject({
      type: z.literal("RELATIONAL_LOCATION"),
      db: legacyField(),
      schema: legacyField(),
      table: legacyField(),
      column: legacyField(),
      semiPath: semiPathArg.optional(),
    }),
    z.strictObject({
      type: z.literal("MYSQL_LOCATION"),
      db: legacyField(),
      table: legacyField(),
      column: legacyField(),
      semiPath: semiPathArg.optional(),
    }),
    z.strictObject({
      type: z.literal("ATHENA_LOCATION"),
      catalog: legacyField(),
      db: legacyField(),
      table: legacyField(),
      column: legacyField(),
      semiPath: semiPathArg.optional(),
    }),
    z.strictObject({
      type: z.literal("DATABRICKS_LOCATION"),
      catalog: legacyField(),
      schema: legacyField(),
      table: legacyField(),
      column: legacyField(),
      semiPath: semiPathArg.optional(),
    }),
    z.strictObject({ type: z.literal("MONGO_LOCATION"), db: legacyField(), collection: legacyField() }),
    z.strictObject({ type: z.literal("S3_LOCATION"), bucket: legacyField(), objectKey: legacyField() }),
    z.strictObject({ type: z.literal("DATABRICKS_EXTERNAL_LOCATION"), name: legacyField(), url: legacyField() }),
    z.strictObject({
      type: z.literal("GRAPHQL_LOCATION"),
      endpoint: legacyField(),
      rootType: legacyField(),
      field: legacyField(),
      semiPath: semiPathArg.optional(),
    }),
    z.strictObject({ type: z.literal("SNOWFLAKE_WAREHOUSE_LOCATION"), name: legacyField() }),
    z.strictObject({
      type: z.literal("ASSET_LOCATION"),
      assetType: z.enum(NODE_LOCATION_TYPES).optional(),
      name: legacyField(),
      locationParts: z.array(z.string().min(1)).optional(),
      parentTypes: z.array(z.enum(NODE_LOCATION_TYPES)).optional(),
    }),
  ])
  .superRefine((loc, ctx) => {
    const anchors = LEGACY_ANCHORS[loc.type];
    const named = anchors.some((f) => {
      const v = (loc as Record<string, unknown>)[f];
      return Array.isArray(v) ? v.length > 0 : v !== undefined;
    });
    if (!named) {
      ctx.addIssue({
        code: "custom",
        path: [anchors[0]],
        message: `A deprecated ${loc.type} needs ${anchors.join(" or ")}, which says where it is`,
      });
    }
  });

const LEGACY_FIELDS_HELP =
  "RELATIONAL_LOCATION db (required), schema, table, column, semiPath; MYSQL_LOCATION db (required), table, " +
  "column, semiPath; ATHENA_LOCATION catalog, db (one of them required), table, column, semiPath; " +
  "DATABRICKS_LOCATION catalog (required), schema, table, column, semiPath; MONGO_LOCATION db (required), " +
  "collection; S3_LOCATION bucket (required), objectKey; DATABRICKS_EXTERNAL_LOCATION name, url (one of them " +
  "required); GRAPHQL_LOCATION endpoint (required), rootType, field, semiPath; SNOWFLAKE_WAREHOUSE_LOCATION " +
  "name (required); ASSET_LOCATION name, locationParts (one of them required), assetType, parentTypes " +
  "(semiPath is { value, type: JSON }; null fields are ignored)";

/**
 * DataStoreLocationInput (11873-11890), the location of a dataset
 * (DataSetInput) and of a custom classifier's scope (ClassifierScopeInput).
 * Unknown keys are refused, not dropped: a dropped location_path or a
 * misspelled key would otherwise leave { dataStoreId } alone, which is the
 * whole data store. location is the deprecated AbstractLocationDto, checked
 * per subtype (legacyLocationCheck) and sent only when there is no
 * locationPath, as a location Satori returns may still carry it.
 * DatasetLocationOutput (11753-11770) has the same fields, so a location
 * copied from a read is accepted as it is: a null locationPath, path part type
 * or location counts as left out (locationInput).
 */
export const locationArg = z
  .strictObject({
    dataStoreId: z.string().min(1).max(256).describe("ID of the data store, from admin_list_data_stores"),
    locationPath: z
      .array(
        z.strictObject({
          name: z.string().min(1).describe("Name of this part of the path, e.g. a database, schema or table name"),
          type: z
            .enum(NODE_LOCATION_TYPES)
            .nullish()
            .describe(
              "What this part is, e.g. DATABASE, SCHEMA or TABLE (optional: Satori works it out from the data " +
                "store type and the path length; null counts as left out)"
            ),
        })
      )
      .nullish()
      .describe(
        "Path inside the data store, outermost part first. Leave out or pass null (and location too) for the " +
          "whole data store."
      ),
    location: z
      .looseObject({ type: z.enum(LEGACY_LOCATION_TYPES).describe("Kind of location, e.g. RELATIONAL_LOCATION") })
      .nullish()
      .describe(
        "Deprecated form of the path, as Satori's answers may still show it, e.g. " +
          '{ "type": "RELATIONAL_LOCATION", "db": "sales", "schema": "public", "table": "orders" }. Used only when ' +
          "locationPath is left out, null or empty, and then each type takes only its own fields and must name its " +
          "outermost level (e.g. db or bucket); null fields are ignored, and null counts as left out. Give " +
          "locationPath instead when you can."
      ),
  })
  .superRefine((loc, ctx) => {
    // The deprecated location is sent only without a path (locationInput), so
    // that is when its fields must be right.
    if (loc.location === undefined || loc.location === null) return;
    if (loc.locationPath !== undefined && loc.locationPath !== null && loc.locationPath.length > 0) return;
    const checked = legacyLocationCheck.safeParse(withoutNulls(loc.location));
    if (checked.success) return;
    for (const issue of checked.error.issues) {
      ctx.addIssue({
        code: "custom",
        path: ["location", ...issue.path],
        message: `${issue.message}. A deprecated location takes these fields by type: ${LEGACY_FIELDS_HELP}`,
      });
    }
  });

/** The location format, for the descriptions of the tools that take locations. */
export const LOCATION_FORMAT_HELP =
  'A location is { "dataStoreId": "<ID from admin_list_data_stores>", "locationPath": [{ "name": "sales" }, ' +
  '{ "name": "public" }, { "name": "orders" }] }: the path inside the data store, outermost part first (here ' +
  'database, schema, table); each part may also give its type, e.g. "TABLE". From an asset found with ' +
  "admin_search_assets (filter by dataStoreIds), admin_get_asset_children or admin_get_asset, take its " +
  "dataStoreId, and its locationParts as the names with the matching locationPartTypes as the types. A " +
  "location with only dataStoreId is the whole data store. Keys other than dataStoreId, locationPath and the " +
  "deprecated location are refused.";

function isNodeLocationType(v: unknown): v is (typeof NODE_LOCATION_TYPES)[number] {
  return typeof v === "string" && (NODE_LOCATION_TYPES as readonly string[]).includes(v);
}

function isLegacyLocationType(v: unknown): v is (typeof LEGACY_LOCATION_TYPES)[number] {
  return typeof v === "string" && (LEGACY_LOCATION_TYPES as readonly string[]).includes(v);
}

/**
 * A location in the DataStoreLocationInput shape (11873-11890), from a read
 * (DatasetLocationOutput, 11753-11770) or from the caller, or undefined if it
 * can't be sent back as it is. Path parts keep only name and type. The
 * deprecated location field is sent only when there is no locationPath, so a
 * location never silently widens to its whole data store, and without its
 * null fields.
 */
export function locationInput(loc: unknown): DataStoreLocationInput | undefined {
  if (!isRecord(loc) || typeof loc.dataStoreId !== "string" || loc.dataStoreId === "") return undefined;
  const dataStoreId = loc.dataStoreId;
  const path = loc.locationPath;
  let parts: NodeLocation[] | undefined;
  if (path !== undefined && path !== null) {
    if (!Array.isArray(path)) return undefined;
    parts = [];
    for (const p of path) {
      if (!isRecord(p) || typeof p.name !== "string" || p.name === "") return undefined;
      if (p.type === undefined || p.type === null) parts.push({ name: p.name });
      else if (isNodeLocationType(p.type)) parts.push({ name: p.name, type: p.type });
      else return undefined;
    }
    if (parts.length > 0) return { dataStoreId, locationPath: parts };
  }
  const legacy = loc.location;
  if (legacy !== undefined && legacy !== null) {
    if (!isRecord(legacy) || !isLegacyLocationType(legacy.type)) return undefined;
    return { dataStoreId, location: { ...(withoutNulls(legacy) as Json), type: legacy.type } };
  }
  return parts ? { dataStoreId, locationPath: [] } : { dataStoreId };
}

/**
 * What a location is, for comparing the locations before and after an
 * update: its data store and its path's names (a part's type, which Satori
 * can work out, aside), or its deprecated location, or the whole data store.
 */
export function locationKey(loc: DataStoreLocationInput): string {
  if (loc.locationPath && loc.locationPath.length > 0) {
    return JSON.stringify([loc.dataStoreId, "path", loc.locationPath.map((p) => p.name)]);
  }
  if (loc.location) {
    const fields = Object.entries(loc.location).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return JSON.stringify([loc.dataStoreId, "location", fields]);
  }
  return JSON.stringify([loc.dataStoreId, "whole data store"]);
}

// ── Network policy rules (network policies and data stores) ─────────

/**
 * NetworkPolicyRule (10474-10482): IPRange items are { ipRange } (10425).
 * Strict: a misspelled key would be dropped, and the rules passed replace a
 * whole list. A rule needs at least one range: one without would allow or
 * block nothing. note may be null, as Satori shows a rule without one; null
 * is sent as left out (networkRuleBody).
 */
export const networkRuleArg = z.strictObject({
  ipRanges: z
    .array(
      z.strictObject({
        ipRange: z.string().min(1).describe("An IP address or CIDR range, e.g. 203.0.113.0/24"),
      })
    )
    .min(1)
    .describe('The addresses the rule covers, at least one, each { "ipRange": "<IP address or CIDR range>" }'),
  note: z
    .string()
    .nullish()
    .describe("A note about the rule, e.g. whose addresses these are (null, as Satori shows a rule without one, counts as left out)"),
});

/** A caller's rule (checked by networkRuleArg) as NetworkPolicyRule: ipRanges, and note unless it is null. */
export function networkRuleBody(r: z.infer<typeof networkRuleArg>): NetworkPolicyRule {
  const ipRanges = r.ipRanges.map((x) => ({ ipRange: x.ipRange }));
  return typeof r.note === "string" ? { ipRanges, note: r.note } : { ipRanges };
}

/** A NetworkPolicyRule as a read returns it, in the input shape (10474-10482); undefined if it can't be. */
function currentNetworkRule(r: unknown): NetworkPolicyRule | undefined {
  if (!isRecord(r)) return undefined;
  const out: NetworkPolicyRule = {};
  if (r.ipRanges !== undefined && r.ipRanges !== null) {
    if (!Array.isArray(r.ipRanges)) return undefined;
    const ranges: { ipRange: string }[] = [];
    for (const x of r.ipRanges) {
      if (!isRecord(x) || typeof x.ipRange !== "string") return undefined;
      ranges.push({ ipRange: x.ipRange });
    }
    out.ipRanges = ranges;
  }
  if (r.note !== undefined && r.note !== null) {
    if (typeof r.note !== "string") return undefined;
    out.note = r.note;
  }
  return out;
}

export const NETWORK_POLICY_FIELDS = ["name", "allowedRules", "blockedRules"] as const;
export type NetworkPolicyField = (typeof NETWORK_POLICY_FIELDS)[number];

/**
 * NetworkPolicyInput (10483-10495) for an update, field by field: each of
 * name, allowedRules and blockedRules the caller gives replaces that field
 * (a list given replaces the whole list, [] empties it), and each one left
 * out is kept as the current policy has it, in the input shape. current()
 * gives the current policy (NetworkPolicyOutput, or a data store's
 * NetworkPolicyMinimalOutput), or undefined when there is none; it is called
 * only for a field the caller leaves out. A current value that isn't set is
 * left out; one that can't be sent back as it is stops the update
 * (unreadable).
 */
export function mergeNetworkPolicy(
  given: { name?: string; allowedRules?: NetworkPolicyRule[]; blockedRules?: NetworkPolicyRule[] },
  current: () => Json | undefined,
  unreadable: (field: NetworkPolicyField) => never
): NetworkPolicyInput {
  const body: NetworkPolicyInput = {};
  for (const k of NETWORK_POLICY_FIELDS) {
    if (k === "name") {
      if (given.name !== undefined) {
        body.name = given.name;
        continue;
      }
    } else if (given[k] !== undefined) {
      body[k] = given[k];
      continue;
    }
    const v = current()?.[k];
    if (v === undefined || v === null) continue;
    if (k === "name") {
      body.name = typeof v === "string" ? v : unreadable(k);
      continue;
    }
    if (!Array.isArray(v)) unreadable(k);
    body[k] = (v as unknown[]).map((r) => currentNetworkRule(r) ?? unreadable(k));
  }
  return body;
}

/** The address ranges a list of rules covers: what the list allows or blocks. */
function ruleRanges(rules: readonly NetworkPolicyRule[] | undefined): string[] {
  const ranges = (rules ?? []).flatMap((r) => (r.ipRanges ?? []).map((x) => x.ipRange));
  return [...new Set(ranges.filter((x): x is string => typeof x === "string"))];
}

/**
 * For each rule list the caller passes (allowedRules, blockedRules), the
 * address ranges of the current list that the new list doesn't cover, keyed
 * by prefix plus the list's name: what is no longer allowed or blocked. A
 * current list that can't be read is left out of this summary (the update
 * itself doesn't need it).
 */
export function droppedRuleRanges(
  given: { allowedRules?: NetworkPolicyRule[]; blockedRules?: NetworkPolicyRule[] },
  current: () => Json | undefined,
  prefix = ""
): Record<string, ListedEntries> {
  const out: Record<string, ListedEntries> = {};
  for (const k of ["allowedRules", "blockedRules"] as const) {
    const now = given[k];
    if (now === undefined) continue;
    // Only this list is read: the name and the other list are given, so they aren't.
    const other = k === "allowedRules" ? "blockedRules" : "allowedRules";
    let before: NetworkPolicyInput;
    try {
      before = mergeNetworkPolicy({ name: "", [other]: [] }, current, () => fail("unreadable"));
    } catch {
      continue;
    }
    out[`${prefix}${k}`] = droppedEntries(ruleRanges(before[k]), ruleRanges(now), (r) => r);
  }
  return out;
}

/**
 * Read the object an update applies to. Any failure, or an answer that is not
 * a record with an id or a name (an empty 2xx body comes back as
 * { success, status }), stops the update before anything is written.
 */
export async function readForUpdate(read: () => Promise<unknown>, label: string, listTool: string): Promise<Json> {
  let cur: unknown;
  try {
    cur = await read();
  } catch (err) {
    fail(
      `Could not read ${label} before changing it, so nothing was changed (${String((err as Error)?.message ?? err)}). ` +
        `Check the ID with ${listTool} and try again.`
    );
  }
  if (!isRecord(cur) || (typeof cur.id !== "string" && typeof cur.name !== "string")) {
    fail(`Satori returned no readable ${label}, so nothing was changed. Check the ID with ${listTool} and try again.`);
  }
  return cur;
}

// ── Profile names ───────────────────────────────────────────────────

/**
 * Change a user's names: PUT /api/users/{id}/profile. UserProfileInput
 * requires both firstName and lastName, each at least one character
 * (11117-11128), so a name the caller leaves out is read and sent back as it
 * is. It is read from the user's record (GET /api/users/{id}, UserResourceDto,
 * 4032-4086 and 10926-10994). With ownProfile (the signed-in user changing
 * their own names), the caller's own profile is read first: GET
 * /api/users/me/profile, the Satori CLI's endpoint, which data consumers can
 * read but which isn't in the spec; data consumers usually can't read
 * /api/users/{id}. A read counts only when its record is the user's (see
 * recordsOfUser) and carries the name as a non-empty string. Nothing is sent
 * when neither name is given (refused before the user is resolved), or when
 * no read gives the name. Used by admin_update_user_profile and
 * user_update_profile.
 */
export async function updateProfileNames(
  client: SatoriClient,
  resolveUserId: () => Promise<string>,
  given: { firstName?: string; lastName?: string },
  label: string,
  options: { ownProfile?: boolean } = {}
): Promise<unknown> {
  if (given.firstName === undefined && given.lastName === undefined) {
    fail("Pass firstName, lastName or both: as it is, the call changes nothing. Nothing was changed.");
  }
  const userId = await resolveUserId();
  return client.updateUserProfile(userId, await profileNames(client, userId, given, label, options.ownProfile === true));
}

/**
 * The parts of a read's answer that are the user's own record. UserResourceDto
 * (GET /api/users/{id}) has the user's id as id. The own-profile endpoint
 * isn't in the spec, so its answer is taken in the shapes the server's
 * identity lookup accepts for it (SatoriClient.resolveCurrentUser): the id as
 * id or userId at the top level, or as id in a nested user or profile record.
 * A record whose id is not the user's is never used.
 */
function recordsOfUser(cur: unknown, userId: string, ownProfileShapes: boolean): Json[] {
  if (!isRecord(cur)) return [];
  const out: Json[] = [];
  if (cur.id === userId || (ownProfileShapes && cur.userId === userId)) out.push(cur);
  if (ownProfileShapes) {
    for (const key of ["user", "profile"]) {
      const nested = cur[key];
      if (isRecord(nested) && nested.id === userId) out.push(nested);
    }
  }
  return out;
}

async function profileNames(
  client: SatoriClient,
  userId: string,
  given: { firstName?: string; lastName?: string },
  label: string,
  ownProfile: boolean
): Promise<{ firstName: string; lastName: string }> {
  const { firstName, lastName } = given;
  if (firstName !== undefined && lastName !== undefined) return { firstName, lastName };
  const missing = firstName === undefined ? "firstName" : "lastName";
  const reads: [string, () => Promise<unknown>, boolean][] = [];
  if (ownProfile) reads.push(["GET /api/users/me/profile", () => client.getMyProfile(), true]);
  reads.push([`GET /api/users/${userId}`, () => client.getUser(userId), false]);
  const problems: string[] = [];
  for (const [where, read, ownProfileShapes] of reads) {
    let cur: unknown;
    try {
      cur = await read();
    } catch (err) {
      problems.push(String((err as Error)?.message ?? err));
      continue;
    }
    const records = recordsOfUser(cur, userId, ownProfileShapes);
    if (records.length === 0) {
      problems.push(`${where}: the record Satori returned doesn't carry this user's id, so it can't be used`);
      continue;
    }
    const kept = records.map((r) => r[missing]).find((v): v is string => typeof v === "string" && v !== "");
    if (kept !== undefined) {
      return firstName === undefined ? { firstName: kept, lastName: lastName! } : { firstName, lastName: kept };
    }
    problems.push(`${where}: no ${missing} in the record Satori returned for this user`);
  }
  fail(
    `Satori takes both names in a profile update, and the current ${missing} of ${label} could not be read ` +
      `(${problems.join("; ")}). Nothing was changed. Ask the user for both names and pass firstName and lastName.`
  );
}


/**
 * Run an admin-catalog read, falling back to its data-portal equivalent when a
 * user token is rejected — data consumers can't read /api/v1/dataset or
 * /api/v1/datastore, but the portal's access-details views cover the same data.
 */
export async function withPortalFallback<T>(
  client: SatoriClient,
  adminRead: () => Promise<T>,
  portalRead: () => Promise<T>
): Promise<T> {
  try {
    return await adminRead();
  } catch (err) {
    if (client.getAuthStatus().mode !== "user-token") throw err;
    return portalRead();
  }
}

export async function safeCall(fn: () => Promise<unknown>) {
  try {
    const result = await fn();
    return {
      content: [
        { type: "text" as const, text: JSON.stringify(result, null, 2) },
      ],
    };
  } catch (err: any) {
    return {
      content: [{ type: "text" as const, text: `Error: ${err.message}` }],
      isError: true,
    };
  }
}
