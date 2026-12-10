/**
 * Admin: datasets and data stores (read + write + advanced ops).
 *
 * Dataset and data store updates are read-modify-write: the PUT takes the
 * whole DataSetInput or DataStoreInput, so the object is read first and every
 * input field the caller leaves out is sent back as Satori returned it, in the
 * input shape. Output-only fields are never sent. A current value that can't
 * be sent back as it is stops the update. Stored data store credentials can't
 * be read back, so an update of a data store that has them stops unless the
 * caller accepts the risk (see dataStoreUpdateBody and storedCredentials).
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import {
  SatoriClient,
  DATA_STORE_TYPES,
  type DataSetInput,
  type DataStoreInput,
  type DataStoreLocationInput,
  type DataStoreType,
  type NetworkPolicyInput,
} from "../satori-client.js";
import {
  safeCall,
  searchParam,
  approversArg,
  approverIdentities,
  approverFields,
  mergeApprovers,
  readForUpdate,
  isRecord,
  fail,
  locationArg,
  locationInput,
  locationKey,
  networkRuleArg,
  networkRuleBody,
  mergeNetworkPolicy,
  droppedRuleRanges,
  droppedEntries,
  cutListWarning,
  CUT_PAGE_HELP,
  LOCATION_FORMAT_HELP,
  APPROVERS_HELP,
  type ListedEntries,
  type Json,
} from "./shared.js";

// ── Spec enums and argument schemas ─────────────────────────────────

/** A dataset's locations: DataStoreLocationInput (locationArg in shared.ts). */
const locationsArg = z.array(locationArg);

const LOCATIONS_HELP =
  `${LOCATION_FORMAT_HELP} admin_get_dataset shows a dataset's locations in this form; a null locationPath, part ` +
  "type or location in them counts as left out.";

/** The approvers parameter's text, after the lead each dataset tool gives it. */
const datasetApproversHelp = (lead: string) => `${lead} access requests to the dataset. ${APPROVERS_HELP}.`;

/**
 * NetworkPolicyInput (10483-10495). Strict: a misspelled allowedRules or
 * blockedRules would otherwise be dropped. The fields may be null, so a
 * policy copied from admin_get_data_store is accepted as it is; null counts
 * as left out (requestedNetworkPolicy), which on an update keeps the current
 * value (mergeNetworkPolicy).
 */
const networkPolicyArg = z
  .strictObject({
    name: z.string().nullish().describe("Policy name"),
    allowedRules: z.array(networkRuleArg).nullish().describe("Addresses allowed to connect"),
    blockedRules: z.array(networkRuleArg).nullish().describe("Addresses blocked from connecting"),
  })
  .describe(
    'Network policy, e.g. { "allowedRules": [{ "ipRanges": [{ "ipRange": "203.0.113.0/24" }], "note": "office" }] }. ' +
      "Null fields count as left out."
  );

/** The caller's network policy (checked by networkPolicyArg) as NetworkPolicyInput, null fields left out. */
function requestedNetworkPolicy(p: z.infer<typeof networkPolicyArg> | undefined): NetworkPolicyInput | undefined {
  if (p === undefined) return undefined;
  const out: NetworkPolicyInput = {};
  if (p.name !== undefined && p.name !== null) out.name = p.name;
  if (p.allowedRules !== undefined && p.allowedRules !== null) out.allowedRules = p.allowedRules.map(networkRuleBody);
  if (p.blockedRules !== undefined && p.blockedRules !== null) out.blockedRules = p.blockedRules.map(networkRuleBody);
  return out;
}

/** DataStoreInput.originPort and customIngressPort are int32 (12736-12806); a port is 1-65535. */
const portArg = z.number().int().min(1).max(65535);

const projectIdsArg = z
  .array(z.string().min(1))
  .describe("BigQuery: the project IDs; Athena: the AWS account ID; CockroachDB: the cluster ID");

/**
 * Data store types admin_create_data_store refuses: MongoDBSettingsDto is
 * "Required on creation of MongoDB data store" (9903-9921), and Databricks
 * and Fabric stores take their workspace and credentials in dataStoreSettings
 * (12815-12840), which the tool doesn't send.
 */
const CONSOLE_ONLY_TYPES = ["MONGO", "DATABRICKS", "FABRIC"] as const;
type CreatableType = Exclude<DataStoreType, (typeof CONSOLE_ONLY_TYPES)[number]>;
const CREATABLE_TYPES = DATA_STORE_TYPES.filter(
  (t): t is CreatableType => !(CONSOLE_ONLY_TYPES as readonly string[]).includes(t)
);
/**
 * page and pageSize of the paged list endpoints (GET /api/v1/dataset,
 * /api/v1/datastore, /api/v1/dataset/access-details): int32, defaulting to 0
 * and 5. Whole numbers only, so a fractional or negative page is refused
 * rather than sent.
 */
const INT32_MAX = 2_147_483_647;
const listPageParams = {
  page: z.number().int().min(0).max(INT32_MAX).optional().describe("Page to return; 0 (the default) is the first page"),
  pageSize: z
    .number()
    .int()
    .min(1)
    .max(INT32_MAX)
    .optional()
    .describe("Records per page; Satori returns 5 when this is left out"),
};

/** How the paged list tools page (the spec's page and pageSize default to 0 and 5). */
const pageHelp = (things: string) =>
  `Satori returns one page at a time: 5 ${things} unless pageSize is set, and page 0 (the default) is the ` +
  "first page. A page with as many records as pageSize may not be the last: ask for page + 1 until a page " +
  `comes back shorter. ${CUT_PAGE_HELP}`;

const USER_ID_HELP =
  "Satori user ID (from admin_list_users) whose access to describe. Leave out for the identity this server " +
  "is signed in as.";

const CONSOLE_ONLY_HELP =
  "MONGO, DATABRICKS and FABRIC data stores need settings this tool doesn't send (MongoDB deployment settings; " +
  "Databricks and Fabric workspace and credentials): register those in the Satori console";

// ── Read-modify-write helpers ───────────────────────────────────────

function isString(v: unknown): v is string {
  return typeof v === "string";
}

function isNumber(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

/** DataPolicyRulesInput.priority is int32 (11817-11826). */
function isInt32(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= -2_147_483_648 && v <= 2_147_483_647;
}

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === "string");
}

function isOneOf<T extends string>(values: readonly T[]): (v: unknown) => v is T {
  return (v: unknown): v is T => typeof v === "string" && (values as readonly string[]).includes(v);
}

const isDataStoreType = isOneOf(DATA_STORE_TYPES);

/** The listed fields of a record that are set; undefined if there are none. */
function pick(source: Json, keys: readonly string[]): Json | undefined {
  const out: Json = {};
  for (const k of keys) if (source[k] !== undefined && source[k] !== null) out[k] = source[k];
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * A current value to send back unchanged: undefined when Satori returned none,
 * the value when it has the input's type. Anything else stops the update.
 */
function keep<T>(label: string, cur: Json, field: string, ok: (v: unknown) => v is T, fix: string): T | undefined {
  const v = cur[field];
  if (v === undefined || v === null) return undefined;
  if (!ok(v)) fail(`The current ${field} of ${label} could not be read, so it can't be kept. Nothing was changed. ${fix}`);
  return v;
}

/** A required string field: the requested value or the current one, or the update stops. */
function required(label: string, cur: Json, field: string, requested: string | undefined): string {
  const v = requested ?? cur[field];
  if (typeof v !== "string" || v === "") {
    fail(`The current ${field} of ${label} could not be read, so it can't be kept. Nothing was changed. Pass ${field}.`);
  }
  return v;
}

/** The caller's locations (already checked by locationArg) in the input shape. */
function requestedLocations(field: string, locations: unknown[]): DataStoreLocationInput[] {
  return locations.map(
    (loc, i) => locationInput(loc) ?? fail(`${field} location ${i + 1} is not a valid location. ${LOCATIONS_HELP}`)
  );
}

/** The current include or exclude locations, in the input shape. Both are required in DataSetInput. */
function currentLocations(
  label: string,
  cur: Json,
  field: "includeLocations" | "excludeLocations"
): DataStoreLocationInput[] {
  const v = cur[field];
  const unreadable = (detail: string) =>
    fail(
      `The current ${field} of ${label} could not be read (${detail}), so they can't be kept. Nothing was changed. ` +
        `Pass ${field} explicitly: the complete list ([] for none). ${LOCATIONS_HELP}`
    );
  if (!Array.isArray(v)) return unreadable("Satori's answer has no list of them");
  return v.map(
    (x, i) => locationInput(x) ?? unreadable(`location ${i + 1} has no data store ID or an unreadable path or location`)
  );
}

/**
 * For each list a dataset update passes (ownersIds, approvers,
 * includeLocations, excludeLocations), the entries of the current list that
 * the new one doesn't have: owners and approvers by ID (an approver by type
 * and ID), locations by locationKey. A current list that can't be read is
 * left out of this summary; the update itself doesn't need it.
 */
function droppedDatasetEntries(
  label: string,
  cur: Json,
  body: DataSetInput,
  given: { ownersIds?: unknown; approvers?: unknown; includeLocations?: unknown; excludeLocations?: unknown }
): Record<string, ListedEntries> {
  const out: Record<string, ListedEntries> = {};
  const none = (v: unknown) => v === undefined || v === null;
  if (given.ownersIds !== undefined && (none(cur.ownersIds) || isStringArray(cur.ownersIds))) {
    out.ownersIds = droppedEntries((cur.ownersIds as string[] | null | undefined) ?? [], body.ownersIds, (id) => id);
  }
  const current = cur.approvers;
  if (given.approvers !== undefined && (none(current) || (Array.isArray(current) && current.every(isRecord)))) {
    const key = (a: Json) => JSON.stringify([a.type, a.type === "MANAGER" ? null : a.id ?? null]);
    out.approvers = droppedEntries(
      ((current as Json[] | null | undefined) ?? []).map(approverFields),
      (body.approvers ?? []).map(approverFields),
      key
    );
  }
  for (const k of ["includeLocations", "excludeLocations"] as const) {
    if (given[k] === undefined) continue;
    let before: DataStoreLocationInput[];
    try {
      before = none(cur[k]) ? [] : currentLocations(label, cur, k);
    } catch {
      continue;
    }
    out[k] = droppedEntries(before, body[k], locationKey);
  }
  return out;
}

/**
 * DataPolicyRulesOutput (customPolicy) as DataPolicyRulesInput (11817-11826).
 * A part that is set but of the wrong type stops the update: leaving it out
 * could clear that part of the dataset's custom policy.
 */
function currentCustomPolicy(label: string, cur: Json): DataSetInput["customPolicy"] {
  const fix = "Update the dataset's custom policy in the Satori console.";
  const v = keep(label, cur, "customPolicy", isRecord, fix);
  if (!v) return undefined;
  const part = <T>(field: string, ok: (x: unknown) => x is T): T | undefined => {
    const x = v[field];
    if (x === undefined || x === null) return undefined;
    if (!ok(x)) {
      fail(`The current customPolicy.${field} of ${label} could not be read, so it can't be kept. Nothing was changed. ${fix}`);
    }
    return x;
  };
  const out: NonNullable<DataSetInput["customPolicy"]> = {};
  const priority = part("priority", isInt32);
  if (priority !== undefined) out.priority = priority;
  const tagsYaml = part("tagsYaml", isString);
  if (tagsYaml !== undefined) out.tagsYaml = tagsYaml;
  const rulesYaml = part("rulesYaml", isString);
  if (rulesYaml !== undefined) out.rulesYaml = rulesYaml;
  return Object.keys(out).length > 0 ? out : undefined;
}

/** DataPolicySecurityPoliciesOutput as DataPolicySecurityPoliciesInput (11827-11833). */
function currentSecurityPolicies(label: string, cur: Json): DataSetInput["defaultSecurityPolicies"] {
  const fix = "Update the dataset's security policies in the Satori console.";
  const v = keep(label, cur, "defaultSecurityPolicies", isRecord, fix);
  if (!v) return undefined;
  const ids = keep(label, v, "defaultSecurityPolicyIds", isStringArray, fix);
  return ids ? { defaultSecurityPolicyIds: ids } : undefined;
}

/** A dataset flag: requested, or the current one. A flag that can't be read stops the update. */
function datasetFlag(label: string, cur: Json, field: string, requested: boolean | undefined, question: string): boolean {
  if (requested !== undefined) return requested;
  const v = cur[field];
  if (typeof v !== "boolean") {
    fail(
      `The current ${field} setting of ${label} could not be read, so it can't be kept. Nothing was changed. ` +
        `Ask the user ${question} and pass ${field} explicitly.`
    );
  }
  return v;
}

/** Fields of DataStoreSettingsDto's subtypes (Mongo 9903-9921, AI 12571-12590, Databricks 12815-12827, Fabric 12828-12840), credentials excepted. */
const DATA_STORE_SETTINGS_FIELDS = [
  "deploymentType",
  "originConnectivitySecured",
  "awsServiceRoleArn",
  "awsHostedZoneId",
  "modelHost",
  "modelCategory",
  "defaultModel",
  "selectedModels",
  "customModels",
  "securityPolicy",
  "accountId",
  "warehouseId",
  "workspaceId",
  "orchestrationSettings",
] as const;

/** The data store settings objects that can hold stored credentials. */
const CREDENTIAL_HOLDERS = ["satoriAuthSettings", "authorizationAnalyticsSettings", "dataStoreSettings"] as const;

/**
 * The boolean settings of satoriAuthSettings or authorizationAnalyticsSettings
 * to send back; undefined when none is set. A value that isn't a boolean stops
 * the update.
 */
function currentFlags<K extends string>(
  label: string,
  holder: string,
  src: Json,
  keys: readonly K[]
): Partial<Record<K, boolean>> | undefined {
  const out: Partial<Record<K, boolean>> = {};
  for (const k of keys) {
    const v = src[k];
    if (v === undefined || v === null) continue;
    if (typeof v !== "boolean") {
      fail(
        `The current ${holder}.${k} of ${label} could not be read, so it can't be kept. Nothing was changed. ` +
          "Update this data store in the Satori console."
      );
    }
    out[k] = v;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** A data store's current network policy (NetworkPolicyMinimalOutput), or undefined when it has none. */
function currentNetworkPolicy(label: string, cur: Json): Json | undefined {
  const v = cur.networkPolicy;
  if (v === undefined || v === null) return undefined;
  if (!isRecord(v)) {
    fail(
      `The current networkPolicy of ${label} could not be read, so it can't be kept. Nothing was changed. Pass ` +
        "networkPolicy with name, allowedRules and blockedRules (admin_get_data_store shows the current one)."
    );
  }
  return v;
}

/**
 * The network policy of a data store update, field by field
 * (mergeNetworkPolicy): each of name, allowedRules and blockedRules the
 * caller passes replaces the current one, and each left out (or null) is
 * kept, as admin_update_network_policy does. The current policy is read only
 * for a field left out. undefined when there is nothing to send.
 */
function networkPolicyForUpdate(
  label: string,
  cur: Json,
  given: NetworkPolicyInput | undefined
): NetworkPolicyInput | undefined {
  const body = mergeNetworkPolicy(
    given ?? {},
    () => currentNetworkPolicy(label, cur),
    (field) =>
      fail(
        `The current networkPolicy.${field} of ${label} could not be read, so it can't be kept. Nothing was ` +
          `changed. Pass networkPolicy.${field} (admin_get_data_store shows the current one).`
      )
  );
  return Object.keys(body).length > 0 ? body : undefined;
}

interface DataStoreUpdate {
  name?: string;
  hostname?: string;
  originPort?: number;
  dataAccessControllerId?: string;
  projectIds?: string[];
  networkPolicy?: NetworkPolicyInput;
}

/**
 * The PUT body for a data store update: exactly the DataStoreInput fields
 * (12736-12806), the requested values over the current ones, in the input
 * shape. Output-only fields (id, parentId, entityVersion, discoveryDetails,
 * identityProviderId and the like) are not sent.
 *
 * Stored credentials are write-only: the GET returns CredentialsOutput
 * (9770-9786: type, username and hasPassword, never the password, client
 * secret, private key or token) for satoriAuthSettings and
 * dataStoreSettings, and only a type for authorizationAnalyticsSettings
 * (DataStoreCredentialsOutput, 12334-12367). Sending those back would replace
 * a stored secret with nothing, so every credentials object is left out of
 * the PUT and the rest of its settings object is sent as it was. Whether
 * Satori keeps credentials an update leaves out is not in the spec, so the
 * tool only sends such a body after the caller accepts that risk.
 */
function dataStoreUpdateBody(label: string, cur: Json, a: DataStoreUpdate): DataStoreInput {
  const inConsole = "Update this data store in the Satori console.";
  const body: DataStoreInput = {
    name: required(label, cur, "name", a.name),
    hostname: required(label, cur, "hostname", a.hostname),
  };
  const type = keep(label, cur, "type", isDataStoreType, inConsole);
  if (type !== undefined) body.type = type;
  const dac = a.dataAccessControllerId ?? keep(label, cur, "dataAccessControllerId", isString, "Pass dataAccessControllerId.");
  if (dac !== undefined) body.dataAccessControllerId = dac;
  const projectIds = a.projectIds ?? keep(label, cur, "projectIds", isStringArray, "Pass projectIds.");
  if (projectIds !== undefined) body.projectIds = projectIds;
  const originPort = a.originPort ?? keep(label, cur, "originPort", isNumber, "Pass originPort.");
  if (originPort !== undefined) body.originPort = originPort;
  const ingress = keep(label, cur, "customIngressPort", isNumber, inConsole);
  if (ingress !== undefined) body.customIngressPort = ingress;
  const satoriHostname = keep(label, cur, "satoriHostname", isString, inConsole);
  if (satoriHostname !== undefined) body.satoriHostname = satoriHostname;
  const baseline = keep(label, cur, "baselineSecurityPolicy", isRecord, inConsole);
  if (baseline !== undefined) body.baselineSecurityPolicy = baseline;
  const network = networkPolicyForUpdate(label, cur, a.networkPolicy);
  if (network !== undefined) body.networkPolicy = network;

  const settings = keep(label, cur, "dataStoreSettings", isRecord, inConsole);
  const dataStoreSettings = settings && pick(settings, DATA_STORE_SETTINGS_FIELDS);
  if (dataStoreSettings) body.dataStoreSettings = dataStoreSettings;
  const auth = keep(label, cur, "satoriAuthSettings", isRecord, inConsole);
  const satoriAuthSettings =
    auth && currentFlags(label, "satoriAuthSettings", auth, ["enabled", "enablePersonalAccessToken"] as const);
  if (satoriAuthSettings) body.satoriAuthSettings = satoriAuthSettings;
  const analytics = keep(label, cur, "authorizationAnalyticsSettings", isRecord, inConsole);
  const analyticsSettings =
    analytics && currentFlags(label, "authorizationAnalyticsSettings", analytics, ["enabled", "autoScanEnabled"] as const);
  if (analyticsSettings) body.authorizationAnalyticsSettings = analyticsSettings;
  return body;
}

/**
 * Where a data store has stored credentials, and whether Satori says a secret
 * is set there: hasPassword where the answer has it (CredentialsOutput), else
 * undefined (DataStoreCredentialsOutput carries only a type, and a credentials
 * value that is not an object shows nothing).
 */
function storedCredentials(ds: Json): Map<string, boolean | undefined> {
  const out = new Map<string, boolean | undefined>();
  for (const holder of CREDENTIAL_HOLDERS) {
    const h = ds[holder];
    // Any credentials value counts, whatever its shape: one that isn't an
    // object can't show whether a secret is set, so it is unconfirmed.
    if (isRecord(h) && h.credentials !== undefined && h.credentials !== null) {
      const has = isRecord(h.credentials) ? h.credentials.hasPassword : undefined;
      out.set(holder, typeof has === "boolean" ? has : undefined);
    }
  }
  return out;
}

function credentialsList(holders: Iterable<string>): string {
  return [...holders].map((h) => `${h}.credentials`).join(", ");
}

/**
 * After an update that left the credentials out, check that Satori still shows
 * every set of stored credentials the data store had (and, where hasPassword
 * was true, still has it). Returns a warning when it can't confirm that.
 */
async function credentialsWarning(
  client: SatoriClient,
  id: string,
  before: Map<string, boolean | undefined>,
  saved: unknown
): Promise<string | undefined> {
  if (before.size === 0) return undefined;
  let after: unknown = saved;
  if (!isRecord(after) || (typeof after.id !== "string" && typeof after.name !== "string")) {
    after = await client.getDataStore(id).catch(() => undefined);
  }
  if (!isRecord(after)) {
    return (
      `The data store was updated without sending its stored credentials (${credentialsList(before.keys())}), which ` +
      "Satori doesn't return, but Satori's answer couldn't be read to confirm they were kept. Check them with " +
      "admin_get_data_store; if any are gone, enter them again in the Satori console."
    );
  }
  const now = storedCredentials(after);
  const gone = [...before]
    .filter(([h, hadSecret]) => !now.has(h) || (hadSecret === true && now.get(h) !== true))
    .map(([h]) => h);
  const unconfirmed = [...before].filter(([h, hadSecret]) => hadSecret === undefined && now.has(h)).map(([h]) => h);
  const notes: string[] = [];
  if (gone.length > 0) {
    notes.push(
      "The data store was updated without sending its stored credentials, which Satori doesn't return, and " +
        `Satori's answer no longer shows them as set for ${credentialsList(gone)}. Check with admin_get_data_store; ` +
        "if they're gone, enter them again in the Satori console."
    );
  }
  if (unconfirmed.length > 0) {
    notes.push(
      `Satori's answer shows ${credentialsList(unconfirmed)} but not whether a secret is set there, so it can't ` +
        "confirm the secret was kept. Check them in the Satori console."
    );
  }
  return notes.length > 0 ? notes.join(" ") : undefined;
}

export function registerAdminDataTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Datasets ────────────────────────────────────────────────────

  server.tool(
    "admin_list_datasets",
    "List the account's datasets, optionally filtered by data store or data store type. " +
      pageHelp("datasets"),
    {
      ...searchParam,
      dataStoresFilter: z
        .array(z.string().min(1))
        .optional()
        .describe("Data store IDs to filter by, from admin_list_data_stores"),
      dataStoreTypeFilter: z
        .array(z.string().min(1))
        .optional()
        .describe("Data store types to filter by, e.g. ['SNOWFLAKE', 'POSTGRESQL']"),
      ...listPageParams,
    },
    async (args) =>
      safeCall(() =>
        client.listDatasets({
          search: args.search,
          dataStoresFilter: args.dataStoresFilter,
          dataStoreTypeFilter: args.dataStoreTypeFilter,
          page: args.page,
          pageSize: args.pageSize,
        })
      )
  );

  server.tool(
    "admin_get_dataset",
    "Get full details of a dataset: name, description, locations, permissions, policies.",
    { id: z.string().describe("Dataset ID") },
    async (args) => safeCall(() => client.getDataset(args.id))
  );

  server.tool(
    "admin_get_dataset_access",
    "One user's access details for one dataset: the access rules available to that user, the instant access " +
      "rule that applies to them, their pending request, and the dataset's administrators and approvers. Pass " +
      "userId (from admin_list_users) for that user; without it, the answer is for the identity this server " +
      "is signed in as. It doesn't list everyone who has access: for that, list the dataset's rules with " +
      "admin_list_access_rules (datasetId).",
    {
      id: z.string().min(1).describe("Dataset ID, from admin_list_datasets"),
      userId: z.string().min(1).optional().describe(USER_ID_HELP),
    },
    async (args) => safeCall(() => client.getDatasetAccessDetails(args.id, args.userId))
  );

  server.tool(
    "admin_get_all_dataset_access",
    "The datasets as one user sees them in the data portal: for each, hasPermission (the user has access now), " +
      "canRequest (the user may request it) and hasPendingRequest. Datasets the user can't access are listed " +
      "too; only hasPermission: true means access. Pass userId (from admin_list_users) for that user; without " +
      "it, the answer is for the identity this server is signed in as. It doesn't list who has access to a " +
      "dataset: for that, use admin_list_access_rules (datasetId). " +
      pageHelp("datasets"),
    { userId: z.string().min(1).optional().describe(USER_ID_HELP), ...searchParam, ...listPageParams },
    async (args) =>
      safeCall(() =>
        client.getAllDatasetAccess({ userId: args.userId, search: args.search, page: args.page, pageSize: args.pageSize })
      )
  );

  // ── Data Stores ─────────────────────────────────────────────────

  server.tool(
    "admin_list_data_stores",
    "List the data stores registered in Satori (Snowflake, PostgreSQL and so on), with each one's id, name, " +
      `type and hostname. ${pageHelp("data stores")}`,
    { ...searchParam, ...listPageParams },
    async (args) =>
      safeCall(() => client.listDataStores({ search: args.search, page: args.page, pageSize: args.pageSize }))
  );

  server.tool(
    "admin_get_data_store",
    "Get details of a specific data store.",
    { id: z.string().describe("Data store ID") },
    async (args) => safeCall(() => client.getDataStore(args.id))
  );

  server.tool(
    "admin_create_data_store",
    "Register a data store in Satori. Pass name and hostname (the database's own hostname), and usually type, " +
      "originPort and dataAccessControllerId; for BigQuery, Athena and CockroachDB also projectIds. " +
      `${CONSOLE_ONLY_HELP}. ` +
      "This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).describe("Name for the data store in Satori"),
      hostname: z.string().min(1).describe("The database's own hostname"),
      type: z
        .enum(CREATABLE_TYPES, {
          error: `Not a data store type this tool can create. Use one of the listed types; ${CONSOLE_ONLY_HELP}.`,
        })
        .optional()
        .describe("Data store type, e.g. POSTGRESQL or SNOWFLAKE (not MONGO, DATABRICKS or FABRIC)"),
      originPort: portArg.optional().describe("The database's port"),
      dataAccessControllerId: z
        .string()
        .min(1)
        .optional()
        .describe(
          "ID of the data access controller (DAC) that proxies the data store, from admin_list_dacs with " +
            "allowForCreation: true (only those DACs are available for creating a data store)"
        ),
      projectIds: projectIdsArg.optional(),
      networkPolicy: networkPolicyArg.optional(),
    },
    async (args) =>
      safeCall(() =>
        client.createDataStore({
          name: args.name,
          hostname: args.hostname,
          type: args.type,
          originPort: args.originPort,
          dataAccessControllerId: args.dataAccessControllerId,
          projectIds: args.projectIds,
          networkPolicy: requestedNetworkPolicy(args.networkPolicy),
        })
      )
  );

  server.tool(
    "admin_update_data_store",
    "Update a data store's name, hostname, port, DAC, project IDs or network policy. The data store is read first " +
      "and its current settings are sent back with only your changes applied; fields Satori reports but doesn't " +
      "take back (IDs, timestamps, discovery details and the like) are not sent. Stored credentials (the " +
      "credentials in satoriAuthSettings, authorizationAnalyticsSettings and dataStoreSettings) can't be read from " +
      "Satori, so they can't be sent back, and the API doesn't say whether Satori keeps credentials an update leaves " +
      "out. So if the data store has stored credentials, nothing is changed unless you pass acceptCredentialRisk: " +
      "true, which you may do only after the user agrees; otherwise make the change in the Satori console. After " +
      "such an update the result is { warning, saved } if Satori's answer no longer shows the credentials as set, " +
      "or can't show whether their secret was kept. networkPolicy changes the policy field by field: each of " +
      "name, allowedRules and blockedRules you pass replaces the current one ([] empties a list), and each you " +
      "leave out or pass as null keeps its current value. When you pass allowedRules or blockedRules, the result " +
      "is { removed, saved } (with warning when there is one): removed gives, for each list passed, how many " +
      "address ranges of the current list the new one no longer covers and the first 50 of them. A list whose " +
      "current rules can't be read is left out of removed, and with neither list left the result is Satori's " +
      "answer alone, or { warning, saved }. " +
      `${cutListWarning("network policy rules", "admin_get_data_store")} ` +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("Data store ID, from admin_list_data_stores"),
      name: z.string().min(1).optional().describe("New name. Leave out to keep the current one."),
      hostname: z.string().min(1).optional().describe("New database hostname. Leave out to keep the current one."),
      originPort: portArg.optional().describe("New database port. Leave out to keep the current one."),
      dataAccessControllerId: z
        .string()
        .min(1)
        .optional()
        .describe(
          "ID of the DAC to route through, from admin_list_dacs. The API doesn't say whether a data store can be " +
            "moved only to a DAC available for creating data stores. Leave out to keep the current one."
        ),
      projectIds: projectIdsArg
        .optional()
        .describe(
          "BigQuery: the project IDs; Athena: the AWS account ID; CockroachDB: the cluster ID. " +
            "Replaces the current list. Leave out to keep it."
        ),
      networkPolicy: networkPolicyArg
        .optional()
        .describe(
          "Changes to the network policy (admin_get_data_store shows the current one): each of name, allowedRules " +
            "and blockedRules you pass replaces the current one, a list passed replaces that whole list ([] " +
            "empties it), and each you leave out or pass as null keeps its current value. Leave out to keep the policy."
        ),
      acceptCredentialRisk: z
        .boolean()
        .optional()
        .describe(
          "Only for a data store with stored credentials (admin_get_data_store shows a credentials value other " +
            "than null, of any shape, under satoriAuthSettings, authorizationAnalyticsSettings or " +
            "dataStoreSettings), and only after the user agrees: " +
            "true sends the update without the credentials, which Satori may then clear, so they would have to be " +
            "entered again in the Satori console. Leave out otherwise."
        ),
    },
    async (args) =>
      safeCall(async () => {
        const label = `data store ${args.id}`;
        const cur = await readForUpdate(() => client.getDataStore(args.id), label, "admin_list_data_stores");
        const network = requestedNetworkPolicy(args.networkPolicy);
        const body = dataStoreUpdateBody(label, cur, { ...args, networkPolicy: network });
        const before = storedCredentials(cur);
        if (before.size > 0 && args.acceptCredentialRisk !== true) {
          fail(
            `The ${label} has stored credentials (${credentialsList(before.keys())}). Satori never returns their ` +
              "secrets, so this update would have to leave them out, and the API doesn't say whether Satori then " +
              "keeps them or clears them. Nothing was changed. Make this change in the Satori console, or, only if " +
              "the user accepts that the credentials may have to be entered again there afterwards, call again " +
              "with acceptCredentialRisk: true."
          );
        }
        const removed = network
          ? droppedRuleRanges(network, () => currentNetworkPolicy(label, cur), "networkPolicy.")
          : {};
        const saved = await client.updateDataStore(args.id, body);
        const warning = await credentialsWarning(client, args.id, before, saved);
        const out: Json = {};
        if (Object.keys(removed).length > 0) out.removed = removed;
        if (warning) out.warning = warning;
        return Object.keys(out).length > 0 ? { ...out, saved } : saved;
      })
  );

  server.tool(
    "admin_delete_data_store",
    "Delete (deregister) a data store from Satori. Existing datasets and access rules for this store " +
      "will be affected. This is irreversible — confirm before executing.",
    { id: z.string().describe("Data store ID to delete") },
    async (args) => safeCall(() => client.deleteDataStore(args.id))
  );

  // ── Dataset Write Ops ───────────────────────────────────────────

  server.tool(
    "admin_create_dataset",
    "Create a dataset: data from one or more data stores grouped as the unit of access control (users request " +
      "and get access per dataset). Pass name, ownersIds and includeLocations. " +
      `${LOCATIONS_HELP} ` +
      "This is a write operation — confirm with the user before executing.",
    {
      name: z.string().min(1).describe("Dataset name"),
      description: z.string().optional().describe("Description of what this dataset contains"),
      ownersIds: z.array(z.string().min(1)).describe("User IDs of the dataset owners, from admin_list_users"),
      approvers: approversArg.optional().describe(datasetApproversHelp("Who approves")),
      includeLocations: locationsArg.describe("Locations the dataset includes, as described above"),
      excludeLocations: locationsArg
        .optional()
        .describe("Locations inside the included ones that the dataset leaves out (default: none)"),
      permissionsEnabled: z.boolean().optional().describe("Whether Satori enforces access permissions on the dataset"),
      customAccessRequestsEnabled: z
        .boolean()
        .optional()
        .describe("Whether users can make custom access requests for the dataset"),
      externalUrl: z.string().optional().describe("External documentation URL for this dataset"),
    },
    async (args) =>
      safeCall(() =>
        client.createDataset({
          name: args.name,
          description: args.description,
          ownersIds: args.ownersIds,
          approvers: approverIdentities(args.approvers ?? []),
          includeLocations: requestedLocations("includeLocations", args.includeLocations),
          excludeLocations: requestedLocations("excludeLocations", args.excludeLocations ?? []),
          permissionsEnabled: args.permissionsEnabled,
          customAccessRequestsEnabled: args.customAccessRequestsEnabled,
          externalUrl: args.externalUrl,
        })
      )
  );

  server.tool(
    "admin_update_dataset",
    "Update a dataset. The dataset is read first and every setting you leave out is sent back as it is, " +
      "including its approvers, locations, custom policy and default security policies. Lists you pass " +
      "(ownersIds, approvers, includeLocations, excludeLocations) replace the current list, so to add an entry " +
      "pass the current entries plus the new one. " +
      `${cutListWarning("ownersIds, approvers or locations", "admin_get_dataset")} ` +
      "When you pass a list, the result is { removed, saved }: removed gives, for each list passed, how many " +
      "entries of the current list the new one doesn't have (owners by ID, approvers by type and ID, locations by " +
      "data store and path names) and the first 50 of them; a list whose current entries can't be read is left " +
      "out of removed, and with none left the result is Satori's answer alone. If a current setting can't be sent back as it is, " +
      "nothing is changed and the error says what to pass. " +
      `${LOCATIONS_HELP} ` +
      "This is a write operation — confirm with the user before executing.",
    {
      id: z.string().min(1).max(256).describe("Dataset ID, from admin_list_datasets"),
      name: z.string().min(1).optional().describe("New dataset name"),
      description: z.string().optional().describe("New description (\"\" clears it). Leave out to keep the current one."),
      ownersIds: z
        .array(z.string().min(1))
        .optional()
        .describe("The complete list of owner user IDs (from admin_list_users)"),
      approvers: approversArg
        .optional()
        .describe(datasetApproversHelp("The complete list of those who approve")),
      includeLocations: locationsArg
        .optional()
        .describe("The complete list of included locations (admin_get_dataset shows the current ones)"),
      excludeLocations: locationsArg.optional().describe("The complete list of excluded locations ([] for none)"),
      permissionsEnabled: z.boolean().optional().describe("Whether Satori enforces access permissions on the dataset"),
      customAccessRequestsEnabled: z
        .boolean()
        .optional()
        .describe("Whether users can make custom access requests for the dataset"),
      externalUrl: z.string().optional().describe("External documentation URL"),
    },
    async (args) =>
      safeCall(async () => {
        const label = `dataset ${args.id}`;
        const cur = await readForUpdate(() => client.getDataset(args.id), label, "admin_list_datasets");
        const body: DataSetInput = {
          name: required(label, cur, "name", args.name),
          ownersIds:
            args.ownersIds ??
            keep(label, cur, "ownersIds", isStringArray, "Pass ownersIds.") ??
            fail(`The current ownersIds of ${label} could not be read, so they can't be kept. Nothing was changed. Pass ownersIds.`),
          includeLocations: args.includeLocations
            ? requestedLocations("includeLocations", args.includeLocations)
            : currentLocations(label, cur, "includeLocations"),
          excludeLocations: args.excludeLocations
            ? requestedLocations("excludeLocations", args.excludeLocations)
            : currentLocations(label, cur, "excludeLocations"),
          permissionsEnabled: datasetFlag(
            label,
            cur,
            "permissionsEnabled",
            args.permissionsEnabled,
            "whether Satori should enforce access permissions on the dataset"
          ),
          customAccessRequestsEnabled: datasetFlag(
            label,
            cur,
            "customAccessRequestsEnabled",
            args.customAccessRequestsEnabled,
            "whether users may make custom access requests for the dataset"
          ),
        };
        const description = args.description ?? keep(label, cur, "description", isString, "Pass description.");
        if (description !== undefined) body.description = description;
        const approvers = mergeApprovers(label, cur, args.approvers);
        if (approvers !== undefined) body.approvers = approvers;
        const customPolicy = currentCustomPolicy(label, cur);
        if (customPolicy) body.customPolicy = customPolicy;
        const securityPolicies = currentSecurityPolicies(label, cur);
        if (securityPolicies) body.defaultSecurityPolicies = securityPolicies;
        const externalUrl = args.externalUrl ?? keep(label, cur, "externalUrl", isString, "Pass externalUrl.");
        if (externalUrl !== undefined) body.externalUrl = externalUrl;
        const removed = droppedDatasetEntries(label, cur, body, args);
        const saved = await client.updateDataset(args.id, body);
        return Object.keys(removed).length > 0 ? { removed, saved } : saved;
      })
  );

  server.tool(
    "admin_delete_dataset",
    "Permanently delete a dataset. This removes the dataset definition and all associated access rules. " +
      "Data in the underlying data stores is NOT deleted. This is irreversible — confirm with the user before executing.",
    { id: z.string().describe("Dataset ID to delete") },
    async (args) => safeCall(() => client.deleteDataset(args.id))
  );

  // ── Data Store Advanced Ops ─────────────────────────────────────

  server.tool(
    "admin_generate_datastore_ingress_port",
    "Generate or retrieve a custom ingress port for a data store. " +
      "Used for custom networking configurations where the default Satori proxy port is not suitable.",
    { id: z.string().describe("Data store ID") },
    async (args) => safeCall(() => client.generateDataStoreIngressPort(args.id))
  );

  server.tool(
    "admin_update_datastore_identity_provider",
    "Update the identity provider (IdP) that manages authentication for a data store. " +
      "Use admin_list_identity_providers to find available IdP IDs. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("Data store ID"),
      identityProviderId: z.string().describe("Identity provider ID to associate with this data store"),
    },
    async (args) =>
      safeCall(() => client.updateDataStoreIdentityProvider(args.id, args.identityProviderId))
  );

}
