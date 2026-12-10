/**
 * Admin: security policies and masking profiles.
 *
 * The create and update bodies are typed after the spec's input objects
 * (MaskProfileInput, SecurityPolicyInput), enums included, with strict objects
 * so a misspelled key is refused instead of dropped. The updates are
 * read-modify-write: each PUT replaces the whole object, so the object is read
 * first and what the caller leaves out is sent back as Satori returned it. A
 * current value that can't be sent back as it is stops the update.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import {
  SatoriClient,
  MASK_TYPES,
  NODE_LOCATION_TYPES,
  DATA_ACCESS_IDENTITY_TYPES,
  DATA_FILTER_CONDITIONS,
  DATA_FILTER_VALUE_TYPES,
  DATA_FILTER_DEFAULT_TYPES,
  MASKING_ACTION_TYPES,
  type MaskConfig,
  type MaskProfileInput,
  type SecurityPolicyInput,
  type SecurityProfilesInput,
} from "../satori-client.js";
import {
  safeCall,
  readForUpdate,
  isRecord,
  fail,
  withoutNulls,
  droppedEntries,
  cutListWarning,
  CUT_PAGE_HELP,
  type ListedEntries,
  type Json,
} from "./shared.js";

/** page and pageSize are int32 in the spec. */
const INT32_MAX = 2_147_483_647;

const WITHOUT_SEARCH = "Call admin_list_security_policies without search to see the list as Satori returned it.";

/**
 * admin_list_security_policies' search, applied here: GET
 * /api/v1/security-policies has no search parameter (3924-3961) and returns
 * the whole list as SecurityPolicyMinimalQueryResponse { records, count }
 * (10887-10896), each record with a name (10863-10886). Keeps the records
 * whose name (and no other field) contains search, ignoring case, and sets
 * count to the number kept. An empty search keeps everything. Search is
 * refused rather than applied to a list in any other shape, or to a list that
 * Satori's own count shows is incomplete, so it never silently does nothing
 * and never makes part of the list look like all of it.
 */
function filterPoliciesByName(result: unknown, search: string | undefined): unknown {
  const needle = search?.trim().toLowerCase();
  if (!needle) return result;
  const matches = (policy: unknown): boolean => {
    const name = (policy as { name?: unknown } | null)?.name;
    return typeof name === "string" && name.toLowerCase().includes(needle);
  };
  if (Array.isArray(result)) return result.filter(matches);
  const { records, count } = (result ?? {}) as { records?: unknown; count?: unknown };
  if (Array.isArray(records)) {
    if (typeof count === "number" && count > records.length) {
      throw new Error(
        `Satori returned ${records.length} of ${count} security policies, so search could not be applied ` +
          `to the whole list. ${WITHOUT_SEARCH}`
      );
    }
    const kept = records.filter(matches);
    return { ...(result as object), records: kept, count: kept.length };
  }
  throw new Error(
    `Satori returned the security policies in an unexpected form, so search could not be applied. ${WITHOUT_SEARCH}`
  );
}

// ── Masking profile input: MaskProfileInput (10399-10412) ─────────────

/**
 * MaskConfigProperties (10333-10370): the settings of one mask. Each may be
 * null, as admin_get_masking_profile shows a setting that isn't set; null is
 * sent as left out (maskConfigInput).
 */
const maskSettings = {
  type: z.enum(MASK_TYPES).nullish().describe("The mask, e.g. HASH, REDACT, EMAIL_PREFIX, TRUNCATE or REPLACE_STRING"),
  replacement: z.string().nullish().describe("Replacement text (REPLACE_CHAR, REPLACE_STRING)"),
  truncate: z
    .number()
    .int()
    .min(-INT32_MAX - 1)
    .max(INT32_MAX)
    .nullish()
    .describe("Number of characters (TRUNCATE, TRUNCATE_END)"),
  functionId: z.string().nullish().describe("Function ID (TRANSFORM)"),
  sqlFunction: z.string().nullish().describe("SQL function (SQL_FUNCTION)"),
};

// withoutNulls (shared.ts): a profile copied from admin_get_security_policy is
// accepted with its nulls and sent without them.

/**
 * Run a strict schema as a refinement: every call is checked against it (the
 * SDK parses the arguments before the handler runs), while the tool's JSON
 * Schema shows only the loose object it refines. Used for the deeper levels
 * of the bodies, which would otherwise multiply the size of tools/list.
 * prepare turns the value into what is sent (withoutNulls for profiles), so
 * that is what is checked.
 */
function strictly(schema: z.ZodType, prepare: (v: unknown) => unknown = (v) => v) {
  return (value: unknown, ctx: z.RefinementCtx) => {
    const checked = schema.safeParse(prepare(value));
    if (checked.success) return;
    for (const issue of checked.error.issues) ctx.addIssue({ code: "custom", path: issue.path, message: issue.message });
  };
}

/**
 * An id beside a mask's fields. MaskConfig and MaskConfigProperties have none
 * (10291-10370), so it is never sent (maskConfigInput keeps only their
 * fields). It is accepted, though, so a config copied from
 * admin_get_masking_profile goes through even if Satori's answer carries one,
 * as currentMaskConfigs already allows for.
 */
const maskIdArg = z
  .string()
  .nullish()
  .describe(
    "Not sent: the API takes no ID for a mask. Accepted only so a mask copied from admin_get_masking_profile " +
      "goes through."
  );

/** MaskConfigProperties as continueWith takes it: strict, plus an id that isn't sent. */
const continueWithCheck = z.strictObject({ ...maskSettings, id: maskIdArg });

/**
 * MaskConfig (10291-10332). Strict: a misspelled key is refused, not dropped.
 * Null fields are accepted, so a config copied from admin_get_masking_profile
 * goes through as it is, and are sent as left out.
 */
const maskConfigArg = z.strictObject({
  tag: z.string().min(1).nullish().describe("The classification tag this mask applies to, e.g. EMAIL"),
  ...maskSettings,
  continueWith: z
    .looseObject({})
    .superRefine(strictly(continueWithCheck))
    .nullish()
    .describe("A further mask: the same fields as this one, without tag and continueWith"),
  id: maskIdArg,
});

const maskConfigsArg = z
  .array(maskConfigArg)
  .min(1)
  .describe(
    'The masks, at least one, each { tag, type, ... }, e.g. [{ "tag": "EMAIL", "type": "EMAIL_PREFIX" }]. ' +
      "admin_list_masking_templates and admin_get_masking_profile show complete examples. Null fields are " +
      "ignored, as if left out, and an id is not sent, so masks copied from admin_get_masking_profile go " +
      "through as they are; other unknown keys are refused."
  );

const MASK_CONFIG_KEYS = ["tag", "type", "replacement", "truncate", "functionId", "sqlFunction", "continueWith"] as const;
const MASK_SETTINGS_KEYS = ["type", "replacement", "truncate", "functionId", "sqlFunction"] as const;

/** The listed fields of a record that are set (output-only fields such as ids are left out). */
function pickSet(source: Json, keys: readonly string[]): Json {
  const out: Json = {};
  for (const k of keys) if (source[k] !== undefined && source[k] !== null) out[k] = source[k];
  return out;
}

/**
 * A mask config as MaskConfig input: its MaskConfig fields that are set. A
 * continuation whose settings are all null (or that has none) is no
 * continuation, so none is sent rather than {}.
 */
function maskConfigInput(c: Json): Json {
  const picked = pickSet(c, MASK_CONFIG_KEYS);
  if (isRecord(picked.continueWith)) {
    const settings = pickSet(picked.continueWith, MASK_SETTINGS_KEYS);
    if (Object.keys(settings).length > 0) picked.continueWith = settings;
    else delete picked.continueWith;
  }
  return picked;
}

/** The caller's maskConfigs (checked by maskConfigsArg) as MaskConfig inputs, null fields left out. */
function requestedMaskConfigs(configs: z.infer<typeof maskConfigsArg>): MaskConfig[] {
  return configs.map((c) => maskConfigInput(c) as MaskConfig);
}

/**
 * The current maskConfigs (MaskProfileOutput, 10371-10398) as MaskConfig
 * inputs: each config's MaskConfig fields, checked against the input schema.
 * A list that is missing, empty or holds a config that can't be sent back as
 * it is stops the update: MaskProfileInput requires at least one.
 */
function currentMaskConfigs(label: string, cur: Json): MaskConfig[] {
  const v = cur.maskConfigs;
  const unreadable = (detail: string): never =>
    fail(
      `The current maskConfigs of ${label} could not be read (${detail}), so they can't be kept. Nothing was ` +
        "changed. Pass maskConfigs: the complete list (admin_get_masking_profile shows the current one)."
    );
  if (!Array.isArray(v) || v.length === 0) return unreadable("Satori's answer has no list of them");
  return v.map((c, i) => {
    if (!isRecord(c)) return unreadable(`config ${i + 1} is not an object`);
    const parsed = maskConfigArg.safeParse(maskConfigInput(c));
    return parsed.success ? (parsed.data as MaskConfig) : unreadable(`config ${i + 1} has a value of an unexpected type`);
  });
}

// ── Security policy input: SecurityPolicyInput (10853-10862) ──────────
//
// SecurityProfilesInput and everything under it, enums included. Strict
// objects, so a misspelled key (which would drop a rule's criteria or masking
// action without a word) is refused.

/** DataAccessIdentity (10533-10553). */
const identityArg = z.strictObject({
  identityType: z.enum(DATA_ACCESS_IDENTITY_TYPES).optional(),
  identity: z.string().optional(),
  id: z.string().optional(),
});

/** DataFilterCriteria (10554-10563). */
const criteriaArg = z.strictObject({
  condition: z.enum(DATA_FILTER_CONDITIONS).optional(),
  identity: identityArg.optional(),
});

/** MaskingSecurityRuleInput (10655-10667); maskingAction is an ApplyMaskingProfileInput (10506, 10635). */
const maskingRuleArg = z.strictObject({
  id: z.string().optional(),
  description: z.string().optional(),
  active: z.boolean().optional(),
  criteria: criteriaArg.optional(),
  maskingAction: z
    .strictObject({
      type: z.enum(MASKING_ACTION_TYPES),
      maskingProfileId: z.string().min(1).optional().describe("Masking profile ID, from admin_list_masking_profiles"),
    })
    .optional(),
});

/** One part of a location path: NodeLocationDto (10688-10724). */
const nodeLocationArg = z.strictObject({
  name: z.string().min(1),
  type: z.enum(NODE_LOCATION_TYPES).optional(),
});

/** LocationPrefixInput subtypes (10514, 10596, 10608, 10618-10634, 10668, 10678, 10725, 10801): deprecated. */
const prefixField = () => z.string().min(1).optional();
const locationPrefixArg = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("RELATIONAL_TABLE_LOCATION"), db: prefixField(), schema: prefixField(), table: prefixField() }),
  z.strictObject({ type: z.literal("MYSQL_TABLE_LOCATION"), db: prefixField(), table: prefixField() }),
  z.strictObject({ type: z.literal("ATHENA_TABLE_LOCATION"), catalog: prefixField(), db: prefixField(), table: prefixField() }),
  z.strictObject({ type: z.literal("MONGO_TABLE_LOCATION"), db: prefixField(), collection: prefixField() }),
  z.strictObject({ type: z.literal("S3_TABLE_LOCATION"), bucket: prefixField(), objectKey: prefixField() }),
  z.strictObject({
    type: z.literal("DATABRICKS_TABLE_LOCATION"),
    catalog: prefixField(),
    schema: prefixField(),
    table: prefixField(),
  }),
  z.strictObject({ type: z.literal("GRAPHQL_TABLE_LOCATION"), endpoint: prefixField(), rootType: prefixField() }),
]);

/**
 * The field of each deprecated LocationPrefixInput subtype that names its
 * outermost level (the database, catalog, bucket or endpoint); a prefix that
 * is a filter's only location must give one, as a dataset's deprecated
 * location must (LEGACY_ANCHORS in shared.ts). Athena's catalog may be left
 * out: db alone names the database.
 */
const PREFIX_ANCHORS: Record<z.infer<typeof locationPrefixArg>["type"], readonly string[]> = {
  RELATIONAL_TABLE_LOCATION: ["db"],
  MYSQL_TABLE_LOCATION: ["db"],
  ATHENA_TABLE_LOCATION: ["catalog", "db"],
  MONGO_TABLE_LOCATION: ["db"],
  S3_TABLE_LOCATION: ["bucket"],
  DATABRICKS_TABLE_LOCATION: ["catalog"],
  GRAPHQL_TABLE_LOCATION: ["endpoint"],
};

const PREFIX_FIELDS_HELP =
  "RELATIONAL_TABLE_LOCATION db (required), schema, table; MYSQL_TABLE_LOCATION db (required), table; " +
  "ATHENA_TABLE_LOCATION catalog, db (one of them required), table; MONGO_TABLE_LOCATION db (required), " +
  "collection; S3_TABLE_LOCATION bucket (required), objectKey; DATABRICKS_TABLE_LOCATION catalog (required), " +
  "schema, table; GRAPHQL_TABLE_LOCATION endpoint (required), rootType";

/** Whether a filter's locationPath names a location: a non-empty string or list. */
function hasLocationPath(path: unknown): boolean {
  return (typeof path === "string" || Array.isArray(path)) && path.length > 0;
}

/**
 * RowLevelSecurityRuleFilterInput (10768-10789). locationPath may be "a.b.c"
 * or a list of parts. locationPrefix is the deprecated form ("Deprecated, use
 * locationPath field"): beside a locationPath it is not sent
 * (withoutDeprecatedPrefixes), and as the filter's only location it must name
 * its outermost level, since a prefix without one names no table, and Satori
 * could read it as the whole database or data store.
 */
const rlsFilterArg = z
  .strictObject({
    dataStoreId: z.string().min(1).optional().describe("Data store ID, from admin_list_data_stores"),
    locationPath: z
      .union([z.string().min(1), z.array(nodeLocationArg)])
      .optional()
      .describe('The table, e.g. "sales.public.orders" or [{ "name": "sales" }, { "name": "public" }, { "name": "orders" }]'),
    locationPrefix: locationPrefixArg.optional().describe("Deprecated: use locationPath"),
    logicYaml: z.string().optional(),
    advanced: z.boolean().optional(),
  })
  .superRefine((f, ctx) => {
    if (f.locationPrefix === undefined || hasLocationPath(f.locationPath)) return;
    const anchors = PREFIX_ANCHORS[f.locationPrefix.type];
    if (anchors.some((k) => (f.locationPrefix as Record<string, unknown>)[k] !== undefined)) return;
    ctx.addIssue({
      code: "custom",
      path: ["locationPrefix", anchors[0]],
      message:
        `A deprecated ${f.locationPrefix.type} locationPrefix without a locationPath needs ${anchors.join(" or ")}, ` +
        `which says where it is. Give locationPath instead, or these fields by type: ${PREFIX_FIELDS_HELP}`,
    });
  });

/** RowLevelSecurityRuleInput (10790-10800). */
const rlsRuleArg = z.strictObject({
  id: z.string().optional(),
  description: z.string().optional(),
  active: z.boolean().optional(),
  filter: rlsFilterArg.optional(),
});

/** RowLevelSecurityMap (10737-10747) with RowLevelSecurityMapDataFilter (10748), DataFilterValues and DataFilterDefaultValues. */
const rlsMapArg = z.strictObject({
  name: z.string().optional(),
  filters: z
    .array(
      z.strictObject({
        criteria: criteriaArg.optional(),
        values: z
          .strictObject({ type: z.enum(DATA_FILTER_VALUE_TYPES).optional(), values: z.array(z.string()).optional() })
          .optional(),
      })
    )
    .optional(),
  defaults: z
    .strictObject({ type: z.enum(DATA_FILTER_DEFAULT_TYPES).optional(), values: z.array(z.string()).optional() })
    .optional(),
});

/** MaskingSecurityProfileInput (10646-10654). */
const maskingProfileCheck = z.strictObject({ active: z.boolean().optional(), rules: z.array(maskingRuleArg).optional() });

/** RowLevelSecurityProfileInput (10755-10767). */
const rlsProfileCheck = z.strictObject({
  active: z.boolean().optional(),
  rules: z.array(rlsRuleArg).optional(),
  maps: z.array(rlsMapArg).optional(),
});

/**
 * SecurityProfilesInput (10846-10852). Each profile is checked against its
 * full input schema (strictly); the JSON Schema shows its outline in the
 * description. A profile may be null, as admin_get_security_policy shows a
 * policy without that kind, and so may profiles (the tools take it nullish);
 * null counts as left out (givenProfiles).
 */
const profilesArg = z
  .strictObject({
    masking: z
      .looseObject({})
      .superRefine(strictly(maskingProfileCheck, withoutNulls))
      .nullish()
      .describe(
        "MaskingSecurityProfileInput: { active, rules: [{ id, description, active, criteria: { condition: IS | " +
          "IS_NOT, identity: { identityType, identity, id } }, maskingAction: { type: APPLY_MASKING_PROFILE, " +
          "maskingProfileId } }] }"
      ),
    rowLevelSecurity: z
      .looseObject({})
      .superRefine(strictly(rlsProfileCheck, withoutNulls))
      .nullish()
      .describe(
        "RowLevelSecurityProfileInput: { active, rules: [{ id, description, active, filter: { dataStoreId, " +
          "locationPath, logicYaml, advanced } }], maps: [{ name, filters: [{ criteria, values: { type, values } }], " +
          "defaults: { type, values } }] }. A filter's deprecated locationPrefix is not sent when the filter has a " +
          "locationPath; without one, the prefix must name its outermost level (db, or catalog or db for Athena, " +
          "bucket for S3, catalog for Databricks, endpoint for GraphQL). Rules kept from the current policy are " +
          "sent back as they are."
      ),
  })
  .describe(
    "{ masking, rowLevelSecurity }, in the shape admin_get_security_policy shows under profiles. A masking rule is " +
      '{ active, criteria: { condition: "IS", identity: { identityType: "EVERYONE" } }, maskingAction: ' +
      '{ type: "APPLY_MASKING_PROFILE", maskingProfileId: "<id from admin_list_masking_profiles>" } }. Null ' +
      "fields are ignored, as if left out, at every level, and so is a profile, or profiles itself, passed as " +
      "null: on an update the current one is kept rather than removed. Unknown keys are refused at every level."
  );

const PROFILE_KINDS = ["masking", "rowLevelSecurity"] as const;
type ProfileKind = (typeof PROFILE_KINDS)[number];

const isBoolean = (v: unknown): v is boolean => typeof v === "boolean";
const isArray = (v: unknown): v is unknown[] => Array.isArray(v);

/**
 * The fields of each profile (MaskingSecurityProfileInput 10646-10654,
 * RowLevelSecurityProfileInput 10755-10767), with the type a current value
 * must have to be sent back.
 */
const PROFILE_FIELDS: Record<ProfileKind, Record<string, (v: unknown) => boolean>> = {
  masking: { active: isBoolean, rules: isArray },
  rowLevelSecurity: { active: isBoolean, rules: isArray, maps: isArray },
};

/**
 * A row-level security profile the caller passes, with the deprecated
 * locationPrefix taken out of each rule's filter that has a locationPath:
 * the spec says to use locationPath instead, and sending both would leave it
 * to Satori which one it applies. Rules kept from the GET are not changed.
 */
function withoutDeprecatedPrefixes(profile: Json): Json {
  if (!Array.isArray(profile.rules)) return profile;
  const rules = profile.rules.map((rule) => {
    if (!isRecord(rule) || !isRecord(rule.filter)) return rule;
    const { locationPrefix, ...filter } = rule.filter;
    return locationPrefix !== undefined && hasLocationPath(filter.locationPath) ? { ...rule, filter } : rule;
  });
  return { ...profile, rules };
}

/**
 * The caller's profiles without null fields, as checked by profilesArg. A
 * profile passed as null is left out, and so are profiles passed as null or
 * with no profile left: undefined then, so nothing is sent or merged. A
 * row-level security rule's deprecated locationPrefix beside a locationPath
 * is not sent (withoutDeprecatedPrefixes).
 */
function givenProfiles(given: z.infer<typeof profilesArg> | null | undefined): SecurityProfilesInput | undefined {
  if (given === undefined || given === null) return undefined;
  const out: SecurityProfilesInput = {};
  for (const k of PROFILE_KINDS) {
    const p = given[k];
    if (p === undefined || p === null) continue;
    const profile = withoutNulls(p) as Json;
    out[k] = k === "rowLevelSecurity" ? withoutDeprecatedPrefixes(profile) : profile;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** What a caller passes to replace a current profile value that can't be read. */
const PROFILE_FIELDS_HELP: Record<ProfileKind, string> = {
  masking: "active and rules",
  rowLevelSecurity: "active, rules and maps",
};

/**
 * The profiles to send in a security policy update, which replaces the whole
 * policy. SecurityPolicyOutput.profiles has the input shape (10811-10845), so
 * what the caller leaves out is sent back as the GET returned it: a profile
 * left out whole, and within a profile the caller passes, its active, rules
 * or maps (a list passed replaces that list). A profile the caller passes
 * with every field needs nothing from the GET.
 *
 * Otherwise the current profile must be readable. The GET's null (for
 * profiles or one of them) means the policy has none, so there is nothing to
 * keep; a missing profiles or profile field, or one that is not an object,
 * means the answer doesn't show the current rules, and the update stops
 * rather than send the policy without them. A field the current profile sets
 * to null or leaves out has nothing to keep. The refusal asks only for what
 * would replace the value it couldn't read: that profile whole, or that field.
 */
function mergeProfiles(label: string, cur: Json, given: SecurityProfilesInput | undefined): SecurityProfilesInput | undefined {
  /** The caller passes this profile with every field, so it needs nothing from the GET. */
  const complete = (k: ProfileKind): boolean => {
    const g = given?.[k];
    return g !== undefined && Object.keys(PROFILE_FIELDS[k]).every((f) => g[f] !== undefined);
  };
  const whole = (k: ProfileKind) => `profiles.${k} with every field (${PROFILE_FIELDS_HELP[k]})`;
  // The error asks only for what replaces the value that couldn't be read.
  const unreadable = (what: string, detail: string, pass: string): never =>
    fail(
      `The current ${what} of ${label} could not be read (${detail}), so it can't be kept. Nothing was changed. ` +
        `Pass ${pass}. admin_get_security_policy shows the current policy; if it doesn't show this either, ask ` +
        "the user what it should be."
    );
  const currentProfile = (k: ProfileKind): Json | null => {
    const all = cur.profiles;
    // Without readable profiles, every kind the caller doesn't pass whole is missing.
    const everyNeeded = () => PROFILE_KINDS.filter((x) => !complete(x)).map(whole).join(" and ");
    if (all === undefined) return unreadable("profiles", "Satori's answer has no profiles field", everyNeeded());
    if (all === null) return null;
    if (!isRecord(all)) return unreadable("profiles", "they are not an object", everyNeeded());
    const v = all[k];
    if (v === undefined) return unreadable(`profiles.${k}`, `Satori's answer has no ${k} field`, whole(k));
    if (v === null) return null;
    if (!isRecord(v)) return unreadable(`profiles.${k}`, "it is not an object", whole(k));
    return v;
  };
  const out: SecurityProfilesInput = {};
  for (const k of PROFILE_KINDS) {
    const g = given?.[k];
    const fields = PROFILE_FIELDS[k];
    if (g !== undefined && complete(k)) {
      out[k] = g;
      continue;
    }
    const c = currentProfile(k);
    if (g === undefined) {
      if (c !== null) out[k] = c;
      continue;
    }
    const merged: Json = { ...g };
    if (c !== null) {
      for (const [f, ok] of Object.entries(fields)) {
        const v = c[f];
        if (merged[f] !== undefined || v === undefined || v === null) continue;
        if (!ok(v)) unreadable(`profiles.${k}.${f}`, "it has an unexpected type", `profiles.${k}.${f}`);
        merged[f] = v;
      }
    }
    out[k] = merged;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * The tags the current maskConfigs mask that the new list doesn't, as an
 * update's result reports them; undefined when the current list can't be
 * read as a list of configs with string tags, since a count from part of it
 * would not be exact.
 */
function maskedTagsDropped(cur: Json, given: z.infer<typeof maskConfigsArg>): ListedEntries | undefined {
  const v = cur.maskConfigs;
  if (!Array.isArray(v) || !v.every((c) => isRecord(c) && typeof c.tag === "string")) return undefined;
  const before = [...new Set(v.map((c) => (c as Json).tag as string))];
  const after = given.map((c) => c.tag).filter((t): t is string => typeof t === "string");
  return droppedEntries(before, after, (t) => t);
}

/** A required name: the requested one or the current one, or the update stops. */
function nameFor(label: string, cur: Json, requested: string | undefined): string {
  const v = requested ?? cur.name;
  if (typeof v !== "string" || v === "") {
    fail(`The current name of ${label} could not be read, so it can't be kept. Nothing was changed. Pass name.`);
  }
  return v;
}

const PAGE_HELP =
  "page 0 (the default) is the first page. A page with as many records as pageSize may not be the last: ask for " +
  `page + 1 until a page comes back shorter. ${CUT_PAGE_HELP}`;

export function registerAdminPoliciesTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Security Policies & Masking ─────────────────────────────────

  server.tool(
    "admin_list_security_policies",
    "List the account's security policies (dynamic masking, row-level security) with each policy's id and name. " +
      "Satori returns the whole list at once; there is no paging. " +
      "search keeps only the policies whose name contains it, ignoring case; no other field is searched. " +
      "This server applies it to the list Satori returned, so records and count then cover only the matching policies. " +
      "Pass a policy's id to admin_get_security_policy for its rules; admin_get_policy_statistics gives usage numbers.",
    {
      search: z
        .string()
        .max(256)
        .optional()
        .describe("Part of a policy name, matched ignoring case by this server. Leave out (or empty) for every policy."),
    },
    async (args) =>
      safeCall(async () => filterPoliciesByName(await client.listSecurityPolicies(), args.search))
  );

  server.tool(
    "admin_get_security_policy",
    "Get full details of a specific security policy.",
    { id: z.string().describe("Security policy ID, from admin_list_security_policies") },
    async (args) => safeCall(() => client.getSecurityPolicy(args.id))
  );

  server.tool(
    "admin_get_policy_statistics",
    "Get usage statistics for security policies.",
    {},
    async () => safeCall(() => client.getSecurityPolicyStats())
  );

  server.tool(
    "admin_list_masking_profiles",
    "List the account's masking profiles, with each profile's id, name and maskConfigs. " +
      `Satori returns one page at a time: 5 profiles unless pageSize is set; ${PAGE_HELP}`,
    {
      // GET /api/v1/masking (3484-3538): page and pageSize are int32, defaulting to 0 and 5.
      page: z.number().int().min(0).max(INT32_MAX).optional().describe("Page to return; 0 (the default) is the first page"),
      pageSize: z
        .number()
        .int()
        .min(1)
        .max(INT32_MAX)
        .optional()
        .describe("Profiles per page; Satori returns 5 when this is left out"),
    },
    async (args) => safeCall(() => client.listMaskingProfiles({ page: args.page, pageSize: args.pageSize }))
  );

  server.tool(
    "admin_get_masking_profile",
    "Get details of a specific masking profile.",
    { id: z.string().describe("Masking profile ID, from admin_list_masking_profiles") },
    async (args) => safeCall(() => client.getMaskingProfile(args.id))
  );

  server.tool(
    "admin_list_masking_templates",
    "List Satori's predefined masking profile templates: ready-made masking profiles, each with a name and its " +
      "maskConfigs (mask types such as HASH, REDACT or EMAIL_PREFIX). Use them as examples of the maskConfigs shape " +
      "for admin_create_masking_profile. Takes no arguments.",
    {},
    async () => safeCall(() => client.listMaskingTemplates())
  );

  server.tool(
    "admin_create_security_policy",
    "Create a security policy: masking and row-level security rules that can be applied to datasets or access " +
      "rules. Pass name, and profiles with masking and/or rowLevelSecurity. A masking rule applies a masking " +
      "profile (its id from admin_list_masking_profiles) to the identities its criteria match; " +
      "admin_get_security_policy on an existing policy shows complete examples of both kinds. Unknown keys are " +
      "refused. This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).describe("Policy name"),
      profiles: profilesArg.nullish(),
    },
    async (args) =>
      safeCall(() => {
        const body: SecurityPolicyInput = { name: args.name };
        const profiles = givenProfiles(args.profiles);
        if (profiles !== undefined) body.profiles = profiles;
        return client.createSecurityPolicy(body);
      })
  );

  server.tool(
    "admin_update_security_policy",
    "Update a security policy (its id from admin_list_security_policies). The policy is read first and sent back " +
      "whole, and what you leave out keeps its current value: the name, a profile (masking or rowLevelSecurity), " +
      "and within a profile you pass, its active, rules or maps; a profile or field passed as null counts as left " +
      "out. rules or maps you pass replace that whole list, so to add a rule, pass the current rules " +
      "(admin_get_security_policy shows them) plus the new one. " +
      `${cutListWarning("rules or maps", "admin_get_security_policy")} Pass ` +
      "name, profiles or both. If a current value can't be read, nothing is changed and the error says what to " +
      "pass. Unknown keys are refused. This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).describe("Security policy ID, from admin_list_security_policies"),
      name: z.string().min(1).optional().describe("New policy name. Leave out to keep the current one."),
      profiles: profilesArg.nullish(),
    },
    async (args) =>
      safeCall(async () => {
        const given = givenProfiles(args.profiles);
        if (args.name === undefined && given === undefined) {
          fail(
            "Nothing to change: pass name, profiles or both (profiles with masking, rowLevelSecurity or both). " +
              "Nothing was changed."
          );
        }
        const label = `security policy ${args.id}`;
        const cur = await readForUpdate(() => client.getSecurityPolicy(args.id), label, "admin_list_security_policies");
        const body: SecurityPolicyInput = { name: nameFor(label, cur, args.name) };
        const profiles = mergeProfiles(label, cur, given);
        if (profiles !== undefined) body.profiles = profiles;
        return client.updateSecurityPolicy(args.id, body);
      })
  );

  server.tool(
    "admin_delete_security_policy",
    "Delete a security policy (its id from admin_list_security_policies). Datasets and access rules may still " +
      "reference it: without force, the API doesn't say whether Satori then refuses the delete or leaves those " +
      "references in place. force: true also removes the policy from every dataset and rule that references it, " +
      "so their data is no longer masked or filtered by it; pass it only after the user confirms. " +
      "This is irreversible — confirm before executing.",
    {
      id: z.string().describe("ID of the security policy to delete, from admin_list_security_policies"),
      force: z
        .boolean()
        .optional()
        .describe(
          "true also removes the policy from every dataset and rule that references it. Only after the user " +
            "confirms; leave out otherwise."
        ),
    },
    async (args) => safeCall(() => client.deleteSecurityPolicy(args.id, { force: args.force }))
  );

  server.tool(
    "admin_create_masking_profile",
    "Create a masking profile: a named set of masks, each for a classification tag (e.g. EMAIL_PREFIX for " +
      "EMAIL). admin_list_masking_templates shows ready-made profiles to copy maskConfigs from. Unknown keys are " +
      "refused. This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).describe("Masking profile name"),
      description: z.string().optional(),
      maskConfigs: maskConfigsArg,
    },
    async (args) =>
      safeCall(() => {
        const body: MaskProfileInput = { name: args.name, maskConfigs: requestedMaskConfigs(args.maskConfigs) };
        if (args.description !== undefined) body.description = args.description;
        return client.createMaskingProfile(body);
      })
  );

  server.tool(
    "admin_update_masking_profile",
    "Update a masking profile (its id from admin_list_masking_profiles). The profile is read first and sent back " +
      "whole: name, description and maskConfigs you leave out keep their current values; maskConfigs you pass " +
      "replaces the whole list, so to add a mask pass the current maskConfigs plus the new one. " +
      `${cutListWarning("maskConfigs", "admin_get_masking_profile")} With maskConfigs, the result is ` +
      "{ removedTags, saved }: removedTags counts the tags the current list masks and the new one doesn't, with " +
      "the first 50, and saved is Satori's answer (when the current list can't be read, the result is Satori's " +
      "answer alone). Pass at least one of name, description or maskConfigs. If a current value can't " +
      "be sent back as it is, nothing is changed and the error says what to pass. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).describe("Masking profile ID, from admin_list_masking_profiles"),
      name: z.string().min(1).optional().describe("New name. Leave out to keep the current one."),
      description: z.string().optional().describe('New description ("" clears it). Leave out to keep the current one.'),
      maskConfigs: maskConfigsArg
        .optional()
        .describe(
          "The complete new list of masks, replacing the current one (admin_get_masking_profile shows it), e.g. " +
            '[{ "tag": "EMAIL", "type": "EMAIL_PREFIX" }]. To add a mask, pass the current maskConfigs plus the ' +
            "new one: null fields are ignored, as if left out, and an id is not sent, so they can be copied as " +
            "they are. Leave out to keep the list."
        ),
    },
    async (args) =>
      safeCall(async () => {
        if (args.name === undefined && args.description === undefined && args.maskConfigs === undefined) {
          fail("Nothing to change: pass name, description or maskConfigs. Nothing was changed.");
        }
        const label = `masking profile ${args.id}`;
        const cur = await readForUpdate(() => client.getMaskingProfile(args.id), label, "admin_list_masking_profiles");
        // Tags the current list masks that the new one doesn't, compared by tag (exact, as both lists name them).
        const removedTags = args.maskConfigs && maskedTagsDropped(cur, args.maskConfigs);
        const body: MaskProfileInput = {
          name: nameFor(label, cur, args.name),
          maskConfigs: args.maskConfigs ? requestedMaskConfigs(args.maskConfigs) : currentMaskConfigs(label, cur),
        };
        let description = args.description;
        if (description === undefined && cur.description !== undefined && cur.description !== null) {
          if (typeof cur.description !== "string") {
            fail(
              `The current description of ${label} could not be read, so it can't be kept. Nothing was changed. ` +
                "Pass description."
            );
          }
          description = cur.description;
        }
        if (description !== undefined) body.description = description;
        const saved = await client.updateMaskingProfile(args.id, body);
        return removedTags ? { removedTags, saved } : saved;
      })
  );

  server.tool(
    "admin_delete_masking_profile",
    "Delete a masking profile. Policies referencing this profile will be affected. " +
      "This is irreversible — confirm before executing.",
    { id: z.string().describe("ID of the masking profile to delete, from admin_list_masking_profiles") },
    async (args) => safeCall(() => client.deleteMaskingProfile(args.id))
  );

}
