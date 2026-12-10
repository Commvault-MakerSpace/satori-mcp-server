/**
 * Admin: DACs, DAC tokens and packages, service accounts and network access
 * policies.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import { SatoriClient, type NetworkPolicyInput, type NetworkPolicyRule } from "../satori-client.js";
import {
  safeCall,
  searchParam,
  readForUpdate,
  fail,
  networkRuleArg,
  networkRuleBody,
  mergeNetworkPolicy,
  droppedRuleRanges,
  cutListWarning,
  CUT_PAGE_HELP,
  type Json,
} from "./shared.js";

/** int32 fields in the spec. */
const INT32_MAX = 2_147_483_647;

/**
 * The page size the list tools send when the caller leaves pageSize out.
 * Satori's own default on these endpoints is 5, which the model would easily
 * take for the whole list.
 */
const LIST_PAGE_SIZE = 50;

/** How to page through a list tool's results. Every list here answers { records, count }. */
const PAGING_HELP =
  `page starts at 0 (the first page); pageSize defaults to ${LIST_PAGE_SIZE} here (Satori's own default is 5). ` +
  "The answer's count is the total number of matches: if count is more than (page + 1) × pageSize, call again " +
  `with page + 1 for the next page. ${CUT_PAGE_HELP}`;

/**
 * page and pageSize of the list tools. The spec types both as int32 on every
 * list here, defaulting to 0 and 5 (data-access-controllers 5170-5257,
 * data-access-controllers/private 5258-5326, service-accounts 483-567,
 * network-access-policy 3759-3818, dac-access-token 781-836).
 */
const listPageParams = {
  page: z
    .number()
    .int()
    .min(0)
    .max(INT32_MAX)
    .optional()
    .describe("Page to return, a whole number; 0 (the default) is the first page"),
  pageSize: z
    .number()
    .int()
    .min(1)
    .max(INT32_MAX)
    .optional()
    .describe(`Records per page, a whole number from 1; ${LIST_PAGE_SIZE} when left out`),
};

/** page and pageSize as the list tools send them: the default page size unless the caller set one. */
function paging(args: { page?: number; pageSize?: number }): { page?: number; pageSize: number } {
  return { page: args.page, pageSize: args.pageSize ?? LIST_PAGE_SIZE };
}

// ── Network policies ──────────────────────────────────────────────

const RULES_HELP =
  'allowedRules and blockedRules are lists of rules, each { "ipRanges": [{ "ipRange": "<IP address or CIDR ' +
  'range>" }], "note": "<optional note>" }, e.g. [{ "ipRanges": [{ "ipRange": "203.0.113.0/24" }], "note": "office" }]. ' +
  "ipRange is the only field of an IP range; there are no start or end fields. A note of null, as " +
  "admin_get_network_policy shows a rule without one, counts as left out.";

/** The caller's rule lists as NetworkPolicyRule lists (a null note left out), each only if given. */
function requestedRules(a: {
  allowedRules?: z.infer<typeof networkRuleArg>[];
  blockedRules?: z.infer<typeof networkRuleArg>[];
}): { allowedRules?: NetworkPolicyRule[]; blockedRules?: NetworkPolicyRule[] } {
  const out: { allowedRules?: NetworkPolicyRule[]; blockedRules?: NetworkPolicyRule[] } = {};
  if (a.allowedRules !== undefined) out.allowedRules = a.allowedRules.map(networkRuleBody);
  if (a.blockedRules !== undefined) out.blockedRules = a.blockedRules.map(networkRuleBody);
  return out;
}

/**
 * The PUT body of a network policy update: NetworkPolicyInput (10483-10495)
 * with the requested fields and the current ones the caller left out, taken
 * from NetworkPolicyOutput (10440-10473), field by field (mergeNetworkPolicy).
 * A current value that can't be sent back as it is stops the update; one that
 * isn't set is left out.
 */
function networkPolicyUpdateBody(
  label: string,
  cur: Json,
  a: { name?: string; allowedRules?: NetworkPolicyRule[]; blockedRules?: NetworkPolicyRule[] }
): NetworkPolicyInput {
  return mergeNetworkPolicy(
    a,
    () => cur,
    (field) =>
      field === "name"
        ? fail(`The current name of ${label} could not be read, so it can't be kept. Nothing was changed. Pass name.`)
        : fail(
            `The current ${field} of ${label} could not be read, so they can't be kept. Nothing was changed. ` +
              `Pass ${field} with every rule the policy should have (admin_get_network_policy shows the current ones).`
          )
  );
}

// ── DAC upgrade configuration ─────────────────────────────────────

const WEEKDAYS = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"] as const;

/** FrequencyDto (11404-11416): WeeklyFrequencyDto (11513) or MonthlyFrequencyDto (11445), on type. */
const frequencyArg = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.enum(["WEEKLY"]),
    day: z.enum(WEEKDAYS).describe("Day of the week: SUN, MON, TUE, WED, THU, FRI or SAT"),
  }),
  z.strictObject({
    type: z.enum(["MONTHLY"]),
    day: z.number().int().min(1).max(31).describe("Day of the month, 1 to 31"),
  }),
]);

/** MaintenanceWindowDto (11425-11440): frequency, startTime and duration are all required. */
const maintenanceWindowArg = z.strictObject({
  frequency: frequencyArg.describe(
    'How often the window comes round: { "type": "WEEKLY", "day": "SUN" } or { "type": "MONTHLY", "day": 1 }'
  ),
  startTime: z
    .string()
    .regex(/^([01]\d|2[0-3]):[0-5]\d$/, "startTime must be HH:MM, from 00:00 to 23:59")
    .describe("When the window starts, HH:MM from 00:00 to 23:59 (the API doesn't say in which time zone)"),
  duration: z.number().int().min(8).max(INT32_MAX).describe("How long the window lasts, in hours: at least 8"),
});

/**
 * UpgradeConfigDto (11468-11482): a union on type. ManualUpgradeConfigDto
 * (11441) has no other field, AutoUpgradeConfigDto (11310) requires
 * maintenanceWindow and SelectiveUpgradeConfigDto (11459) takes the version
 * to upgrade to at once. Each variant refuses the other variants' fields.
 */
const upgradeConfigArg = z.discriminatedUnion("type", [
  z.strictObject({ type: z.enum(["MANUAL"]) }),
  z.strictObject({ type: z.enum(["AUTO"]), maintenanceWindow: maintenanceWindowArg }),
  z.strictObject({
    type: z.enum(["SELECTIVE"]),
    version: z
      .string()
      .min(1)
      .describe("The version to upgrade to now: a version from admin_list_dac_available_packages for this DAC"),
  }),
]);

// ── DAC access tokens ─────────────────────────────────────────────

const DAC_TOKEN_PERMISSIONS = ["CLIENT_ACCESS", "SPECIAL_URL"] as const;
type DacTokenPermission = (typeof DAC_TOKEN_PERMISSIONS)[number];

/** RFC 3339 date-time with a time zone (Z or an offset such as +02:00), as zod checks it. */
const isoDateTimeWithZone = z.iso.datetime({ offset: true });

/**
 * A new DacAccessTokenInput.expirationTime (format: date-time, 9247-9266),
 * checked here so a wrong value is refused before anything is sent.
 */
function checkedExpirationTime(value: string | undefined, nothingDone: string): string | undefined {
  if (value === undefined) return undefined;
  const v = value.trim();
  if (!isoDateTimeWithZone.safeParse(v).success) {
    fail(
      `expirationTime "${value}" is not an ISO 8601 date-time with a time zone. ${nothingDone} Pass it as ` +
        "YYYY-MM-DDTHH:MM:SSZ (UTC) or with an offset such as +02:00, e.g. 2026-12-31T23:59:59Z."
    );
  }
  return v;
}

const EXPIRATION_TIME_HELP =
  "ISO 8601 date-time with a time zone, e.g. 2026-12-31T23:59:59Z or 2026-12-31T23:59:59+02:00";

interface DacTokenUpdate {
  name?: string;
  expirationTime?: string;
  permissions?: DacTokenPermission[];
  enable?: boolean;
}

/**
 * The PUT body of a DAC access token update: DacAccessTokenInput (9247-9266)
 * with the requested fields and the current ones the caller left out, taken
 * from DacAccessTokenOutput (9211-9246). The token value itself is never sent.
 */
function dacTokenUpdateBody(label: string, cur: Json, a: DacTokenUpdate) {
  const unreadable = (field: string): never =>
    fail(`The current ${field} of ${label} could not be read, so it can't be kept. Nothing was changed. Pass ${field}.`);
  const name = a.name ?? cur.name;
  if (typeof name !== "string" || name === "") unreadable("name");
  const body: { name: string; expirationTime?: string; permissions?: DacTokenPermission[]; enable?: boolean } = {
    name: name as string,
  };

  const expirationTime = a.expirationTime ?? cur.expirationTime;
  if (expirationTime !== undefined && expirationTime !== null) {
    if (typeof expirationTime !== "string") unreadable("expirationTime");
    body.expirationTime = expirationTime as string;
  }

  const permissions = a.permissions ?? cur.permissions;
  if (permissions !== undefined && permissions !== null) {
    if (
      !Array.isArray(permissions) ||
      !permissions.every((p) => (DAC_TOKEN_PERMISSIONS as readonly unknown[]).includes(p))
    ) {
      unreadable("permissions");
    }
    body.permissions = permissions as DacTokenPermission[];
  }

  const enable = a.enable ?? cur.enable;
  if (enable !== undefined && enable !== null) {
    if (typeof enable !== "boolean") unreadable("enable");
    body.enable = enable as boolean;
  }
  return body;
}

export function registerAdminInfraTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Infrastructure ──────────────────────────────────────────────

  server.tool(
    "admin_list_dacs",
    "List the account's Data Access Controllers (DACs), with each DAC's id, name, type, region, current version, " +
      "upgradeConfig and logCollection. Left to its default (allowForCreation=true), Satori lists only the DACs " +
      "available for creating a data store. This tool sends allowForCreation=false unless you pass " +
      "allowForCreation: true, to ask for the other DACs too; the API documents only what true does. To pick the " +
      "DAC for admin_create_data_store, pass allowForCreation: true, since only those DACs are available for a new " +
      "data store. search and type narrow the list. " +
      PAGING_HELP,
    {
      ...searchParam,
      type: z
        .enum(["PUBLIC", "PRIVATE", "PRIVATE_MANAGED"])
        .optional()
        .describe("Only DACs of this type: PUBLIC, PRIVATE or PRIVATE_MANAGED. Leave out for every type."),
      allowForCreation: z
        .boolean()
        .optional()
        .describe(
          "true: only the DACs available for creating a data store; use it when choosing a DAC for " +
            "admin_create_data_store. Leave out or pass false to send allowForCreation=false, which asks for the " +
            "other DACs too (the API documents only what true does)."
        ),
      ...listPageParams,
    },
    async (args) =>
      safeCall(() =>
        client.listDACs({
          search: args.search,
          type: args.type,
          allowForCreation: args.allowForCreation ?? false,
          ...paging(args),
        })
      )
  );

  server.tool(
    "admin_list_service_accounts",
    "List the account's service accounts, with each one's id and description; pass an id to " +
      "admin_get_service_account for details. search narrows the list. " +
      PAGING_HELP,
    { ...searchParam, ...listPageParams },
    async (args) => safeCall(() => client.listServiceAccounts({ search: args.search, ...paging(args) }))
  );

  server.tool(
    "admin_list_network_policies",
    "List the account's network access policies, with each policy's id, name, allowedRules, blockedRules and " +
      "members (where it is assigned). Pass a policy's id to admin_get_network_policy, admin_update_network_policy " +
      "or admin_delete_network_policy. search narrows the list. " +
      PAGING_HELP,
    { ...searchParam, ...listPageParams },
    async (args) => safeCall(() => client.listNetworkPolicies({ search: args.search, ...paging(args) }))
  );

  // ── Network Policy CRUD ─────────────────────────────────────────

  server.tool(
    "admin_get_network_policy",
    "Get details of a specific network access policy including allowed/blocked IP rules.",
    { id: z.string().describe("Network policy ID, from admin_list_network_policies") },
    async (args) => safeCall(() => client.getNetworkPolicy(args.id))
  );

  server.tool(
    "admin_create_network_policy",
    "Create a network access policy for the account: the addresses allowed to connect (allowedRules) and " +
      `blocked from connecting (blockedRules). ${RULES_HELP} ` +
      "Pass a name, at least one rule, or both. " +
      "Once created, assign it to data stores or management with admin_assign_network_policy_member. " +
      "This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).optional().describe("Policy name, not empty"),
      allowedRules: z.array(networkRuleArg).optional().describe("Rules for the addresses allowed to connect"),
      blockedRules: z.array(networkRuleArg).optional().describe("Rules for the addresses blocked from connecting"),
    },
    async (args) =>
      safeCall(async () => {
        const rules = (args.allowedRules?.length ?? 0) + (args.blockedRules?.length ?? 0);
        if (args.name === undefined && rules === 0) {
          fail(
            "Nothing to create: pass a name, at least one rule in allowedRules or blockedRules, or both. " +
              "No policy was created."
          );
        }
        return client.createNetworkPolicy({ name: args.name, ...requestedRules(args) });
      })
  );

  server.tool(
    "admin_update_network_policy",
    "Update a network access policy's name, allowedRules or blockedRules. The policy is read first and what you " +
      "leave out is sent back as it is. allowedRules and blockedRules each replace the whole current list: pass " +
      "every rule the list should have, including the current ones you keep (admin_get_network_policy shows them), " +
      `or [] to empty it. ${cutListWarning("rules", "admin_get_network_policy")} When you pass allowedRules or ` +
      "blockedRules, the result is { removed, saved }: removed gives, for each list passed, how many address " +
      "ranges of the current list the new one no longer covers and the first 50 of them. A list whose current " +
      "rules can't be read is left out of removed, and with neither list left the result is Satori's answer " +
      `alone. ${RULES_HELP} Where the policy is assigned (its members) isn't changed here; use ` +
      "admin_assign_network_policy_member. Pass at least one of name, allowedRules and blockedRules. If a current " +
      "setting can't be sent back as it is, nothing is changed and the error says what to pass. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("Network policy ID, from admin_list_network_policies"),
      name: z.string().min(1).optional().describe("New policy name, not empty. Leave out to keep the current one."),
      allowedRules: z
        .array(networkRuleArg)
        .optional()
        .describe("The complete new list of allowed-address rules. Leave out to keep the current ones."),
      blockedRules: z
        .array(networkRuleArg)
        .optional()
        .describe("The complete new list of blocked-address rules. Leave out to keep the current ones."),
    },
    async (args) =>
      safeCall(async () => {
        if (args.name === undefined && args.allowedRules === undefined && args.blockedRules === undefined) {
          fail("Nothing to change: pass at least one of name, allowedRules and blockedRules. Nothing was changed.");
        }
        const label = `network policy ${args.id}`;
        const cur = await readForUpdate(() => client.getNetworkPolicy(args.id), label, "admin_list_network_policies");
        const rules = requestedRules(args);
        const body = networkPolicyUpdateBody(label, cur, { name: args.name, ...rules });
        const removed = droppedRuleRanges(rules, () => cur);
        const saved = await client.updateNetworkPolicy(args.id, body);
        return Object.keys(removed).length > 0 ? { removed, saved } : saved;
      })
  );

  server.tool(
    "admin_delete_network_policy",
    "Delete a network access policy. This is irreversible — confirm before executing.",
    { id: z.string().describe("ID of the network policy to delete, from admin_list_network_policies") },
    async (args) => safeCall(() => client.deleteNetworkPolicy(args.id))
  );

  server.tool(
    "admin_assign_network_policy_member",
    "Assign a network access policy to a data store or to management traffic. " +
      "type: 'datastore' to restrict a specific data store, 'management' for the management plane. " +
      "memberId is the data store ID or management resource ID. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("Network policy ID, from admin_list_network_policies"),
      type: z.enum(["management", "datastore"]).describe("What to assign the policy to"),
      memberId: z
        .string()
        .describe("Data store ID (from admin_list_data_stores) or management resource ID to assign the policy to"),
    },
    async (args) =>
      safeCall(() => client.assignNetworkPolicyMember(args.id, args.type, args.memberId))
  );

  // ── DAC Package & Upgrade ────────────────────────────────────────

  server.tool(
    "admin_list_dac_package_releases",
    "List available DAC package versions — recommended stable and beta releases. " +
      "Use this to see what versions are available before scheduling an upgrade.",
    {},
    async () => safeCall(() => client.listDACPackageReleases())
  );

  server.tool(
    "admin_update_dac_upgrade_config",
    "Set how a DAC is upgraded, replacing its current upgrade configuration (admin_list_dacs shows each DAC's " +
      "upgradeConfig). upgradeConfig is one of: " +
      '{ "type": "MANUAL" } to upgrade by hand; ' +
      '{ "type": "AUTO", "maintenanceWindow": { "frequency": { "type": "WEEKLY", "day": "SUN" }, "startTime": "02:00", ' +
      '"duration": 8 } } to upgrade automatically during a maintenance window (frequency may instead be ' +
      '{ "type": "MONTHLY", "day": 1 }; startTime is HH:MM; duration is in hours, at least 8); or ' +
      '{ "type": "SELECTIVE", "version": "<version>" } to upgrade to that version now (admin_list_dac_available_packages ' +
      "lists the DAC's versions). Fields of the other types are refused. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("DAC ID, from admin_list_dacs"),
      upgradeConfig: upgradeConfigArg.describe(
        'The new upgrade configuration: { "type": "MANUAL" }, { "type": "AUTO", "maintenanceWindow": {...} } or ' +
          '{ "type": "SELECTIVE", "version": "<version>" }'
      ),
    },
    async (args) => safeCall(() => client.updateDACUpgradeConfig(args.id, args.upgradeConfig))
  );

  // ── DAC Access Tokens ────────────────────────────────────────────

  server.tool(
    "admin_list_dac_access_tokens",
    "List DAC access tokens (the token values are not included). DAC tokens grant external systems or clients " +
      "access to the DAC's API (CLIENT_ACCESS) or generate special URLs (SPECIAL_URL). " +
      PAGING_HELP,
    { ...listPageParams, ...searchParam },
    async (args) => safeCall(() => client.listDACAccessTokens({ search: args.search, ...paging(args) }))
  );

  server.tool(
    "admin_get_dac_access_token",
    "Get details of a specific DAC access token including its permissions and expiration.",
    { id: z.string().describe("DAC access token ID, from admin_list_dac_access_tokens") },
    async (args) => safeCall(() => client.getDACAccessToken(args.id))
  );

  server.tool(
    "admin_create_dac_access_token",
    "Create or renew a DAC access token for a specific DAC. " +
      "permissions: CLIENT_ACCESS grants API access; SPECIAL_URL enables special URL generation. " +
      `expirationTime is an ${EXPIRATION_TIME_HELP}. ` +
      "This is a write operation — confirm before executing.",
    {
      dacId: z.string().describe("ID of the DAC to create the token for, from admin_list_dacs"),
      name: z.string().min(1).describe("Token name"),
      expirationTime: z.string().optional().describe(`When the token expires: an ${EXPIRATION_TIME_HELP}`),
      permissions: z
        .array(z.enum(DAC_TOKEN_PERMISSIONS))
        .optional()
        .describe("Token permissions: CLIENT_ACCESS, SPECIAL_URL or both"),
      enable: z
        .boolean()
        .optional()
        .describe("Whether the token is enabled. Leave out to let Satori decide; the API doesn't document a default."),
    },
    async (args) =>
      safeCall(() => {
        const expirationTime = checkedExpirationTime(args.expirationTime, "No token was created.");
        return client.createDACAccessToken(args.dacId, {
          name: args.name,
          expirationTime,
          permissions: args.permissions,
          enable: args.enable,
        });
      })
  );

  server.tool(
    "admin_update_dac_access_token",
    "Update a DAC access token: rename it, change its permissions, enable or disable it, or change its expiration. " +
      "The token is read first and what you leave out is sent back as it is; permissions replaces the whole list. " +
      "Pass at least one of name, expirationTime, permissions and enable. If a current setting can't be sent back " +
      "as it is, nothing is changed and the error says what to pass. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("DAC access token ID, from admin_list_dac_access_tokens"),
      name: z.string().min(1).optional().describe("New token name. Leave out to keep the current one."),
      expirationTime: z
        .string()
        .optional()
        .describe(`New expiration: an ${EXPIRATION_TIME_HELP}. Leave out to keep the current one.`),
      permissions: z
        .array(z.enum(DAC_TOKEN_PERMISSIONS))
        .optional()
        .describe("The complete new list of permissions (CLIENT_ACCESS, SPECIAL_URL). Leave out to keep the current ones."),
      enable: z.boolean().optional().describe("true to enable the token, false to disable it. Leave out to keep it as it is."),
    },
    async (args) =>
      safeCall(async () => {
        if (
          args.name === undefined &&
          args.expirationTime === undefined &&
          args.permissions === undefined &&
          args.enable === undefined
        ) {
          fail(
            "Nothing to change: pass at least one of name, expirationTime, permissions and enable. Nothing was changed."
          );
        }
        const expirationTime = checkedExpirationTime(args.expirationTime, "Nothing was changed.");
        const label = `DAC access token ${args.id}`;
        const cur = await readForUpdate(() => client.getDACAccessToken(args.id), label, "admin_list_dac_access_tokens");
        const body = dacTokenUpdateBody(label, cur, { ...args, expirationTime });
        return client.updateDACAccessToken(args.id, body);
      })
  );

  server.tool(
    "admin_delete_dac_access_token",
    "Delete a DAC access token. The token is immediately invalidated. " +
      "This is irreversible — confirm before executing.",
    { id: z.string().describe("ID of the DAC access token to delete, from admin_list_dac_access_tokens") },
    async (args) => safeCall(() => client.deleteDACAccessToken(args.id))
  );

  // ── DAC Operations ───────────────────────────────────────────────

  server.tool(
    "admin_list_private_dacs",
    "List the account's private (self-hosted / BYOC) Data Access Controllers. search narrows the list. " +
      PAGING_HELP,
    { ...listPageParams, ...searchParam },
    async (args) => safeCall(() => client.listPrivateDACs({ search: args.search, ...paging(args) }))
  );

  server.tool(
    "admin_list_dac_available_packages",
    "List all available package versions for a specific DAC. " +
      "Use recommended=true (default) to see only stable recommended versions.",
    {
      id: z.string().describe("DAC ID, from admin_list_dacs"),
      recommended: z.boolean().optional().describe("Filter to recommended versions only (default true)"),
    },
    async (args) => safeCall(() => client.listDACAvailablePackages(args.id, args.recommended))
  );

  server.tool(
    "admin_trigger_dac_log_upload",
    "Trigger a log upload for a DAC. Useful for debugging DAC issues — " +
      "uploaded logs are available to Satori support. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("ID of the DAC to upload logs for, from admin_list_dacs") },
    async (args) => safeCall(() => client.triggerDACLogUpload(args.id))
  );

  server.tool(
    "admin_update_dac_log_collection",
    "Set the log collection permission of DACs. permission is SATORI or CUSTOMER, the two values of Satori's " +
      "log collection setting; the API doesn't describe them further, and admin_list_dacs shows each DAC's " +
      "current logCollection. Pass dacId to change one DAC; leave it out to send the change for the whole account. " +
      "This is a write operation — confirm before executing.",
    {
      dacId: z
        .string()
        .min(1)
        .optional()
        .describe("ID of the DAC to change, from admin_list_dacs. Leave out to apply to the account."),
      permission: z.enum(["SATORI", "CUSTOMER"]).describe("The log collection permission: SATORI or CUSTOMER"),
    },
    async (args) => safeCall(() => client.updateDACLogCollection({ permission: args.permission }, args.dacId))
  );
}
