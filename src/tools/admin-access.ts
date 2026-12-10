/**
 * Admin: access rules (request/self-service/instant), approvals, and JIT grants.
 *
 * Rule updates are read-modify-write: the rule is read first and every setting
 * the caller leaves out is carried over from it, so an edit can't silently make
 * access permanent, stop revoking unused access, unsuspend the rule, or drop
 * policies or approvers. A current setting that can't be read stops the update
 * until the caller passes it. JIT grants always carry an expiry of at most
 * MAX_JIT_HOURS; Satori must confirm it after the grant is created (in the
 * future, and no later than requested) or the grant is removed again. An
 * instant access rule's expiration can't be moved more than MAX_JIT_HOURS from
 * now either.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import { SatoriClient, requestContext, type InstantAccessRuleInput } from "../satori-client.js";
import {
  safeCall,
  pageParams,
  searchParam,
  timeParams,
  approversArg,
  approverFields,
  approverIdentities,
  mergeApprovers,
  pagedList,
  isRecord,
  fail,
  quoteServerValue,
  checkWindow,
  CUT_PAGE_HELP,
  type Json,
} from "./shared.js";

// ── Spec enums and limits ───────────────────────────────────────────

/** accessLevel in every rule input (e.g. DataAccessRequestRuleUpdateInput, 13650-13678). */
const ACCESS_LEVELS = ["READ_ONLY", "READ_WRITE", "OWNER"] as const;
/** DurationTimeLimitInput.unitType (13623-13639). */
const UNIT_TYPES = ["MINUTES", "HOURS", "DAYS", "WEEKS", "MONTHS", "YEARS"] as const;
/** DataAccessIdentityInput.identityType (12313-12333). */
const RULE_IDENTITY_TYPES = [
  "USER",
  "DB_USER",
  "GROUP",
  "IDP_GROUP",
  "DATABRICKS_GROUP",
  "DATABRICKS_SERVICE_PRINCIPAL",
  "SNOWFLAKE_ROLE",
  "SNOWFLAKE_ACCOUNT_NAME",
  "SNOWFLAKE_DATABASE_ROLE",
  "CEL",
  "EVERYONE",
] as const;
/** Identity types a JIT grant may name: the spec list without EVERYONE and
 * CEL, so a grant always goes to one named identity. */
const GRANT_IDENTITY_TYPES = [
  "USER",
  "DB_USER",
  "GROUP",
  "IDP_GROUP",
  "DATABRICKS_GROUP",
  "DATABRICKS_SERVICE_PRINCIPAL",
  "SNOWFLAKE_ROLE",
  "SNOWFLAKE_ACCOUNT_NAME",
  "SNOWFLAKE_DATABASE_ROLE",
] as const;

/** The type filter of GET /api/v1/data-access-rule (8349-8359). */
const RULE_TYPES = ["INSTANT_ACCESS", "SELF_SERVICE", "ACCESS_REQUEST", "INSTANT_ACCESS_REQUEST"] as const;

/** Longest JIT grant, in hours. Also the furthest an instant access rule's
 * expiration can be moved from now with admin_update_instant_access. */
export const MAX_JIT_HOURS = 72;
const HOUR_MS = 3_600_000;
/** How much later than requested a grant's confirmed expiration may be
 * (rounding on Satori's side); anything later is rolled back. */
const EXPIRY_TOLERANCE_MS = 5 * 60_000;
/** DataAccessUnusedTimeLimitInput.unusedDaysUntilRevocation maximum (13541-13549). */
const MAX_UNUSED_DAYS = 180;
/** DurationTimeLimitInput.units is int32 (13636-13638). */
const INT32_MAX = 2_147_483_647;

/** PUT body fields of each update schema. Nothing else is ever sent. */
const ACCESS_REQUEST_UPDATE_FIELDS = [
  // DataAccessRequestRuleUpdateInput (13650-13678)
  "accessLevel",
  "timeLimit",
  "unusedTimeLimit",
  "securityPolicyIds",
  "suspended",
  "requireApproverNote",
  "approvers",
] as const;
const SELF_SERVICE_UPDATE_FIELDS = [
  // DataAccessSelfServiceRuleUpdateInput (13737-13759)
  "accessLevel",
  "timeLimit",
  "unusedTimeLimit",
  "securityPolicyIds",
  "suspended",
] as const;
const INSTANT_ACCESS_UPDATE_FIELDS = [
  // DataAccessPermissionRuleUpdateInput (13568-13590)
  "accessLevel",
  "timeLimit",
  "unusedTimeLimit",
  "securityPolicyIds",
  "suspended",
] as const;

// ── Argument schemas ────────────────────────────────────────────────

const idArg = (what: string) => z.string().min(1).max(256).describe(what);
const accessLevelArg = z.enum(ACCESS_LEVELS);
const unitTypeArg = z.enum(UNIT_TYPES);
const unitsArg = z.number().int().positive().max(INT32_MAX);
const unusedDaysArg = z.number().int().min(1).max(MAX_UNUSED_DAYS);
const policyIdsArg = z.array(z.string().min(1).max(256));

/** Time-limit arguments shared by the access-request and self-service updates. */
const durationUpdateArgs = {
  timeLimitShouldExpire: z
    .boolean()
    .optional()
    .describe("Whether access expires. Leave out to keep the current setting."),
  timeLimitUnitType: unitTypeArg.optional().describe("Duration unit. Leave out to keep the current unit."),
  timeLimitUnits: unitsArg.optional().describe("Number of units. Leave out to keep the current number."),
  makePermanent: z
    .boolean()
    .optional()
    .describe("Pass true, only after the user confirms it, to make access under an expiring rule permanent."),
};

/** Unused-access arguments shared by all three updates. */
const unusedUpdateArgs = {
  unusedShouldRevoke: z
    .boolean()
    .optional()
    .describe("Whether access that goes unused is revoked. Leave out to keep the current setting."),
  unusedDaysUntilRevocation: unusedDaysArg
    .optional()
    .describe("Days without use before access is revoked (1-180). Leave out to keep the current number."),
  disableUnusedRevocation: z
    .boolean()
    .optional()
    .describe("Pass true, only after the user confirms it, to stop revoking access that goes unused."),
};

/** Time-limit arguments for the create tools. */
const durationCreateArgs = {
  timeLimitShouldExpire: z
    .boolean()
    .describe(
      "Required. true: access expires after timeLimitUnits timeLimitUnitType. false: access never expires (confirm with the user first)."
    ),
  timeLimitUnitType: unitTypeArg.optional().describe("Duration unit; required when timeLimitShouldExpire is true"),
  timeLimitUnits: unitsArg.optional().describe("Number of units; required when timeLimitShouldExpire is true"),
  unusedShouldRevoke: z
    .boolean()
    .optional()
    .describe("Revoke access that goes unused for unusedDaysUntilRevocation days (default: not revoked)"),
  unusedDaysUntilRevocation: unusedDaysArg
    .optional()
    .describe("Days without use before access is revoked (1-180); required when unusedShouldRevoke is true"),
};

const ruleIdentityArgs = {
  identityType: z
    .enum(RULE_IDENTITY_TYPES)
    .describe("Who the rule applies to: USER, GROUP, IDP_GROUP, EVERYONE, or a database/platform identity type"),
  identity: z
    .string()
    .min(1)
    .max(320)
    .optional()
    .describe("User email, group name or other identity; leave out only for EVERYONE"),
};

// ── Helpers ─────────────────────────────────────────────────────────

type AccessLevel = (typeof ACCESS_LEVELS)[number];
type UnitType = (typeof UNIT_TYPES)[number];

function errMessage(err: unknown): string {
  return String((err as Error)?.message ?? err);
}

function isAccessLevel(v: unknown): v is AccessLevel {
  return typeof v === "string" && (ACCESS_LEVELS as readonly string[]).includes(v);
}

function isUnitType(v: unknown): v is UnitType {
  return typeof v === "string" && (UNIT_TYPES as readonly string[]).includes(v);
}

function isPositiveInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v > 0 && v <= INT32_MAX;
}

function isUnusedDays(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= MAX_UNUSED_DAYS;
}

/** An ISO 8601 date-time; the time zone (Z or an offset) is optional. */
const ISO_DATE_TIME =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(Z|[+-](\d{2}):?(\d{2}))?$/;

/**
 * Parse an ISO 8601 date-time to epoch ms. Calendar values that don't exist
 * (month 13, February 30, hour 24) are refused rather than rolled over.
 * A string without a time zone is read as UTC, never as the local time of the
 * machine this server runs on. undefined if the string isn't one.
 */
function parseIsoDateTime(s: string): { ms: number; hasZone: boolean } | undefined {
  const m = ISO_DATE_TIME.exec(s);
  if (!m) return undefined;
  const [y, mo, d, h, mi, sec] = [m[1], m[2], m[3], m[4], m[5], m[6] ?? "0"].map(Number);
  const wall = new Date(Date.UTC(y, mo - 1, d, h, mi, sec));
  if (
    wall.getUTCFullYear() !== y ||
    wall.getUTCMonth() !== mo - 1 ||
    wall.getUTCDate() !== d ||
    wall.getUTCHours() !== h ||
    wall.getUTCMinutes() !== mi ||
    wall.getUTCSeconds() !== sec
  ) {
    return undefined;
  }
  if (m[8] !== undefined && (Number(m[8]) > 23 || Number(m[9]) > 59)) return undefined;
  const hasZone = m[7] !== undefined;
  const ms = Date.parse(hasZone ? s : `${s}Z`);
  return Number.isNaN(ms) ? undefined : { ms, hasZone };
}

/** The last instant an RFC 3339 date-time can write, 9999-12-31T23:59:59.999Z:
 * it has four-digit years only, and toISOString writes later ones as
 * "+010000-...". */
const MAX_EXPIRATION_MS = 253402300799999;

/** An expiration as Satori may return it, in epoch ms: an ISO 8601 date-time
 * string, or epoch milliseconds (what the live API has been seen to send).
 * undefined if it is neither, or is later than the year 9999. */
function expirationMs(v: unknown): number | undefined {
  let ms: number | undefined;
  if (typeof v === "number") ms = v > 0 ? v : undefined;
  else if (typeof v === "string") ms = parseIsoDateTime(v.trim())?.ms;
  return ms !== undefined && ms <= MAX_EXPIRATION_MS ? ms : undefined;
}

/**
 * The current expiration in the form an update sends it back.
 * ExpirationTimeLimitInput.expiration is a date-time string (13550-13557), so
 * epoch ms and offsets go back as the same instant in UTC ISO 8601. A string
 * without a time zone goes back as Satori wrote it: only Satori knows which
 * zone it meant. undefined if the value can't be read as a time.
 */
function keptExpiration(v: unknown): string | undefined {
  const ms = expirationMs(v);
  if (ms === undefined) return undefined;
  if (typeof v === "string" && parseIsoDateTime(v.trim())?.hasZone === false) return v.trim();
  return new Date(ms).toISOString();
}

/** ISO 8601 without milliseconds, for messages. */
function isoSeconds(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Key-sorted JSON, so field order doesn't count as a change. */
function stable(v: unknown): string {
  return JSON.stringify(v, (_k, val) =>
    isRecord(val) ? Object.fromEntries(Object.keys(val).sort().map((k) => [k, val[k]])) : val
  );
}

function pick(source: unknown, keys: readonly string[]): Json | undefined {
  if (!isRecord(source)) return undefined;
  const out: Json = {};
  for (const k of keys) if (source[k] !== undefined) out[k] = source[k];
  return out;
}

/** A number from Satori's answer as an error repeats it: as it is when it is one, else quoted (quoteServerValue). */
function shownNumber(v: unknown): string {
  return typeof v === "number" && Number.isFinite(v) ? String(v) : quoteServerValue(v);
}

function describeDuration(tl: Json): string {
  if (tl.shouldExpire === true) {
    const unit = isUnitType(tl.unitType) ? tl.unitType : quoteServerValue(tl.unitType);
    return `expires access after ${shownNumber(tl.units)} ${unit}`;
  }
  if (tl.shouldExpire === false) return "gives access that never expires";
  return "has no readable time limit";
}

function describeExpiration(tl: Json): string {
  // In the same form as `before`, not the raw epoch ms.
  if (tl.shouldExpire === true) return `expires at ${keptExpiration(tl.expiration) ?? quoteServerValue(tl.expiration)}`;
  if (tl.shouldExpire === false) return "never expires";
  return "has no readable time limit";
}

/** Eight hours from now, as an example expiration in error messages. */
function exampleExpiration(): string {
  return isoSeconds(Date.now() + 8 * HOUR_MS);
}

/**
 * Check a new expiration for an instant access rule and return it as
 * Satori's ExpirationTimeLimitInput.expiration expects it (format: date-time,
 * 13550-13557). It must carry a time zone, lie in the future, and be at most
 * MAX_JIT_HOURS from now, the same limit as a new grant.
 */
function newInstantExpiration(value: string): string {
  const parsed = parseIsoDateTime(value);
  if (!parsed?.hasZone) {
    fail(
      `expiration "${value}" is not an ISO 8601 date-time with a time zone. Nothing was changed. ` +
        `Pass it as YYYY-MM-DDTHH:MM:SSZ (UTC) or with an offset such as +02:00, e.g. ${exampleExpiration()}.`
    );
  }
  const now = Date.now();
  if (parsed.ms <= now) {
    fail(
      `expiration "${value}" is not a date-time in the future. Nothing was changed. ` +
        `Pass an ISO 8601 date-time in the future, e.g. ${exampleExpiration()}.`
    );
  }
  const latest = now + MAX_JIT_HOURS * HOUR_MS;
  if (parsed.ms > latest) {
    fail(
      `expiration "${value}" is more than ${MAX_JIT_HOURS} hours from now. Instant access lasts at most ` +
        `${MAX_JIT_HOURS} hours, so nothing was changed. Pass an expiration no later than ${isoSeconds(latest)}. ` +
        "If the user needs access for longer, offer a self-service rule (admin_create_self_service_rule) " +
        "or an access request rule (admin_create_access_request_rule) instead."
    );
  }
  return new Date(parsed.ms).toISOString();
}

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// ── Read-modify-write for rule updates ─────────────────────────────

/** Read the rule an update applies to. Any failure stops the update. */
async function readRule(read: () => Promise<unknown>, label: string, listTool: string): Promise<Json> {
  let cur: unknown;
  try {
    cur = await read();
  } catch (err) {
    fail(
      `Could not read ${label} before changing it, so nothing was changed (${errMessage(err)}). ` +
        `Check the rule ID with ${listTool} and try again.`
    );
  }
  // An empty 2xx body comes back as { success, status }; that is not a rule.
  if (!isRecord(cur) || (typeof cur.id !== "string" && typeof cur.accessLevel !== "string")) {
    fail(`Satori returned no readable ${label}, so nothing was changed. Check the rule ID with ${listTool} and try again.`);
  }
  return cur;
}

/**
 * Work out whether access expires after the update. A change from expiring
 * (or unknown) to permanent needs makePermanent: true; giving a duration or
 * expiration without the flag means the caller wants access to expire.
 */
function resolveShouldExpire(o: {
  label: string;
  current: unknown;
  currentText: string;
  requested: boolean | undefined;
  detailGiven: boolean;
  makePermanent: boolean | undefined;
  flagName: string;
  /** What to pass when the current setting can't be read. It must be advice
   * that works for this kind of rule. */
  unreadableAdvice: string;
}): boolean {
  if (o.makePermanent === true) {
    if (o.requested === true || o.detailGiven) {
      fail(
        `makePermanent: true can't be combined with ${o.flagName}: true or a new duration or expiration. ` +
          "Pass one or the other. Nothing was changed."
      );
    }
    return false;
  }
  const merged = o.requested ?? (o.detailGiven ? true : typeof o.current === "boolean" ? o.current : undefined);
  if (merged === undefined) {
    fail(
      `The current time limit of ${o.label} could not be read, so it can't be kept. Nothing was changed. ` +
        o.unreadableAdvice
    );
  }
  if (merged === false && o.current !== false) {
    const known = o.current === true;
    fail(
      (known
        ? `${capitalize(o.label)} currently ${o.currentText}. `
        : `The current time limit of ${o.label} could not be read. `) +
        "This update would make access permanent, so nothing was changed. " +
        "If the user has confirmed that access should never expire, call again with makePermanent: true" +
        (known ? `; otherwise leave ${o.flagName} out to keep the current expiry.` : ".")
    );
  }
  return merged;
}

interface DurationUpdate {
  timeLimitShouldExpire?: boolean;
  timeLimitUnitType?: UnitType;
  timeLimitUnits?: number;
  makePermanent?: boolean;
}

/** DurationTimeLimitInput {shouldExpire, unitType, units} (13623-13639). */
function mergeDurationTimeLimit(label: string, cur: Json, a: DurationUpdate): Json {
  const curTl = isRecord(cur.timeLimit) ? cur.timeLimit : {};
  const shouldExpire = resolveShouldExpire({
    label,
    current: curTl.shouldExpire,
    currentText: describeDuration(curTl),
    requested: a.timeLimitShouldExpire,
    detailGiven: a.timeLimitUnitType !== undefined || a.timeLimitUnits !== undefined,
    makePermanent: a.makePermanent,
    flagName: "timeLimitShouldExpire",
    // Works: true keeps a readable stored duration, and a missing one is
    // asked for next (timeLimitUnitType and timeLimitUnits).
    unreadableAdvice: "Pass timeLimitShouldExpire explicitly.",
  });
  const unitType = a.timeLimitUnitType ?? curTl.unitType;
  const units = a.timeLimitUnits ?? curTl.units;
  const out: Json = { shouldExpire };
  if (shouldExpire && (!isUnitType(unitType) || !isPositiveInt(units))) {
    fail(
      `Access under ${label} would expire, but no complete duration is set. Nothing was changed. ` +
        `Pass timeLimitUnitType (${UNIT_TYPES.join(", ")}) and timeLimitUnits (a whole number above 0).`
    );
  }
  if (isUnitType(unitType)) out.unitType = unitType;
  if (isPositiveInt(units)) out.units = units;
  return out;
}

interface ExpirationUpdate {
  shouldExpire?: boolean;
  /** Already checked and normalised by newInstantExpiration. */
  expiration?: string;
  makePermanent?: boolean;
}

function passExpirationHint(): string {
  return (
    `Pass expiration as an ISO 8601 date-time in the future, at most ${MAX_JIT_HOURS} hours from now, ` +
    `e.g. ${exampleExpiration()}.`
  );
}

/** ExpirationTimeLimitInput {shouldExpire, expiration} (13550-13557). */
function mergeExpirationTimeLimit(label: string, cur: Json, a: ExpirationUpdate): Json {
  const curTl = isRecord(cur.timeLimit) ? cur.timeLimit : {};
  const shouldExpire = resolveShouldExpire({
    label,
    current: curTl.shouldExpire,
    currentText: describeExpiration(curTl),
    requested: a.shouldExpire,
    detailGiven: a.expiration !== undefined,
    makePermanent: a.makePermanent,
    flagName: "shouldExpire",
    // Not "pass shouldExpire": true finds no expiration in force to keep, and
    // false needs makePermanent. Only these two can succeed.
    unreadableAdvice:
      `${passExpirationHint()} If the user has confirmed that access should never expire, ` +
      "pass makePermanent: true instead.",
  });
  if (!shouldExpire) return { shouldExpire };
  if (a.expiration !== undefined) return { shouldExpire, expiration: a.expiration };
  // Only an expiration in force can be kept. A permanent rule may still store
  // an old one that nobody chose for this access and that was never checked
  // against the MAX_JIT_HOURS cap, so turning expiry on needs a new one.
  if (curTl.shouldExpire !== true) {
    fail(
      `${capitalize(label)} currently ${describeExpiration(curTl)}, so it has no expiration to keep. ` +
        `Nothing was changed. ${passExpirationHint()}`
    );
  }
  const current = curTl.expiration;
  if (current === undefined || current === null || current === "") {
    fail(
      `Access under ${label} would expire, but no expiration time is set. Nothing was changed. ` + passExpirationHint()
    );
  }
  // The kept expiration goes back as the spec types it, a date-time string,
  // even when Satori returned it as epoch ms.
  const expiration = keptExpiration(current);
  if (expiration === undefined) {
    fail(
      `The current expiration of ${label} could not be read as a time, so it can't be kept. Nothing was changed. ` +
        passExpirationHint()
    );
  }
  return { shouldExpire, expiration };
}

interface UnusedUpdate {
  unusedShouldRevoke?: boolean;
  unusedDaysUntilRevocation?: number;
  disableUnusedRevocation?: boolean;
}

/** DataAccessUnusedTimeLimitInput {shouldRevoke, unusedDaysUntilRevocation} (13541-13549). */
function mergeUnusedTimeLimit(label: string, cur: Json, a: UnusedUpdate): Json {
  const curU = isRecord(cur.unusedTimeLimit) ? cur.unusedTimeLimit : {};
  const daysGiven = a.unusedDaysUntilRevocation !== undefined;
  let shouldRevoke: boolean;
  if (a.disableUnusedRevocation === true) {
    if (a.unusedShouldRevoke === true || daysGiven) {
      fail(
        "disableUnusedRevocation: true can't be combined with unusedShouldRevoke: true or unusedDaysUntilRevocation. " +
          "Pass one or the other. Nothing was changed."
      );
    }
    shouldRevoke = false;
  } else {
    const merged =
      a.unusedShouldRevoke ?? (daysGiven ? true : typeof curU.shouldRevoke === "boolean" ? curU.shouldRevoke : undefined);
    if (merged === undefined) {
      fail(
        `The current setting for revoking unused access under ${label} could not be read, so it can't be kept. ` +
          "Nothing was changed. Pass unusedShouldRevoke explicitly."
      );
    }
    if (merged === false && curU.shouldRevoke !== false) {
      const known = curU.shouldRevoke === true;
      fail(
        (known
          ? `${capitalize(label)} currently revokes access after ${shownNumber(curU.unusedDaysUntilRevocation)} days without use. `
          : `The current setting for revoking unused access under ${label} could not be read. `) +
          "This update would stop revoking unused access, so nothing was changed. " +
          "If the user has confirmed that unused access should be kept, call again with disableUnusedRevocation: true" +
          (known ? "; otherwise leave unusedShouldRevoke out to keep the current setting." : ".")
      );
    }
    shouldRevoke = merged;
  }
  const days = a.unusedDaysUntilRevocation ?? curU.unusedDaysUntilRevocation;
  if (shouldRevoke && !isUnusedDays(days)) {
    fail(
      `Unused access under ${label} would be revoked, but the number of days is not set. Nothing was changed. ` +
        `Pass unusedDaysUntilRevocation (a whole number from 1 to ${MAX_UNUSED_DAYS}).`
    );
  }
  const out: Json = { shouldRevoke };
  if (isUnusedDays(days)) out.unusedDaysUntilRevocation = days;
  return out;
}

function mergeAccessLevel(label: string, cur: Json, requested: AccessLevel | undefined): AccessLevel {
  const level = requested ?? cur.accessLevel;
  if (!isAccessLevel(level)) {
    fail(
      `The current access level of ${label} could not be read, so it can't be kept. Nothing was changed. ` +
        "Pass accessLevel (READ_ONLY, READ_WRITE or OWNER)."
    );
  }
  return level;
}

function mergePolicyIds(label: string, cur: Json, requested: string[] | undefined): string[] | undefined {
  if (requested !== undefined) return requested;
  const v = cur.securityPolicyIds;
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || !v.every((s) => typeof s === "string")) {
    fail(
      `The current security policies of ${label} could not be read, so they can't be kept. Nothing was changed. ` +
        "Pass securityPolicyIds explicitly (an empty list removes them all)."
    );
  }
  return v as string[];
}

/** What to ask the user before passing a rule flag that couldn't be read. */
const FLAG_QUESTIONS = {
  suspended: "whether the rule should be suspended",
  requireApproverNote: "whether approvers must leave a note",
} as const;

/**
 * suspended and requireApproverNote. The update is a full replacement, so a
 * flag left out of the PUT takes the server's default, which could reactivate
 * a suspended rule. A current value that is missing or not a boolean therefore
 * stops the update unless the caller passes the flag.
 */
function mergeFlag(
  label: string,
  cur: Json,
  name: keyof typeof FLAG_QUESTIONS,
  requested: boolean | undefined
): boolean {
  if (requested !== undefined) return requested;
  const v = cur[name];
  if (typeof v !== "boolean") {
    fail(
      `The current ${name} setting of ${label} could not be read, so it can't be kept. Nothing was changed. ` +
        `Ask the user ${FLAG_QUESTIONS[name]} and pass ${name} explicitly.`
    );
  }
  return v;
}

// approversArg, approverFields, approverIdentities and mergeApprovers are in
// ./shared.ts (the dataset tools use them too).

/** Build a PUT body from exactly the listed fields; undefined values are left out. */
function buildBody<F extends string>(fields: readonly F[], resolve: Record<F, () => unknown>): Json {
  const body: Json = {};
  for (const f of fields) {
    const v = resolve[f]();
    if (v !== undefined) body[f] = v;
  }
  return body;
}

/** The current values of the update fields, shaped like the PUT body. */
function snapshot(cur: Json, fields: readonly string[]): Json {
  const out: Json = {};
  for (const f of fields) {
    let v: unknown = cur[f];
    if (f === "timeLimit") {
      const tl = pick(v, ["shouldExpire", "unitType", "units", "expiration"]);
      // In the form the PUT sends, so a kept expiration doesn't show as changed.
      const kept = keptExpiration(tl?.expiration);
      if (tl && kept !== undefined) tl.expiration = kept;
      v = tl;
    } else if (f === "unusedTimeLimit") v = pick(v, ["shouldRevoke", "unusedDaysUntilRevocation"]);
    else if (f === "approvers" && Array.isArray(v)) v = v.map((x) => (isRecord(x) ? approverFields(x) : x));
    if (v !== undefined && v !== null) out[f] = v;
  }
  return out;
}

async function updateRule<F extends string>(o: {
  id: string;
  label: string;
  fields: readonly F[];
  read: () => Promise<unknown>;
  listTool: string;
  resolve: (cur: Json) => Record<NoInfer<F>, () => unknown>;
  write: (body: Json) => Promise<unknown>;
}): Promise<Json> {
  const cur = await readRule(o.read, o.label, o.listTool);
  const body = buildBody(o.fields, o.resolve(cur));
  const before = snapshot(cur, o.fields);
  const saved = await o.write(body);
  const changed = o.fields.filter((f) => stable(before[f]) !== stable(body[f]));
  return { ruleId: o.id, changed, before, after: body, saved };
}

// ── Create helpers ──────────────────────────────────────────────────

function createDurationTimeLimit(a: {
  timeLimitShouldExpire: boolean;
  timeLimitUnitType?: UnitType;
  timeLimitUnits?: number;
}): Json {
  if (a.timeLimitShouldExpire) {
    if (a.timeLimitUnitType === undefined || a.timeLimitUnits === undefined) {
      fail(
        "timeLimitShouldExpire is true, so say how long access lasts: pass timeLimitUnitType " +
          `(${UNIT_TYPES.join(", ")}) and timeLimitUnits (a whole number above 0). Nothing was created.`
      );
    }
    return { shouldExpire: true, unitType: a.timeLimitUnitType, units: a.timeLimitUnits };
  }
  if (a.timeLimitUnitType !== undefined || a.timeLimitUnits !== undefined) {
    fail(
      "timeLimitUnitType and timeLimitUnits only apply when timeLimitShouldExpire is true. " +
        "Pass timeLimitShouldExpire: true for access that expires, or leave the duration out. Nothing was created."
    );
  }
  return { shouldExpire: false };
}

function createUnusedTimeLimit(a: { unusedShouldRevoke?: boolean; unusedDaysUntilRevocation?: number }): Json {
  const revoke = a.unusedShouldRevoke ?? (a.unusedDaysUntilRevocation !== undefined);
  if (revoke) {
    if (a.unusedDaysUntilRevocation === undefined) {
      fail(
        `unusedShouldRevoke is true, so pass unusedDaysUntilRevocation (a whole number from 1 to ${MAX_UNUSED_DAYS}). ` +
          "Nothing was created."
      );
    }
    return { shouldRevoke: true, unusedDaysUntilRevocation: a.unusedDaysUntilRevocation };
  }
  if (a.unusedDaysUntilRevocation !== undefined) {
    fail(
      "unusedDaysUntilRevocation only applies when unusedShouldRevoke is true. " +
        "Pass unusedShouldRevoke: true, or leave the number of days out. Nothing was created."
    );
  }
  return { shouldRevoke: false };
}

/** DataAccessIdentityInput {identityType, identity} (12313-12333). */
function ruleIdentity(a: { identityType: string; identity?: string }): Json {
  if (a.identityType !== "EVERYONE" && a.identity === undefined) {
    fail(`Pass identity (the user email, group name or other identity) for identityType ${a.identityType}. Nothing was created.`);
  }
  return a.identity === undefined
    ? { identityType: a.identityType }
    : { identityType: a.identityType, identity: a.identity };
}

// ── JIT grant ───────────────────────────────────────────────────────

interface GrantArgs {
  datasetId: string;
  identityType: (typeof GRANT_IDENTITY_TYPES)[number];
  identityName: string;
  accessLevel: AccessLevel;
  expireInHours: number;
  securityPolicyIds?: string[];
  approverNote?: string;
}

/**
 * Why a newly created grant doesn't count as expiring as requested, or
 * undefined if it does. The confirmed expiration must lie in the future and no
 * later than the one requested (plus a little tolerance for rounding).
 */
function expiryProblem(rule: unknown, requestedMs: number): string | undefined {
  if (!isRecord(rule)) return "the rule could not be read back";
  const tl = rule.timeLimit;
  if (!isRecord(tl)) return "the rule has no time limit";
  if (tl.shouldExpire !== true) return "the rule is not set to expire";
  const at = expirationMs(tl.expiration);
  if (at === undefined) return "the rule has no readable expiration time";
  if (at <= Date.now()) return `the rule's expiration (${isoSeconds(at)}) is not in the future`;
  if (at > requestedMs + EXPIRY_TOLERANCE_MS) {
    return `the rule expires at ${isoSeconds(at)}, later than the ${isoSeconds(requestedMs)} requested`;
  }
  return undefined;
}

async function grantInstantAccess(client: SatoriClient, args: GrantArgs): Promise<Json> {
  const identity = { identityType: args.identityType, identity: args.identityName };
  const requestedMs = Date.now() + args.expireInHours * HOUR_MS;
  const body: InstantAccessRuleInput = {
    accessLevel: args.accessLevel,
    identity,
    timeLimit: { shouldExpire: true, expiration: new Date(requestedMs).toISOString() },
    unusedTimeLimit: { shouldRevoke: false },
  };
  if (args.securityPolicyIds !== undefined) body.securityPolicyIds = args.securityPolicyIds;
  if (args.approverNote !== undefined) body.approverNote = args.approverNote;

  const created = await client.createInstantAccessRule(args.datasetId, body);
  const newId = isRecord(created) && typeof created.id === "string" && created.id !== "" ? created.id : undefined;
  if (!newId) {
    fail(
      "Satori accepted the grant but returned no rule ID, so its expiry could not be checked. " +
        `Find the grant for ${args.identityName} with admin_list_instant_access_rules(parentId: "${args.datasetId}") ` +
        "and revoke it with admin_revoke_instant_access if it has no expiration."
    );
  }

  // Satori must confirm that the new rule expires; otherwise it is removed.
  // The grant exists now, so the check and the removal run outside the tool
  // call's cancellation (each request keeps its own timeout): a cancelled call
  // must not leave a grant that may never expire.
  const detached = <T>(fn: () => Promise<T>) => requestContext.run({}, fn);
  const ruleId: string = newId;
  // The new rule's ID comes from Satori's answer, so the errors below quote it (quoteServerValue), at the length
  // an ID may have, so that it can still be passed back.
  const shownId = quoteServerValue(ruleId, 256);
  let rule: unknown;
  let problem: string | undefined;
  try {
    rule = await detached(() => client.getInstantAccessRule(ruleId));
    problem = expiryProblem(rule, requestedMs);
  } catch (err) {
    problem = `the rule could not be read back (${errMessage(err)})`;
  }
  if (problem) {
    try {
      await detached(() => client.deleteInstantAccessRule(ruleId));
    } catch (err) {
      const message =
        `Instant access rule ${shownId} was created, but Satori did not confirm that it expires (${problem}), ` +
        `and removing it failed (${errMessage(err)}). The access may not expire. ` +
        `Revoke it now with admin_revoke_instant_access(id: ${shownId}), or delete rule ${shownId} in the Satori console.`;
      // A cancelled call's result never reaches the client, so say it here too.
      console.error(`[satori-mcp] ${message}`);
      fail(message);
    }
    fail(
      `Access was not granted: Satori did not confirm that the new rule expires (${problem}), ` +
        `so rule ${shownId} was removed again. Try again; if it keeps happening, check the dataset's ` +
        "instant access settings in the Satori console."
    );
  }

  const confirmed = rule as Json;
  const savedIdentity = isRecord(confirmed.identity)
    ? pick(confirmed.identity, ["identityType", "identity"])
    : undefined;
  return {
    ruleId,
    expiration: (confirmed.timeLimit as Json).expiration,
    accessLevel: isAccessLevel(confirmed.accessLevel) ? confirmed.accessLevel : args.accessLevel,
    identity: savedIdentity && Object.keys(savedIdentity).length ? savedIdentity : identity,
    revokeWith: "admin_revoke_instant_access",
  };
}

// ── Tools ───────────────────────────────────────────────────────────

export function registerAdminAccessTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Access Governance ───────────────────────────────────────────

  server.tool(
    "admin_list_access_rules",
    "List one dataset's data access rules of every type. A rule's type is INSTANT_ACCESS (instant access), " +
      "SELF_SERVICE (self-service), ACCESS_REQUEST (access request) or INSTANT_ACCESS_REQUEST, a fourth type " +
      "that the Satori API lists without describing. " +
      "Pass the dataset's ID (from admin_list_datasets) as datasetId; type narrows the list to some rule types. " +
      "Satori returns one page at a time: 5 rules unless pageSize is set, and page 0 (the default) is the first page. " +
      "count in the result is the total number of rules; while it is larger than the number returned so far, ask " +
      `for the next page (page + 1, with the other arguments unchanged). ${CUT_PAGE_HELP}`,
    {
      datasetId: idArg("Dataset ID, from admin_list_datasets or admin_get_dataset"),
      type: z
        .array(z.enum(RULE_TYPES))
        .min(1)
        .optional()
        .describe("Only rules of these types: INSTANT_ACCESS, SELF_SERVICE, ACCESS_REQUEST or INSTANT_ACCESS_REQUEST. Leave out for every type."),
      // page and pageSize are int32 in the spec (8321-8332).
      page: z.number().int().min(0).max(INT32_MAX).optional().describe("Page to return; 0 (the default) is the first page"),
      pageSize: z
        .number()
        .int()
        .min(1)
        .max(INT32_MAX)
        .optional()
        .describe("Rules per page; Satori returns 5 when this is left out"),
    },
    async (args) =>
      safeCall(() =>
        // GET /api/v1/data-access-rule (8308-8422) has no parentId; its
        // dataset filter is the datasetId array.
        client.listAccessRules({
          datasetId: [args.datasetId],
          type: args.type,
          page: args.page,
          pageSize: args.pageSize,
        })
      )
  );

  server.tool(
    "admin_get_access_rule_history",
    "View the history of access rule changes: who created, changed or deleted rules, and when; from and to " +
      "limit it to a time range, in epoch milliseconds (values that look like seconds, and a from later than " +
      "to, are refused). Satori returns one page at a time, 5 records unless pageSize is set, and count " +
      "in the result is the total. A result's nextPageToken, when there is one, gets the next page: pass it back " +
      "as nextPageToken with the same filters and pageSize. A page cut to fit this server's output limit has " +
      "no nextPageToken, even when more records follow; its note says how to read on. Leave nextPageToken out " +
      "on the first call (an empty one is sent, as the API asks). page (0 is the first) is the API's other way " +
      "to page: a page above 0 is sent without a token, and page is not sent when nextPageToken is given, so " +
      "don't pass both.",
    {
      ...timeParams,
      performedBy: z.array(z.string()).optional().describe("Filter by who made the change"),
      ...pageParams,
      nextPageToken: z
        .string()
        .min(1)
        .optional()
        .describe("The nextPageToken of the previous result, for the page after it. Leave out on the first call."),
    },
    async (args) =>
      safeCall(async () => {
        // A window in seconds, or one that ends before it starts, would come back empty and read as "no
        // changes"; it is refused before anything is sent.
        checkWindow(args.from, args.to);
        // GET /api/v1/data-access-rule/history (8423-8520); the client sends
        // nextPageToken="" when none is given.
        return client.getAccessRuleHistory({
          from: args.from,
          to: args.to,
          performedBy: args.performedBy,
          page: args.page,
          pageSize: args.pageSize,
          nextPageToken: args.nextPageToken,
        });
      })
  );

  server.tool(
    "admin_list_instant_access_rules",
    `List a dataset's instant access grants (rules). ${pagedList("rules")}`,
    { parentId: z.string().describe("Dataset ID"), ...pageParams },
    async (args) => safeCall(() => client.listInstantAccessRules(args))
  );

  server.tool(
    "admin_get_instant_access_rule",
    "Get details of a specific instant access rule.",
    { id: z.string().describe("Rule ID") },
    async (args) => safeCall(() => client.getInstantAccessRule(args.id))
  );

  // ── Approval Workflows ──────────────────────────────────────────

  server.tool(
    "admin_list_pending_approvals",
    "Get all data access requests waiting for your approval.",
    {},
    async () => safeCall(() => client.getApprovableRequests())
  );

  server.tool(
    "admin_list_all_requests",
    "List data access requests across the whole account: each with its id, the identity it is for, the " +
      "dataset, accessLevel, message, purpose and dates. admin_list_dataset_access_requests lists one dataset's. " +
      pagedList("requests"),
    { ...searchParam, ...pageParams },
    async (args) =>
      safeCall(() =>
        // GET /api/data-access-request/by-account-id (985-1083).
        client.getAllAccessRequests({ search: args.search, page: args.page, pageSize: args.pageSize })
      )
  );

  server.tool(
    "admin_get_access_request",
    "Get full details of a specific access request.",
    { id: z.string().describe("Request ID") },
    async (args) => safeCall(() => client.getAccessRequest(args.id))
  );

  // ── Approval Workflow Write Ops ─────────────────────────────────

  server.tool(
    "admin_approve_request",
    "Approve a pending data access request. This is a write operation — confirm with the user before executing.",
    {
      id: z.string().describe("Access request ID to approve"),
      note: z.string().optional().describe("Optional approval note for the requester (sent as approverNote)"),
    },
    async (args) => safeCall(() => client.approveAccessRequest(args.id, { approverNote: args.note }))
  );

  server.tool(
    "admin_reject_request",
    "Reject a pending data access request. This is a write operation — confirm with the user before executing.",
    {
      id: z.string().describe("Access request ID to reject"),
      note: z.string().optional().describe("Reason for rejection (shown to requester)"),
    },
    async (args) => safeCall(() => client.rejectAccessRequest(args.id, { note: args.note }))
  );

  // ── Access Request Rule Management ─────────────────────────────

  server.tool(
    "admin_list_access_request_rules",
    "List a dataset's access request rules — who can request access, at what level, and who approves. " +
      pagedList("rules"),
    { parentId: z.string().describe("Dataset ID"), ...pageParams },
    async (args) => safeCall(() => client.listAccessRequestRules(args))
  );

  server.tool(
    "admin_create_access_request_rule",
    "Create an access request rule for a dataset: who can request access, at what level, for how long, and who approves. " +
      "timeLimitShouldExpire is required: true with timeLimitUnitType and timeLimitUnits for access that expires, " +
      "false for access that never expires (confirm that with the user first). " +
      "This is a write operation — confirm before executing.",
    {
      datasetId: idArg("Dataset ID this rule applies to"),
      accessLevel: accessLevelArg.describe("Access level granted upon approval"),
      ...ruleIdentityArgs,
      ...durationCreateArgs,
      securityPolicyIds: policyIdsArg.optional().describe("Security policies to apply to this access"),
      approvers: approversArg.optional(),
      requireApproverNote: z.boolean().optional().describe("Require approvers to leave a note"),
      suspended: z.boolean().optional().describe("Create the rule suspended"),
    },
    async (args) =>
      safeCall(() => {
        // DataAccessRequestRuleInput (13591-13622); parentId goes in the query.
        const body: Json = {
          accessLevel: args.accessLevel,
          identity: ruleIdentity(args),
          timeLimit: createDurationTimeLimit(args),
          unusedTimeLimit: createUnusedTimeLimit(args),
        };
        if (args.securityPolicyIds !== undefined) body.securityPolicyIds = args.securityPolicyIds;
        if (args.approvers !== undefined) body.approvers = approverIdentities(args.approvers);
        if (args.requireApproverNote !== undefined) body.requireApproverNote = args.requireApproverNote;
        if (args.suspended !== undefined) body.suspended = args.suspended;
        return client.createAccessRequestRule(args.datasetId, body);
      })
  );

  server.tool(
    "admin_update_access_request_rule",
    "Change an access request rule. The rule is read first and every setting you leave out is kept. " +
      "Making expiring access permanent needs makePermanent: true, and stopping revocation of unused access needs " +
      "disableUnusedRevocation: true; ask the user before using either. Returns the settings before and after. " +
      "This is a write operation — confirm before executing.",
    {
      id: idArg("Access request rule ID"),
      accessLevel: accessLevelArg.optional().describe("New access level. Leave out to keep the current one."),
      ...durationUpdateArgs,
      ...unusedUpdateArgs,
      securityPolicyIds: policyIdsArg
        .optional()
        .describe("Replaces the rule's security policies. Leave out to keep them."),
      approvers: approversArg.optional(),
      requireApproverNote: z.boolean().optional().describe("Leave out to keep the current setting."),
      suspended: z.boolean().optional().describe("Leave out to keep the current setting."),
    },
    async (args) =>
      safeCall(() => {
        const label = `access request rule ${args.id}`;
        return updateRule({
          id: args.id,
          label,
          fields: ACCESS_REQUEST_UPDATE_FIELDS,
          read: () => client.getAccessRequestRule(args.id),
          listTool: "admin_list_access_request_rules",
          resolve: (cur) => ({
            accessLevel: () => mergeAccessLevel(label, cur, args.accessLevel),
            timeLimit: () => mergeDurationTimeLimit(label, cur, args),
            unusedTimeLimit: () => mergeUnusedTimeLimit(label, cur, args),
            securityPolicyIds: () => mergePolicyIds(label, cur, args.securityPolicyIds),
            suspended: () => mergeFlag(label, cur, "suspended", args.suspended),
            requireApproverNote: () => mergeFlag(label, cur, "requireApproverNote", args.requireApproverNote),
            approvers: () => mergeApprovers(label, cur, args.approvers),
          }),
          write: (body) => client.updateAccessRequestRule(args.id, body),
        });
      })
  );

  server.tool(
    "admin_delete_access_request_rule",
    "Delete an access request rule. Users will no longer be able to submit requests under this rule. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("Access request rule ID to delete") },
    async (args) => safeCall(() => client.deleteAccessRequestRule(args.id))
  );

  // ── Self-Service Rule Management ────────────────────────────────

  server.tool(
    "admin_create_self_service_rule",
    "Create a self-service access rule. Matching users get access automatically — no approval required. " +
      "timeLimitShouldExpire is required: true with timeLimitUnitType and timeLimitUnits for access that expires, " +
      "false for access that never expires (confirm that with the user first). " +
      "This is a write operation — confirm before executing.",
    {
      datasetId: idArg("Dataset ID this rule applies to"),
      accessLevel: accessLevelArg.describe("Access level granted"),
      ...ruleIdentityArgs,
      ...durationCreateArgs,
      securityPolicyIds: policyIdsArg.optional().describe("Security policies to apply to this access"),
      suspended: z.boolean().optional().describe("Create the rule suspended"),
    },
    async (args) =>
      safeCall(() => {
        // DataAccessSelfServiceRuleInput (13701-13726); parentId goes in the query.
        const body: Json = {
          accessLevel: args.accessLevel,
          identity: ruleIdentity(args),
          timeLimit: createDurationTimeLimit(args),
          unusedTimeLimit: createUnusedTimeLimit(args),
        };
        if (args.securityPolicyIds !== undefined) body.securityPolicyIds = args.securityPolicyIds;
        if (args.suspended !== undefined) body.suspended = args.suspended;
        return client.createSelfServiceRule(args.datasetId, body);
      })
  );

  server.tool(
    "admin_update_self_service_rule",
    "Change a self-service access rule. The rule is read first and every setting you leave out is kept. " +
      "Making expiring access permanent needs makePermanent: true, and stopping revocation of unused access needs " +
      "disableUnusedRevocation: true; ask the user before using either. Returns the settings before and after. " +
      "This is a write operation — confirm before executing.",
    {
      id: idArg("Self-service rule ID"),
      accessLevel: accessLevelArg.optional().describe("New access level. Leave out to keep the current one."),
      ...durationUpdateArgs,
      ...unusedUpdateArgs,
      securityPolicyIds: policyIdsArg
        .optional()
        .describe("Replaces the rule's security policies. Leave out to keep them."),
      suspended: z.boolean().optional().describe("Leave out to keep the current setting."),
    },
    async (args) =>
      safeCall(() => {
        const label = `self-service rule ${args.id}`;
        return updateRule({
          id: args.id,
          label,
          fields: SELF_SERVICE_UPDATE_FIELDS,
          read: () => client.getSelfServiceRule(args.id),
          listTool: "admin_list_access_rules",
          resolve: (cur) => ({
            accessLevel: () => mergeAccessLevel(label, cur, args.accessLevel),
            timeLimit: () => mergeDurationTimeLimit(label, cur, args),
            unusedTimeLimit: () => mergeUnusedTimeLimit(label, cur, args),
            securityPolicyIds: () => mergePolicyIds(label, cur, args.securityPolicyIds),
            suspended: () => mergeFlag(label, cur, "suspended", args.suspended),
          }),
          write: (body) => client.updateSelfServiceRule(args.id, body),
        });
      })
  );

  server.tool(
    "admin_delete_self_service_rule",
    "Delete a self-service access rule. This is a write operation — confirm before executing.",
    { id: z.string().describe("Self-service rule ID to delete") },
    async (args) => safeCall(() => client.deleteSelfServiceRule(args.id))
  );

  // ── JIT Access Grant / Revoke ───────────────────────────────────

  server.tool(
    "admin_grant_instant_access",
    `Grant just-in-time (JIT) access to a dataset for one user, group or other named identity, ending after expireInHours (1-${MAX_JIT_HOURS}, default 8). ` +
      "After the grant is created, Satori must confirm an expiry no later than requested; if it doesn't, the grant is removed again. " +
      "Returns the rule ID and expiration; to end access early, call admin_revoke_instant_access with the rule ID. " +
      "This is a write operation — confirm before executing.",
    {
      datasetId: idArg("Dataset ID to grant access to"),
      identityType: z
        .enum(GRANT_IDENTITY_TYPES)
        .describe("USER for a person (email), GROUP for a Satori group, IDP_GROUP for an identity-provider group, or a database/platform identity type"),
      identityName: z.string().min(1).max(320).describe("User email, group name or other identity, exactly as it appears in Satori"),
      accessLevel: accessLevelArg.default("READ_ONLY").describe("READ_ONLY (default), READ_WRITE or OWNER"),
      expireInHours: z
        .number()
        .int()
        .min(1)
        .max(MAX_JIT_HOURS)
        .default(8)
        .describe(`Hours until access ends: a whole number from 1 to ${MAX_JIT_HOURS} (default 8)`),
      securityPolicyIds: policyIdsArg.optional().describe("Security policies to apply to this access"),
      approverNote: z.string().max(2000).optional().describe("Note recorded with the grant"),
    },
    async (args) => safeCall(() => grantInstantAccess(client, args))
  );

  server.tool(
    "admin_revoke_instant_access",
    "Revoke a JIT instant access rule by ID. Use this to close a session after querying is done. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("Instant access rule ID to revoke") },
    async (args) => safeCall(() => client.deleteInstantAccessRule(args.id))
  );

  server.tool(
    "admin_update_instant_access",
    "Change an instant access rule (access level, expiration, unused-access revocation or security policies) " +
      "without revoking and re-granting. The rule is read first and every setting you leave out is kept. " +
      `A new expiration must be in the future and at most ${MAX_JIT_HOURS} hours from now, ` +
      "and is needed to make permanent access expire. " +
      "Making the access permanent needs makePermanent: true, and stopping revocation of unused access needs " +
      "disableUnusedRevocation: true; ask the user before using either. Returns the settings before and after. " +
      "This is a write operation — confirm before executing.",
    {
      id: idArg("Instant access rule ID to update"),
      accessLevel: accessLevelArg.optional().describe("New access level. Leave out to keep the current one."),
      shouldExpire: z
        .boolean()
        .optional()
        .describe(
          "Whether access expires. Leave out to keep the current setting. Making permanent access expire needs expiration too."
        ),
      expiration: z
        .string()
        .min(1)
        .max(64)
        .optional()
        .describe(
          `New expiration: an ISO 8601 date-time with a time zone (YYYY-MM-DDTHH:MM:SSZ), in the future and at most ${MAX_JIT_HOURS} hours from now. Leave out to keep the current one.`
        ),
      makePermanent: z
        .boolean()
        .optional()
        .describe("Pass true, only after the user confirms it, to make this access permanent."),
      ...unusedUpdateArgs,
      securityPolicyIds: policyIdsArg
        .optional()
        .describe("Replaces the rule's security policies. Leave out to keep them."),
      suspended: z.boolean().optional().describe("Leave out to keep the current setting."),
    },
    async (args) =>
      safeCall(() => {
        // Checked before the rule is read; the normalised value is what is sent.
        const expiration = args.expiration === undefined ? undefined : newInstantExpiration(args.expiration);
        const label = `instant access rule ${args.id}`;
        return updateRule({
          id: args.id,
          label,
          fields: INSTANT_ACCESS_UPDATE_FIELDS,
          read: () => client.getInstantAccessRule(args.id),
          listTool: "admin_list_instant_access_rules",
          resolve: (cur) => ({
            accessLevel: () => mergeAccessLevel(label, cur, args.accessLevel),
            timeLimit: () => mergeExpirationTimeLimit(label, cur, { ...args, expiration }),
            unusedTimeLimit: () => mergeUnusedTimeLimit(label, cur, args),
            securityPolicyIds: () => mergePolicyIds(label, cur, args.securityPolicyIds),
            suspended: () => mergeFlag(label, cur, "suspended", args.suspended),
          }),
          write: (body) => client.updateInstantAccessRule(args.id, body),
        });
      })
  );

  // ── Access Requests by Dataset ──────────────────────────────────

  server.tool(
    "admin_list_dataset_access_requests",
    "List the data access requests of one dataset (datasetId from admin_list_datasets). Satori files a " +
      "dataset's requests under its data policy, so the dataset is read first for its data policy ID; a dataset " +
      "without one is refused. Unlike admin_list_all_requests (the whole account), this covers one dataset. " +
      pagedList("requests"),
    {
      datasetId: idArg("Dataset ID, from admin_list_datasets or admin_get_dataset"),
      ...pageParams,
      ...searchParam,
    },
    async (args) =>
      safeCall(async () => {
        // GET /api/data-access-request (928-984) needs the data policy ID as
        // parentId, not the dataset ID (DataSetOutput.dataPolicyId).
        let dataPolicyId: string | null;
        try {
          dataPolicyId = await client.getDatasetDataPolicyId(args.datasetId);
        } catch (err) {
          fail(
            `Could not read dataset ${args.datasetId} for the data policy ID its access requests are listed ` +
              "under, so nothing was listed. Check the dataset ID with admin_list_datasets. " +
              `(${String((err as Error)?.message ?? err)})`
          );
        }
        if (!dataPolicyId) {
          fail(
            `Satori's record of dataset ${args.datasetId} has no data policy ID, which is what its access ` +
              "requests are listed under, so they can't be listed. Check the dataset ID with admin_list_datasets."
          );
        }
        return client.listDatasetAccessRequests({
          parentId: dataPolicyId,
          page: args.page,
          pageSize: args.pageSize,
          search: args.search,
        });
      })
  );
}
