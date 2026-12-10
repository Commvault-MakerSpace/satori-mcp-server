/**
 * Contract test: every tool's HTTP requests are checked against the Satori
 * API spec, so a change that sends a path, method, query parameter, value or
 * body field the spec doesn't have fails.
 *
 * The spec isn't distributed with this repository. The test reads the file
 * SATORI_API_SPEC names or, when that isn't set, docs/satori_api_052026.yaml
 * (git-ignored), whose SHA-256 must be SPEC_SHA256, the version the tables
 * below were built against. Without the file, the tests that read it are
 * skipped, and so is the first test, which reports why. With
 * SATORI_REQUIRE_API_SPEC=1, as in CI when the spec secret is set, a missing
 * file fails that first test instead. A file of another version fails it
 * whether or not the spec is required. Whenever the spec isn't read, the
 * tests that read it stay skipped.
 *
 * Each tool is registered through the policy registrar with admin writes on
 * and called with arguments built from its own input schema
 * (tests/support/tool-harness.ts), once per run:
 * - "required": the required arguments only;
 * - "all": every argument;
 * - one run per alternative, each changing one thing in the full arguments:
 *   true for a flag, null for a nullable field, each other value of an enum,
 *   all values of an array of an enum, each other option of a union, at any
 *   depth (inside arrays and objects too: "members[].type DB_ROLE",
 *   "approvers[].type MANAGER", "networkPolicy.allowedRules[].note null").
 *   Inside an object the change comes with the object's required fields
 *   only ({ "type": "MANAGER" }), and, where the schema also takes every
 *   field, again with every field, as a twin named "... (all fields)". An
 *   alternative whose arguments are those of an earlier run, once the fields
 *   IGNORED_BESIDE says the tool ignores are left out, isn't checked on its
 *   own: it runs once, apart from the other runs, and must send exactly what
 *   that run sends;
 * - the runs ARG_OVERRIDES adds for what the schema can't yield;
 * - "lowest numbers", "highest numbers" and "fractional numbers": the full
 *   arguments with every number at the lowest or highest value its schema
 *   accepts (MIN/MAX_SAFE_INTEGER where it sets no bound), or a fraction
 *   where it takes one. These may be refused; what reaches a request must
 *   still fit the spec, so a number argument looser than the spec fails.
 * fetch is stubbed: each request is recorded and answered with a body built
 * from the operation's response schema (changed where RESPONSE_OVERRIDES
 * says; a request the spec has no operation for gets an empty 200), so
 * read-modify-write tools get as far as their write. Every request must
 * match its operation; tests/support/openapi.ts lists the checks, which
 * reach into nested body fields. The spec marks no field nullable, so a null
 * a tool passes on into a typed body field fails. Every run but the number
 * runs must also send a request, finish without an error, and, if the tool
 * changes something, send a request other than GET. In each of those runs,
 * every enum value the arguments pass, at any depth, must be in one of that
 * run's own requests, unless UNSENT_VALUES says the tool never sends it or
 * it is in a field IGNORED_BESIDE names; and every value the arguments take
 * must be passed by some run. So a value that no run passes any more fails,
 * and so does a value one argument stops sending, even where other runs
 * still send that value from another argument or read back from an answer.
 *
 * When a tool fails here: fix its request; or, if it needs other arguments
 * or answers to get that far, give it an ARG_OVERRIDES or RESPONSE_OVERRIDES
 * entry (or, for a string with a pattern, a STRING_VALUES entry) with the
 * reason. An override, or an argument it sets, that changes nothing the tool
 * sends or returns fails as stale, and so does an IGNORED_BESIDE field the
 * tool doesn't ignore. KNOWN_DEVIATIONS lists what departs from the spec
 * today, per tool and per run, to be fixed: a message is allowed only in the
 * run it is listed under, so the same departure showing up in another run
 * fails. Take an entry out when its request is fixed (an entry that no
 * longer happens fails too). Each failure names the table entry to edit.
 *
 * What this doesn't probe: a value is checked against the spec, not against
 * what the caller asked for, so a tool that sends a valid value other than
 * the argument it was given (the current one read back, a default) passes.
 * Likewise an enum value counts as reached wherever in its run's requests it
 * is: where another argument of the same run passes the same value, or the
 * tool sends it back from an answer in that run, dropping it is caught only
 * in the runs where neither happens (an enum's first value, which nearly
 * every run passes, in the runs that change the other argument).
 * Strings are "fake-<name>" and numbers 1 (or the schema's minimum) outside
 * the number runs; a string argument the spec gives a format (date-time,
 * email) is caught that way. The number runs change only the full
 * arguments, not the numbers inside an alternative. Spec-built answers give
 * one item per array; a discriminated union answers as the subtype its
 * first value names, any other union as its richest option. So a read-back
 * path is reached for other kinds only where RESPONSE_OVERRIDES says (the
 * members of admin_update_group, one of each type). A known departure is
 * matched by its message, which names the path template, not the path sent
 * (GET /api/users/{id}/profile covers /api/users/me/profile and any other
 * id). The tools run with a token whose claims name the caller; the lookup
 * that works out who the caller is from other tokens runs separately, in
 * "working out who the caller is".
 *
 * Nothing connects anywhere: fetch is stubbed and sockets are refused
 * while a tool runs (and in the two tests that send requests themselves).
 * The stubs are put in place around each run and taken out after it
 * (installStubs, restoreStubs) rather than for the whole file, so the test
 * files can share one process (node --test
 * --experimental-test-isolation=none) without these stubs reaching another
 * file's local servers or fetch stubs. The
 * cost: a request or connection made outside a run is not caught here. A
 * request goes to the real fetch, and BASE_URL is a .invalid host, which
 * resolves nowhere; a socket opens as it would anywhere else, and no test
 * here opens one outside a run.
 * Besides one test per tool, tests on made-up input cover the checks above
 * on a tool's runs (coverage, reach and which runs it covers, repeats,
 * read-back, staleness, known departures), the fetch stub's record of each
 * request, the argument generator, the spec checker, and where the spec is
 * read from and its pin (also by running this file's first test on its own
 * in a child process). The checks the tables test makes on the tables
 * themselves (names, reasons, alternatives), and whether the per-tool test
 * calls each check, have no such test. Those that need the real spec are
 * skipped without it; the others run.
 *
 * Run: node --import tsx --test tests/*.test.ts
 * (with SATORI_API_SPEC=<path> for a copy of the spec outside docs/; a
 * relative path is taken from the shell's directory, under npm test too)
 */

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { rm } from "node:fs/promises";
import net from "node:net";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

import { DATA_STORE_TYPES, IDP_GROUP_PROVIDERS, SatoriClient } from "../src/satori-client.js";
import { DEFAULT_POLICY_OPTIONS, TOOL_POLICIES, createPolicyRegistrar } from "../src/tool-policy.js";
import {
  ApiSpec,
  DEFAULT_SPEC_FILE,
  loadSpec,
  type Match,
  type SampleValues,
  type Schema,
  type SentRequest,
} from "./support/openapi.js";
import {
  ALL_FIELDS,
  alternatives,
  enumValues,
  passedValues,
  rawArgs,
  registerEveryModule,
  type NumberFill,
  type Shape,
} from "./support/tool-harness.js";

/**
 * The SHA-256 of the spec the tables below were built against, over the
 * file's bytes. To move to another version, set this to its SHA-256 and
 * update the tables in the same change, until npm test passes.
 */
const SPEC_SHA256 = "63c12ce8cace825e647dd581977fa145d96c011912789a1df8d33d6c94c0b766";
const SPEC = loadSpec(SPEC_SHA256);
/**
 * The test that names the spec read (passed), reports a missing spec
 * (skipped) or one that can't be used (failed), and checks NEEDS_SPEC.
 */
const SPEC_TEST = "the API spec is here, and is the version the tables were built against";
/** The options of a test that reads the spec: skipped unless it loaded. */
const NEEDS_SPEC = {
  skip: SPEC.spec ? false : `needs Satori's API spec, which ${SPEC.skip ? "isn't here" : "can't be used"}: see "${SPEC_TEST}"`,
};
// Read only in tests that NEEDS_SPEC skips when it didn't load.
const spec = SPEC.spec as ApiSpec;

const BASE_URL = "https://satori.example.invalid";
const ACCOUNT_ID = randomUUID();
const CALLER_ID = randomUUID();
const CALLER_EMAIL = "someone@example.com";
/** The id every record in a response has, unless it is the one asked for by path. */
const RECORD_ID = randomUUID();

type Body = Record<string, unknown>;
const isBody = (v: unknown): v is Body => typeof v === "object" && v !== null && !Array.isArray(v);

/** A JWT with these claims (not signed: the client only reads them). */
function tokenWith(claims: Body): string {
  const part = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${part({ alg: "none" })}.${part(claims)}.${randomUUID()}`;
}

// ── Tables ──────────────────────────────────────────────────────────

/** A future time as ISO 8601, for arguments the schema can only type as a string. */
const IN_AN_HOUR = new Date(Date.now() + 3_600_000).toISOString();

// Arguments that conflict with makePermanent and disableUnusedRevocation, taken out for those alternatives.
const NOT_EXPIRING: Body = { timeLimitUnitType: undefined, timeLimitUnits: undefined };
const NOT_REVOKING: Body = { unusedDaysUntilRevocation: undefined };
const CONFLICTING_FLAGS =
  "makePermanent is refused alongside a new duration or expiration, and disableUnusedRevocation alongside " +
  "unusedDaysUntilRevocation, which the full arguments set, so those alternatives leave them out (the full " +
  "arguments set unusedShouldRevoke, and timeLimitShouldExpire or shouldExpire, whichever the tool takes, to " +
  "false, which both flags accept)";
const DAC_TOKEN_EXPIRATION =
  "expirationTime must be an ISO 8601 date-time with a time zone, which the schema can only type as a string, " +
  "and the tool refuses anything else before sending";
const RULE_IDENTITY =
  "every identityType but EVERYONE needs an identity, which the schema leaves optional because EVERYONE has " +
  "none, so every run passes one except the EVERYONE run, which leaves it out; a duration is refused unless " +
  "timeLimitShouldExpire is true, and unusedDaysUntilRevocation unless unusedShouldRevoke is";
const NOTHING_TO_CHANGE = (given: string) =>
  `the tool refuses a call that changes nothing, and everything it can change is optional, so the ` +
  `required-only run passes ${given} alone and the tool reads the rest back from Satori`;

/**
 * One dataset location per subtype of the deprecated AbstractLocationDto,
 * each field the tool takes for that subtype filled, and no locationPath, so
 * the location is what is sent; and a database alone, its other fields null
 * as admin_get_dataset may show them, which the tool sends without them.
 */
const SEMI_PATH = { value: "$.address.city", type: "JSON" };
const LEGACY_LOCATIONS: Body[] = [
  { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders", column: "id", semiPath: SEMI_PATH },
  { type: "MYSQL_LOCATION", db: "sales", table: "orders", column: "id", semiPath: SEMI_PATH },
  { type: "ATHENA_LOCATION", catalog: "catalog", db: "sales", table: "orders", column: "id", semiPath: SEMI_PATH },
  { type: "MONGO_LOCATION", db: "sales", collection: "orders" },
  { type: "S3_LOCATION", bucket: "sales", objectKey: "orders/2026" },
  { type: "DATABRICKS_LOCATION", catalog: "main", schema: "sales", table: "orders", column: "id", semiPath: SEMI_PATH },
  { type: "DATABRICKS_EXTERNAL_LOCATION", name: "sales", url: "s3://sales/orders" },
  { type: "GRAPHQL_LOCATION", endpoint: "/graphql", rootType: "Query", field: "orders", semiPath: SEMI_PATH },
  { type: "SNOWFLAKE_WAREHOUSE_LOCATION", name: "warehouse" },
  { type: "ASSET_LOCATION", assetType: "TABLE", name: "orders", locationParts: ["sales", "orders"], parentTypes: ["DATABASE"] },
  { type: "RELATIONAL_LOCATION", db: "sales", schema: null, table: null, column: null, semiPath: null },
].map((location) => ({ dataStoreId: RECORD_ID, location }));
const LEGACY_LOCATION_RUNS =
  "the generated locations always carry a locationPath, beside which the tool ignores the deprecated " +
  "location (IGNORED_BESIDE), and the deprecated location's fields are checked in a refinement the " +
  "generator can't see, so these runs pass one location of each deprecated subtype, without a locationPath: " +
  "one run per list, so that each list's values must reach a request on their own";
const CLASSIFIER_LEGACY_LOCATION_RUNS =
  "the generated scope locations always carry a locationPath, beside which the tool ignores the deprecated " +
  "location (IGNORED_BESIDE), and the deprecated location's fields are checked in a refinement the generator " +
  "can't see, so this run passes one location of each deprecated subtype in scope.includeLocations, without a " +
  "locationPath";
const LEGACY_RUNS = {
  "deprecated includeLocations": { includeLocations: LEGACY_LOCATIONS },
  "deprecated excludeLocations": { excludeLocations: LEGACY_LOCATIONS },
};

/**
 * Values for string arguments whose schema takes a pattern that
 * "fake-<name>" doesn't fit, by field name at any depth, and why. An entry
 * that changes no tool's arguments fails as stale.
 */
const STRING_VALUES: Record<string, { value: string; reason: string }> = {
  startTime: {
    value: "02:00",
    reason: "a maintenance window's startTime is HH:MM (admin_update_dac_upgrade_config, upgradeConfig type AUTO)",
  },
};
const strings = Object.fromEntries(Object.entries(STRING_VALUES).map(([k, v]) => [k, v.value]));

/**
 * Tools that send no request to Satori, and why. Any other tool that sends
 * none fails, so a tool that silently stops calling Satori is caught.
 */
const NO_REQUESTS: Record<string, string> = {
  user_auth_status:
    "answers from the server's own sign-in state; with this test's token, whose claims name the caller, it needs " +
    "no lookup (the lookup's requests are checked in \"working out who the caller is\")",
  user_login: "signs in through the OAuth host (app.satoricyber.com), which this test never uses, so it stops first",
};

/**
 * Tools that change something but send Satori only GET requests, and why.
 * Every other tool the policy table doesn't call a read must send something
 * else on every run, so a write that stops at the read before it is caught.
 */
const WRITES_WITH_GET_ONLY: Record<string, string> = {
  admin_generate_datastore_ingress_port: "Satori generates the port on a GET (.../generate-custom-ingress-port)",
  user_execute_query:
    "it reads Satori, then hands the SQL off to the vendor's MCP server: the spec-built data store is SNOWFLAKE " +
    "(the first value of its type enum), which is handed off. Any other type would open a database connection, " +
    "which this test refuses, so that run would fail",
};

/**
 * Arguments a tool needs to reach its requests beyond what its schema
 * yields, and why: `args` go over every set of arguments, `required` over
 * the required-only ones, `all` over the full ones (and so over every run
 * built from them), and `alternatives` over the one generated alternative or
 * number run each key names ("makePermanent true", "lowest numbers"), last,
 * so it may change the alternative's own argument too; undefined takes an
 * argument out. `runs` adds runs of its own, named by key, each the full
 * arguments with these changes, for what the schema can't yield. A part, or
 * an argument it sets, that changes nothing the tool sends or returns where
 * it applies fails as stale, and so does a run that sends what the full
 * arguments send.
 */
const ARG_OVERRIDES: Record<
  string,
  {
    args?: Body;
    required?: Body;
    all?: Body;
    alternatives?: Record<string, Body>;
    runs?: Record<string, Body>;
    reason: string;
  }
> = {
  admin_create_access_request_rule: {
    args: { identity: CALLER_EMAIL },
    all: { timeLimitShouldExpire: true, unusedShouldRevoke: true },
    alternatives: { "identityType EVERYONE": { identity: undefined } },
    reason: RULE_IDENTITY,
  },
  admin_create_dac_access_token: {
    all: { expirationTime: IN_AN_HOUR },
    reason: DAC_TOKEN_EXPIRATION,
  },
  admin_create_custom_classifier: {
    runs: { "deprecated scope.includeLocations": { scope: { includeLocations: LEGACY_LOCATIONS } } },
    reason: CLASSIFIER_LEGACY_LOCATION_RUNS,
  },
  admin_create_dataset: {
    runs: LEGACY_RUNS,
    reason: LEGACY_LOCATION_RUNS,
  },
  admin_create_network_policy: {
    required: { name: "fake-name" },
    reason:
      "every argument is optional, but the tool refuses a policy with no name and no rules, so the required-only " +
      "run passes a name alone",
  },
  admin_create_self_service_rule: {
    args: { identity: CALLER_EMAIL },
    all: { timeLimitShouldExpire: true, unusedShouldRevoke: true },
    alternatives: { "identityType EVERYONE": { identity: undefined } },
    reason: RULE_IDENTITY,
  },
  admin_update_access_request_rule: {
    alternatives: {
      "makePermanent true": NOT_EXPIRING,
      "disableUnusedRevocation true": NOT_REVOKING,
    },
    reason: CONFLICTING_FLAGS,
  },
  admin_update_account_settings: {
    required: { name: "fake-name" },
    reason: NOTHING_TO_CHANGE("name"),
  },
  admin_update_azure_saml_idp: {
    required: {
      allowClearing: ["providerPublicCert", "providerIdentifier", "providerLoginUrl", "consumerEntityId", "consumerServiceUrl"],
    },
    reason:
      "the spec's identity provider record has none of the SAML settings, so an update that leaves them out is " +
      "refused unless the caller accepts clearing them; with allowClearing, the required-only run reads the " +
      "record and sends the update without them",
  },
  admin_update_custom_category: {
    required: { allowClearingColor: true },
    reason:
      "the spec's taxonomy node has no color to keep, so an update that passes none is refused unless the " +
      "caller accepts clearing it; with the flag, the required-only call sends back what it read",
  },
  admin_update_custom_classifier: {
    required: { allowClearingScope: true, allowClearingConfig: true },
    runs: { "deprecated scope.includeLocations": { scope: { includeLocations: LEGACY_LOCATIONS } } },
    reason:
      "the spec's taxonomy node has no scope or config to keep, so an update that passes neither is refused " +
      "unless the caller accepts clearing them; with the flags, the required-only call sends back what it read. " +
      CLASSIFIER_LEGACY_LOCATION_RUNS,
  },
  admin_update_dac_access_token: {
    required: { name: "fake-name" },
    all: { expirationTime: IN_AN_HOUR },
    reason: `${NOTHING_TO_CHANGE("name")}. ${DAC_TOKEN_EXPIRATION}`,
  },
  admin_update_data_portal_settings: {
    required: { enablePersonalAccessToken: true },
    all: { defaultPurpose: "fake-purpose" },
    reason:
      `${NOTHING_TO_CHANGE("enablePersonalAccessToken")}. The tool refuses a defaultPurpose that isn't the text ` +
      `of one of the purposes it sends, and the generated one ("fake-defaultPurpose") isn't the generated ` +
      `purpose ("fake-purpose"), so the runs with all arguments pass that purpose's text as the default`,
  },
  admin_update_data_store: {
    args: { acceptCredentialRisk: true },
    reason:
      "the spec-built data store has stored credentials, which the update leaves out only once the caller " +
      "accepts that risk",
  },
  admin_update_dataset: {
    runs: LEGACY_RUNS,
    reason: LEGACY_LOCATION_RUNS,
  },
  admin_update_group: {
    required: { name: "fake-name" },
    all: { members: undefined, addMembers: undefined, removeMembers: undefined },
    runs: {
      "addMembers and removeMembers": {
        addMembers: [
          { type: "USERNAME", name: "fake-new-user" },
          { type: "DB_ROLE", name: "fake-new-role", dsType: "MYSQL" },
        ],
        removeMembers: [{ type: "DIRECTORY_GROUP", name: "fake-name" }],
      },
    },
    reason:
      `${NOTHING_TO_CHANGE("name")}, members included (see RESPONSE_OVERRIDES). members (the whole list) can't be ` +
      "passed with addMembers or removeMembers, so the runs with all arguments pass none of the three, and each " +
      "generated alternative passes only the one it changes; the extra run adds members that aren't in the " +
      "group yet and removes one that is, since every generated addMembers entry is already a member there",
  },
  admin_update_instant_access: {
    all: { expiration: IN_AN_HOUR },
    alternatives: {
      "makePermanent true": { expiration: undefined },
      "disableUnusedRevocation true": NOT_REVOKING,
    },
    reason:
      "expiration must be an ISO 8601 date-time, which the schema can only type as a string. " + CONFLICTING_FLAGS,
  },
  admin_update_masking_profile: {
    required: { name: "fake-name" },
    reason: NOTHING_TO_CHANGE("name"),
  },
  admin_update_network_policy: {
    required: { name: "fake-name" },
    reason: NOTHING_TO_CHANGE("name"),
  },
  admin_update_security_policy: {
    required: { name: "fake-name" },
    reason: NOTHING_TO_CHANGE("name"),
  },
  admin_update_self_service_rule: {
    alternatives: {
      "makePermanent true": NOT_EXPIRING,
      "disableUnusedRevocation true": NOT_REVOKING,
    },
    reason: CONFLICTING_FLAGS,
  },
  admin_update_user_profile: {
    required: { firstName: "fake-firstName" },
    reason: NOTHING_TO_CHANGE("firstName"),
  },
  user_execute_query: {
    args: { sql: "SELECT 1" },
    all: { dataStoreId: RECORD_ID },
    reason:
      "only a read statement gets past the read-only check, and dataStoreId must name a data store " +
      "in the connection details, whose records all have RECORD_ID",
  },
  user_update_profile: {
    required: { firstName: "fake-firstName" },
    reason: NOTHING_TO_CHANGE("firstName"),
  },
};

/**
 * Changes a tool needs to the spec-built responses to reach its next
 * request, or to read back each kind of something the spec-built answer
 * gives one kind of, and why. `patch` changes the body of the given
 * operation in place. An entry that changes nothing the tool sends or
 * returns fails as stale. `readsBack` names an enum in the arguments
 * ("members[].type") that the answer holds one of each value of: the
 * required-only run, which keeps what it reads, must send each value back at
 * that path of its write's body, so trimming the answer, or the tool
 * dropping a kind, fails.
 */
const RESPONSE_OVERRIDES: Record<
  string,
  { patch: (m: Match, body: Body) => void; readsBack?: string; reason: string }
> = {
  admin_grant_instant_access: {
    patch: (m, body) => {
      if (m.template.startsWith("/api/v1/data-access-rule/instant-access")) {
        body.timeLimit = { shouldExpire: true, expiration: new Date(Date.now() + 60_000).toISOString() };
      }
    },
    reason:
      "the tool deletes the new rule again unless Satori's answer says it expires, and no later than asked; " +
      "spec-built booleans are false and spec-built times are a day ahead",
  },
  admin_update_custom_classifier: {
    patch: (m, body) => {
      if (m.method === "GET" && m.template === "/api/v1/taxonomy/custom/{id}") body.nodeType = "CLASSIFIER";
    },
    reason: "the spec-built node is a CATEGORY (the first nodeType), and the tool refuses a node of the other kind",
  },
  admin_update_data_store: {
    patch: (m, body) => {
      if (m.method === "GET" && m.template === "/api/v1/datastore/{id}") body.type = "POSTGRESQL";
    },
    reason:
      "DataStoreOutput.type is a plain string in the spec, and the tool sends back only a type that " +
      "DataStoreInput's enum has",
  },
  admin_update_group: {
    patch: (m, body) => {
      if (m.method === "GET" && m.template === "/api/v1/directory/group/{id}") {
        // Every provider and data store type the tool takes, so a generated entry of any of them matches.
        const providers = IDP_GROUP_PROVIDERS;
        const dsTypes = DATA_STORE_TYPES;
        body.members = [
          { type: "USERNAME", name: CALLER_EMAIL, email: CALLER_EMAIL },
          ...providers.map((provider) => ({ type: "IDP_GROUP", name: `fake-idp-group-${provider}`, provider })),
          ...dsTypes.map((dsType) => ({ type: "DB_ROLE", name: "fake-db-role", dsType })),
          { type: "DIRECTORY_GROUP", id: RECORD_ID, name: "fake-group" },
          // The members each generated removeMembers entry names ("fake-name"), so it has one to remove.
          { type: "USERNAME", name: "fake-name" },
          ...providers.map((provider) => ({ type: "IDP_GROUP", name: "fake-name", provider })),
          ...dsTypes.map((dsType) => ({ type: "DB_ROLE", name: "fake-name", dsType })),
          { type: "DIRECTORY_GROUP", name: "fake-name" },
        ];
      }
    },
    readsBack: "members[].type",
    reason:
      "GroupMemberOutput.type is a plain string in the spec, and the tool sends back only members whose type " +
      "GroupMemberInput has, with the provider an IDP_GROUP member needs (IdpGroupMemberOutput has none) and the " +
      "dsType a DB_ROLE member needs; the answer lists one member of each type, so each is read back. " +
      "removeMembers must name a current member, and a removed member's values leave the request with it, so " +
      "the answer also has a member named \"fake-name\" of each type, provider and dsType for the generated " +
      "removeMembers entries (an IDP_GROUP entry is matched on its provider, a DB_ROLE entry on its dsType), " +
      "and keeps a member with each provider and dsType besides; the generated addMembers entries are " +
      "then already members, and are not sent twice",
  },
  user_cancel_request: {
    patch: (m, body) => {
      if (m.method === "GET" && m.template === "/api/data-access-request/{id}") body.user = CALLER_ID;
    },
    reason: "the tool only cancels the caller's own requests",
  },
  user_get_request_status: {
    patch: (m, body) => {
      if (m.method === "GET" && m.template === "/api/data-access-request/{id}") body.user = CALLER_ID;
    },
    reason: "the tool only shows the caller's own requests",
  },
};

/**
 * Requests that depart from the spec today, by tool and by run ("required",
 * "all", an alternative's name, an ARG_OVERRIDES run, or "lowest numbers",
 * "highest numbers", "fractional numbers"), with the reason. Each entry is
 * the exact message this test prints, and is allowed in that run only.
 * Remove an entry when the request is fixed: an entry that no longer occurs
 * fails the test too.
 */
const KNOWN_DEVIATIONS: Record<string, { runs: Record<string, string[]>; reason: string }> = {
  user_update_profile: {
    runs: { required: ["GET /api/users/{id}/profile: the spec has no GET on this path (it has PUT)"] },
    reason:
      "a name the caller leaves out is read back first, and the signed-in user's own profile is read from GET " +
      "/api/users/me/profile, the Satori CLI's endpoint, which data consumers can read but the spec doesn't " +
      "have (updateProfileNames in src/tools/shared.ts). With both names given nothing is read",
  },
};

/**
 * Enum values a tool's arguments take that it never sends Satori, by tool,
 * and why. Every other enum value a run passes must reach one of that run's
 * own requests (a path segment, a query value or a body value), and every
 * value must be passed by some run. An entry for a value that a run sends,
 * or that the arguments don't take, fails as stale.
 */
const UNSENT_VALUES: Record<string, { values: string[]; reason: string }> = {
  admin_update_azure_saml_idp: {
    values: ["providerPublicCert", "providerIdentifier", "providerLoginUrl", "consumerEntityId", "consumerServiceUrl"],
    reason: "allowClearing names the SAML settings the update may leave out, so these names are never sent",
  },
};

/**
 * Arguments a tool ignores by design where another field beside them is
 * given, by tool, and why: each key of `fields` is the ignored field's path
 * ("includeLocations[].location", as enumValues names paths), and its value
 * the field beside it that wins, given unless left out, null or empty.
 * Values passed in an ignored field needn't reach a request in that run.
 * Each run that passes an ignored field beside its winner runs again
 * without it and must send the same; a field no run passes that way fails
 * as stale. An alternative whose arguments, ignored fields left out, are
 * those of an earlier run isn't checked on its own: it must send exactly
 * what that run sends, so each value of an ignored field is tried beside
 * its winner.
 */
const LEGACY_LOCATION_IGNORED = {
  fields: { "includeLocations[].location": "locationPath", "excludeLocations[].location": "locationPath" },
  reason:
    "a deprecated location is sent only when its locationPath is left out, null or empty (locationInput in " +
    "src/tools/admin-data.ts), and the generated locations fill both. ARG_OVERRIDES' deprecated runs pass " +
    "locations without a path. A generated alternative that changes only the deprecated location beside a path " +
    "repeats an earlier run, and must send what that run sends",
};
const CLASSIFIER_LEGACY_LOCATION_IGNORED = {
  fields: { "scope.includeLocations[].location": "locationPath" },
  reason:
    "a custom classifier's scope locations are DataStoreLocationInput, as a dataset's are, and are sent as " +
    "locationInput converts them (src/tools/shared.ts): the deprecated location only when locationPath is left " +
    "out, null or empty. The generated locations fill both; ARG_OVERRIDES' deprecated run passes locations " +
    "without a path",
};
const IGNORED_BESIDE: Record<string, { fields: Record<string, string>; reason: string }> = {
  admin_create_dataset: LEGACY_LOCATION_IGNORED,
  admin_update_dataset: LEGACY_LOCATION_IGNORED,
  admin_create_custom_classifier: CLASSIFIER_LEGACY_LOCATION_IGNORED,
  admin_update_custom_classifier: CLASSIFIER_LEGACY_LOCATION_IGNORED,
};

/**
 * How the client works out who the caller is when the token's claims don't
 * name them (resolveCurrentUser in src/satori-client.ts), one case per kind
 * of token, each run as two steps: the caller's ID (getCurrentUserId), then
 * their email (getCurrentUserEmail). The tools above never need this
 * lookup; here it runs on its own and its requests are checked the same
 * way. `deviations` are the exact messages expected in each step, as in
 * KNOWN_DEVIATIONS.
 */
const IDENTITY_LOOKUPS: Record<
  string,
  { claims: Body; deviations?: Partial<Record<LookupStep, string[]>>; reason?: string }
> = {
  "a UUID sub claim: confirmed through the caller's own credentials, then the email read from the user": {
    claims: { sub: CALLER_ID },
  },
  "an email claim: matched against the account's users": {
    claims: { email: CALLER_EMAIL },
  },
  "no claim that names the caller: the current-user probes, then the users list": {
    claims: { sub: "someone" },
    deviations: {
      id: ["GET /api/users/{id}/profile: the spec has no GET on this path (it has PUT)"],
      email: ["GET /api/users/{id}/profile: the spec has no GET on this path (it has PUT)"],
    },
    reason:
      "GET /api/users/me/profile is the Satori CLI's own endpoint, which the spec doesn't have. The probes " +
      "after it, GET /api/users/me and /api/users/current, reach GET /api/users/{id} with the id \"me\" and " +
      "\"current\", which the spec doesn't document as names for the caller either, but the checker can't " +
      "tell them from an id. The spec-built users can't be matched to this token, so the ID step finds no one " +
      "and the email step, which needs the ID, runs the same probes again",
  },
};
type LookupStep = "id" | "email";

/** A lookup step's problems besides the spec's: the ID is never in these claims, so working it out must ask Satori. */
function lookupProblems(step: LookupStep, label: string, requests: SentRequest[]): string[] {
  return step === "id" && requests.length === 0 ? [`${label}: sent no request`] : [];
}

// ── Spec-built responses ────────────────────────────────────────────

const IN_A_DAY = () => new Date(Date.now() + 86_400_000);

const sampleValues: SampleValues = {
  string(key, schema) {
    if (schema.format === "date-time") return IN_A_DAY().toISOString();
    if (schema.format === "email" || /email/i.test(key)) return CALLER_EMAIL;
    if (key === "id" || /Id$/.test(key)) return RECORD_ID;
    return `fake-${key || "value"}`;
  },
  number(key, schema) {
    // Epoch-millisecond times (int64) are a day ahead, so nothing looks expired.
    if (schema.format === "int64" && /(Time|Date|At)$|^(time|date)$|[eE]xpir/.test(key)) return IN_A_DAY().getTime();
    return 1;
  },
  boolean() {
    return false;
  },
};

/** The record a path names: the {id} parameter, else the last one but the account. */
function pathRecordId(m: Match): string | undefined {
  if (m.pathParams.id !== undefined) return m.pathParams.id;
  const ids = Object.entries(m.pathParams).filter(([k]) => k !== "accountId");
  return ids.length > 0 ? ids[ids.length - 1][1] : undefined;
}

/**
 * The answer to one request: the operation's spec-built response, with the
 * record's id set to the id in the path, changed by the RESPONSE_OVERRIDES
 * entry in force. A request the spec has no operation for gets an empty
 * 200, so the tool goes on and only the deviation is reported.
 */
function respond(method: string, url: URL): Response {
  const m = spec.match(method, url.pathname);
  if (!m?.operation) return new Response(null, { status: 200 });
  const sample = spec.sampleResponse(m, sampleValues);
  let body = sample.body;
  const id = pathRecordId(m);
  if (id !== undefined && isBody(body) && "id" in body) {
    body = { ...body, id };
  }
  if (responseOverride && isBody(body)) responseOverride.patch(m, body);
  if (body === undefined) return new Response(null, { status: sample.status });
  return new Response(JSON.stringify(body), {
    status: sample.status,
    headers: { "content-type": "application/json" },
  });
}

// ── Running the tools ───────────────────────────────────────────────

type Handler = (args: unknown, extra: { signal?: AbortSignal }) => Promise<unknown>;

interface Registered {
  shape: Shape;
  handler: Handler;
}

/** The runs that set every number to a limit, by their key in the tables. */
const NUMBER_RUNS: Record<string, { numbers: Exclude<NumberFill, "default">; label: string }> = {
  "lowest numbers": { numbers: "lowest", label: "all arguments, each number the lowest its schema takes" },
  "highest numbers": { numbers: "highest", label: "all arguments, each number the highest its schema takes" },
  "fractional numbers": {
    numbers: "fraction",
    label: "all arguments, each number a fraction where its schema takes one",
  },
};

/** One run of a tool: a set of arguments. */
interface ArgSet {
  /**
   * The run's key in the tables: "required", "all", an alternative's name
   * ("type AUTO", "members[].type DB_ROLE"), an ARG_OVERRIDES run's name, or
   * a NUMBER_RUNS key.
   */
  key: string;
  /** How the messages name it: "the required arguments", "all arguments with type AUTO". */
  label: string;
  /** Which arguments it starts from, and so which override parts apply to it. */
  base: "required" | "all";
  /** The arguments before overrides. */
  raw: Body;
  /** The generated alternative or number run this set tries, if any: its ARG_OVERRIDES.alternatives key. */
  alternative?: string;
  /** An ARG_OVERRIDES run's name, if it is one. */
  extra?: string;
  /** The arguments the alternative or run sets, kept even where `args` or `all` sets them too. */
  pinned?: Body;
  /** A number run: the tool may refuse it, but what it sends must fit the spec. */
  numbers?: boolean;
  /**
   * A generated alternative that repeats an earlier run: the key of that run, whose arguments it has once the
   * fields IGNORED_BESIDE names are left out. It isn't checked on its own; it must send what that run sends.
   */
  same?: string;
}

interface ToolRun {
  key: string;
  label: string;
  alternative?: string;
  extra?: string;
  numbers?: boolean;
  /** The arguments the tool was called with. */
  args: Body;
  requests: SentRequest[];
  isError: boolean;
  text: string;
}

/** One part of a tool's overrides: an ARG_OVERRIDES key, "alternatives: <alternative>", or RESPONSE_OVERRIDES. */
type OverridePart = "args" | "required" | "all" | `alternatives: ${string}` | "response";

/** What a run leaves out to tell whether an override changes anything: one part, or one argument it sets. */
interface Skip {
  part: OverridePart;
  /** Only this argument of the part; the whole part if left out. */
  key?: string;
}

const tools = new Map<string, Registered>();
const server = {
  registerTool: (name: string, config: { inputSchema: Shape }, handler: Handler) => {
    tools.set(name, { shape: config.inputSchema, handler });
    return {} as never;
  },
} as unknown as Parameters<typeof createPolicyRegistrar>[0];
const { registrar } = createPolicyRegistrar(server, {
  ...DEFAULT_POLICY_OPTIONS,
  allowAdminWrites: true,
  ratePerMinute: { read: 1_000_000, write: 1_000_000, query: 1_000_000 },
});
function newClient(claims: Body): SatoriClient {
  return new SatoriClient(
    { baseUrl: BASE_URL, accountId: ACCOUNT_ID, userToken: tokenWith(claims) },
    {
      oauthTransport: async () => {
        throw new Error("spec-contract test: no OAuth requests");
      },
    }
  );
}
/** The tools' client: its token's claims name the caller, so no lookup is needed. */
const client = newClient({ userId: CALLER_ID, email: CALLER_EMAIL });

/** The identity tools save service-account keys here. mkdtemp makes it private (0700). */
const keyDir = mkdtempSync(path.join(tmpdir(), "satori-spec-contract-"));
let current: SentRequest[] | null = null;
let responseOverride: (typeof RESPONSE_OVERRIDES)[string] | undefined;

/**
 * Every set of arguments a tool is called with: required only, all, all with
 * each alternative, ARG_OVERRIDES runs, and the number runs. An alternative
 * whose arguments, without the fields IGNORED_BESIDE says the tool ignores,
 * are those of all arguments or of an earlier alternative is marked as a
 * repeat of that run (`same`): it isn't run with the others, and must send
 * what that run sends (repeatProblems).
 */
function argSets(name: string, shape: Shape): ArgSet[] {
  const all = rawArgs(shape, "all", { strings });
  const allSet: ArgSet = { key: "all", label: "all arguments", base: "all", raw: all };
  const fields = IGNORED_BESIDE[name]?.fields ?? {};
  const seen = new Map<string, string>();
  const markRepeat = (set: ArgSet): ArgSet => {
    let args: Body;
    try {
      args = withOverrides(name, shape, set);
    } catch {
      return set; // Its own test reports that the arguments don't validate.
    }
    const kind = JSON.stringify(withoutIgnored(fields, args).args);
    const same = seen.get(kind);
    if (same !== undefined) return { ...set, same };
    seen.set(kind, set.key);
    return set;
  };
  const generated = alternatives(shape, { strings }).map(
    ({ name: alternative, key, value }): ArgSet => ({
      key: alternative,
      label: `all arguments with ${alternative}`,
      base: "all",
      raw: all,
      alternative,
      pinned: { [key]: value },
    })
  );
  markRepeat(allSet);
  const sets: ArgSet[] = [
    { key: "required", label: "the required arguments", base: "required", raw: rawArgs(shape, "required", { strings }) },
    allSet,
    ...generated.map(markRepeat),
    ...Object.entries(ARG_OVERRIDES[name]?.runs ?? {}).map(([extra, pinned]) => ({
      key: extra,
      label: `all arguments with ${extra}`,
      base: "all" as const,
      raw: all,
      extra,
      pinned,
    })),
  ];
  for (const [key, { numbers, label }] of Object.entries(NUMBER_RUNS)) {
    const raw = rawArgs(shape, "all", { strings, numbers });
    // Only where the tool takes a number the fill changes.
    if (JSON.stringify(raw) === JSON.stringify(all)) continue;
    sets.push({ key, label, base: "all", raw, alternative: key, numbers: true });
  }
  return sets;
}

/**
 * The set's arguments with the tool's ARG_OVERRIDES entry (or `o`) applied,
 * except `skip`, parsed as the SDK would.
 */
function withOverrides(name: string, shape: Shape, set: ArgSet, skip?: Skip, o = ARG_OVERRIDES[name]): Body {
  const part = (which: OverridePart, args: Body | undefined): Body | undefined => {
    if (args === undefined || skip?.part !== which) return args;
    if (skip.key === undefined) return undefined;
    const { [skip.key]: _, ...rest } = args;
    return rest;
  };
  const args = {
    ...set.raw,
    ...part("args", o?.args),
    ...part(set.base, o?.[set.base]),
    ...set.pinned,
    ...(set.alternative ? part(`alternatives: ${set.alternative}`, o?.alternatives?.[set.alternative]) : {}),
  };
  const parsed = z.object(shape).safeParse(args);
  if (!parsed.success) {
    throw new Error(
      `${name}: ${set.label}, built from its schema, don't validate, so give it an entry in ` +
        `${overrideKey(name, set)} (or, for a string with a pattern, in STRING_VALUES): ` +
        z.prettifyError(parsed.error)
    );
  }
  return parsed.data as Body;
}

/** The ARG_OVERRIDES entry that changes a run's arguments. */
function overrideKey(name: string, set: { key: string; alternative?: string; extra?: string }): string {
  if (set.alternative !== undefined) return `ARG_OVERRIDES.${name}.alternatives[${JSON.stringify(set.alternative)}]`;
  if (set.extra !== undefined) return `ARG_OVERRIDES.${name}.runs[${JSON.stringify(set.extra)}]`;
  return `ARG_OVERRIDES.${name}.${set.key}`;
}

/**
 * Run one tool once per set of arguments, with its overrides except `skip`,
 * and without the ignored field `unpass` (an IGNORED_BESIDE.fields key).
 */
async function run(
  name: string,
  sets: ArgSet[],
  { skip, unpass }: { skip?: Skip; unpass?: string } = {}
): Promise<ToolRun[]> {
  const tool = tools.get(name)!;
  const ignored = Object.entries(IGNORED_BESIDE[name]?.fields ?? {});
  const fields = Object.fromEntries(ignored.filter(([field]) => field === unpass));
  const runs: ToolRun[] = [];
  for (const set of sets) {
    const args = withoutIgnored(fields, withOverrides(name, tool.shape, set, skip)).args;
    const requests: SentRequest[] = [];
    current = requests;
    responseOverride = skip?.part === "response" ? undefined : RESPONSE_OVERRIDES[name];
    installStubs();
    try {
      const out = (await tool.handler(args, {})) as { isError?: boolean; content?: { text?: string }[] };
      const text = out?.content?.[0]?.text ?? "";
      const { key, label, alternative, extra, numbers } = set;
      runs.push({ key, label, alternative, extra, numbers, args, requests, isError: out?.isError === true, text });
    } finally {
      restoreStubs();
      current = null;
      responseOverride = undefined;
    }
  }
  return runs;
}

/**
 * What a run did, for telling whether an override changes anything: whether
 * it failed, and each request. Times are left out: a tool may send one taken
 * from the clock, which differs between two runs.
 */
function outcome(r: ToolRun): string {
  const requests = r.requests.map((q) => [q.method, q.url, JSON.stringify(q.body)]);
  return JSON.stringify([r.isError, requests]).replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z/g, "<time>");
}

/**
 * The override parts a tool has (`o`, its ARG_OVERRIDES entry, and whether
 * RESPONSE_OVERRIDES has one), the arguments each sets (none for
 * RESPONSE_OVERRIDES), and which argument sets each applies to.
 */
function overrideParts(
  o: (typeof ARG_OVERRIDES)[string] | undefined,
  response: boolean
): { part: OverridePart; keys: string[]; applies: (set: ArgSet) => boolean }[] {
  const parts: { part: OverridePart; keys: string[]; applies: (set: ArgSet) => boolean }[] = [];
  const keys = (args: Body | undefined) => Object.keys(args ?? {});
  if (o?.args) parts.push({ part: "args", keys: keys(o.args), applies: () => true });
  if (o?.required) parts.push({ part: "required", keys: keys(o.required), applies: (s) => s.base === "required" });
  if (o?.all) parts.push({ part: "all", keys: keys(o.all), applies: (s) => s.base === "all" });
  for (const [alternative, args] of Object.entries(o?.alternatives ?? {})) {
    const applies = (s: ArgSet) => s.alternative === alternative;
    parts.push({ part: `alternatives: ${alternative}`, keys: keys(args), applies });
  }
  if (response) parts.push({ part: "response", keys: [], applies: () => true });
  return parts;
}

/** Runs a tool again on some of its argument sets, as run() does. */
type Rerun = (sets: ArgSet[], options: { skip?: Skip; unpass?: string }) => Promise<ToolRun[]>;

/**
 * Whether a tool's table entries are still needed, given its sets and their
 * runs: each override part, and each argument it sets, must change
 * something the tool sends or returns where it applies (arguments that don't
 * validate without it count as a change); each ARG_OVERRIDES run must send
 * something all arguments don't; and each IGNORED_BESIDE field must be passed
 * beside the field that wins in some run, every such run sending the same
 * without it. `tables` defaults to the tool's entries.
 */
async function overrideProblems(
  name: string,
  sets: ArgSet[],
  runs: ToolRun[],
  rerun: Rerun,
  tables: {
    args: (typeof ARG_OVERRIDES)[string] | undefined;
    response: boolean;
    ignored: Record<string, string>;
  } = {
    args: ARG_OVERRIDES[name],
    response: RESPONSE_OVERRIDES[name] !== undefined,
    ignored: IGNORED_BESIDE[name]?.fields ?? {},
  }
): Promise<string[]> {
  const problems: string[] = [];
  const same = (a: ToolRun[], b: ToolRun[]) => a.length === b.length && a.every((r, i) => outcome(r) === outcome(b[i]));
  for (const { part, keys, applies } of overrideParts(tables.args, tables.response)) {
    const affected = sets.filter(applies);
    const withIt = runs.filter((_, i) => applies(sets[i]));
    for (const key of keys.length > 0 ? keys : [undefined]) {
      const without = await rerun(affected, { skip: { part, key } }).catch(() => undefined);
      if (without && same(without, withIt)) {
        const entry = part === "response" ? `RESPONSE_OVERRIDES.${name}` : `ARG_OVERRIDES.${name} (${part})`;
        const what = key === undefined ? entry : `${entry} sets ${key}, which`;
        problems.push(`${what} changes nothing this tool sends or returns: remove it`);
      }
    }
  }
  const allRun = runs.find((r) => r.key === "all");
  for (const r of runs.filter((r) => r.extra !== undefined)) {
    if (allRun && outcome(r) === outcome(allRun)) {
      problems.push(`${overrideKey(name, r)} sends what all arguments send: remove it`);
    }
  }
  for (const [field, beside] of Object.entries(tables.ignored)) {
    const entry = `IGNORED_BESIDE.${name}.fields[${JSON.stringify(field)}]`;
    const passing = runs.map((r, i) => i).filter((i) => withoutIgnored({ [field]: beside }, runs[i].args).dropped);
    if (passing.length === 0) {
      problems.push(`${entry}: no run passes ${field} beside ${beside}: remove it`);
      continue;
    }
    const without = await rerun(passing.map((i) => sets[i]), { unpass: field });
    const differs = passing.find((i, n) => outcome(runs[i]) !== outcome(without[n]));
    if (differs !== undefined) {
      problems.push(
        `${entry}: with ${runs[differs].label}, the tool sends something else without ${field}, so it doesn't ` +
          `ignore it: remove it`
      );
    }
  }
  return problems;
}

/**
 * Whether each alternative left out as a repeat (ArgSet.same) sends what the
 * run it repeats sends, given `planned`, every set of arguments, and `runs`,
 * those of the sets that aren't repeats. Each repeat runs once here, so a
 * tool that stops ignoring an IGNORED_BESIDE field for some value of it
 * fails, even where no other run passes that value beside the field that
 * wins. A repeat's arguments must be its run's once the `ignored` fields
 * (the tool's IGNORED_BESIDE entry) are left out, as argSets matched them;
 * one with the very arguments of its run, ignored fields too, has nothing to
 * show.
 */
async function repeatProblems(
  name: string,
  planned: ArgSet[],
  runs: ToolRun[],
  rerun: Rerun,
  ignored: Record<string, string> = IGNORED_BESIDE[name]?.fields ?? {}
): Promise<string[]> {
  const repeats = planned.filter((s) => s.same !== undefined);
  if (repeats.length === 0) return [];
  const again = await rerun(repeats, {});
  const problems: string[] = [];
  const withoutThem = (r: ToolRun) => JSON.stringify(withoutIgnored(ignored, r.args).args);
  repeats.forEach((set, i) => {
    const original = runs.find((r) => r.key === set.same);
    if (original === undefined) {
      problems.push(`with ${set.label}: repeats a run "${set.same}" there is none of`);
      return;
    }
    if (withoutThem(again[i]) !== withoutThem(original)) {
      problems.push(
        `with ${set.label}: left out as a repeat of ${original.label}, but its arguments differ in more than ` +
          `the fields IGNORED_BESIDE.${name} names`
      );
      return;
    }
    const sameArgs = JSON.stringify(again[i].args) === JSON.stringify(original.args);
    if (!sameArgs && outcome(again[i]) !== outcome(original)) {
      problems.push(
        `IGNORED_BESIDE.${name}: with ${set.label}, the tool sends something else than with ${original.label}, ` +
          `whose arguments differ only in the fields this entry names, so it doesn't ignore them there (that ` +
          `alternative isn't run with the others for this reason): fix the tool, or take the field out`
      );
    }
  });
  return problems;
}

/** Whether a field counts as given: not left out, null or empty. */
const isGiven = (v: unknown): boolean => v !== undefined && v !== null && !(Array.isArray(v) && v.length === 0);

/**
 * The arguments without each field `fields` names (an IGNORED_BESIDE entry's),
 * null too, wherever the field beside it that wins is given, and whether any
 * was there.
 */
function withoutIgnored(fields: Record<string, string>, args: Body): { args: Body; dropped: boolean } {
  if (Object.keys(fields).length === 0) return { args, dropped: false };
  const copy = structuredClone(args);
  let dropped = false;
  for (const [at, beside] of Object.entries(fields)) {
    const cut = at.lastIndexOf(".");
    const field = at.slice(cut + 1);
    for (const holder of cut < 0 ? [copy] : rawValuesAt(copy, at.slice(0, cut))) {
      if (isBody(holder) && holder[field] !== undefined && isGiven(holder[beside])) {
        delete holder[field];
        dropped = true;
      }
    }
  }
  return { args: copy, dropped };
}

/** Check each request against the spec; the messages, without repeats. */
function violations(requests: SentRequest[]): string[] {
  return [...new Set(requests.flatMap((r) => spec.check(r, { accountId: ACCOUNT_ID })))];
}

/**
 * The deviations each run sends that `pinned` doesn't list for that run, and
 * those it lists that the run didn't send. `table` names where `pinned`
 * lives (KNOWN_DEVIATIONS.admin_x.runs), so each message names the entry to
 * edit.
 */
function againstPinned(
  found: { key: string; label: string; violations: string[] }[],
  pinned: Record<string, string[]>,
  table: string
): string[] {
  const problems: string[] = [];
  for (const run of found) {
    const entry = `${table}[${JSON.stringify(run.key)}]`;
    const known = pinned[run.key] ?? [];
    for (const v of run.violations) {
      if (!known.includes(v)) {
        problems.push(`${run.label}: ${v} (fix the request, or list it in ${entry} with the reason)`);
      }
    }
    for (const v of known) {
      if (!run.violations.includes(v)) problems.push(`${entry} lists a request it no longer sends, remove it: ${v}`);
    }
  }
  for (const key of Object.keys(pinned)) {
    if (!found.some((r) => r.key === key)) problems.push(`${table} lists a run "${key}" there is none of, remove it`);
  }
  return problems;
}

/** What the tables say a tool's runs must do. */
interface Expected {
  /** In NO_REQUESTS: it must send nothing. */
  noRequests: boolean;
  /** The policy table doesn't call it a read. */
  writes: boolean;
  /** In WRITES_WITH_GET_ONLY: it must send GETs only. */
  getOnly: boolean;
}

function expected(name: string): Expected {
  return {
    noRequests: NO_REQUESTS[name] !== undefined,
    writes: TOOL_POLICIES[name].effect !== "read",
    getOnly: WRITES_WITH_GET_ONLY[name] !== undefined,
  };
}

/**
 * Whether each run got where it should: on every run but the number runs,
 * the tool reached Satori, got to the end and, if it writes, sent a request
 * other than GET; or, for a tool the tables say sends nothing or GETs only,
 * that it didn't.
 */
function coverageProblems(name: string, runs: ToolRun[], e: Expected): string[] {
  const problems: string[] = [];
  const requests = runs.flatMap((r) => r.requests);
  const returned = (r: ToolRun) => r.text.slice(0, 400);
  const override = (r: ToolRun) =>
    r.key === "required" ? `${overrideKey(name, r)} or RESPONSE_OVERRIDES.${name}` : overrideKey(name, r);
  if (e.noRequests) {
    if (requests.length > 0) problems.push(`is in NO_REQUESTS but sent requests: remove NO_REQUESTS.${name}`);
    return problems;
  }
  for (const r of runs.filter((r) => !r.numbers)) {
    if (r.requests.length === 0) {
      problems.push(
        `with ${r.label}: sent no request, and isn't in NO_REQUESTS; fix the tool, or give it ${override(r)}. ` +
          `It returned: ${returned(r)}`
      );
      continue;
    }
    if (r.isError) {
      problems.push(
        `with ${r.label}: returned an error, so its later requests may not have been sent; fix the tool, ` +
          `or give it ${override(r)}. It returned: ${returned(r)}`
      );
    }
    if (e.writes && !e.getOnly && !r.requests.some((q) => q.method !== "GET")) {
      problems.push(`with ${r.label}: changes something but sent only GET requests, and isn't in WRITES_WITH_GET_ONLY`);
    }
  }
  if (e.getOnly && requests.some((q) => q.method !== "GET")) {
    problems.push(`is in WRITES_WITH_GET_ONLY but sent a request other than GET: remove WRITES_WITH_GET_ONLY.${name}`);
  }
  return problems;
}

/** Every value the requests carry: each path segment, each query value, and each body value at any depth. */
function sentValues(requests: SentRequest[]): Set<string> {
  const out = new Set<string>();
  const add = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(add);
    else if (isBody(v)) Object.values(v).forEach(add);
    else if (v !== undefined && v !== null) out.add(String(v));
  };
  for (const q of requests) {
    const url = new URL(q.url);
    for (const segment of url.pathname.split("/")) out.add(decodeURIComponent(segment));
    for (const [, v] of url.searchParams) out.add(v);
    add(q.body);
  }
  return out;
}

/**
 * Whether each enum value reaches Satori from the run that passes it. In
 * each run but the number runs (and those that failed or sent nothing,
 * reported already), every enum value its arguments pass, at any depth and
 * outside the fields IGNORED_BESIDE names, must be in one of that run's own
 * requests: a value one argument stops sending fails even where other runs
 * still send it, from another argument or read back from an answer. Every
 * value the arguments take must be passed by some run. UNSENT_VALUES lists
 * the values a tool never sends, and an entry a run sends fails.
 */
function reachProblems(name: string, shape: Shape, runs: ToolRun[]): string[] {
  const listed = UNSENT_VALUES[name]?.values ?? [];
  const fields = IGNORED_BESIDE[name]?.fields ?? {};
  const problems: string[] = [];
  const passed = new Set<string>();
  const pronoun = (values: Set<string>) => (values.size === 1 ? "it" : "them");
  for (const r of runs.filter((r) => !r.numbers)) {
    const sent = sentValues(r.requests);
    const unsent = new Map<string, Set<string>>();
    for (const { path, value } of passedValues(shape, withoutIgnored(fields, r.args).args)) {
      passed.add(`${path} ${value}`);
      if (!sent.has(value) && !listed.includes(value)) unsent.set(path, (unsent.get(path) ?? new Set()).add(value));
    }
    if (r.requests.length === 0 || r.isError) continue;
    for (const [path, values] of unsent) {
      const it = pronoun(values);
      problems.push(
        `with ${r.label}: passes ${[...values].join(", ")} at ${path}, but none of its requests carries ${it}; ` +
          `fix the tool, or, with the reason, list ${it} in UNSENT_VALUES.${name} if the tool never sends ${it}, ` +
          `or the field that holds ${it} in IGNORED_BESIDE.${name} if the tool ignores that field beside another`
      );
    }
  }
  const unpassed = new Map<string, Set<string>>();
  for (const { path, value } of enumValues(shape)) {
    if (!passed.has(`${path} ${value}`) && !listed.includes(value)) {
      unpassed.set(path, (unpassed.get(path) ?? new Set()).add(value));
    }
  }
  for (const [path, values] of unpassed) {
    const it = pronoun(values);
    problems.push(
      `no run passes ${[...values].join(", ")} at ${path}: make a run that does (alternatives come from ` +
        `tests/support/tool-harness.ts; ARG_OVERRIDES.${name}.runs adds others), or list ${it} in ` +
        `UNSENT_VALUES.${name} if the tool never sends ${it}, with the reason`
    );
  }
  const sentAnywhere = sentValues(runs.flatMap((r) => r.requests));
  for (const value of listed) {
    if (sentAnywhere.has(value)) problems.push(`UNSENT_VALUES.${name} lists ${value}, which a run sends: remove it`);
  }
  return problems;
}

/** The values at a path such as "members[].type" in a body ("[]" goes into each item of an array). */
function rawValuesAt(value: unknown, at: string): unknown[] {
  let found: unknown[] = [value];
  for (const part of at.split(".")) {
    const field = part.replace(/\[\]$/, "");
    found = found.flatMap((v) => (isBody(v) && field in v ? [v[field]] : []));
    if (part.endsWith("[]")) found = found.flatMap((v) => (Array.isArray(v) ? v : []));
  }
  return found;
}

/** RESPONSE_OVERRIDES.readsBack: the required-only run's writes must send back one of each value. */
function readBackProblems(name: string, shape: Shape, runs: ToolRun[]): string[] {
  const at = RESPONSE_OVERRIDES[name]?.readsBack;
  if (!at) return [];
  const required = runs.find((r) => r.key === "required");
  const writes = required?.requests.filter((q) => q.method !== "GET") ?? [];
  const back = new Set(writes.flatMap((q) => rawValuesAt(q.body, at).map(String)));
  return [...new Set(enumValues(shape).filter((v) => v.path === at).map((v) => v.value))]
    .filter((value) => !back.has(value))
    .map(
      (value) =>
        `with the required arguments: sent no ${at} ${value} back; RESPONSE_OVERRIDES.${name} should answer ` +
        `with one of each ${at}, and the tool keep each`
    );
}

// ── Tests ───────────────────────────────────────────────────────────

registerEveryModule(registrar, client, { secretOutputDir: keyDir });

/** What sockets connect with when no stub is in place: no other test file replaces it. */
const CONNECT_UNSTUBBED = net.Socket.prototype.connect;
/** The fetch and connect the stubs replaced, while they are in place. */
let replaced: { fetch: typeof fetch; connect: typeof net.Socket.prototype.connect } | undefined;

/**
 * Put the stubs in place for one run: fetch records each request in
 * `current` and answers it from the spec, and nothing may open a socket (a
 * database driver, the OAuth transport). Taken out again by restoreStubs.
 */
function installStubs(): void {
  if (replaced) throw new Error("spec-contract test: the stubs are already in place");
  replaced = { fetch: globalThis.fetch, connect: net.Socket.prototype.connect };
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const method = (init?.method ?? "GET").toUpperCase();
    const raw = init?.body;
    const body = typeof raw === "string" ? JSON.parse(raw) : raw === undefined || raw === null ? undefined : raw;
    if (!current) throw new Error(`spec-contract test: ${method} ${url.pathname} sent outside a tool call`);
    const contentType = body === undefined ? undefined : new Headers(init?.headers).get("content-type") ?? "";
    current.push({ method, url: url.href, body, contentType });
    return respond(method, url);
  }) as typeof fetch;
  net.Socket.prototype.connect = function () {
    throw new Error("spec-contract test: no sockets");
  } as typeof net.Socket.prototype.connect;
}

/** Put back what installStubs replaced. */
function restoreStubs(): void {
  if (!replaced) return;
  globalThis.fetch = replaced.fetch;
  net.Socket.prototype.connect = replaced.connect;
  replaced = undefined;
}

after(async () => {
  restoreStubs();
  await rm(keyDir, { recursive: true, force: true });
});

test(SPEC_TEST, { skip: SPEC.skip ?? false }, (t) => {
  if (SPEC.error) assert.fail(SPEC.error);
  t.diagnostic(`Satori's API spec: ${SPEC.file}`);
  assert.equal(NEEDS_SPEC.skip, false, "the spec is here, so the tests that read it must run");
});

describe("every tool's requests match the API spec", () => {
  test("every tool in the policy table is registered and checked", () => {
    assert.deepEqual([...tools.keys()].sort(), Object.keys(TOOL_POLICIES).sort());
  });

  test("the tables name registered tools, arguments and runs only, each with a reason", () => {
    const tables = {
      NO_REQUESTS,
      WRITES_WITH_GET_ONLY,
      ARG_OVERRIDES,
      RESPONSE_OVERRIDES,
      KNOWN_DEVIATIONS,
      UNSENT_VALUES,
      IGNORED_BESIDE,
    };
    const stale = Object.entries(tables).flatMap(([table, entries]) =>
      Object.keys(entries)
        .filter((name) => !tools.has(name))
        .map((name) => `${table}: ${name} is not a registered tool`)
    );
    for (const [key, { reason }] of Object.entries(STRING_VALUES)) {
      if (!reason) stale.push(`STRING_VALUES.${key} has no reason`);
    }
    for (const [table, entries] of Object.entries(tables)) {
      for (const [name, entry] of Object.entries(entries)) {
        const reason = typeof entry === "string" ? entry : (entry as { reason?: string }).reason;
        if (!reason) stale.push(`${table}.${name} has no reason`);
      }
    }
    for (const [name, o] of Object.entries(ARG_OVERRIDES)) {
      const shape = tools.get(name)?.shape ?? {};
      const generated = new Set(alternatives(shape, { strings }).map((a) => a.name));
      const numberRuns = new Set(argSets(name, shape).filter((s) => s.numbers).map((s) => s.key));
      for (const [alternative, args] of Object.entries(o.alternatives ?? {})) {
        if (!generated.has(alternative) && !numberRuns.has(alternative)) {
          stale.push(`ARG_OVERRIDES.${name} has no alternative "${alternative}"`);
        }
        for (const key of Object.keys(args)) {
          if (!(key in shape)) stale.push(`ARG_OVERRIDES.${name}.alternatives["${alternative}"]: no argument ${key}`);
        }
      }
      for (const [extra, args] of Object.entries(o.runs ?? {})) {
        if (generated.has(extra) || extra in NUMBER_RUNS || extra === "required" || extra === "all") {
          stale.push(`ARG_OVERRIDES.${name}.runs["${extra}"] has the name of a generated run`);
        }
        for (const key of Object.keys(args)) {
          if (!(key in shape)) stale.push(`ARG_OVERRIDES.${name}.runs["${extra}"]: no argument ${key}`);
        }
      }
      for (const key of Object.keys({ ...o.args, ...o.required, ...o.all })) {
        if (!(key in shape)) stale.push(`ARG_OVERRIDES.${name} takes no argument ${key}`);
      }
    }
    for (const [name, { values }] of Object.entries(UNSENT_VALUES)) {
      const taken = new Set(enumValues(tools.get(name)?.shape ?? {}).map((v) => v.value));
      for (const value of values.filter((v) => !taken.has(v))) {
        stale.push(`UNSENT_VALUES.${name} lists ${value}, which its arguments don't take: remove it`);
      }
    }
    for (const [name, { readsBack }] of Object.entries(RESPONSE_OVERRIDES)) {
      if (readsBack && !enumValues(tools.get(name)?.shape ?? {}).some((v) => v.path === readsBack)) {
        stale.push(`RESPONSE_OVERRIDES.${name}.readsBack: the arguments have no enum at ${readsBack}`);
      }
    }
    // Each STRING_VALUES entry must change some tool's arguments.
    const everyArgs = (values: Record<string, string>) =>
      JSON.stringify(
        [...tools.values()].map(({ shape }) => [
          rawArgs(shape, "required", { strings: values }),
          rawArgs(shape, "all", { strings: values }),
          alternatives(shape, { strings: values }),
        ])
      );
    const withAll = everyArgs(strings);
    for (const key of Object.keys(STRING_VALUES)) {
      const { [key]: _, ...without } = strings;
      if (everyArgs(without) === withAll) stale.push(`STRING_VALUES.${key} changes no tool's arguments: remove it`);
    }
    assert.deepEqual(stale, []);
  });

  for (const name of [...tools.keys()].sort()) {
    test(name, NEEDS_SPEC, async () => {
      const { shape } = tools.get(name)!;
      const planned = argSets(name, shape);
      const sets = planned.filter((s) => s.same === undefined);
      const runs = await run(name, sets);
      const rerun: Rerun = (again, options) => run(name, again, options);
      const problems: string[] = [];

      // Coverage: on every run but the number runs, the tool reached Satori, got to the end, and wrote;
      // every enum value the run passed reached Satori in that run; and, where an answer holds one of each
      // kind, each was sent back.
      problems.push(...coverageProblems(name, runs, expected(name)));
      if (!NO_REQUESTS[name]) problems.push(...reachProblems(name, shape, runs));
      problems.push(...readBackProblems(name, shape, runs));

      // Every override, ARG_OVERRIDES run and IGNORED_BESIDE field must still be needed, and each alternative
      // not run as a repeat must send what the run it repeats sends.
      problems.push(...(await overrideProblems(name, sets, runs, rerun)));
      problems.push(...(await repeatProblems(name, planned, runs, rerun)));

      // The contract: every request of every run against the spec.
      const found = runs.map((r) => ({ key: r.key, label: `with ${r.label}`, violations: violations(r.requests) }));
      problems.push(...againstPinned(found, KNOWN_DEVIATIONS[name]?.runs ?? {}, `KNOWN_DEVIATIONS.${name}.runs`));

      if (problems.length > 0) assert.fail(`${name}:\n- ${problems.join("\n- ")}`);
    });
  }

  test("requests are recorded with their Content-Type and checked against the account's ID", NEEDS_SPEC, async () => {
    const group = `${BASE_URL}/api/v1/directory/group/g`;
    const otherAccount = randomUUID();
    const requests: SentRequest[] = [];
    current = requests;
    installStubs();
    try {
      const body = JSON.stringify({ name: "n" });
      await fetch(group, { method: "PUT", body, headers: { "Content-Type": "application/json" } });
      await fetch(group, { method: "PUT", body, headers: { "Content-Type": "text/plain" } });
      await fetch(group, { method: "PUT", body });
      await fetch(`${BASE_URL}/api/v1/dataset?accountId=${ACCOUNT_ID}`);
      await fetch(`${BASE_URL}/api/v1/dataset?accountId=${otherAccount}`);
    } finally {
      restoreStubs();
      current = null;
    }
    assert.deepEqual(
      requests.map((r) => r.contentType),
      ["application/json", "text/plain", "", undefined, undefined]
    );
    assert.deepEqual(violations(requests), [
      "PUT /api/v1/directory/group/{id}: the body is sent as text/plain, but the spec takes application/json",
      "PUT /api/v1/directory/group/{id}: the body is sent without a Content-Type, but the spec takes application/json",
      `GET /api/v1/dataset: query parameter accountId is "${otherAccount}", not the account's ID`,
    ]);
  });

  test("the stubs are in place only while a tool runs, so other test files in the same process are unaffected", NEEDS_SPEC, async () => {
    // Between runs, sockets connect and fetch is whatever was there before.
    const fetchBefore = globalThis.fetch;
    assert.equal(net.Socket.prototype.connect, CONNECT_UNSTUBBED, "sockets are refused outside a run");
    assert.equal(replaced, undefined, "the stubs are in place outside a run");
    // During a run the tool's requests reach the stub, and none is left in place after it.
    const name = "admin_get_group";
    const [required] = argSets(name, tools.get(name)!.shape);
    const [only] = await run(name, [required]);
    assert.deepEqual(only.requests.map((r) => r.method), ["GET"]);
    assert.equal(net.Socket.prototype.connect, CONNECT_UNSTUBBED, "sockets are still refused after the run");
    assert.equal(globalThis.fetch, fetchBefore, "fetch is still stubbed after the run");
    // installStubs doesn't stack (a second set would be put back as the "real" ones), and restoreStubs puts back
    // what it replaced.
    current = [];
    installStubs();
    assert.notEqual(net.Socket.prototype.connect, CONNECT_UNSTUBBED);
    assert.throws(() => installStubs(), /already in place/);
    restoreStubs();
    current = null;
    assert.equal(net.Socket.prototype.connect, CONNECT_UNSTUBBED);
    assert.equal(globalThis.fetch, fetchBefore);
  });

  test("a deviation is allowed only in the run it is listed under", () => {
    const message = "GET /api/x: required query parameter from is missing";
    const runs = (required: string[], all: string[]) => [
      { key: "required", label: "with the required arguments", violations: required },
      { key: "all", label: "with all arguments", violations: all },
    ];
    const table = "KNOWN_DEVIATIONS.tool.runs";
    assert.deepEqual(againstPinned(runs([message], []), { required: [message] }, table), []);
    assert.deepEqual(againstPinned(runs([message], [message]), { required: [message] }, table), [
      `with all arguments: ${message} (fix the request, or list it in ${table}["all"] with the reason)`,
    ]);
    assert.deepEqual(againstPinned(runs([], []), { required: [message] }, table), [
      `${table}["required"] lists a request it no longer sends, remove it: ${message}`,
    ]);
    assert.deepEqual(againstPinned(runs([], []), { "type AUTO": [message] }, table), [
      `${table} lists a run "type AUTO" there is none of, remove it`,
    ]);
  });

  test("each run must reach Satori, end without an error and, for a write, send a request other than GET", () => {
    const sent = (method: string): SentRequest => ({ method, url: `${BASE_URL}/api/x` });
    const ran = (key: string, requests: SentRequest[], more: Partial<ToolRun> = {}): ToolRun => {
      const generated = key !== "required" && key !== "all";
      const label = key === "required" ? "the required arguments" : generated ? `all arguments with ${key}` : "all arguments";
      const alternative = generated ? key : undefined;
      return { key, label, alternative, args: {}, requests, isError: false, text: "{}", ...more };
    };
    const write: Expected = { noRequests: false, writes: true, getOnly: false };
    assert.deepEqual(coverageProblems("tool", [ran("all", [sent("GET"), sent("PUT")])], write), []);
    assert.deepEqual(
      coverageProblems(
        "tool",
        [
          ran("required", []),
          ran("type AUTO", []),
          ran("type MANUAL", [sent("PUT")], { isError: true, text: "Refused" }),
          ran("flag true", [sent("GET")]),
          // A number run may be refused.
          ran("lowest numbers", [], { numbers: true }),
        ],
        write
      ),
      [
        "with the required arguments: sent no request, and isn't in NO_REQUESTS; fix the tool, or give it " +
          "ARG_OVERRIDES.tool.required or RESPONSE_OVERRIDES.tool. It returned: {}",
        "with all arguments with type AUTO: sent no request, and isn't in NO_REQUESTS; fix the tool, or give it " +
          'ARG_OVERRIDES.tool.alternatives["type AUTO"]. It returned: {}',
        "with all arguments with type MANUAL: returned an error, so its later requests may not have been sent; " +
          'fix the tool, or give it ARG_OVERRIDES.tool.alternatives["type MANUAL"]. It returned: Refused',
        "with all arguments with flag true: changes something but sent only GET requests, and isn't in WRITES_WITH_GET_ONLY",
      ]
    );
    // A read may send GETs only.
    assert.deepEqual(coverageProblems("tool", [ran("flag true", [sent("GET")])], { ...write, writes: false }), []);
    assert.deepEqual(coverageProblems("tool", [ran("all", [sent("GET"), sent("POST")])], { ...write, getOnly: true }), [
      "is in WRITES_WITH_GET_ONLY but sent a request other than GET: remove WRITES_WITH_GET_ONLY.tool",
    ]);
    assert.deepEqual(coverageProblems("tool", [ran("all", [])], { ...write, noRequests: true }), []);
    assert.deepEqual(coverageProblems("tool", [ran("all", [sent("GET")])], { ...write, noRequests: true }), [
      "is in NO_REQUESTS but sent requests: remove NO_REQUESTS.tool",
    ]);
  });

  test("each enum value a run passes must reach one of that run's own requests: its path, query or body", () => {
    // identityType and approvers[].type take the same values, as in admin_create_access_request_rule.
    const shape = {
      identityType: z.enum(["USER", "GROUP"]),
      approvers: z.array(z.object({ type: z.enum(["USER", "GROUP"]) })).optional(),
      items: z.array(z.object({ kind: z.literal("K") })).optional(),
    };
    const post = (url: string, body?: unknown): SentRequest => ({ method: "POST", url: `${BASE_URL}${url}`, body });
    const labels: Record<string, string> = { required: "the required arguments", all: "all arguments" };
    // As argSets makes them: every run but the required, all and ARG_OVERRIDES runs is an alternative.
    const ran = (key: string, args: Body, requests: SentRequest[], more: Partial<ToolRun> = {}): ToolRun => {
      const label = labels[key] ?? `all arguments with ${key}`;
      const alternative = key in labels || more.extra !== undefined ? undefined : key;
      return { key, label, alternative, args, requests, isError: false, text: "{}", ...more };
    };
    const sentAsGiven = (args: Body) => ran(JSON.stringify(args), args, [post("/api/x", args)]);
    const userGroup = { identityType: "USER", approvers: [{ type: "GROUP" }] };
    const passing = [
      sentAsGiven({ identityType: "USER", approvers: [{ type: "USER" }], items: [{ kind: "K" }] }),
      sentAsGiven(userGroup),
      // In the path or the query counts.
      ran("identityType GROUP", { identityType: "GROUP" }, [post("/api/x/GROUP?approver=USER")]),
    ];
    assert.deepEqual(reachProblems("tool", shape, passing), []);
    const dropsApprovers = [post("/api/x", { identityType: "USER", approvers: [] })];
    const problems = reachProblems("tool", shape, [
      ...passing,
      // A value the run doesn't pass may come back from an answer.
      ran("all", { identityType: "USER" }, [post("/api/x", userGroup)]),
      // GROUP reaches Satori in other runs (from identityType, from approvers, read back from an answer), but
      // not in these runs, each of which passes it: the required arguments, an alternative, its twin with every
      // field, and an ARG_OVERRIDES run.
      ran("required", { identityType: "GROUP" }, [post("/api/x", { identityType: "USER" })]),
      ran("approvers[].type GROUP", userGroup, dropsApprovers),
      ran(`approvers[].type GROUP${ALL_FIELDS}`, userGroup, dropsApprovers),
      ran("approvers from a group", userGroup, dropsApprovers, { extra: "approvers from a group" }),
      // A number run may send what it likes; a run that failed or sent nothing is reported as such.
      ran("lowest numbers", { identityType: "GROUP" }, [post("/api/x")], { numbers: true }),
      ran("flag true", userGroup, [post("/api/x")], { isError: true }),
      ran("flag false", userGroup, []),
    ]);
    const unsent = (label: string, value: string, path: string) =>
      `with ${label}: passes ${value} at ${path}, but none of its requests carries it; fix the tool, or, with the ` +
      "reason, list it in UNSENT_VALUES.tool if the tool never sends it, or the field that holds it in " +
      "IGNORED_BESIDE.tool if the tool ignores that field beside another";
    assert.deepEqual(problems, [
      unsent("the required arguments", "GROUP", "identityType"),
      unsent("all arguments with approvers[].type GROUP", "GROUP", "approvers[].type"),
      unsent(`all arguments with approvers[].type GROUP${ALL_FIELDS}`, "GROUP", "approvers[].type"),
      unsent("all arguments with approvers from a group", "GROUP", "approvers[].type"),
    ]);
    // Every value must be passed by some run, from the argument that takes it.
    const unpassed = (value: string, path: string) =>
      `no run passes ${value} at ${path}: make a run that does (alternatives come from ` +
      "tests/support/tool-harness.ts; ARG_OVERRIDES.tool.runs adds others), or list it in UNSENT_VALUES.tool if " +
      "the tool never sends it, with the reason";
    assert.deepEqual(reachProblems("tool", shape, [sentAsGiven(userGroup)]), [
      unpassed("GROUP", "identityType"),
      unpassed("USER", "approvers[].type"),
      unpassed("K", "items[].kind"),
    ]);
    // UNSENT_VALUES lets a value off, until a run sends it.
    const saml = "admin_update_azure_saml_idp";
    const listed = reachProblems(saml, tools.get(saml)!.shape, [
      ran("all", { allowClearing: ["providerLoginUrl"] }, [post("/api/x", { clear: ["providerLoginUrl"] })]),
    ]);
    assert.deepEqual(
      listed.filter((p) => !p.startsWith("no run passes")),
      [`UNSENT_VALUES.${saml} lists providerLoginUrl, which a run sends: remove it`]
    );
  });

  test("a field the tool ignores beside the one that wins needn't reach Satori, and only there", () => {
    const fields = { "items[].legacy": "path", top: "other" };
    const args = {
      items: [
        { path: ["p"], legacy: { type: "A" } },
        { path: ["p"], legacy: null },
        { path: [], legacy: { type: "B" } },
        { path: null, legacy: { type: "C" } },
        { legacy: { type: "D" } },
      ],
      top: "T",
      other: "O",
    };
    assert.deepEqual(withoutIgnored(fields, args), {
      args: {
        items: [
          { path: ["p"] },
          { path: ["p"] },
          { path: [], legacy: { type: "B" } },
          { path: null, legacy: { type: "C" } },
          { legacy: { type: "D" } },
        ],
        other: "O",
      },
      dropped: true,
    });
    assert.equal(args.items[0].legacy?.type, "A", "withoutIgnored changed the arguments it was given");
    assert.deepEqual(withoutIgnored(fields, { items: [{ legacy: { type: "D" } }], top: "T" }).dropped, false);
    // The dataset tools: a deprecated location's type beside a locationPath needn't be sent, one without must be.
    const dataset = "admin_create_dataset";
    const { shape } = tools.get(dataset)!;
    const unsent = (includeLocations: Body[], sent: Body[]) => {
      const requests = [{ method: "POST", url: `${BASE_URL}/api/v1/dataset`, body: { includeLocations: sent } }];
      const args = { includeLocations };
      const all: ToolRun = { key: "all", label: "all arguments", args, requests, isError: false, text: "" };
      return reachProblems(dataset, shape, [all]).filter((p) => p.startsWith("with "));
    };
    const path = [{ name: "orders", type: "TABLE" }];
    const mysql = { type: "MYSQL_LOCATION", db: "sales" };
    assert.deepEqual(unsent([{ dataStoreId: "d", locationPath: path, location: mysql }], [{ locationPath: path }]), []);
    assert.deepEqual(unsent([{ dataStoreId: "d", location: mysql }], [{ dataStoreId: "d" }]), [
      "with all arguments: passes MYSQL_LOCATION at includeLocations[].location.type, but none of its requests " +
        `carries it; fix the tool, or, with the reason, list it in UNSENT_VALUES.${dataset} if the tool never sends ` +
        `it, or the field that holds it in IGNORED_BESIDE.${dataset} if the tool ignores that field beside another`,
    ]);
  });

  test("an override, a run of its own or an ignored field that changes nothing fails as stale", async () => {
    const shape = {
      used: z.number().optional(),
      unused: z.number().optional(),
      gone: z.number().optional(),
      flag: z.boolean().optional(),
      items: z
        .array(
          z.object({ path: z.array(z.string()).optional(), legacy: z.string().optional(), note: z.string().optional() })
        )
        .optional(),
    };
    const raw = { gone: 5, flag: false, items: [{ path: ["p"], legacy: "L", note: "N" }] };
    const o = {
      args: { used: 1, unused: 2 },
      all: { flag: false },
      alternatives: { "flag true": { gone: undefined, unused: undefined } },
      runs: { more: { used: 9 }, "nothing new": { unused: 7 } },
      reason: "made up",
    };
    const flag = { key: "flag true", label: "all arguments with flag true", alternative: "flag true" };
    const sets: ArgSet[] = [
      { key: "required", label: "the required arguments", base: "required", raw: {} },
      { key: "all", label: "all arguments", base: "all", raw },
      { ...flag, base: "all", raw, pinned: { flag: true } },
      ...Object.entries(o.runs).map(
        ([extra, pinned]): ArgSet => ({ key: extra, label: extra, base: "all", raw, extra, pinned })
      ),
    ];
    // The tool ignores `unused`, sends `flag` as it is (so the "all" override changes nothing), and sends an
    // item's legacy only without a path, its note always; whether it reads the answer is up to the test.
    const ignored = { "items[].legacy": "path", "items[].note": "path", "items[].other": "path" };
    const tool = (readsAnswer: boolean) => {
      const call = (set: ArgSet, skip?: Skip, unpass?: string): ToolRun => {
        const given = withOverrides("tool", shape, set, skip, o);
        const fields = Object.fromEntries(Object.entries(ignored).filter(([f]) => f === unpass));
        const args = withoutIgnored(fields, given).args;
        const items = (args.items as Body[] | undefined)?.map(({ legacy, ...rest }) =>
          rest.path ? rest : { ...rest, legacy }
        );
        const answer = readsAnswer && skip?.part !== "response";
        const body = { used: args.used, gone: args.gone, flag: args.flag, items, answer };
        const requests = [{ method: "POST", url: `${BASE_URL}/api/x`, body }];
        const { key, label, alternative, extra } = set;
        return { key, label, alternative, extra, args, requests, isError: false, text: "{}" };
      };
      const runs = sets.map((set) => call(set));
      const rerun: Rerun = async (again, { skip, unpass }) => again.map((set) => call(set, skip, unpass));
      return { runs, rerun };
    };
    const { runs, rerun } = tool(true);
    assert.deepEqual(await overrideProblems("tool", sets, runs, rerun, { args: o, response: true, ignored }), [
      "ARG_OVERRIDES.tool (args) sets unused, which changes nothing this tool sends or returns: remove it",
      "ARG_OVERRIDES.tool (all) sets flag, which changes nothing this tool sends or returns: remove it",
      "ARG_OVERRIDES.tool (alternatives: flag true) sets unused, which changes nothing this tool sends or returns: " +
        "remove it",
      'ARG_OVERRIDES.tool.runs["nothing new"] sends what all arguments send: remove it',
      'IGNORED_BESIDE.tool.fields["items[].note"]: with all arguments, the tool sends something else without ' +
        "items[].note, so it doesn't ignore it: remove it",
      'IGNORED_BESIDE.tool.fields["items[].other"]: no run passes items[].other beside path: remove it',
    ]);
    const unread = tool(false);
    const generated = (_: unknown, i: number) => sets[i].extra === undefined;
    const responseOnly = { args: undefined, response: true, ignored: {} };
    const problems = await overrideProblems(
      "tool",
      sets.filter(generated),
      unread.runs.filter(generated),
      unread.rerun,
      responseOnly
    );
    assert.deepEqual(problems, ["RESPONSE_OVERRIDES.tool changes nothing this tool sends or returns: remove it"]);
  });

  test("an alternative left out as a repeat must send what the run it repeats sends", async () => {
    const located = (type: string) => ({ items: [{ path: ["p"], legacy: { type } }] });
    const set = (key: string, raw: Body, same?: string): ArgSet => {
      const label = key === "all" ? "all arguments" : `all arguments with ${key}`;
      return { key, label, base: "all", raw, alternative: key === "all" ? undefined : key, same };
    };
    const planned = [
      set("all", located("A")),
      set("items[].legacy.type B", located("B"), "all"),
      set("items[].legacy.type C", located("C"), "all"),
      // The very arguments of the run it repeats: nothing to show, even from a tool that sends a fresh value.
      set("flag true", { ...located("A"), flag: true }),
      set("flag true again", { ...located("A"), flag: true }, "flag true"),
      set("items[].legacy.type D", located("D"), "gone"),
      // Marked as a repeat of all arguments, though it differs in a field the tool doesn't ignore.
      set("items[].path q", { items: [{ path: ["q"], legacy: { type: "A" } }] }, "all"),
    ];
    // The tool sends an item's path, and its legacy location only without one, except a C location; and a fresh
    // value where flag is true.
    const call = (s: ArgSet): ToolRun => {
      const items = (s.raw.items as { path: string[]; legacy: Body }[]).map(({ path, legacy }) =>
        legacy.type === "C" ? { path, legacy } : { path }
      );
      const body = { items, fresh: s.raw.flag ? randomUUID() : undefined };
      const requests = [{ method: "POST", url: `${BASE_URL}/api/x`, body }];
      return { key: s.key, label: s.label, args: s.raw, requests, isError: false, text: "{}" };
    };
    const runs = planned.filter((s) => s.same === undefined).map(call);
    const rerun: Rerun = async (again) => again.map(call);
    // The fields the tool ignores, as its IGNORED_BESIDE entry would give them: the repeats of all arguments
    // differ from it only there, and are compared all the same.
    const ignored = { "items[].legacy": "path" };
    assert.deepEqual(await repeatProblems("tool", planned, runs, rerun, ignored), [
      "IGNORED_BESIDE.tool: with all arguments with items[].legacy.type C, the tool sends something else than " +
        "with all arguments, whose arguments differ only in the fields this entry names, so it doesn't ignore " +
        "them there (that alternative isn't run with the others for this reason): fix the tool, or take the " +
        "field out",
      'with all arguments with items[].legacy.type D: repeats a run "gone" there is none of',
      "with all arguments with items[].path q: left out as a repeat of all arguments, but its arguments differ " +
        "in more than the fields IGNORED_BESIDE.tool names",
    ]);

    // Without them, the fields are the tool's IGNORED_BESIDE entry: a dataset tool that sends a deprecated
    // location beside its path, here a C one, is found as above.
    const dataset = "admin_create_dataset";
    assert.deepEqual(IGNORED_BESIDE[dataset].fields["includeLocations[].location"], "locationPath");
    const at = (type: string) => ({ includeLocations: [{ dataStoreId: "s-1", locationPath: [{ name: "p" }], location: { type } }] });
    const locPlanned = [
      set("all", at("A")),
      set("includeLocations[].location.type B", at("B"), "all"),
      set("includeLocations[].location.type C", at("C"), "all"),
    ];
    const locCall = (s: ArgSet): ToolRun => {
      const locations = (s.raw.includeLocations as Body[]).map(({ dataStoreId, locationPath, location }) =>
        (location as Body).type === "C" ? { dataStoreId, locationPath, location } : { dataStoreId, locationPath }
      );
      const requests = [{ method: "POST", url: `${BASE_URL}/api/x`, body: { includeLocations: locations } }];
      return { key: s.key, label: s.label, args: s.raw, requests, isError: false, text: "{}" };
    };
    const locRuns = locPlanned.filter((s) => s.same === undefined).map(locCall);
    assert.deepEqual(await repeatProblems(dataset, locPlanned, locRuns, async (again) => again.map(locCall)), [
      `IGNORED_BESIDE.${dataset}: with all arguments with includeLocations[].location.type C, the tool sends ` +
        "something else than with all arguments, whose arguments differ only in the fields this entry names, so it " +
        "doesn't ignore them there (that alternative isn't run with the others for this reason): fix the tool, or " +
        "take the field out",
    ]);
  });

  test("an answer that holds one of each kind must have each sent back", () => {
    const group = "admin_update_group";
    const { shape } = tools.get(group)!;
    const kept = (types: string[]): ToolRun[] => [
      {
        key: "required",
        label: "the required arguments",
        args: { id: "g" },
        requests: [
          { method: "GET", url: `${BASE_URL}/api/v1/directory/group/g` },
          { method: "PUT", url: `${BASE_URL}/api/v1/directory/group/g`, body: { members: types.map((type) => ({ type })) } },
        ],
        isError: false,
        text: "{}",
      },
    ];
    assert.deepEqual(readBackProblems(group, shape, kept(["USERNAME", "IDP_GROUP", "DB_ROLE", "DIRECTORY_GROUP"])), []);
    assert.deepEqual(readBackProblems(group, shape, kept(["USERNAME", "DB_ROLE"])), [
      `with the required arguments: sent no members[].type IDP_GROUP back; RESPONSE_OVERRIDES.${group} should ` +
        "answer with one of each members[].type, and the tool keep each",
      `with the required arguments: sent no members[].type DIRECTORY_GROUP back; RESPONSE_OVERRIDES.${group} should ` +
        "answer with one of each members[].type, and the tool keep each",
    ]);
  });
});

/**
 * The argument generator (tests/support/tool-harness.ts) on a made-up
 * schema, and the runs it makes for the tools, so it can't quietly stop
 * making some.
 */
describe("the arguments each tool is called with", () => {
  const shape = {
    name: z.string(),
    flag: z.boolean().optional(),
    level: z.enum(["LOW", "HIGH"]).optional(),
    levels: z.array(z.enum(["A", "B"])).optional(),
    approvers: z
      .array(
        z
          .object({ type: z.enum(["USER", "MANAGER"]), id: z.string().optional() })
          .refine((a) => a.type === "MANAGER" || a.id !== undefined)
      )
      .optional(),
    members: z
      .array(
        z.discriminatedUnion("type", [
          z.object({ type: z.literal("USERNAME"), name: z.string() }),
          z.object({ type: z.literal("DB_ROLE"), name: z.string(), dsType: z.enum(["SNOWFLAKE", "MYSQL"]) }),
        ])
      )
      .optional(),
    window: z
      .object({
        frequency: z.object({ type: z.enum(["WEEKLY", "MONTHLY"]), day: z.number().int().min(1).max(7).optional() }),
      })
      .optional(),
    target: z.union([z.string(), z.object({ id: z.string() })]).optional(),
    labels: z.record(z.string(), z.enum(["X", "Y"])).optional(),
    parent: z.string().nullish(),
    rules: z.array(z.object({ ipRanges: z.array(z.string()), note: z.string().nullable().optional() })).optional(),
  };

  test("one alternative per flag, null, enum value and union option, at any depth", () => {
    assert.deepEqual(rawArgs(shape, "all"), {
      name: "fake-name",
      flag: false,
      level: "LOW",
      levels: ["A"],
      approvers: [{ type: "USER", id: "fake-id" }],
      members: [{ type: "USERNAME", name: "fake-name" }],
      window: { frequency: { type: "WEEKLY", day: 1 } },
      target: "fake-target",
      labels: { "fake-labels-key": "X" },
      parent: "fake-parent",
      rules: [{ ipRanges: ["fake-ipRanges"], note: "fake-note" }],
    });
    assert.deepEqual(
      alternatives(shape).map((a) => [a.name, a.key, a.value]),
      [
        ["flag true", "flag", true],
        ["level HIGH", "level", "HIGH"],
        ["levels [A, B]", "levels", ["A", "B"]],
        // Inside an object: with the required fields only, and again with every field.
        ["approvers[].type MANAGER", "approvers", [{ type: "MANAGER" }]],
        [`approvers[].type MANAGER${ALL_FIELDS}`, "approvers", [{ type: "MANAGER", id: "fake-id" }]],
        // A union option whole, and what changes inside it.
        ["members[].type DB_ROLE", "members", [{ type: "DB_ROLE", name: "fake-name", dsType: "SNOWFLAKE" }]],
        ["members[](type DB_ROLE).dsType MYSQL", "members", [{ type: "DB_ROLE", name: "fake-name", dsType: "MYSQL" }]],
        ["window.frequency.type MONTHLY", "window", { frequency: { type: "MONTHLY" } }],
        [`window.frequency.type MONTHLY${ALL_FIELDS}`, "window", { frequency: { type: "MONTHLY", day: 1 } }],
        ["target option 2", "target", { id: "fake-id" }],
        ["labels.* Y", "labels", { "fake-labels-key": "Y" }],
        // Null where the schema takes it, at any depth.
        ["parent null", "parent", null],
        ["rules[].note null", "rules", [{ ipRanges: ["fake-ipRanges"], note: null }]],
      ]
    );
  });

  test("every enum and literal value is found, at any depth", () => {
    assert.deepEqual(
      enumValues(shape).map(({ path, value }) => `${path} ${value}`),
      [
        "level LOW",
        "level HIGH",
        "levels[] A",
        "levels[] B",
        "approvers[].type USER",
        "approvers[].type MANAGER",
        "members[].type USERNAME",
        "members[].type DB_ROLE",
        "members[].dsType SNOWFLAKE",
        "members[].dsType MYSQL",
        "window.frequency.type WEEKLY",
        "window.frequency.type MONTHLY",
        "labels.* X",
        "labels.* Y",
      ]
    );
  });

  test("the enum and literal values a set of arguments passes are found, each at its path", () => {
    const args = {
      ...rawArgs(shape, "all"),
      level: undefined,
      members: [{ type: "DB_ROLE", name: "fake-name", dsType: "MYSQL" }],
      parent: null,
    };
    assert.deepEqual(
      passedValues(shape, args).map(({ path, value }) => `${path} ${value}`),
      [
        "levels[] A",
        "approvers[].type USER",
        "members[].type DB_ROLE",
        "members[].dsType MYSQL",
        "window.frequency.type WEEKLY",
        "labels.* X",
      ]
    );
    // A value two options of a union fit is read as the first, as zod parses it.
    const either = { target: z.union([z.object({ a: z.enum(["X"]) }), z.object({ b: z.enum(["Y"]) })]) };
    assert.deepEqual(passedValues(either, { target: { a: "X", b: "Y" } }), [{ path: "target.a", value: "X" }]);
  });

  test("the number runs set each number to the limits its schema takes, or a fraction", () => {
    const numbers = {
      page: z.number().int().min(0).max(100).optional(),
      count: z.number().int().optional(),
      ratio: z.number().positive().max(2).optional(),
      size: z.number().optional(),
    };
    const fill = (n: NumberFill) => rawArgs(numbers, "all", { numbers: n });
    assert.deepEqual(fill("default"), { page: 1, count: 1, ratio: 1, size: 1 });
    assert.deepEqual(fill("lowest"), { page: 0, count: Number.MIN_SAFE_INTEGER, ratio: 0.5, size: Number.MIN_SAFE_INTEGER });
    assert.deepEqual(fill("highest"), { page: 100, count: Number.MAX_SAFE_INTEGER, ratio: 2, size: Number.MAX_SAFE_INTEGER });
    assert.deepEqual(fill("fraction"), { page: 1, count: 1, ratio: 1.5, size: 1.5 });
    const numberRuns = (name: string) =>
      Object.fromEntries(
        argSets(name, tools.get(name)!.shape)
          .filter((s) => s.numbers)
          .map((s) => [s.key, s.raw])
      );
    const pages = numberRuns("admin_list_datasets");
    assert.deepEqual(Object.keys(pages), ["lowest numbers", "highest numbers"]);
    assert.deepEqual([pages["lowest numbers"].page, pages["highest numbers"].page], [0, 2 ** 31 - 1]);
    assert.equal(numberRuns("user_execute_query")["fractional numbers"]?.maxRows, 1.5);
  });

  test("the tools get a run for each kind of nested argument", () => {
    const wanted: Record<string, string[]> = {
      admin_create_group: ["members[].type IDP_GROUP", "members[].type DB_ROLE", "members[].type DIRECTORY_GROUP"],
      admin_create_access_request_rule: [
        "approvers[].type GROUP",
        "approvers[].type DIRECTORY",
        "approvers[].type MANAGER",
        "identityType EVERYONE",
      ],
      admin_create_dataset: [
        "includeLocations[].locationPath[].type COLUMN",
        "deprecated includeLocations",
        "deprecated excludeLocations",
      ],
      admin_create_custom_classifier: ["config.type CUSTOM", `config.type CUSTOM${ALL_FIELDS}`, "config.type NON_AUTOMATIC"],
      admin_update_dac_upgrade_config: [
        "upgradeConfig.type AUTO",
        "upgradeConfig.type SELECTIVE",
        "upgradeConfig(type AUTO).maintenanceWindow.frequency.type MONTHLY",
      ],
      // Null where an argument takes it, which no request may carry: the spec marks no field nullable.
      admin_update_custom_category: ["parentNode null"],
      admin_update_data_store: ["networkPolicy.name null", "networkPolicy.allowedRules[].note null"],
      admin_update_security_policy: ["profiles null", "profiles.masking null"],
      admin_update_dataset: ["includeLocations[].locationPath null", "excludeLocations[].locationPath[].type null"],
    };
    const missing = Object.entries(wanted).flatMap(([name, keys]) => {
      const made = argSets(name, tools.get(name)!.shape)
        .filter((s) => s.same === undefined)
        .map((s) => s.key);
      return keys.filter((k) => !made.includes(k)).map((k) => `${name} has no run "${k}"`);
    });
    assert.deepEqual(missing, []);
    // Alternatives that change only what the tool ignores (IGNORED_BESIDE) repeat an earlier run, and aren't run
    // with the others: a deprecated location's type, or null, beside a locationPath, and a path part type's twin,
    // whose every field adds only that location. Each must send what the run it repeats sends.
    const dataset = "admin_create_dataset";
    const repeats = new Map(argSets(dataset, tools.get(dataset)!.shape).map((s) => [s.key, s.same ?? "(run)"]));
    const pathType = "includeLocations[].locationPath[].type COLUMN";
    const expectedRepeats = [
      ["includeLocations[].location.type MYSQL_LOCATION", "all"],
      ["excludeLocations[].location.type S3_LOCATION", "all"],
      [`includeLocations[].location null${ALL_FIELDS}`, "all"],
      [`${pathType}${ALL_FIELDS}`, pathType],
      [pathType, "(run)"],
    ];
    assert.deepEqual(
      expectedRepeats.map(([key]) => [key, repeats.get(key)]),
      expectedRepeats
    );
    // A rule for EVERYONE is sent without an identity: ARG_OVERRIDES gives one to every other run only.
    for (const name of ["admin_create_access_request_rule", "admin_create_self_service_rule"]) {
      const { shape } = tools.get(name)!;
      const everyone = argSets(name, shape).find((s) => s.key === "identityType EVERYONE")!;
      assert.equal(withOverrides(name, shape, everyone).identity, undefined, `${name}: the EVERYONE run passes an identity`);
    }
  });
});

describe("working out who the caller is", () => {
  test("working out the caller's ID must ask Satori", () => {
    const probe: SentRequest = { method: "GET", url: `${BASE_URL}/api/users/me` };
    const id = "looking up the caller's ID";
    assert.deepEqual(lookupProblems("id", id, []), [`${id}: sent no request`]);
    assert.deepEqual(lookupProblems("id", id, [probe]), []);
    // The email may be in the token's claims, or found by the ID step.
    assert.deepEqual(lookupProblems("email", "looking up the caller's email", []), []);
  });

  for (const [token, { claims, deviations = {} }] of Object.entries(IDENTITY_LOOKUPS)) {
    test(`from a token with ${token}`, NEEDS_SPEC, async () => {
      const lookup = newClient(claims);
      const steps: Record<LookupStep, { label: string; call: () => Promise<unknown> }> = {
        id: { label: "looking up the caller's ID", call: () => lookup.getCurrentUserId() },
        email: { label: "looking up the caller's email", call: () => lookup.getCurrentUserEmail() },
      };
      const found: { key: string; label: string; violations: string[] }[] = [];
      const problems: string[] = [];
      for (const [key, { label, call }] of Object.entries(steps)) {
        const requests: SentRequest[] = [];
        current = requests;
        installStubs();
        try {
          // The lookup may end without an answer (the spec-built users don't match
          // every token); only its requests matter here.
          await call().catch(() => undefined);
        } finally {
          restoreStubs();
          current = null;
        }
        problems.push(...lookupProblems(key as LookupStep, label, requests));
        found.push({ key, label, violations: violations(requests) });
      }
      problems.push(...againstPinned(found, deviations, `IDENTITY_LOOKUPS[${JSON.stringify(token)}].deviations`));
      if (problems.length > 0) assert.fail(`- ${problems.join("\n- ")}`);
    });
  }
});

/**
 * The checker itself, on requests made up here, so it can't quietly start
 * accepting what the spec doesn't have.
 */
describe("the spec checker", () => {
  const check = (method: string, pathAndQuery: string, body?: unknown, contentType?: string) =>
    spec.check({ method, url: `${BASE_URL}${pathAndQuery}`, body, contentType });

  test("a request the spec documents passes", NEEDS_SPEC, () => {
    assert.deepEqual(check("GET", "/api/v1/data-access-rule?accountId=a&datasetId=d1&datasetId=d2&type=SELF_SERVICE&page=0"), []);
    assert.deepEqual(check("POST", "/api/v1/masking?accountId=a", { name: "n", maskConfigs: [{}] }, "application/json"), []);
  });

  test("an unknown path or method is reported", NEEDS_SPEC, () => {
    assert.deepEqual(check("GET", "/api/v1/no-such-path"), ["GET /api/v1/no-such-path: no path in the spec matches"]);
    assert.deepEqual(check("POST", "/api/v1/dataset/x"), [
      "POST /api/v1/dataset/{id}: the spec has no POST on this path (it has GET, PUT, DELETE)",
    ]);
  });

  test("a concrete path wins over a template, and only then does the method choose", NEEDS_SPEC, () => {
    const template = (method: string, p: string) => spec.match(method, p)?.template;
    assert.equal(template("GET", "/api/v1/security-policies/statistics"), "/api/v1/security-policies/statistics");
    assert.equal(template("GET", "/api/v1/security-policies/x"), "/api/v1/security-policies/{id}");
    assert.deepEqual(check("DELETE", "/api/v1/masking/templates"), [
      "DELETE /api/v1/masking/templates: the spec has no DELETE on this path (it has GET)",
    ]);
    assert.deepEqual(check("DELETE", "/api/v1/security-policies/statistics"), [
      "DELETE /api/v1/security-policies/statistics: the spec has no DELETE on this path (it has GET)",
    ]);
    // Templates of the same shape, with as many literal segments, are told apart by method.
    assert.equal(template("POST", "/api/network-access-policy/x"), "/api/network-access-policy/{accountId}");
    assert.equal(template("PUT", "/api/network-access-policy/x"), "/api/network-access-policy/{id}");
    assert.equal(template("POST", "/api/identity-providers/x/saml/azure"), "/api/identity-providers/{accountId}/saml/azure");
    assert.equal(template("PUT", "/api/identity-providers/x/saml/azure"), "/api/identity-providers/{providerId}/saml/azure");
  });

  test("a parameter that carries the account's ID must be it", NEEDS_SPEC, () => {
    const account = { accountId: "acct" };
    const at = (method: string, p: string) => spec.check({ method, url: `${BASE_URL}${p}` }, account);
    const create = (id: string) =>
      spec.check({ method: "POST", url: `${BASE_URL}/api/network-access-policy/${id}`, body: { name: "n" } }, account);
    assert.deepEqual(create("acct"), []);
    assert.deepEqual(create("policy-1"), [
      'POST /api/network-access-policy/{accountId}: path parameter accountId is "policy-1", not the account\'s ID',
    ]);
    assert.deepEqual(at("GET", "/api/v1/dataset?accountId=other"), [
      'GET /api/v1/dataset: query parameter accountId is "other", not the account\'s ID',
    ]);
    assert.deepEqual(at("GET", "/api/accounts/acct/theme"), []);
    assert.deepEqual(at("GET", "/api/accounts/someone-else/theme"), [
      'GET /api/accounts/{id}/theme: path parameter id is "someone-else", not the account\'s ID',
    ]);
    // {id} elsewhere is a record's id.
    assert.deepEqual(at("GET", "/api/v1/dataset/d1"), []);
  });

  test("query names, required parameters, enums, types, ranges and repeats are checked", NEEDS_SPEC, () => {
    const at = "GET /api/v1/asset/{accountId}/direct-children";
    assert.deepEqual(check("GET", "/api/v1/asset/a/direct-children?parentIds=p"), [
      `${at}: query parameter parentIds is not in the spec`,
      `${at}: required query parameter dataStoreId is missing`,
    ]);
    const assetTypes = spec
      .parameters(spec.match("GET", "/api/v1/asset/a/direct-children")!, "query")
      .get("assetType")!.schema!.items!.enum!;
    assert.deepEqual(
      check(
        "GET",
        "/api/v1/asset/a/direct-children?dataStoreId=d&dataStoreId=e&page=x" +
          "&assetType=TABLE&assetType=TABEL&calculateTotalCount=yes"
      ),
      [
        `${at}: query parameter dataStoreId is sent 2 times but takes one value`,
        `${at}: query parameter page is "x", not an integer`,
        `${at}: query parameter assetType is "TABEL", not one of ${assetTypes.join(", ")}`,
        `${at}: query parameter calculateTotalCount is "yes", not true or false`,
      ]
    );
    const query = "GET /api/data-flow/{accountId}/query";
    assert.deepEqual(check("GET", "/api/data-flow/a/query?from=1&to=2&page=-1&pageSize=5000"), [
      `${query}: query parameter page is -1, below its minimum 0`,
      `${query}: query parameter pageSize is 5000, above its maximum 1000`,
    ]);
    assert.deepEqual(check("GET", "/api/data-flow/a/query?from=1.5&to=2&page=0.5"), [
      `${query}: query parameter from is "1.5", not an integer`,
      `${query}: query parameter page is "0.5", not an integer`,
    ]);
    // page is int32 in the spec; from is int64.
    assert.deepEqual(check("GET", `/api/data-flow/a/query?from=${Number.MAX_SAFE_INTEGER}&to=2&page=2147483648`), [
      `${query}: query parameter page is 2147483648, above the int32 maximum 2147483647`,
    ]);
    assert.deepEqual(check("POST", "/api/network-access-policy/assign/p/everyone/m"), [
      'POST /api/network-access-policy/assign/{id}/{type}/{memberId}: path parameter type is "everyone", not one of management, datastore',
    ]);
  });

  test("where a body may, must and mustn't be sent is checked, and its Content-Type", NEEDS_SPEC, () => {
    assert.deepEqual(check("DELETE", "/api/v1/dataset/x", { force: true }), [
      "DELETE /api/v1/dataset/{id}: a request body was sent, but the spec takes none here",
    ]);
    // The spec marks this body required.
    assert.deepEqual(check("PUT", "/api/v1/dataset/x"), [
      "PUT /api/v1/dataset/{id}: the spec requires a request body and none was sent",
    ]);
    // The spec doesn't mark this one required, but a write that takes a body must send one.
    assert.deepEqual(check("PUT", "/api/v1/directory/group/g"), [
      "PUT /api/v1/directory/group/{id}: the spec takes a request body here and none was sent",
    ]);
    // An optional DELETE body may be left out.
    assert.deepEqual(check("DELETE", "/api/data-access-request/r"), []);
    assert.deepEqual(check("PUT", "/api/v1/directory/group/g", { name: "n" }, "text/plain"), [
      "PUT /api/v1/directory/group/{id}: the body is sent as text/plain, but the spec takes application/json",
    ]);
    assert.deepEqual(check("PUT", "/api/v1/directory/group/g", { name: "n" }, ""), [
      "PUT /api/v1/directory/group/{id}: the body is sent without a Content-Type, but the spec takes application/json",
    ]);
  });

  test("body fields are checked at every depth: names, required fields, types and enums", NEEDS_SPEC, () => {
    assert.deepEqual(check("POST", "/api/v1/masking?accountId=a", { name: "n", maskConfig: [] }), [
      "POST /api/v1/masking: body.maskConfig is not in the request schema",
      "POST /api/v1/masking: body.maskConfigs is required by the request schema and was not sent",
    ]);
    assert.deepEqual(check("PUT", "/api/v1/dataset/x", [{ name: "n" }]), [
      "PUT /api/v1/dataset/{id}: body is an array, but the spec takes an object",
    ]);
    const group = "PUT /api/v1/directory/group/{id}";
    const members = (m: unknown) => check("PUT", "/api/v1/directory/group/g", { name: "n", members: m });
    assert.deepEqual(members([{ type: "USERNAME", name: "someone@example.com" }]), []);
    assert.deepEqual(members(["someone@example.com"]), [
      `${group}: body.members[] is the string "someone@example.com", but the spec takes an object`,
    ]);
    assert.deepEqual(members([{ type: "username", name: "a" }]), [
      `${group}: body.members[].type is "username", not one of USERNAME, IDP_GROUP, DB_ROLE, DIRECTORY_GROUP`,
    ]);
    // email belongs to USERNAME members only.
    assert.deepEqual(members([{ type: "USERNAME", name: "a", email: "a@example.com" }]), []);
    assert.deepEqual(members([{ type: "DB_ROLE", name: "a", email: "a@example.com" }]), [
      `${group}: body.members[].email is not in the request schema`,
    ]);
    assert.deepEqual(members({ type: "USERNAME", name: "a" }), [`${group}: body.members is an object, but the spec takes an array`]);
    const dataset = "PUT /api/v1/dataset/{id}";
    const ds = { name: "n", ownersIds: [], includeLocations: [], excludeLocations: [] };
    assert.deepEqual(check("PUT", "/api/v1/dataset/x", { ...ds, permissionsEnabled: "true" }), [
      `${dataset}: body.permissionsEnabled is the string "true", but the spec takes a boolean`,
    ]);
    assert.deepEqual(check("PUT", "/api/v1/dataset/x", { ...ds, name: 7 }), [
      `${dataset}: body.name is the number 7, but the spec takes a string`,
    ]);
    assert.deepEqual(check("PUT", "/api/users/u/profile", { firstName: "", lastName: null }), [
      'PUT /api/users/{id}/profile: body.firstName is "", shorter than its minimum length 1',
      "PUT /api/users/{id}/profile: body.lastName is null, but the spec takes a string",
    ]);
    assert.deepEqual(check("POST", "/api/v1/masking?accountId=a", { name: "n", maskConfigs: [] }), [
      "POST /api/v1/masking: body.maskConfigs has 0 items, fewer than its minimum 1",
    ]);
    const token = (expirationTime: string) => check("PUT", "/api/dac-access-token/t", { name: "n", expirationTime });
    assert.deepEqual(token("2026-01-31T09:00:00Z"), []);
    assert.deepEqual(token("2026-01-31T09:00:00.000+02:00"), []);
    assert.deepEqual(token("2026-01-31T09:00:00"), [
      'PUT /api/dac-access-token/{id}: body.expirationTime is "2026-01-31T09:00:00", not an RFC 3339 date-time (2026-01-31T09:00:00Z)',
    ]);
  });

  test("a body number must be whole where the spec takes an integer, and in range", NEEDS_SPEC, () => {
    const p = "/api/v1/data-access-controllers/d/upgrade-config";
    const at = "PUT /api/v1/data-access-controllers/{id}/upgrade-config";
    const auto = (duration: number, day: unknown = "SUN") => ({
      type: "AUTO",
      maintenanceWindow: { frequency: { type: "WEEKLY", day }, startTime: "02:00", duration },
    });
    assert.deepEqual(check("PUT", p, auto(8)), []);
    assert.deepEqual(check("PUT", p, auto(8.5)), [
      `${at}: body.maintenanceWindow.duration is the number 8.5, but the spec takes an integer`,
    ]);
    // duration is int32, with no minimum or maximum of its own.
    assert.deepEqual(check("PUT", p, auto(2 ** 31)), [
      `${at}: body.maintenanceWindow.duration is 2147483648, above the int32 maximum 2147483647`,
    ]);
    assert.deepEqual(check("PUT", p, auto(-(2 ** 31) - 1)), [
      `${at}: body.maintenanceWindow.duration is -2147483649, below the int32 minimum -2147483648`,
    ]);
    assert.deepEqual(check("PUT", p, auto(-(2 ** 31))), []);
    // unusedDaysUntilRevocation has a maximum of 180 in the spec.
    const rule = (days: number) =>
      check("PUT", "/api/v1/data-access-rule/self-service/r", {
        accessLevel: "READ_ONLY",
        timeLimit: { shouldExpire: false },
        unusedTimeLimit: { unusedDaysUntilRevocation: days, shouldRevoke: true },
      });
    assert.deepEqual(rule(180), []);
    assert.deepEqual(rule(181), [
      "PUT /api/v1/data-access-rule/self-service/{id}: body.unusedTimeLimit.unusedDaysUntilRevocation is 181, above its maximum 180",
    ]);
    // No body field in the spec has a minimum, so this spec is made up.
    const bounded = new ApiSpec({
      paths: {
        "/things": {
          post: {
            requestBody: {
              content: {
                "application/json": {
                  schema: { type: "object", properties: { size: { type: "number", minimum: 0.5, maximum: 2 } } },
                },
              },
            },
          },
        },
      },
    });
    const post = (body: unknown) => bounded.check({ method: "POST", url: `${BASE_URL}/things`, body });
    assert.deepEqual(post({ size: 1.25 }), []);
    assert.deepEqual(post({ size: 0.25 }), ["POST /things: body.size is 0.25, below its minimum 0.5"]);
    assert.deepEqual(post({ size: 3 }), ["POST /things: body.size is 3, above its maximum 2"]);
  });

  test("items the spec wants unique must not repeat, and an email must be one", NEEDS_SPEC, () => {
    const at = "PUT /api/users/{id}/roles";
    assert.deepEqual(check("PUT", "/api/users/u/roles", { rolesIds: ["r1", "r2"] }), []);
    assert.deepEqual(check("PUT", "/api/users/u/roles", { rolesIds: ["r1", "r2", "r1"] }), [
      `${at}: body.rolesIds repeats an item, but the spec wants them unique`,
    ]);
    // The spec's one email field (UserInput.email) is in a body no tool sends, so this spec is made up.
    const withEmail = new ApiSpec({
      paths: {
        "/people": {
          post: {
            requestBody: {
              content: {
                "application/json": { schema: { type: "object", properties: { email: { type: "string", format: "email" } } } },
              },
            },
          },
        },
      },
    });
    const post = (email: string) => withEmail.check({ method: "POST", url: `${BASE_URL}/people`, body: { email } });
    assert.deepEqual(post("someone@example.com"), []);
    assert.deepEqual(post("someone"), ['POST /people: body.email is "someone", not an email address']);
    assert.deepEqual(post("some one@example.com"), ['POST /people: body.email is "some one@example.com", not an email address']);
  });

  test("array bodies are checked item by item", NEEDS_SPEC, () => {
    const at = "POST /api/accounts/{id}/notifications";
    assert.deepEqual(check("POST", "/api/accounts/a/notifications", [{ channel: "EMAIL", active: true }]), []);
    assert.deepEqual(check("POST", "/api/accounts/a/notifications", [{ channel: "EMAIL" }, { channel: "FAX", muted: true }]), [
      `${at}: body[].channel is "FAX", not one of EMAIL, SLACK`,
      `${at}: body[].muted is not in the request schema`,
    ]);
    assert.deepEqual(check("POST", "/api/accounts/a/notifications", { channel: "EMAIL" }), [
      `${at}: body is an object, but the spec takes an array`,
    ]);
  });

  test("a discriminator allows the fields of the subtype its value names", NEEDS_SPEC, () => {
    const p = "/api/v1/data-access-controllers/d/upgrade-config";
    const at = "PUT /api/v1/data-access-controllers/{id}/upgrade-config";
    const window = { frequency: { type: "WEEKLY", day: "MON" }, startTime: "02:00", duration: 8 };
    assert.deepEqual(check("PUT", p, { type: "AUTO", maintenanceWindow: window }), []);
    assert.deepEqual(check("PUT", p, { type: "SELECTIVE", version: "1.2.3" }), []);
    assert.deepEqual(check("PUT", p, { type: "AUTO" }), [
      `${at}: body.maintenanceWindow is required by the request schema and was not sent`,
    ]);
    assert.deepEqual(check("PUT", p, { type: "MANUAL", version: "1.2.3" }), [`${at}: body.version is not in the request schema`]);
    assert.deepEqual(check("PUT", p, { type: "AUTO", maintenanceWindow: { ...window, every: "day" } }), [
      `${at}: body.maintenanceWindow.every is not in the request schema`,
    ]);
  });

  test("a discriminator value that names no subtype by name gets the one subtype no other value names", NEEDS_SPEC, () => {
    // SNOWFLAKE_WAREHOUSE_LOCATION's subtype is SnowflakeWorkhouseLocationDto: the spec misspells it.
    const dataset = "PUT /api/v1/dataset/{id}";
    const ds = { name: "n", ownersIds: [], excludeLocations: [] };
    const located = (location: Body) =>
      check("PUT", "/api/v1/dataset/x", { ...ds, includeLocations: [{ dataStoreId: "d", location }] });
    assert.deepEqual(located({ type: "SNOWFLAKE_WAREHOUSE_LOCATION", name: "warehouse" }), []);
    assert.deepEqual(located({ type: "SNOWFLAKE_WAREHOUSE_LOCATION", db: "sales" }), [
      `${dataset}: body.includeLocations[].location.db is not in the request schema`,
    ]);
    assert.deepEqual(located({ type: "MYSQL_LOCATION", db: "sales" }), []);
    assert.deepEqual(located({ type: "MYSQL_LOCATION", name: "warehouse" }), [
      `${dataset}: body.includeLocations[].location.name is not in the request schema`,
    ]);
    // Values that still name none allow every subtype's fields: no tool sends these.
    assert.deepEqual(Object.keys(spec.valuesNamingNoSubtype()), ["DataStoreCredentialsInput", "DataAccessRuleOutput"]);
    assert.deepEqual(spec.valuesNamingNoSubtype().DataAccessRuleOutput, [
      "INSTANT_ACCESS",
      "SELF_SERVICE",
      "ACCESS_REQUEST",
      "INSTANT_ACCESS_REQUEST",
    ]);
  });

  test("a value outside the discriminator's enum names no subtype; a parameter never matches an empty segment", () => {
    // No discriminator in the spec is sent a value outside its enum, and every body is JSON, so this spec is made up.
    const ref = (name: string): Schema => ({ $ref: `#/components/schemas/${name}` });
    const json = (schema: Schema) => ({ content: { "application/json": { schema } } });
    const made = new ApiSpec({
      paths: {
        "/things/{id}": { put: { requestBody: json(ref("Thing")) } },
        "/things/{id}/raw": { post: { requestBody: { content: { "text/plain": { schema: { type: "string" } } } } } },
      },
      components: {
        schemas: {
          Thing: {
            type: "object",
            properties: { kind: { type: "string", enum: ["ALPHA", "OTHER"] } },
            discriminator: { propertyName: "kind" },
            oneOf: [ref("AlphaThing"), ref("Widget")],
          },
          AlphaThing: { type: "object", properties: { kind: { type: "string" }, alpha: { type: "string" } } },
          Widget: {
            type: "object",
            required: ["size"],
            properties: { kind: { type: "string" }, size: { type: "integer" } },
          },
        },
      },
    });
    const at = (method: string, p: string, body?: unknown) => made.check({ method, url: `${BASE_URL}${p}`, body });
    // OTHER names no subtype by name, and Widget is the one subtype no value names, so OTHER gets Widget.
    assert.deepEqual(at("PUT", "/things/t", { kind: "OTHER", size: 1 }), []);
    assert.deepEqual(at("PUT", "/things/t", { kind: "OTHER", alpha: "a" }), [
      "PUT /things/{id}: body.alpha is not in the request schema",
      "PUT /things/{id}: body.size is required by the request schema and was not sent",
    ]);
    // A value outside the enum gets no subtype by elimination: every subtype's fields, none required.
    assert.deepEqual(at("PUT", "/things/t", { kind: "BETA", alpha: "a" }), [
      'PUT /things/{id}: body.kind is "BETA", not one of ALPHA, OTHER',
    ]);
    assert.deepEqual(at("POST", "/things/t/raw", { text: "x" }), [
      "POST /things/{id}/raw: a JSON body was sent, but the spec takes text/plain",
    ]);
    assert.deepEqual(at("POST", "/things//raw", { text: "x" }), ["POST /things//raw: no path in the spec matches"]);
  });

  test("a union without a discriminator allows each option's fields and requires none of them", NEEDS_SPEC, () => {
    // DataStoreSettingsDto, which admin_update_data_store sends, is one: its options' fields, none required.
    const settings = spec.knownFields({ $ref: "#/components/schemas/DataStoreSettingsDto" });
    assert.ok(settings !== "any");
    assert.deepEqual(
      ["deploymentType", "modelHost", "warehouseId", "workspaceId"].filter((f) => !settings.fields.has(f)),
      []
    );
    assert.deepEqual([...settings.required], []);
    // The checks on a made-up spec.
    const unions = new ApiSpec({
      paths: {
        "/things": {
          post: {
            requestBody: {
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      settings: {
                        oneOf: [
                          { type: "object", required: ["region"], properties: { region: { type: "string" } } },
                          { type: "object", properties: { size: { type: "integer" } } },
                        ],
                      },
                      either: {
                        anyOf: [
                          { type: "object", properties: { a: { type: "string" } } },
                          { type: "object", properties: { b: { type: "string" } } },
                        ],
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });
    const post = (body: unknown) => unions.check({ method: "POST", url: `${BASE_URL}/things`, body });
    assert.deepEqual(post({ settings: { region: "eu" }, either: { a: "x", b: "y" } }), []);
    assert.deepEqual(post({ settings: { size: 2 } }), []);
    assert.deepEqual(post({ settings: { region: "eu", size: 2.5 } }), [
      "POST /things: body.settings.size is the number 2.5, but the spec takes an integer",
    ]);
    assert.deepEqual(post({ settings: { zone: "x" }, either: { c: "y" } }), [
      "POST /things: body.settings.zone is not in the request schema",
      "POST /things: body.either.c is not in the request schema",
    ]);
    assert.deepEqual(post({ settings: "eu" }), [
      'POST /things: body.settings is the string "eu", but the spec takes an object',
    ]);
  });

  test("a body the spec types as a string or a free-form object takes any fields", NEEDS_SPEC, () => {
    assert.deepEqual(check("PUT", "/api/users/u/attributes/custom", { team: "data", level: 2 }), []);
    // No operation the tools use takes a free-form object, so this spec is made up.
    const freeForm = new ApiSpec({
      paths: {
        "/things": {
          post: {
            requestBody: {
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      settings: { type: "object" },
                      labels: { type: "object", additionalProperties: { type: "string" } },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });
    const post = (body: unknown) => freeForm.check({ method: "POST", url: `${BASE_URL}/things`, body });
    assert.deepEqual(post({ settings: { anything: [1, { deep: true }] }, labels: { team: "data" } }), []);
    assert.deepEqual(post({ labels: { level: 2 } }), [
      "POST /things: body.labels.level is the number 2, but the spec takes a string",
    ]);
  });
});

/** Where the spec is read from, and the pin, on made-up files: these run without the spec. */
describe("finding the spec", () => {
  // The directory is made before these tests run, not when they are
  // collected, so that a run that leaves them out (as the child runs below
  // do) leaves no directory behind. Its real path: a child process started
  // in it reports that as its current directory.
  let dir = "";
  let made = "";
  let missing = "";
  const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
  const write = (name: string, data: string | Buffer) => {
    const file = path.join(dir, name);
    writeFileSync(file, data);
    return file;
  };
  const text = "openapi: 3.0.0\npaths:\n  /things:\n    get: {}\n";
  const pinned = sha256(text);
  before(() => {
    dir = realpathSync(mkdtempSync(path.join(tmpdir(), "satori-spec-file-")));
    made = write("made-up.yaml", text);
    missing = path.join(dir, "missing.yaml");
  });
  after(() => (dir ? rm(dir, { recursive: true, force: true }) : undefined));

  test("the file is SATORI_API_SPEC if set, else docs/satori_api_052026.yaml in the repository", () => {
    // From this file's place in the repository, not the current directory.
    const repo = fileURLToPath(new URL("..", import.meta.url));
    assert.equal(DEFAULT_SPEC_FILE, path.join(repo, "docs", "satori_api_052026.yaml"));
    assert.equal(loadSpec(pinned, {}).file, DEFAULT_SPEC_FILE);
    assert.equal(loadSpec(pinned, { SATORI_API_SPEC: "" }).file, DEFAULT_SPEC_FILE);
    assert.equal(loadSpec(pinned, { INIT_CWD: dir }).file, DEFAULT_SPEC_FILE);
    // A relative SATORI_API_SPEC is taken from the shell's directory: under an npm
    // script, INIT_CWD, which npm sets to the directory it was run in; otherwise the
    // current directory, even when an INIT_CWD was inherited.
    for (const env of [
      { SATORI_API_SPEC: made },
      { SATORI_API_SPEC: made, INIT_CWD: path.dirname(dir) },
      { SATORI_API_SPEC: path.relative(process.cwd(), made) },
      { SATORI_API_SPEC: path.relative(process.cwd(), made), INIT_CWD: "" },
      { SATORI_API_SPEC: "made-up.yaml", INIT_CWD: dir, npm_lifecycle_event: "test" },
      { SATORI_API_SPEC: path.relative(process.cwd(), made), INIT_CWD: path.dirname(dir) },
    ]) {
      const loaded = loadSpec(pinned, env);
      assert.equal(loaded.file, made, JSON.stringify(env));
      assert.equal(loaded.spec?.match("GET", "/things")?.template, "/things");
    }
  });

  test("a missing spec gives a reason to skip, or an error with SATORI_REQUIRE_API_SPEC=1", () => {
    // SATORI_API_SPEC is set, so the message says to change it, not to put a copy in docs/.
    const skip =
      `Satori's API spec isn't distributed with this repository, and SATORI_API_SPEC is ${missing}, which ` +
      "isn't there. To run the contract test, set SATORI_API_SPEC to the path of a copy, or unset it to use " +
      "docs/satori_api_052026.yaml; with SATORI_REQUIRE_API_SPEC=1, a missing spec fails instead of skipping";
    assert.deepEqual(loadSpec(pinned, { SATORI_API_SPEC: missing }), { file: missing, skip });
    assert.deepEqual(loadSpec(pinned, { SATORI_API_SPEC: missing, SATORI_REQUIRE_API_SPEC: "0" }), { file: missing, skip });
    assert.deepEqual(loadSpec(pinned, { SATORI_API_SPEC: missing, SATORI_REQUIRE_API_SPEC: "1" }), {
      file: missing,
      error:
        `SATORI_REQUIRE_API_SPEC=1, but SATORI_API_SPEC is ${missing}, which isn't there: set SATORI_API_SPEC ` +
        "to the path of a copy, or unset it to use docs/satori_api_052026.yaml. In CI, the " +
        "SATORI_API_SPEC_BZ2_B64 secret is decoded into docs/satori_api_052026.yaml before npm test.",
    });
    // SATORI_API_SPEC unset, as in CI: the message says to put a copy in docs/.
    const where = `there is no copy at ${missing}`;
    const provide = "put a copy at docs/satori_api_052026.yaml, or set SATORI_API_SPEC to the path of one";
    assert.deepEqual(loadSpec(pinned, {}, missing), {
      file: missing,
      skip:
        `Satori's API spec isn't distributed with this repository, and ${where}. To run the contract test, ` +
        `${provide}; with SATORI_REQUIRE_API_SPEC=1, a missing spec fails instead of skipping`,
    });
    assert.deepEqual(loadSpec(pinned, { SATORI_REQUIRE_API_SPEC: "1" }, missing), {
      file: missing,
      error:
        `SATORI_REQUIRE_API_SPEC=1, but ${where}: ${provide}. In CI, the SATORI_API_SPEC_BZ2_B64 ` +
        "secret is decoded into docs/satori_api_052026.yaml before npm test.",
    });
    // Under a file, as under a missing directory, there is no spec; a directory in its place can't be read.
    assert.ok(loadSpec(pinned, { SATORI_API_SPEC: path.join(made, "spec.yaml") }).skip);
    assert.match(loadSpec(pinned, { SATORI_API_SPEC: dir }).error ?? "", /^Satori's API spec at .* can't be read: /);
  });

  test("the spec must be the pinned version, byte for byte", () => {
    const repin = (file: string, found: string) =>
      `${file} has SHA-256 ${found}, but the contract tables in tests/spec-contract.test.ts ` +
      "(KNOWN_DEVIATIONS, ARG_OVERRIDES, RESPONSE_OVERRIDES, IGNORED_BESIDE, UNSENT_VALUES and the rest) " +
      `were built against the version with SHA-256 ${pinned}. Use a copy of that version; or, to move to ` +
      "this one, update the tables and re-pin in the same change: set SPEC_SHA256 in " +
      `tests/spec-contract.test.ts to ${found} (the test reads this version only once it is pinned), then ` +
      "run npm test and update the tables until it passes.";
    // A byte that isn't UTF-8 (in a comment), which decoding would turn into U+FFFD.
    const notUtf8 = Buffer.concat([Buffer.from("# "), Buffer.from([0xff]), Buffer.from(`\n${text}`)]);
    assert.notEqual(sha256(notUtf8), sha256(notUtf8.toString("utf8")));
    // One byte changed, the same document with other line endings, and a byte
    // that isn't UTF-8: nothing is normalised or decoded before hashing.
    for (const [name, changed] of [
      ["one-byte.yaml", text.replace("3.0.0", "3.0.1")],
      ["crlf.yaml", text.replaceAll("\n", "\r\n")],
      ["not-utf8.yaml", notUtf8],
    ] as const) {
      const file = write(name, changed);
      assert.deepEqual(loadSpec(pinned, { SATORI_API_SPEC: file }), { file, error: repin(file, sha256(changed)) });
      // With the spec required too.
      const required = loadSpec(pinned, { SATORI_API_SPEC: file, SATORI_REQUIRE_API_SPEC: "1" });
      assert.equal(required.error, repin(file, sha256(changed)));
      // Pinned to the hash of its bytes, the file is read.
      assert.equal(loadSpec(sha256(changed), { SATORI_API_SPEC: file }).spec?.match("GET", "/things")?.template, "/things");
    }
    // The whole SHA-256 is compared: a pin that differs from the file's only in its last digit doesn't match.
    const lastDigitOff = pinned.slice(0, -1) + (pinned.endsWith("0") ? "1" : "0");
    assert.match(loadSpec(lastDigitOff, { SATORI_API_SPEC: made }).error ?? "", /^.* has SHA-256 [0-9a-f]{64}, but the contract tables /);
  });

  /**
   * The tests above call loadSpec with settings of their own, so they don't
   * reach how this file uses it: loadSpec reading this process's settings,
   * SPEC_TEST skipping or failing, NEEDS_SPEC skipping the tests that read the
   * spec, and the run's exit code, which is what CI goes by. These run this
   * file with only SPEC_TEST and one per-tool test, in a child process, from a
   * directory outside the repository, with only the settings given (none of
   * this process's, INIT_CWD included).
   */
  describe("this file run with only its first test and one tool's, from another directory", { concurrency: true }, () => {
    /** A per-tool test, which reads the spec. */
    const TOOL_TEST = "admin_list_datasets";
    const escape = (name: string) => name.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
    interface Result {
      failed: boolean;
      skip?: string;
    }
    interface Run {
      code: number | null;
      output: string;
      first: Result;
      tool: Result;
    }
    /** A test's result line in the TAP output (indented if in a suite): "not " if it failed, and its skip reason. */
    const resultOf = (output: string, name: string): Result | undefined => {
      const line = new RegExp(`^ *(not )?ok \\d+ - ${escape(name)}(?: # SKIP (.*))?$`, "m").exec(output);
      return line ? { failed: line[1] !== undefined, skip: line[2] } : undefined;
    };
    const runAlone = (settings: Record<string, string>) =>
      new Promise<Run>((resolve, reject) => {
        const child = spawn(
          process.execPath,
          [
            "--import",
            import.meta.resolve("tsx"),
            "--test-reporter=tap",
            `--test-name-pattern=^(?:${escape(SPEC_TEST)}|${escape(TOOL_TEST)})$`,
            fileURLToPath(import.meta.url),
          ],
          {
            cwd: dir,
            env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? homedir(), TMPDIR: tmpdir(), ...settings },
            stdio: ["ignore", "pipe", "pipe"],
          }
        );
        let output = "";
        child.stdout.on("data", (chunk) => (output += chunk));
        child.stderr.on("data", (chunk) => (output += chunk));
        const backstop = setTimeout(() => child.kill("SIGKILL"), 60_000);
        child.on("error", reject);
        child.on("close", (code) => {
          clearTimeout(backstop);
          const first = resultOf(output, SPEC_TEST);
          const tool = resultOf(output, TOOL_TEST);
          if (!first || !tool) reject(new Error(`no result for "${first ? TOOL_TEST : SPEC_TEST}" (exit code ${code}) in:\n${output}`));
          else resolve({ code, output, first, tool });
        });
      });
    /**
     * The tool's test runs only when SPEC_TEST passed. Otherwise NEEDS_SPEC
     * skips it: SPEC_TEST skipped means there is no spec; failed, that the spec
     * can't be used (missing but required, unreadable, or another version).
     */
    const assertToolTestFollows = (run: Run) => {
      const passed = !run.first.failed && run.first.skip === undefined;
      const why = run.first.failed ? "can't be used" : "isn't here";
      const expected = passed ? undefined : `needs Satori's API spec, which ${why}: see "${SPEC_TEST}"`;
      assert.deepEqual(run.tool, { failed: false, skip: expected }, run.output);
    };

    test("without the spec, the run passes, with the first test skipped and the reason given", async () => {
      const run = await runAlone({ SATORI_API_SPEC: missing });
      assert.deepEqual(run.first, { failed: false, skip: loadSpec(SPEC_SHA256, { SATORI_API_SPEC: missing }).skip }, run.output);
      assertToolTestFollows(run);
      assert.equal(run.code, 0, run.output);
    });

    test("without the spec and with SATORI_REQUIRE_API_SPEC=1, the run fails and says why, and the tests that read the spec stay skipped", async () => {
      const run = await runAlone({ SATORI_API_SPEC: missing, SATORI_REQUIRE_API_SPEC: "1" });
      assert.deepEqual(run.first, { failed: true, skip: undefined }, run.output);
      assert.ok(run.output.includes(`SATORI_REQUIRE_API_SPEC=1, but SATORI_API_SPEC is ${missing}`), run.output);
      assert.ok(run.output.includes("secret is decoded into docs/satori_api_052026.yaml before npm test"), run.output);
      assertToolTestFollows(run);
      assert.notEqual(run.code, 0, run.output);
    });

    test("with a spec of another version, the run fails and says how to re-pin, and the tests that read the spec stay skipped", async () => {
      // The made-up spec isn't the version SPEC_SHA256 pins.
      const run = await runAlone({ SATORI_API_SPEC: made });
      assert.deepEqual(run.first, { failed: true, skip: undefined }, run.output);
      assert.ok(run.output.includes(`${made} has SHA-256 ${pinned}, but the contract tables`), run.output);
      assert.ok(run.output.includes(`built against the version with SHA-256 ${SPEC_SHA256}`), run.output);
      assert.ok(run.output.includes(`set SPEC_SHA256 in tests/spec-contract.test.ts to ${pinned}`), run.output);
      assertToolTestFollows(run);
      assert.notEqual(run.code, 0, run.output);
    });

    test("a relative SATORI_API_SPEC is taken from the current directory, not the repository", async () => {
      const run = await runAlone({ SATORI_API_SPEC: path.basename(made) });
      assert.deepEqual(run.first, { failed: true, skip: undefined }, run.output);
      assert.ok(run.output.includes(`${made} has SHA-256 ${pinned}, but the contract tables`), run.output);
      assertToolTestFollows(run);
    });

    test("with no SATORI_API_SPEC, the file is docs/satori_api_052026.yaml in the repository, not in the current directory", async () => {
      // Whether the repository's copy is there, missing or of another version,
      // SPEC_TEST names the file: as the one read, in its skip reason or in its error.
      const run = await runAlone({});
      const inRepo = fileURLToPath(new URL("../docs/satori_api_052026.yaml", import.meta.url));
      assert.ok(run.output.includes(inRepo), run.output);
      assert.ok(!run.output.includes(path.join(dir, "docs")), run.output);
      assertToolTestFollows(run);
    });
  });
});
