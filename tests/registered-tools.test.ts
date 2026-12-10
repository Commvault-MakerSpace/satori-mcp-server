/**
 * Tests that call every registered tool with arguments derived from its own
 * schema: the policy registrar removes secret-named values from every result,
 * every tool the policy table calls a read sends only GET requests, and every
 * other tool but two pinned exceptions sends something else, so a write
 * labelled a read is caught.
 * Nothing connects anywhere: the first part uses a stub client, the second
 * stubs global fetch.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { chmod, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { SatoriClient } from "../src/satori-client.js";
import {
  TOOL_POLICIES,
  DEFAULT_POLICY_OPTIONS,
  SECRET_FIELD_NAMES,
  createPolicyRegistrar,
} from "../src/tool-policy.js";
import { registerUserCatalogTools } from "../src/tools/user-catalog.js";
import { argsFor, rawRegistrar, registerEveryModule, type Shape, type RawHandler } from "./support/tool-harness.js";

/**
 * The secret field names, spelled as in src/tool-policy.ts. Pinned here, not
 * read from SECRET_FIELD_NAMES, so taking a name off that list fails these tests.
 */
const PINNED_SECRET_FIELDS = [
  "password",
  "dbPassword",
  "apiKey",
  "api_key",
  "token",
  "accessToken",
  "access_token",
  "refreshToken",
  "refresh_token",
  "idToken",
  "id_token",
  "sessionToken",
  "clientSecret",
  "client_secret",
  "secret",
  "secretAccessKey",
  "privateKey",
  "private_key",
  "serviceAccountKey",
  "awsExternalId",
  "externalId",
];

// Names added to the list later are probed too.
const SECRET_KEYS = [
  ...PINNED_SECRET_FIELDS,
  ...[...SECRET_FIELD_NAMES].filter((k) => !PINNED_SECRET_FIELDS.some((p) => p.toLowerCase() === k)),
];

// A generated placeholder per secret name and place, so no fixture looks like
// a real credential and a leak says exactly what got through. Each of three
// array elements, a list inside one of them and a list of lists get their own,
// so a walk that stops before the third element, or never walks a list inside
// a record or inside another list, is caught here. Long lists and lists nested
// down to the depth limit are tested on sanitizeValue in tool-policy.test.ts.
const SECOND_BARE_ITEM = "second item of a bare array";
const PLACES = [
  "top level",
  "nested object",
  "first array element",
  "second array element",
  "third array element",
  "list inside an array element",
  "list inside a list",
  SECOND_BARE_ITEM,
] as const;
const PLACEHOLDERS = new Map(
  PLACES.map((place) => [place, Object.fromEntries(SECRET_KEYS.map((k) => [k, randomUUID()]))])
);
const WHERE = new Map<string, string>();
for (const [place, fields] of PLACEHOLDERS) for (const [k, v] of Object.entries(fields)) WHERE.set(v, `${k} (${place})`);

/**
 * The fields write tools read before they write: a rule's current settings,
 * who made an access request (the caller), a dataset's data policy, a
 * security policy's profiles (null: none). With them each tool gets as far as
 * its write.
 */
function currentSettings(callerId: string): Record<string, unknown> {
  return {
    user: callerId,
    dataPolicyId: "fake-data-policy",
    accessLevel: "READ_ONLY",
    timeLimit: {
      shouldExpire: true,
      unitType: "HOURS",
      units: 1,
      expiration: new Date(Date.now() + 3_600_000).toISOString(),
    },
    unusedTimeLimit: { shouldRevoke: true, unusedDaysUntilRevocation: 30 },
    securityPolicyIds: [],
    approvers: [],
    suspended: false,
    requireApproverNote: false,
    profiles: null,
  };
}

/**
 * A USER rule needs an identity, which the schema leaves optional because
 * EVERYONE has none. A DAC token's expirationTime is checked by the handler,
 * so it gets a real date-time. The data portal's default purpose must be one
 * of the purposes, so it gets the generated purpose's text.
 */
const EXTRA_ARGS: Record<string, Record<string, unknown>> = {
  admin_create_access_request_rule: { identity: "someone@example.com" },
  admin_create_self_service_rule: { identity: "someone@example.com" },
  admin_create_dac_access_token: { expirationTime: "2030-01-01T00:00:00Z" },
  admin_update_dac_access_token: { expirationTime: "2030-01-01T00:00:00Z" },
  admin_update_data_portal_settings: { defaultPurpose: "fake-purpose" },
  // members replaces the list; addMembers and removeMembers can't be passed with it.
  admin_update_group: { addMembers: undefined, removeMembers: undefined },
};

/** The signed-in user the stub client reports. */
const STUB_CALLER_ID = randomUUID();

/**
 * What every stub client method returns: each secret name at the top level,
 * in an object, in every element of an array, in a list inside one of them
 * and in a list of lists, beside the settings write tools read first.
 */
function secretResponse(): Record<string, unknown> {
  return {
    id: "fake-id",
    name: "fake-name",
    ...currentSettings(STUB_CALLER_ID),
    ...PLACEHOLDERS.get("top level"),
    nested: { ...PLACEHOLDERS.get("nested object") },
    records: [
      { id: "fake-record-1", ...PLACEHOLDERS.get("first array element") },
      {
        id: "fake-record-2",
        ...PLACEHOLDERS.get("second array element"),
        keys: [{ id: "fake-key", ...PLACEHOLDERS.get("list inside an array element") }],
      },
      { id: "fake-record-3", ...PLACEHOLDERS.get("third array element") },
    ],
    batches: [[{ id: "fake-batch-item", ...PLACEHOLDERS.get("list inside a list") }]],
  };
}

/**
 * "object" answers with secretResponse() itself; "array" wraps it in a list
 * of two, as Satori does for some endpoints (getUserRoles, listDACs and
 * others pass a bare array straight through to the result).
 */
type ResponseShape = "object" | "array";

/**
 * The client methods that say who is signed in. The stub answers them as a
 * user's own sign-in, so the tools that act only on the caller's own requests
 * get past that check.
 */
const SIGNED_IN: Record<string, () => unknown> = {
  getAuthStatus: () => ({ mode: "user-token", hasToken: true, expired: false, tokenExpiresAt: null }),
  getCurrentUserId: () => STUB_CALLER_ID,
  getCurrentUserEmail: () => "someone@example.com",
};

/** A client whose every other method returns secretResponse(), synchronously where the real method is synchronous. */
function secretClient(shape: ResponseShape): SatoriClient {
  const proto = SatoriClient.prototype as unknown as Record<string, unknown>;
  const respond = () =>
    shape === "array"
      ? [secretResponse(), { id: "fake-id-2", ...PLACEHOLDERS.get(SECOND_BARE_ITEM) }]
      : secretResponse();
  return new Proxy(
    {},
    {
      get(_target, prop) {
        // Not a thenable, so awaiting the client itself can't hang.
        if (typeof prop !== "string" || prop === "then") return undefined;
        const real = proto[prop];
        const sync = typeof real === "function" && real.constructor.name !== "AsyncFunction";
        const answer = SIGNED_IN[prop] ?? respond;
        return () => (sync ? answer() : Promise.resolve(answer()));
      },
    }
  ) as SatoriClient;
}

/** The placeholders found anywhere in a result. */
function leaked(result: unknown): string[] {
  const text = JSON.stringify(result);
  return [...WHERE].filter(([value]) => text.includes(value)).map(([, where]) => where);
}

/** Handlers that never return the stub's record, and why. */
const RETURNS_NO_RECORD: Record<string, string> = {
  user_login: "answers with sign-in steps, not a Satori record",
  user_auth_status: "answers from the server's own sign-in state",
  admin_send_activation_mail: "returns its own confirmation; the activation link is never shown",
  admin_regenerate_user_credentials: "returns its own note; the new password is never shown",
  admin_grant_instant_access: "returns only the rule ID, expiration, access level and identity",
  user_my_access_requests: "returns only chosen fields of the caller's requests",
};

/** Handlers that return no bare array when Satori answers with one, and why. */
const NO_BARE_ARRAY: Record<string, string> = {
  admin_create_service_account: "a list is not a service account, so no key is saved",
  admin_reset_service_account_key: "a list is not a service account, so no key is saved",
  admin_update_access_request_rule: "a list is not a rule, so the update stops before writing",
  admin_update_self_service_rule: "a list is not a rule, so the update stops before writing",
  admin_update_instant_access: "a list is not a rule, so the update stops before writing",
  admin_update_custom_category: "a list is not a taxonomy node, so the update stops before writing",
  admin_update_custom_classifier: "a list is not a taxonomy node, so the update stops before writing",
  admin_update_group: "a list is not a group, so the update stops before writing",
  admin_update_dataset: "a list is not a dataset, so the update stops before writing",
  admin_update_data_store: "a list is not a data store, so the update stops before writing",
  admin_update_network_policy: "a list is not a network policy, so the update stops before writing",
  admin_update_dac_access_token: "a list is not a DAC access token, so the update stops before writing",
  admin_update_account_settings: "a list is not an account, so the update stops before writing",
  admin_update_data_portal_settings: "a list is not an account, so the update stops before writing",
  admin_update_account_notifications: "a list is not an account, so the update stops before writing",
  admin_update_security_policy: "a list is not a security policy, so the update stops before writing",
  admin_update_masking_profile: "a list is not a masking profile, so the update stops before writing",
  user_get_request_status: "a list is not one request, so it isn't shown as the caller's",
  user_cancel_request: "a list is not one request, so nothing is cancelled",
  user_start_query_session: "returns its own summary of data stores and datasets",
};

/** True when a handler's first text item is a JSON array, not an object. */
function isBareArray(result: unknown): boolean {
  const text = (result as { content?: { text?: unknown }[] })?.content?.[0]?.text;
  if (typeof text !== "string") return false;
  try {
    return Array.isArray(JSON.parse(text));
  } catch {
    return false;
  }
}

interface Registered {
  config: { inputSchema: Shape };
  handler: RawHandler;
}

describe("registrar redaction", () => {
  let keyDir: string;
  before(async () => {
    // A private directory, so the service-account tools run to the end and
    // their remaining fields go through the registrar too.
    keyDir = await mkdtemp(path.join(tmpdir(), "satori-redaction-test-"));
    await chmod(keyDir, 0o700);
  });
  after(async () => {
    await rm(keyDir, { recursive: true, force: true });
  });

  test("every pinned secret name is on the redaction list", () => {
    const missing = PINNED_SECRET_FIELDS.filter((k) => !SECRET_FIELD_NAMES.has(k.toLowerCase()));
    assert.deepEqual(missing, []);
  });

  for (const shape of ["object", "array"] as const) {
    test(`no secret-named value reaches any tool result through the policy registrar (${shape} responses)`, async () => {
      const client = secretClient(shape);
      const tools = new Map<string, Registered>();
      const server = {
        registerTool: (name: string, config: Registered["config"], handler: RawHandler) => {
          tools.set(name, { config, handler });
          return {} as never;
        },
      } as unknown as Parameters<typeof createPolicyRegistrar>[0];
      // Admin writes on, and no rate limit in the way of calling all of them.
      const { registrar } = createPolicyRegistrar(server, {
        ...DEFAULT_POLICY_OPTIONS,
        allowAdminWrites: true,
        ratePerMinute: { read: 100_000, write: 100_000, query: 100_000 },
      });
      registerEveryModule(registrar, client, { secretOutputDir: keyDir });
      const raw = rawRegistrar();
      registerEveryModule(raw.registrar, client, { secretOutputDir: keyDir });
      assert.deepEqual([...tools.keys()].sort(), Object.keys(TOOL_POLICIES).sort());

      const skipped: string[] = [];
      const leaks: string[] = [];
      const seenUnshaped = new Set<string>();
      const leakyHandlers = new Set<string>();
      for (const [name, { config, handler }] of tools) {
        // Query rows are returned as the database sent them, by design; see
        // "query rows are returned as the database sent them" in tool-policy.test.ts.
        if (TOOL_POLICIES[name].scope === "query") {
          skipped.push(name);
          continue;
        }
        for (const variant of ["required", "all"] as const) {
          const args = { ...argsFor(config.inputSchema, variant), ...EXTRA_ARGS[name] };
          const out = await handler(args, {});
          assert.doesNotMatch(JSON.stringify(out), /Rate limit reached/, name);
          const found = leaked(out);
          if (found.length > 0) leaks.push(`${name} (${variant} arguments): ${found.join(", ")}`);

          const unshapedResult = await raw.tools.get(name)!.handler(args, {});
          // In the array pass only results that are a bare JSON array count,
          // so it is the registrar's handling of those that is tested.
          if (shape === "array" && !isBareArray(unshapedResult)) continue;
          const unshaped = leaked(unshapedResult);
          for (const where of unshaped) seenUnshaped.add(where);
          if (unshaped.length > 0) leakyHandlers.add(name);
        }
      }

      assert.deepEqual(skipped, ["user_execute_query"]);
      assert.deepEqual(leaks, []);
      // The check above only means something if the secrets reach the handlers'
      // own results: every secret name, in every place, must come back from some
      // handler before the registrar shapes it. That is what makes the check
      // above fail if the registrar stops shaping results. Only the array pass
      // answers with a second bare-array item.
      assert.deepEqual(
        [...WHERE.values()].filter(
          (where) => !seenUnshaped.has(where) && (shape === "array" || !where.endsWith(`(${SECOND_BARE_ITEM})`))
        ),
        [],
        `secrets that no handler returned before shaping (${shape} responses)`
      );
      // Every handler but the pinned ones returns the stub's secrets before
      // shaping, so a new early return, which would keep its result away from
      // the leak check, fails here.
      const exempt = shape === "array" ? { ...RETURNS_NO_RECORD, ...NO_BARE_ARRAY } : RETURNS_NO_RECORD;
      assert.deepEqual(
        [...tools.keys()].filter((name) => !skipped.includes(name) && !leakyHandlers.has(name)).sort(),
        Object.keys(exempt).sort(),
        `handlers that returned none of the stub's secrets before shaping (${shape} responses)`
      );
    });
  }

  test("a secret in a later content item is removed too", async () => {
    // No tool returns more than one item today; this keeps a future one covered.
    const token = randomUUID();
    let handler: RawHandler | undefined;
    const server = {
      registerTool: (_name: string, _config: unknown, h: RawHandler) => {
        handler = h;
        return {} as never;
      },
    } as unknown as Parameters<typeof createPolicyRegistrar>[0];
    const { registrar } = createPolicyRegistrar(server, DEFAULT_POLICY_OPTIONS);
    (registrar.tool as unknown as (...args: unknown[]) => void)(
      "admin_get_dac_access_token",
      "Two content items",
      {},
      async () => ({
        content: [
          { type: "text", text: "The token follows." },
          { type: "text", text: JSON.stringify({ id: "fake-id", token }) },
        ],
      })
    );
    const out = (await handler!({}, {})) as { content: { text: string }[] };
    assert.ok(!JSON.stringify(out).includes(token), "the token in the second item was returned");
    assert.equal(JSON.parse(out.content[1].text).token, "[redacted]");
  });

  test("user_regenerate_credentials drops the password itself, before any shaping", async () => {
    const password = randomUUID();
    const raw = rawRegistrar();
    registerUserCatalogTools(raw.registrar, {
      getCurrentUserId: async () => "u1",
      regenerateCredentials: async (id: string) => ({ username: `temp_${id}`, password, expiresAt: "2026-12-10T00:00:00Z" }),
    } as unknown as SatoriClient);
    const res = (await raw.tools.get("user_regenerate_credentials")!.handler({}, {})) as {
      content: { text: string }[];
      isError?: boolean;
    };
    assert.equal(res.isError, undefined, res.content[0].text);
    assert.ok(!JSON.stringify(res).includes(password));
    assert.deepEqual(JSON.parse(res.content[0].text), { username: "temp_u1", expiresAt: "2026-12-10T00:00:00Z" });
  });
});

/**
 * What the fake Satori answers to every request: one record with the
 * settings write tools read first. The id is UUID-shaped, so
 * /api/users/me/profile names the caller.
 */
function satoriRecord(callerId: string): Record<string, unknown> {
  return { id: callerId, ...currentSettings(callerId), records: [], count: 0 };
}

/** Tools that change something without sending anything but GET, and why. */
const WRITES_WITHOUT_NON_GET: Record<string, string> = {
  admin_generate_datastore_ingress_port: "Satori generates the port on a GET, as Satori's API spec defines it",
  user_login: "signs this server in; it refuses any address but app.satoricyber.com, which this test never uses",
};

/**
 * Tools that read a record first and write only when it is the one asked
 * for (its id), so they are asked for the fake record's id.
 */
const READS_ITS_RECORD_BY_ID = new Set(["admin_update_custom_category", "admin_update_custom_classifier"]);

describe("HTTP methods", () => {
  const realFetch = globalThis.fetch;
  let keyDir: string;
  // The requests each tool sent, over both sets of arguments.
  const sentBy = new Map<string, string[]>();
  const callerId = randomUUID();

  before(async () => {
    keyDir = await mkdtemp(path.join(tmpdir(), "satori-methods-test-"));
    await chmod(keyDir, 0o700);
    let sent: string[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      sent.push(`${init?.method ?? "GET"} ${new URL(url).pathname}`);
      return new Response(JSON.stringify(satoriRecord(callerId)), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;
    // A real client, so the HTTP method is the one each client method really uses.
    const client = new SatoriClient({
      baseUrl: "https://satori.example.invalid",
      accountId: "fake-account",
      userToken: randomUUID(),
    });
    const raw = rawRegistrar();
    registerEveryModule(raw.registrar, client, { secretOutputDir: keyDir });
    for (const [name, tool] of raw.tools) {
      // user_execute_query talks to a database, not to Satori; its gating is
      // tested in user-query.test.ts.
      if (TOOL_POLICIES[name].scope === "query") continue;
      const calls: string[] = [];
      for (const variant of ["required", "all"] as const) {
        sent = [];
        const args = {
          ...argsFor(tool.shape, variant),
          ...EXTRA_ARGS[name],
          ...(READS_ITS_RECORD_BY_ID.has(name) ? { id: callerId } : {}),
        };
        await tool.handler(args, {}).catch(() => undefined);
        calls.push(...sent.map((call) => `${call} (${variant} arguments)`));
      }
      sentBy.set(name, calls);
    }
  });
  after(async () => {
    globalThis.fetch = realFetch;
    await rm(keyDir, { recursive: true, force: true });
  });

  const isRead = (name: string) => TOOL_POLICIES[name].effect === "read";

  test("every tool the policy table calls a read sends only GET requests", () => {
    const reads = [...sentBy.keys()].filter(isRead);
    const nonGet = reads.flatMap((name) =>
      sentBy
        .get(name)!
        .filter((c) => !c.startsWith("GET "))
        .map((c) => `${name}: ${c}`)
    );
    assert.deepEqual(nonGet, []);
    // A tool that sends nothing proves nothing here. Only the status tool answers locally.
    assert.deepEqual(
      reads.filter((name) => sentBy.get(name)!.length === 0),
      ["user_auth_status"]
    );
  });

  test("every tool that changes something sends a request other than GET", () => {
    // So relabelling any of them a read fails the test above, self-service
    // tools included (the pinned admin list in tool-policy.test.ts covers only
    // admin tools).
    const getOnly = [...sentBy.keys()]
      .filter((name) => !isRead(name) && sentBy.get(name)!.every((c) => c.startsWith("GET ")))
      .sort();
    assert.deepEqual(getOnly, Object.keys(WRITES_WITHOUT_NON_GET).sort());
  });
});
