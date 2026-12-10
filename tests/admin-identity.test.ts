/**
 * Handler tests for the user and identity provider tools in
 * src/tools/admin-identity.ts and the profile tool in src/tools/user-catalog.ts,
 * against docs/satori_api_052026.yaml:
 * - profile updates send UserProfileInput with both names (11117-11128),
 *   reading the one left out from the user's record;
 * - admin_update_user_access_settings sends a complete ExpirationTimeDto
 *   (8882-8908) with the spec's timeframe enum;
 * - admin_update_azure_saml_idp keeps a left-out setting only when Satori's
 *   record of the provider carries it, and otherwise needs allowClearing;
 * - the list tools take the spec's paging, and the descriptions name only
 *   tools that exist and say where each value comes from.
 * The Satori client is a stub that records every call. Nothing connects
 * anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import { SatoriClient } from "../src/satori-client.js";
import { TOOL_POLICIES, type ToolRegistrar } from "../src/tool-policy.js";
import { registerAdminIdentityTools } from "../src/tools/admin-identity.js";
import { registerAdminAccessTools } from "../src/tools/admin-access.js";
import { registerUserCatalogTools } from "../src/tools/user-catalog.js";

type Handler = (args: Record<string, unknown>) => Promise<{ content: { text: string }[]; isError?: boolean }>;
type Impl = (...args: any[]) => unknown;

const USER_ID = "00000000-0000-4000-8000-0000000000u1";
const IDP_ID = "00000000-0000-4000-8000-0000000000i1";

/**
 * Register the tools against a stub client. Calling a client method that the
 * test didn't provide fails the call, so an unexpected PUT or read shows up.
 * Arguments are parsed with the tool's zod shape first, as the MCP SDK does.
 */
function setup(impls: Record<string, Impl>) {
  const calls: { method: string; args: any[] }[] = [];
  const client = new Proxy(
    {},
    {
      get: (_t, prop) => {
        if (typeof prop !== "string") return undefined;
        return async (...args: unknown[]) => {
          calls.push({ method: prop, args });
          const impl = impls[prop];
          if (!impl) throw new Error(`unexpected client call: ${prop}`);
          return impl(...args);
        };
      },
    }
  );
  const tools: Record<string, { description: string; shape: z.ZodRawShape; handler: Handler }> = {};
  const server = {
    tool: (name: string, description: string, shape: z.ZodRawShape, handler: Handler) => {
      tools[name] = { description, shape, handler };
    },
  };
  registerAdminIdentityTools(server as unknown as ToolRegistrar, client as unknown as SatoriClient);
  registerUserCatalogTools(server as unknown as ToolRegistrar, client as unknown as SatoriClient);

  const parse = (name: string, args: Record<string, unknown>) => z.object(tools[name].shape).safeParse(args);
  const run = async (name: string, args: Record<string, unknown>) => {
    const parsed = parse(name, args);
    if (!parsed.success) throw new Error(`schema rejected ${name} args: ${parsed.error.message}`);
    const res = await tools[name].handler(parsed.data as Record<string, unknown>);
    const text = res.content[0].text;
    return { isError: res.isError === true, text, json: res.isError ? null : JSON.parse(text) };
  };
  const called = (method: string) => calls.filter((c) => c.method === method);
  return { run, parse, calls, called, tools };
}

/** A user as GET /api/users/{id} returns it (UserResourceDto, 10926-10994). */
function userRecord(overrides: Record<string, unknown> = {}) {
  return {
    id: USER_ID,
    email: "test.user@example.com",
    firstName: "Test",
    lastName: "User",
    status: "ACTIVE",
    roles: [],
    ...overrides,
  };
}

/** The caller's own profile as GET /api/users/me/profile returns it (not in the spec). */
function myProfile(overrides: Record<string, unknown> = {}) {
  return { id: USER_ID, email: "test.user@example.com", firstName: "Test", lastName: "User", ...overrides };
}

// ── Profile names ───────────────────────────────────────────────────

describe("admin_update_user_profile: UserProfileInput needs both names", () => {
  test("with both names nothing is read, and both are sent", async () => {
    const { run, calls } = setup({ updateUserProfile: async (_id: string, body: unknown) => ({ id: USER_ID, ...(body as object) }) });
    const r = await run("admin_update_user_profile", { id: USER_ID, firstName: "Sample", lastName: "Example" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      calls.map((c) => [c.method, c.args]),
      [["updateUserProfile", [USER_ID, { firstName: "Sample", lastName: "Example" }]]]
    );
  });

  test("a name left out is read from the user's record and sent back unchanged", async () => {
    const { run, called, calls } = setup({ getUser: async () => userRecord(), updateUserProfile: async () => userRecord() });
    let r = await run("admin_update_user_profile", { id: USER_ID, firstName: "Sample" });
    assert.equal(r.isError, false, r.text);
    r = await run("admin_update_user_profile", { id: USER_ID, lastName: "Example" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("getUser").map((c) => c.args), [[USER_ID], [USER_ID]]);
    assert.deepEqual(
      called("updateUserProfile").map((c) => c.args),
      [
        [USER_ID, { firstName: "Sample", lastName: "User" }],
        [USER_ID, { firstName: "Test", lastName: "Example" }],
      ]
    );
    // The admin's own profile says nothing about another user.
    assert.equal(calls.filter((c) => c.method === "getMyProfile").length, 0);
  });

  test("a call with neither name is refused before anything is read or sent", async () => {
    const { run, calls } = setup({});
    const r = await run("admin_update_user_profile", { id: USER_ID });
    assert.equal(r.isError, true);
    assert.match(r.text, /Pass firstName, lastName or both/);
    assert.equal(calls.length, 0);
  });

  const unreadable: [string, Impl][] = [
    ["a failed read", async () => {
      throw new Error("Satori API error 403");
    }],
    ["another user's record", async () => userRecord({ id: randomUUID() })],
    ["a record without the name", async () => userRecord({ lastName: undefined })],
    ["an empty name", async () => userRecord({ lastName: "" })],
    ["a name that isn't a string", async () => userRecord({ lastName: { value: "User" } })],
    ["an empty 2xx body", async () => ({ success: true, status: 204 })],
  ];
  for (const [name, getUser] of unreadable) {
    test(`${name} stops the update: nothing is sent and both names are asked for`, async () => {
      const { run, called } = setup({ getUser });
      const r = await run("admin_update_user_profile", { id: USER_ID, firstName: "Sample" });
      assert.equal(r.isError, true);
      assert.match(r.text, /current lastName of user/);
      assert.match(r.text, /Nothing was changed/);
      assert.match(r.text, /pass firstName and lastName/);
      assert.equal(called("updateUserProfile").length, 0);
    });
  }

  test("the schema takes names of at least one character, as the spec does", () => {
    const { parse } = setup({});
    assert.equal(parse("admin_update_user_profile", { id: USER_ID, firstName: "" }).success, false);
    assert.equal(parse("admin_update_user_profile", { id: USER_ID, lastName: "" }).success, false);
    assert.equal(parse("admin_update_user_profile", { id: "", firstName: "A" }).success, false);
    assert.equal(parse("admin_update_user_profile", { id: USER_ID, firstName: "A" }).success, true);
  });
});

describe("user_update_profile: the caller's own names, both sent", () => {
  test("with both names only the caller's id is resolved, and both are sent to it", async () => {
    const { run, calls } = setup({ getCurrentUserId: async () => USER_ID, updateUserProfile: async () => userRecord() });
    const r = await run("user_update_profile", { firstName: "Sample", lastName: "Example" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      calls.map((c) => [c.method, c.args]),
      [
        ["getCurrentUserId", []],
        ["updateUserProfile", [USER_ID, { firstName: "Sample", lastName: "Example" }]],
      ]
    );
  });

  test("a name left out is read from the caller's own profile, which data consumers can read", async () => {
    const { run, calls } = setup({
      getCurrentUserId: async () => USER_ID,
      getMyProfile: async () => myProfile(),
      updateUserProfile: async () => userRecord(),
    });
    let r = await run("user_update_profile", { lastName: "Example" });
    assert.equal(r.isError, false, r.text);
    r = await run("user_update_profile", { firstName: "Sample" });
    assert.equal(r.isError, false, r.text);
    // No getUser: the stub would fail the call if it were made.
    assert.deepEqual(
      calls.map((c) => [c.method, c.args]),
      [
        ["getCurrentUserId", []],
        ["getMyProfile", []],
        ["updateUserProfile", [USER_ID, { firstName: "Test", lastName: "Example" }]],
        ["getCurrentUserId", []],
        ["getMyProfile", []],
        ["updateUserProfile", [USER_ID, { firstName: "Sample", lastName: "User" }]],
      ]
    );
  });

  const profileNotUsable: [string, Impl][] = [
    ["can't be read", async () => {
      throw new Error("Satori API error 404 on GET /api/users/me/profile: not found");
    }],
    ["is another user's", async () => myProfile({ id: randomUUID() })],
    ["has no such name", async () => myProfile({ firstName: undefined, name: "Test User" })],
    ["has an empty name", async () => myProfile({ firstName: "" })],
    ["has a name that isn't a string", async () => myProfile({ firstName: ["Test"] })],
  ];
  for (const [name, getMyProfile] of profileNotUsable) {
    test(`when the caller's profile ${name}, the name is read from the user record instead`, async () => {
      const { run, calls } = setup({
        getCurrentUserId: async () => USER_ID,
        getMyProfile,
        getUser: async () => userRecord(),
        updateUserProfile: async () => userRecord(),
      });
      const r = await run("user_update_profile", { lastName: "Example" });
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(
        calls.map((c) => [c.method, c.args]),
        [
          ["getCurrentUserId", []],
          ["getMyProfile", []],
          ["getUser", [USER_ID]],
          ["updateUserProfile", [USER_ID, { firstName: "Test", lastName: "Example" }]],
        ]
      );
    });
  }

  // GET /api/users/me/profile isn't in the spec. The server's identity lookup
  // (SatoriClient.resolveCurrentUser) accepts the id there as id or userId, or
  // as id in a nested user or profile record; the name is read from the same
  // record, which must still be the caller's.
  const ownProfileShapes: [string, Record<string, unknown>][] = [
    ["userId at the top level", { userId: USER_ID, email: "test.user@example.com", firstName: "Test", lastName: "User" }],
    ["its own id and the userId", { id: randomUUID(), userId: USER_ID, firstName: "Test", lastName: "User" }],
    ["a nested user record", { user: { id: USER_ID, firstName: "Test", lastName: "User" } }],
    ["a nested profile record", { profile: { id: USER_ID, firstName: "Test", lastName: "User" } }],
    [
      "a top-level record without the name and a nested one with it",
      { id: USER_ID, email: "test.user@example.com", user: { id: USER_ID, firstName: "Test", lastName: "User" } },
    ],
  ];
  for (const [name, profile] of ownProfileShapes) {
    test(`the caller's profile is used when it carries the id as ${name}`, async () => {
      const { run, calls } = setup({
        getCurrentUserId: async () => USER_ID,
        getMyProfile: async () => profile,
        updateUserProfile: async () => userRecord(),
      });
      const r = await run("user_update_profile", { firstName: "Sample" });
      assert.equal(r.isError, false, r.text);
      // No getUser: the stub would fail the call if it were made.
      assert.deepEqual(
        calls.map((c) => [c.method, c.args]),
        [
          ["getCurrentUserId", []],
          ["getMyProfile", []],
          ["updateUserProfile", [USER_ID, { firstName: "Sample", lastName: "User" }]],
        ]
      );
    });
  }

  const notTheCallers: [string, Record<string, unknown>][] = [
    ["another user's userId", { userId: randomUUID(), firstName: "Other", lastName: "Person" }],
    ["a nested record of another user", { user: { id: randomUUID(), firstName: "Other", lastName: "Person" } }],
    ["a nested record without an id", { profile: { userId: USER_ID, firstName: "Other", lastName: "Person" } }],
    ["the caller's id under another key", { ownerId: USER_ID, firstName: "Other", lastName: "Person" }],
    [
      "the caller's id beside another user's names",
      { user: { id: randomUUID(), firstName: "Other", lastName: "Person" }, userId: USER_ID },
    ],
  ];
  for (const [name, profile] of notTheCallers) {
    test(`a profile with ${name} is not used, and the error says so`, async () => {
      const { run, called } = setup({
        getCurrentUserId: async () => USER_ID,
        getMyProfile: async () => profile,
        getUser: async () => {
          throw new Error(`Satori API error 403 on GET /api/users/${USER_ID}: forbidden`);
        },
      });
      const r = await run("user_update_profile", { firstName: "Sample" });
      assert.equal(r.isError, true);
      const top = (profile as { userId?: unknown }).userId === USER_ID;
      assert.match(
        r.text,
        top
          ? /GET \/api\/users\/me\/profile: no lastName in the record Satori returned for this user/
          : /GET \/api\/users\/me\/profile: the record Satori returned doesn't carry this user's id/
      );
      assert.doesNotMatch(r.text, /Person/);
      assert.equal(called("updateUserProfile").length, 0);
    });
  }

  test("the user record (UserResourceDto) counts only with the id the spec gives it", async () => {
    for (const record of [userRecord({ id: undefined, userId: USER_ID }), { user: userRecord() }]) {
      const { run, called } = setup({
        getCurrentUserId: async () => USER_ID,
        getMyProfile: async () => {
          throw new Error("Satori API error 404 on GET /api/users/me/profile: not found");
        },
        getUser: async () => record,
      });
      const r = await run("user_update_profile", { firstName: "Sample" });
      assert.equal(r.isError, true, JSON.stringify(record));
      assert.match(r.text, new RegExp(`GET /api/users/${USER_ID}: the record Satori returned doesn't carry this user's id`));
      assert.equal(called("updateUserProfile").length, 0);
    }
  });

  test("a call with neither name is refused before the sign-in is even resolved", async () => {
    const { run, calls } = setup({});
    const r = await run("user_update_profile", {});
    assert.equal(r.isError, true);
    assert.match(r.text, /Pass firstName, lastName or both/);
    assert.equal(calls.length, 0);
  });

  test("when neither the profile nor the record gives the name, nothing is sent and both reasons are given", async () => {
    const { run, called } = setup({
      getCurrentUserId: async () => USER_ID,
      getMyProfile: async () => myProfile({ id: randomUUID() }),
      getUser: async () => {
        throw new Error(`Satori API error 403 on GET /api/users/${USER_ID}: forbidden`);
      },
    });
    const r = await run("user_update_profile", { firstName: "Sample" });
    assert.equal(r.isError, true);
    assert.match(r.text, /current lastName of your Satori user could not be read/);
    assert.match(r.text, /GET \/api\/users\/me\/profile: the record Satori returned doesn't carry this user's id/);
    assert.match(r.text, /Satori API error 403 on GET \/api\/users\//);
    assert.match(r.text, /Nothing was changed/);
    assert.match(r.text, /pass firstName and lastName/);
    assert.equal(called("updateUserProfile").length, 0);
  });
});

describe("user_update_profile on the real client: the own profile in the identity lookup's shapes", () => {
  const BASE = "https://satori.test.example.com";
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  for (const [name, profile] of [
    ["userId", (id: string) => ({ userId: id, firstName: "Test", lastName: "User" })],
    ["a nested user record", (id: string) => ({ user: { id, firstName: "Test", lastName: "User" } })],
  ] as const) {
    test(`a data consumer's profile with the id as ${name} keeps the name; /api/users/{id} isn't needed`, async () => {
      const id = randomUUID();
      const sent: { method: string; path: string; body: unknown }[] = [];
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input));
        sent.push({
          method: init?.method ?? "GET",
          path: url.pathname,
          body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
        });
        const json = (body: unknown, status = 200) =>
          new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
        if (url.pathname === "/api/users/me/profile") return json(profile(id));
        if (url.pathname === `/api/users/${id}/profile`) return json({ id, firstName: "Sample", lastName: "User" });
        return json({ message: "forbidden" }, 403);
      }) as typeof fetch;
      // A user token whose userId claim names the caller, as the identity lookup reads it.
      const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: "account-1",
        userToken: `${enc({ alg: "none" })}.${enc({ userId: id })}.sig`,
      });
      const handlers: Record<string, Handler> = {};
      const server = {
        tool: (n: string, _d: string, shape: z.ZodRawShape, h: Handler) =>
          (handlers[n] = (args) => h(z.object(shape).parse(args) as Record<string, unknown>)),
      };
      registerUserCatalogTools(server as unknown as ToolRegistrar, client);
      const res = await handlers.user_update_profile({ firstName: "Sample" });
      assert.notEqual(res.isError, true, res.content[0].text);
      assert.deepEqual(sent, [
        { method: "GET", path: "/api/users/me/profile", body: undefined },
        { method: "PUT", path: `/api/users/${id}/profile`, body: { firstName: "Sample", lastName: "User" } },
      ]);
    });
  }
});

// ── Access settings ─────────────────────────────────────────────────

/** ExpirationTimeDto.timeframe in the spec (8882-8908). */
const SPEC_TIMEFRAMES = [
  "Nanos",
  "Micros",
  "Millis",
  "Seconds",
  "Minutes",
  "Hours",
  "HalfDays",
  "Days",
  "Weeks",
  "Months",
  "Years",
  "Decades",
  "Centuries",
  "Millennia",
  "Eras",
  "Forever",
];

describe("admin_update_user_access_settings: a complete ExpirationTimeDto", () => {
  test("value and timeframe are sent together as temporaryCredentialsExpirationTime", async () => {
    const { run, called } = setup({ updateUserAccessSettings: async () => userRecord() });
    const r = await run("admin_update_user_access_settings", {
      id: USER_ID,
      credentialExpirationValue: 8,
      credentialExpirationTimeframe: "Hours",
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateUserAccessSettings")[0].args, [
      USER_ID,
      { temporaryCredentialsExpirationTime: { value: 8, timeframe: "Hours" } },
    ]);
  });

  test("an id alone, or half of the pair, is refused by the schema", () => {
    const { parse } = setup({});
    const p = (args: Record<string, unknown>) => parse("admin_update_user_access_settings", { id: USER_ID, ...args }).success;
    assert.equal(p({}), false);
    assert.equal(p({ credentialExpirationValue: 8 }), false);
    assert.equal(p({ credentialExpirationTimeframe: "Hours" }), false);
    assert.equal(p({ credentialExpirationValue: 8, credentialExpirationTimeframe: "Hours" }), true);
  });

  test("the description warns about the tiny and the endless units, and says a custom setting can't be removed", () => {
    const { tools } = setup({});
    const d = tools.admin_update_user_access_settings.description;
    // credentialExpirationValue is at most 2147483647: about 2.1 s in Nanos, 35.8 min in Micros and 24.9 days in
    // Millis, as admin_update_data_portal_settings says for the same ExpirationTimeDto.
    assert.match(
      d,
      /Nanos, Micros and Millis are fractions of a second, so even the largest value \(2147483647\) keeps the credentials valid only about 2 seconds in Nanos, 36 minutes in Micros or 25 days in Millis,/
    );
    assert.doesNotMatch(d, /within seconds/);
    // Decades and up are finite; only Forever doesn't expire.
    assert.match(d, /Decades, Centuries, Millennia and Eras keep them valid for decades or longer/);
    assert.match(d, /Forever means they don't expire/);
    assert.doesNotMatch(d, /indefinitely/);
    assert.match(d, /can't remove a user's own setting/);
    assert.match(d, /admin_get_identities_with_custom_expiration/);
  });

  test("the timeframe is the spec's enum, case-sensitive, and the value a whole number from 1", () => {
    const { parse } = setup({});
    const p = (value: unknown, timeframe: unknown) =>
      parse("admin_update_user_access_settings", {
        id: USER_ID,
        credentialExpirationValue: value,
        credentialExpirationTimeframe: timeframe,
      }).success;
    for (const t of SPEC_TIMEFRAMES) assert.equal(p(1, t), true, t);
    for (const t of ["hours", "HOURS", "Hour", "Fortnights", ""]) assert.equal(p(1, t), false, t);
    for (const v of [0, -1, 1.5, 2147483648]) assert.equal(p(v, "Hours"), false, String(v));
    assert.equal(p(2147483647, "Hours"), true);
  });
});

// ── Azure SAML identity provider ────────────────────────────────────

const SAML = {
  providerPublicCert: "MIIC-placeholder-cert",
  providerIdentifier: "https://sts.example.net/tenant/",
  providerLoginUrl: "https://login.example.net/tenant/saml2",
  consumerEntityId: "https://satori.example.com/saml/entity",
  consumerServiceUrl: "https://satori.example.com/saml/acs",
};

/** An identity provider record; the spec's IdentityProviderOutput (9670-9698) has no SAML settings. */
function idpRecord(overrides: Record<string, unknown> = {}) {
  return { id: IDP_ID, providerName: "Azure SAML", linkedDataStores: [], ...overrides };
}

describe("admin_update_azure_saml_idp: the whole input is sent, and nothing is cleared unasked", () => {
  test("with all five settings passed nothing is read, and exactly the input is sent", async () => {
    const { run, calls } = setup({ updateAzureSamlIdp: async () => ({ id: IDP_ID }) });
    const r = await run("admin_update_azure_saml_idp", { providerId: IDP_ID, provider: "AZURE_SAML", ...SAML });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      calls.map((c) => [c.method, c.args]),
      [["updateAzureSamlIdp", [IDP_ID, { provider: "AZURE_SAML", ...SAML }]]]
    );
  });

  test("settings left out are kept when Satori's record of the provider carries them", async () => {
    const { run, called } = setup({
      getIdentityProvider: async () => idpRecord({ ...SAML }),
      updateAzureSamlIdp: async () => ({ id: IDP_ID }),
    });
    const r = await run("admin_update_azure_saml_idp", {
      providerId: IDP_ID,
      provider: "AZURE_SAML",
      providerLoginUrl: "https://login.example.net/new/saml2",
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("getIdentityProvider")[0].args, [IDP_ID]);
    assert.deepEqual(called("updateAzureSamlIdp")[0].args, [
      IDP_ID,
      { provider: "AZURE_SAML", ...SAML, providerLoginUrl: "https://login.example.net/new/saml2" },
    ]);
  });

  test("settings the record doesn't carry stop the update, named, until passed or allowed to clear", async () => {
    const { run, called } = setup({
      getIdentityProvider: async () => idpRecord({ providerIdentifier: SAML.providerIdentifier, consumerEntityId: null }),
      updateAzureSamlIdp: async () => ({ id: IDP_ID }),
    });
    const r = await run("admin_update_azure_saml_idp", { providerId: IDP_ID, provider: "AZURE_SAML", providerLoginUrl: "u" });
    assert.equal(r.isError, true);
    assert.match(r.text, /providerPublicCert, consumerEntityId, consumerServiceUrl/);
    assert.match(r.text, /Nothing was changed/);
    assert.match(r.text, /allowClearing/);
    assert.equal(called("updateAzureSamlIdp").length, 0);

    // Allowing only some of them is not enough.
    const r2 = await run("admin_update_azure_saml_idp", {
      providerId: IDP_ID,
      provider: "AZURE_SAML",
      providerLoginUrl: "u",
      allowClearing: ["consumerEntityId", "consumerServiceUrl"],
    });
    assert.equal(r2.isError, true);
    assert.match(r2.text, /current providerPublicCert \(/);
    assert.equal(called("updateAzureSamlIdp").length, 0);
  });

  test("a setting the record carries as something other than a string is not sent back", async () => {
    const { run, called } = setup({
      getIdentityProvider: async () =>
        idpRecord({
          ...SAML,
          providerPublicCert: { value: SAML.providerPublicCert },
          consumerEntityId: 42,
          consumerServiceUrl: [SAML.consumerServiceUrl],
        }),
      updateAzureSamlIdp: async () => ({ id: IDP_ID }),
    });
    const r = await run("admin_update_azure_saml_idp", { providerId: IDP_ID, provider: "AZURE_SAML", providerLoginUrl: "u" });
    assert.equal(r.isError, true);
    assert.match(r.text, /current providerPublicCert, consumerEntityId, consumerServiceUrl \(/);
    assert.match(r.text, /Nothing was changed/);
    assert.equal(called("updateAzureSamlIdp").length, 0);

    // Listed in allowClearing, they are left out of the body, not sent as the record had them.
    const r2 = await run("admin_update_azure_saml_idp", {
      providerId: IDP_ID,
      provider: "AZURE_SAML",
      providerLoginUrl: "u",
      allowClearing: ["providerPublicCert", "consumerEntityId", "consumerServiceUrl"],
    });
    assert.equal(r2.isError, false, r2.text);
    assert.deepEqual(called("updateAzureSamlIdp")[0].args, [
      IDP_ID,
      { provider: "AZURE_SAML", providerIdentifier: SAML.providerIdentifier, providerLoginUrl: "u" },
    ]);
  });

  test("allowClearing sends the update without the settings it lists; one the record carries is still kept", async () => {
    const { run, called } = setup({
      getIdentityProvider: async () => idpRecord({ providerIdentifier: SAML.providerIdentifier }),
      updateAzureSamlIdp: async () => ({ id: IDP_ID }),
    });
    const r = await run("admin_update_azure_saml_idp", {
      providerId: IDP_ID,
      provider: "AZURE_SAML",
      providerPublicCert: SAML.providerPublicCert,
      providerLoginUrl: SAML.providerLoginUrl,
      allowClearing: ["providerIdentifier", "consumerEntityId", "consumerServiceUrl"],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateAzureSamlIdp")[0].args, [
      IDP_ID,
      {
        provider: "AZURE_SAML",
        providerPublicCert: SAML.providerPublicCert,
        providerIdentifier: SAML.providerIdentifier,
        providerLoginUrl: SAML.providerLoginUrl,
      },
    ]);
  });

  test("an empty string passed is sent as given", async () => {
    const { run, called } = setup({ updateAzureSamlIdp: async () => ({ id: IDP_ID }) });
    const r = await run("admin_update_azure_saml_idp", {
      providerId: IDP_ID,
      provider: "AZURE_SAML",
      ...SAML,
      consumerEntityId: "",
    });
    assert.equal(r.isError, false, r.text);
    assert.equal(called("updateAzureSamlIdp")[0].args[1].consumerEntityId, "");
  });

  for (const [name, read] of [
    ["a failed read", async () => {
      throw new Error("Satori API error 404");
    }],
    ["another provider's record", async () => idpRecord({ id: randomUUID(), ...SAML })],
    ["a list", async () => [idpRecord({ ...SAML })]],
    ["an empty 2xx body", async () => ({ success: true, status: 204 })],
  ] as [string, Impl][]) {
    test(`${name} stops the update, even with allowClearing for every setting`, async () => {
      const { run, called } = setup({ getIdentityProvider: read });
      const r = await run("admin_update_azure_saml_idp", {
        providerId: IDP_ID,
        provider: "AZURE_SAML",
        providerLoginUrl: "u",
        allowClearing: ["providerPublicCert", "providerIdentifier", "consumerEntityId", "consumerServiceUrl"],
      });
      assert.equal(r.isError, true);
      assert.match(r.text, /Nothing was changed|nothing was changed/);
      assert.match(r.text, /admin_list_identity_providers/);
      assert.equal(called("updateAzureSamlIdp").length, 0);
    });
  }

  test("the schema takes the spec's provider enum and only the five settings in allowClearing", () => {
    const { parse } = setup({});
    const p = (args: Record<string, unknown>) => parse("admin_update_azure_saml_idp", { providerId: IDP_ID, ...args }).success;
    assert.equal(p({ provider: "AZURE_SAML" }), true);
    assert.equal(p({}), false);
    assert.equal(p({ provider: "azure_saml" }), false);
    assert.equal(p({ provider: "AZURE_SAML", allowClearing: ["provider"] }), false);
    assert.equal(p({ provider: "AZURE_SAML", allowClearing: [] }), false);
    assert.equal(parse("admin_update_azure_saml_idp", { providerId: "", provider: "AZURE_SAML" }).success, false);
  });
});

describe("Azure SAML certificate tools", () => {
  test("satoriPublicCert must be non-empty, as AzureSamlCertificateInput requires", () => {
    const { parse } = setup({});
    for (const name of ["admin_activate_azure_saml_certificate", "admin_delete_azure_saml_certificate"]) {
      assert.equal(parse(name, { providerId: IDP_ID, satoriPublicCert: "" }).success, false, name);
      assert.equal(parse(name, { providerId: IDP_ID, satoriPublicCert: "cert" }).success, true, name);
      assert.equal(parse(name, { providerId: "", satoriPublicCert: "cert" }).success, false, name);
    }
  });

  test("the certificate tools say the certificate comes from satoriPublicCerts, not admin_get_identity_provider", () => {
    const { tools } = setup({});
    for (const name of ["admin_activate_azure_saml_certificate", "admin_delete_azure_saml_certificate"]) {
      const d = tools[name].description;
      assert.match(d, /satoriPublicCerts/, name);
      // Every SAML write returns SamlIdpOutput with the certificates, activate and delete included.
      for (const source of [
        "admin_generate_azure_saml_certificate",
        "admin_activate_azure_saml_certificate",
        "admin_delete_azure_saml_certificate",
        "admin_extend_azure_saml_certificate",
        "admin_create_azure_saml_idp",
        "admin_update_azure_saml_idp",
      ]) {
        assert.match(d, new RegExp(`result of any of [^.]*${source}`), `${name}: ${source}`);
      }
      assert.doesNotMatch(d, /\(from admin_get_identity_provider\)/, name);
      // Those sources are all writes: the model is told to ask rather than run one to list the certificates.
      assert.match(d, /No read-only tool returns the certificates/, name);
      assert.match(d, /ask the user for the certificate rather than running one of them/, name);
    }
    assert.doesNotMatch(tools.admin_get_identity_provider.description, /status/);
    assert.match(tools.admin_get_identity_provider.description, /documents no SAML settings or certificates/);
  });
});

// ── Lists ───────────────────────────────────────────────────────────

describe("list tools page as the spec does", () => {
  test("admin_list_identity_providers passes search and paging", async () => {
    const list = { records: [], count: 0 };
    const { run, called } = setup({ listIdentityProviders: async () => list });
    const r = await run("admin_list_identity_providers", { search: "azure", page: 1, pageSize: 50 });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, list);
    await run("admin_list_identity_providers", {});
    assert.deepEqual(
      called("listIdentityProviders").map((c) => c.args),
      [[{ search: "azure", page: 1, pageSize: 50 }], [{ search: undefined, page: undefined, pageSize: undefined }]]
    );
  });

  test("user_my_db_access passes paging", async () => {
    const { run, called } = setup({ getDataStoreAccessDetails: async () => ({ records: [], count: 0, dataStoreDetails: [] }) });
    const r = await run("user_my_db_access", { page: 2, pageSize: 25 });
    assert.equal(r.isError, false, r.text);
    await run("user_my_db_access", {});
    assert.deepEqual(
      called("getDataStoreAccessDetails").map((c) => c.args),
      [[{ page: 2, pageSize: 25 }], [{ page: undefined, pageSize: undefined }]]
    );
  });

  test("each list tool says pages start at 0, the default size is 5, and how to see that more pages exist", () => {
    const { tools } = setup({});
    const access: Record<string, { description: string }> = {};
    registerAdminAccessTools(
      { tool: (name: string, description: string) => (access[name] = { description }) } as unknown as ToolRegistrar,
      {} as SatoriClient
    );
    const all = { ...tools, ...access };
    for (const name of [
      "admin_list_users",
      "admin_list_groups",
      "admin_list_idp_groups",
      "admin_list_identity_providers",
      "admin_list_access_rules",
      "admin_list_instant_access_rules",
      "admin_list_access_request_rules",
      "admin_list_all_requests",
      "admin_list_dataset_access_requests",
      "user_browse_datasets",
      "user_my_dataset_access",
      "user_my_db_access",
      "user_list_self_service_rules",
      "user_list_access_request_rules",
    ]) {
      const d = all[name].description;
      assert.match(d, /page 0 \(the default\) is the first/, name);
      assert.match(d, /5 (per page )?unless pageSize is set|5 \w+ unless pageSize is set/, name);
      assert.match(d, /count in the result is the total/, name);
    }
  });
});

// ── Descriptions ────────────────────────────────────────────────────

describe("descriptions", () => {
  test("every tool named in these modules' descriptions exists", () => {
    const { tools } = setup({});
    for (const [name, { description, shape }] of Object.entries(tools)) {
      const text = [description, ...Object.values(shape).map((s) => (s as z.ZodType).description ?? "")].join(" ");
      for (const ref of text.match(/\b(?:admin|user)_[a-z_]+\b/g) ?? []) {
        assert.ok(ref in TOOL_POLICIES, `${name} names ${ref}, which is not a tool`);
      }
    }
  });

  test("the my-access views promise only what DatasetAccessDetails*Output carries", () => {
    const { tools } = setup({});
    const list = tools.user_my_dataset_access.description;
    assert.match(list, /hasPermission/);
    assert.match(list, /canRequest/);
    assert.match(list, /hasPendingRequest/);
    assert.match(list, /Datasets you can't access are listed too/);
    assert.doesNotMatch(list, /expiration dates/);
    const one = tools.user_my_access_to_dataset.description;
    assert.match(one, /timeLimit\.shouldExpire, without the time it ends/);
    assert.doesNotMatch(one, /expiration\b/);
  });

  test("admin_delete_group doesn't promise what the undocumented force flag does", () => {
    const { tools } = setup({});
    const d = tools.admin_delete_group.description;
    assert.match(d, /doesn't document what it does/);
    assert.match(d, /confirm/);
  });
});
