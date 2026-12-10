/**
 * Handler tests for the admin security policy and masking tools
 * (src/tools/admin-policies.ts): admin_list_security_policies' search, which
 * this server applies to the list because the endpoint has none, the
 * requests the list tools send, and the IDs the get tools refuse. The first
 * blocks use a stub client that records every call; the last drives the real
 * SatoriClient against a stubbed fetch. Nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import type { ToolRegistrar } from "../src/tool-policy.js";
import { SatoriClient } from "../src/satori-client.js";
import { registerAdminPoliciesTools } from "../src/tools/admin-policies.js";

type Handler = (args: Record<string, unknown>) => Promise<{ content: { text: string }[]; isError?: boolean }>;
type Impl = (...args: any[]) => unknown;

/** Register the tools against a stub client; a client method the test didn't provide fails the call. */
function setup(impls: Record<string, Impl>) {
  // args are any, as in the other handler tests: each test reads the body it expects.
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
  const handlers: Record<string, Handler> = {};
  const shapes: Record<string, z.ZodRawShape> = {};
  const descriptions: Record<string, string> = {};
  const server = {
    tool: (name: string, description: string, shape: z.ZodRawShape, handler: Handler) => {
      handlers[name] = handler;
      shapes[name] = shape;
      descriptions[name] = description;
    },
  };
  registerAdminPoliciesTools(server as unknown as ToolRegistrar, client as unknown as SatoriClient);

  const parse = (name: string, args: Record<string, unknown>) => z.object(shapes[name]).safeParse(args);
  const run = async (name: string, args: Record<string, unknown>) => {
    const parsed = parse(name, args);
    if (!parsed.success) throw new Error(`schema rejected ${name} args: ${parsed.error.message}`);
    const res = await handlers[name](parsed.data as Record<string, unknown>);
    const text = res.content[0].text;
    return { isError: res.isError === true, text, json: res.isError ? null : JSON.parse(text) };
  };
  const called = (method: string) => calls.filter((c) => c.method === method);
  return { run, parse, shapes, called, descriptions };
}

/** The list as GET /api/v1/security-policies returns it: SecurityPolicyMinimalQueryResponse (spec 10863-10896). */
function policyList() {
  return {
    records: [
      { id: "policy-1", name: "PII masking", currentUserIsOwner: true },
      { id: "policy-2", name: "Finance row-level security", nameCreatedBy: "audit-owner", parentId: "account-masking" },
      { id: "policy-3", name: "strict-pii" },
      { id: "policy-4" },
    ],
    count: 4,
  };
}

describe("admin_list_security_policies", () => {
  test("search keeps the policies whose name contains it, ignoring case, and count follows", async () => {
    const { run, called } = setup({ listSecurityPolicies: async () => policyList() });
    const r = await run("admin_list_security_policies", { search: "PiI" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, {
      records: [
        { id: "policy-1", name: "PII masking", currentUserIsOwner: true },
        { id: "policy-3", name: "strict-pii" },
      ],
      count: 2,
    });
    // The endpoint has no search, paging or other parameter to pass on.
    assert.deepEqual(called("listSecurityPolicies").map((c) => c.args), [[]]);
  });

  test("search matches the name only, not the id or any other field", async () => {
    // "policy" is in every id, "audit" only in nameCreatedBy, "account" only
    // in parentId, and "masking" in parentId as well as policy-1's name.
    const { run } = setup({ listSecurityPolicies: async () => policyList() });
    for (const search of ["policy", "policy-4", "audit", "account", "true"]) {
      const r = await run("admin_list_security_policies", { search });
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(r.json, { records: [], count: 0 }, search);
    }
    const r = await run("admin_list_security_policies", { search: "masking" });
    assert.deepEqual(
      r.json.records.map((p: { id: string }) => p.id),
      ["policy-1"]
    );
  });

  test("search is refused when Satori's count shows the list is incomplete", async () => {
    const partial = { records: policyList().records.slice(0, 2), count: 4 };
    const { run } = setup({ listSecurityPolicies: async () => partial });
    const r = await run("admin_list_security_policies", { search: "pii" });
    assert.equal(r.isError, true, r.text);
    assert.match(r.text, /returned 2 of 4 security policies/);
    assert.match(r.text, /without search/);
    // Without search the list is returned as Satori sent it, count included.
    const all = await run("admin_list_security_policies", {});
    assert.equal(all.isError, false, all.text);
    assert.deepEqual(all.json, partial);
  });

  test("a list without a count is filtered", async () => {
    const { run } = setup({ listSecurityPolicies: async () => ({ records: policyList().records }) });
    const r = await run("admin_list_security_policies", { search: "pii" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      r.json,
      {
        records: [
          { id: "policy-1", name: "PII masking", currentUserIsOwner: true },
          { id: "policy-3", name: "strict-pii" },
        ],
        count: 2,
      }
    );
  });

  test("a search that matches nothing returns an empty list with count 0", async () => {
    const { run } = setup({ listSecurityPolicies: async () => policyList() });
    const r = await run("admin_list_security_policies", { search: "no such policy" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, { records: [], count: 0 });
  });

  test("without search, or with an empty one, the list is returned as Satori sent it", async () => {
    const { run, called } = setup({ listSecurityPolicies: async () => policyList() });
    for (const args of [{}, { search: "" }, { search: "   " }]) {
      const r = await run("admin_list_security_policies", args);
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(r.json, policyList());
    }
    assert.deepEqual(called("listSecurityPolicies").map((c) => c.args), [[], [], []]);
  });

  test("a bare list is filtered the same way", async () => {
    const { run } = setup({ listSecurityPolicies: async () => policyList().records });
    const r = await run("admin_list_security_policies", { search: "finance" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, [
      { id: "policy-2", name: "Finance row-level security", nameCreatedBy: "audit-owner", parentId: "account-masking" },
    ]);
  });

  test("a list in an unexpected form is refused with search rather than returned unfiltered", async () => {
    for (const answer of [{ message: "something else" }, null, "text"]) {
      const { run } = setup({ listSecurityPolicies: async () => answer });
      const r = await run("admin_list_security_policies", { search: "pii" });
      assert.equal(r.isError, true, `${JSON.stringify(answer)}: ${r.text}`);
      assert.match(r.text, /search could not be applied/);
      assert.match(r.text, /without search/);
    }
  });

  test("the schema has search only: the endpoint has no paging", () => {
    const { shapes, parse } = setup({});
    assert.deepEqual(Object.keys(shapes.admin_list_security_policies), ["search"]);
    assert.equal(parse("admin_list_security_policies", { search: "x".repeat(257) }).success, false);
  });
});

describe("admin_list_masking_profiles", () => {
  test("page and pageSize are passed on, and nothing else", async () => {
    const { run, called } = setup({ listMaskingProfiles: async () => ({ records: [], count: 0 }) });
    await run("admin_list_masking_profiles", { page: 0, pageSize: 20 });
    await run("admin_list_masking_profiles", {});
    assert.deepEqual(called("listMaskingProfiles").map((c) => c.args), [
      [{ page: 0, pageSize: 20 }],
      [{ page: undefined, pageSize: undefined }],
    ]);
  });

  test("the schema takes the spec's integer paging only", () => {
    const { parse } = setup({});
    assert.equal(parse("admin_list_masking_profiles", { page: 0, pageSize: 5 }).success, true);
    assert.equal(parse("admin_list_masking_profiles", { page: 1.5 }).success, false);
    assert.equal(parse("admin_list_masking_profiles", { page: -1 }).success, false);
    assert.equal(parse("admin_list_masking_profiles", { pageSize: 0 }).success, false);
    assert.equal(parse("admin_list_masking_profiles", { pageSize: 2.5 }).success, false);
    // int32, as the spec types them.
    assert.equal(parse("admin_list_masking_profiles", { page: 2147483647, pageSize: 2147483647 }).success, true);
    assert.equal(parse("admin_list_masking_profiles", { page: 2147483648 }).success, false);
    assert.equal(parse("admin_list_masking_profiles", { pageSize: 3e9 }).success, false);
  });
});

describe("admin_list_masking_templates", () => {
  test("takes no arguments and passes none to the client", async () => {
    const templates = { records: [{ id: "template-1", name: "Hash", maskConfigs: [{ type: "HASH" }] }], count: 1 };
    const { run, shapes, called } = setup({ listMaskingTemplates: async () => templates });
    assert.deepEqual(Object.keys(shapes.admin_list_masking_templates), []);
    const r = await run("admin_list_masking_templates", {});
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, templates);
    assert.deepEqual(called("listMaskingTemplates").map((c) => c.args), [[]]);
  });
});

// ── Masking profiles: MaskProfileInput ───────────────────────────────

/** A masking profile as GET /api/v1/masking/{id} returns it (MaskProfileOutput, spec 10371-10398). */
function maskingProfile(overrides: Record<string, unknown> = {}) {
  return {
    id: "profile-1",
    parentId: "account-1",
    entityVersion: 4,
    createdAt: "2026-01-01T00:00:00Z",
    nameCreatedBy: "Admin One",
    name: "Contact masking",
    description: "Masks contact details",
    maskConfigs: [
      { id: "cfg-1", tag: "EMAIL", type: "EMAIL_PREFIX" },
      { tag: "PHONE_NUMBER", type: "REPLACE_CHAR", replacement: "*", continueWith: { type: "HASH", id: "cfg-2" } },
      { tag: "ADDRESS", type: "TRUNCATE", truncate: 3, sqlFunction: null },
    ],
    ...overrides,
  };
}

/** maskingProfile()'s maskConfigs as MaskConfig inputs: output-only ids and nulls left out. */
const MASK_CONFIGS_AS_INPUT = [
  { tag: "EMAIL", type: "EMAIL_PREFIX" },
  { tag: "PHONE_NUMBER", type: "REPLACE_CHAR", replacement: "*", continueWith: { type: "HASH" } },
  { tag: "ADDRESS", type: "TRUNCATE", truncate: 3 },
];

describe("masking profile bodies follow MaskProfileInput", () => {
  test("maskConfigs are MaskConfig objects: the spec's mask types, at least one, no unknown keys", () => {
    const { parse } = setup({});
    const create = (maskConfigs: unknown) => parse("admin_create_masking_profile", { name: "P", maskConfigs });
    assert.equal(create([{ tag: "EMAIL", type: "EMAIL_PREFIX" }]).success, true);
    assert.equal(create(MASK_CONFIGS_AS_INPUT).success, true);
    for (const bad of [
      [],
      [{ tag: "EMAIL", type: "EMAIL_PREFIX_ONLY" }],
      [{ tag: "EMAIL", type: "email_prefix" }],
      [{ tag: "EMAIL", maskType: "HASH" }],
      [{ tag: "EMAIL", type: "TRUNCATE", truncate: 2.5 }],
      [{ tag: "EMAIL", type: "HASH", continueWith: { type: "HASH", tag: "EMAIL" } }],
      ["EMAIL"],
    ]) {
      assert.equal(create(bad).success, false, JSON.stringify(bad));
      assert.equal(parse("admin_update_masking_profile", { id: "profile-1", maskConfigs: bad }).success, false, JSON.stringify(bad));
    }
    assert.equal(parse("admin_create_masking_profile", { name: "", maskConfigs: MASK_CONFIGS_AS_INPUT }).success, false);
  });

  test("admin_create_masking_profile POSTs name, description and maskConfigs", async () => {
    const { run, called } = setup({ createMaskingProfile: async () => ({ id: "profile-2" }) });
    const r = await run("admin_create_masking_profile", { name: "P", maskConfigs: [{ tag: "EMAIL", type: "HASH" }] });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createMaskingProfile")[0].args, [{ name: "P", maskConfigs: [{ tag: "EMAIL", type: "HASH" }] }]);
  });
});

describe("admin_update_masking_profile: read-modify-write", () => {
  test("a rename keeps the description and maskConfigs, in the input shape", async () => {
    const { run, called } = setup({ getMaskingProfile: async () => maskingProfile(), updateMaskingProfile: async () => ({}) });
    const r = await run("admin_update_masking_profile", { id: "profile-1", name: "Contacts" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("getMaskingProfile")[0].args, ["profile-1"]);
    assert.deepEqual(called("updateMaskingProfile")[0].args, [
      "profile-1",
      { name: "Contacts", description: "Masks contact details", maskConfigs: MASK_CONFIGS_AS_INPUT },
    ]);
  });

  test("passed maskConfigs replace the list; an empty description clears it", async () => {
    const { run, called } = setup({ getMaskingProfile: async () => maskingProfile(), updateMaskingProfile: async () => ({}) });
    const maskConfigs = [{ tag: "EMAIL", type: "REDACT" }];
    const r = await run("admin_update_masking_profile", { id: "profile-1", description: "", maskConfigs });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateMaskingProfile")[0].args[1], { name: "Contact masking", description: "", maskConfigs });
  });

  test("a profile without a description sends none", async () => {
    const { run, called } = setup({
      getMaskingProfile: async () => maskingProfile({ description: null }),
      updateMaskingProfile: async () => ({}),
    });
    const r = await run("admin_update_masking_profile", { id: "profile-1", name: "Contacts" });
    assert.equal(r.isError, false, r.text);
    assert.ok(!("description" in called("updateMaskingProfile")[0].args[1]));
  });

  test("a continueWith whose settings are all null is left out, not sent as {}", async () => {
    const continueWith = { type: null, replacement: null, truncate: null, functionId: null, sqlFunction: null };
    const { run, called } = setup({
      getMaskingProfile: async () => maskingProfile({ maskConfigs: [{ tag: "EMAIL", type: "EMAIL_PREFIX", continueWith }] }),
      updateMaskingProfile: async () => ({}),
    });
    const r = await run("admin_update_masking_profile", { id: "profile-1", name: "N2" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateMaskingProfile")[0].args[1].maskConfigs, [{ tag: "EMAIL", type: "EMAIL_PREFIX" }]);
  });

  test("a call with nothing to change is refused before any request", async () => {
    const { run, called } = setup({});
    const r = await run("admin_update_masking_profile", { id: "profile-1" });
    assert.equal(r.isError, true);
    assert.match(r.text, /Nothing to change: pass name, description or maskConfigs/);
    assert.equal(called("getMaskingProfile").length + called("updateMaskingProfile").length, 0);
  });

  test("current values that can't be sent back stop the update, unless the caller replaces them", async () => {
    for (const [overrides, message] of [
      [{ maskConfigs: undefined }, /current maskConfigs .*no list of them.*Pass maskConfigs/],
      [{ maskConfigs: [] }, /current maskConfigs .*no list of them/],
      [{ maskConfigs: ["EMAIL"] }, /current maskConfigs .*config 1 is not an object/],
      [{ maskConfigs: [{ tag: "EMAIL", type: "NEW_MASK" }] }, /current maskConfigs .*config 1 has a value of an unexpected type/],
      [{ maskConfigs: [MASK_CONFIGS_AS_INPUT[0], { tag: "EMAIL", type: "HASH", truncate: "3" }] }, /current maskConfigs .*config 2/],
      [{ maskConfigs: [{ tag: "EMAIL", type: "HASH", continueWith: "HASH" }] }, /current maskConfigs .*config 1/],
      [{ description: 7 }, /current description .* Pass description/],
      [{ name: "" }, /current name .* Pass name/],
    ] as const) {
      const { run, called } = setup({ getMaskingProfile: async () => maskingProfile(overrides) });
      // The name case passes a description; every other case renames, so it needs the current values.
      const args = "name" in overrides ? { id: "profile-1", description: "x" } : { id: "profile-1", name: "Renamed" };
      const r = await run("admin_update_masking_profile", args);
      assert.equal(r.isError, true, JSON.stringify(overrides));
      assert.match(r.text, message);
      assert.match(r.text, /Nothing was changed/);
      assert.equal(called("updateMaskingProfile").length, 0);
    }
    const { run, called } = setup({
      getMaskingProfile: async () => maskingProfile({ maskConfigs: [{ tag: "EMAIL", type: "NEW_MASK" }] }),
      updateMaskingProfile: async () => ({}),
    });
    const r = await run("admin_update_masking_profile", { id: "profile-1", maskConfigs: [{ tag: "EMAIL", type: "HASH" }] });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateMaskingProfile")[0].args[1].maskConfigs, [{ tag: "EMAIL", type: "HASH" }]);
  });

  test("a profile that can't be read is not changed", async () => {
    for (const getMaskingProfile of [
      async () => {
        throw new Error("Satori API error 404 on GET /api/v1/masking/x");
      },
      async () => ({ success: true, status: 200 }),
      async () => [maskingProfile()],
    ]) {
      const { run, called } = setup({ getMaskingProfile });
      const r = await run("admin_update_masking_profile", { id: "profile-1", name: "Contacts" });
      assert.equal(r.isError, true);
      assert.match(r.text, /nothing was changed/);
      assert.equal(called("updateMaskingProfile").length, 0);
    }
  });
});

// ── Security policies: SecurityPolicyInput ───────────────────────────

const MASKING_PROFILE = {
  active: true,
  rules: [
    {
      id: "rule-1",
      description: "Mask contacts for everyone",
      active: true,
      criteria: { condition: "IS", identity: { identityType: "EVERYONE" } },
      maskingAction: { type: "APPLY_MASKING_PROFILE", maskingProfileId: "profile-1" },
    },
  ],
};

const RLS_PROFILE = {
  active: true,
  rules: [
    {
      id: "rls-1",
      active: true,
      filter: {
        dataStoreId: "store-1",
        locationPath: [{ name: "sales", type: "DATABASE" }, { name: "public" }, { name: "orders", type: "TABLE" }],
        logicYaml: "and: []",
        advanced: false,
      },
    },
  ],
  maps: [
    {
      name: "region",
      filters: [
        {
          criteria: { condition: "IS", identity: { identityType: "GROUP", identity: "emea", id: "group-1" } },
          values: { type: "STRING", values: ["EMEA"] },
        },
      ],
      defaults: { type: "NO_VALUE", values: [] },
    },
  ],
};

/** A security policy as GET /api/v1/security-policies/{id} returns it (SecurityPolicyOutput, spec 10811-10845). */
function securityPolicy(overrides: Record<string, unknown> = {}) {
  return {
    id: "policy-1",
    entityVersion: 2,
    name: "Contacts",
    stats: { datasets: 3 },
    currentUserPermissions: { canEdit: true },
    profiles: { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE },
    ...overrides,
  };
}

describe("security policy bodies follow SecurityPolicyInput", () => {
  test("profiles are typed down to the rules: enums checked, unknown keys refused", () => {
    const { parse } = setup({});
    const create = (profiles: unknown) => parse("admin_create_security_policy", { name: "P", profiles });
    assert.equal(create({ masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE }).success, true);
    assert.equal(create({ rowLevelSecurity: { rules: [{ filter: { locationPath: "sales.public.orders" } }] } }).success, true);
    const rule = MASKING_PROFILE.rules[0];
    for (const bad of [
      { rowLevelSecurtiy: RLS_PROFILE },
      { masking: { ...MASKING_PROFILE, enabled: true } },
      { masking: { rules: [{ ...rule, maskingAction: { type: "APPLY_MASKING_PROFILE", maskingProfileID: "profile-1" } }] } },
      { masking: { rules: [{ ...rule, maskingAction: { maskingProfileId: "profile-1" } }] } },
      { masking: { rules: [{ ...rule, criteria: { condition: "EQUALS" } }] } },
      { masking: { rules: [{ ...rule, criteria: { identity: { identityType: "ROLE" } } }] } },
      { rowLevelSecurity: { rules: [{ filter: { locationPath: [{ name: "sales", type: "DB" }] } }] } },
      { rowLevelSecurity: { rules: [{ filter: { locationPrefix: { type: "RELATIONAL_TABLE_LOCATION", database: "sales" } } }] } },
      { rowLevelSecurity: { maps: [{ name: "m", defaults: { type: "ANY_VALUE" } }] } },
      { rowLevelSecurity: { maps: [{ name: "m", filters: [{ values: { type: "NO_VALUE" } }] }] } },
    ]) {
      assert.equal(create(bad).success, false, JSON.stringify(bad));
      assert.equal(parse("admin_update_security_policy", { id: "policy-1", profiles: bad }).success, false, JSON.stringify(bad));
    }
    assert.equal(parse("admin_create_security_policy", { name: "" }).success, false);
  });

  test("admin_create_security_policy POSTs name and profiles as given", async () => {
    const { run, called } = setup({ createSecurityPolicy: async () => ({ id: "policy-2" }) });
    const r = await run("admin_create_security_policy", { name: "P", profiles: { masking: MASKING_PROFILE } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createSecurityPolicy")[0].args, [{ name: "P", profiles: { masking: MASKING_PROFILE } }]);
  });
});

describe("row-level security filters: the deprecated locationPrefix", () => {
  const filter = (f: Record<string, unknown>) => ({ rowLevelSecurity: { rules: [{ id: "rls-9", active: true, filter: { dataStoreId: "store-1", ...f } }] } });
  const PREFIX = { type: "RELATIONAL_TABLE_LOCATION", db: "sales", schema: "public", table: "orders" };

  test("beside a locationPath the prefix is not sent, on create and update", async () => {
    const { run, called } = setup({
      createSecurityPolicy: async () => ({ id: "policy-2" }),
      getSecurityPolicy: async () => securityPolicy(),
      updateSecurityPolicy: async () => ({}),
    });
    for (const locationPath of ["sales.public.orders", [{ name: "sales" }, { name: "public" }, { name: "orders" }]]) {
      const profiles = filter({ locationPath, locationPrefix: PREFIX });
      const sent = { rowLevelSecurity: { rules: [{ id: "rls-9", active: true, filter: { dataStoreId: "store-1", locationPath } }] } };
      const c = await run("admin_create_security_policy", { name: "P", profiles });
      assert.equal(c.isError, false, c.text);
      assert.deepEqual(called("createSecurityPolicy").at(-1)!.args[0].profiles, sent);
      const u = await run("admin_update_security_policy", { id: "policy-1", profiles });
      assert.equal(u.isError, false, u.text);
      assert.deepEqual(called("updateSecurityPolicy").at(-1)!.args[1].profiles.rowLevelSecurity.rules, sent.rowLevelSecurity.rules);
    }
  });

  test("as the only location the prefix is sent, and must name its outermost level", async () => {
    const { parse, run, called } = setup({ createSecurityPolicy: async () => ({ id: "policy-2" }) });
    const ok = (locationPrefix: unknown, extra: Record<string, unknown> = {}) =>
      parse("admin_create_security_policy", { name: "P", profiles: filter({ locationPrefix, ...extra }) }).success;
    for (const good of [
      PREFIX,
      { type: "MYSQL_TABLE_LOCATION", db: "crm" },
      { type: "ATHENA_TABLE_LOCATION", catalog: "awsdatacatalog" },
      { type: "ATHENA_TABLE_LOCATION", db: "logs", table: "events" },
      { type: "MONGO_TABLE_LOCATION", db: "app" },
      { type: "S3_TABLE_LOCATION", bucket: "lake" },
      { type: "DATABRICKS_TABLE_LOCATION", catalog: "main", table: "t" },
      { type: "GRAPHQL_TABLE_LOCATION", endpoint: "https://api.example.com/graphql" },
    ]) {
      assert.equal(ok(good), true, JSON.stringify(good));
    }
    for (const [bad, needs] of [
      [{ type: "RELATIONAL_TABLE_LOCATION", schema: "public", table: "orders" }, "db"],
      [{ type: "MYSQL_TABLE_LOCATION", table: "orders" }, "db"],
      [{ type: "ATHENA_TABLE_LOCATION", table: "events" }, "catalog or db"],
      [{ type: "MONGO_TABLE_LOCATION", collection: "users" }, "db"],
      [{ type: "S3_TABLE_LOCATION", objectKey: "a/b" }, "bucket"],
      [{ type: "DATABRICKS_TABLE_LOCATION", schema: "s", table: "t" }, "catalog"],
      [{ type: "GRAPHQL_TABLE_LOCATION", rootType: "Query" }, "endpoint"],
    ] as const) {
      for (const extra of [{}, { locationPath: [] }]) {
        const r = parse("admin_create_security_policy", { name: "P", profiles: filter({ locationPrefix: bad, ...extra }) });
        assert.equal(r.success, false, JSON.stringify([bad, extra]));
        assert.ok(
          r.error!.issues.some((i) => i.message.startsWith(`A deprecated ${bad.type} locationPrefix without a locationPath needs ${needs}, which says where it is.`)),
          JSON.stringify(r.error!.issues)
        );
      }
      // With a locationPath it isn't sent, so it isn't checked.
      assert.equal(ok(bad, { locationPath: "sales.public.orders" }), true, JSON.stringify(bad));
    }
    const r = await run("admin_create_security_policy", { name: "P", profiles: filter({ locationPrefix: PREFIX, locationPath: [] }) });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createSecurityPolicy")[0].args[0].profiles.rowLevelSecurity.rules[0].filter, {
      dataStoreId: "store-1",
      locationPath: [],
      locationPrefix: PREFIX,
    });
  });

  test("rules kept from the current policy are sent back as they are, prefix included", async () => {
    const kept = {
      ...RLS_PROFILE,
      rules: [
        { id: "rls-old", active: true, filter: { dataStoreId: "store-1", locationPath: "sales.public.orders", locationPrefix: { type: "RELATIONAL_TABLE_LOCATION", table: "orders" } } },
      ],
    };
    const { run, called } = setup({
      getSecurityPolicy: async () => securityPolicy({ profiles: { masking: MASKING_PROFILE, rowLevelSecurity: kept } }),
      updateSecurityPolicy: async () => ({}),
    });
    for (const args of [{ name: "Renamed" }, { profiles: { rowLevelSecurity: { active: false } } }]) {
      const r = await run("admin_update_security_policy", { id: "policy-1", ...args });
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(called("updateSecurityPolicy").at(-1)!.args[1].profiles.rowLevelSecurity.rules, kept.rules);
    }
  });

  test("the profile description says how the prefix is handled", () => {
    const { shapes } = setup({});
    for (const name of ["admin_create_security_policy", "admin_update_security_policy"]) {
      const json = JSON.stringify(z.toJSONSchema(z.object(shapes[name])));
      assert.match(json, /A filter's deprecated locationPrefix is not sent when the filter has a locationPath; without one, the prefix must name its outermost level \(db, or catalog or db for Athena, bucket for S3, catalog for Databricks, endpoint for GraphQL\)\. Rules kept from the current policy are sent back as they are\./, name);
    }
  });
});

describe("admin_update_masking_profile: what new maskConfigs remove", () => {
  test("the tags the current list masks and the new one doesn't are reported beside Satori's answer", async () => {
    const { run } = setup({ getMaskingProfile: async () => maskingProfile(), updateMaskingProfile: async () => ({ id: "profile-1" }) });
    // EMAIL stays masked, with another mask; PHONE_NUMBER and ADDRESS are no longer masked.
    const r = await run("admin_update_masking_profile", { id: "profile-1", maskConfigs: [{ tag: "EMAIL", type: "HASH" }, { tag: "SSN", type: "REDACT" }] });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, { removedTags: { count: 2, first: ["PHONE_NUMBER", "ADDRESS"] }, saved: { id: "profile-1" } });
    assert.ok(r.text.indexOf('"removedTags"') < r.text.indexOf('"saved"'));
  });

  test("without maskConfigs, or when the current list can't be read, the result is Satori's answer as it is", async () => {
    const renamed = setup({ getMaskingProfile: async () => maskingProfile(), updateMaskingProfile: async () => ({ id: "profile-1" }) });
    assert.deepEqual((await renamed.run("admin_update_masking_profile", { id: "profile-1", name: "New" })).json, { id: "profile-1" });
    for (const maskConfigs of [undefined, "EMAIL", [{ type: "HASH" }], ["EMAIL"]]) {
      const { run } = setup({ getMaskingProfile: async () => maskingProfile({ maskConfigs }), updateMaskingProfile: async () => ({ id: "profile-1" }) });
      const r = await run("admin_update_masking_profile", { id: "profile-1", maskConfigs: [{ tag: "EMAIL", type: "HASH" }] });
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(r.json, { id: "profile-1" }, JSON.stringify(maskConfigs));
    }
  });

  test("the update descriptions say a cut read's lists must not be passed back", () => {
    const { descriptions } = setup({});
    assert.match(
      descriptions.admin_update_masking_profile,
      /If admin_get_masking_profile's result has an `Output truncated:` note, the maskConfigs it shows may be incomplete: don't pass them back, since entries it left out would be removed\./
    );
    assert.match(descriptions.admin_update_masking_profile, /the result is \{ removedTags, saved \}/);
    assert.match(
      descriptions.admin_update_security_policy,
      /If admin_get_security_policy's result has an `Output truncated:` note, the rules or maps it shows may be incomplete: don't pass them back, since entries it left out would be removed\./
    );
  });
});

describe("admin_update_security_policy: read-modify-write", () => {
  test("a rename sends the current profiles back; output-only fields are not sent", async () => {
    const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy(), updateSecurityPolicy: async () => ({}) });
    const r = await run("admin_update_security_policy", { id: "policy-1", name: "Contacts (EU)" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args, [
      "policy-1",
      { name: "Contacts (EU)", profiles: { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE } },
    ]);
  });

  test("a profile passed replaces that profile; the other one is kept", async () => {
    const masking = { active: false, rules: [] };
    const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy(), updateSecurityPolicy: async () => ({}) });
    const r = await run("admin_update_security_policy", { id: "policy-1", profiles: { masking } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1], {
      name: "Contacts",
      profiles: { masking, rowLevelSecurity: RLS_PROFILE },
    });
  });

  test("a policy without profiles sends none, and a call with nothing to change is refused", async () => {
    const a = setup({ getSecurityPolicy: async () => securityPolicy({ profiles: null }), updateSecurityPolicy: async () => ({}) });
    const r = await a.run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(a.called("updateSecurityPolicy")[0].args[1], { name: "Renamed" });

    const b = setup({});
    const none = await b.run("admin_update_security_policy", { id: "policy-1" });
    assert.equal(none.isError, true);
    assert.match(none.text, /Nothing to change: pass name, profiles or both/);
    assert.equal(b.called("getSecurityPolicy").length, 0);
  });

  test("current profiles that can't be sent back stop the update, unless the caller replaces both", async () => {
    for (const [profiles, what] of [
      ["masking", "profiles"],
      [{ masking: "on", rowLevelSecurity: RLS_PROFILE }, "profiles\\.masking"],
      [{ masking: MASKING_PROFILE, rowLevelSecurity: ["rule"] }, "profiles\\.rowLevelSecurity"],
    ] as const) {
      const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy({ profiles }) });
      const r = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
      assert.equal(r.isError, true, JSON.stringify(profiles));
      assert.match(r.text, new RegExp(`current ${what} of security policy policy-1 could not be read.*Nothing was changed`));
      assert.equal(called("updateSecurityPolicy").length, 0);
    }
    const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy({ profiles: "masking" }), updateSecurityPolicy: async () => ({}) });
    const r = await run("admin_update_security_policy", {
      id: "policy-1",
      profiles: { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE },
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1].profiles, { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE });
  });

  test("a policy that can't be read, or has no readable name, is not changed", async () => {
    for (const [getSecurityPolicy, message] of [
      [
        async () => {
          throw new Error("Satori API error 404 on GET /api/v1/security-policies/x");
        },
        /Could not read security policy policy-1 .* nothing was changed/,
      ],
      [async () => ({ success: true, status: 200 }), /no readable security policy/],
      [async () => [securityPolicy()], /no readable security policy/],
      [async () => securityPolicy({ name: undefined }), /current name of security policy policy-1 .* Pass name/],
    ] as const) {
      const { run, called } = setup({ getSecurityPolicy });
      const r = await run("admin_update_security_policy", { id: "policy-1", profiles: { masking: MASKING_PROFILE } });
      assert.equal(r.isError, true);
      assert.match(r.text, message);
      assert.equal(called("updateSecurityPolicy").length, 0);
    }
  });
});

describe("security profiles are strict at every level", () => {
  test("a misspelled key in a rule, criteria, identity, filter, location part, map, map filter or values is refused", () => {
    const { parse } = setup({});
    const rule = MASKING_PROFILE.rules[0];
    const rls = RLS_PROFILE.rules[0];
    const map = RLS_PROFILE.maps[0];
    const filter = map.filters[0];
    const bad: [string, unknown][] = [
      ["masking rule", { masking: { rules: [{ ...rule, critera: rule.criteria }] } }],
      ["criteria", { masking: { rules: [{ ...rule, criteria: { ...rule.criteria, conditon: "IS" } }] } }],
      [
        "identity",
        { masking: { rules: [{ ...rule, criteria: { condition: "IS", identity: { identityType: "USER", identty: "a" } } }] } },
      ],
      ["masking profile", { masking: { ...MASKING_PROFILE, rule: [] } }],
      ["row-level security profile", { rowLevelSecurity: { ...RLS_PROFILE, map: [] } }],
      ["row-level security rule", { rowLevelSecurity: { rules: [{ ...rls, filtr: rls.filter }] } }],
      ["filter", { rowLevelSecurity: { rules: [{ ...rls, filter: { ...rls.filter, dataStoreID: "store-1" } }] } }],
      ["location part", { rowLevelSecurity: { rules: [{ filter: { locationPath: [{ name: "sales", typ: "DATABASE" }] } }] } }],
      ["map", { rowLevelSecurity: { maps: [{ ...map, filter: [] }] } }],
      ["map filter", { rowLevelSecurity: { maps: [{ ...map, filters: [{ ...filter, value: filter.values }] }] } }],
      [
        "map filter criteria identity",
        {
          rowLevelSecurity: {
            maps: [{ ...map, filters: [{ ...filter, criteria: { condition: "IS", identity: { identityType: "GROUP", ID: "g" } } }] }],
          },
        },
      ],
      ["map filter values", { rowLevelSecurity: { maps: [{ ...map, filters: [{ ...filter, values: { type: "STRING", value: ["EMEA"] } }] }] } }],
      ["map defaults", { rowLevelSecurity: { maps: [{ ...map, defaults: { type: "NO_VALUE", value: [] } }] } }],
    ];
    for (const [where, profiles] of bad) {
      assert.equal(parse("admin_create_security_policy", { name: "P", profiles }).success, false, where);
      assert.equal(parse("admin_update_security_policy", { id: "policy-1", profiles }).success, false, where);
    }
  });

  test("null fields inside a profile are accepted and sent as left out", async () => {
    const withNulls = {
      active: true,
      rules: [
        {
          id: null,
          description: null,
          active: true,
          criteria: { condition: "IS", identity: { identityType: "EVERYONE", identity: null, id: null } },
          maskingAction: { type: "APPLY_MASKING_PROFILE", maskingProfileId: "profile-1" },
        },
      ],
    };
    const sent = {
      active: true,
      rules: [
        {
          active: true,
          criteria: { condition: "IS", identity: { identityType: "EVERYONE" } },
          maskingAction: { type: "APPLY_MASKING_PROFILE", maskingProfileId: "profile-1" },
        },
      ],
    };
    const { run, called } = setup({ createSecurityPolicy: async () => ({ id: "policy-2" }) });
    const r = await run("admin_create_security_policy", { name: "P", profiles: { masking: withNulls } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createSecurityPolicy")[0].args[0], { name: "P", profiles: { masking: sent } });
  });
});

describe("admin_update_security_policy: what Satori's answer must show", () => {
  test("a missing profiles field, or a missing profile, stops the update; null means there is none", async () => {
    for (const [overrides, what] of [
      [{ profiles: undefined }, "profiles"],
      [{ profiles: { masking: MASKING_PROFILE } }, "profiles\\.rowLevelSecurity"],
      [{ profiles: { rowLevelSecurity: RLS_PROFILE } }, "profiles\\.masking"],
    ] as const) {
      // A reduced answer, as SecurityPolicyMinimalOutput would be: renaming it must not drop the rules.
      const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy(overrides) });
      const r = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
      assert.equal(r.isError, true, JSON.stringify(overrides));
      assert.match(r.text, new RegExp(`current ${what} of security policy policy-1 could not be read \\(Satori's answer has no`));
      assert.match(r.text, /Nothing was changed/);
      assert.equal(called("updateSecurityPolicy").length, 0);
    }
    const minimal = setup({
      getSecurityPolicy: async () => ({ id: "policy-1", name: "Contacts", currentUserIsOwner: true }),
      updateSecurityPolicy: async () => ({}),
    });
    const refused = await minimal.run("admin_update_security_policy", { id: "policy-1", name: "Contacts (EU)" });
    assert.equal(refused.isError, true);
    assert.equal(minimal.called("updateSecurityPolicy").length, 0);
    // Both profiles passed whole need nothing from the answer.
    const both = await minimal.run("admin_update_security_policy", {
      id: "policy-1",
      profiles: { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE },
    });
    assert.equal(both.isError, false, both.text);
    assert.deepEqual(minimal.called("updateSecurityPolicy")[0].args[1], {
      name: "Contacts",
      profiles: { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE },
    });

    const nulls = setup({
      getSecurityPolicy: async () => securityPolicy({ profiles: { masking: MASKING_PROFILE, rowLevelSecurity: null } }),
      updateSecurityPolicy: async () => ({}),
    });
    const r = await nulls.run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(nulls.called("updateSecurityPolicy")[0].args[1], { name: "Renamed", profiles: { masking: MASKING_PROFILE } });
  });

  test("profiles with neither kind is nothing to change", async () => {
    const { run, called } = setup({});
    const r = await run("admin_update_security_policy", { id: "policy-1", profiles: {} });
    assert.equal(r.isError, true);
    assert.match(r.text, /Nothing to change/);
    assert.equal(called("getSecurityPolicy").length, 0);
  });
});

describe("admin_update_security_policy: fields left out of a passed profile are kept", () => {
  test("adding a rule keeps the profile's active flag; passing maps keeps the rules", async () => {
    const newRule = {
      active: true,
      criteria: { condition: "IS_NOT", identity: { identityType: "GROUP", identity: "auditors", id: "group-2" } },
      maskingAction: { type: "APPLY_MASKING_PROFILE", maskingProfileId: "profile-2" },
    };
    const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy(), updateSecurityPolicy: async () => ({}) });
    const r = await run("admin_update_security_policy", {
      id: "policy-1",
      profiles: { masking: { rules: [...MASKING_PROFILE.rules, newRule] }, rowLevelSecurity: { maps: [] } },
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1], {
      name: "Contacts",
      profiles: {
        masking: { rules: [...MASKING_PROFILE.rules, newRule], active: true },
        rowLevelSecurity: { maps: [], active: true, rules: RLS_PROFILE.rules },
      },
    });
  });

  test("a passed field wins, a null one counts as left out, and a policy without the profile keeps nothing", async () => {
    const a = setup({ getSecurityPolicy: async () => securityPolicy(), updateSecurityPolicy: async () => ({}) });
    const r1 = await a.run("admin_update_security_policy", { id: "policy-1", profiles: { masking: { active: false, rules: null } } });
    assert.equal(r1.isError, false, r1.text);
    assert.deepEqual(a.called("updateSecurityPolicy")[0].args[1].profiles.masking, { active: false, rules: MASKING_PROFILE.rules });

    const b = setup({
      getSecurityPolicy: async () => securityPolicy({ profiles: { masking: null, rowLevelSecurity: null } }),
      updateSecurityPolicy: async () => ({}),
    });
    const r2 = await b.run("admin_update_security_policy", { id: "policy-1", profiles: { masking: { rules: [] } } });
    assert.equal(r2.isError, false, r2.text);
    assert.deepEqual(b.called("updateSecurityPolicy")[0].args[1], { name: "Contacts", profiles: { masking: { rules: [] } } });
  });

  test("a current field of the wrong type stops the update, unless the caller passes it", async () => {
    for (const [profiles, kind, field, value] of [
      [{ masking: { ...MASKING_PROFILE, active: "yes" }, rowLevelSecurity: RLS_PROFILE }, "masking", "active", true],
      [{ masking: { ...MASKING_PROFILE, rules: "rule-1" }, rowLevelSecurity: RLS_PROFILE }, "masking", "rules", []],
      [{ masking: MASKING_PROFILE, rowLevelSecurity: { ...RLS_PROFILE, maps: {} } }, "rowLevelSecurity", "maps", []],
    ] as const) {
      const { run, called } = setup({ getSecurityPolicy: async () => securityPolicy({ profiles }), updateSecurityPolicy: async () => ({}) });
      // Passing the profile without that field needs the current one.
      const other = field === "active" ? { rules: [] } : { active: true };
      const without = await run("admin_update_security_policy", { id: "policy-1", profiles: { [kind]: other } });
      assert.equal(without.isError, true, field);
      assert.match(without.text, new RegExp(`current profiles\\.${kind}\\.${field} of security policy policy-1 could not be read`));
      assert.equal(called("updateSecurityPolicy").length, 0);
      // Passing the field itself goes ahead.
      const given = await run("admin_update_security_policy", { id: "policy-1", profiles: { [kind]: { [field]: value } } });
      assert.equal(given.isError, false, given.text);
      assert.deepEqual(called("updateSecurityPolicy")[0].args[1].profiles[kind][field], value);
    }
  });
});

describe("values copied from the get tools with nulls", () => {
  test("maskConfigs with null fields and null ids are accepted and sent as left out, on create and update", async () => {
    // As admin_get_masking_profile shows a config: every unset setting null, an id included.
    const copied = [
      { id: null, tag: "EMAIL", type: "HASH", replacement: null, truncate: null, functionId: null, sqlFunction: null, continueWith: null },
      { tag: "PHONE_NUMBER", type: "REPLACE_CHAR", replacement: "*", continueWith: { id: null, type: "HASH", replacement: null } },
      { tag: "ADDRESS", type: "TRUNCATE", truncate: 3, continueWith: { id: null, type: null, replacement: null, truncate: null } },
      { tag: null, type: "REDACT", continueWith: null },
    ];
    const sent = [
      { tag: "EMAIL", type: "HASH" },
      { tag: "PHONE_NUMBER", type: "REPLACE_CHAR", replacement: "*", continueWith: { type: "HASH" } },
      { tag: "ADDRESS", type: "TRUNCATE", truncate: 3 },
      { type: "REDACT" },
    ];
    const { run, called } = setup({
      createMaskingProfile: async () => ({ id: "profile-2" }),
      getMaskingProfile: async () => maskingProfile(),
      updateMaskingProfile: async () => ({}),
    });
    const created = await run("admin_create_masking_profile", { name: "P", maskConfigs: copied });
    assert.equal(created.isError, false, created.text);
    assert.deepEqual(called("createMaskingProfile")[0].args[0], { name: "P", maskConfigs: sent });
    const updated = await run("admin_update_masking_profile", { id: "profile-1", maskConfigs: copied });
    assert.equal(updated.isError, false, updated.text);
    assert.deepEqual(called("updateMaskingProfile")[0].args[1].maskConfigs, sent);
  });

  test("an id on a mask or its continueWith, as admin_get_masking_profile may show it, is accepted and not sent", async () => {
    // maskingProfile() carries an id on a config and on a continueWith; MaskConfig input has none.
    const copied = [...maskingProfile().maskConfigs, { tag: "IP_ADDRESS", type: "IP_HASH" }];
    const sent = [...MASK_CONFIGS_AS_INPUT, { tag: "IP_ADDRESS", type: "IP_HASH" }];
    const { run, called } = setup({
      createMaskingProfile: async () => ({ id: "profile-2" }),
      getMaskingProfile: async () => maskingProfile(),
      updateMaskingProfile: async () => ({}),
    });
    const created = await run("admin_create_masking_profile", { name: "P", maskConfigs: copied });
    assert.equal(created.isError, false, created.text);
    assert.deepEqual(called("createMaskingProfile")[0].args[0], { name: "P", maskConfigs: sent });
    const updated = await run("admin_update_masking_profile", { id: "profile-1", maskConfigs: copied });
    assert.equal(updated.isError, false, updated.text);
    assert.deepEqual(called("updateMaskingProfile")[0].args[1].maskConfigs, sent);
  });

  test("a null field or an id doesn't excuse a misspelled key or a wrong type", () => {
    const { parse } = setup({});
    for (const bad of [
      [{ tag: "EMAIL", type: "HASH", replacment: null }],
      [{ tag: "EMAIL", type: "HASH", continueWith: { type: "HASH", tag: null } }],
      [{ tag: "EMAIL", type: "HASH", truncate: "3" }],
      [{ tag: "EMAIL", type: "HASH", id: 7 }],
      [{ tag: "EMAIL", type: "HASH", ID: "cfg-1" }],
      [{ tag: "EMAIL", type: "HASH", continueWith: { type: "HASH", id: 7 } }],
    ]) {
      assert.equal(parse("admin_create_masking_profile", { name: "P", maskConfigs: bad }).success, false, JSON.stringify(bad));
      assert.equal(parse("admin_update_masking_profile", { id: "profile-1", maskConfigs: bad }).success, false, JSON.stringify(bad));
    }
  });

  test("a profile passed as null counts as left out: not created, and kept on an update", async () => {
    const { run, called } = setup({
      createSecurityPolicy: async () => ({ id: "policy-2" }),
      getSecurityPolicy: async () => securityPolicy(),
      updateSecurityPolicy: async () => ({}),
    });
    const created = await run("admin_create_security_policy", {
      name: "P",
      profiles: { masking: MASKING_PROFILE, rowLevelSecurity: null },
    });
    assert.equal(created.isError, false, created.text);
    assert.deepEqual(called("createSecurityPolicy")[0].args[0], { name: "P", profiles: { masking: MASKING_PROFILE } });

    const updated = await run("admin_update_security_policy", {
      id: "policy-1",
      profiles: { masking: { active: false }, rowLevelSecurity: null },
    });
    assert.equal(updated.isError, false, updated.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1], {
      name: "Contacts",
      profiles: { masking: { active: false, rules: MASKING_PROFILE.rules }, rowLevelSecurity: RLS_PROFILE },
    });

    const nothing = setup({});
    const r = await nothing.run("admin_update_security_policy", { id: "policy-1", profiles: { masking: null, rowLevelSecurity: null } });
    assert.equal(r.isError, true);
    assert.match(r.text, /Nothing to change/);
    assert.equal(nothing.called("getSecurityPolicy").length, 0);
  });

  test("profiles passed as null, or with every profile null, count as left out", async () => {
    const { run, called } = setup({
      createSecurityPolicy: async () => ({ id: "policy-2" }),
      getSecurityPolicy: async () => securityPolicy(),
      updateSecurityPolicy: async () => ({}),
    });
    for (const profiles of [null, { masking: null, rowLevelSecurity: null }, {}]) {
      const r = await run("admin_create_security_policy", { name: "P", profiles });
      assert.equal(r.isError, false, r.text);
    }
    // SecurityPolicyInput.profiles is optional: none is sent rather than {}.
    assert.deepEqual(
      called("createSecurityPolicy").map((c) => c.args[0]),
      [{ name: "P" }, { name: "P" }, { name: "P" }]
    );

    const renamed = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed", profiles: null });
    assert.equal(renamed.isError, false, renamed.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1], {
      name: "Renamed",
      profiles: { masking: MASKING_PROFILE, rowLevelSecurity: RLS_PROFILE },
    });

    const nothing = setup({});
    const none = await nothing.run("admin_update_security_policy", { id: "policy-1", profiles: null });
    assert.equal(none.isError, true);
    assert.match(none.text, /Nothing to change/);
    assert.equal(nothing.called("getSecurityPolicy").length, 0);
  });

  test("profiles copied from a policy without row-level security go through", async () => {
    const current = securityPolicy({ profiles: { masking: MASKING_PROFILE, rowLevelSecurity: null } });
    const { run, called } = setup({ getSecurityPolicy: async () => current, updateSecurityPolicy: async () => ({}) });
    const masking = { ...MASKING_PROFILE, active: false };
    const r = await run("admin_update_security_policy", { id: "policy-1", profiles: { masking, rowLevelSecurity: null } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1], { name: "Contacts", profiles: { masking } });
  });

  test("null fields inside a row-level security profile are accepted and sent as left out", async () => {
    const withNulls = {
      active: true,
      rules: [
        {
          id: null,
          description: null,
          active: true,
          filter: { dataStoreId: "store-1", locationPath: "sales.public.orders", locationPrefix: null, logicYaml: null, advanced: null },
        },
      ],
      maps: [
        {
          name: "region",
          filters: [
            {
              criteria: { condition: "IS", identity: { identityType: "GROUP", identity: "emea", id: null } },
              values: { type: "STRING", values: ["EMEA"] },
            },
          ],
          defaults: null,
        },
      ],
    };
    const sent = {
      active: true,
      rules: [{ active: true, filter: { dataStoreId: "store-1", locationPath: "sales.public.orders" } }],
      maps: [
        {
          name: "region",
          filters: [
            { criteria: { condition: "IS", identity: { identityType: "GROUP", identity: "emea" } }, values: { type: "STRING", values: ["EMEA"] } },
          ],
        },
      ],
    };
    const { run, called } = setup({ createSecurityPolicy: async () => ({ id: "policy-2" }) });
    const r = await run("admin_create_security_policy", { name: "P", profiles: { rowLevelSecurity: withNulls } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createSecurityPolicy")[0].args[0], { name: "P", profiles: { rowLevelSecurity: sent } });
  });
});

describe("admin_update_security_policy: a refusal asks only for what replaces the unreadable value", () => {
  test("a missing profile asks for that profile alone, and passing it whole is enough", async () => {
    const current = securityPolicy({ profiles: { masking: MASKING_PROFILE } });
    const { run, called } = setup({ getSecurityPolicy: async () => current, updateSecurityPolicy: async () => ({}) });
    const refused = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /Pass profiles\.rowLevelSecurity with every field \(active, rules and maps\)\./);
    assert.doesNotMatch(refused.text, /profiles\.masking with every field/);
    assert.equal(called("updateSecurityPolicy").length, 0);

    const rowLevelSecurity = { active: false, rules: [], maps: [] };
    const r = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed", profiles: { rowLevelSecurity } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateSecurityPolicy")[0].args[1], {
      name: "Renamed",
      profiles: { masking: MASKING_PROFILE, rowLevelSecurity },
    });
  });

  test("missing profiles ask for each profile not passed whole", async () => {
    const { run } = setup({ getSecurityPolicy: async () => securityPolicy({ profiles: undefined }) });
    const both = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
    assert.equal(both.isError, true);
    assert.match(
      both.text,
      /Pass profiles\.masking with every field \(active and rules\) and profiles\.rowLevelSecurity with every field \(active, rules and maps\)\./
    );
    const one = await run("admin_update_security_policy", { id: "policy-1", profiles: { masking: MASKING_PROFILE } });
    assert.equal(one.isError, true);
    assert.match(one.text, /Pass profiles\.rowLevelSecurity with every field \(active, rules and maps\)\./);
    assert.doesNotMatch(one.text, /profiles\.masking with every field/);
  });

  test("a current profile that is not an object asks for that profile alone", async () => {
    for (const [profiles, asked, notAsked] of [
      [{ masking: "on", rowLevelSecurity: RLS_PROFILE }, "masking with every field \\(active and rules\\)", "rowLevelSecurity"],
      [{ masking: MASKING_PROFILE, rowLevelSecurity: ["rule"] }, "rowLevelSecurity with every field \\(active, rules and maps\\)", "masking"],
    ] as const) {
      const { run } = setup({ getSecurityPolicy: async () => securityPolicy({ profiles }) });
      const r = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
      assert.equal(r.isError, true, JSON.stringify(profiles));
      assert.match(r.text, new RegExp(`\\(it is not an object\\), so it can't be kept\\. Nothing was changed\\. Pass profiles\\.${asked}\\.`));
      assert.doesNotMatch(r.text, new RegExp(`profiles\\.${notAsked} with every field`));
    }
  });

  test("profiles that are not an object ask for each profile not passed whole", async () => {
    const { run } = setup({ getSecurityPolicy: async () => securityPolicy({ profiles: "masking" }) });
    const both = await run("admin_update_security_policy", { id: "policy-1", name: "Renamed" });
    assert.equal(both.isError, true);
    assert.match(
      both.text,
      /\(they are not an object\), so it can't be kept\. Nothing was changed\. Pass profiles\.masking with every field \(active and rules\) and profiles\.rowLevelSecurity with every field \(active, rules and maps\)\./
    );
    for (const [given, asked, notAsked] of [
      [{ masking: MASKING_PROFILE }, "rowLevelSecurity with every field \\(active, rules and maps\\)", "masking"],
      [{ rowLevelSecurity: RLS_PROFILE }, "masking with every field \\(active and rules\\)", "rowLevelSecurity"],
    ] as const) {
      const r = await run("admin_update_security_policy", { id: "policy-1", profiles: given });
      assert.equal(r.isError, true, JSON.stringify(given));
      assert.match(r.text, new RegExp(`\\(they are not an object\\), so it can't be kept\\. Nothing was changed\\. Pass profiles\\.${asked}\\.`));
      assert.doesNotMatch(r.text, new RegExp(`profiles\\.${notAsked} with every field`));
    }
  });

  test("a current field of the wrong type asks for that field", async () => {
    const current = securityPolicy({ profiles: { masking: { ...MASKING_PROFILE, active: "yes" }, rowLevelSecurity: RLS_PROFILE } });
    const { run } = setup({ getSecurityPolicy: async () => current });
    const r = await run("admin_update_security_policy", { id: "policy-1", profiles: { masking: { rules: [] } } });
    assert.equal(r.isError, true);
    assert.match(r.text, /Pass profiles\.masking\.active\./);
    assert.doesNotMatch(r.text, /with every field/);
  });
});

describe("admin_delete_security_policy", () => {
  test("force is passed on only when given, and the description says what it does", async () => {
    const { run, called, shapes } = setup({ deleteSecurityPolicy: async () => ({ success: true, status: 204 }) });
    await run("admin_delete_security_policy", { id: "policy-1" });
    await run("admin_delete_security_policy", { id: "policy-1", force: true });
    assert.deepEqual(
      called("deleteSecurityPolicy").map((c) => JSON.parse(JSON.stringify(c.args))),
      [["policy-1", {}], ["policy-1", { force: true }]]
    );
    assert.match((shapes.admin_delete_security_policy.force as z.ZodType).description ?? "", /only after the user\s+confirms/i);
  });
});

// ── Wire format (real client, stubbed fetch) ─────────────────────────

describe("admin policy tools on the wire", () => {
  const BASE = "https://satori.test.example.com";
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  function realTools(response: unknown) {
    const calls: { method: string; url: URL }[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ method: init?.method ?? "GET", url: new URL(String(input)) });
      return new Response(JSON.stringify(response), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    const client = new SatoriClient({ baseUrl: BASE, accountId: "account-1", userToken: `placeholder-${randomUUID()}` });
    const handlers: Record<string, Handler> = {};
    const server = { tool: (name: string, _d: string, _s: unknown, h: Handler) => (handlers[name] = h) };
    registerAdminPoliciesTools(server as unknown as ToolRegistrar, client);
    return { handlers, calls };
  }

  test("admin_list_security_policies sends only accountId and filters the answer itself", async () => {
    const { handlers, calls } = realTools(policyList());
    const res = await handlers.admin_list_security_policies({ search: "pii" });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.url.pathname}${c.url.search}`),
      ["GET /api/v1/security-policies?accountId=account-1"]
    );
    assert.deepEqual(
      JSON.parse(res.content[0].text).records.map((p: { id: string }) => p.id),
      ["policy-1", "policy-3"]
    );
  });

  test("the get tools refuse the names of the neighbouring endpoints as IDs and send nothing", async () => {
    const { handlers, calls } = realTools({ records: [], count: 0 });
    const policy = await handlers.admin_get_security_policy({ id: "statistics" });
    assert.equal(policy.isError, true);
    assert.match(policy.content[0].text, /Invalid security policy ID "statistics".*admin_list_security_policies/);
    const profile = await handlers.admin_get_masking_profile({ id: "templates" });
    assert.equal(profile.isError, true);
    assert.match(profile.content[0].text, /Invalid masking profile ID "templates".*admin_list_masking_profiles/);
    // The read-modify-write update stops at its read.
    const update = await handlers.admin_update_security_policy({ id: "statistics", name: "x" });
    assert.equal(update.isError, true);
    assert.deepEqual(calls, []);
  });

  test("admin_list_masking_templates sends no query string", async () => {
    const { handlers, calls } = realTools({ records: [], count: 0 });
    const res = await handlers.admin_list_masking_templates({});
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.url.pathname}${c.url.search}`),
      ["GET /api/v1/masking/templates"]
    );
  });

  test("admin_delete_security_policy sends force only when given (spec 3892-3923)", async () => {
    const { handlers, calls } = realTools({});
    await handlers.admin_delete_security_policy({ id: "policy-1" });
    await handlers.admin_delete_security_policy({ id: "policy-1", force: true });
    await handlers.admin_delete_security_policy({ id: "policy-1", force: false });
    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.url.pathname}${c.url.search}`),
      [
        "DELETE /api/v1/security-policies/policy-1",
        "DELETE /api/v1/security-policies/policy-1?force=true",
        "DELETE /api/v1/security-policies/policy-1?force=false",
      ]
    );
  });
});

describe("admin policy updates on the wire", () => {
  const BASE = "https://satori.test.example.com";
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  /** Real client, stubbed fetch answering every GET with `current`; arguments parsed as the SDK does. */
  function capture(current: unknown) {
    const calls: { method: string; path: string; query: string; body: unknown }[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = init?.method ?? "GET";
      calls.push({
        method,
        path: url.pathname,
        query: url.search,
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      });
      return new Response(JSON.stringify(method === "GET" ? current : {}), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;
    const client = new SatoriClient({ baseUrl: BASE, accountId: "account-1", userToken: randomUUID() });
    const handlers: Record<string, Handler> = {};
    const server = {
      tool: (name: string, _d: string, shape: z.ZodRawShape, h: Handler) =>
        (handlers[name] = (args) => h(z.object(shape).parse(args) as Record<string, unknown>)),
    };
    registerAdminPoliciesTools(server as unknown as ToolRegistrar, client);
    return { calls, handlers };
  }

  test("admin_update_masking_profile GETs the profile, then PUTs a MaskProfileInput with no query string", async () => {
    const { calls, handlers } = capture(maskingProfile());
    const res = await handlers.admin_update_masking_profile({ id: "profile-1", name: "Contacts" });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      { method: "GET", path: "/api/v1/masking/profile-1", query: "", body: undefined },
      {
        method: "PUT",
        path: "/api/v1/masking/profile-1",
        query: "",
        body: { name: "Contacts", maskConfigs: MASK_CONFIGS_AS_INPUT, description: "Masks contact details" },
      },
    ]);
  });

  test("admin_update_security_policy GETs the policy, then PUTs a SecurityPolicyInput with no query string", async () => {
    const { calls, handlers } = capture(securityPolicy());
    const masking = { active: true, rules: [] };
    const res = await handlers.admin_update_security_policy({ id: "policy-1", profiles: { masking } });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      { method: "GET", path: "/api/v1/security-policies/policy-1", query: "", body: undefined },
      {
        method: "PUT",
        path: "/api/v1/security-policies/policy-1",
        query: "",
        body: { name: "Contacts", profiles: { masking, rowLevelSecurity: RLS_PROFILE } },
      },
    ]);
  });

  test("the create tools POST with ?accountId= and the typed body", async () => {
    const { calls, handlers } = capture({});
    await handlers.admin_create_masking_profile({ name: "P", description: "d", maskConfigs: [{ tag: "EMAIL", type: "HASH" }] });
    await handlers.admin_create_security_policy({ name: "S", profiles: { masking: MASKING_PROFILE } });
    assert.deepEqual(calls, [
      {
        method: "POST",
        path: "/api/v1/masking",
        query: "?accountId=account-1",
        body: { name: "P", maskConfigs: [{ tag: "EMAIL", type: "HASH" }], description: "d" },
      },
      {
        method: "POST",
        path: "/api/v1/security-policies",
        query: "?accountId=account-1",
        body: { name: "S", profiles: { masking: MASKING_PROFILE } },
      },
    ]);
  });
});
