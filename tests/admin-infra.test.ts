/**
 * Handler tests for src/tools/admin-infra.ts against the request shapes in
 * docs/satori_api_052026.yaml:
 * - network policy rules are NetworkPolicyRule { ipRanges: [{ ipRange }], note }
 *   (10425-10482), and admin_update_network_policy reads the policy first and
 *   sends back the name and rules the caller leaves out;
 * - the list tools page (page and pageSize, int32 in the spec, and search)
 *   with a default page size of 50, and admin_list_dacs sends
 *   allowForCreation=false unless asked for true (5170-5257);
 * - admin_create_network_policy refuses a policy with no name and no rules;
 * - admin_update_dac_upgrade_config takes UpgradeConfigDto, a union on type
 *   with a typed MaintenanceWindowDto (11404-11482);
 * - admin_update_dac_log_collection sends LogCollection { permission } (11417);
 * - the DAC token tools check expirationTime (date-time) and
 *   admin_update_dac_access_token reads the token first (9211-9266).
 * The Satori client is a stub that records every call; the last block drives
 * the real SatoriClient against a stubbed fetch to check the wire format.
 * Nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import type { ToolRegistrar } from "../src/tool-policy.js";
import { SatoriClient } from "../src/satori-client.js";
import { registerAdminInfraTools } from "../src/tools/admin-infra.js";

type Handler = (args: Record<string, unknown>) => Promise<{ content: { text: string }[]; isError?: boolean }>;
type Impl = (...args: any[]) => unknown;

const POLICY_ID = "00000000-0000-4000-8000-00000000a001";
const DAC_ID = "00000000-0000-4000-8000-00000000d001";
const TOKEN_ID = "00000000-0000-4000-8000-00000000e001";

/**
 * Register the tools against a stub client. Calling a client method that the
 * test didn't provide fails the call, so an unexpected PUT or POST shows up.
 * Arguments are parsed with the tool's zod shape first, as the MCP SDK does.
 */
function setup(impls: Record<string, Impl> = {}) {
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
  const server = {
    tool: (name: string, _description: string, shape: z.ZodRawShape, handler: Handler) => {
      handlers[name] = handler;
      shapes[name] = shape;
    },
  };
  registerAdminInfraTools(server as unknown as ToolRegistrar, client as unknown as SatoriClient);

  const parse = (name: string, args: Record<string, unknown>) => z.object(shapes[name]).safeParse(args);
  const run = async (name: string, args: Record<string, unknown>) => {
    const parsed = parse(name, args);
    if (!parsed.success) throw new Error(`schema rejected ${name} args: ${parsed.error.message}`);
    const res = await handlers[name](parsed.data as Record<string, unknown>);
    const text = res.content[0].text;
    return { isError: res.isError === true, text, json: res.isError ? null : JSON.parse(text) };
  };
  const called = (method: string) => calls.filter((c) => c.method === method);
  return { run, parse, called, calls };
}

const RULE = { ipRanges: [{ ipRange: "203.0.113.0/24" }], note: "office" };

/**
 * The page size the list tools ask for when pageSize is left out. Pinned here,
 * not read from the module, so a change to it fails these tests.
 */
const DEFAULT_PAGE_SIZE = 50;

const LIST_TOOLS = [
  "admin_list_dacs",
  "admin_list_service_accounts",
  "admin_list_network_policies",
  "admin_list_dac_access_tokens",
  "admin_list_private_dacs",
] as const;

/** A policy as GET /api/network-access-policy/{id} returns it (NetworkPolicyOutput, 10440-10473). */
function policyOutput(overrides: Record<string, unknown> = {}) {
  return {
    id: POLICY_ID,
    parentId: "account-1",
    entityVersion: 3,
    createdAt: "2026-01-01T00:00:00Z",
    name: "Office only",
    // Output-only fields on a rule and on an IP range, which NetworkPolicyRule and IPRange don't take.
    allowedRules: [
      {
        id: "rule-1",
        ipRanges: [{ ipRange: "198.51.100.0/24", id: "range-1" }, { ipRange: "198.51.100.200", createdAt: "2026-01-01T00:00:00Z" }],
        note: "branch",
      },
      { ipRanges: [{ ipRange: "192.0.2.10" }] },
    ],
    blockedRules: [{ ipRanges: [{ ipRange: "192.0.2.66", id: "range-2" }], note: null }],
    members: [{ type: "datastore", id: "ds-1" }],
    ...overrides,
  };
}

/** The current rules of policyOutput() as NetworkPolicyRule input: only ipRanges[].ipRange and note. */
const CURRENT_ALLOWED = [
  { ipRanges: [{ ipRange: "198.51.100.0/24" }, { ipRange: "198.51.100.200" }], note: "branch" },
  { ipRanges: [{ ipRange: "192.0.2.10" }] },
];
const CURRENT_BLOCKED = [{ ipRanges: [{ ipRange: "192.0.2.66" }] }];

describe("network policy rules are NetworkPolicyRule { ipRanges: [{ ipRange }], note }", () => {
  test("admin_create_network_policy sends the typed rules as given", async () => {
    const { run, called } = setup({ createNetworkPolicy: async (b: unknown) => ({ id: POLICY_ID, ...(b as object) }) });
    const res = await run("admin_create_network_policy", { name: "Office", allowedRules: [RULE], blockedRules: [] });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(called("createNetworkPolicy")[0].args, [{ name: "Office", allowedRules: [RULE], blockedRules: [] }]);
  });

  test("admin_create_network_policy refuses a policy with no name and no rules before anything is sent", async () => {
    for (const args of [{}, { allowedRules: [] }, { allowedRules: [], blockedRules: [] }]) {
      const { run, calls } = setup();
      const res = await run("admin_create_network_policy", args);
      assert.equal(res.isError, true, JSON.stringify(args));
      assert.match(res.text, /Nothing to create: pass a name, at least one rule in allowedRules or blockedRules, or both\. No policy was created\./);
      assert.deepEqual(calls, []);
    }
    // A name alone, or rules alone, is enough.
    const { run, called } = setup({ createNetworkPolicy: async (b: unknown) => ({ id: POLICY_ID, ...(b as object) }) });
    for (const args of [{ name: "Office" }, { blockedRules: [RULE] }]) {
      const res = await run("admin_create_network_policy", args);
      assert.equal(res.isError, false, res.text);
    }
    assert.deepEqual(called("createNetworkPolicy").map((c) => c.args[0]), [
      { name: "Office" },
      { name: undefined, blockedRules: [RULE] },
    ]);
  });

  test("a network policy name can't be empty, on create or update", () => {
    const { parse } = setup();
    for (const args of [{ name: "" }, { name: "", allowedRules: [RULE] }, { name: "", blockedRules: [] }]) {
      assert.equal(parse("admin_create_network_policy", args).success, false, JSON.stringify(args));
      assert.equal(parse("admin_update_network_policy", { id: POLICY_ID, ...args }).success, false, JSON.stringify(args));
    }
    assert.equal(parse("admin_create_network_policy", { name: "Office", allowedRules: [RULE] }).success, true);
    assert.equal(parse("admin_update_network_policy", { id: POLICY_ID, name: "Office" }).success, true);
  });

  test("the { start, end } shape the old description asked for is refused, as is a rule with no ranges", () => {
    const { parse } = setup();
    for (const tool of ["admin_create_network_policy", "admin_update_network_policy"]) {
      const base = tool === "admin_update_network_policy" ? { id: POLICY_ID } : {};
      for (const rules of [
        [{ ipRanges: [{ start: "10.0.0.1", end: "10.0.0.9" }], note: "x" }],
        [{ ipRanges: [{ ipRange: "10.0.0.1", start: "10.0.0.1" }] }],
        // A rule takes only ipRanges and note.
        [{ ipRanges: [{ ipRange: "10.0.0.1" }], note: "x", start: "10.0.0.1" }],
        [{ ipRanges: [{ ipRange: "10.0.0.1" }], id: "rule-1" }],
        [{ ipRanges: [] }],
        [{ ipRanges: [{ ipRange: "" }] }],
        [{ ipRanges: ["10.0.0.1"] }],
        [{ ipRange: "10.0.0.1" }],
      ]) {
        assert.equal(parse(tool, { ...base, allowedRules: rules }).success, false, `${tool} ${JSON.stringify(rules)}`);
        assert.equal(parse(tool, { ...base, blockedRules: rules }).success, false, `${tool} ${JSON.stringify(rules)}`);
      }
      assert.equal(parse(tool, { ...base, allowedRules: [RULE], blockedRules: [{ ipRanges: [{ ipRange: "192.0.2.1" }] }] }).success, true);
    }
  });
});

describe("admin_update_network_policy: read-modify-write", () => {
  test("a new name keeps the current rules, converted to the input shape; members are never sent", async () => {
    const { run, called } = setup({
      getNetworkPolicy: async () => policyOutput(),
      updateNetworkPolicy: async (_id: string, b: unknown) => b,
    });
    const res = await run("admin_update_network_policy", { id: POLICY_ID, name: "Office and branch" });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(called("getNetworkPolicy")[0].args, [POLICY_ID]);
    assert.deepEqual(called("updateNetworkPolicy")[0].args, [
      POLICY_ID,
      { name: "Office and branch", allowedRules: CURRENT_ALLOWED, blockedRules: CURRENT_BLOCKED },
    ]);
  });

  test("allowedRules replaces only the allowed list; [] empties the blocked list", async () => {
    const { run, called } = setup({
      getNetworkPolicy: async () => policyOutput(),
      updateNetworkPolicy: async (_id: string, b: unknown) => b,
    });
    await run("admin_update_network_policy", { id: POLICY_ID, allowedRules: [RULE] });
    await run("admin_update_network_policy", { id: POLICY_ID, blockedRules: [] });
    assert.deepEqual(called("updateNetworkPolicy").map((c) => c.args[1]), [
      { name: "Office only", allowedRules: [RULE], blockedRules: CURRENT_BLOCKED },
      { name: "Office only", allowedRules: CURRENT_ALLOWED, blockedRules: [] },
    ]);
  });

  test("rules and a name the policy doesn't have are left out, not invented", async () => {
    const { run, called } = setup({
      getNetworkPolicy: async () => ({ id: POLICY_ID, name: null, allowedRules: null }),
      updateNetworkPolicy: async (_id: string, b: unknown) => b,
    });
    await run("admin_update_network_policy", { id: POLICY_ID, blockedRules: [RULE] });
    assert.deepEqual(called("updateNetworkPolicy")[0].args[1], { blockedRules: [RULE] });
  });

  test("an id alone is refused before anything is read or written", async () => {
    const { run, calls } = setup();
    const res = await run("admin_update_network_policy", { id: POLICY_ID });
    assert.equal(res.isError, true);
    assert.match(res.text, /pass at least one of name, allowedRules and blockedRules/);
    assert.match(res.text, /Nothing was changed/);
    assert.deepEqual(calls, []);
  });

  test("current rules that can't be sent back as they are stop the update", async () => {
    for (const allowedRules of [
      [{ ipRanges: [{ start: "10.0.0.1", end: "10.0.0.9" }] }],
      [{ ipRanges: "10.0.0.1" }],
      ["10.0.0.1"],
      { ipRanges: [] },
    ]) {
      const { run, called } = setup({ getNetworkPolicy: async () => policyOutput({ allowedRules }) });
      const res = await run("admin_update_network_policy", { id: POLICY_ID, name: "Renamed" });
      assert.equal(res.isError, true, JSON.stringify(allowedRules));
      assert.match(res.text, /current allowedRules of network policy .* could not be read/);
      assert.match(res.text, /Nothing was changed\. Pass allowedRules/);
      assert.equal(called("updateNetworkPolicy").length, 0);
    }
    // Passing the list that can't be read makes the update possible.
    const { run, called } = setup({
      getNetworkPolicy: async () => policyOutput({ allowedRules: ["10.0.0.1"] }),
      updateNetworkPolicy: async (_id: string, b: unknown) => b,
    });
    const res = await run("admin_update_network_policy", { id: POLICY_ID, allowedRules: [RULE] });
    assert.equal(res.isError, false, res.text);
    assert.equal(called("updateNetworkPolicy").length, 1);
  });

  test("a failed or empty read stops the update", async () => {
    for (const read of [
      async () => {
        throw new Error("Satori API error 404");
      },
      async () => ({ success: true, status: 204 }),
      async () => [policyOutput()],
    ]) {
      const { run, called } = setup({ getNetworkPolicy: read });
      const res = await run("admin_update_network_policy", { id: POLICY_ID, name: "Renamed" });
      assert.equal(res.isError, true);
      assert.match(res.text, /nothing was changed/i);
      assert.equal(called("updateNetworkPolicy").length, 0);
    }
  });
});

describe("network policy rules copied with a null note", () => {
  test("a rule copied with note: null is accepted and sent without a note, on create and update", async () => {
    // admin_get_network_policy shows a rule without a note as note: null (policyOutput's blocked rule).
    const copied = { ipRanges: [{ ipRange: "192.0.2.66" }], note: null };
    const sent = { ipRanges: [{ ipRange: "192.0.2.66" }] };
    const { run, called } = setup({
      createNetworkPolicy: async (b: unknown) => ({ id: POLICY_ID, ...(b as object) }),
      getNetworkPolicy: async () => policyOutput(),
      updateNetworkPolicy: async (_id: string, b: unknown) => b,
    });
    const created = await run("admin_create_network_policy", { name: "Office", blockedRules: [copied], allowedRules: [RULE] });
    assert.equal(created.isError, false, created.text);
    assert.deepEqual(called("createNetworkPolicy")[0].args[0], { name: "Office", allowedRules: [RULE], blockedRules: [sent] });
    const updated = await run("admin_update_network_policy", { id: POLICY_ID, blockedRules: [copied] });
    assert.equal(updated.isError, false, updated.text);
    assert.deepEqual(called("updateNetworkPolicy")[0].args[1].blockedRules, [sent]);
    for (const body of [called("createNetworkPolicy")[0].args[0], called("updateNetworkPolicy")[0].args[1]]) {
      assert.equal(JSON.stringify(body).includes("null"), false, JSON.stringify(body));
    }
  });

  test("the rule descriptions say a null note counts as left out", () => {
    const descriptions: Record<string, string> = {};
    const server = { tool: (name: string, description: string) => (descriptions[name] = description) };
    registerAdminInfraTools(server as unknown as ToolRegistrar, {} as SatoriClient);
    for (const name of ["admin_create_network_policy", "admin_update_network_policy"]) {
      assert.match(descriptions[name], /A note of null, as admin_get_network_policy shows a rule without one, counts as left out\./, name);
    }
  });
});

describe("admin_update_network_policy: what a new rule list removes", () => {
  const setupPolicy = () =>
    setup({ getNetworkPolicy: async () => policyOutput(), updateNetworkPolicy: async () => ({ id: POLICY_ID, saved: true }) });

  test("each list passed reports the current address ranges it no longer covers, beside Satori's answer", async () => {
    const { run } = setupPolicy();
    // 192.0.2.10 stays allowed under a new rule; the other two allowed ranges and the blocked one go.
    const res = await run("admin_update_network_policy", {
      id: POLICY_ID,
      allowedRules: [RULE, { ipRanges: [{ ipRange: "192.0.2.10" }], note: "moved" }],
      blockedRules: [],
    });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(res.json, {
      removed: {
        allowedRules: { count: 2, first: ["198.51.100.0/24", "198.51.100.200"] },
        blockedRules: { count: 1, first: ["192.0.2.66"] },
      },
      saved: { id: POLICY_ID, saved: true },
    });
    // The summary comes first, so it survives a result cut as text.
    assert.ok(res.text.indexOf('"removed"') < res.text.indexOf('"saved"'));
  });

  test("only the lists passed are reported; a name alone returns Satori's answer as it is", async () => {
    const { run } = setupPolicy();
    const one = await run("admin_update_network_policy", { id: POLICY_ID, blockedRules: [{ ipRanges: [{ ipRange: "192.0.2.66" }] }] });
    assert.deepEqual(one.json.removed, { blockedRules: { count: 0, first: [] } });
    const renamed = await run("admin_update_network_policy", { id: POLICY_ID, name: "Renamed" });
    assert.deepEqual(renamed.json, { id: POLICY_ID, saved: true });
  });

  test("the first 50 ranges are listed, with the count of all", async () => {
    const many = Array.from({ length: 60 }, (_, i) => ({ ipRanges: [{ ipRange: `10.0.0.${i}` }] }));
    const { run } = setup({
      getNetworkPolicy: async () => policyOutput({ allowedRules: many }),
      updateNetworkPolicy: async () => ({}),
    });
    const res = await run("admin_update_network_policy", { id: POLICY_ID, allowedRules: [RULE] });
    assert.equal(res.json.removed.allowedRules.count, 60);
    assert.deepEqual(res.json.removed.allowedRules.first, many.slice(0, 50).map((r) => r.ipRanges[0].ipRange));
  });

  test("a passed list whose current rules can't be read is left out of the summary, and the update goes ahead", async () => {
    const { run, called } = setup({
      getNetworkPolicy: async () => policyOutput({ allowedRules: ["10.0.0.1"] }),
      updateNetworkPolicy: async () => ({ ok: 1 }),
    });
    const res = await run("admin_update_network_policy", { id: POLICY_ID, allowedRules: [RULE] });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(res.json, { ok: 1 });
    assert.equal(called("updateNetworkPolicy").length, 1);
  });

  test("the description says a cut read's rules must not be passed back, and what removed holds", () => {
    const descriptions: Record<string, string> = {};
    const server = { tool: (name: string, description: string) => (descriptions[name] = description) };
    registerAdminInfraTools(server as unknown as ToolRegistrar, {} as SatoriClient);
    const d = descriptions.admin_update_network_policy;
    assert.match(d, /If admin_get_network_policy's result has an `Output truncated:` note, the rules it shows may be incomplete: don't pass them back, since entries it left out would be removed\./);
    assert.match(d, /the result is \{ removed, saved \}: removed gives, for each list passed, how many address ranges of the current list the new one no longer covers and the first 50 of them/);
    assert.match(d, /A list whose current rules can't be read is left out of removed, and with neither list left the result is Satori's answer alone\./);
  });
});

describe("list tools page through Satori's lists", () => {
  test("admin_list_dacs sends allowForCreation=false by default, true when asked, and the default page size", async () => {
    const { run, called } = setup({ listDACs: async () => ({ records: [], count: 0 }) });
    await run("admin_list_dacs", {});
    await run("admin_list_dacs", { allowForCreation: true, type: "PRIVATE", search: "eu", page: 2, pageSize: 10 });
    assert.deepEqual(called("listDACs").map((c) => c.args[0]), [
      { search: undefined, type: undefined, allowForCreation: false, page: undefined, pageSize: DEFAULT_PAGE_SIZE },
      { search: "eu", type: "PRIVATE", allowForCreation: true, page: 2, pageSize: 10 },
    ]);
  });

  test("admin_list_dacs takes only the spec's DAC types", () => {
    const { parse } = setup();
    for (const type of ["PUBLIC", "PRIVATE", "PRIVATE_MANAGED"]) assert.equal(parse("admin_list_dacs", { type }).success, true);
    assert.equal(parse("admin_list_dacs", { type: "private" }).success, false);
  });

  for (const [tool, method] of [
    ["admin_list_service_accounts", "listServiceAccounts"],
    ["admin_list_network_policies", "listNetworkPolicies"],
    ["admin_list_dac_access_tokens", "listDACAccessTokens"],
    ["admin_list_private_dacs", "listPrivateDACs"],
  ] as const) {
    test(`${tool} passes page, pageSize and search, with pageSize ${DEFAULT_PAGE_SIZE} when left out`, async () => {
      const { run, called } = setup({ [method]: async () => ({ records: [], count: 0 }) });
      await run(tool, {});
      await run(tool, { page: 1 });
      await run(tool, { page: 0, pageSize: 5, search: "ops" });
      assert.deepEqual(called(method).map((c) => c.args[0]), [
        { search: undefined, page: undefined, pageSize: DEFAULT_PAGE_SIZE },
        { search: undefined, page: 1, pageSize: DEFAULT_PAGE_SIZE },
        { search: "ops", page: 0, pageSize: 5 },
      ]);
    });
  }

  test("page and pageSize are int32 whole numbers, page from 0 and pageSize from 1, as the spec types them", () => {
    const { parse } = setup();
    for (const tool of LIST_TOOLS) {
      for (const args of [{ page: 0 }, { page: 2147483647 }, { pageSize: 1 }, { pageSize: 2147483647 }]) {
        assert.equal(parse(tool, args).success, true, `${tool} ${JSON.stringify(args)}`);
      }
      for (const args of [
        { page: -1 },
        { page: 1.5 },
        { page: 2147483648 },
        { pageSize: 0 },
        { pageSize: -5 },
        { pageSize: 2.5 },
        { pageSize: 3e9 },
      ]) {
        assert.equal(parse(tool, args).success, false, `${tool} ${JSON.stringify(args)}`);
      }
    }
  });
});

describe("admin_update_dac_upgrade_config takes UpgradeConfigDto", () => {
  const AUTO = {
    type: "AUTO",
    maintenanceWindow: { frequency: { type: "WEEKLY", day: "SUN" }, startTime: "02:00", duration: 8 },
  };

  test("each type is passed to the client as given", async () => {
    const { run, called } = setup({ updateDACUpgradeConfig: async () => ({ id: DAC_ID }) });
    const monthly = {
      type: "AUTO",
      maintenanceWindow: { frequency: { type: "MONTHLY", day: 31 }, startTime: "23:59", duration: 12 },
    };
    for (const upgradeConfig of [{ type: "MANUAL" }, AUTO, monthly, { type: "SELECTIVE", version: "1.2.3" }]) {
      const res = await run("admin_update_dac_upgrade_config", { id: DAC_ID, upgradeConfig });
      assert.equal(res.isError, false, res.text);
    }
    assert.deepEqual(called("updateDACUpgradeConfig").map((c) => c.args), [
      [DAC_ID, { type: "MANUAL" }],
      [DAC_ID, AUTO],
      [DAC_ID, { type: "AUTO", maintenanceWindow: { frequency: { type: "MONTHLY", day: 31 }, startTime: "23:59", duration: 12 } }],
      [DAC_ID, { type: "SELECTIVE", version: "1.2.3" }],
    ]);
  });

  test("fields of another type, a missing window or version, and malformed windows are refused", () => {
    const { parse } = setup();
    const window = AUTO.maintenanceWindow;
    for (const upgradeConfig of [
      { type: "MANUAL", maintenanceWindow: window },
      { type: "MANUAL", version: "1.2.3" },
      { type: "AUTO" },
      { type: "AUTO", maintenanceWindow: window, version: "1.2.3" },
      { type: "SELECTIVE" },
      { type: "SELECTIVE", version: "" },
      { type: "SELECTIVE", version: "1.2.3", maintenanceWindow: window },
      { type: "AUTO", maintenanceWindow: { ...window, duration: 7 } },
      { type: "AUTO", maintenanceWindow: { ...window, duration: 8.5 } },
      { type: "AUTO", maintenanceWindow: { ...window, startTime: "2:00" } },
      { type: "AUTO", maintenanceWindow: { ...window, startTime: "24:00" } },
      { type: "AUTO", maintenanceWindow: { ...window, startTime: "02:00:00" } },
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "WEEKLY", day: "SUNDAY" } } },
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "WEEKLY", day: 1 } } },
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "MONTHLY", day: 0 } } },
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "MONTHLY", day: 32 } } },
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "DAILY" } } },
      // Each frequency takes only type and day.
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "WEEKLY", day: "SUN", hour: 2 } } },
      { type: "AUTO", maintenanceWindow: { ...window, frequency: { type: "MONTHLY", day: 1, week: 2 } } },
      { type: "AUTO", maintenanceWindow: { startTime: "02:00", duration: 8 } },
      { type: "AUTO", maintenanceWindow: { ...window, timezone: "UTC" } },
      { type: "manual" },
    ]) {
      assert.equal(
        parse("admin_update_dac_upgrade_config", { id: DAC_ID, upgradeConfig }).success,
        false,
        JSON.stringify(upgradeConfig)
      );
    }
    // The old flat arguments are gone.
    assert.equal(parse("admin_update_dac_upgrade_config", { id: DAC_ID, type: "MANUAL" }).success, false);
  });
});

describe("admin_update_dac_log_collection sends LogCollection { permission }", () => {
  test("permission is SATORI or CUSTOMER, with an optional DAC", async () => {
    const { run, parse, called } = setup({ updateDACLogCollection: async () => ({ id: DAC_ID }) });
    await run("admin_update_dac_log_collection", { permission: "CUSTOMER", dacId: DAC_ID });
    await run("admin_update_dac_log_collection", { permission: "SATORI" });
    assert.deepEqual(called("updateDACLogCollection").map((c) => c.args), [
      [{ permission: "CUSTOMER" }, DAC_ID],
      [{ permission: "SATORI" }, undefined],
    ]);
    assert.equal(parse("admin_update_dac_log_collection", { permission: "satori" }).success, false);
    assert.equal(parse("admin_update_dac_log_collection", {}).success, false);
  });

  test("an empty dacId is refused, not sent as an account-wide change", () => {
    const { parse } = setup();
    assert.equal(parse("admin_update_dac_log_collection", { permission: "SATORI", dacId: "" }).success, false);
    assert.equal(parse("admin_update_dac_log_collection", { permission: "SATORI", dacId: DAC_ID }).success, true);
  });
});

describe("DAC access tokens", () => {
  test("admin_create_dac_access_token checks expirationTime before anything is sent", async () => {
    for (const expirationTime of ["2026-12-31", "2026-12-31T23:59:59", "tomorrow", "2026-02-30T00:00:00Z", "2026-12-31T23:59:59+0200"]) {
      const { run, calls } = setup();
      const res = await run("admin_create_dac_access_token", { dacId: DAC_ID, name: "ci", expirationTime });
      assert.equal(res.isError, true, expirationTime);
      assert.match(res.text, /not an ISO 8601 date-time with a time zone\. No token was created\./);
      assert.deepEqual(calls, []);
    }
    const { run, called } = setup({ createDACAccessToken: async () => ({ id: TOKEN_ID }) });
    for (const expirationTime of ["2026-12-31T23:59:59Z", "2026-12-31T23:59:59.5+02:00", " 2027-01-01T00:00:00Z\n"]) {
      const res = await run("admin_create_dac_access_token", {
        dacId: DAC_ID,
        name: "ci",
        expirationTime,
        permissions: ["CLIENT_ACCESS"],
      });
      assert.equal(res.isError, false, res.text);
    }
    assert.deepEqual(called("createDACAccessToken").map((c) => c.args), [
      [DAC_ID, { name: "ci", expirationTime: "2026-12-31T23:59:59Z", permissions: ["CLIENT_ACCESS"], enable: undefined }],
      [DAC_ID, { name: "ci", expirationTime: "2026-12-31T23:59:59.5+02:00", permissions: ["CLIENT_ACCESS"], enable: undefined }],
      // Surrounding white space is trimmed before the value is checked and sent.
      [DAC_ID, { name: "ci", expirationTime: "2027-01-01T00:00:00Z", permissions: ["CLIENT_ACCESS"], enable: undefined }],
    ]);
  });

  test("admin_create_dac_access_token needs a non-empty name and the spec's permissions", () => {
    const { parse } = setup();
    assert.equal(parse("admin_create_dac_access_token", { dacId: DAC_ID, name: "" }).success, false);
    assert.equal(parse("admin_create_dac_access_token", { dacId: DAC_ID, name: "ci", permissions: ["ADMIN"] }).success, false);
  });

  /** A token as GET /api/dac-access-token/{id} returns it (DacAccessTokenOutput, 9211-9246). */
  function tokenOutput(overrides: Record<string, unknown> = {}) {
    return {
      id: TOKEN_ID,
      parentId: DAC_ID,
      entityVersion: 2,
      name: "ci",
      expirationTime: "2027-01-01T00:00:00Z",
      permissions: ["CLIENT_ACCESS", "SPECIAL_URL"],
      enable: true,
      token: randomUUID(),
      ...overrides,
    };
  }

  test("admin_update_dac_access_token keeps what the caller leaves out and never sends the token value", async () => {
    const { run, called } = setup({
      getDACAccessToken: async () => tokenOutput(),
      updateDACAccessToken: async (_id: string, b: unknown) => b,
    });
    await run("admin_update_dac_access_token", { id: TOKEN_ID, enable: false });
    await run("admin_update_dac_access_token", { id: TOKEN_ID, name: "ci-2", permissions: ["SPECIAL_URL"] });
    await run("admin_update_dac_access_token", { id: TOKEN_ID, expirationTime: "2027-06-30T12:00:00Z" });
    assert.deepEqual(called("updateDACAccessToken").map((c) => c.args), [
      [TOKEN_ID, { name: "ci", expirationTime: "2027-01-01T00:00:00Z", permissions: ["CLIENT_ACCESS", "SPECIAL_URL"], enable: false }],
      [TOKEN_ID, { name: "ci-2", expirationTime: "2027-01-01T00:00:00Z", permissions: ["SPECIAL_URL"], enable: true }],
      [TOKEN_ID, { name: "ci", expirationTime: "2027-06-30T12:00:00Z", permissions: ["CLIENT_ACCESS", "SPECIAL_URL"], enable: true }],
    ]);
  });

  test("settings the token doesn't have are left out", async () => {
    const { run, called } = setup({
      getDACAccessToken: async () => ({ id: TOKEN_ID, name: "ci", expirationTime: null }),
      updateDACAccessToken: async (_id: string, b: unknown) => b,
    });
    await run("admin_update_dac_access_token", { id: TOKEN_ID, enable: true });
    assert.deepEqual(called("updateDACAccessToken")[0].args[1], { name: "ci", enable: true });
  });

  test("an id alone, or a bad expirationTime, is refused before anything is read", async () => {
    const { run, calls } = setup();
    let res = await run("admin_update_dac_access_token", { id: TOKEN_ID });
    assert.equal(res.isError, true);
    assert.match(res.text, /pass at least one of name, expirationTime, permissions and enable/);
    res = await run("admin_update_dac_access_token", { id: TOKEN_ID, expirationTime: "2027-01-01" });
    assert.equal(res.isError, true);
    assert.match(res.text, /not an ISO 8601 date-time with a time zone\. Nothing was changed\./);
    assert.deepEqual(calls, []);
  });

  test("current settings that can't be sent back stop the update", async () => {
    for (const [overrides, field] of [
      [{ name: "" }, "name"],
      [{ name: undefined }, "name"],
      [{ permissions: ["CLIENT_ACCESS", "ADMIN"] }, "permissions"],
      [{ permissions: "CLIENT_ACCESS" }, "permissions"],
      [{ enable: "yes" }, "enable"],
      [{ expirationTime: 1767225600000 }, "expirationTime"],
    ] as const) {
      const { run, called } = setup({ getDACAccessToken: async () => tokenOutput(overrides) });
      const res = await run("admin_update_dac_access_token", { id: TOKEN_ID, ...(field === "name" ? { enable: false } : { name: "x" }) });
      assert.equal(res.isError, true, JSON.stringify(overrides));
      assert.match(res.text, new RegExp(`current ${field} of DAC access token .* could not be read`));
      assert.match(res.text, new RegExp(`Nothing was changed\\. Pass ${field}\\.`));
      assert.equal(called("updateDACAccessToken").length, 0);
    }
  });
});

describe("SatoriClient infrastructure requests", () => {
  const BASE = "https://satori.test.example.com";
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  /** Stub fetch: record each request and answer every one with `answer`. */
  function recordRequests(answer: unknown) {
    const calls: { method: string; path: string; query: [string, string][]; body: unknown }[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push({
        method: init?.method ?? "GET",
        path: url.pathname,
        query: [...url.searchParams.entries()],
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      });
      return new Response(JSON.stringify(answer), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    return calls;
  }

  function realTools() {
    const client = new SatoriClient({ baseUrl: BASE, accountId: "account-1", userToken: randomUUID() });
    const handlers: Record<string, Handler> = {};
    const server = {
      // Arguments are parsed with the tool's zod shape first, as the MCP SDK does.
      tool: (name: string, _d: string, shape: z.ZodRawShape, h: Handler) =>
        (handlers[name] = (args) => h(z.object(shape).parse(args) as Record<string, unknown>)),
    };
    registerAdminInfraTools(server as unknown as ToolRegistrar, client);
    return handlers;
  }

  test("the list tools send the spec's paging parameters, and admin_list_dacs allowForCreation", async () => {
    const calls = recordRequests({ records: [], count: 0 });
    const tools = realTools();
    await tools.admin_list_dacs({});
    await tools.admin_list_dacs({ allowForCreation: true, type: "PUBLIC", search: "eu", page: 1, pageSize: 20 });
    await tools.admin_list_service_accounts({});
    await tools.admin_list_network_policies({ search: "office", page: 2 });
    await tools.admin_list_dac_access_tokens({});
    await tools.admin_list_private_dacs({ pageSize: 7 });
    const size = String(DEFAULT_PAGE_SIZE);
    assert.deepEqual(calls, [
      {
        method: "GET",
        path: "/api/v1/data-access-controllers",
        query: [["accountId", "account-1"], ["allowForCreation", "false"], ["pageSize", size]],
        body: undefined,
      },
      {
        method: "GET",
        path: "/api/v1/data-access-controllers",
        query: [
          ["accountId", "account-1"],
          ["allowForCreation", "true"],
          ["page", "1"],
          ["pageSize", "20"],
          ["search", "eu"],
          ["type", "PUBLIC"],
        ],
        body: undefined,
      },
      { method: "GET", path: "/api/service-accounts", query: [["accountId", "account-1"], ["pageSize", size]], body: undefined },
      {
        method: "GET",
        path: "/api/network-access-policy",
        query: [["accountId", "account-1"], ["page", "2"], ["pageSize", size], ["search", "office"]],
        body: undefined,
      },
      { method: "GET", path: "/api/dac-access-token", query: [["accountId", "account-1"], ["pageSize", size]], body: undefined },
      {
        method: "GET",
        path: "/api/v1/data-access-controllers/private",
        query: [["accountId", "account-1"], ["pageSize", "7"]],
        body: undefined,
      },
    ]);
  });

  test("every list tool sends page, pageSize and search when given, and only the default page size when not", async () => {
    const calls = recordRequests({ records: [], count: 0 });
    const tools = realTools();
    const paths: Record<(typeof LIST_TOOLS)[number], string> = {
      admin_list_dacs: "/api/v1/data-access-controllers",
      admin_list_service_accounts: "/api/service-accounts",
      admin_list_network_policies: "/api/network-access-policy",
      admin_list_dac_access_tokens: "/api/dac-access-token",
      admin_list_private_dacs: "/api/v1/data-access-controllers/private",
    };
    for (const tool of LIST_TOOLS) {
      await tools[tool]({});
      await tools[tool]({ page: 3, pageSize: 25, search: "ops" });
    }
    const dacFilter: [string, string][] = [["allowForCreation", "false"]];
    assert.deepEqual(
      calls,
      LIST_TOOLS.flatMap((tool) => {
        const extra = tool === "admin_list_dacs" ? dacFilter : [];
        return [
          { method: "GET", path: paths[tool], query: [["accountId", "account-1"], ...extra, ["pageSize", "50"]], body: undefined },
          {
            method: "GET",
            path: paths[tool],
            query: [["accountId", "account-1"], ...extra, ["page", "3"], ["pageSize", "25"], ["search", "ops"]],
            body: undefined,
          },
        ];
      })
    );
  });

  test("admin_create_dac_access_token POSTs a DacAccessTokenInput, enable included", async () => {
    const calls = recordRequests({ id: TOKEN_ID });
    const tools = realTools();
    const expirationTime = "2027-03-31T18:00:00+02:00";
    await tools.admin_create_dac_access_token({ dacId: DAC_ID, name: "ci", expirationTime, permissions: ["SPECIAL_URL"], enable: false });
    await tools.admin_create_dac_access_token({ dacId: DAC_ID, name: "ci-2", enable: true });
    await tools.admin_create_dac_access_token({ dacId: DAC_ID, name: "ci-3" });
    const path = `/api/dac-access-token/${DAC_ID}`;
    assert.deepEqual(calls, [
      { method: "POST", path, query: [], body: { name: "ci", expirationTime, permissions: ["SPECIAL_URL"], enable: false } },
      { method: "POST", path, query: [], body: { name: "ci-2", enable: true } },
      { method: "POST", path, query: [], body: { name: "ci-3" } },
    ]);
  });

  test("admin_update_network_policy GETs the policy, then PUTs a NetworkPolicyInput", async () => {
    const calls = recordRequests(policyOutput());
    const res = await realTools().admin_update_network_policy({ id: POLICY_ID, allowedRules: [RULE] });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      { method: "GET", path: `/api/network-access-policy/${POLICY_ID}`, query: [], body: undefined },
      {
        method: "PUT",
        path: `/api/network-access-policy/${POLICY_ID}`,
        query: [],
        body: { name: "Office only", allowedRules: [RULE], blockedRules: CURRENT_BLOCKED },
      },
    ]);
  });

  test("admin_create_network_policy POSTs a NetworkPolicyInput to the account's path", async () => {
    const calls = recordRequests(policyOutput());
    await realTools().admin_create_network_policy({ name: "Office", blockedRules: [RULE] });
    assert.deepEqual(calls, [
      {
        method: "POST",
        path: "/api/network-access-policy/account-1",
        query: [],
        body: { name: "Office", blockedRules: [RULE] },
      },
    ]);
  });

  test("admin_update_dac_upgrade_config PUTs only the fields of the chosen type", async () => {
    const calls = recordRequests({ id: DAC_ID });
    const tools = realTools();
    const window = { frequency: { type: "MONTHLY", day: 15 }, startTime: "03:30", duration: 10 };
    await tools.admin_update_dac_upgrade_config({ id: DAC_ID, upgradeConfig: { type: "MANUAL" } });
    await tools.admin_update_dac_upgrade_config({ id: DAC_ID, upgradeConfig: { type: "AUTO", maintenanceWindow: window } });
    await tools.admin_update_dac_upgrade_config({ id: DAC_ID, upgradeConfig: { type: "SELECTIVE", version: "2.0.1" } });
    const path = `/api/v1/data-access-controllers/${DAC_ID}/upgrade-config`;
    assert.deepEqual(calls, [
      { method: "PUT", path, query: [], body: { type: "MANUAL" } },
      { method: "PUT", path, query: [], body: { type: "AUTO", maintenanceWindow: window } },
      { method: "PUT", path, query: [], body: { type: "SELECTIVE", version: "2.0.1" } },
    ]);
  });

  test("admin_update_dac_log_collection POSTs { permission } with accountId and the optional dacId", async () => {
    const calls = recordRequests({ id: DAC_ID });
    const tools = realTools();
    await tools.admin_update_dac_log_collection({ permission: "CUSTOMER", dacId: DAC_ID });
    await tools.admin_update_dac_log_collection({ permission: "SATORI" });
    const path = "/api/v1/data-access-controllers/update-log-collection";
    assert.deepEqual(calls, [
      { method: "POST", path, query: [["accountId", "account-1"], ["dacId", DAC_ID]], body: { permission: "CUSTOMER" } },
      { method: "POST", path, query: [["accountId", "account-1"]], body: { permission: "SATORI" } },
    ]);
  });

  test("SatoriClient.updateDACLogCollection refuses an empty dacId without sending anything", async () => {
    const calls = recordRequests({ id: DAC_ID });
    const client = new SatoriClient({ baseUrl: BASE, accountId: "account-1", userToken: randomUUID() });
    await assert.rejects(client.updateDACLogCollection({ permission: "SATORI" }, ""), /dacId is empty\. .*Nothing was changed\./);
    assert.deepEqual(calls, []);
  });

  test("admin_update_dac_access_token GETs the token, then PUTs a DacAccessTokenInput without the token value", async () => {
    const token = randomUUID();
    const calls = recordRequests({
      id: TOKEN_ID,
      name: "ci",
      expirationTime: "2027-01-01T00:00:00Z",
      permissions: ["CLIENT_ACCESS"],
      enable: true,
      token,
    });
    const res = await realTools().admin_update_dac_access_token({ id: TOKEN_ID, enable: false });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      { method: "GET", path: `/api/dac-access-token/${TOKEN_ID}`, query: [], body: undefined },
      {
        method: "PUT",
        path: `/api/dac-access-token/${TOKEN_ID}`,
        query: [],
        body: { name: "ci", expirationTime: "2027-01-01T00:00:00Z", permissions: ["CLIENT_ACCESS"], enable: false },
      },
    ]);
    assert.ok(!JSON.stringify(calls[1].body).includes(token));
  });
});
