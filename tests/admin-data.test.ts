/**
 * Handler tests for the dataset and data store write tools in
 * src/tools/admin-data.ts: approvers are ApproverIdentity objects, locations
 * are DataStoreLocationInput, and the updates send exactly the spec's input
 * fields (DataSetInput, DataStoreInput in docs/satori_api_052026.yaml),
 * keeping what the caller leaves out, converted from the GET's output shape.
 * A data store's stored credentials, which the GET can't return, are never
 * sent back, and a data store that has them is only updated when the caller
 * accepts that risk. The Satori client is a stub that records every call; the
 * last block drives the real SatoriClient against a stubbed fetch to check the
 * wire format. Nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { DEFAULT_POLICY_OPTIONS, createPolicyRegistrar, type ToolRegistrar } from "../src/tool-policy.js";
import { SatoriClient } from "../src/satori-client.js";
import { registerAdminDataTools } from "../src/tools/admin-data.js";
import { registerAdminAccessTools } from "../src/tools/admin-access.js";

type Handler = (args: Record<string, unknown>) => Promise<{ content: { text: string }[]; isError?: boolean }>;
type Impl = (...args: any[]) => unknown;

const DATASET_ID = "00000000-0000-4000-8000-0000000000d1";
const STORE_ID = "00000000-0000-4000-8000-0000000000e1";
const OTHER_STORE_ID = "00000000-0000-4000-8000-0000000000e2";

/**
 * Register the tools against a stub client. Calling a client method that the
 * test didn't provide fails the call, so an unexpected PUT or POST shows up.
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
  registerAdminDataTools(server as unknown as ToolRegistrar, client as unknown as SatoriClient);

  const parse = (name: string, args: Record<string, unknown>) => z.object(shapes[name]).safeParse(args);
  const run = async (name: string, args: Record<string, unknown>) => {
    const parsed = parse(name, args);
    if (!parsed.success) throw new Error(`schema rejected ${name} args: ${parsed.error.message}`);
    const res = await handlers[name](parsed.data as Record<string, unknown>);
    const text = res.content[0].text;
    return { isError: res.isError === true, text, json: res.isError ? null : JSON.parse(text) };
  };
  const called = (method: string) => calls.filter((c) => c.method === method);
  return { run, parse, called, shapes, descriptions };
}

// ── Datasets ──────────────────────────────────────────────────────────

/** A dataset as GET /api/v1/dataset/{id} returns it (DataSetOutput, 11693-11752). */
function datasetOutput(overrides: Record<string, unknown> = {}) {
  return {
    id: DATASET_ID,
    parentId: "account-1",
    entityVersion: 7,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-02-01T00:00:00Z",
    nameCreatedBy: "Admin One",
    currentUserPermissions: { canEdit: true },
    name: "Sales",
    description: "Sales tables",
    ownersIds: ["owner-1"],
    ownersNamesMap: { "owner-1": { id: "owner-1", name: "Owner One", type: "USER", managed: false } },
    approvers: [{ type: "USER", id: "approver-1", name: "Approver One" }, { type: "MANAGER" }],
    includeLocations: [
      {
        dataStoreId: STORE_ID,
        locationPath: [
          { name: "sales", type: "DATABASE" },
          { name: "public", type: "SCHEMA" },
        ],
        location: { type: "RELATIONAL_LOCATION", db: "sales", schema: "public" },
      },
      { dataStoreId: OTHER_STORE_ID },
    ],
    excludeLocations: [
      {
        dataStoreId: STORE_ID,
        locationPath: [
          { name: "sales", type: "DATABASE" },
          { name: "public", type: "SCHEMA" },
          { name: "salaries", type: "TABLE" },
        ],
      },
    ],
    dataPolicyId: "data-policy-1",
    permissionsEnabled: false,
    customAccessRequestsEnabled: true,
    customPolicy: {
      id: "custom-policy-1",
      entityVersion: 2,
      createdAt: "2026-01-01T00:00:00Z",
      priority: 100,
      tagsYaml: "tags: []",
      rulesYaml: "rules: []",
    },
    defaultSecurityPolicies: {
      id: "security-policies-1",
      entityVersion: 1,
      defaultSecurityPolicyIds: ["masking-policy-1"],
    },
    externalReference: { source: "catalog" },
    externalUrl: "https://wiki.example.com/sales",
    ...overrides,
  };
}

/** datasetOutput() as the DataSetInput (11834-11872) an unchanged update sends. */
function datasetAsInput(overrides: Record<string, unknown> = {}) {
  return {
    name: "Sales",
    description: "Sales tables",
    ownersIds: ["owner-1"],
    approvers: [{ type: "USER", id: "approver-1" }, { type: "MANAGER" }],
    includeLocations: [
      {
        dataStoreId: STORE_ID,
        locationPath: [
          { name: "sales", type: "DATABASE" },
          { name: "public", type: "SCHEMA" },
        ],
      },
      { dataStoreId: OTHER_STORE_ID },
    ],
    excludeLocations: [
      {
        dataStoreId: STORE_ID,
        locationPath: [
          { name: "sales", type: "DATABASE" },
          { name: "public", type: "SCHEMA" },
          { name: "salaries", type: "TABLE" },
        ],
      },
    ],
    permissionsEnabled: false,
    customAccessRequestsEnabled: true,
    customPolicy: { priority: 100, tagsYaml: "tags: []", rulesYaml: "rules: []" },
    defaultSecurityPolicies: { defaultSecurityPolicyIds: ["masking-policy-1"] },
    externalUrl: "https://wiki.example.com/sales",
    ...overrides,
  };
}

const LOCATION = { dataStoreId: STORE_ID, locationPath: [{ name: "sales" }, { name: "public" }, { name: "orders", type: "TABLE" }] };

describe("dataset approvers and locations follow the spec", () => {
  test("approvers are ApproverIdentity objects, not user-ID strings", () => {
    const { parse } = setup({});
    const base = { name: "Sales", ownersIds: ["owner-1"], includeLocations: [LOCATION] };
    assert.equal(parse("admin_create_dataset", { ...base, approvers: ["approver-1"] }).success, false);
    assert.equal(parse("admin_update_dataset", { id: DATASET_ID, approvers: ["approver-1"] }).success, false);
    assert.equal(parse("admin_create_dataset", { ...base, approvers: [{ type: "USER" }] }).success, false, "USER needs an id");
    assert.equal(parse("admin_create_dataset", { ...base, approvers: [{ type: "OWNER", id: "x" }] }).success, false);
    const ok = parse("admin_create_dataset", {
      ...base,
      approvers: [{ type: "USER", id: "u" }, { type: "GROUP", id: "g" }, { type: "DIRECTORY", id: "d" }, { type: "MANAGER" }],
    });
    assert.equal(ok.success, true);
  });

  test("an approver key other than type and id is refused, naming the key and the approver", () => {
    const { parse } = setup({});
    const base = { name: "Sales", ownersIds: ["owner-1"], includeLocations: [LOCATION] };
    // As admin_get_dataset's answer may show an approver: the name is not part of ApproverIdentity.
    const copied = [{ type: "USER", id: "approver-1", name: "Approver One" }, { type: "MANAGER" }];
    for (const r of [
      parse("admin_create_dataset", { ...base, approvers: copied }),
      parse("admin_update_dataset", { id: DATASET_ID, approvers: copied }),
    ]) {
      assert.equal(r.success, false);
      assert.deepEqual(
        r.error!.issues.map((i) => [i.path.join("."), i.message]),
        [["approvers.0", 'Unknown key "name" in the USER approver "approver-1", which takes only type and id']]
      );
    }
    // A long id is cut in the message; every unknown key is named.
    const long = parse("admin_update_dataset", { id: DATASET_ID, approvers: [{ type: "GROUP", id: "g".repeat(200), Name: "x", email: "y" }] });
    assert.equal(long.error!.issues[0].message, `Unknown keys "Name", "email" in the GROUP approver "${"g".repeat(64)}…", which takes only type and id`);
    // An approver of no type the tool knows is not named by it.
    const bogus = parse("admin_update_dataset", { id: DATASET_ID, approvers: [{ type: "EVERYONE", id: "x", name: "y" }] });
    assert.ok(
      bogus.error!.issues.some((i) => i.message === 'Unknown key "name" in the approver "x", which takes only type and id'),
      JSON.stringify(bogus.error!.issues)
    );
  });

  test("tools/list shows approvers that take only type and id", async () => {
    // What the model reads: the JSON Schema of approvers, as an MCP client lists it, says other keys are refused.
    const server = new McpServer({ name: "admin-data-test", version: "0" });
    const { registrar } = createPolicyRegistrar(server, { ...DEFAULT_POLICY_OPTIONS, allowAdminWrites: true });
    registerAdminDataTools(registrar, {} as SatoriClient);
    registerAdminAccessTools(registrar, {} as SatoriClient);
    const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: "admin-data-test", version: "0" });
    await client.connect(clientSide);
    try {
      const { tools } = await client.listTools();
      for (const name of ["admin_create_dataset", "admin_update_dataset", "admin_create_access_request_rule", "admin_update_access_request_rule"]) {
        const tool = tools.find((t) => t.name === name)!;
        const approvers = (tool.inputSchema.properties as Record<string, { description?: string; items: Record<string, unknown> }>).approvers;
        assert.deepEqual(Object.keys(approvers.items.properties as object), ["type", "id"], name);
        assert.equal(approvers.items.additionalProperties, false, name);
        assert.match(approvers.description ?? "", /Keys other than type and id are refused\.?$/, name);
        // Every tool that takes approvers says where each type's id comes from, the rule tools included, and
        // says it once: the dataset tools add only that the approvers are the dataset's.
        const help = approvers.description ?? "";
        assert.match(help, /USER takes a user ID from admin_list_users\./, name);
        assert.match(
          help,
          /GROUP and DIRECTORY take a group ID: admin_list_groups lists Satori directory groups and admin_list_idp_groups identity provider groups, and the API doesn't document which kind each type takes, so follow the types existing approvers show \(admin_get_dataset, admin_list_access_request_rules\) or ask the user\./,
          name
        );
        assert.equal(help.split("GROUP and DIRECTORY").length, 2, name);
        assert.match(
          help,
          name.endsWith("_dataset")
            ? name === "admin_update_dataset"
              ? /^The complete list of those who approve access requests to the dataset\. Each approver/
              : /^Who approves access requests to the dataset\. Each approver/
            : /^Who approves access requests\. Each approver/,
          name
        );
      }
    } finally {
      await client.close();
      await server.close();
    }
  });

  test("locations are DataStoreLocationInput: a data store ID and an optional path of { name, type }", () => {
    const { parse } = setup({});
    const create = (includeLocations: unknown) =>
      parse("admin_create_dataset", { name: "Sales", ownersIds: ["owner-1"], includeLocations });
    assert.equal(create([LOCATION, { dataStoreId: OTHER_STORE_ID }]).success, true);
    for (const bad of [
      [{ locationPath: [{ name: "sales" }] }],
      [{ dataStoreId: STORE_ID, locationPath: "sales.public" }],
      [{ dataStoreId: STORE_ID, locationPath: [{ name: "sales", type: "DB" }] }],
      [{ dataStoreId: STORE_ID, locationPath: [{ type: "TABLE" }] }],
    ]) {
      assert.equal(create(bad).success, false, JSON.stringify(bad));
    }
  });

  test("unknown keys in a location are refused, not dropped (a dropped path would mean the whole data store)", () => {
    const { parse } = setup({});
    const create = (includeLocations: unknown) =>
      parse("admin_create_dataset", { name: "Sales", ownersIds: ["owner-1"], includeLocations });
    const update = (excludeLocations: unknown) => parse("admin_update_dataset", { id: DATASET_ID, excludeLocations });
    for (const bad of [
      [{ dataStoreId: STORE_ID, location_path: [{ name: "sales" }] }],
      [{ dataStoreId: STORE_ID, path: [{ name: "sales" }] }],
      [{ dataStoreId: STORE_ID, locationPath: [{ name: "sales", typ: "DATABASE" }] }],
      [{ dataStoreId: STORE_ID, location: { db: "sales" } }],
      [{ dataStoreId: STORE_ID, location: { type: "TABLE_LOCATION", db: "sales" } }],
    ]) {
      assert.equal(create(bad).success, false, JSON.stringify(bad));
      assert.equal(update(bad).success, false, JSON.stringify(bad));
    }
  });

  test("a deprecated location is sent as given, and only when there is no locationPath", async () => {
    const legacy = { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders" };
    const { run, called } = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const r = await run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      includeLocations: [
        { dataStoreId: STORE_ID, location: legacy },
        { dataStoreId: STORE_ID, locationPath: [], location: legacy },
        { ...LOCATION, location: legacy },
      ],
      excludeLocations: [{ dataStoreId: OTHER_STORE_ID, location: { type: "S3_LOCATION", bucket: "b", objectKey: "k" } }],
    });
    assert.equal(r.isError, false, r.text);
    const body = called("createDataset")[0].args[0];
    assert.deepEqual(body.includeLocations, [
      { dataStoreId: STORE_ID, location: legacy },
      { dataStoreId: STORE_ID, location: legacy },
      LOCATION,
    ]);
    assert.deepEqual(body.excludeLocations, [
      { dataStoreId: OTHER_STORE_ID, location: { type: "S3_LOCATION", bucket: "b", objectKey: "k" } },
    ]);
  });

  test("admin_create_dataset POSTs a DataSetInput with approvers as { type, id }", async () => {
    const { run, called } = setup({ createDataset: async (body) => ({ id: DATASET_ID, ...(body as object) }) });
    const r = await run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      approvers: [{ type: "GROUP", id: "group-1" }, { type: "MANAGER" }],
      includeLocations: [LOCATION],
    });
    assert.equal(r.isError, false, r.text);
    // As sent on the wire: fields left undefined are not in the JSON body.
    assert.deepEqual(JSON.parse(JSON.stringify(called("createDataset")[0].args)), [
      {
        name: "Sales",
        ownersIds: ["owner-1"],
        approvers: [{ type: "GROUP", id: "group-1" }, { type: "MANAGER" }],
        includeLocations: [LOCATION],
        excludeLocations: [],
      },
    ]);
  });
});

describe("admin_update_dataset: read-modify-write", () => {
  test("a rename sends every DataSetInput field back in the input shape, and nothing else", async () => {
    const { run, called } = setup({
      getDataset: async () => datasetOutput(),
      updateDataset: async (_id, body) => ({ id: DATASET_ID, ...(body as object) }),
    });
    const r = await run("admin_update_dataset", { id: DATASET_ID, name: "Sales (EMEA)" });
    assert.equal(r.isError, false, r.text);
    const [put] = called("updateDataset");
    assert.equal(put.args[0], DATASET_ID);
    // Kept: approvers without names, locations without the deprecated location
    // when a path is given, the custom policy and default security policies
    // without their ids and versions. Not sent: id, dataPolicyId,
    // ownersNamesMap, currentUserPermissions, externalReference and the like.
    assert.deepEqual(put.args[1], datasetAsInput({ name: "Sales (EMEA)" }));
  });

  test("passed lists replace the current ones", async () => {
    const { run, called } = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({}) });
    const r = await run("admin_update_dataset", {
      id: DATASET_ID,
      ownersIds: ["owner-2"],
      approvers: [{ type: "DIRECTORY", id: "group-3" }],
      includeLocations: [LOCATION],
      excludeLocations: [],
      permissionsEnabled: true,
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      called("updateDataset")[0].args[1],
      datasetAsInput({
        ownersIds: ["owner-2"],
        approvers: [{ type: "DIRECTORY", id: "group-3" }],
        includeLocations: [LOCATION],
        excludeLocations: [],
        permissionsEnabled: true,
      })
    );
  });

  test("passed locations with only the deprecated location keep it; an empty description clears it", async () => {
    const legacy = { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders" };
    const { run, called } = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({}) });
    const r = await run("admin_update_dataset", {
      id: DATASET_ID,
      description: "",
      includeLocations: [{ dataStoreId: STORE_ID, location: legacy }],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      called("updateDataset")[0].args[1],
      datasetAsInput({ description: "", includeLocations: [{ dataStoreId: STORE_ID, location: legacy }] })
    );
  });

  test("a location without a path keeps its deprecated location, never widening to the whole data store", async () => {
    const legacy = { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders" };
    const { run, called } = setup({
      getDataset: async () =>
        datasetOutput({
          includeLocations: [
            { dataStoreId: STORE_ID, location: legacy },
            { dataStoreId: STORE_ID, locationPath: [], location: legacy },
            { dataStoreId: OTHER_STORE_ID, locationPath: [] },
          ],
        }),
      updateDataset: async () => ({}),
    });
    const r = await run("admin_update_dataset", { id: DATASET_ID, description: "Orders" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateDataset")[0].args[1].includeLocations, [
      { dataStoreId: STORE_ID, location: legacy },
      { dataStoreId: STORE_ID, location: legacy },
      { dataStoreId: OTHER_STORE_ID, locationPath: [] },
    ]);
  });

  test("a dataset without approvers, a custom policy or security policies sends none", async () => {
    const { run, called } = setup({
      getDataset: async () =>
        datasetOutput({ approvers: undefined, customPolicy: null, defaultSecurityPolicies: undefined, description: null }),
      updateDataset: async () => ({}),
    });
    const r = await run("admin_update_dataset", { id: DATASET_ID, externalUrl: "https://wiki.example.com/s" });
    assert.equal(r.isError, false, r.text);
    const body = called("updateDataset")[0].args[1];
    for (const k of ["approvers", "customPolicy", "defaultSecurityPolicies", "description"]) assert.ok(!(k in body), k);
    assert.equal(body.externalUrl, "https://wiki.example.com/s");
  });

  test("a current setting that can't be sent back as it is stops the update", async () => {
    for (const [overrides, message] of [
      [{ approvers: [{ type: "USER", userId: "approver-1" }] }, /current approvers .* could not be read/],
      [{ approvers: ["approver-1"] }, /current approvers .* could not be read/],
      [{ includeLocations: undefined }, /current includeLocations .* could not be read/],
      [{ excludeLocations: null }, /current excludeLocations .* could not be read/],
      [{ includeLocations: [{ locationPath: [{ name: "sales" }] }] }, /location 1 has no data store ID/],
      [{ excludeLocations: [{ dataStoreId: STORE_ID, locationPath: [{ type: "TABLE" }] }] }, /location 1 .* unreadable path/],
      [{ excludeLocations: [{ dataStoreId: STORE_ID, location: "sales.public" }] }, /current excludeLocations/],
      [{ excludeLocations: [{ dataStoreId: STORE_ID, location: { db: "sales" } }] }, /location 1 .* unreadable path or location/],
      [
        { includeLocations: [{ dataStoreId: STORE_ID, locationPath: [{ name: "sales", type: "NEW_KIND" }] }] },
        /current includeLocations .*\(location 1 /,
      ],
      [{ ownersIds: undefined }, /current ownersIds .* Pass ownersIds/],
      [{ ownersIds: [{ id: "owner-1" }] }, /current ownersIds .* Pass ownersIds/],
      [{ permissionsEnabled: undefined }, /current permissionsEnabled setting .* pass permissionsEnabled explicitly/],
      [{ customAccessRequestsEnabled: "yes" }, /current customAccessRequestsEnabled setting/],
      [{ customPolicy: "rules: []" }, /current customPolicy .* Satori console/],
      [{ defaultSecurityPolicies: { defaultSecurityPolicyIds: "masking-policy-1" } }, /current defaultSecurityPolicyIds/],
      [{ name: "" }, /current name .* Pass name/],
    ] as const) {
      const { run, called } = setup({ getDataset: async () => datasetOutput(overrides) });
      const r = await run("admin_update_dataset", { id: DATASET_ID, description: "New" });
      assert.equal(r.isError, true, JSON.stringify(overrides));
      assert.match(r.text, message);
      assert.match(r.text, /Nothing was changed/);
      assert.equal(called("updateDataset").length, 0);
    }
  });

  test("passing the setting that couldn't be read lets the update go ahead", async () => {
    const { run, called } = setup({
      getDataset: async () => datasetOutput({ approvers: ["approver-1"], permissionsEnabled: undefined }),
      updateDataset: async () => ({}),
    });
    const r = await run("admin_update_dataset", { id: DATASET_ID, approvers: [], permissionsEnabled: true });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateDataset")[0].args[1], datasetAsInput({ approvers: [], permissionsEnabled: true }));
  });

  test("a dataset that can't be read is not changed", async () => {
    for (const getDataset of [
      async () => {
        throw new Error("Satori API error 404 on GET /api/v1/dataset/x");
      },
      async () => ({ success: true, status: 200 }),
      async () => [datasetOutput()],
    ]) {
      const { run, called } = setup({ getDataset });
      const r = await run("admin_update_dataset", { id: DATASET_ID, name: "Sales" });
      assert.equal(r.isError, true);
      assert.match(r.text, /nothing was changed/);
      assert.equal(called("updateDataset").length, 0);
    }
  });
});

// ── Data stores ───────────────────────────────────────────────────────

/**
 * A data store as GET /api/v1/datastore/{id} returns it (DataStoreOutput,
 * 12368-12482). The password field under satoriAuthSettings stands for a
 * masked secret that a future API version might echo; it must never be sent.
 */
function dataStoreOutput(maskedSecret: string, overrides: Record<string, unknown> = {}) {
  return {
    id: STORE_ID,
    parentId: "account-1",
    parent: "account-1",
    entityVersion: 9,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-02-01T00:00:00Z",
    nameCreatedBy: "Admin One",
    name: "Warehouse",
    hostname: "warehouse.db.example.com",
    satoriHostname: "warehouse.satori.example.com",
    dataAccessControllerId: "dac-1",
    type: "SNOWFLAKE",
    projectIds: [],
    originPort: 443,
    hasIdp: false,
    demo: false,
    regions: [{ cloudProvider: "AWS", region: "us-east-1" }],
    discoveryDetails: { lastScan: "2026-02-01T00:00:00Z" },
    environment: "production",
    identityProviderId: "idp-1",
    customIngressPort: 12345,
    baselineSecurityPolicy: {
      type: "BASELINE_POLICY",
      unassociatedQueriesCategory: { queryAction: "PASS" },
      unsupportedQueriesCategory: { queryAction: "BLOCK" },
      exclusions: { excludedIdentities: [], excludedQueryPatterns: [] },
    },
    // NetworkPolicyMinimalOutput (name and rules) plus fields a network policy record carries elsewhere.
    networkPolicy: {
      id: "network-policy-1",
      entityVersion: 3,
      name: "office only",
      allowedRules: [{ id: "rule-1", ipRanges: [{ ipRange: "203.0.113.0/24", id: "range-1" }], note: "office" }],
      blockedRules: [],
    },
    satoriAuthSettings: {
      enabled: true,
      enablePersonalAccessToken: false,
      credentials: { type: "USERNAME_PASSWORD", username: "satori_service", hasPassword: true, password: maskedSecret },
    },
    authorizationAnalyticsSettings: {
      enabled: true,
      autoScanEnabled: false,
      credentials: { type: "SNOWFLAKE" },
    },
    sandboxEnvironment: { enabled: false },
    enableProxy: true,
    ...overrides,
  };
}

/** dataStoreOutput() as the DataStoreInput (12736-12806) an unchanged update sends: no credentials. */
const DATA_STORE_AS_INPUT = {
  name: "Warehouse",
  hostname: "warehouse.db.example.com",
  type: "SNOWFLAKE",
  dataAccessControllerId: "dac-1",
  projectIds: [],
  originPort: 443,
  customIngressPort: 12345,
  satoriHostname: "warehouse.satori.example.com",
  baselineSecurityPolicy: {
    type: "BASELINE_POLICY",
    unassociatedQueriesCategory: { queryAction: "PASS" },
    unsupportedQueriesCategory: { queryAction: "BLOCK" },
    exclusions: { excludedIdentities: [], excludedQueryPatterns: [] },
  },
  networkPolicy: {
    name: "office only",
    allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }], note: "office" }],
    blockedRules: [],
  },
  satoriAuthSettings: { enabled: true, enablePersonalAccessToken: false },
  authorizationAnalyticsSettings: { enabled: true, autoScanEnabled: false },
};

/** The DataStoreInput properties (12736-12806). */
const DATA_STORE_INPUT_FIELDS = [
  "name",
  "hostname",
  "type",
  "dataAccessControllerId",
  "projectIds",
  "originPort",
  "baselineSecurityPolicy",
  "dataStoreSettings",
  "customIngressPort",
  "satoriHostname",
  "networkPolicy",
  "satoriAuthSettings",
  "authorizationAnalyticsSettings",
];

describe("admin_update_dataset: what a passed list removes", () => {
  test("each list passed reports the current entries the new one doesn't have, beside Satori's answer", async () => {
    const { run } = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({ id: DATASET_ID }) });
    const r = await run("admin_update_dataset", {
      id: DATASET_ID,
      ownersIds: ["owner-2"],
      // MANAGER is kept; the USER approver goes. An approver is matched on type and id, not on id alone.
      approvers: [{ type: "MANAGER" }, { type: "GROUP", id: "approver-1" }],
      // The same place with other part types is the same location; the whole other data store goes.
      includeLocations: [{ dataStoreId: STORE_ID, locationPath: [{ name: "sales" }, { name: "public", type: "SCHEMA" }] }],
      excludeLocations: [],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, {
      removed: {
        ownersIds: { count: 1, first: ["owner-1"] },
        approvers: { count: 1, first: [{ type: "USER", id: "approver-1" }] },
        includeLocations: { count: 1, first: [{ dataStoreId: OTHER_STORE_ID }] },
        excludeLocations: {
          count: 1,
          first: [
            {
              dataStoreId: STORE_ID,
              locationPath: [
                { name: "sales", type: "DATABASE" },
                { name: "public", type: "SCHEMA" },
                { name: "salaries", type: "TABLE" },
              ],
            },
          ],
        },
      },
      saved: { id: DATASET_ID },
    });
    assert.ok(r.text.indexOf('"removed"') < r.text.indexOf('"saved"'));
  });

  test("a location is matched on its data store too: the same path in another data store is another location", async () => {
    const { run } = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({ id: DATASET_ID }) });
    const r = await run("admin_update_dataset", {
      id: DATASET_ID,
      excludeLocations: [
        {
          dataStoreId: OTHER_STORE_ID,
          locationPath: [{ name: "sales" }, { name: "public" }, { name: "salaries", type: "TABLE" }],
        },
      ],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json.removed, {
      excludeLocations: { count: 1, first: [datasetOutput().excludeLocations[0]] },
    });
  });

  test("lists left out are not reported, and without a list passed the result is Satori's answer as it is", async () => {
    const { run } = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({ id: DATASET_ID }) });
    const one = await run("admin_update_dataset", { id: DATASET_ID, ownersIds: ["owner-1", "owner-2"] });
    assert.deepEqual(one.json, { removed: { ownersIds: { count: 0, first: [] } }, saved: { id: DATASET_ID } });
    const renamed = await run("admin_update_dataset", { id: DATASET_ID, name: "Renamed" });
    assert.deepEqual(renamed.json, { id: DATASET_ID });
  });

  test("a passed list whose current entries can't be read is left out of the summary", async () => {
    const { run, called } = setup({
      getDataset: async () => datasetOutput({ ownersIds: "owner-1", approvers: ["USER"], includeLocations: [{ locationPath: [] }] }),
      updateDataset: async () => ({ id: DATASET_ID }),
    });
    const r = await run("admin_update_dataset", {
      id: DATASET_ID,
      ownersIds: ["owner-2"],
      approvers: [{ type: "MANAGER" }],
      includeLocations: [LOCATION],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, { id: DATASET_ID });
    assert.equal(called("updateDataset").length, 1);
  });

  test("the description says a cut read's lists must not be passed back, and what removed holds", () => {
    const { descriptions } = setup({});
    const d = descriptions.admin_update_dataset;
    assert.match(d, /If admin_get_dataset's result has an `Output truncated:` note, the ownersIds, approvers or locations it shows may be incomplete: don't pass them back, since entries it left out would be removed\./);
    assert.match(d, /When you pass a list, the result is \{ removed, saved \}/);
  });
});

describe("admin_update_data_store: the network policy changes field by field", () => {
  const current = () => dataStoreOutput(randomUUID(), { satoriAuthSettings: undefined, authorizationAnalyticsSettings: undefined });
  const NEW_RULE = { ipRanges: [{ ipRange: "198.51.100.7" }], note: "vpn" };

  test("a field passed replaces that field, [] empties a list, and a field left out or null keeps its current value", async () => {
    const { run, called } = setup({ getDataStore: async () => current(), updateDataStore: async () => ({}) });
    for (const networkPolicy of [
      { name: "vpn only" },
      { allowedRules: [NEW_RULE] },
      { allowedRules: [], name: null },
      { blockedRules: [NEW_RULE], allowedRules: null },
    ]) {
      const r = await run("admin_update_data_store", { id: STORE_ID, networkPolicy });
      assert.equal(r.isError, false, r.text);
    }
    const office = DATA_STORE_AS_INPUT.networkPolicy;
    assert.deepEqual(
      called("updateDataStore").map((c) => c.args[1].networkPolicy),
      [
        { ...office, name: "vpn only" },
        { ...office, allowedRules: [NEW_RULE] },
        { ...office, allowedRules: [] },
        { ...office, blockedRules: [NEW_RULE] },
      ]
    );
  });

  test("the current policy is read only for the fields left out", async () => {
    // A current policy that can't be read stops the update only when a field has to be kept from it.
    const unreadable = dataStoreOutput(randomUUID(), {
      satoriAuthSettings: undefined,
      authorizationAnalyticsSettings: undefined,
      networkPolicy: { name: 7, allowedRules: "all", blockedRules: [{ ipRanges: [{ ipRange: "192.0.2.1" }] }] },
    });
    const whole = { name: "vpn only", allowedRules: [NEW_RULE], blockedRules: [] };
    const ok = setup({ getDataStore: async () => unreadable, updateDataStore: async () => ({}) });
    const r1 = await ok.run("admin_update_data_store", { id: STORE_ID, networkPolicy: whole });
    assert.equal(r1.isError, false, r1.text);
    assert.deepEqual(ok.called("updateDataStore")[0].args[1].networkPolicy, whole);
    // The summary leaves out a list whose current rules can't be read, rather than report nothing removed.
    assert.deepEqual(r1.json, { removed: { "networkPolicy.blockedRules": { count: 1, first: ["192.0.2.1"] } }, saved: {} });
    // The blocked list is readable, so name and allowedRules are enough.
    const r2 = await ok.run("admin_update_data_store", { id: STORE_ID, networkPolicy: { name: "vpn only", allowedRules: [] } });
    assert.equal(r2.isError, false, r2.text);
    assert.deepEqual(r2.json, {});
    assert.deepEqual(ok.called("updateDataStore")[1].args[1].networkPolicy, {
      name: "vpn only",
      allowedRules: [],
      blockedRules: [{ ipRanges: [{ ipRange: "192.0.2.1" }] }],
    });
    // A current networkPolicy that isn't an object at all is never read when every field is passed.
    for (const networkPolicy of ["office only", ["203.0.113.0/24"], 7]) {
      const notARecord = { ...unreadable, networkPolicy };
      const { run, called } = setup({ getDataStore: async () => notARecord, updateDataStore: async () => ({}) });
      const r = await run("admin_update_data_store", { id: STORE_ID, networkPolicy: whole });
      assert.equal(r.isError, false, `${JSON.stringify(networkPolicy)}: ${r.text}`);
      assert.deepEqual(called("updateDataStore")[0].args[1].networkPolicy, whole);
      const kept = await run("admin_update_data_store", { id: STORE_ID, networkPolicy: { name: "vpn only" } });
      assert.equal(kept.isError, true, JSON.stringify(networkPolicy));
      assert.match(kept.text, /The current networkPolicy of data store .* could not be read, so it can't be kept\. Nothing was changed\./);
    }
    for (const [networkPolicy, field] of [
      [{ allowedRules: [] }, "name"],
      [{ name: "vpn only" }, "allowedRules"],
    ] as const) {
      const { run, called } = setup({ getDataStore: async () => unreadable });
      const r = await run("admin_update_data_store", { id: STORE_ID, networkPolicy });
      assert.equal(r.isError, true, JSON.stringify(networkPolicy));
      assert.match(
        r.text,
        new RegExp(`The current networkPolicy\\.${field} of data store ${STORE_ID} could not be read, so it can't be kept\\. Nothing was changed\\. Pass networkPolicy\\.${field} `)
      );
      assert.equal(called("updateDataStore").length, 0);
    }
  });

  test("a rule list passed reports the current address ranges it no longer covers", async () => {
    const { run } = setup({ getDataStore: async () => current(), updateDataStore: async () => ({ id: STORE_ID }) });
    const r = await run("admin_update_data_store", { id: STORE_ID, networkPolicy: { allowedRules: [NEW_RULE] } });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, {
      removed: { "networkPolicy.allowedRules": { count: 1, first: ["203.0.113.0/24"] } },
      saved: { id: STORE_ID },
    });
    const renamed = await run("admin_update_data_store", { id: STORE_ID, networkPolicy: { name: "vpn only" } });
    assert.deepEqual(renamed.json, { id: STORE_ID });
  });

  test("the descriptions say how the policy changes and that a cut read's rules must not be passed back", () => {
    const { descriptions, shapes } = setup({});
    const d = descriptions.admin_update_data_store;
    assert.match(d, /networkPolicy changes the policy field by field: each of name, allowedRules and blockedRules you pass replaces the current one \(\[\] empties a list\), and each you leave out or pass as null keeps its current value\./);
    assert.match(d, /If admin_get_data_store's result has an `Output truncated:` note, the network policy rules it shows may be incomplete/);
    assert.match(d, /A list whose current rules can't be read is left out of removed, and with neither list left the result is Satori's answer alone, or \{ warning, saved \}\./);
    assert.match((shapes.admin_update_data_store.networkPolicy as z.ZodType).description ?? "", /each you leave out or pass as null keeps its current value/);
  });
});

describe("data store tools follow DataStoreInput", () => {
  test("type is the spec's enum, ports are whole numbers, networkPolicy rules hold { ipRange } objects", () => {
    const { parse } = setup({});
    const create = (extra: Record<string, unknown>) =>
      parse("admin_create_data_store", { name: "Warehouse", hostname: "db.example.com", ...extra });
    assert.equal(create({ type: "COCKROACH_DB", originPort: 26257, projectIds: ["cluster-1"] }).success, true);
    for (const bad of [
      { type: "POSTGRES" },
      { type: "MONGO" },
      { type: "DATABRICKS" },
      { type: "FABRIC" },
      { originPort: 54.5 },
      { originPort: 0 },
      { networkPolicy: { allowedRules: [{ ipRanges: ["203.0.113.0/24"] }] } },
    ]) {
      assert.equal(create(bad).success, false, JSON.stringify(bad));
    }
    assert.equal(
      create({ networkPolicy: { allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }], note: "office" }] } }).success,
      true
    );
  });

  test("types that need settings the tool doesn't send are refused with a pointer to the console", () => {
    const { parse } = setup({});
    const r = parse("admin_create_data_store", { name: "Docs", hostname: "docs.example.com", type: "MONGO" });
    assert.equal(r.success, false);
    assert.match(r.error!.issues[0].message, /MONGO, DATABRICKS and FABRIC .* register those in the Satori console/);
  });

  test("admin_create_data_store POSTs only DataStoreInput fields", async () => {
    const { run, called } = setup({ createDataStore: async (body) => ({ id: STORE_ID, ...(body as object) }) });
    const networkPolicy = { allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }] }] };
    const r = await run("admin_create_data_store", {
      name: "Warehouse",
      hostname: "warehouse.db.example.com",
      type: "BIGQUERY",
      dataAccessControllerId: "dac-1",
      projectIds: ["project-1"],
      networkPolicy,
    });
    assert.equal(r.isError, false, r.text);
    const body = called("createDataStore")[0].args[0];
    assert.deepEqual(JSON.parse(JSON.stringify(body)), {
      name: "Warehouse",
      hostname: "warehouse.db.example.com",
      type: "BIGQUERY",
      dataAccessControllerId: "dac-1",
      projectIds: ["project-1"],
      networkPolicy,
    });
  });
});

describe("admin_update_data_store: only input fields, never stored credentials", () => {
  test("output-only fields and credentials are not sent; everything else is kept", async () => {
    const masked = randomUUID();
    const { run, called } = setup({
      getDataStore: async () => dataStoreOutput(masked),
      updateDataStore: async () => dataStoreOutput(masked, { name: "Warehouse EU" }),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, name: "Warehouse EU", acceptCredentialRisk: true });
    assert.equal(r.isError, false, r.text);
    const [put] = called("updateDataStore");
    assert.equal(put.args[0], STORE_ID);
    // The network policy keeps only name and rules, the rules only ipRanges and note.
    assert.deepEqual(put.args[1], { ...DATA_STORE_AS_INPUT, name: "Warehouse EU" });
    assert.deepEqual(
      Object.keys(put.args[1]).filter((k) => !DATA_STORE_INPUT_FIELDS.includes(k)),
      [],
      "every key is a DataStoreInput field"
    );
    const sent = JSON.stringify(put.args[1]);
    assert.ok(!sent.includes(masked), "the masked secret was sent back");
    assert.ok(!sent.includes("credentials") && !sent.includes("hasPassword"));
    // satoriAuthSettings still shows hasPassword: true. authorizationAnalyticsSettings
    // shows only the credentials' type, so the tool can't confirm its secret.
    assert.match(r.json.warning, /authorizationAnalyticsSettings\.credentials but not whether a secret is set there/);
    assert.doesNotMatch(r.json.warning, /satoriAuthSettings/);
    assert.equal(r.json.saved.name, "Warehouse EU");
  });

  test("a data store with stored credentials is not changed unless the caller accepts the risk", async () => {
    for (const [overrides, holder] of [
      [{ authorizationAnalyticsSettings: undefined }, "satoriAuthSettings.credentials"],
      [{ satoriAuthSettings: { enabled: false } }, "authorizationAnalyticsSettings.credentials"],
      [
        {
          satoriAuthSettings: undefined,
          authorizationAnalyticsSettings: undefined,
          dataStoreSettings: { workspaceId: "w", credentials: { type: "SERVICE_TOKEN", hasPassword: true } },
        },
        "dataStoreSettings.credentials",
      ],
    ] as const) {
      for (const accept of [undefined, false]) {
        const { run, called } = setup({ getDataStore: async () => dataStoreOutput(randomUUID(), overrides) });
        const args: Record<string, unknown> = { id: STORE_ID, name: "Warehouse EU" };
        if (accept !== undefined) args.acceptCredentialRisk = accept;
        const r = await run("admin_update_data_store", args);
        assert.equal(r.isError, true, `${holder} ${accept}`);
        assert.match(r.text, new RegExp(`has stored credentials \\(${holder.replace(".", "\\.")}\\)`));
        assert.match(r.text, /Nothing was changed\. Make this change in the Satori console/);
        assert.match(r.text, /acceptCredentialRisk: true/);
        assert.equal(called("updateDataStore").length, 0);
      }
    }
  });

  test("with the risk accepted and the credentials still set, Satori's answer is passed on as it is", async () => {
    const { run } = setup({
      getDataStore: async () => dataStoreOutput(randomUUID(), { authorizationAnalyticsSettings: undefined }),
      updateDataStore: async () => dataStoreOutput(randomUUID(), { authorizationAnalyticsSettings: undefined, name: "EU" }),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, name: "EU", acceptCredentialRisk: true });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.warning, undefined);
    assert.equal(r.json.name, "EU");
  });

  test("requested changes replace the current values", async () => {
    const { run, called } = setup({
      getDataStore: async () => dataStoreOutput(randomUUID()),
      updateDataStore: async () => ({}),
    });
    const networkPolicy = { blockedRules: [{ ipRanges: [{ ipRange: "198.51.100.7" }], note: "blocked" }] };
    const r = await run("admin_update_data_store", {
      id: STORE_ID,
      hostname: "warehouse2.db.example.com",
      originPort: 8443,
      dataAccessControllerId: "dac-2",
      projectIds: ["p-1"],
      networkPolicy,
      acceptCredentialRisk: true,
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateDataStore")[0].args[1], {
      ...DATA_STORE_AS_INPUT,
      hostname: "warehouse2.db.example.com",
      originPort: 8443,
      dataAccessControllerId: "dac-2",
      projectIds: ["p-1"],
      // The policy changes field by field: the name and allowedRules left out keep their current values.
      networkPolicy: { ...DATA_STORE_AS_INPUT.networkPolicy, ...networkPolicy },
    });
    // The current blockedRules were empty, so the new list removes no range.
    assert.deepEqual(r.json.removed, { "networkPolicy.blockedRules": { count: 0, first: [] } });
    assert.deepEqual(r.json.saved, {});
  });

  test("data store settings are kept without their credentials", async () => {
    const { run, called } = setup({
      getDataStore: async () =>
        dataStoreOutput(randomUUID(), {
          type: "DATABRICKS",
          satoriAuthSettings: undefined,
          authorizationAnalyticsSettings: null,
          dataStoreSettings: {
            accountId: "databricks-account",
            warehouseId: "warehouse-1",
            workspaceId: "workspace-1",
            orchestrationSettings: { enabled: true, userAttributeKeyName: "team" },
            credentials: { type: "AZURE_SERVICE_PRINCIPAL_TOKEN", tenantId: "t", clientId: "c", hasPassword: true },
          },
        }),
      updateDataStore: async () => ({}),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, originPort: 443, acceptCredentialRisk: true });
    assert.equal(r.isError, false, r.text);
    const body = called("updateDataStore")[0].args[1];
    assert.deepEqual(body.dataStoreSettings, {
      accountId: "databricks-account",
      warehouseId: "warehouse-1",
      workspaceId: "workspace-1",
      orchestrationSettings: { enabled: true, userAttributeKeyName: "team" },
    });
    assert.ok(!("satoriAuthSettings" in body) && !("authorizationAnalyticsSettings" in body));
  });

  test("a settings object holding only credentials is left out entirely", async () => {
    const { run, called } = setup({
      getDataStore: async () =>
        dataStoreOutput(randomUUID(), { satoriAuthSettings: { credentials: { type: "USERNAME_PASSWORD", hasPassword: true } } }),
      updateDataStore: async () => ({}),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, name: "Warehouse", acceptCredentialRisk: true });
    assert.equal(r.isError, false, r.text);
    assert.ok(!("satoriAuthSettings" in called("updateDataStore")[0].args[1]));
  });

  test("the result warns when Satori's answer no longer shows stored credentials as set", async () => {
    const masked = randomUUID();
    const { run } = setup({
      getDataStore: async () => dataStoreOutput(masked),
      updateDataStore: async () =>
        dataStoreOutput(masked, {
          satoriAuthSettings: { enabled: true, credentials: { type: "USERNAME_PASSWORD", username: "satori_service", hasPassword: false } },
          authorizationAnalyticsSettings: { enabled: true },
        }),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, name: "Warehouse", acceptCredentialRisk: true });
    assert.equal(r.isError, false, r.text);
    assert.match(r.json.warning, /no longer shows them as set for satoriAuthSettings\.credentials, authorizationAnalyticsSettings\.credentials/);
    assert.match(r.json.warning, /enter them again in the Satori console/);
    assert.equal(r.json.saved.id, STORE_ID);
  });

  test("an empty answer to the PUT is checked against a fresh read", async () => {
    const masked = randomUUID();
    const withoutAnalytics = { authorizationAnalyticsSettings: undefined };
    let reads = 0;
    const { run, called } = setup({
      getDataStore: async () => {
        reads++;
        return dataStoreOutput(masked, withoutAnalytics);
      },
      updateDataStore: async () => ({ success: true, status: 204 }),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, name: "Warehouse", acceptCredentialRisk: true });
    assert.equal(r.isError, false, r.text);
    assert.equal(reads, 2);
    assert.deepEqual(r.json, { success: true, status: 204 });
    assert.equal(called("updateDataStore").length, 1);

    const failing = setup({
      getDataStore: async () => {
        if (failing.called("getDataStore").length > 1) throw new Error("Satori API error 503");
        return dataStoreOutput(masked, withoutAnalytics);
      },
      updateDataStore: async () => ({ success: true, status: 204 }),
    });
    const r2 = await failing.run("admin_update_data_store", { id: STORE_ID, name: "Warehouse", acceptCredentialRisk: true });
    assert.equal(r2.isError, false, r2.text);
    assert.match(r2.json.warning, /couldn't be read to confirm they were kept/);
  });

  test("a data store without stored credentials needs no acceptance and gets Satori's answer as it is", async () => {
    const { run, called } = setup({
      getDataStore: async () =>
        dataStoreOutput(randomUUID(), { satoriAuthSettings: { enabled: false }, authorizationAnalyticsSettings: undefined }),
      updateDataStore: async () => ({ success: true, status: 204 }),
    });
    const r = await run("admin_update_data_store", { id: STORE_ID, name: "Warehouse" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.json, { success: true, status: 204 });
    assert.deepEqual(called("updateDataStore")[0].args[1].satoriAuthSettings, { enabled: false });
    assert.equal(called("getDataStore").length, 1, "no second read without credentials to check");
  });

  test("a data store that can't be read, or lacks a required field, is not changed", async () => {
    for (const [getDataStore, message] of [
      [
        async () => {
          throw new Error("Satori API error 404 on GET /api/v1/datastore/x");
        },
        /Could not read data store .* nothing was changed/,
      ],
      [async () => ({ success: true, status: 200 }), /no readable data store/],
      [async () => [dataStoreOutput(randomUUID())], /no readable data store/],
      [async () => dataStoreOutput(randomUUID(), { hostname: undefined }), /current hostname .* Pass hostname/],
      [async () => dataStoreOutput(randomUUID(), { originPort: "443" }), /current originPort .* Pass originPort/],
      [async () => dataStoreOutput(randomUUID(), { type: "NEW_KIND" }), /current type .* Satori console/],
      [async () => dataStoreOutput(randomUUID(), { satoriAuthSettings: "on" }), /current satoriAuthSettings .* Satori console/],
      [
        async () => dataStoreOutput(randomUUID(), { satoriAuthSettings: { enabled: "yes" } }),
        /current satoriAuthSettings\.enabled .* Satori console/,
      ],
      [
        async () => dataStoreOutput(randomUUID(), { networkPolicy: { allowedRules: [{ ipRanges: ["203.0.113.0/24"] }] } }),
        /current networkPolicy\.allowedRules .* Pass networkPolicy\.allowedRules /,
      ],
    ] as const) {
      const { run, called } = setup({ getDataStore });
      const r = await run("admin_update_data_store", { id: STORE_ID, name: "Warehouse", acceptCredentialRisk: true });
      assert.equal(r.isError, true);
      assert.match(r.text, message);
      assert.equal(called("updateDataStore").length, 0);
    }
  });
});

// ── Deprecated locations, network policies, credentials, custom policy, approvers ──

describe("deprecated locations are checked per type", () => {
  const create = (parse: ReturnType<typeof setup>["parse"], location: unknown) =>
    parse("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      includeLocations: [{ dataStoreId: STORE_ID, location }],
    });

  test("a misspelled field, a field of another type, or a type alone is refused", () => {
    const { parse } = setup({});
    for (const bad of [
      { type: "RELATIONAL_LOCATION", databse: "sales", tabel: "orders" },
      { type: "RELATIONAL_LOCATION" },
      { type: "RELATIONAL_LOCATION", db: "sales", bucket: "b" },
      { type: "MYSQL_LOCATION", db: "sales", schema: "public" },
      { type: "S3_LOCATION", bucket: "b", key: "k" },
      { type: "SNOWFLAKE_WAREHOUSE_LOCATION" },
      { type: "RELATIONAL_LOCATION", db: "" },
      { type: "RELATIONAL_LOCATION", db: "sales", semiPath: { path: "$.a" } },
      { type: "ASSET_LOCATION", assetType: "FILE", name: "x" },
      // Fields that don't say where the location is: no database, catalog, bucket, endpoint or asset name.
      { type: "ASSET_LOCATION", assetType: "TABLE" },
      { type: "ASSET_LOCATION", assetType: "TABLE", locationParts: [], parentTypes: ["DATABASE"] },
      { type: "RELATIONAL_LOCATION", semiPath: { value: "$.a" } },
      { type: "RELATIONAL_LOCATION", schema: "public", table: "orders" },
      { type: "MYSQL_LOCATION", table: "orders" },
      { type: "DATABRICKS_LOCATION", schema: "sales", table: "orders" },
      { type: "MONGO_LOCATION", collection: "users" },
      { type: "S3_LOCATION", objectKey: "2026/" },
      { type: "GRAPHQL_LOCATION", rootType: "Query", field: "users" },
      { type: "ATHENA_LOCATION", table: "orders" },
      { type: "RELATIONAL_LOCATION", db: null, schema: "public" },
      // ASSET_LOCATION is as strict as the others: a misspelled field or one of another type is refused.
      { type: "ASSET_LOCATION", name: "orders", locationPart: ["sales", "public", "orders"] },
      { type: "ASSET_LOCATION", name: "orders", db: "sales" },
    ]) {
      assert.equal(create(parse, bad).success, false, JSON.stringify(bad));
      assert.equal(
        parse("admin_update_dataset", { id: DATASET_ID, excludeLocations: [{ dataStoreId: STORE_ID, location: bad }] }).success,
        false,
        JSON.stringify(bad)
      );
    }
  });

  test("the refusal names the field a type needs", () => {
    const { parse } = setup({});
    const r = create(parse, { type: "ASSET_LOCATION", assetType: "TABLE" });
    assert.equal(r.success, false);
    assert.match(r.error!.issues[0].message, /A deprecated ASSET_LOCATION needs name or locationParts, which says where it is/);
    assert.deepEqual(r.error!.issues[0].path, ["includeLocations", 0, "location", "name"]);
  });

  test("null fields, as admin_get_dataset shows them, are accepted and not sent", async () => {
    const copied = { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders", column: null, semiPath: null };
    const { run, called } = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const r = await run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      includeLocations: [
        { dataStoreId: STORE_ID, locationPath: [], location: copied },
        { dataStoreId: STORE_ID, location: { type: "ATHENA_LOCATION", catalog: null, db: "sales" } },
        { dataStoreId: STORE_ID, location: { type: "DATABRICKS_EXTERNAL_LOCATION", url: "s3://raw" } },
      ],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createDataset")[0].args[0].includeLocations, [
      { dataStoreId: STORE_ID, location: { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders" } },
      { dataStoreId: STORE_ID, location: { type: "ATHENA_LOCATION", db: "sales" } },
      { dataStoreId: STORE_ID, location: { type: "DATABRICKS_EXTERNAL_LOCATION", url: "s3://raw" } },
    ]);
  });

  test("each type's own fields are accepted and sent as given", async () => {
    const locations = [
      { type: "RELATIONAL_LOCATION", db: "sales", schema: "public", table: "orders", column: "c", semiPath: { value: "$.a", type: "JSON" } },
      { type: "MYSQL_LOCATION", db: "sales", table: "orders" },
      { type: "ATHENA_LOCATION", catalog: "awsdatacatalog", db: "sales" },
      { type: "DATABRICKS_LOCATION", catalog: "main", schema: "sales" },
      { type: "MONGO_LOCATION", db: "app", collection: "users" },
      { type: "S3_LOCATION", bucket: "logs", objectKey: "2026/" },
      { type: "DATABRICKS_EXTERNAL_LOCATION", name: "raw", url: "s3://raw" },
      { type: "GRAPHQL_LOCATION", endpoint: "/graphql", rootType: "Query", field: "users" },
      { type: "SNOWFLAKE_WAREHOUSE_LOCATION", name: "COMPUTE_WH" },
      { type: "ASSET_LOCATION", assetType: "TABLE", locationParts: ["sales", "public", "orders"], parentTypes: ["DATABASE", "SCHEMA"] },
    ];
    const { run, called } = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const r = await run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      includeLocations: locations.map((location) => ({ dataStoreId: STORE_ID, location })),
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(
      called("createDataset")[0].args[0].includeLocations,
      locations.map((location) => ({ dataStoreId: STORE_ID, location }))
    );
  });
});

describe("locations copied from admin_get_dataset", () => {
  test("a deprecated location next to a path is neither checked nor sent", async () => {
    // Satori may still show the deprecated form beside the path; only the path is sent, so only it must be right.
    const { run, called } = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const r = await run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      includeLocations: [
        { ...LOCATION, location: { type: "RELATIONAL_LOCATION" } },
        { ...LOCATION, location: { type: "ASSET_LOCATION", assetType: "TABLE", locationPart: ["orders"] } },
      ],
    });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("createDataset")[0].args[0].includeLocations, [LOCATION, LOCATION]);
  });

  test("a null locationPath, part type or location counts as left out, on create and update", async () => {
    const copied = [
      {
        dataStoreId: STORE_ID,
        locationPath: [{ name: "sales", type: "DATABASE" }, { name: "public", type: null }],
        location: null,
      },
      { dataStoreId: OTHER_STORE_ID, locationPath: null, location: null },
      { dataStoreId: STORE_ID, locationPath: null, location: { type: "RELATIONAL_LOCATION", db: "sales", schema: null } },
    ];
    const sent = [
      { dataStoreId: STORE_ID, locationPath: [{ name: "sales", type: "DATABASE" }, { name: "public" }] },
      { dataStoreId: OTHER_STORE_ID },
      { dataStoreId: STORE_ID, location: { type: "RELATIONAL_LOCATION", db: "sales" } },
    ];
    const { run, called } = setup({
      createDataset: async () => ({ id: DATASET_ID }),
      getDataset: async () => datasetOutput(),
      updateDataset: async () => ({}),
    });
    const created = await run("admin_create_dataset", { name: "Sales", ownersIds: ["owner-1"], includeLocations: copied });
    assert.equal(created.isError, false, created.text);
    assert.deepEqual(called("createDataset")[0].args[0].includeLocations, sent);
    const updated = await run("admin_update_dataset", { id: DATASET_ID, includeLocations: copied, excludeLocations: copied });
    assert.equal(updated.isError, false, updated.text);
    const body = called("updateDataset")[0].args[1];
    assert.deepEqual(body.includeLocations, sent);
    assert.deepEqual(body.excludeLocations, sent);
  });

  test("with a null, empty or left-out path, the deprecated location is still checked, and sent when right", async () => {
    // The deprecated location is sent whenever there is no path part (locationInput), an empty list included.
    const { parse, run, called } = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const paths: Record<string, unknown>[] = [{ locationPath: null }, { locationPath: [] }, {}];
    for (const path of paths) {
      for (const location of [{ type: "RELATIONAL_LOCATION" }, { type: "S3_LOCATION", bucket: "b", key: "k" }]) {
        const bad = [{ dataStoreId: STORE_ID, ...path, location }];
        const label = JSON.stringify(bad);
        assert.equal(parse("admin_update_dataset", { id: DATASET_ID, includeLocations: bad }).success, false, label);
        assert.equal(
          parse("admin_create_dataset", { name: "Sales", ownersIds: ["owner-1"], includeLocations: bad }).success,
          false,
          label
        );
      }
      const r = await run("admin_create_dataset", {
        name: "Sales",
        ownersIds: ["owner-1"],
        includeLocations: [{ dataStoreId: STORE_ID, ...path, location: { type: "RELATIONAL_LOCATION", db: "sales" } }],
      });
      assert.equal(r.isError, false, r.text);
    }
    for (const c of called("createDataset")) {
      assert.deepEqual(c.args[0].includeLocations, [
        { dataStoreId: STORE_ID, location: { type: "RELATIONAL_LOCATION", db: "sales" } },
      ]);
    }
    assert.equal(called("createDataset").length, paths.length);
  });
});

describe("data store descriptions", () => {
  test("the DAC for a new data store comes from admin_list_dacs with allowForCreation: true", () => {
    const { shapes } = setup({});
    const fieldText = (tool: string, field: string) => (shapes[tool][field] as z.ZodType).description ?? "";
    assert.match(fieldText("admin_create_data_store", "dataAccessControllerId"), /admin_list_dacs with allowForCreation: true/);
    // The API doesn't say whether moving a data store needs such a DAC, so the update doesn't claim it.
    const update = fieldText("admin_update_data_store", "dataAccessControllerId");
    assert.match(update, /from admin_list_dacs\./);
    assert.match(update, /The API doesn't say/);
  });

  test("acceptCredentialRisk applies to stored credentials of any shape", () => {
    const { shapes } = setup({});
    const text = (shapes.admin_update_data_store.acceptCredentialRisk as z.ZodType).description ?? "";
    assert.doesNotMatch(text, /credentials object/);
    assert.match(text, /credentials value other than null, of any shape/);
  });
});

describe("network policies are strict objects", () => {
  test("a misspelled key or a rule without ranges is refused, on create and update", () => {
    const { parse } = setup({});
    for (const networkPolicy of [
      { name: "office", allowRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }] }] },
      { name: "office", blocked_rules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }] }] },
      { allowedRules: [{ ip_ranges: [{ ipRange: "203.0.113.0/24" }] }] },
      { allowedRules: [{ ipRanges: [{ ip_range: "203.0.113.0/24" }] }] },
      { allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24", start: "203.0.113.0" }] }] },
      { allowedRules: [{ ipRanges: [] }] },
      { allowedRules: [{ note: "office" }] },
      { allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }], notes: "office" }] },
      { blockedRules: [{ ipRanges: [{ ipRange: "198.51.100.7" }], id: "rule-1" }] },
      { allowedRules: [{ ipRanges: [{ ipRange: null }] }] },
    ]) {
      const label = JSON.stringify(networkPolicy);
      assert.equal(
        parse("admin_create_data_store", { name: "W", hostname: "db.example.com", networkPolicy }).success,
        false,
        label
      );
      assert.equal(parse("admin_update_data_store", { id: STORE_ID, networkPolicy }).success, false, label);
    }
    // A policy copied from admin_get_data_store's networkPolicy (NetworkPolicyMinimalOutput) is accepted.
    const copied = {
      name: "office only",
      allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }], note: "office" }],
      blockedRules: [],
    };
    assert.equal(parse("admin_update_data_store", { id: STORE_ID, networkPolicy: copied }).success, true);
  });
});

describe("network policies copied with null fields", () => {
  test("null name, rule lists and notes are accepted and sent as left out, on create and update", async () => {
    const copied = {
      name: null,
      allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }], note: null }],
      blockedRules: null,
    };
    const sent = { allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }] }] };
    const created = setup({ createDataStore: async () => ({ id: STORE_ID }) });
    const r1 = await created.run("admin_create_data_store", {
      name: "W",
      hostname: "db.example.com",
      type: "POSTGRESQL",
      networkPolicy: copied,
    });
    assert.equal(r1.isError, false, r1.text);
    assert.deepEqual(created.called("createDataStore")[0].args[0].networkPolicy, sent);

    const current = dataStoreOutput(randomUUID(), { satoriAuthSettings: undefined, authorizationAnalyticsSettings: undefined });
    const updated = setup({ getDataStore: async () => current, updateDataStore: async () => current });
    const r2 = await updated.run("admin_update_data_store", { id: STORE_ID, networkPolicy: copied });
    assert.equal(r2.isError, false, r2.text);
    // On update, the null name and blockedRules keep the current ones.
    assert.deepEqual(updated.called("updateDataStore")[0].args[1].networkPolicy, {
      name: "office only",
      ...sent,
      blockedRules: [],
    });
  });
});

describe("the list tools take whole-number paging", () => {
  test("a fractional, negative or zero page size is refused, not sent", () => {
    const { parse } = setup({});
    for (const name of ["admin_list_datasets", "admin_list_data_stores", "admin_get_all_dataset_access"]) {
      assert.equal(parse(name, { page: 0, pageSize: 100 }).success, true, name);
      for (const bad of [{ page: 1.5 }, { page: -1 }, { pageSize: -3 }, { pageSize: 0 }, { pageSize: 2.5 }]) {
        assert.equal(parse(name, bad).success, false, `${name} ${JSON.stringify(bad)}`);
      }
    }
  });
});

describe("stored credentials of any shape need the caller's acceptance", () => {
  test("a credentials value that is not an object still counts, and its secret can't be confirmed", async () => {
    for (const credentials of ["set", ["USERNAME_PASSWORD"], true]) {
      const current = dataStoreOutput(randomUUID(), {
        satoriAuthSettings: { enabled: true, credentials },
        authorizationAnalyticsSettings: undefined,
      });
      const refused = setup({ getDataStore: async () => current });
      const r = await refused.run("admin_update_data_store", { id: STORE_ID, name: "W2" });
      assert.equal(r.isError, true, JSON.stringify(credentials));
      assert.match(r.text, /has stored credentials \(satoriAuthSettings\.credentials\)/);
      assert.equal(refused.called("updateDataStore").length, 0);

      const accepted = setup({ getDataStore: async () => current, updateDataStore: async () => current });
      const ok = await accepted.run("admin_update_data_store", { id: STORE_ID, name: "W2", acceptCredentialRisk: true });
      assert.equal(ok.isError, false, ok.text);
      assert.deepEqual(accepted.called("updateDataStore")[0].args[1].satoriAuthSettings, { enabled: true });
      assert.match(ok.json.warning, /satoriAuthSettings\.credentials but not whether a secret is set there/);
    }
  });
});

describe("admin_update_dataset: custom policy parts", () => {
  test("a part of the custom policy of the wrong type stops the update", async () => {
    for (const [customPolicy, part] of [
      [{ priority: "100", tagsYaml: "t", rulesYaml: "r" }, "priority"],
      [{ priority: 1.5, rulesYaml: "r" }, "priority"],
      [{ priority: 100, rulesYaml: { rules: [] } }, "rulesYaml"],
      [{ tagsYaml: ["t"] }, "tagsYaml"],
    ] as const) {
      const { run, called } = setup({ getDataset: async () => datasetOutput({ customPolicy }) });
      const r = await run("admin_update_dataset", { id: DATASET_ID, description: "x" });
      assert.equal(r.isError, true, JSON.stringify(customPolicy));
      assert.match(r.text, new RegExp(`current customPolicy\\.${part} of dataset .* Nothing was changed`));
      assert.equal(called("updateDataset").length, 0);
    }
  });

  test("parts that are missing or null are left out; the rest is kept", async () => {
    const { run, called } = setup({
      getDataset: async () => datasetOutput({ customPolicy: { id: "cp", priority: null, rulesYaml: "rules: []" } }),
      updateDataset: async () => ({}),
    });
    const r = await run("admin_update_dataset", { id: DATASET_ID, description: "x" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(called("updateDataset")[0].args[1].customPolicy, { rulesYaml: "rules: []" });
  });
});

describe("a MANAGER approver is sent without an id", () => {
  test("on create, and on update whether passed or kept from the dataset", async () => {
    const created = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const r1 = await created.run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      approvers: [{ type: "MANAGER", id: "u1" }, { type: "USER", id: "u2" }],
      includeLocations: [LOCATION],
    });
    assert.equal(r1.isError, false, r1.text);
    assert.deepEqual(created.called("createDataset")[0].args[0].approvers, [{ type: "MANAGER" }, { type: "USER", id: "u2" }]);

    const passed = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({}) });
    const r2 = await passed.run("admin_update_dataset", { id: DATASET_ID, approvers: [{ type: "MANAGER", id: "u1" }] });
    assert.equal(r2.isError, false, r2.text);
    assert.deepEqual(passed.called("updateDataset")[0].args[1].approvers, [{ type: "MANAGER" }]);

    const kept = setup({
      getDataset: async () => datasetOutput({ approvers: [{ type: "MANAGER", id: "m1", name: "Manager" }] }),
      updateDataset: async () => ({}),
    });
    const r3 = await kept.run("admin_update_dataset", { id: DATASET_ID, description: "x" });
    assert.equal(r3.isError, false, r3.text);
    assert.deepEqual(kept.called("updateDataset")[0].args[1].approvers, [{ type: "MANAGER" }]);
  });

  test("approvers of the same type with different ids are all sent, and MANAGER once, on create and update", async () => {
    // A dedupe on type alone would drop u-2, g-2 and d-2, and one on id alone the approvers of different types
    // that share x-1.
    const given = [
      { type: "USER", id: "u-1" },
      { type: "MANAGER" },
      { type: "GROUP", id: "g-1" },
      { type: "USER", id: "u-2" },
      { type: "DIRECTORY", id: "d-1" },
      { type: "GROUP", id: "g-2" },
      { type: "MANAGER", id: "m-1" },
      { type: "DIRECTORY", id: "d-2" },
      { type: "USER", id: "x-1" },
      { type: "GROUP", id: "x-1" },
      { type: "DIRECTORY", id: "x-1" },
    ];
    const sent = [
      { type: "USER", id: "u-1" },
      { type: "MANAGER" },
      { type: "GROUP", id: "g-1" },
      { type: "USER", id: "u-2" },
      { type: "DIRECTORY", id: "d-1" },
      { type: "GROUP", id: "g-2" },
      { type: "DIRECTORY", id: "d-2" },
      { type: "USER", id: "x-1" },
      { type: "GROUP", id: "x-1" },
      { type: "DIRECTORY", id: "x-1" },
    ];
    const created = setup({ createDataset: async () => ({ id: DATASET_ID }) });
    const r1 = await created.run("admin_create_dataset", {
      name: "Sales",
      ownersIds: ["owner-1"],
      approvers: given,
      includeLocations: [LOCATION],
    });
    assert.equal(r1.isError, false, r1.text);
    assert.deepEqual(created.called("createDataset")[0].args[0].approvers, sent);

    const passed = setup({ getDataset: async () => datasetOutput(), updateDataset: async () => ({}) });
    const r2 = await passed.run("admin_update_dataset", { id: DATASET_ID, approvers: given });
    assert.equal(r2.isError, false, r2.text);
    assert.deepEqual(passed.called("updateDataset")[0].args[1].approvers, sent);

    const kept = setup({
      getDataset: async () => datasetOutput({ approvers: given.map((a) => ({ ...a, name: `Name of ${a.type}` })) }),
      updateDataset: async () => ({}),
    });
    const r3 = await kept.run("admin_update_dataset", { id: DATASET_ID, description: "x" });
    assert.equal(r3.isError, false, r3.text);
    assert.deepEqual(kept.called("updateDataset")[0].args[1].approvers, sent);

    for (const tool of ["admin_create_dataset", "admin_update_dataset"]) {
      const text = (created.shapes[tool].approvers as z.ZodType).description ?? "";
      assert.match(text, /MANAGER is the requester's manager: it takes no id \(one given is not sent\) and is sent once even if listed more than once/, tool);
    }
  });
});

describe("access details and list tools", () => {
  test("the access-details tools describe one user's access, not who has access", () => {
    const shapes: Record<string, { description: string; shape: z.ZodRawShape }> = {};
    registerAdminDataTools(
      { tool: (name: string, description: string, shape: z.ZodRawShape) => (shapes[name] = { description, shape }) } as unknown as ToolRegistrar,
      {} as SatoriClient
    );
    for (const name of ["admin_get_dataset_access", "admin_get_all_dataset_access"]) {
      const { description, shape } = shapes[name];
      assert.doesNotMatch(description, /who has access to a specific dataset|which users have access/, name);
      assert.match(description, /One user's|one user sees/, name);
      assert.match(description, /without it, the answer is for the identity this server is signed in as/, name);
      assert.match(description, /admin_list_access_rules \(datasetId\)/, name);
      assert.match((shape.userId as z.ZodType).description ?? "", /admin_list_users/, name);
    }
    assert.match(shapes.admin_get_all_dataset_access.description, /only hasPermission: true means access/);
    for (const name of ["admin_get_all_dataset_access", "admin_list_datasets", "admin_list_data_stores"]) {
      assert.match(shapes[name].description, /5 .* unless pageSize is set, and page 0 \(the default\) is the first page/, name);
      assert.match(shapes[name].description, /ask for page \+ 1 until a page comes back shorter/, name);
    }
  });

  test("the list tools pass only the spec's query fields to the client", async () => {
    const { run, called } = setup({
      getAllDatasetAccess: async () => ({ records: [], count: 0 }),
      listDatasets: async () => ({ records: [], count: 0 }),
      listDataStores: async () => ({ records: [], count: 0 }),
    });
    await run("admin_get_all_dataset_access", { userId: "u1", search: "sales", page: 1, pageSize: 50 });
    await run("admin_list_datasets", { dataStoresFilter: [STORE_ID], dataStoreTypeFilter: ["SNOWFLAKE"], page: 0, pageSize: 20 });
    await run("admin_list_data_stores", { search: "warehouse", pageSize: 20 });
    assert.deepEqual(JSON.parse(JSON.stringify(called("getAllDatasetAccess")[0].args)), [
      { userId: "u1", search: "sales", page: 1, pageSize: 50 },
    ]);
    assert.deepEqual(JSON.parse(JSON.stringify(called("listDatasets")[0].args)), [
      { dataStoresFilter: [STORE_ID], dataStoreTypeFilter: ["SNOWFLAKE"], page: 0, pageSize: 20 },
    ]);
    assert.deepEqual(JSON.parse(JSON.stringify(called("listDataStores")[0].args)), [{ search: "warehouse", pageSize: 20 }]);
  });
});

// ── Wire format ──────────────────────────────────────────────────────

describe("SatoriClient dataset and data store requests from the tools", () => {
  const BASE = "https://satori.test.example.com";
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  function capture(response: unknown) {
    const calls: { method: string; path: string; query: string; body: unknown }[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push({
        method: init?.method ?? "GET",
        path: url.pathname,
        query: url.search,
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      });
      return new Response(JSON.stringify(response), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    const client = new SatoriClient({ baseUrl: BASE, accountId: "account-1", userToken: randomUUID() });
    const handlers: Record<string, Handler> = {};
    const server = {
      // Arguments are parsed with the tool's zod shape first, as the MCP SDK does.
      tool: (name: string, _d: string, shape: z.ZodRawShape, h: Handler) =>
        (handlers[name] = (args) => h(z.object(shape).parse(args) as Record<string, unknown>)),
    };
    registerAdminDataTools(server as unknown as ToolRegistrar, client);
    return { calls, handlers };
  }

  test("admin_update_dataset GETs the dataset, then PUTs a DataSetInput with no query string", async () => {
    const { calls, handlers } = capture(datasetOutput());
    const res = await handlers.admin_update_dataset({ id: DATASET_ID, description: "All sales tables" });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      { method: "GET", path: `/api/v1/dataset/${DATASET_ID}`, query: "", body: undefined },
      {
        method: "PUT",
        path: `/api/v1/dataset/${DATASET_ID}`,
        query: "",
        body: datasetAsInput({ description: "All sales tables" }),
      },
    ]);
  });

  test("admin_update_data_store GETs the data store, then PUTs a DataStoreInput with no query string", async () => {
    const masked = randomUUID();
    const { calls, handlers } = capture(dataStoreOutput(masked));
    const res = await handlers.admin_update_data_store({
      id: STORE_ID,
      hostname: "warehouse2.db.example.com",
      acceptCredentialRisk: true,
    });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      { method: "GET", path: `/api/v1/datastore/${STORE_ID}`, query: "", body: undefined },
      {
        method: "PUT",
        path: `/api/v1/datastore/${STORE_ID}`,
        query: "",
        body: { ...DATA_STORE_AS_INPUT, hostname: "warehouse2.db.example.com" },
      },
    ]);
  });

  test("admin_create_dataset POSTs to /api/v1/dataset?accountId= with approvers as ApproverIdentity", async () => {
    const { calls, handlers } = capture({ id: DATASET_ID });
    const res = await handlers.admin_create_dataset({
      name: "Sales",
      ownersIds: ["owner-1"],
      approvers: [{ type: "USER", id: "approver-1" }],
      includeLocations: [LOCATION],
    });
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.deepEqual(calls, [
      {
        method: "POST",
        path: "/api/v1/dataset",
        query: "?accountId=account-1",
        body: {
          name: "Sales",
          ownersIds: ["owner-1"],
          approvers: [{ type: "USER", id: "approver-1" }],
          includeLocations: [LOCATION],
          excludeLocations: [],
        },
      },
    ]);
  });

  test("admin_get_all_dataset_access and admin_get_dataset_access send userId under the spec's name", async () => {
    const { calls, handlers } = capture({ records: [], count: 0 });
    await handlers.admin_get_all_dataset_access({ userId: "user-1", page: 0, pageSize: 25 });
    await handlers.admin_get_dataset_access({ id: DATASET_ID, userId: "user-1" });
    await handlers.admin_get_dataset_access({ id: DATASET_ID });
    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.path}${c.query}`),
      [
        "GET /api/v1/dataset/access-details?accountId=account-1&userId=user-1&page=0&pageSize=25",
        `GET /api/v1/dataset/${DATASET_ID}/access-details?userId=user-1`,
        `GET /api/v1/dataset/${DATASET_ID}/access-details`,
      ]
    );
  });

  test("admin_list_datasets sends its filters as repeated parameters", async () => {
    const { calls, handlers } = capture({ records: [], count: 0 });
    await handlers.admin_list_datasets({ dataStoresFilter: [STORE_ID, OTHER_STORE_ID], dataStoreTypeFilter: ["SNOWFLAKE"], pageSize: 50 });
    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.path}${c.query}`),
      [
        `GET /api/v1/dataset?accountId=account-1&dataStoresFilter=${STORE_ID}&dataStoresFilter=${OTHER_STORE_ID}` +
          "&dataStoreTypeFilter=SNOWFLAKE&pageSize=50",
      ]
    );
  });
});
