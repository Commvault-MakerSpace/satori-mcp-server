/**
 * Unit tests for src/vendor-mcp.ts — the Snowflake / Databricks handoff to
 * the vendors' own MCP servers. Pure functions only; nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  buildVendorHandoff,
  classifyVendorPlatform,
  detectGovernanceMode,
  formatLocation,
  type VendorHandoffInput,
} from "../src/vendor-mcp.js";

const STORE_ID = "00000000-0000-4000-8000-000000000001";
const OTHER_STORE_ID = "00000000-0000-4000-8000-000000000002";

function input(overrides: Partial<VendorHandoffInput> = {}): VendorHandoffInput {
  return {
    platform: "snowflake",
    store: { id: STORE_ID, name: "Warehouse", type: "SNOWFLAKE", satoriHostname: "proxy.example.com" },
    envelope: {
      name: "Sales",
      includeLocations: [
        { dataStoreId: STORE_ID, locationPath: [{ name: "SALES", type: "DATABASE" }, { name: "PUBLIC", type: "SCHEMA" }] },
        { dataStoreId: OTHER_STORE_ID, locationPath: [{ name: "other", type: "DATABASE" }] },
      ],
      excludeLocations: [
        { dataStoreId: STORE_ID, locationPath: [{ name: "SALES" }, { name: "PUBLIC" }, { name: "SECRETS" }] },
      ],
    },
    datasetId: "dataset-1",
    sql: "SELECT 1",
    maxRows: 100,
    accessGranted: true,
    grantIsFresh: false,
    ...overrides,
  };
}

const ORCHESTRATED = { id: STORE_ID, type: "SNOWFLAKE", dataStoreSettings: { type: "ORCHESTRATION" } };

describe("classifyVendorPlatform", () => {
  test("recognises Snowflake and Databricks in any case or separator style", () => {
    assert.equal(classifyVendorPlatform("SNOWFLAKE"), "snowflake");
    assert.equal(classifyVendorPlatform("snow_flake"), "snowflake");
    assert.equal(classifyVendorPlatform("DATABRICKS"), "databricks");
    assert.equal(classifyVendorPlatform("data-bricks"), "databricks");
  });

  test("other types are not vendor platforms", () => {
    assert.equal(classifyVendorPlatform("POSTGRESQL"), null);
    assert.equal(classifyVendorPlatform("MYSQL"), null);
    assert.equal(classifyVendorPlatform(""), null);
  });
});

describe("detectGovernanceMode", () => {
  test("orchestration flag wins over a proxy hostname", () => {
    assert.equal(
      detectGovernanceMode({
        satoriHostname: "proxy.example.com",
        dataStoreSettings: { orchestrationSettings: { enabled: true } },
      }),
      "orchestration"
    );
  });

  test("a settings type of ORCHESTRATION counts as orchestration", () => {
    assert.equal(detectGovernanceMode({ dataStoreSettings: { type: "orchestration" } }), "orchestration");
  });

  test("a proxy hostname without orchestration is proxy mode", () => {
    assert.equal(detectGovernanceMode({ satoriHostname: "proxy.example.com" }), "proxy");
    assert.equal(
      detectGovernanceMode({
        satoriHostname: "proxy.example.com",
        dataStoreSettings: { orchestrationSettings: { enabled: false } },
      }),
      "proxy"
    );
  });

  test("no signals, blank hostname or malformed settings is unknown", () => {
    assert.equal(detectGovernanceMode({}), "unknown");
    assert.equal(detectGovernanceMode({ satoriHostname: null }), "unknown");
    assert.equal(detectGovernanceMode({ satoriHostname: "   " }), "unknown");
    assert.equal(detectGovernanceMode({ dataStoreSettings: "not-an-object" }), "unknown");
    assert.equal(detectGovernanceMode({ dataStoreSettings: [{ type: "ORCHESTRATION" }] }), "unknown");
  });
});

describe("formatLocation", () => {
  test("locationPath parts are joined with dots", () => {
    assert.equal(
      formatLocation({ locationPath: [{ name: "db", type: "DATABASE" }, { name: "s" }, { name: "t", type: "TABLE" }] }),
      "db.s.t"
    );
  });

  test("nodes that aren't data paths are labelled with their type", () => {
    assert.equal(formatLocation({ locationPath: [{ name: "ANALYST", type: "ACCOUNT_ROLE" }] }), "ANALYST (ACCOUNT_ROLE)");
    assert.equal(formatLocation({ locationPath: [{ name: "COMPUTE_WH", type: "WAREHOUSE" }] }), "COMPUTE_WH (WAREHOUSE)");
  });

  test("a string locationPath is kept as is", () => {
    assert.equal(formatLocation({ locationPath: "a.b.c" }), "a.b.c");
  });

  test("typed location objects are rendered from catalog or db down", () => {
    assert.equal(
      formatLocation({ location: { type: "DATABRICKS_LOCATION", catalog: "main", schema: "hr", table: "people", column: null } }),
      "main.hr.people"
    );
    assert.equal(formatLocation({ location: { type: "RELATIONAL_LOCATION", db: "sales", schema: null } }), "sales");
    assert.equal(formatLocation({ location: { catalog: "", db: "SALES", schema: "P" } }), "SALES.P");
  });

  test("an unreadable path never widens to the whole data store", () => {
    assert.equal(formatLocation({ locationPath: [{}, { name: null }] }), "(unrecognised location)");
    assert.equal(formatLocation({ location: { type: "SNOWFLAKE_WAREHOUSE_LOCATION", warehouse: "WH" } }), "(unrecognised location)");
  });

  test("no path at all means the whole data store", () => {
    assert.equal(formatLocation({ locationPath: null, location: null }), "(entire data store)");
  });
});

describe("buildVendorHandoff", () => {
  test("proxy mode carries a warning and lets the user decide", () => {
    const h = buildVendorHandoff(input());
    assert.equal(h.handoff, "vendor-mcp");
    assert.equal(h.platform, "Snowflake");
    assert.equal(h.governance.mode, "proxy");
    assert.ok(h.governance.warning?.includes("masking"));
    assert.ok(h.governance.warning?.includes("audit logging"));
    assert.equal(h.governance.note, undefined);
    assert.ok(h.nextSteps.startsWith("Show the governance warning to the user and let them decide"));
  });

  test("unknown mode also warns", () => {
    const h = buildVendorHandoff(input({ store: { id: STORE_ID, type: "SNOWFLAKE" } }));
    assert.equal(h.governance.mode, "unknown");
    assert.ok(h.governance.warning?.includes("couldn't tell"));
  });

  test("orchestration mode says the vendor path is intended, with no warning", () => {
    const h = buildVendorHandoff(
      input({
        platform: "databricks",
        store: { id: STORE_ID, type: "DATABRICKS", dataStoreSettings: { type: "ORCHESTRATION" } },
      })
    );
    assert.equal(h.platform, "Databricks");
    assert.equal(h.governance.mode, "orchestration");
    assert.equal(h.governance.warning, undefined);
    assert.ok(h.governance.note?.includes("native Databricks integration"));
    assert.ok(h.governance.note?.includes("intended path"));
    assert.ok(!h.nextSteps.includes("governance warning"));
  });

  test("every mode tells the user to sign in with their own platform credentials", () => {
    for (const store of [ORCHESTRATED, { id: STORE_ID, satoriHostname: "proxy.example.com" }, { id: STORE_ID }]) {
      const h = buildVendorHandoff(input({ store }));
      assert.ok(h.credentials.includes("your own Snowflake credentials"));
      assert.ok(h.credentials.includes("aren't used on this path"));
      assert.ok(h.nextSteps.includes("signed in with your own Snowflake credentials"));
    }
  });

  test("scope lists only this data store's include and exclude locations", () => {
    const h = buildVendorHandoff(input());
    assert.deepEqual(h.scope, { include: ["SALES.PUBLIC"], exclude: ["SALES.PUBLIC.SECRETS"] });
  });

  test("an unconfirmed grant is reported neutrally", () => {
    const h = buildVendorHandoff(input({ accessGranted: false }));
    assert.equal(h.accessCheck, "unconfirmed");
    assert.ok(h.nextSteps.includes("couldn't confirm a grant"));
    assert.ok(h.nextSteps.includes("own permissions decide"));
    assert.equal(buildVendorHandoff(input()).accessCheck, "granted");
  });

  test("passes the row cap and access level on", () => {
    const h = buildVendorHandoff(input({ maxRows: 25, accessLevel: "READ_ONLY" }));
    assert.equal(h.maxRows, 25);
    assert.equal(h.accessLevel, "READ_ONLY");
    assert.ok(h.nextSteps.includes("at most 25 rows"));
    assert.equal("accessLevel" in buildVendorHandoff(input()), false);
  });

  test("steers the agent to the vendor's read-only tool", () => {
    assert.ok(buildVendorHandoff(input({ platform: "databricks", store: { id: STORE_ID } })).nextSteps.includes("execute_sql_read_only"));
    assert.ok(buildVendorHandoff(input()).nextSteps.includes("for reads only"));
  });

  test("a fresh grant adds a retry hint only in orchestration mode", () => {
    assert.ok(buildVendorHandoff(input({ store: ORCHESTRATED, grantIsFresh: true })).nextSteps.includes("retry after a minute"));
    assert.ok(!buildVendorHandoff(input({ grantIsFresh: true })).nextSteps.includes("retry after a minute"));
  });

  test("echoes the SQL and points at the vendor docs", () => {
    const h = buildVendorHandoff(input({ sql: "SELECT * FROM SALES.PUBLIC.ORDERS" }));
    assert.equal(h.sql, "SELECT * FROM SALES.PUBLIC.ORDERS");
    assert.ok(h.vendorMcp.docs.startsWith("https://docs.snowflake.com/"));
    assert.ok(h.nextSteps.includes(h.vendorMcp.docs));
  });

  test("copies only id, name and type from the data store entry", () => {
    const h = buildVendorHandoff(
      input({ store: { id: STORE_ID, name: "W", type: "SNOWFLAKE", satoriHostname: "proxy.example.com", extra: "sentinel" } })
    );
    assert.deepEqual(h.dataStore, { id: STORE_ID, name: "W", type: "SNOWFLAKE" });
    assert.ok(!JSON.stringify(h).includes("sentinel"));
    assert.ok(!JSON.stringify(h).includes("proxy.example.com"));
  });
});
