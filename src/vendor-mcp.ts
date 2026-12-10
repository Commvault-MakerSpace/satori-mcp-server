/**
 * Snowflake and Databricks: hand off to the vendor's own MCP server.
 *
 * This server bundles no Snowflake or Databricks driver. Once the JIT access
 * gate in user_execute_query passes, it returns a handoff instead of rows: it
 * points the agent at the vendor's managed MCP server, lists the dataset's
 * scope on that data store, and says how Satori governs that path.
 *
 * Vendor MCP servers connect to the platform directly, not through Satori, and
 * the user signs in to them with their own Snowflake or Databricks credentials.
 * For orchestration-mode stores that is the intended path: Satori's native
 * integration applies its grants and policies inside the platform, which
 * enforces them, so the handoff carries a short note. When the data store is
 * governed through the Satori proxy (or the mode can't be determined), the
 * handoff carries a warning that proxy-enforced access rules, masking and
 * audit logging may not apply, and tells the agent to let the user decide
 * before running anything.
 *
 * Everything here is pure (no I/O) so it can be unit-tested.
 */

export type VendorPlatform = "snowflake" | "databricks";

/**
 * How Satori governs a data store, as far as its connection details show:
 *   orchestration — Satori's native integration applies grants and policies in
 *                   the platform, which enforces them; querying the platform
 *                   directly is the intended path
 *   proxy         — Satori enforces through its proxy (satoriHostname is set)
 *   unknown       — neither signal is present
 */
export type GovernanceMode = "orchestration" | "proxy" | "unknown";

interface VendorInfo {
  platform: string;
  product: string;
  docs: string;
  setup: string;
  readOnly: string;
  caveats: string[];
}

// Vendor facts checked against the official docs on 2026-12-07. They change
// often; re-check the docs links before relying on the details.
const VENDORS: Record<VendorPlatform, VendorInfo> = {
  snowflake: {
    platform: "Snowflake",
    product: "Snowflake-managed MCP server",
    docs: "https://docs.snowflake.com/en/user-guide/snowflake-cortex/cortex-agents-mcp",
    setup:
      "A Snowflake admin creates an MCP SERVER object with a SYSTEM_EXECUTE_SQL tool, grants " +
      "USAGE on it, and sets up OAuth. MCP clients connect to " +
      "https://<account_url>/api/v2/databases/<database>/schemas/<schema>/mcp-servers/<name>.",
    readOnly:
      "Use the server's SQL tool for reads only; it is read-only unless an admin turned that off.",
    caveats: [
      "Queries run as your own Snowflake user. With OAuth they usually run with that user's " +
        "DEFAULT_ROLE, unless the client requests a specific role scope.",
      "The SQL tool is read-only unless an admin set read_only: false on it.",
    ],
  },
  databricks: {
    platform: "Databricks",
    product: "Databricks SQL MCP server (system.ai.dbsql)",
    docs: "https://docs.databricks.com/aws/en/agents/mcp-tools/databricks-sql",
    setup:
      "An account admin enables the Enhanced Unity Gateway preview. MCP clients connect to " +
      "https://<workspace-hostname>/ai-gateway/mcp-services/system.ai.dbsql with OAuth.",
    readOnly:
      "Use its execute_sql_read_only tool, not execute_sql: the server allows writes by default.",
    caveats: [
      "Beta. Queries run with your own Unity Catalog and SQL warehouse permissions.",
      "Writes are allowed by default: use the execute_sql_read_only tool for reads.",
      "The workspace endpoint /api/2.0/mcp/sql (Databricks' fallback when the preview is off) " +
        "bypasses Unity Gateway's tracing, MCP grants, policies and guardrails; access there still " +
        "depends on permissions on the underlying tables and SQL warehouses.",
    ],
  },
};

/** Map a raw Satori data-store type onto a vendor platform. */
export function classifyVendorPlatform(raw: string): VendorPlatform | null {
  const t = raw.toUpperCase().replace(/[_\s-]/g, "");
  if (t.includes("SNOWFLAKE")) return "snowflake";
  if (t.includes("DATABRICKS")) return "databricks";
  return null;
}

function asObject(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/**
 * Read the governance mode from one dataStores[] entry of the connection details.
 * The API spec documents dataStoreSettings.type === "ORCHESTRATION" for that
 * endpoint; orchestrationSettings.enabled mirrors the admin data-store schema
 * and is kept as a fallback.
 */
export function detectGovernanceMode(store: Record<string, unknown>): GovernanceMode {
  const settings = asObject(store.dataStoreSettings) ?? {};
  const orchestration = asObject(settings.orchestrationSettings);
  if (
    orchestration?.enabled === true ||
    String(settings.type ?? "").toUpperCase() === "ORCHESTRATION"
  ) {
    return "orchestration";
  }
  if (typeof store.satoriHostname === "string" && store.satoriHostname.trim() !== "") {
    return "proxy";
  }
  return "unknown";
}

// Node types that read naturally as part of a dotted data path. Anything else
// (WAREHOUSE, ACCOUNT_ROLE, EXTERNAL_LOCATION, ...) is labelled with its type
// so it can't be mistaken for a database or table.
const PATH_NODE_TYPES = new Set([
  "DATABASE",
  "SHARED_DB",
  "CATALOG",
  "SCHEMA",
  "TABLE",
  "VIEW",
  "COLUMN",
  "FIELD",
  "JSON_PATH",
]);

function firstNonEmpty(...values: unknown[]): string | null {
  for (const v of values) if (typeof v === "string" && v !== "") return v;
  return null;
}

/**
 * Render one dataset location as a dotted path. "(entire data store)" when
 * the location names no path at all; "(unrecognised location)" when it has a
 * path this server can't read, so the scope is never silently widened.
 */
export function formatLocation(loc: Record<string, unknown>): string {
  if (Array.isArray(loc.locationPath) && loc.locationPath.length > 0) {
    const parts = (loc.locationPath as unknown[])
      .map((p) => {
        const node = asObject(p);
        const name = node ? firstNonEmpty(node.name) : firstNonEmpty(p);
        if (!name) return null;
        const type = node && typeof node.type === "string" ? node.type.toUpperCase() : "";
        return type && !PATH_NODE_TYPES.has(type) ? `${name} (${type})` : name;
      })
      .filter((p): p is string => p !== null);
    return parts.length > 0 ? parts.join(".") : "(unrecognised location)";
  }
  if (typeof loc.locationPath === "string" && loc.locationPath) return loc.locationPath;
  const l = asObject(loc.location);
  if (l) {
    const top = firstNonEmpty(l.catalog, l.db, l.database);
    const parts = [top, l.schema, l.table, l.column].filter(
      (p): p is string => typeof p === "string" && p !== ""
    );
    return parts.length > 0 ? parts.join(".") : "(unrecognised location)";
  }
  return "(entire data store)";
}

function scopeFor(locations: unknown, dataStoreId: unknown): string[] {
  if (!Array.isArray(locations)) return [];
  return (locations as unknown[])
    .map(asObject)
    .filter((l): l is Record<string, unknown> => l !== null && l.dataStoreId === dataStoreId)
    .map(formatLocation);
}

export interface VendorHandoffInput {
  platform: VendorPlatform;
  /** The selected dataStores[] entry from the connection details. */
  store: Record<string, unknown>;
  /** The whole connection-details envelope (for the dataset's locations). */
  envelope: Record<string, unknown>;
  datasetId: string;
  sql: string;
  maxRows: number;
  /**
   * True when Satori confirmed a grant for the caller. False means the gate
   * let the query through without confirming one: the dataset has no
   * requestable rules, and access such as dataset ownership never shows up in
   * Satori's access catalogs.
   */
  accessGranted: boolean;
  /** The grant's access level (READ_ONLY, READ_WRITE, OWNER) when Satori reports one. */
  accessLevel?: string;
  /** True when this session requested access moments ago. */
  grantIsFresh: boolean;
}

export interface VendorHandoff {
  handoff: "vendor-mcp";
  platform: string;
  dataset: { id: string; name: unknown };
  dataStore: { id: unknown; name: unknown; type: unknown };
  sql: string;
  maxRows: number;
  scope: { include: string[]; exclude: string[] };
  accessCheck: "granted" | "unconfirmed";
  accessLevel?: string;
  /** Which credentials the vendor MCP server uses: always the user's own platform credentials. */
  credentials: string;
  vendorMcp: { product: string; docs: string; setup: string; caveats: string[] };
  governance: { mode: GovernanceMode; warning?: string; note?: string };
  nextSteps: string;
}

export function buildVendorHandoff(input: VendorHandoffInput): VendorHandoff {
  const vendor = VENDORS[input.platform];
  const p = vendor.platform;
  const mode = detectGovernanceMode(input.store);

  const governance: VendorHandoff["governance"] = { mode };
  if (mode === "orchestration") {
    governance.note =
      `Satori governs this data store through its native ${p} integration (orchestration ` +
      `mode): Satori applies its access grants and policies inside ${p}, and ${p} enforces ` +
      `them. Queries through the ${vendor.product} don't pass through Satori, and that is the ` +
      "intended path for this data store.";
  } else {
    const why =
      mode === "proxy"
        ? `Satori governs this data store through its proxy, but the ${vendor.product} connects to ${p} directly.`
        : `Satori couldn't tell how this data store is governed, and the ${vendor.product} connects to ${p} directly.`;
    governance.warning =
      `${why} Queries sent that way don't pass through the Satori proxy, so Satori's ` +
      `proxy-enforced access rules, masking and audit logging may not apply. Only ${p}'s own ` +
      `permissions, and any policies Satori has pushed into ${p}, govern them.`;
  }

  const steps: string[] = [];
  if (governance.warning) {
    steps.push(
      "Show the governance warning to the user and let them decide whether to go ahead before " +
        "running anything."
    );
  }
  if (!input.accessGranted) {
    steps.push(
      "Satori couldn't confirm a grant for you on this dataset (owner access, for example, " +
        `doesn't show up in its catalogs) and the dataset has no requestable access rules, so ` +
        `${p}'s own permissions decide whether the query succeeds.`
    );
  }
  steps.push(
    `This server doesn't connect to ${p}. Run the SQL with the ${vendor.product}, signed in ` +
      `with your own ${p} credentials; if it isn't configured in your MCP client yet, see ` +
      `${vendor.docs}. ${vendor.readOnly} Keep the query ` +
      `within the dataset scope listed here and return at most ${input.maxRows} rows (add a ` +
      "LIMIT if the query has none)."
  );
  if (input.grantIsFresh && mode === "orchestration") {
    steps.push(
      `Access was granted moments ago; Satori may take a short while to apply it in ${p}. ` +
        "If the query is denied, retry after a minute."
    );
  }

  return {
    handoff: "vendor-mcp",
    platform: p,
    dataset: { id: input.datasetId, name: input.envelope.name ?? null },
    dataStore: {
      id: input.store.id ?? null,
      name: input.store.name ?? null,
      type: input.store.type ?? null,
    },
    sql: input.sql,
    maxRows: input.maxRows,
    scope: {
      include: scopeFor(input.envelope.includeLocations, input.store.id),
      exclude: scopeFor(input.envelope.excludeLocations, input.store.id),
    },
    accessCheck: input.accessGranted ? "granted" : "unconfirmed",
    ...(input.accessLevel ? { accessLevel: input.accessLevel } : {}),
    credentials:
      `Sign in to the ${vendor.product} with your own ${p} credentials. Satori's temporary ` +
      "data-portal credentials are for the Satori proxy and aren't used on this path.",
    vendorMcp: {
      product: vendor.product,
      docs: vendor.docs,
      setup: vendor.setup,
      caveats: vendor.caveats,
    },
    governance,
    nextSteps: steps.join(" "),
  };
}
