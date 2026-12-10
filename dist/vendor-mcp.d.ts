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
/** Map a raw Satori data-store type onto a vendor platform. */
export declare function classifyVendorPlatform(raw: string): VendorPlatform | null;
/**
 * Read the governance mode from one dataStores[] entry of the connection details.
 * The API spec documents dataStoreSettings.type === "ORCHESTRATION" for that
 * endpoint; orchestrationSettings.enabled mirrors the admin data-store schema
 * and is kept as a fallback.
 */
export declare function detectGovernanceMode(store: Record<string, unknown>): GovernanceMode;
/**
 * Render one dataset location as a dotted path. "(entire data store)" when
 * the location names no path at all; "(unrecognised location)" when it has a
 * path this server can't read, so the scope is never silently widened.
 */
export declare function formatLocation(loc: Record<string, unknown>): string;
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
    dataset: {
        id: string;
        name: unknown;
    };
    dataStore: {
        id: unknown;
        name: unknown;
        type: unknown;
    };
    sql: string;
    maxRows: number;
    scope: {
        include: string[];
        exclude: string[];
    };
    accessCheck: "granted" | "unconfirmed";
    accessLevel?: string;
    /** Which credentials the vendor MCP server uses: always the user's own platform credentials. */
    credentials: string;
    vendorMcp: {
        product: string;
        docs: string;
        setup: string;
        caveats: string[];
    };
    governance: {
        mode: GovernanceMode;
        warning?: string;
        note?: string;
    };
    nextSteps: string;
}
export declare function buildVendorHandoff(input: VendorHandoffInput): VendorHandoff;
