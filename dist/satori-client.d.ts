/**
 * Satori API Client
 *
 * Supports two auth modes:
 *   service-account — exchanges serviceAccountId + serviceAccountKey for a
 *                     bearer token automatically, refreshing before expiry.
 *   user-token      — uses a user's bearer token directly: a Personal Access
 *                     Token from SATORI_USER_TOKEN, or the token from an OAuth
 *                     sign-in. No automatic refresh (the user signs in again
 *                     when it expires).
 *
 * Secrets come only from the server's environment (SATORI_USER_TOKEN,
 * SATORI_SERVICE_ACCOUNT_ID, SATORI_SERVICE_ACCOUNT_KEY), never from tool
 * arguments. The one runtime switch is the OAuth sign-in, which moves the
 * client to user-token mode through setUserToken(); service-account
 * credentials from the environment are kept as the fallback for reading a
 * dataset's data policy ID (getDatasetDataPolicyId).
 *
 * OAuth PKCE flow (mirrors the Satori CLI; only against app.satoricyber.com):
 *   1. startOAuthFlow()            → returns the browser URL; keeps the PKCE
 *                                     verifier and a 128-bit state in memory
 *   2. completeOAuthFlow(pasted)   → one-shot: checks the state and age of the
 *                                     attempt, then exchanges the code for a
 *                                     bearer token
 */
import type { ClientRequest, IncomingMessage, RequestOptions } from "http";
import { URL } from "url";
import { AsyncLocalStorage } from "node:async_hooks";
declare const apiPathBrand: unique symbol;
/** A request path built with the api`` template. Every interpolated value is
 * exactly one URL-encoded path segment, so an identifier can't add segments,
 * walk up the tree or start a query string. */
export type ApiPath = string & {
    readonly [apiPathBrand]: true;
};
/** Encode one path segment, rejecting values that would change the request's
 * shape: empty, "." or "..", control characters (C0, DEL and C1), or anything
 * too long. Other characters, line separators among them, are encoded inside
 * the one segment. */
export declare function pathSegment(value: unknown): string;
/** Tagged template for Satori API paths: api`/api/v1/dataset/${id}`. */
export declare function api(strings: TemplateStringsArray, ...values: unknown[]): ApiPath;
/**
 * Validate SATORI_BASE_URL: https (http only for localhost, 127.0.0.1 and
 * [::1]), no credentials, query or fragment. Returns it without a trailing
 * slash.
 */
export declare function normalizeBaseUrl(raw: string): string;
/** Carries the MCP request's AbortSignal to every Satori API call made while
 * handling it, so a cancelled tool call stops its HTTP requests. Set by the
 * tool-policy wrapper (src/tool-policy.ts). */
export declare const requestContext: AsyncLocalStorage<{
    signal?: AbortSignal;
}>;
/** How long one Satori API call may take before it's abandoned. */
export declare const API_TIMEOUT_MS = 60000;
/** The signal for one outbound call: the API timeout, combined with the
 * current MCP request's cancellation signal when there is one. */
export declare function callSignal(): AbortSignal;
/**
 * A short, safe summary of an API error body: the JSON message/error field
 * (capped), or a short plain-text body. HTML pages and long bodies are dropped.
 * Kept on one line: control characters (C0, DEL and C1, NEL among them) and
 * the Unicode line and paragraph separators become a space, as in the values
 * the tools quote (quoteServerValue in src/tools/shared.ts).
 */
export declare function summarizeErrorBody(body: string): string;
/** Remove surrounding ASCII whitespace only. String.prototype.trim also strips
 * Unicode spaces (U+00A0, U+FEFF, ...), which would let a padded value match. */
export declare function trimAscii(s: string): string;
/**
 * Compare-ready form of an email address: surrounding ASCII whitespace
 * removed and only ASCII A-Z lowercased. String.prototype.toLowerCase applies
 * full Unicode case mapping, which folds some other characters into ASCII
 * letters (the Kelvin sign U+212A becomes "k"), so two different addresses
 * could compare equal. Non-ASCII characters are kept and must match exactly.
 */
export declare function normalizeEmail(s: string): string;
/** The only host OAuth sign-in runs against. A token it issues is sent only
 * to this origin, so OAuth is refused when SATORI_BASE_URL points elsewhere. */
export declare const OAUTH_ORIGIN = "https://app.satoricyber.com";
/** How long a sign-in attempt from startOAuthFlow() can be completed. */
export declare const OAUTH_FLOW_TTL_MS: number;
/** Longest value parseOAuthCode() accepts. */
export declare const MAX_OAUTH_PASTE_LENGTH = 4096;
/**
 * Read what the user pastes after the browser sign-in. The Satori finish page
 * shows "code=…&state=…" base64-encoded (the CLI decodes it); that form and
 * its decoded query string are accepted. A bare code, or one without its
 * state, is rejected: the state ties the code to this sign-in attempt.
 */
export declare function parseOAuthCode(input: string): {
    code: string;
    state: string;
};
/** Status and body of the token endpoint's response. */
export interface OAuthTokenResponse {
    status: number;
    body: string;
}
/** Sends the token request (a POST to `url`) and returns the raw response.
 * Must stop when `signal` aborts. Replaceable for tests. */
export type OAuthTokenTransport = (url: URL, signal: AbortSignal) => Promise<OAuthTokenResponse>;
/** The node:https request function, or node:http's in tests. */
export type RequestFunction = (options: RequestOptions, callback: (res: IncomingMessage) => void) => ClientRequest;
/**
 * The token transport: a POST sent with node:https that carries only the
 * headers listed below. Redirects are not followed, the socket times out after
 * `idleTimeoutMs` of silence, the request stops when `signal` aborts and the
 * response is capped in size.
 */
export declare function createTokenTransport(send?: RequestFunction, idleTimeoutMs?: number): OAuthTokenTransport;
export interface SatoriConfig {
    baseUrl: string;
    accountId: string;
    serviceAccountId?: string;
    serviceAccountKey?: string;
    userToken?: string;
}
/** Collaborators that tests replace. */
export interface SatoriClientDeps {
    /** Sends the OAuth token request (default: node:https). */
    oauthTransport?: OAuthTokenTransport;
}
export type AuthMode = "service-account" | "user-token" | "unauthenticated";
/**
 * Body of an instant-access (JIT) grant, DataAccessPermissionRuleInput in the
 * spec (docs/satori_api_052026.yaml:13513-13540). timeLimit.shouldExpire is
 * the literal true so a grant without an expiry can't be built.
 */
export interface InstantAccessRuleInput {
    accessLevel: "READ_ONLY" | "READ_WRITE" | "OWNER";
    identity: {
        identityType: string;
        identity: string;
    };
    timeLimit: {
        shouldExpire: true;
        expiration: string;
    };
    unusedTimeLimit: {
        shouldRevoke: boolean;
        unusedDaysUntilRevocation?: number;
    };
    securityPolicyIds?: string[];
    approverNote?: string;
}
/** DataStoreInput.type (12748-12778), also DbRoleMemberInput.dsType (13091-13122). */
export declare const DATA_STORE_TYPES: readonly ["SNOWFLAKE", "REDSHIFT", "BIGQUERY", "POSTGRESQL", "ATHENA", "MSSQL", "SYNAPSE", "MYSQL", "OCEANBASE", "API_SERVER", "MARIA_DB", "COCKROACH_DB", "OPENSEARCH", "ELASTICSEARCH", "GREENPLUM", "S3", "MONGO", "DATABRICKS", "FABRIC", "AZURE_OPEN_AI", "OPEN_AI", "BEDROCK", "ORACLE", "DB2", "DYNAMO_DB", "DOCUMENT_DB", "REDIS", "MEMCACHED"];
export type DataStoreType = (typeof DATA_STORE_TYPES)[number];
/** IdpGroupMemberInput.provider (13158-13170). */
export declare const IDP_GROUP_PROVIDERS: readonly ["OKTA", "AZURE", "ONELOGIN", "SCIM"];
/** ApproverIdentity.type (11619-11630). MANAGER has no id (11805-11808). */
export declare const APPROVER_TYPES: readonly ["USER", "GROUP", "DIRECTORY", "MANAGER"];
/** NodeLocationDto.type (10688-10717): what one part of a location path is. */
export declare const NODE_LOCATION_TYPES: readonly ["TABLE", "COLUMN", "SEMANTIC_MODEL", "REPORT", "DASHBOARD", "DATABASE", "SCHEMA", "JSON_PATH", "WAREHOUSE", "ENDPOINT", "TYPE", "FIELD", "EXTERNAL_LOCATION", "CATALOG", "BUCKET", "OBJECT", "COLLECTION", "VIEW", "ACCOUNT_ROLE", "SHARED_DB"];
/** AbstractLocationDto.type (10025-10046), the deprecated form of a location. */
export declare const LEGACY_LOCATION_TYPES: readonly ["RELATIONAL_LOCATION", "MYSQL_LOCATION", "ATHENA_LOCATION", "MONGO_LOCATION", "S3_LOCATION", "DATABRICKS_LOCATION", "DATABRICKS_EXTERNAL_LOCATION", "GRAPHQL_LOCATION", "SNOWFLAKE_WAREHOUSE_LOCATION", "ASSET_LOCATION"];
/**
 * One member of a directory group: GroupMemberInput in the spec
 * (13085-13178), a union on type with one subtype each
 * (Username/IdpGroup/DbRole/DirectoryGroupMemberInput).
 */
export type GroupMemberInput = {
    type: "USERNAME";
    name: string;
    email?: string;
} | {
    type: "IDP_GROUP";
    name: string;
    provider?: (typeof IDP_GROUP_PROVIDERS)[number];
} | {
    type: "DB_ROLE";
    name: string;
    dsType?: DataStoreType;
} | {
    type: "DIRECTORY_GROUP";
    name: string;
};
/** Body of a directory group create or update: DirectoryObjectInput (13127-13137). */
export interface DirectoryObjectInput {
    name?: string;
    description?: string;
    members?: GroupMemberInput[];
}
/** ApproverIdentity (11619-11630, subtypes 11771-11816): an id for every type but MANAGER. */
export interface ApproverIdentity {
    type: (typeof APPROVER_TYPES)[number];
    id?: string;
}
/** NodeLocationDto (10688-10720): one part of a location path. */
export interface NodeLocation {
    name: string;
    type?: (typeof NODE_LOCATION_TYPES)[number];
}
/**
 * DataStoreLocationInput (11873-11890). location is the deprecated
 * AbstractLocationDto, a union on type whose other fields depend on the type.
 */
export interface DataStoreLocationInput {
    dataStoreId: string;
    locationPath?: NodeLocation[];
    location?: {
        type: (typeof LEGACY_LOCATION_TYPES)[number];
        [field: string]: unknown;
    };
}
/** Body of a dataset create or update: DataSetInput (11834-11872). */
export interface DataSetInput {
    name: string;
    description?: string;
    ownersIds: string[];
    approvers?: ApproverIdentity[];
    includeLocations: DataStoreLocationInput[];
    excludeLocations: DataStoreLocationInput[];
    permissionsEnabled?: boolean;
    customAccessRequestsEnabled?: boolean;
    /** DataPolicyRulesInput (11817-11826). */
    customPolicy?: {
        priority?: number;
        tagsYaml?: string;
        rulesYaml?: string;
    };
    /** DataPolicySecurityPoliciesInput (11827-11833). */
    defaultSecurityPolicies?: {
        defaultSecurityPolicyIds?: string[];
    };
    externalUrl?: string;
}
/** NetworkPolicyRule (10474-10482), with IPRange items (10425). */
export interface NetworkPolicyRule {
    ipRanges?: {
        ipRange?: string;
    }[];
    note?: string;
}
/** NetworkPolicyInput (10483-10495). */
export interface NetworkPolicyInput {
    name?: string;
    allowedRules?: NetworkPolicyRule[];
    blockedRules?: NetworkPolicyRule[];
}
/** Body of a data store create or update: DataStoreInput (12736-12806). */
export interface DataStoreInput {
    name: string;
    hostname: string;
    type?: DataStoreType;
    dataAccessControllerId?: string;
    projectIds?: string[];
    originPort?: number;
    /** BaselinePolicyDto: a union on type (BaselinePolicyImplDto or DefaultAccessLevelDto). */
    baselineSecurityPolicy?: Record<string, unknown>;
    /** DataStoreSettingsDto: one of the MongoDB, AI, Databricks or Fabric settings shapes. */
    dataStoreSettings?: Record<string, unknown>;
    customIngressPort?: number;
    satoriHostname?: string;
    networkPolicy?: NetworkPolicyInput;
    /** SatoriAuthSettingsInput (12904); credentials is a CredentialsInput, secret included. */
    satoriAuthSettings?: {
        enabled?: boolean;
        enablePersonalAccessToken?: boolean;
        credentials?: Record<string, unknown>;
    };
    /** AuthorizationAnalyticsSettingsInput (12620); credentials is a DataStoreCredentialsInput, secret included. */
    authorizationAnalyticsSettings?: {
        enabled?: boolean;
        autoScanEnabled?: boolean;
        credentials?: Record<string, unknown>;
    };
}
export declare class SatoriClient {
    private config;
    private tokenState;
    private authMode;
    private serviceAccountFallback;
    private serviceAccountFallbackToken;
    private pkceState;
    private readonly oauthTransport;
    private currentUserId;
    private currentUserEmail;
    private authGeneration;
    private accessRequestedAt;
    constructor(config: SatoriConfig, deps?: SatoriClientDeps);
    /** Switch to user-token mode at runtime (used by the OAuth sign-in).
     * Service-account credentials from the environment are kept as the
     * fallback for reading a dataset's data policy ID (getDatasetDataPolicyId). */
    setUserToken(token: string, expiresIn?: number): void;
    /** Record a submitted access request so queries right after it ride out proxy lag. */
    noteAccessRequested(datasetId: string): void;
    /** Milliseconds since this session requested access to the dataset, or null if it hasn't. */
    msSinceAccessRequested(datasetId: string): number | null;
    /** Current auth state — surfaced by the user_auth_status tool. hasToken
     * is true only while the token is unexpired; expired says it has lapsed. */
    getAuthStatus(): {
        mode: AuthMode;
        hasToken: boolean;
        expired: boolean;
        tokenExpiresAt: string | null;
    };
    private static readonly UUID_RE;
    private static readonly UUID_ANYWHERE_RE;
    /** True when `id` is the caller's own user id — the database-credentials
     * endpoint only answers for the token's own user (verified live: any other
     * id gets 401). Used to confirm heuristic identity candidates. */
    private validateSelfId;
    /** Decode the payload claims of a JWT without verifying — identity hint only;
     * the API enforces authorization on every call regardless. */
    private decodeTokenClaims;
    /**
     * Resolve the Satori user ID of the logged-in user from the bearer token.
     * The user-persona tools use this so they always act as the caller — they
     * never accept an arbitrary userId. Requires user-token auth (user_login).
     */
    getCurrentUserId(): Promise<string>;
    /** Work out the signed-in user's id (and email, when learned on the way)
     * from the token. Writes no state: getCurrentUserId caches the answer. */
    private resolveCurrentUser;
    /**
     * Best-effort email of the logged-in user (user-token mode only), used to
     * match access requests to their requester. Null means unknown: callers
     * must then leave out anything they can't tie to the caller another way.
     */
    getCurrentUserEmail(): Promise<string | null>;
    /** OAuth runs only against OAUTH_ORIGIN, the host that issues the token;
     * any other base URL would receive a token meant for that host. */
    private requireOAuthHost;
    /** Step 1: create a PKCE challenge and a 128-bit state, and return the
     * browser authorization URL. Replaces any sign-in already in progress. */
    startOAuthFlow(): string;
    /**
     * Step 2: check the pasted value against the sign-in attempt and exchange
     * its code for a bearer token. The attempt is used up by this call, before
     * any network request, whether or not it succeeds: a failure means starting
     * again with startOAuthFlow().
     */
    completeOAuthFlow(pasted: string): Promise<void>;
    private authenticate;
    /** Exchange service-account credentials for a bearer token. */
    private fetchServiceAccountToken;
    /** Perform one API call with the given bearer token: builds the query
     * string (dropping undefined/null, repeating array keys), sends optional
     * JSON body, and normalises the response (CSV → { csv }, empty body →
     * { success, status }, non-JSON → { raw }). */
    private doFetch;
    private doFetchOnce;
    private request;
    private withAccount;
    /** Like request() but always uses service-account auth if available.
     * Used only by getDatasetDataPolicyId: in user-token mode, a failed read of
     * the dataset is repeated with the service-account fallback. Database
     * credentials are fetched with the user's own token. */
    private requestAsAdmin;
    /** The time window and filters as the data-flow endpoints name them. */
    private dataFlowQuery;
    /**
     * One page of the audit log (GET /api/data-flow/{accountId}/query). The
     * spec says the first query must carry nextPageToken, empty for the first
     * page, and each later one the token the previous page returned, so an
     * empty token is sent when none is given.
     */
    queryAuditLog(params: DataFlowWindow & DataFlowFilters & {
        pageSize?: number;
        nextPageToken?: string;
    }): Promise<unknown>;
    /** Dashboard metrics: data store count, governed queries, distinct users. */
    getDashboardMetrics(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter" | "userNamesFilter">): Promise<unknown>;
    /** Violation summary: masked, blocked, alerted, others counts. */
    getViolationSummary(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter" | "userNamesFilter" | "actionTypesFilter" | "datasetsFilter">): Promise<unknown>;
    /** Aggregated data flow counters. */
    getDataFlowCounters(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter">): Promise<unknown>;
    /** Tools breakdown: which BI/query tools are hitting data stores. */
    getToolsBreakdown(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter">): Promise<unknown>;
    /** Enterprise audit Snowflake export settings. */
    getSnowflakeExportSettings(): Promise<unknown>;
    /**
     * List data access rules of every type (spec docs/satori_api_052026.yaml:
     * 8308-8422). The spec's filters are arrays sent as repeated keys:
     * datasetId takes dataset IDs (parent is a different filter), type takes
     * rule types. Only the fields named here are sent.
     */
    listAccessRules(params: {
        datasetId?: string[];
        type?: ("INSTANT_ACCESS" | "SELF_SERVICE" | "ACCESS_REQUEST" | "INSTANT_ACCESS_REQUEST")[];
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /**
     * Rule change history: GET /api/v1/data-access-rule/history (spec
     * 8423-8520). The spec pages this list by nextPageToken: the first query
     * carries an empty one, and each later query the token of the page before.
     * So:
     * - with a token, the token is sent and page isn't (the token says which
     *   page comes next);
     * - without one, on the first page (no page, or page 0), nextPageToken is
     *   sent empty;
     * - a later page asked for by number (page > 0) is sent without
     *   nextPageToken, since an empty token marks the first page.
     */
    getAccessRuleHistory(params?: {
        page?: number;
        pageSize?: number;
        from?: number;
        to?: number;
        performedBy?: string[];
        nextPageToken?: string;
    }): Promise<unknown>;
    /** List instant access rules for a dataset. */
    listInstantAccessRules(params: {
        parentId: string;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** Get a specific instant access rule. */
    getInstantAccessRule(id: string): Promise<unknown>;
    /** List access request rules for a dataset. */
    listAccessRequestRules(params: {
        parentId: string;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** List self-service rules for a dataset. */
    listSelfServiceRules(params: {
        parentId: string;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** Get a specific self-service rule. */
    getSelfServiceRule(id: string): Promise<unknown>;
    /** Create a self-service access rule for a dataset. parentId is a query
     * parameter (spec docs/satori_api_052026.yaml:8587-8593). */
    createSelfServiceRule(parentId: string, body: Record<string, unknown>): Promise<unknown>;
    /** Update a self-service access rule. */
    updateSelfServiceRule(id: string, body: Record<string, unknown>): Promise<unknown>;
    /** Delete a self-service access rule. */
    deleteSelfServiceRule(id: string): Promise<unknown>;
    /** Get a specific access request rule (spec docs/satori_api_052026.yaml:8221-8248). */
    getAccessRequestRule(id: string): Promise<unknown>;
    /** Create an access request rule for a dataset. parentId is a query
     * parameter (spec docs/satori_api_052026.yaml:8194-8200). */
    createAccessRequestRule(parentId: string, body: Record<string, unknown>): Promise<unknown>;
    /** Update an access request rule. */
    updateAccessRequestRule(id: string, body: Record<string, unknown>): Promise<unknown>;
    /** Delete an access request rule. */
    deleteAccessRequestRule(id: string): Promise<unknown>;
    /** Update an instant access rule (change level, time limit, or policies). */
    updateInstantAccessRule(id: string, body: Record<string, unknown>): Promise<unknown>;
    /** List all security policies. The endpoint takes only accountId (required)
     * and withStats, and returns the whole list at once, with no paging or search
     * (spec docs/satori_api_052026.yaml:3924-3961). */
    listSecurityPolicies(): Promise<unknown>;
    /** Get a specific security policy. */
    getSecurityPolicy(id: string): Promise<unknown>;
    /** Security policy usage statistics. */
    getSecurityPolicyStats(): Promise<unknown>;
    /** List all masking profiles. */
    listMaskingProfiles(params?: {
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** Get a specific masking profile. */
    getMaskingProfile(id: string): Promise<unknown>;
    /** Satori's predefined masking profile templates. The endpoint takes no
     * parameters, accountId included (spec docs/satori_api_052026.yaml:3573-3595). */
    listMaskingTemplates(): Promise<unknown>;
    /** Create a security policy: POST /api/v1/security-policies?accountId=
     * (required) with a SecurityPolicyInput body. */
    createSecurityPolicy(body: SecurityPolicyInput): Promise<unknown>;
    /** Replace a security policy: PUT /api/v1/security-policies/{id} with a
     * whole SecurityPolicyInput (no query parameters in the spec). */
    updateSecurityPolicy(id: string, body: SecurityPolicyInput): Promise<unknown>;
    /**
     * Delete a security policy: DELETE /api/v1/security-policies/{id}. force is
     * the spec's optional query flag ("Once forced, the policy will be deleted
     * from all its references", 3908-3910); it is sent only when given.
     */
    deleteSecurityPolicy(id: string, options?: {
        force?: boolean;
    }): Promise<unknown>;
    /** Create a masking profile: POST /api/v1/masking?accountId= (required)
     * with a MaskProfileInput body. */
    createMaskingProfile(body: MaskProfileInput): Promise<unknown>;
    /** Replace a masking profile: PUT /api/v1/masking/{id} with a whole
     * MaskProfileInput (no query parameters in the spec). */
    updateMaskingProfile(id: string, body: MaskProfileInput): Promise<unknown>;
    /** Delete a masking profile. */
    deleteMaskingProfile(id: string): Promise<unknown>;
    /**
     * Search inventory assets: GET /api/v1/asset/{accountId}/search. Only the
     * spec's query names are sent, from this list, so a caller's other keys
     * never reach Satori (it ignores names it doesn't know, which would leave
     * results unfiltered without saying so). The tag and category filters are
     * the ones the spec documents ("Filter by classifier IDs" / "category
     * IDs"); tagsFilter and categoriesFilter carry no description or value
     * format. Arrays go out as repeated parameters (tag=A&tag=B), the OpenAPI
     * default for query arrays (style form, explode true).
     */
    searchAssets(params?: AssetSearchParams): Promise<unknown>;
    /** Get a specific asset. */
    getAsset(id: string): Promise<unknown>;
    /**
     * One level of a data store's asset tree: GET
     * /api/v1/asset/{accountId}/direct-children. dataStoreId is required (Satori
     * answers 400 without it); parentId, optional in the spec, names the asset
     * whose children are listed. calculateTotalCount asks Satori to count every
     * child before paging; without it the answer's count is not documented as
     * the total.
     */
    getAssetChildren(params: AssetChildrenParams): Promise<unknown>;
    /** Asset change history. */
    getAssetHistory(assetId: string, params?: {
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** Export classification tags as SQL. */
    exportTagsSQL(dataStoreId: string): Promise<unknown>;
    /** Satori built-in taxonomy. */
    getSatoriTaxonomy(): Promise<unknown>;
    /** Every custom taxonomy node of the account: GET /api/v1/taxonomy/custom.
     * accountId is its only parameter; there is no paging. */
    getCustomTaxonomy(): Promise<unknown>;
    /** Get a specific custom taxonomy node (category or classifier). */
    getCustomTaxonomyNode(id: string): Promise<unknown>;
    /** Create a custom category: POST /api/v1/taxonomy/custom/category
     * ?accountId (required) with a TaxonomyCategoryInput body. */
    createCustomCategory(body: TaxonomyCategoryInput): Promise<unknown>;
    /** Replace a custom category: PUT /api/v1/taxonomy/custom/category/{id}
     * with a TaxonomyCategoryInput body (no query parameters in the spec). */
    updateCustomCategory(id: string, body: TaxonomyCategoryInput): Promise<unknown>;
    /** Create a custom classifier: POST /api/v1/taxonomy/custom/classifier
     * ?accountId (required) with a TaxonomyCustomClassifierInput body. */
    createCustomClassifier(body: TaxonomyCustomClassifierInput): Promise<unknown>;
    /** Replace a custom classifier: PUT /api/v1/taxonomy/custom/classifier/{id}
     * with a TaxonomyCustomClassifierInput body (no query parameters in the spec). */
    updateCustomClassifier(id: string, body: TaxonomyCustomClassifierInput): Promise<unknown>;
    /** Delete a custom taxonomy node (category or classifier). */
    deleteCustomTaxonomyNode(id: string): Promise<unknown>;
    /** List all datasets. */
    listDatasets(params?: {
        search?: string;
        dataStoresFilter?: string[];
        dataStoreTypeFilter?: string[];
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** Get a specific dataset. */
    getDataset(id: string): Promise<unknown>;
    /**
     * A dataset's data policy ID — the parentId Satori files access requests
     * under. Data consumers' user tokens can't read /api/v1/dataset/{id}, so
     * fall back to the service account when one is configured (as for database
     * credentials). The configuration hint is added only when a user token
     * without that fallback is refused (401 or 403); any other failure, such as
     * a 404 for a wrong ID, and any other sign-in, get the read's own error.
     */
    getDatasetDataPolicyId(id: string): Promise<string | null>;
    /**
     * Update a dataset: PUT /api/v1/dataset/{id} with a complete DataSetInput
     * (every setting to keep, not only the changed ones), no query string.
     */
    updateDataset(id: string, body: DataSetInput): Promise<unknown>;
    /**
     * One user's access to a dataset (GET /api/v1/dataset/{id}/access-details):
     * the user given by userId, or without it the signed-in identity. It
     * doesn't list everyone who has access.
     */
    getDatasetAccessDetails(id: string, userId?: string): Promise<unknown>;
    /** Connection details for a dataset. Pass userId for admin lookup. */
    getDatasetConnectionDetails(id: string, userId?: string): Promise<unknown>;
    /** Cross-dataset access overview. Pass userId for admin lookup. */
    getAllDatasetAccess(params?: {
        userId?: string;
        search?: string;
        favorites?: boolean;
        recent?: boolean;
        includeDataAccessRuleType?: string[];
        hasPendingRequest?: boolean;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /**
     * Data store level access details: GET /api/v1/dataset/access-details-dbs
     * (spec 5872-5932), one page of datasets (5 unless pageSize is set) with the
     * data stores behind them. Without userId, the signed-in identity's.
     */
    getDataStoreAccessDetails(params?: {
        userId?: string;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** List all data stores. */
    listDataStores(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** Get a specific data store. */
    getDataStore(id: string): Promise<unknown>;
    /** Create a data store: POST /api/v1/datastore?accountId= with a DataStoreInput. */
    createDataStore(body: DataStoreInput): Promise<unknown>;
    /**
     * Update a data store: PUT /api/v1/datastore/{id} with a DataStoreInput
     * (input fields only, not the GET's output-only fields), no query string.
     */
    updateDataStore(id: string, body: DataStoreInput): Promise<unknown>;
    /** Delete a data store. */
    deleteDataStore(id: string): Promise<unknown>;
    /** Pending approval requests for admin. */
    getApprovableRequests(params?: {
        userId?: string;
    }): Promise<unknown>;
    /**
     * Access requests for the account (GET /api/data-access-request/by-account-id,
     * spec 985-1083). Without filters this is account-wide. identity/identityType
     * narrow it to one requester identity (query parameters identity[] and
     * identityType[]); the server's default page size is 5.
     */
    getAllAccessRequests(params?: {
        identity?: string[];
        identityType?: string[];
        datasetId?: string[];
        search?: string;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /** Get a specific access request. */
    getAccessRequest(id: string): Promise<unknown>;
    /** List all users. */
    listUsers(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** Get a specific user. */
    getUser(id: string): Promise<unknown>;
    /** Get user roles. */
    getUserRoles(id: string): Promise<unknown>;
    /** Update (replace) user roles. Pass the full list of role IDs to assign. */
    updateUserRoles(id: string, rolesIds: string[]): Promise<unknown>;
    /**
     * Update a user's names: PUT /api/users/{id}/profile (spec 4469-4503) with
     * UserProfileInput, which requires both firstName and lastName (11117-11128).
     */
    updateUserProfile(id: string, body: {
        firstName: string;
        lastName: string;
    }): Promise<unknown>;
    /** Get user database credentials. Requires the user's own bearer token — call user_login first. */
    getUserCredentials(id: string): Promise<unknown>;
    /** Credentials metadata only — username and expiry, never the password.
     * The endpoint omits the password without withPassword, and we strip it
     * defensively so it can never reach the conversation. */
    getUserCredentialsMetadata(id: string): Promise<Record<string, unknown>>;
    /** All identities for the account. */
    listIdentities(): Promise<unknown>;
    /** List directory groups. */
    listGroups(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** Get a specific group. */
    getGroup(id: string): Promise<unknown>;
    /** Create a directory group: POST /api/v1/directory/group?accountId= with a DirectoryObjectInput. */
    createGroup(body: DirectoryObjectInput): Promise<unknown>;
    /**
     * Update a directory group: PUT /api/v1/directory/group/{id} with a
     * DirectoryObjectInput (name, description and the full member list).
     */
    updateGroup(id: string, body: DirectoryObjectInput): Promise<unknown>;
    /**
     * Delete a directory group: DELETE /api/v1/directory/group/{id} (spec
     * 6481-6509). force (default false in the spec) is sent only when given.
     */
    deleteGroup(id: string, force?: boolean): Promise<unknown>;
    /** IdP groups. */
    listIdpGroups(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** List identity providers: GET /api/identity-providers (spec 3132-3189), 5 per page unless pageSize is set. */
    listIdentityProviders(params?: {
        dataStoreId?: string;
        search?: string;
        page?: number;
        pageSize?: number;
    }): Promise<unknown>;
    /**
     * Get an identity provider by ID: GET /api/identity-providers/{id} (spec
     * 2928-2957). The spec's IdentityProviderOutput has no SAML settings or
     * certificates.
     */
    getIdentityProvider(id: string): Promise<unknown>;
    /** Delete an identity provider. */
    deleteIdentityProvider(id: string): Promise<unknown>;
    /** Create an Azure AD SAML identity provider. */
    createAzureSamlIdp(body: {
        provider: string;
        providerPublicCert?: string;
        providerIdentifier?: string;
        providerLoginUrl?: string;
        consumerEntityId?: string;
        consumerServiceUrl?: string;
    }): Promise<unknown>;
    /**
     * Update an Azure AD SAML identity provider: PUT
     * /api/identity-providers/{providerId}/saml/azure (spec 3190-3224) with a
     * whole AzureSamlIdentityProviderInput (9699-9721); only provider is
     * required.
     */
    updateAzureSamlIdp(providerId: string, body: {
        provider: string;
        providerPublicCert?: string;
        providerIdentifier?: string;
        providerLoginUrl?: string;
        consumerEntityId?: string;
        consumerServiceUrl?: string;
    }): Promise<unknown>;
    /** Generate a new Satori certificate for an Azure SAML IdP. */
    generateAzureSamlCertificate(providerId: string): Promise<unknown>;
    /** Activate a specific certificate on an Azure SAML IdP. */
    activateAzureSamlCertificate(providerId: string, satoriPublicCert: string): Promise<unknown>;
    /** Delete a certificate from an Azure SAML IdP. */
    deleteAzureSamlCertificate(providerId: string, satoriPublicCert: string): Promise<unknown>;
    /** Extend the expiry of the Satori certificate on an Azure SAML IdP. */
    extendAzureSamlCertificate(providerId: string): Promise<unknown>;
    /**
     * List DACs: GET /api/v1/data-access-controllers (spec
     * docs/satori_api_052026.yaml:5170-5257). Only the fields named here are
     * sent. allowForCreation defaults to true in the API ("include only DACs
     * that are available for data store creation"), so false is sent unless the
     * caller asks for true, and the list isn't silently narrowed.
     */
    listDACs(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
        type?: "PUBLIC" | "PRIVATE" | "PRIVATE_MANAGED";
        allowForCreation?: boolean;
    }): Promise<unknown>;
    /** Get a specific DAC. */
    getDAC(id: string): Promise<unknown>;
    /** List all private DACs (5258-5326). Only the fields named here are sent. */
    listPrivateDACs(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** List available package versions for a specific DAC. */
    listDACAvailablePackages(id: string, recommended?: boolean): Promise<unknown>;
    /** Trigger a log upload for a DAC. */
    triggerDACLogUpload(id: string): Promise<unknown>;
    /**
     * Update DAC log collection (5408-5444). The body is LogCollection
     * (11417-11424), whose only field is permission. Without dacId the change
     * applies to the whole account, so an empty dacId is refused rather than
     * dropped.
     */
    updateDACLogCollection(body: {
        permission: "SATORI" | "CUSTOMER";
    }, dacId?: string): Promise<unknown>;
    /** List recommended and beta DAC package versions. */
    listDACPackageReleases(): Promise<unknown>;
    /**
     * Update a DAC's upgrade configuration (5445-5479). The body is
     * UpgradeConfigDto, a union on type (11468-11482): MANUAL has no other
     * field, AUTO requires a MaintenanceWindowDto (11425-11440) and SELECTIVE
     * takes a version. Only the fields of the given type are sent.
     */
    updateDACUpgradeConfig(id: string, body: {
        type: "MANUAL";
    } | {
        type: "AUTO";
        maintenanceWindow: {
            frequency: {
                type: "WEEKLY";
                day: "SUN" | "MON" | "TUE" | "WED" | "THU" | "FRI" | "SAT";
            } | {
                type: "MONTHLY";
                day: number;
            };
            startTime: string;
            duration: number;
        };
    } | {
        type: "SELECTIVE";
        version: string;
    }): Promise<unknown>;
    /** List service accounts (483-567). Only the fields named here are sent. */
    listServiceAccounts(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** List network access policies (3759-3818). Only the fields named here are sent. */
    listNetworkPolicies(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** Management outbound IPs. */
    getManagementIPs(): Promise<unknown>;
    /**
     * Export the audit log as CSV (GET /api/export/data-flow, 7125), which
     * replaces the deprecated /api/data-flow/{accountId}/export. accountId,
     * from and to are required; the filters are those of the audit log query.
     */
    exportDataFlow(params: DataFlowWindow & DataFlowFilters): Promise<unknown>;
    /** Export active access rules as CSV. */
    exportAccessRules(params?: ExportPage): Promise<unknown>;
    /** Export access rule change history as CSV. */
    exportAccessRuleHistory(params?: ExportPage): Promise<unknown>;
    /** Export all access requests as CSV. */
    exportAccessRequests(params?: ExportPage): Promise<unknown>;
    /** Export asset inventory as CSV. */
    exportAssetInventory(params?: ExportPage): Promise<unknown>;
    /** Submit a new data access request against an existing access rule
     * (self-service rules grant instantly; access-request rules go to approvers).
     * accountId is a required query param; parentId (the dataset's data policy ID)
     * is optional per the spec. */
    createAccessRequest(body: {
        dataAccessRuleId: string;
        message?: string;
        purpose?: string;
        dataAccessLevel?: string;
    }, parentId?: string): Promise<unknown>;
    /**
     * Cancel (delete) a pending access request — for use by the requester.
     * This is the same DELETE an approver uses to reject a request, so the
     * caller must confirm the request is their own first (user_cancel_request
     * does).
     */
    cancelAccessRequest(id: string, rejectionNote?: string): Promise<unknown>;
    /** Approve a pending access request (admin). The body is
     * ApproveAccessRequestInput {approverNote} (spec docs/satori_api_052026.yaml:9311-9315). */
    approveAccessRequest(id: string, body?: {
        approverNote?: string;
    }): Promise<unknown>;
    /** Reject a pending access request (admin). */
    rejectAccessRequest(id: string, body?: {
        note?: string;
    }): Promise<unknown>;
    /** Regenerate Satori temporary database credentials for a user. */
    regenerateCredentials(userId: string): Promise<unknown>;
    /** Create a dataset: POST /api/v1/dataset?accountId= with a DataSetInput. */
    createDataset(body: DataSetInput): Promise<unknown>;
    /** Delete a dataset. */
    deleteDataset(id: string): Promise<unknown>;
    /** Get a specific service account. */
    getServiceAccount(id: string): Promise<unknown>;
    /** Create a new service account (useful for agent identity provisioning). */
    createServiceAccount(description: string): Promise<unknown>;
    /** Delete a service account. */
    deleteServiceAccount(id: string): Promise<unknown>;
    /** Reset (rotate) a service account's API key. Returns the new key. */
    resetServiceAccountKey(id: string): Promise<unknown>;
    /** Add or remove classification tags on an asset (table, column, etc.). */
    updateAssetClassification(assetId: string, body: {
        addTags?: string[];
        removeTags?: string[];
        notes?: string;
        forceDelete?: boolean;
    }): Promise<unknown>;
    /**
     * Grant instant access to a dataset for a specific identity (JIT grant):
     * POST /api/v1/data-access-rule/instant-access?parentId=<id> with a
     * DataAccessPermissionRuleInput body (spec docs/satori_api_052026.yaml:7998-8039,
     * 13513-13540). The body type only allows rules that expire.
     */
    createInstantAccessRule(parentId: string, body: InstantAccessRuleInput): Promise<unknown>;
    /** Revoke an instant access rule by ID. */
    deleteInstantAccessRule(id: string): Promise<unknown>;
    /** List all DAC access tokens (781-836). Only the fields named here are sent. */
    listDACAccessTokens(params?: {
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** Get a specific DAC access token. */
    getDACAccessToken(id: string): Promise<unknown>;
    /**
     * Create or renew a DAC access token (POST 659-780). The body is
     * DacAccessTokenInput (9247-9266); expirationTime is a date-time string.
     */
    createDACAccessToken(dacId: string, body: {
        name: string;
        expirationTime?: string;
        permissions?: ("CLIENT_ACCESS" | "SPECIAL_URL")[];
        enable?: boolean;
    }): Promise<unknown>;
    /**
     * Update a DAC access token (PUT 659-780). The body is the whole
     * DacAccessTokenInput (9247-9266), so callers send the current values they
     * keep.
     */
    updateDACAccessToken(id: string, body: {
        name: string;
        expirationTime?: string;
        permissions?: ("CLIENT_ACCESS" | "SPECIAL_URL")[];
        enable?: boolean;
    }): Promise<unknown>;
    /** Delete a DAC access token. */
    deleteDACAccessToken(id: string): Promise<unknown>;
    /** Update the JSON path for a semi-structured asset location (e.g., JSON/Avro columns). */
    updateSemiStructuredAsset(id: string, semiPart: string): Promise<unknown>;
    /** Get predefined data access purposes configured in the data portal. */
    getPreDefinedDataAccessPurposes(): Promise<unknown>;
    /** Get account details. */
    getAccount(): Promise<unknown>;
    /** The logged-in user's own profile (the Satori CLI's endpoint) — readable
     * by data consumers, unlike the account record. */
    getMyProfile(): Promise<unknown>;
    /** Get account theme settings (colors, logo, design). */
    getAccountTheme(): Promise<unknown>;
    /** List users/groups with custom temporary credentials expiration. */
    getIdentitiesWithCustomExpiration(): Promise<unknown>;
    /**
     * Update data portal settings (331-363). The body is the whole
     * AccountDataPortalSettingsDto (8777-8789), so callers send the current
     * values they keep. ExpirationTimeDto.timeframe is one of the spec's
     * ChronoUnit names (Seconds, Minutes, Hours, Days, ...). Only the fields
     * named here are sent.
     */
    updateDataPortalSettings(body: {
        defaultTemporaryCredentialsExpirationTime?: {
            value: number;
            timeframe: string;
            description?: string;
        };
        preDefinedDataAccessPurposes?: {
            purpose: string;
            requiredReason?: boolean;
        }[];
        defaultPurpose?: string;
        enablePersonalAccessToken?: boolean;
    }): Promise<unknown>;
    /**
     * Update account notification settings (364-398): the body is an array of
     * NotificationSettingDto (9060-9077).
     */
    updateAccountNotifications(notifications: {
        notificationKeys: string[];
        recipients: string[];
        channel: "EMAIL" | "SLACK";
        active: boolean;
    }[]): Promise<unknown>;
    /**
     * Update account general settings (399-430). The body is the whole
     * AccountSettingsInput (9078-9091), so callers send the current values they
     * keep. Only the fields named here are sent.
     */
    updateAccountSettings(body: {
        name: string;
        ssoEnabled?: boolean;
        ssoMetadataXml?: string;
        ssoValidLoginHours?: number;
    }): Promise<unknown>;
    /** Get a specific network policy by ID. */
    getNetworkPolicy(id: string): Promise<unknown>;
    /**
     * Create a network access policy for the account (3724-3758). The body is
     * NetworkPolicyInput; only its fields are sent.
     */
    createNetworkPolicy(body: NetworkPolicyInput): Promise<unknown>;
    /**
     * Update a network access policy (3636-3723). The body is the whole
     * NetworkPolicyInput, so callers send the current values they keep; only
     * its fields are sent.
     */
    updateNetworkPolicy(id: string, body: NetworkPolicyInput): Promise<unknown>;
    /** Delete a network access policy. */
    deleteNetworkPolicy(id: string): Promise<unknown>;
    /** Assign a member (datastore or management) to a network access policy. */
    assignNetworkPolicyMember(id: string, type: "management" | "datastore", memberId: string): Promise<unknown>;
    /** Get roles assigned to a service account. */
    getServiceAccountRoles(id: string): Promise<unknown>;
    /** Assign a role to a service account. */
    setServiceAccountRole(id: string, roleId: string): Promise<unknown>;
    /**
     * Set a user's access settings: PUT /api/users/{id}/access-settings (spec
     * 4399-4431) with AccessSettingsDto, whose only field is
     * temporaryCredentialsExpirationTime (ExpirationTimeDto, 8882-8908).
     */
    updateUserAccessSettings(id: string, body: {
        temporaryCredentialsExpirationTime: {
            value: number;
            timeframe: string;
        };
    }): Promise<unknown>;
    /** Update custom attributes for a user (key-value pairs). */
    updateUserCustomAttributes(id: string, attributes: Record<string, unknown>): Promise<unknown>;
    /** Reset MFA for a user. */
    resetUserMFA(id: string): Promise<unknown>;
    /** Send activation email to a user. */
    sendActivationMail(id: string): Promise<unknown>;
    /** Toggle password login on/off for a user. */
    togglePasswordLogin(id: string): Promise<unknown>;
    /** Reset all classification tags on an asset to defaults. */
    resetAssetClassification(assetId: string): Promise<unknown>;
    /** Generate a custom ingress port for a data store. */
    generateDataStoreIngressPort(id: string): Promise<unknown>;
    /** Update the identity provider for a data store. */
    updateDataStoreIdentityProvider(id: string, identityProviderId: string): Promise<unknown>;
    /** Get a specific IdP group by ID. */
    getIdpGroup(id: string): Promise<unknown>;
    /**
     * One dataset's access requests: GET /api/data-access-request (spec
     * 928-984). parentId is required and must be the dataset's data policy ID
     * (getDatasetDataPolicyId), not the dataset ID. 5 per page unless pageSize
     * is set.
     */
    listDatasetAccessRequests(params: {
        parentId: string;
        page?: number;
        pageSize?: number;
        search?: string;
    }): Promise<unknown>;
    /** Remove a custom classifier from all locations it's associated with (without deleting it). */
    removeCustomClassifierFromLocations(id: string): Promise<unknown>;
    /** Remove a Satori built-in classifier from all locations it's associated with. */
    removeSatoriClassifierFromLocations(id: string): Promise<unknown>;
}
/** The assetType enum of the inventory endpoints (search, direct-children)
 * and of NodeLocationDto.type. */
export declare const ASSET_TYPES: readonly ["TABLE", "COLUMN", "SEMANTIC_MODEL", "REPORT", "DASHBOARD", "DATABASE", "SCHEMA", "JSON_PATH", "WAREHOUSE", "ENDPOINT", "TYPE", "FIELD", "EXTERNAL_LOCATION", "CATALOG", "BUCKET", "OBJECT", "COLLECTION", "VIEW", "ACCOUNT_ROLE", "SHARED_DB"];
export type AssetType = (typeof ASSET_TYPES)[number];
/** Query of GET /api/v1/asset/{accountId}/search, by the spec's names. */
export interface AssetSearchParams {
    search?: string;
    dataStoreId?: string[];
    datasetId?: string[];
    /** Classifier IDs, e.g. EMAIL, or a custom classifier's UUID. */
    tag?: string[];
    /** Category IDs, e.g. pii, or a custom category's UUID. */
    category?: string[];
    assetType?: AssetType[];
    page?: number;
    pageSize?: number;
    /** The nextPageToken of a previous AssetSearchQueryOutput. */
    nextPageToken?: string;
}
/** Query of GET /api/v1/asset/{accountId}/direct-children, by the spec's names. */
export interface AssetChildrenParams {
    dataStoreId: string;
    parentId?: string;
    page?: number;
    pageSize?: number;
    /** "If true, the total number of assets (before pagination) will be calculated, default is false." */
    calculateTotalCount?: boolean;
}
/** TaxonomyCategoryInput. */
export interface TaxonomyCategoryInput {
    name: string;
    description?: string;
    parentNode?: string;
    color?: string;
}
export declare const CLASSIFIER_TYPES: readonly ["SATORI_BASED", "CUSTOM", "NON_AUTOMATIC"];
export declare const CLASSIFIER_FIELD_TYPES: readonly ["ANY", "TEXT", "NUMERIC", "DATE"];
/** ClassifierConfig. */
export interface ClassifierConfig {
    type?: (typeof CLASSIFIER_TYPES)[number];
    fieldNamePattern?: string;
    satoriBaseClassifierId?: string;
    fieldType?: (typeof CLASSIFIER_FIELD_TYPES)[number];
    values?: {
        values?: string[];
        caseInsensitive?: boolean;
        regex?: boolean;
    };
    additionalSatoriCategoriesToTag?: string[];
}
/** ClassifierScopeInput; includeLocations are DataStoreLocationInput
 * (locationPath as NodeLocationDto parts; the deprecated location is not used). */
export interface ClassifierScopeInput {
    datasetIds?: string[];
    includeLocations?: Array<{
        dataStoreId?: string;
        locationPath?: Array<{
            name?: string;
            type?: AssetType;
        }>;
    }>;
}
/** TaxonomyCustomClassifierInput. */
export interface TaxonomyCustomClassifierInput {
    name: string;
    description?: string;
    parentNode?: string;
    scope?: ClassifierScopeInput;
    config?: ClassifierConfig;
}
/** The actionTypesFilter enum of the data-flow endpoints (e.g. 2540, 1697). */
export declare const DATA_FLOW_ACTION_TYPES: readonly ["ACTION_NONE", "ACTION_ALERT", "ACTION_BLOCK", "ACTION_MASK", "ACTION_REQUEST_BLOCK", "ACTION_ROW_FILTER", "ACTION_ORCH_MASK_POLICY_EXECUTED", "ACTION_ORCH_ROW_FILTER_POLICY_EXECUTED"];
export type DataFlowActionType = (typeof DATA_FLOW_ACTION_TYPES)[number];
/** The governedQueries enum of the data-flow endpoints. */
export declare const GOVERNED_QUERY_TYPES: readonly ["GOVERNED", "UNGOVERNED"];
export type GovernedQueryType = (typeof GOVERNED_QUERY_TYPES)[number];
/** from and to of the data-flow endpoints: required int64, epoch milliseconds. */
export interface DataFlowWindow {
    from: number;
    to: number;
}
/** The data-flow filters this server sends, by the spec's names. */
export interface DataFlowFilters {
    dataStoreIdsFilter?: string[];
    userNamesFilter?: string[];
    toolsFilter?: string[];
    actionTypesFilter?: DataFlowActionType[];
    tagsFilter?: string[];
    countriesFilter?: string[];
    ipsFilter?: string[];
    governedQueries?: GovernedQueryType[];
    datasetsFilter?: string[];
    securityPoliciesFilter?: string[];
    hasIncidentsFilter?: boolean;
}
/** page and pageSize of the CSV exports (int32, defaulting to 0 and 5). */
export interface ExportPage {
    page?: number;
    pageSize?: number;
}
/** MaskConfig.type and MaskConfigProperties.type (10291-10370). */
export declare const MASK_TYPES: readonly ["TRUNCATE", "TRUNCATE_END", "REPLACE_CHAR", "REPLACE_STRING", "HASH", "EMAIL_PREFIX", "EMAIL_SUFFIX", "EMAIL_FULL", "EMAIL_HASH", "CREDIT_CARD_PREFIX", "CREDIT_CARD_FULL", "CREDIT_CARD_HASH", "IP_SUFFIX", "IP_FULL", "IP_HASH", "DATE_YEAR_ONLY", "DATE_1970_AGAIN", "NO_ACTION", "REDACT", "NUMBER_ZERO", "NUMBER_ROUND", "TRANSFORM", "SQL_FUNCTION"];
export type MaskType = (typeof MASK_TYPES)[number];
/** MaskConfigProperties (10333-10370): the settings of one mask. */
export interface MaskConfigProperties {
    type?: MaskType;
    replacement?: string;
    truncate?: number;
    functionId?: string;
    sqlFunction?: string;
}
/** MaskConfig (10291-10332): a mask, the tag it applies to and what to continue with. */
export interface MaskConfig extends MaskConfigProperties {
    tag?: string;
    continueWith?: MaskConfigProperties;
}
/** Body of a masking profile create or update: MaskProfileInput (10399-10412). */
export interface MaskProfileInput {
    name: string;
    description?: string;
    maskConfigs: MaskConfig[];
}
/** DataAccessIdentity.identityType (10533-10553). */
export declare const DATA_ACCESS_IDENTITY_TYPES: readonly ["USER", "DB_USER", "GROUP", "IDP_GROUP", "DATABRICKS_GROUP", "DATABRICKS_SERVICE_PRINCIPAL", "SNOWFLAKE_ROLE", "SNOWFLAKE_ACCOUNT_NAME", "SNOWFLAKE_DATABASE_ROLE", "CEL", "EVERYONE"];
/** DataFilterCriteria.condition (10554-10563). */
export declare const DATA_FILTER_CONDITIONS: readonly ["IS", "IS_NOT"];
/** DataFilterValues.type (10580-10595). */
export declare const DATA_FILTER_VALUE_TYPES: readonly ["STRING", "NUMERIC", "CEL", "SQL", "ANY_VALUE", "ALL_OTHER_VALUES"];
/** DataFilterDefaultValues.type (10564-10579). */
export declare const DATA_FILTER_DEFAULT_TYPES: readonly ["STRING", "NUMERIC", "CEL", "SQL", "NO_VALUE", "ALL_OTHER_VALUES"];
/** MaskingActionInput.type (10635-10645); ApplyMaskingProfileInput is its only subtype (10506). */
export declare const MASKING_ACTION_TYPES: readonly ["APPLY_MASKING_PROFILE"];
/**
 * SecurityProfilesInput (10846-10852). The profiles are checked field by field
 * where the tools take them (src/tools/admin-policies.ts); here they are the
 * MaskingSecurityProfileInput and RowLevelSecurityProfileInput objects as sent.
 * SecurityPolicyOutput.profiles has this same input shape (10811-10845).
 */
export interface SecurityProfilesInput {
    masking?: Record<string, unknown>;
    rowLevelSecurity?: Record<string, unknown>;
}
/** Body of a security policy create or update: SecurityPolicyInput (10853-10862). */
export interface SecurityPolicyInput {
    name: string;
    profiles?: SecurityProfilesInput;
}
export {};
