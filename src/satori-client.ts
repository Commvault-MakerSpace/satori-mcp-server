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

import { randomBytes, createHash, timingSafeEqual } from "crypto";
import { request as httpsRequest } from "https";
import type { ClientRequest, IncomingMessage, RequestOptions } from "http";
import { URL } from "url";
import { AsyncLocalStorage } from "node:async_hooks";
import { VERSION } from "./version.js";

// ── Request paths ───────────────────────────────────────────────────

declare const apiPathBrand: unique symbol;
/** A request path built with the api`` template. Every interpolated value is
 * exactly one URL-encoded path segment, so an identifier can't add segments,
 * walk up the tree or start a query string. */
export type ApiPath = string & { readonly [apiPathBrand]: true };

const MAX_PATH_SEGMENT_LENGTH = 256;

/** Encode one path segment, rejecting values that would change the request's
 * shape: empty, "." or "..", control characters (C0, DEL and C1), or anything
 * too long. Other characters, line separators among them, are encoded inside
 * the one segment. */
export function pathSegment(value: unknown): string {
  if (typeof value !== "string" && typeof value !== "number") {
    throw new Error("Invalid identifier: expected a string.");
  }
  const s = String(value);
  if (s.length === 0 || s.length > MAX_PATH_SEGMENT_LENGTH) {
    throw new Error(`Invalid identifier: must be 1-${MAX_PATH_SEGMENT_LENGTH} characters.`);
  }
  if (s === "." || s === "..") throw new Error('Invalid identifier: "." and ".." are not allowed.');
  if (/[\u0000-\u001f\u007f-\u009f]/.test(s)) throw new Error("Invalid identifier: control characters are not allowed.");
  return encodeURIComponent(s);
}

/** Tagged template for Satori API paths: api`/api/v1/dataset/${id}`. */
export function api(strings: TemplateStringsArray, ...values: unknown[]): ApiPath {
  let out = strings[0];
  values.forEach((v, i) => {
    out += pathSegment(v) + strings[i + 1];
  });
  return out as ApiPath;
}

/**
 * Refuse an ID that is the name of a fixed route next to the {id} route it
 * goes in. GET /api/v1/security-policies/statistics has the shape of
 * /api/v1/security-policies/{id}, and GET /api/v1/masking/templates that of
 * /api/v1/masking/{id}, so such an "ID" would reach the other endpoint
 * instead of a policy or profile. Compared ignoring case, in case Satori
 * matches paths that way.
 */
function notRouteName(id: string, route: string, what: string, listTool: string): string {
  if (typeof id === "string" && id.toLowerCase() === route) {
    throw new Error(
      `Invalid ${what} ID "${id}": "${route}" is the name of another Satori endpoint, not an ID. ` +
        `Use an id from ${listTool}.`
    );
  }
  return id;
}
const securityPolicyId = (id: string) =>
  notRouteName(id, "statistics", "security policy", "admin_list_security_policies");
const maskingProfileId = (id: string) =>
  notRouteName(id, "templates", "masking profile", "admin_list_masking_profiles");

/**
 * Validate SATORI_BASE_URL: https (http only for localhost, 127.0.0.1 and
 * [::1]), no credentials, query or fragment. Returns it without a trailing
 * slash.
 */
export function normalizeBaseUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("SATORI_BASE_URL is not a valid URL.");
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) {
    throw new Error("SATORI_BASE_URL must use https:// (http:// is allowed only for localhost, 127.0.0.1 and [::1]).");
  }
  if (u.username || u.password) throw new Error("SATORI_BASE_URL must not contain credentials.");
  if (u.search || u.hash) throw new Error("SATORI_BASE_URL must not contain a query string or fragment.");
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

// ── Per-call context (cancellation) ─────────────────────────────────

/** Carries the MCP request's AbortSignal to every Satori API call made while
 * handling it, so a cancelled tool call stops its HTTP requests. Set by the
 * tool-policy wrapper (src/tool-policy.ts). */
export const requestContext = new AsyncLocalStorage<{ signal?: AbortSignal }>();

/** How long one Satori API call may take before it's abandoned. */
export const API_TIMEOUT_MS = 60_000;

/** The signal for one outbound call: the API timeout, combined with the
 * current MCP request's cancellation signal when there is one. */
export function callSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(API_TIMEOUT_MS);
  const outer = requestContext.getStore()?.signal;
  return outer ? AbortSignal.any([timeout, outer]) : timeout;
}

/**
 * A request that failed on the network after it may have been sent: fetch
 * rejected (the connection dropped, was refused or reset), or the body of an
 * answer that had arrived couldn't be read.
 */
class NetworkError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause), { cause });
    this.name = "NetworkError";
  }
}

/** Mark a failure of fetch or of reading its answer, unless it is a timeout or a cancellation. */
function networkError(err: unknown): unknown {
  const name = (err as { name?: string })?.name;
  return name === "TimeoutError" || name === "AbortError" ? err : new NetworkError(err);
}

/**
 * Turn an aborted or dropped request into a clear error that says, for a
 * request that may have changed something, that it may have; anything else
 * (a refusal before sending, an HTTP error status) is rethrown as it is.
 */
function abortError(err: unknown, what: string, mayHaveApplied: boolean): Error {
  const name = (err as { name?: string })?.name;
  const tail = mayHaveApplied ? " The change may already have been applied; check before retrying." : "";
  if (name === "TimeoutError") return new Error(`${what} timed out after ${API_TIMEOUT_MS / 1000} seconds.${tail}`);
  if (name === "AbortError") return new Error(`${what} was cancelled.${tail}`);
  if (err instanceof NetworkError) return new Error(`${what} failed (${err.message}).${tail}`, { cause: err.cause });
  return err instanceof Error ? err : new Error(String(err));
}

/**
 * A short, safe summary of an API error body: the JSON message/error field
 * (capped), or a short plain-text body. HTML pages and long bodies are dropped.
 * Kept on one line: control characters (C0, DEL and C1, NEL among them) and
 * the Unicode line and paragraph separators become a space, as in the values
 * the tools quote (quoteServerValue in src/tools/shared.ts).
 */
export function summarizeErrorBody(body: string): string {
  // Cut by code point, as quoteServerValue does, so a character is never split.
  const clean = (s: string) =>
    Array.from(s.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").trim())
      .slice(0, 300)
      .join("");
  const text = body.trim();
  if (!text) return "";
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if (parsed && typeof parsed === "object") {
      for (const key of ["message", "error_description", "error", "detail", "title"]) {
        const v = parsed[key];
        if (typeof v === "string" && v.trim()) return clean(v);
      }
    }
    return "";
  } catch {
    if (text.length <= 300 && !/[<>]/.test(text)) return clean(text);
    return "";
  }
}

/** Remove surrounding ASCII whitespace only. String.prototype.trim also strips
 * Unicode spaces (U+00A0, U+FEFF, ...), which would let a padded value match. */
export function trimAscii(s: string): string {
  return s.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, "");
}

/**
 * Compare-ready form of an email address: surrounding ASCII whitespace
 * removed and only ASCII A-Z lowercased. String.prototype.toLowerCase applies
 * full Unicode case mapping, which folds some other characters into ASCII
 * letters (the Kelvin sign U+212A becomes "k"), so two different addresses
 * could compare equal. Non-ASCII characters are kept and must match exactly.
 */
export function normalizeEmail(s: string): string {
  return trimAscii(s).replace(/[A-Z]/g, (c) => c.toLowerCase());
}


// ── OAuth / PKCE (mirrors the Satori CLI) ───────────────────────────

/** The only host OAuth sign-in runs against. A token it issues is sent only
 * to this origin, so OAuth is refused when SATORI_BASE_URL points elsewhere. */
export const OAUTH_ORIGIN = "https://app.satoricyber.com";
const OAUTH_CLIENT_ID = "satori-cli-83740771-1";
const OAUTH_AUTH_URL = `${OAUTH_ORIGIN}/oauth/authorize`;
const OAUTH_REDIRECT_URI = `${OAUTH_ORIGIN}/oauth/authorize/finish`;
const OAUTH_TOKEN_URL = `${OAUTH_ORIGIN}/api/oauth/token`;
/** How long a sign-in attempt from startOAuthFlow() can be completed. */
export const OAUTH_FLOW_TTL_MS = 10 * 60_000;
/** Longest value parseOAuthCode() accepts. */
export const MAX_OAUTH_PASTE_LENGTH = 4096;
const MAX_OAUTH_RESPONSE_CHARS = 64 * 1024;
const MAX_OAUTH_EXPIRES_IN_S = 10 * 365 * 24 * 3600;
/** The characters a Bearer token may contain (RFC 6750 section 2.1, b64token). */
const BEARER_TOKEN_RE = /^[A-Za-z0-9\-._~+/]+=*$/;

const PASTE_FULL_VALUE = "Paste the full value shown on the Satori page (it includes the sign-in state).";
const START_AGAIN = "Call user_login with no arguments to start a new sign-in.";

/**
 * Read what the user pastes after the browser sign-in. The Satori finish page
 * shows "code=…&state=…" base64-encoded (the CLI decodes it); that form and
 * its decoded query string are accepted. A bare code, or one without its
 * state, is rejected: the state ties the code to this sign-in attempt.
 */
export function parseOAuthCode(input: string): { code: string; state: string } {
  if (input.length > MAX_OAUTH_PASTE_LENGTH) {
    throw new Error(`The pasted value is longer than ${MAX_OAUTH_PASTE_LENGTH} characters. ${PASTE_FULL_VALUE}`);
  }
  const trimmed = input.trim();
  const candidates: string[] = [];
  if (/^[A-Za-z0-9+/=_-]+$/.test(trimmed)) {
    candidates.push(Buffer.from(trimmed, "base64").toString("utf8"));
  }
  candidates.push(trimmed);
  for (const candidate of candidates) {
    if (!/(^|[?&])code=/.test(candidate)) continue;
    const params = new URLSearchParams(candidate);
    const code = params.get("code");
    if (!code) continue;
    const state = params.get("state");
    if (!state) throw new Error(`The pasted value has no sign-in state. ${PASTE_FULL_VALUE}`);
    return { code, state };
  }
  throw new Error(PASTE_FULL_VALUE);
}

/** Constant-time comparison of the pasted state with the expected one. */
function sameOAuthState(pasted: string, expected: string): boolean {
  const a = Buffer.from(pasted, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * The standard OAuth error fields of a token-endpoint error body (error and
 * error_description, RFC 6749 section 5.2), summarized like any API error.
 * Everything else in the body, and any body that isn't JSON, is dropped.
 */
function summarizeOAuthErrorBody(body: string): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return "";
  }
  if (!parsed || typeof parsed !== "object") return "";
  const { error, error_description } = parsed as Record<string, unknown>;
  const standard: Record<string, string> = {};
  if (typeof error_description === "string") standard.error_description = error_description;
  if (typeof error === "string") standard.error = error;
  return summarizeErrorBody(JSON.stringify(standard));
}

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
export function createTokenTransport(
  send: RequestFunction = httpsRequest,
  idleTimeoutMs: number = API_TIMEOUT_MS
): OAuthTokenTransport {
  return (url, signal) =>
    new Promise((resolve, reject) => {
      let settled = false;
      const finish = (fn: () => void) => {
        if (!settled) {
          settled = true;
          fn();
        }
      };
      const req = send(
        {
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port || undefined,
          path: url.pathname + url.search,
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": "0",
            "User-Agent": `satori-mcp-server/${VERSION}`,
          },
          signal,
          timeout: idleTimeoutMs,
        },
        (res) => {
          res.setEncoding("utf8");
          let body = "";
          res.on("data", (chunk: string) => {
            body += chunk;
            if (body.length > MAX_OAUTH_RESPONSE_CHARS) {
              res.destroy(new Error("The token response was too large."));
            }
          });
          res.on("end", () => finish(() => resolve({ status: res.statusCode ?? 0, body })));
          res.on("error", (err) => finish(() => reject(err)));
          res.on("close", () => finish(() => reject(new Error("The token response ended early."))));
        }
      );
      req.on("timeout", () => {
        const err = new Error("The token request timed out.");
        err.name = "TimeoutError";
        req.destroy(err);
      });
      req.on("error", (err) => finish(() => reject(err)));
      req.end();
    });
}

export interface SatoriConfig {
  baseUrl: string;
  accountId: string;
  // Service-account auth (either this or userToken is required at startup)
  serviceAccountId?: string;
  serviceAccountKey?: string;
  // User-token auth (a Personal Access Token from the Satori data portal)
  userToken?: string;
}

/** Collaborators that tests replace. */
export interface SatoriClientDeps {
  /** Sends the OAuth token request (default: node:https). */
  oauthTransport?: OAuthTokenTransport;
}

interface TokenState {
  token: string;
  expiresAt: number; // epoch ms; Infinity for static user tokens
}

export type AuthMode = "service-account" | "user-token" | "unauthenticated";

/**
 * Body of an instant-access (JIT) grant, DataAccessPermissionRuleInput in the
 * spec (docs/satori_api_052026.yaml:13513-13540). timeLimit.shouldExpire is
 * the literal true so a grant without an expiry can't be built.
 */
export interface InstantAccessRuleInput {
  accessLevel: "READ_ONLY" | "READ_WRITE" | "OWNER";
  identity: { identityType: string; identity: string };
  timeLimit: { shouldExpire: true; expiration: string };
  unusedTimeLimit: { shouldRevoke: boolean; unusedDaysUntilRevocation?: number };
  securityPolicyIds?: string[];
  approverNote?: string;
}

// ── Spec enums and write bodies (docs/satori_api_052026.yaml) ────────

/** DataStoreInput.type (12748-12778), also DbRoleMemberInput.dsType (13091-13122). */
export const DATA_STORE_TYPES = [
  "SNOWFLAKE",
  "REDSHIFT",
  "BIGQUERY",
  "POSTGRESQL",
  "ATHENA",
  "MSSQL",
  "SYNAPSE",
  "MYSQL",
  "OCEANBASE",
  "API_SERVER",
  "MARIA_DB",
  "COCKROACH_DB",
  "OPENSEARCH",
  "ELASTICSEARCH",
  "GREENPLUM",
  "S3",
  "MONGO",
  "DATABRICKS",
  "FABRIC",
  "AZURE_OPEN_AI",
  "OPEN_AI",
  "BEDROCK",
  "ORACLE",
  "DB2",
  "DYNAMO_DB",
  "DOCUMENT_DB",
  "REDIS",
  "MEMCACHED",
] as const;
export type DataStoreType = (typeof DATA_STORE_TYPES)[number];

/** IdpGroupMemberInput.provider (13158-13170). */
export const IDP_GROUP_PROVIDERS = ["OKTA", "AZURE", "ONELOGIN", "SCIM"] as const;

/** ApproverIdentity.type (11619-11630). MANAGER has no id (11805-11808). */
export const APPROVER_TYPES = ["USER", "GROUP", "DIRECTORY", "MANAGER"] as const;

/** NodeLocationDto.type (10688-10717): what one part of a location path is. */
export const NODE_LOCATION_TYPES = [
  "TABLE",
  "COLUMN",
  "SEMANTIC_MODEL",
  "REPORT",
  "DASHBOARD",
  "DATABASE",
  "SCHEMA",
  "JSON_PATH",
  "WAREHOUSE",
  "ENDPOINT",
  "TYPE",
  "FIELD",
  "EXTERNAL_LOCATION",
  "CATALOG",
  "BUCKET",
  "OBJECT",
  "COLLECTION",
  "VIEW",
  "ACCOUNT_ROLE",
  "SHARED_DB",
] as const;

/** AbstractLocationDto.type (10025-10046), the deprecated form of a location. */
export const LEGACY_LOCATION_TYPES = [
  "RELATIONAL_LOCATION",
  "MYSQL_LOCATION",
  "ATHENA_LOCATION",
  "MONGO_LOCATION",
  "S3_LOCATION",
  "DATABRICKS_LOCATION",
  "DATABRICKS_EXTERNAL_LOCATION",
  "GRAPHQL_LOCATION",
  "SNOWFLAKE_WAREHOUSE_LOCATION",
  "ASSET_LOCATION",
] as const;

/**
 * One member of a directory group: GroupMemberInput in the spec
 * (13085-13178), a union on type with one subtype each
 * (Username/IdpGroup/DbRole/DirectoryGroupMemberInput).
 */
export type GroupMemberInput =
  | { type: "USERNAME"; name: string; email?: string }
  | { type: "IDP_GROUP"; name: string; provider?: (typeof IDP_GROUP_PROVIDERS)[number] }
  | { type: "DB_ROLE"; name: string; dsType?: DataStoreType }
  | { type: "DIRECTORY_GROUP"; name: string };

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
  location?: { type: (typeof LEGACY_LOCATION_TYPES)[number]; [field: string]: unknown };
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
  customPolicy?: { priority?: number; tagsYaml?: string; rulesYaml?: string };
  /** DataPolicySecurityPoliciesInput (11827-11833). */
  defaultSecurityPolicies?: { defaultSecurityPolicyIds?: string[] };
  externalUrl?: string;
}

/** NetworkPolicyRule (10474-10482), with IPRange items (10425). */
export interface NetworkPolicyRule {
  ipRanges?: { ipRange?: string }[];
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
  satoriAuthSettings?: { enabled?: boolean; enablePersonalAccessToken?: boolean; credentials?: Record<string, unknown> };
  /** AuthorizationAnalyticsSettingsInput (12620); credentials is a DataStoreCredentialsInput, secret included. */
  authorizationAnalyticsSettings?: { enabled?: boolean; autoScanEnabled?: boolean; credentials?: Record<string, unknown> };
}

export class SatoriClient {
  private config: SatoriConfig;
  private tokenState: TokenState | null = null;
  private authMode: AuthMode;
  // Preserved service-account credentials for admin calls that require SA auth in user-token mode.
  private serviceAccountFallback: { id: string; key: string } | null = null;
  private serviceAccountFallbackToken: TokenState | null = null;
  // In-flight PKCE state between startOAuthFlow() and completeOAuthFlow();
  // completeOAuthFlow() takes it, so each sign-in attempt can be tried once
  private pkceState: { verifier: string; state: string; createdAt: number } | null = null;
  private readonly oauthTransport: OAuthTokenTransport;
  // Cached identity of the logged-in user (user-token mode only)
  private currentUserId: string | null = null;
  private currentUserEmail: string | null = null;
  // Bumped on every sign-in. Work that awaits the network checks it before
  // writing auth or identity state, so a result that belongs to the previous
  // sign-in is never stored for the new one.
  private authGeneration = 0;
  // Access requests submitted this session (dataset ID → epoch ms) — the proxy
  // lags a few seconds behind a new grant (see retryWhileGrantPropagates)
  private accessRequestedAt = new Map<string, number>();

  constructor(config: SatoriConfig, deps: SatoriClientDeps = {}) {
    this.config = { ...config, baseUrl: normalizeBaseUrl(config.baseUrl) };
    this.oauthTransport = deps.oauthTransport ?? createTokenTransport();
    if (config.userToken) {
      this.authMode = "user-token";
      // Static token — treat as non-expiring until explicitly replaced
      this.tokenState = { token: config.userToken, expiresAt: Infinity };
      // Dual auth mode: service-account credentials alongside the token are
      // the fallback for reading a dataset's data policy ID
      // (getDatasetDataPolicyId), as after an OAuth sign-in.
      if (config.serviceAccountId && config.serviceAccountKey) {
        this.serviceAccountFallback = { id: config.serviceAccountId, key: config.serviceAccountKey };
      }
    } else if (config.serviceAccountId && config.serviceAccountKey) {
      this.authMode = "service-account";
      this.serviceAccountFallback = {
        id: config.serviceAccountId,
        key: config.serviceAccountKey,
      };
    } else {
      this.authMode = "unauthenticated";
    }
  }

  // ── Auth ──────────────────────────────────────────────────────────

  /** Switch to user-token mode at runtime (used by the OAuth sign-in).
   * Service-account credentials from the environment are kept as the
   * fallback for reading a dataset's data policy ID (getDatasetDataPolicyId). */
  setUserToken(token: string, expiresIn?: number): void {
    this.authGeneration++;
    this.authMode = "user-token";
    this.currentUserId = null;
    this.currentUserEmail = null;
    this.accessRequestedAt.clear();
    this.tokenState = { token, expiresAt: expiresIn ? Date.now() + expiresIn * 1000 : Infinity };
    this.config.userToken = token;
    if (this.config.serviceAccountId && this.config.serviceAccountKey) {
      this.serviceAccountFallback = {
        id: this.config.serviceAccountId,
        key: this.config.serviceAccountKey,
      };
    }
    this.config.serviceAccountId = undefined;
    this.config.serviceAccountKey = undefined;
  }

  /** Record a submitted access request so queries right after it ride out proxy lag. */
  noteAccessRequested(datasetId: string): void {
    this.accessRequestedAt.set(datasetId, Date.now());
  }

  /** Milliseconds since this session requested access to the dataset, or null if it hasn't. */
  msSinceAccessRequested(datasetId: string): number | null {
    const at = this.accessRequestedAt.get(datasetId);
    return at === undefined ? null : Date.now() - at;
  }

  /** Current auth state — surfaced by the user_auth_status tool. hasToken
   * is true only while the token is unexpired; expired says it has lapsed. */
  getAuthStatus(): { mode: AuthMode; hasToken: boolean; expired: boolean; tokenExpiresAt: string | null } {
    const expired = this.tokenState !== null && Date.now() >= this.tokenState.expiresAt;
    return {
      mode: this.authMode,
      hasToken: this.tokenState !== null && !expired,
      expired,
      tokenExpiresAt:
        this.tokenState && this.tokenState.expiresAt !== Infinity
          ? new Date(this.tokenState.expiresAt).toISOString()
          : this.tokenState
          ? "does not expire (static token)"
          : null,
    };
  }

  // ── Current-user identity (user-token mode) ───────────────────────

  private static readonly UUID_RE =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  private static readonly UUID_ANYWHERE_RE =
    /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

  /** True when `id` is the caller's own user id — the database-credentials
   * endpoint only answers for the token's own user (verified live: any other
   * id gets 401). Used to confirm heuristic identity candidates. */
  private async validateSelfId(id: string): Promise<boolean> {
    try {
      await this.request(api`/api/users/${id}/database-credentials`);
      return true;
    } catch {
      return false;
    }
  }

  /** Decode the payload claims of a JWT without verifying — identity hint only;
   * the API enforces authorization on every call regardless. */
  private decodeTokenClaims(): Record<string, unknown> {
    const token = this.tokenState?.token ?? "";
    const parts = token.split(".");
    if (parts.length !== 3) return {};
    try {
      const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  /**
   * Resolve the Satori user ID of the logged-in user from the bearer token.
   * The user-persona tools use this so they always act as the caller — they
   * never accept an arbitrary userId. Requires user-token auth (user_login).
   */
  async getCurrentUserId(): Promise<string> {
    for (let attempt = 0; ; attempt++) {
      if (this.currentUserId) return this.currentUserId;
      const generation = this.authGeneration;
      const found = await this.resolveCurrentUser();
      // A sign-in that finished meanwhile makes this answer stale: start over.
      if (generation === this.authGeneration) {
        this.currentUserId = found.id;
        if (found.email) this.currentUserEmail = found.email;
        return found.id;
      }
      if (attempt >= 2) {
        throw new Error("The sign-in changed while this call was working out who you are. Try the call again.");
      }
    }
  }

  /** Work out the signed-in user's id (and email, when learned on the way)
   * from the token. Writes no state: getCurrentUserId caches the answer. */
  private async resolveCurrentUser(): Promise<{ id: string; email?: string }> {
    if (this.authMode !== "user-token") {
      throw new Error(
        "This operation acts on the logged-in user and requires user authentication. " +
          "Call user_login first."
      );
    }
    const claims = this.decodeTokenClaims();

    // 1. Dedicated id claims — trusted as-is when UUID-shaped
    for (const key of ["userId", "user_id", "uid"]) {
      const v = claims[key];
      if (typeof v === "string" && SatoriClient.UUID_RE.test(v)) return { id: v };
    }

    // 2. Heuristic candidates: a UUID-shaped sub, or a UUID embedded in any
    // string claim (e.g. "user:<uuid>"). Confirmed via the self-only
    // credentials endpoint before use.
    const heuristics: string[] = [];
    if (typeof claims.sub === "string" && SatoriClient.UUID_RE.test(claims.sub)) {
      heuristics.push(claims.sub);
    }
    for (const v of Object.values(claims)) {
      if (typeof v === "string") {
        const m = v.match(SatoriClient.UUID_ANYWHERE_RE);
        if (m && !heuristics.includes(m[0])) heuristics.push(m[0]);
      }
    }
    for (const candidate of heuristics) {
      if (await this.validateSelfId(candidate)) return { id: candidate };
    }

    // 3. Email-shaped claims → match against the account's users
    const email = [claims.email, claims.preferred_username, claims.username, claims.sub].find(
      (v): v is string => typeof v === "string" && v.includes("@")
    );
    if (email) {
      try {
        const res = (await this.listUsers({ search: email })) as {
          records?: { id?: string; email?: string }[];
        };
        const match = res.records?.find(
          (u) => typeof u.email === "string" && normalizeEmail(u.email) === normalizeEmail(email)
        );
        if (match?.id) return { id: match.id, email: match.email ?? email };
      } catch {
        // e.g. the token isn't allowed to list users — try the next fallback
      }
    }

    // 4. Current-user endpoints. /api/users/me/profile is what the Satori CLI
    // uses (not in the OpenAPI spec); the rest are defensive probes.
    for (const path of [api`/api/users/me/profile`, api`/api/users/me`, api`/api/users/current`]) {
      try {
        const res = (await this.request(path)) as Record<string, unknown>;
        const nested = (res?.user ?? res?.profile) as Record<string, unknown> | undefined;
        const candidate = [res?.id, res?.userId, nested?.id].find(
          (v): v is string => typeof v === "string" && SatoriClient.UUID_RE.test(v)
        );
        if (candidate) {
          const mail = [res?.email, nested?.email].find(
            (v): v is string => typeof v === "string" && v.includes("@")
          );
          return { id: candidate, email: mail };
        }
      } catch {
        // probe — non-matching paths 404
      }
    }

    // 5. Match sub against the users list directly (id, email, or alias)
    const sub = typeof claims.sub === "string" ? claims.sub : undefined;
    if (sub) {
      try {
        const res = (await this.listUsers({ pageSize: 500 })) as {
          records?: { id?: string; email?: string; aliases?: unknown }[];
        };
        const match = res.records?.find(
          (u) =>
            u.id === sub ||
            (typeof u.email === "string" && normalizeEmail(u.email) === normalizeEmail(sub)) ||
            (Array.isArray(u.aliases) && u.aliases.includes(sub))
        );
        if (match?.id) return { id: match.id, email: match.email };
      } catch {
        // fall through to the diagnostic error
      }
    }

    // Diagnostic error: claim shapes (never values) to make the next fix surgical
    const shape = (v: unknown): string => {
      if (typeof v !== "string") return typeof v;
      if (SatoriClient.UUID_RE.test(v)) return "uuid";
      if (v.includes("@")) return "email-like";
      const cls = /^[0-9a-f-]+$/i.test(v)
        ? "hexish"
        : /^[A-Za-z0-9_-]+$/.test(v)
        ? "base64url-ish"
        : "mixed";
      return `string(len=${v.length},${cls})`;
    };
    const detail = Object.entries(claims)
      .map(([k, v]) => `${k}=${shape(v)}`)
      .join(", ");
    throw new Error(
      "Could not determine the current user from the bearer token. " +
        "Re-authenticate with user_login (OAuth), or use a token issued by the Satori data portal. " +
        (detail ? `(Token claim shapes: ${detail})` : "(Token is not a JWT — no claims to inspect)")
    );
  }

  /**
   * Best-effort email of the logged-in user (user-token mode only), used to
   * match access requests to their requester. Null means unknown: callers
   * must then leave out anything they can't tie to the caller another way.
   */
  async getCurrentUserEmail(): Promise<string | null> {
    if (this.authMode !== "user-token") return null;
    if (this.currentUserEmail) return this.currentUserEmail;
    const generation = this.authGeneration;
    const claims = this.decodeTokenClaims();
    const email = [claims.email, claims.preferred_username, claims.username].find(
      (v): v is string => typeof v === "string" && v.includes("@")
    );
    if (email) {
      this.currentUserEmail = email;
      return email;
    }
    try {
      const id = await this.getCurrentUserId();
      // A sign-in that finished meanwhile: this answer may be someone else's.
      // Unknown is safe; callers leave out what they can't tie to the caller.
      if (generation !== this.authGeneration) return null;
      // Resolving the id often learns the email on the way (the users-list
      // match or /api/users/me/profile). Use it: data consumers usually can't
      // read /api/users/{id}.
      if (this.currentUserEmail) return this.currentUserEmail;
      const me = (await this.getUser(id)) as { email?: unknown };
      if (generation !== this.authGeneration) return null;
      if (typeof me?.email === "string" && me.email.includes("@")) {
        this.currentUserEmail = me.email;
        return me.email;
      }
    } catch {
      // unknown — the caller decides what to leave out
    }
    return null;
  }

  // ── OAuth PKCE flow ───────────────────────────────────────────────

  /** OAuth runs only against OAUTH_ORIGIN, the host that issues the token;
   * any other base URL would receive a token meant for that host. */
  private requireOAuthHost(): void {
    if (new URL(this.config.baseUrl).origin !== OAUTH_ORIGIN) {
      throw new Error(
        `Sign-in with user_login works only when SATORI_BASE_URL is ${OAUTH_ORIGIN}. ` +
          "For this Satori address, set SATORI_USER_TOKEN (a Personal Access Token) in the server's " +
          "environment and restart the server."
      );
    }
  }

  /** Step 1: create a PKCE challenge and a 128-bit state, and return the
   * browser authorization URL. Replaces any sign-in already in progress. */
  startOAuthFlow(): string {
    this.requireOAuthHost();
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const state = randomBytes(16).toString("hex");
    this.pkceState = { verifier, state, createdAt: Date.now() };

    const params = new URLSearchParams({
      redirect_uri: OAUTH_REDIRECT_URI,
      response_type: "code",
      client_id: OAUTH_CLIENT_ID,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state,
    });
    return `${OAUTH_AUTH_URL}?${params.toString()}`;
  }

  /**
   * Step 2: check the pasted value against the sign-in attempt and exchange
   * its code for a bearer token. The attempt is used up by this call, before
   * any network request, whether or not it succeeds: a failure means starting
   * again with startOAuthFlow().
   */
  async completeOAuthFlow(pasted: string): Promise<void> {
    const pending = this.pkceState;
    this.pkceState = null;
    this.requireOAuthHost();
    if (!pending) {
      throw new Error("No sign-in is in progress. Call user_login with no arguments to start one.");
    }
    if (Date.now() - pending.createdAt > OAUTH_FLOW_TTL_MS) {
      throw new Error(`This sign-in attempt expired (it is valid for ${OAUTH_FLOW_TTL_MS / 60_000} minutes). ${START_AGAIN}`);
    }
    let parsed: { code: string; state: string };
    try {
      parsed = parseOAuthCode(pasted);
    } catch (err) {
      throw new Error(`${(err as Error).message} This sign-in attempt has ended. ${START_AGAIN}`);
    }
    if (!sameOAuthState(parsed.state, pending.state)) {
      throw new Error(
        `OAuth state mismatch: the pasted value belongs to a different sign-in attempt. ${START_AGAIN}`
      );
    }

    // Satori's token endpoint takes its parameters in the query string with an
    // empty body (mirrors the CLI).
    const params = new URLSearchParams({
      grant_type: "authorization_code",
      code: parsed.code,
      client_id: OAUTH_CLIENT_ID,
      code_verifier: pending.verifier,
    });
    const tokenUrl = new URL(`${OAUTH_TOKEN_URL}?${params.toString()}`);
    const what = "OAuth token exchange";
    const signal = callSignal();
    let res: OAuthTokenResponse;
    try {
      res = await this.oauthTransport(tokenUrl, signal);
    } catch (err) {
      const reason = signal.aborted ? signal.reason : err;
      const name = (reason as { name?: string } | undefined)?.name;
      if (name === "TimeoutError") {
        throw new Error(`${what} timed out after ${API_TIMEOUT_MS / 1000} seconds. ${START_AGAIN}`);
      }
      if (signal.aborted) throw new Error(`${what} was cancelled. ${START_AGAIN}`);
      const code = (err as { code?: unknown } | undefined)?.code;
      const detail = typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code) ? ` (${code})` : "";
      throw new Error(`${what} failed: no usable response from ${OAUTH_ORIGIN}${detail}. ${START_AGAIN}`);
    }

    // Error bodies keep only the standard OAuth error fields, and a success
    // body is never echoed: it is where the token is.
    if (res.status < 200 || res.status >= 300) {
      const detail = summarizeOAuthErrorBody(res.body).replace(/[.\s]+$/, "");
      throw new Error(`${what} failed (HTTP ${res.status})${detail ? `: ${detail}` : ""}. ${START_AGAIN}`);
    }
    let data: { access_token?: unknown; expires_in?: unknown };
    try {
      data = JSON.parse(res.body) as typeof data;
    } catch {
      throw new Error(`${what} failed (HTTP ${res.status}): the response was not JSON. ${START_AGAIN}`);
    }
    // The token goes into an Authorization header. One with characters a
    // Bearer token can't contain is refused here: otherwise the next API call
    // would fail with a header error that quotes the token.
    const token = data && typeof data === "object" ? data.access_token : undefined;
    if (typeof token !== "string" || !BEARER_TOKEN_RE.test(token)) {
      throw new Error(`${what} failed (HTTP ${res.status}): the response had no usable access token. ${START_AGAIN}`);
    }
    // A missing or unusable lifetime (not a positive number, or past any
    // date JavaScript can show) is ignored rather than trusted.
    const expiresIn =
      typeof data.expires_in === "number" && data.expires_in > 0 && data.expires_in <= MAX_OAUTH_EXPIRES_IN_S
        ? data.expires_in
        : undefined;
    this.setUserToken(token, expiresIn);
  }

  private async authenticate(): Promise<string> {
    if (this.authMode === "unauthenticated") {
      throw new Error(
        "Not authenticated. Call user_login to sign in with OAuth, or set SATORI_USER_TOKEN " +
          "(a Personal Access Token) or SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY " +
          "in the server's environment and restart the server."
      );
    }

    // User-token mode: token is already set, no refresh possible
    if (this.authMode === "user-token" && this.tokenState) {
      if (Date.now() >= this.tokenState.expiresAt) {
        throw new Error(
          `User token expired at ${new Date(this.tokenState.expiresAt).toISOString()}. ` +
            "Call user_login again to re-authenticate."
        );
      }
      return this.tokenState.token;
    }

    // Service-account mode: reuse cached token if still valid (60s buffer)
    if (this.tokenState && Date.now() < this.tokenState.expiresAt - 60_000) {
      return this.tokenState.token;
    }

    if (!this.config.serviceAccountId || !this.config.serviceAccountKey) {
      // Unreachable by construction (service-account mode requires both),
      // but fail loudly rather than sending empty credentials
      throw new Error(
        "Service-account mode without credentials. Set SATORI_SERVICE_ACCOUNT_ID and " +
          "SATORI_SERVICE_ACCOUNT_KEY in the server's environment and restart the server."
      );
    }
    const generation = this.authGeneration;
    const fetched = await this.fetchServiceAccountToken(
      this.config.serviceAccountId,
      this.config.serviceAccountKey
    );
    // A user_login that finished while this was in flight owns tokenState
    // now. The service-account token serves only the call that asked for it.
    if (generation === this.authGeneration && this.authMode === "service-account") {
      this.tokenState = fetched;
    }
    return fetched.token;
  }

  /** Exchange service-account credentials for a bearer token. */
  private async fetchServiceAccountToken(id: string, key: string): Promise<TokenState> {
    const what = "Satori service-account sign-in";
    let res: Response;
    let data: { token?: unknown; expiresIn?: unknown };
    let body: string;
    try {
      res = await fetch(`${this.config.baseUrl}/api/authentication/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ serviceAccountId: id, serviceAccountKey: key }),
        redirect: "error",
        signal: callSignal(),
      });
      // The body is never echoed: a token endpoint's response can carry secrets.
      if (!res.ok) {
        await res.body?.cancel();
        throw new Error(
          `${what} failed (HTTP ${res.status}). Check SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY.`
        );
      }
      body = await res.text();
    } catch (err) {
      throw abortError(err, what, false);
    }
    try {
      data = JSON.parse(body) as typeof data;
    } catch {
      throw new Error(`${what} failed (HTTP ${res.status}): the response was not JSON.`);
    }
    // The token goes into an Authorization header; one that can't be a Bearer
    // token is refused here rather than quoted by a header error later.
    const token = data && typeof data === "object" ? data.token : undefined;
    if (typeof token !== "string" || !BEARER_TOKEN_RE.test(token)) {
      throw new Error(`${what} returned no usable token.`);
    }
    const expiresIn = typeof data.expiresIn === "number" && data.expiresIn > 0 ? data.expiresIn : 3600;
    return { token, expiresAt: Date.now() + expiresIn * 1000 };
  }

  /** Perform one API call with the given bearer token: builds the query
   * string (dropping undefined/null, repeating array keys), sends optional
   * JSON body, and normalises the response (CSV → { csv }, empty body →
   * { success, status }, non-JSON → { raw }). */
  private async doFetch(
    token: string,
    path: ApiPath,
    params?: Record<string, unknown>,
    options?: { method?: string; body?: unknown }
  ): Promise<unknown> {
    const method = options?.method ?? "GET";
    const what = `Satori API ${method} ${path}`;
    try {
      return await this.doFetchOnce(token, path, params, options, method);
    } catch (err) {
      throw abortError(err, what, method !== "GET");
    }
  }

  private async doFetchOnce(
    token: string,
    path: ApiPath,
    params: Record<string, unknown> | undefined,
    options: { method?: string; body?: unknown } | undefined,
    method: string
  ): Promise<unknown> {

    const query = new URLSearchParams();
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        if (value === undefined || value === null) continue;
        if (Array.isArray(value)) {
          value.forEach((v) => query.append(key, String(v)));
        } else {
          query.set(key, String(value));
        }
      }
    }

    const url = `${this.config.baseUrl}${path}${query.toString() ? "?" + query.toString() : ""}`;

    // Backstop for paths that didn't come from api``: the request must stay on
    // the configured host, under the exact path given, with no fragment. A
    // path without a leading "/" would extend the base path's last segment
    // ("x/api" turns /satori into /satorix/api), so it is refused too. The
    // raw-path checks run before parsing: under a base with no path, " /api"
    // or "%2Fapi" makes the URL unparsable, and should get this refusal
    // rather than "Invalid URL".
    const refuse = () => new Error(`Refusing to call an unexpected URL for ${method} ${path}.`);
    if (!path.startsWith("/") || path.includes("?") || path.includes("#")) throw refuse();
    const parsed = new URL(url);
    const base = new URL(this.config.baseUrl);
    if (
      parsed.origin !== base.origin ||
      parsed.hash !== "" ||
      parsed.pathname !== `${base.pathname.replace(/\/+$/, "")}${path}`
    ) {
      throw refuse();
    }

    // fetch rejects a header value with characters such as CR or LF, and its
    // error quotes the whole value, token included. Check the token first
    // (after dropping surrounding whitespace, as fetch does) and never echo it.
    const bearer = token.replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, "");
    if (!/^[\x21-\x7e]+$/.test(bearer)) {
      throw new Error(
        "The Satori bearer token contains characters that can't be sent in an HTTP header, so the " +
          "request was not sent. If SATORI_USER_TOKEN is set, check its value in the server's environment " +
          "and restart the server; otherwise call user_login to sign in again."
      );
    }
    const headers: Record<string, string> = {
      Authorization: `Bearer ${bearer}`,
      Accept: "application/json",
    };
    // Redirects are refused so the bearer token is never replayed elsewhere.
    const fetchOptions: RequestInit = { method, headers, redirect: "error", signal: callSignal() };
    if (options?.body) {
      headers["Content-Type"] = "application/json";
      fetchOptions.body = JSON.stringify(options.body);
    }

    // From here the request may have reached Satori: a failure to send it or
    // to read the answer is marked, so a write's error can say it may have
    // been applied.
    let res: Response;
    try {
      res = await fetch(url, fetchOptions);
    } catch (err) {
      throw networkError(err);
    }
    const body = async () => {
      try {
        return await res.text();
      } catch (err) {
        throw networkError(err);
      }
    };

    if (!res.ok) {
      // The status says what happened; an error body that can't be read only loses its detail.
      const detail = summarizeErrorBody(await res.text().catch(() => ""));
      throw new Error(`Satori API error ${res.status} on ${method} ${path}${detail ? `: ${detail}` : ""}`);
    }

    // Handle CSV exports
    const contentType = res.headers.get("content-type") ?? "";
    if (contentType.includes("text/csv") || contentType.includes("application/octet-stream")) {
      return { csv: await body() };
    }

    // Empty bodies are success (204 No Content, 202 Accepted on writes)
    const text = await body();
    if (!text.trim()) return { success: true, status: res.status };
    try {
      return JSON.parse(text);
    } catch {
      return { raw: text };
    }
  }

  private async request(
    path: ApiPath,
    params?: Record<string, unknown>,
    options?: { method?: string; body?: unknown }
  ): Promise<unknown> {
    const token = await this.authenticate();
    return this.doFetch(token, path, params, options);
  }

  // Helper: inject accountId into params
  private withAccount(params?: Record<string, unknown>): Record<string, unknown> {
    return { accountId: this.config.accountId, ...params };
  }

  /** Like request() but always uses service-account auth if available.
   * Used only by getDatasetDataPolicyId: in user-token mode, a failed read of
   * the dataset is repeated with the service-account fallback. Database
   * credentials are fetched with the user's own token. */
  private async requestAsAdmin(
    path: ApiPath,
    params?: Record<string, unknown>,
    options?: { method?: string; body?: unknown }
  ): Promise<unknown> {
    if (this.authMode !== "user-token" || !this.serviceAccountFallback) {
      return this.request(path, params, options);
    }

    // Get (or refresh) a service-account token from the fallback credentials
    if (
      !this.serviceAccountFallbackToken ||
      Date.now() >= this.serviceAccountFallbackToken.expiresAt - 60_000
    ) {
      this.serviceAccountFallbackToken = await this.fetchServiceAccountToken(
        this.serviceAccountFallback.id,
        this.serviceAccountFallback.key
      );
    }

    return this.doFetch(this.serviceAccountFallbackToken.token, path, params, options);
  }

  // ── AUDIT & MONITORING ────────────────────────────────────────────
  // The data-flow endpoints (docs/satori_api_052026.yaml: query 2540, metrics
  // 2263, analytics counters 1433, tools 1161, actions 1697, and the export at
  // /api/export/data-flow 7125) all require from and to, in epoch ms, and
  // share one set of filters. Only the fields named here are sent.

  /** The time window and filters as the data-flow endpoints name them. */
  private dataFlowQuery(params: DataFlowWindow & DataFlowFilters): Record<string, unknown> {
    return {
      from: params.from,
      to: params.to,
      dataStoreIdsFilter: params.dataStoreIdsFilter,
      userNamesFilter: params.userNamesFilter,
      toolsFilter: params.toolsFilter,
      actionTypesFilter: params.actionTypesFilter,
      tagsFilter: params.tagsFilter,
      countriesFilter: params.countriesFilter,
      ipsFilter: params.ipsFilter,
      governedQueries: params.governedQueries,
      datasetsFilter: params.datasetsFilter,
      securityPoliciesFilter: params.securityPoliciesFilter,
      hasIncidentsFilter: params.hasIncidentsFilter,
    };
  }

  /**
   * One page of the audit log (GET /api/data-flow/{accountId}/query). The
   * spec says the first query must carry nextPageToken, empty for the first
   * page, and each later one the token the previous page returned, so an
   * empty token is sent when none is given.
   */
  async queryAuditLog(params: DataFlowWindow & DataFlowFilters & { pageSize?: number; nextPageToken?: string }) {
    return this.request(api`/api/data-flow/${this.config.accountId}/query`, {
      ...this.dataFlowQuery(params),
      pageSize: params.pageSize,
      nextPageToken: params.nextPageToken ?? "",
    });
  }

  /** Dashboard metrics: data store count, governed queries, distinct users. */
  async getDashboardMetrics(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter" | "userNamesFilter">) {
    return this.request(
      api`/api/data-flow/${this.config.accountId}/metrics`,
      this.dataFlowQuery({
        from: params.from,
        to: params.to,
        dataStoreIdsFilter: params.dataStoreIdsFilter,
        userNamesFilter: params.userNamesFilter,
      })
    );
  }

  /** Violation summary: masked, blocked, alerted, others counts. */
  async getViolationSummary(
    params: DataFlowWindow &
      Pick<DataFlowFilters, "dataStoreIdsFilter" | "userNamesFilter" | "actionTypesFilter" | "datasetsFilter">
  ) {
    return this.request(
      api`/api/data-flow/analytics/${this.config.accountId}/actions`,
      this.dataFlowQuery({
        from: params.from,
        to: params.to,
        dataStoreIdsFilter: params.dataStoreIdsFilter,
        userNamesFilter: params.userNamesFilter,
        actionTypesFilter: params.actionTypesFilter,
        datasetsFilter: params.datasetsFilter,
      })
    );
  }

  /** Aggregated data flow counters. */
  async getDataFlowCounters(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter">) {
    return this.request(
      api`/api/data-flow/analytics/${this.config.accountId}/counters`,
      this.dataFlowQuery({ from: params.from, to: params.to, dataStoreIdsFilter: params.dataStoreIdsFilter })
    );
  }

  /** Tools breakdown: which BI/query tools are hitting data stores. */
  async getToolsBreakdown(params: DataFlowWindow & Pick<DataFlowFilters, "dataStoreIdsFilter">) {
    return this.request(
      api`/api/data-flow/analytics/${this.config.accountId}/tools`,
      this.dataFlowQuery({ from: params.from, to: params.to, dataStoreIdsFilter: params.dataStoreIdsFilter })
    );
  }

  /** Enterprise audit Snowflake export settings. */
  async getSnowflakeExportSettings() {
    return this.request(api`/api/enterprise-audit/${this.config.accountId}/snowflake`);
  }

  // ── ACCESS GOVERNANCE (read-only for Phase 1) ─────────────────────

  /**
   * List data access rules of every type (spec docs/satori_api_052026.yaml:
   * 8308-8422). The spec's filters are arrays sent as repeated keys:
   * datasetId takes dataset IDs (parent is a different filter), type takes
   * rule types. Only the fields named here are sent.
   */
  async listAccessRules(params: {
    datasetId?: string[];
    type?: ("INSTANT_ACCESS" | "SELF_SERVICE" | "ACCESS_REQUEST" | "INSTANT_ACCESS_REQUEST")[];
    page?: number;
    pageSize?: number;
  }) {
    return this.request(
      api`/api/v1/data-access-rule`,
      this.withAccount({
        datasetId: params.datasetId,
        type: params.type,
        page: params.page,
        pageSize: params.pageSize,
      })
    );
  }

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
  async getAccessRuleHistory(params: {
    page?: number;
    pageSize?: number;
    from?: number;
    to?: number;
    performedBy?: string[];
    nextPageToken?: string;
  } = {}) {
    const token = params.nextPageToken || undefined;
    const firstPage = token === undefined && !params.page;
    return this.request(
      api`/api/v1/data-access-rule/history`,
      this.withAccount({
        page: token === undefined ? params.page : undefined,
        pageSize: params.pageSize,
        from: params.from,
        to: params.to,
        performedBy: params.performedBy,
        nextPageToken: token ?? (firstPage ? "" : undefined),
      })
    );
  }

  /** List instant access rules for a dataset. */
  async listInstantAccessRules(params: { parentId: string; page?: number; pageSize?: number }) {
    return this.request(api`/api/v1/data-access-rule/instant-access`, params as Record<string, unknown>);
  }

  /** Get a specific instant access rule. */
  async getInstantAccessRule(id: string) {
    return this.request(api`/api/v1/data-access-rule/instant-access/${id}`);
  }

  /** List access request rules for a dataset. */
  async listAccessRequestRules(params: { parentId: string; page?: number; pageSize?: number }) {
    return this.request(api`/api/v1/data-access-rule/access-request`, params as Record<string, unknown>);
  }

  /** List self-service rules for a dataset. */
  async listSelfServiceRules(params: { parentId: string; page?: number; pageSize?: number }) {
    return this.request(api`/api/v1/data-access-rule/self-service`, params as Record<string, unknown>);
  }

  /** Get a specific self-service rule. */
  async getSelfServiceRule(id: string) {
    return this.request(api`/api/v1/data-access-rule/self-service/${id}`);
  }

  /** Create a self-service access rule for a dataset. parentId is a query
   * parameter (spec docs/satori_api_052026.yaml:8587-8593). */
  async createSelfServiceRule(parentId: string, body: Record<string, unknown>) {
    return this.request(api`/api/v1/data-access-rule/self-service`, { parentId }, {
      method: "POST",
      body,
    });
  }

  /** Update a self-service access rule. */
  async updateSelfServiceRule(id: string, body: Record<string, unknown>) {
    return this.request(api`/api/v1/data-access-rule/self-service/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Delete a self-service access rule. */
  async deleteSelfServiceRule(id: string) {
    return this.request(api`/api/v1/data-access-rule/self-service/${id}`, undefined, {
      method: "DELETE",
    });
  }

  /** Get a specific access request rule (spec docs/satori_api_052026.yaml:8221-8248). */
  async getAccessRequestRule(id: string) {
    return this.request(api`/api/v1/data-access-rule/access-request/${id}`);
  }

  /** Create an access request rule for a dataset. parentId is a query
   * parameter (spec docs/satori_api_052026.yaml:8194-8200). */
  async createAccessRequestRule(parentId: string, body: Record<string, unknown>) {
    return this.request(api`/api/v1/data-access-rule/access-request`, { parentId }, {
      method: "POST",
      body,
    });
  }

  /** Update an access request rule. */
  async updateAccessRequestRule(id: string, body: Record<string, unknown>) {
    return this.request(api`/api/v1/data-access-rule/access-request/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Delete an access request rule. */
  async deleteAccessRequestRule(id: string) {
    return this.request(api`/api/v1/data-access-rule/access-request/${id}`, undefined, {
      method: "DELETE",
    });
  }

  /** Update an instant access rule (change level, time limit, or policies). */
  async updateInstantAccessRule(id: string, body: Record<string, unknown>) {
    return this.request(api`/api/v1/data-access-rule/instant-access/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  // ── SECURITY POLICIES & MASKING (read-only) ───────────────────────

  /** List all security policies. The endpoint takes only accountId (required)
   * and withStats, and returns the whole list at once, with no paging or search
   * (spec docs/satori_api_052026.yaml:3924-3961). */
  async listSecurityPolicies() {
    return this.request(api`/api/v1/security-policies`, this.withAccount());
  }

  /** Get a specific security policy. */
  async getSecurityPolicy(id: string) {
    return this.request(api`/api/v1/security-policies/${securityPolicyId(id)}`);
  }

  /** Security policy usage statistics. */
  async getSecurityPolicyStats() {
    return this.request(
      api`/api/v1/security-policies/statistics`,
      this.withAccount()
    );
  }

  /** List all masking profiles. */
  async listMaskingProfiles(params?: { page?: number; pageSize?: number }) {
    // Only the fields named here are sent (spec docs/satori_api_052026.yaml:3484-3538).
    return this.request(
      api`/api/v1/masking`,
      this.withAccount({ page: params?.page, pageSize: params?.pageSize })
    );
  }

  /** Get a specific masking profile. */
  async getMaskingProfile(id: string) {
    return this.request(api`/api/v1/masking/${maskingProfileId(id)}`);
  }

  /** Satori's predefined masking profile templates. The endpoint takes no
   * parameters, accountId included (spec docs/satori_api_052026.yaml:3573-3595). */
  async listMaskingTemplates() {
    return this.request(api`/api/v1/masking/templates`);
  }

  /** Create a security policy: POST /api/v1/security-policies?accountId=
   * (required) with a SecurityPolicyInput body. */
  async createSecurityPolicy(body: SecurityPolicyInput) {
    return this.request(api`/api/v1/security-policies`, this.withAccount(), {
      method: "POST",
      body,
    });
  }

  /** Replace a security policy: PUT /api/v1/security-policies/{id} with a
   * whole SecurityPolicyInput (no query parameters in the spec). */
  async updateSecurityPolicy(id: string, body: SecurityPolicyInput) {
    return this.request(api`/api/v1/security-policies/${securityPolicyId(id)}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /**
   * Delete a security policy: DELETE /api/v1/security-policies/{id}. force is
   * the spec's optional query flag ("Once forced, the policy will be deleted
   * from all its references", 3908-3910); it is sent only when given.
   */
  async deleteSecurityPolicy(id: string, options?: { force?: boolean }) {
    return this.request(
      api`/api/v1/security-policies/${securityPolicyId(id)}`,
      { force: options?.force },
      { method: "DELETE" }
    );
  }

  /** Create a masking profile: POST /api/v1/masking?accountId= (required)
   * with a MaskProfileInput body. */
  async createMaskingProfile(body: MaskProfileInput) {
    return this.request(api`/api/v1/masking`, this.withAccount(), {
      method: "POST",
      body,
    });
  }

  /** Replace a masking profile: PUT /api/v1/masking/{id} with a whole
   * MaskProfileInput (no query parameters in the spec). */
  async updateMaskingProfile(id: string, body: MaskProfileInput) {
    return this.request(api`/api/v1/masking/${maskingProfileId(id)}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Delete a masking profile. */
  async deleteMaskingProfile(id: string) {
    return this.request(api`/api/v1/masking/${maskingProfileId(id)}`, undefined, {
      method: "DELETE",
    });
  }

  // ── INVENTORY & CLASSIFICATION (read-only) ────────────────────────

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
  async searchAssets(params: AssetSearchParams = {}) {
    return this.request(api`/api/v1/asset/${this.config.accountId}/search`, {
      search: params.search,
      dataStoreId: params.dataStoreId,
      datasetId: params.datasetId,
      tag: params.tag,
      category: params.category,
      assetType: params.assetType,
      page: params.page,
      pageSize: params.pageSize,
      nextPageToken: params.nextPageToken,
    });
  }

  /** Get a specific asset. */
  async getAsset(id: string) {
    return this.request(api`/api/v1/asset/${id}`);
  }

  /**
   * One level of a data store's asset tree: GET
   * /api/v1/asset/{accountId}/direct-children. dataStoreId is required (Satori
   * answers 400 without it); parentId, optional in the spec, names the asset
   * whose children are listed. calculateTotalCount asks Satori to count every
   * child before paging; without it the answer's count is not documented as
   * the total.
   */
  async getAssetChildren(params: AssetChildrenParams) {
    if (typeof params.dataStoreId !== "string" || params.dataStoreId === "") {
      throw new Error("dataStoreId is required to browse the asset hierarchy.");
    }
    return this.request(api`/api/v1/asset/${this.config.accountId}/direct-children`, {
      dataStoreId: params.dataStoreId,
      parentId: params.parentId,
      page: params.page,
      pageSize: params.pageSize,
      calculateTotalCount: params.calculateTotalCount,
    });
  }

  /** Asset change history. */
  async getAssetHistory(assetId: string, params?: { page?: number; pageSize?: number }) {
    return this.request(
      api`/api/v1/asset/${assetId}/history`,
      params as Record<string, unknown>
    );
  }

  /** Export classification tags as SQL. */
  async exportTagsSQL(dataStoreId: string) {
    return this.request(api`/api/v1/asset/${dataStoreId}/export-tags-sql`);
  }

  /** Satori built-in taxonomy. */
  async getSatoriTaxonomy() {
    return this.request(api`/api/v1/taxonomy/satori`);
  }

  /** Every custom taxonomy node of the account: GET /api/v1/taxonomy/custom.
   * accountId is its only parameter; there is no paging. */
  async getCustomTaxonomy() {
    return this.request(api`/api/v1/taxonomy/custom`, this.withAccount());
  }

  /** Get a specific custom taxonomy node (category or classifier). */
  async getCustomTaxonomyNode(id: string) {
    return this.request(api`/api/v1/taxonomy/custom/${id}`);
  }

  /** Create a custom category: POST /api/v1/taxonomy/custom/category
   * ?accountId (required) with a TaxonomyCategoryInput body. */
  async createCustomCategory(body: TaxonomyCategoryInput) {
    return this.request(api`/api/v1/taxonomy/custom/category`, this.withAccount(), {
      method: "POST",
      body,
    });
  }

  /** Replace a custom category: PUT /api/v1/taxonomy/custom/category/{id}
   * with a TaxonomyCategoryInput body (no query parameters in the spec). */
  async updateCustomCategory(id: string, body: TaxonomyCategoryInput) {
    return this.request(api`/api/v1/taxonomy/custom/category/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Create a custom classifier: POST /api/v1/taxonomy/custom/classifier
   * ?accountId (required) with a TaxonomyCustomClassifierInput body. */
  async createCustomClassifier(body: TaxonomyCustomClassifierInput) {
    return this.request(api`/api/v1/taxonomy/custom/classifier`, this.withAccount(), {
      method: "POST",
      body,
    });
  }

  /** Replace a custom classifier: PUT /api/v1/taxonomy/custom/classifier/{id}
   * with a TaxonomyCustomClassifierInput body (no query parameters in the spec). */
  async updateCustomClassifier(id: string, body: TaxonomyCustomClassifierInput) {
    return this.request(api`/api/v1/taxonomy/custom/classifier/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Delete a custom taxonomy node (category or classifier). */
  async deleteCustomTaxonomyNode(id: string) {
    return this.request(api`/api/v1/taxonomy/custom/${id}`, undefined, {
      method: "DELETE",
    });
  }

  // ── DATASETS ──────────────────────────────────────────────────────

  /** List all datasets. */
  async listDatasets(params?: {
    search?: string;
    dataStoresFilter?: string[];
    dataStoreTypeFilter?: string[];
    page?: number;
    pageSize?: number;
  }) {
    return this.request(
      api`/api/v1/dataset`,
      this.withAccount(params as Record<string, unknown>)
    );
  }

  /** Get a specific dataset. */
  async getDataset(id: string) {
    return this.request(api`/api/v1/dataset/${id}`);
  }

  /**
   * A dataset's data policy ID — the parentId Satori files access requests
   * under. Data consumers' user tokens can't read /api/v1/dataset/{id}, so
   * fall back to the service account when one is configured (as for database
   * credentials). The configuration hint is added only when a user token
   * without that fallback is refused (401 or 403); any other failure, such as
   * a 404 for a wrong ID, and any other sign-in, get the read's own error.
   */
  async getDatasetDataPolicyId(id: string): Promise<string | null> {
    const path = api`/api/v1/dataset/${id}`;
    let ds: Record<string, unknown>;
    try {
      ds = (await this.request(path)) as Record<string, unknown>;
    } catch (err: any) {
      if (this.authMode !== "user-token") throw err;
      if (!this.serviceAccountFallback) {
        if (!/^Satori API error 40[13] /.test(String(err?.message))) throw err;
        throw new Error(
          `${err.message}\nAccess requests need the dataset's data policy ID, and this user sign-in isn't ` +
            "allowed to read the dataset (data consumers usually aren't). Configure " +
            "SATORI_SERVICE_ACCOUNT_ID/KEY alongside the user login."
        );
      }
      ds = (await this.requestAsAdmin(path)) as Record<string, unknown>;
    }
    return typeof ds.dataPolicyId === "string" ? ds.dataPolicyId : null;
  }

  /**
   * Update a dataset: PUT /api/v1/dataset/{id} with a complete DataSetInput
   * (every setting to keep, not only the changed ones), no query string.
   */
  async updateDataset(id: string, body: DataSetInput) {
    return this.request(api`/api/v1/dataset/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /**
   * One user's access to a dataset (GET /api/v1/dataset/{id}/access-details):
   * the user given by userId, or without it the signed-in identity. It
   * doesn't list everyone who has access.
   */
  async getDatasetAccessDetails(id: string, userId?: string) {
    return this.request(api`/api/v1/dataset/${id}/access-details`, { userId });
  }

  /** Connection details for a dataset. Pass userId for admin lookup. */
  async getDatasetConnectionDetails(id: string, userId?: string) {
    return this.request(api`/api/v1/dataset/${id}/connection-details`, { userId });
  }

  /** Cross-dataset access overview. Pass userId for admin lookup. */
  async getAllDatasetAccess(params?: {
    userId?: string;
    search?: string;
    favorites?: boolean;
    recent?: boolean;
    includeDataAccessRuleType?: string[];
    hasPendingRequest?: boolean;
    page?: number;
    pageSize?: number;
  }) {
    return this.request(
      api`/api/v1/dataset/access-details`,
      this.withAccount(params as Record<string, unknown>)
    );
  }

  /**
   * Data store level access details: GET /api/v1/dataset/access-details-dbs
   * (spec 5872-5932), one page of datasets (5 unless pageSize is set) with the
   * data stores behind them. Without userId, the signed-in identity's.
   */
  async getDataStoreAccessDetails(params: { userId?: string; page?: number; pageSize?: number } = {}) {
    return this.request(
      api`/api/v1/dataset/access-details-dbs`,
      this.withAccount({ userId: params.userId, page: params.page, pageSize: params.pageSize })
    );
  }

  // ── DATA STORES ───────────────────────────────────────────────────

  /** List all data stores. */
  async listDataStores(params?: { page?: number; pageSize?: number; search?: string }) {
    return this.request(
      api`/api/v1/datastore`,
      this.withAccount(params as Record<string, unknown>)
    );
  }

  /** Get a specific data store. */
  async getDataStore(id: string) {
    return this.request(api`/api/v1/datastore/${id}`);
  }

  /** Create a data store: POST /api/v1/datastore?accountId= with a DataStoreInput. */
  async createDataStore(body: DataStoreInput) {
    return this.request(api`/api/v1/datastore`, this.withAccount(), {
      method: "POST",
      body,
    });
  }

  /**
   * Update a data store: PUT /api/v1/datastore/{id} with a DataStoreInput
   * (input fields only, not the GET's output-only fields), no query string.
   */
  async updateDataStore(id: string, body: DataStoreInput) {
    return this.request(api`/api/v1/datastore/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Delete a data store. */
  async deleteDataStore(id: string) {
    return this.request(api`/api/v1/datastore/${id}`, undefined, {
      method: "DELETE",
    });
  }

  // ── APPROVAL WORKFLOWS (read-only) ────────────────────────────────

  /** Pending approval requests for admin. */
  async getApprovableRequests(params?: { userId?: string }) {
    return this.request(
      api`/api/data-access-request/approvable-requests`,
      this.withAccount(params as Record<string, unknown>)
    );
  }

  /**
   * Access requests for the account (GET /api/data-access-request/by-account-id,
   * spec 985-1083). Without filters this is account-wide. identity/identityType
   * narrow it to one requester identity (query parameters identity[] and
   * identityType[]); the server's default page size is 5.
   */
  async getAllAccessRequests(params: {
    identity?: string[];
    identityType?: string[];
    datasetId?: string[];
    search?: string;
    page?: number;
    pageSize?: number;
  } = {}) {
    return this.request(
      api`/api/data-access-request/by-account-id`,
      this.withAccount({
        identity: params.identity,
        identityType: params.identityType,
        datasetId: params.datasetId,
        search: params.search,
        page: params.page,
        pageSize: params.pageSize,
      })
    );
  }

  /** Get a specific access request. */
  async getAccessRequest(id: string) {
    return this.request(api`/api/data-access-request/${id}`);
  }

  // ── USERS, GROUPS, IDENTITY ───────────────────────────────────────

  /** List all users. */
  async listUsers(params?: { page?: number; pageSize?: number; search?: string }) {
    return this.request(api`/api/users`, this.withAccount(params as Record<string, unknown>));
  }

  /** Get a specific user. */
  async getUser(id: string) {
    return this.request(api`/api/users/${id}`);
  }

  /** Get user roles. */
  async getUserRoles(id: string) {
    return this.request(api`/api/users/${id}/roles`);
  }

  /** Update (replace) user roles. Pass the full list of role IDs to assign. */
  async updateUserRoles(id: string, rolesIds: string[]) {
    return this.request(api`/api/users/${id}/roles`, undefined, {
      method: "PUT",
      body: { rolesIds },
    });
  }

  /**
   * Update a user's names: PUT /api/users/{id}/profile (spec 4469-4503) with
   * UserProfileInput, which requires both firstName and lastName (11117-11128).
   */
  async updateUserProfile(id: string, body: { firstName: string; lastName: string }) {
    return this.request(api`/api/users/${id}/profile`, undefined, {
      method: "PUT",
      body: { firstName: body.firstName, lastName: body.lastName },
    });
  }

  /** Get user database credentials. Requires the user's own bearer token — call user_login first. */
  async getUserCredentials(id: string) {
    return this.request(api`/api/users/${id}/database-credentials`, { withPassword: true });
  }

  /** Credentials metadata only — username and expiry, never the password.
   * The endpoint omits the password without withPassword, and we strip it
   * defensively so it can never reach the conversation. */
  async getUserCredentialsMetadata(id: string) {
    const res = (await this.request(api`/api/users/${id}/database-credentials`)) as Record<
      string,
      unknown
    >;
    if (res && typeof res === "object") delete res.password;
    return res;
  }

  /** All identities for the account. */
  async listIdentities() {
    return this.request(api`/api/accounts/${this.config.accountId}/identities`);
  }

  /** List directory groups. */
  async listGroups(params?: { page?: number; pageSize?: number; search?: string }) {
    return this.request(
      api`/api/v1/directory/group`,
      this.withAccount(params as Record<string, unknown>)
    );
  }

  /** Get a specific group. */
  async getGroup(id: string) {
    return this.request(api`/api/v1/directory/group/${id}`);
  }

  /** Create a directory group: POST /api/v1/directory/group?accountId= with a DirectoryObjectInput. */
  async createGroup(body: DirectoryObjectInput) {
    return this.request(api`/api/v1/directory/group`, this.withAccount(), {
      method: "POST",
      body,
    });
  }

  /**
   * Update a directory group: PUT /api/v1/directory/group/{id} with a
   * DirectoryObjectInput (name, description and the full member list).
   */
  async updateGroup(id: string, body: DirectoryObjectInput) {
    return this.request(api`/api/v1/directory/group/${id}`, undefined, {
      method: "PUT",
      body,
    });
  }

  /**
   * Delete a directory group: DELETE /api/v1/directory/group/{id} (spec
   * 6481-6509). force (default false in the spec) is sent only when given.
   */
  async deleteGroup(id: string, force?: boolean) {
    return this.request(api`/api/v1/directory/group/${id}`, { force }, {
      method: "DELETE",
    });
  }

  /** IdP groups. */
  async listIdpGroups(params?: { page?: number; pageSize?: number; search?: string }) {
    return this.request(api`/api/v1/groups`, this.withAccount(params as Record<string, unknown>));
  }

  /** List identity providers: GET /api/identity-providers (spec 3132-3189), 5 per page unless pageSize is set. */
  async listIdentityProviders(
    params: { dataStoreId?: string; search?: string; page?: number; pageSize?: number } = {}
  ) {
    return this.request(
      api`/api/identity-providers`,
      this.withAccount({
        dataStoreId: params.dataStoreId,
        search: params.search,
        page: params.page,
        pageSize: params.pageSize,
      })
    );
  }

  /**
   * Get an identity provider by ID: GET /api/identity-providers/{id} (spec
   * 2928-2957). The spec's IdentityProviderOutput has no SAML settings or
   * certificates.
   */
  async getIdentityProvider(id: string) {
    return this.request(api`/api/identity-providers/${id}`);
  }

  /** Delete an identity provider. */
  async deleteIdentityProvider(id: string) {
    return this.request(api`/api/identity-providers/${this.config.accountId}/${id}`, undefined, {
      method: "DELETE",
    });
  }

  /** Create an Azure AD SAML identity provider. */
  async createAzureSamlIdp(body: {
    provider: string;
    providerPublicCert?: string;
    providerIdentifier?: string;
    providerLoginUrl?: string;
    consumerEntityId?: string;
    consumerServiceUrl?: string;
  }) {
    return this.request(api`/api/identity-providers/${this.config.accountId}/saml/azure`, undefined, {
      method: "POST",
      body,
    });
  }

  /**
   * Update an Azure AD SAML identity provider: PUT
   * /api/identity-providers/{providerId}/saml/azure (spec 3190-3224) with a
   * whole AzureSamlIdentityProviderInput (9699-9721); only provider is
   * required.
   */
  async updateAzureSamlIdp(providerId: string, body: {
    provider: string;
    providerPublicCert?: string;
    providerIdentifier?: string;
    providerLoginUrl?: string;
    consumerEntityId?: string;
    consumerServiceUrl?: string;
  }) {
    return this.request(api`/api/identity-providers/${providerId}/saml/azure`, undefined, {
      method: "PUT",
      body,
    });
  }

  /** Generate a new Satori certificate for an Azure SAML IdP. */
  async generateAzureSamlCertificate(providerId: string) {
    return this.request(api`/api/identity-providers/${providerId}/saml/azure/generate-certificate`, undefined, {
      method: "POST",
    });
  }

  /** Activate a specific certificate on an Azure SAML IdP. */
  async activateAzureSamlCertificate(providerId: string, satoriPublicCert: string) {
    return this.request(api`/api/identity-providers/${providerId}/saml/azure/activate-certificate`, undefined, {
      method: "POST",
      body: { satoriPublicCert },
    });
  }

  /** Delete a certificate from an Azure SAML IdP. */
  async deleteAzureSamlCertificate(providerId: string, satoriPublicCert: string) {
    return this.request(api`/api/identity-providers/${providerId}/saml/azure/delete-certificate`, undefined, {
      method: "POST",
      body: { satoriPublicCert },
    });
  }

  /** Extend the expiry of the Satori certificate on an Azure SAML IdP. */
  async extendAzureSamlCertificate(providerId: string) {
    return this.request(api`/api/identity-providers/${providerId}/saml/azure/extend`, undefined, {
      method: "POST",
    });
  }

  // ── INFRASTRUCTURE ────────────────────────────────────────────────

  /**
   * List DACs: GET /api/v1/data-access-controllers (spec
   * docs/satori_api_052026.yaml:5170-5257). Only the fields named here are
   * sent. allowForCreation defaults to true in the API ("include only DACs
   * that are available for data store creation"), so false is sent unless the
   * caller asks for true, and the list isn't silently narrowed.
   */
  async listDACs(params: {
    page?: number;
    pageSize?: number;
    search?: string;
    type?: "PUBLIC" | "PRIVATE" | "PRIVATE_MANAGED";
    allowForCreation?: boolean;
  } = {}) {
    return this.request(
      api`/api/v1/data-access-controllers`,
      this.withAccount({
        allowForCreation: params.allowForCreation ?? false,
        page: params.page,
        pageSize: params.pageSize,
        search: params.search,
        type: params.type,
      })
    );
  }

  /** Get a specific DAC. */
  async getDAC(id: string) {
    return this.request(api`/api/v1/data-access-controllers/${id}`);
  }

  /** List all private DACs (5258-5326). Only the fields named here are sent. */
  async listPrivateDACs(params: { page?: number; pageSize?: number; search?: string } = {}) {
    return this.request(
      api`/api/v1/data-access-controllers/private`,
      this.withAccount({ page: params.page, pageSize: params.pageSize, search: params.search })
    );
  }

  /** List available package versions for a specific DAC. */
  async listDACAvailablePackages(id: string, recommended?: boolean) {
    return this.request(api`/api/v1/data-access-controllers/${id}/package/releases`, { recommended });
  }

  /** Trigger a log upload for a DAC. */
  async triggerDACLogUpload(id: string) {
    return this.request(api`/api/v1/data-access-controllers/${id}/upload-logs`, undefined, {
      method: "POST",
    });
  }

  /**
   * Update DAC log collection (5408-5444). The body is LogCollection
   * (11417-11424), whose only field is permission. Without dacId the change
   * applies to the whole account, so an empty dacId is refused rather than
   * dropped.
   */
  async updateDACLogCollection(body: { permission: "SATORI" | "CUSTOMER" }, dacId?: string) {
    if (dacId === "") {
      throw new Error("dacId is empty. Pass a DAC ID, or leave dacId out to change the whole account. Nothing was changed.");
    }
    return this.request(
      api`/api/v1/data-access-controllers/update-log-collection`,
      this.withAccount(dacId !== undefined ? { dacId } : undefined),
      { method: "POST", body: { permission: body.permission } }
    );
  }

  /** List recommended and beta DAC package versions. */
  async listDACPackageReleases() {
    return this.request(api`/api/v1/data-access-controllers/package/releases`);
  }

  /**
   * Update a DAC's upgrade configuration (5445-5479). The body is
   * UpgradeConfigDto, a union on type (11468-11482): MANUAL has no other
   * field, AUTO requires a MaintenanceWindowDto (11425-11440) and SELECTIVE
   * takes a version. Only the fields of the given type are sent.
   */
  async updateDACUpgradeConfig(
    id: string,
    body:
      | { type: "MANUAL" }
      | {
          type: "AUTO";
          maintenanceWindow: {
            frequency:
              | { type: "WEEKLY"; day: "SUN" | "MON" | "TUE" | "WED" | "THU" | "FRI" | "SAT" }
              | { type: "MONTHLY"; day: number };
            startTime: string;
            duration: number;
          };
        }
      | { type: "SELECTIVE"; version: string }
  ) {
    let sent: Record<string, unknown>;
    if (body.type === "AUTO") {
      const { frequency, startTime, duration } = body.maintenanceWindow;
      sent = {
        type: "AUTO",
        maintenanceWindow: { frequency: { type: frequency.type, day: frequency.day }, startTime, duration },
      };
    } else if (body.type === "SELECTIVE") {
      sent = { type: "SELECTIVE", version: body.version };
    } else {
      sent = { type: "MANUAL" };
    }
    return this.request(api`/api/v1/data-access-controllers/${id}/upgrade-config`, undefined, {
      method: "PUT",
      body: sent,
    });
  }

  /** List service accounts (483-567). Only the fields named here are sent. */
  async listServiceAccounts(params: { page?: number; pageSize?: number; search?: string } = {}) {
    return this.request(
      api`/api/service-accounts`,
      this.withAccount({ page: params.page, pageSize: params.pageSize, search: params.search })
    );
  }

  /** List network access policies (3759-3818). Only the fields named here are sent. */
  async listNetworkPolicies(params: { page?: number; pageSize?: number; search?: string } = {}) {
    return this.request(
      api`/api/network-access-policy`,
      this.withAccount({ page: params.page, pageSize: params.pageSize, search: params.search })
    );
  }

  /** Management outbound IPs. */
  async getManagementIPs() {
    return this.request(api`/api/global-config/network/management-outbound-ips`);
  }

  // ── EXPORTS (CSV) ─────────────────────────────────────────────────

  /**
   * Export the audit log as CSV (GET /api/export/data-flow, 7125), which
   * replaces the deprecated /api/data-flow/{accountId}/export. accountId,
   * from and to are required; the filters are those of the audit log query.
   */
  async exportDataFlow(params: DataFlowWindow & DataFlowFilters) {
    return this.request(api`/api/export/data-flow`, this.withAccount(this.dataFlowQuery(params)));
  }

  // The four exports below list page (default 0) and pageSize (default 5),
  // both int32, beside accountId (6982, 6870, 6748, 6510). The spec doesn't
  // say whether the CSV honours them; only those two are sent.

  /** Export active access rules as CSV. */
  async exportAccessRules(params: ExportPage = {}) {
    return this.request(api`/api/export/data-access-rule-overview`, this.withAccount(exportPage(params)));
  }

  /** Export access rule change history as CSV. */
  async exportAccessRuleHistory(params: ExportPage = {}) {
    return this.request(api`/api/export/data-access-rule-history`, this.withAccount(exportPage(params)));
  }

  /** Export all access requests as CSV. */
  async exportAccessRequests(params: ExportPage = {}) {
    return this.request(api`/api/export/data-access-request-overview`, this.withAccount(exportPage(params)));
  }

  /** Export asset inventory as CSV. */
  async exportAssetInventory(params: ExportPage = {}) {
    return this.request(api`/api/export/asset`, this.withAccount(exportPage(params)));
  }

  // ── ACCESS REQUEST WRITE OPS ──────────────────────────────────────

  /** Submit a new data access request against an existing access rule
   * (self-service rules grant instantly; access-request rules go to approvers).
   * accountId is a required query param; parentId (the dataset's data policy ID)
   * is optional per the spec. */
  async createAccessRequest(
    body: {
      dataAccessRuleId: string;
      message?: string;
      purpose?: string;
      dataAccessLevel?: string;
    },
    parentId?: string
  ) {
    return this.request(
      api`/api/data-access-request/submit-request`,
      this.withAccount(parentId ? { parentId } : undefined),
      { method: "POST", body }
    );
  }

  /**
   * Cancel (delete) a pending access request — for use by the requester.
   * This is the same DELETE an approver uses to reject a request, so the
   * caller must confirm the request is their own first (user_cancel_request
   * does).
   */
  async cancelAccessRequest(id: string, rejectionNote?: string) {
    return this.request(api`/api/data-access-request/${id}`, undefined, {
      method: "DELETE",
      body: rejectionNote ? { rejectionNote } : undefined,
    });
  }

  /** Approve a pending access request (admin). The body is
   * ApproveAccessRequestInput {approverNote} (spec docs/satori_api_052026.yaml:9311-9315). */
  async approveAccessRequest(id: string, body?: { approverNote?: string }) {
    return this.request(api`/api/data-access-request/${id}/approve`, undefined, {
      method: "POST",
      body: body?.approverNote ? { approverNote: body.approverNote } : {},
    });
  }

  /** Reject a pending access request (admin). */
  async rejectAccessRequest(id: string, body?: { note?: string }) {
    return this.request(api`/api/data-access-request/${id}`, undefined, {
      method: "DELETE",
      body: body?.note ? { rejectionNote: body.note } : undefined,
    });
  }

  // ── CREDENTIALS ──────────────────────────────────────────────────

  /** Regenerate Satori temporary database credentials for a user. */
  async regenerateCredentials(userId: string) {
    return this.request(api`/api/users/${userId}/database-credentials`, undefined, {
      method: "PUT",
    });
  }

  // ── DATASET WRITE OPS ─────────────────────────────────────────────

  /** Create a dataset: POST /api/v1/dataset?accountId= with a DataSetInput. */
  async createDataset(body: DataSetInput) {
    return this.request(api`/api/v1/dataset`, { accountId: this.config.accountId }, {
      method: "POST",
      body,
    });
  }

  /** Delete a dataset. */
  async deleteDataset(id: string) {
    return this.request(api`/api/v1/dataset/${id}`, undefined, {
      method: "DELETE",
    });
  }

  // ── SERVICE ACCOUNTS ──────────────────────────────────────────────

  /** Get a specific service account. */
  async getServiceAccount(id: string) {
    return this.request(api`/api/service-accounts/${id}`);
  }

  /** Create a new service account (useful for agent identity provisioning). */
  async createServiceAccount(description: string) {
    return this.request(api`/api/service-accounts`, undefined, {
      method: "POST",
      body: { accountId: this.config.accountId, description },
    });
  }

  /** Delete a service account. */
  async deleteServiceAccount(id: string) {
    return this.request(api`/api/service-accounts/${id}`, undefined, {
      method: "DELETE",
    });
  }

  /** Reset (rotate) a service account's API key. Returns the new key. */
  async resetServiceAccountKey(id: string) {
    return this.request(api`/api/service-accounts/${id}/reset-api-key`, undefined, {
      method: "POST",
    });
  }

  // ── ASSET CLASSIFICATION WRITE OPS ───────────────────────────────

  /** Add or remove classification tags on an asset (table, column, etc.). */
  async updateAssetClassification(assetId: string, body: {
    addTags?: string[];
    removeTags?: string[];
    notes?: string;
    forceDelete?: boolean;
  }) {
    return this.request(api`/api/v1/asset/${assetId}/classification`, undefined, {
      method: "PUT",
      body,
    });
  }

  // ── INSTANT ACCESS RULE WRITE OPS ────────────────────────────────

  /**
   * Grant instant access to a dataset for a specific identity (JIT grant):
   * POST /api/v1/data-access-rule/instant-access?parentId=<id> with a
   * DataAccessPermissionRuleInput body (spec docs/satori_api_052026.yaml:7998-8039,
   * 13513-13540). The body type only allows rules that expire.
   */
  async createInstantAccessRule(parentId: string, body: InstantAccessRuleInput) {
    return this.request(api`/api/v1/data-access-rule/instant-access`, { parentId }, {
      method: "POST",
      body,
    });
  }

  /** Revoke an instant access rule by ID. */
  async deleteInstantAccessRule(id: string) {
    return this.request(api`/api/v1/data-access-rule/instant-access/${id}`, undefined, {
      method: "DELETE",
    });
  }

  // ── ACCOUNT ───────────────────────────────────────────────────────

  // ── DAC ACCESS TOKENS ─────────────────────────────────────────────

  /** List all DAC access tokens (781-836). Only the fields named here are sent. */
  async listDACAccessTokens(params: { page?: number; pageSize?: number; search?: string } = {}) {
    return this.request(
      api`/api/dac-access-token`,
      this.withAccount({ page: params.page, pageSize: params.pageSize, search: params.search })
    );
  }

  /** Get a specific DAC access token. */
  async getDACAccessToken(id: string) {
    return this.request(api`/api/dac-access-token/${id}`);
  }

  /**
   * Create or renew a DAC access token (POST 659-780). The body is
   * DacAccessTokenInput (9247-9266); expirationTime is a date-time string.
   */
  async createDACAccessToken(dacId: string, body: {
    name: string;
    expirationTime?: string;
    permissions?: ("CLIENT_ACCESS" | "SPECIAL_URL")[];
    enable?: boolean;
  }) {
    const { name, expirationTime, permissions, enable } = body;
    return this.request(api`/api/dac-access-token/${dacId}`, undefined, {
      method: "POST",
      body: { name, expirationTime, permissions, enable },
    });
  }

  /**
   * Update a DAC access token (PUT 659-780). The body is the whole
   * DacAccessTokenInput (9247-9266), so callers send the current values they
   * keep.
   */
  async updateDACAccessToken(id: string, body: {
    name: string;
    expirationTime?: string;
    permissions?: ("CLIENT_ACCESS" | "SPECIAL_URL")[];
    enable?: boolean;
  }) {
    const { name, expirationTime, permissions, enable } = body;
    return this.request(api`/api/dac-access-token/${id}`, undefined, {
      method: "PUT",
      body: { name, expirationTime, permissions, enable },
    });
  }

  /** Delete a DAC access token. */
  async deleteDACAccessToken(id: string) {
    return this.request(api`/api/dac-access-token/${id}`, undefined, {
      method: "DELETE",
    });
  }

  // ── SEMI-STRUCTURED ASSETS ────────────────────────────────────────

  /** Update the JSON path for a semi-structured asset location (e.g., JSON/Avro columns). */
  async updateSemiStructuredAsset(id: string, semiPart: string) {
    return this.request(api`/api/v1/asset/update-semi-location`, { id, semiPart }, {
      method: "PUT",
    });
  }

  // ── PRE-DEFINED PURPOSES ──────────────────────────────────────────

  /** Get predefined data access purposes configured in the data portal. */
  async getPreDefinedDataAccessPurposes() {
    return this.request(api`/api/accounts/${this.config.accountId}/settings/data-portal/pre-defined-data-access-purposes`);
  }

  /** Get account details. */
  async getAccount() {
    return this.request(api`/api/accounts/${this.config.accountId}`);
  }

  /** The logged-in user's own profile (the Satori CLI's endpoint) — readable
   * by data consumers, unlike the account record. */
  async getMyProfile() {
    return this.request(api`/api/users/me/profile`);
  }

  /** Get account theme settings (colors, logo, design). */
  async getAccountTheme() {
    return this.request(api`/api/accounts/${this.config.accountId}/theme`);
  }

  /** List users/groups with custom temporary credentials expiration. */
  async getIdentitiesWithCustomExpiration() {
    return this.request(api`/api/accounts/${this.config.accountId}/identities-with-custom-expiration-time`);
  }

  /**
   * Update data portal settings (331-363). The body is the whole
   * AccountDataPortalSettingsDto (8777-8789), so callers send the current
   * values they keep. ExpirationTimeDto.timeframe is one of the spec's
   * ChronoUnit names (Seconds, Minutes, Hours, Days, ...). Only the fields
   * named here are sent.
   */
  async updateDataPortalSettings(body: {
    defaultTemporaryCredentialsExpirationTime?: { value: number; timeframe: string; description?: string };
    preDefinedDataAccessPurposes?: { purpose: string; requiredReason?: boolean }[];
    defaultPurpose?: string;
    enablePersonalAccessToken?: boolean;
  }) {
    const { defaultTemporaryCredentialsExpirationTime, preDefinedDataAccessPurposes, defaultPurpose, enablePersonalAccessToken } =
      body;
    return this.request(api`/api/accounts/${this.config.accountId}/settings/data-portal`, undefined, {
      method: "PUT",
      body: { defaultTemporaryCredentialsExpirationTime, preDefinedDataAccessPurposes, defaultPurpose, enablePersonalAccessToken },
    });
  }

  /**
   * Update account notification settings (364-398): the body is an array of
   * NotificationSettingDto (9060-9077).
   */
  async updateAccountNotifications(
    notifications: { notificationKeys: string[]; recipients: string[]; channel: "EMAIL" | "SLACK"; active: boolean }[]
  ) {
    return this.request(api`/api/accounts/${this.config.accountId}/notifications`, undefined, {
      method: "POST",
      body: notifications.map((n) => ({
        notificationKeys: n.notificationKeys,
        recipients: n.recipients,
        channel: n.channel,
        active: n.active,
      })),
    });
  }

  /**
   * Update account general settings (399-430). The body is the whole
   * AccountSettingsInput (9078-9091), so callers send the current values they
   * keep. Only the fields named here are sent.
   */
  async updateAccountSettings(body: {
    name: string;
    ssoEnabled?: boolean;
    ssoMetadataXml?: string;
    ssoValidLoginHours?: number;
  }) {
    const { name, ssoEnabled, ssoMetadataXml, ssoValidLoginHours } = body;
    return this.request(api`/api/accounts/${this.config.accountId}/settings`, undefined, {
      method: "PUT",
      body: { name, ssoEnabled, ssoMetadataXml, ssoValidLoginHours },
    });
  }

  // ── NETWORK POLICIES (CRUD) ───────────────────────────────────────

  /** Get a specific network policy by ID. */
  async getNetworkPolicy(id: string) {
    return this.request(api`/api/network-access-policy/${id}`);
  }

  /**
   * Create a network access policy for the account (3724-3758). The body is
   * NetworkPolicyInput; only its fields are sent.
   */
  async createNetworkPolicy(body: NetworkPolicyInput) {
    const { name, allowedRules, blockedRules } = body;
    return this.request(api`/api/network-access-policy/${this.config.accountId}`, undefined, {
      method: "POST",
      body: { name, allowedRules, blockedRules },
    });
  }

  /**
   * Update a network access policy (3636-3723). The body is the whole
   * NetworkPolicyInput, so callers send the current values they keep; only
   * its fields are sent.
   */
  async updateNetworkPolicy(id: string, body: NetworkPolicyInput) {
    const { name, allowedRules, blockedRules } = body;
    return this.request(api`/api/network-access-policy/${id}`, undefined, {
      method: "PUT",
      body: { name, allowedRules, blockedRules },
    });
  }

  /** Delete a network access policy. */
  async deleteNetworkPolicy(id: string) {
    return this.request(api`/api/network-access-policy/${id}`, undefined, {
      method: "DELETE",
    });
  }

  /** Assign a member (datastore or management) to a network access policy. */
  async assignNetworkPolicyMember(id: string, type: "management" | "datastore", memberId: string) {
    return this.request(
      api`/api/network-access-policy/assign/${id}/${type}/${memberId}`,
      undefined,
      { method: "POST" }
    );
  }

  // ── SERVICE ACCOUNT ROLES ─────────────────────────────────────────

  /** Get roles assigned to a service account. */
  async getServiceAccountRoles(id: string) {
    return this.request(api`/api/service-accounts/${id}/roles`);
  }

  /** Assign a role to a service account. */
  async setServiceAccountRole(id: string, roleId: string) {
    return this.request(api`/api/service-accounts/${id}/roles/${roleId}`, undefined, {
      method: "PUT",
    });
  }

  // ── USER ADMIN OPS ────────────────────────────────────────────────

  /**
   * Set a user's access settings: PUT /api/users/{id}/access-settings (spec
   * 4399-4431) with AccessSettingsDto, whose only field is
   * temporaryCredentialsExpirationTime (ExpirationTimeDto, 8882-8908).
   */
  async updateUserAccessSettings(id: string, body: {
    temporaryCredentialsExpirationTime: { value: number; timeframe: string };
  }) {
    const { value, timeframe } = body.temporaryCredentialsExpirationTime;
    return this.request(api`/api/users/${id}/access-settings`, undefined, {
      method: "PUT",
      body: { temporaryCredentialsExpirationTime: { value, timeframe } },
    });
  }

  /** Update custom attributes for a user (key-value pairs). */
  async updateUserCustomAttributes(id: string, attributes: Record<string, unknown>) {
    return this.request(api`/api/users/${id}/attributes/custom`, undefined, {
      method: "PUT",
      body: attributes,
    });
  }

  /** Reset MFA for a user. */
  async resetUserMFA(id: string) {
    return this.request(api`/api/users/${id}/reset-mfa`, undefined, {
      method: "DELETE",
    });
  }

  /** Send activation email to a user. */
  async sendActivationMail(id: string) {
    return this.request(api`/api/users/${id}/send-activation-mail`, undefined, {
      method: "PUT",
    });
  }

  /** Toggle password login on/off for a user. */
  async togglePasswordLogin(id: string) {
    return this.request(api`/api/users/${id}/toggle-password-login`, undefined, {
      method: "PUT",
    });
  }

  // ── ASSET RESET ───────────────────────────────────────────────────

  /** Reset all classification tags on an asset to defaults. */
  async resetAssetClassification(assetId: string) {
    return this.request(api`/api/v1/asset/${assetId}/reset`, undefined, {
      method: "PUT",
    });
  }

  // ── DATA STORE ADVANCED OPS ───────────────────────────────────────

  /** Generate a custom ingress port for a data store. */
  async generateDataStoreIngressPort(id: string) {
    return this.request(api`/api/v1/datastore/${id}/generate-custom-ingress-port`);
  }

  /** Update the identity provider for a data store. */
  async updateDataStoreIdentityProvider(id: string, identityProviderId: string) {
    return this.request(api`/api/v1/datastore/${id}/identity-provider`, { identityProviderId }, {
      method: "PUT",
    });
  }

  // ── IDP GROUPS ────────────────────────────────────────────────────

  /** Get a specific IdP group by ID. */
  async getIdpGroup(id: string) {
    return this.request(api`/api/v1/groups/${id}`);
  }

  // ── ACCESS REQUESTS BY DATASET ────────────────────────────────────

  /**
   * One dataset's access requests: GET /api/data-access-request (spec
   * 928-984). parentId is required and must be the dataset's data policy ID
   * (getDatasetDataPolicyId), not the dataset ID. 5 per page unless pageSize
   * is set.
   */
  async listDatasetAccessRequests(params: {
    parentId: string;
    page?: number;
    pageSize?: number;
    search?: string;
  }) {
    return this.request(api`/api/data-access-request`, {
      parentId: params.parentId,
      page: params.page,
      pageSize: params.pageSize,
      search: params.search,
    });
  }

  // ── TAXONOMY REMOVE-FROM-LOCATIONS ───────────────────────────────

  /** Remove a custom classifier from all locations it's associated with (without deleting it). */
  async removeCustomClassifierFromLocations(id: string) {
    return this.request(api`/api/v1/taxonomy/custom/remove-from-locations/${id}`, undefined, {
      method: "DELETE",
    });
  }

  /** Remove a Satori built-in classifier from all locations it's associated with. */
  async removeSatoriClassifierFromLocations(id: string) {
    return this.request(
      api`/api/v1/taxonomy/satori/remove-from-locations/${id}`,
      this.withAccount(),
      { method: "DELETE" }
    );
  }
}

// ── Inventory and taxonomy request types (docs/satori_api_052026.yaml) ──

/** The assetType enum of the inventory endpoints (search, direct-children)
 * and of NodeLocationDto.type. */
export const ASSET_TYPES = [
  "TABLE",
  "COLUMN",
  "SEMANTIC_MODEL",
  "REPORT",
  "DASHBOARD",
  "DATABASE",
  "SCHEMA",
  "JSON_PATH",
  "WAREHOUSE",
  "ENDPOINT",
  "TYPE",
  "FIELD",
  "EXTERNAL_LOCATION",
  "CATALOG",
  "BUCKET",
  "OBJECT",
  "COLLECTION",
  "VIEW",
  "ACCOUNT_ROLE",
  "SHARED_DB",
] as const;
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

export const CLASSIFIER_TYPES = ["SATORI_BASED", "CUSTOM", "NON_AUTOMATIC"] as const;
export const CLASSIFIER_FIELD_TYPES = ["ANY", "TEXT", "NUMERIC", "DATE"] as const;

/** ClassifierConfig. */
export interface ClassifierConfig {
  type?: (typeof CLASSIFIER_TYPES)[number];
  fieldNamePattern?: string;
  satoriBaseClassifierId?: string;
  fieldType?: (typeof CLASSIFIER_FIELD_TYPES)[number];
  values?: { values?: string[]; caseInsensitive?: boolean; regex?: boolean };
  additionalSatoriCategoriesToTag?: string[];
}

/** ClassifierScopeInput; includeLocations are DataStoreLocationInput
 * (locationPath as NodeLocationDto parts; the deprecated location is not used). */
export interface ClassifierScopeInput {
  datasetIds?: string[];
  includeLocations?: Array<{
    dataStoreId?: string;
    locationPath?: Array<{ name?: string; type?: AssetType }>;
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

// ── Audit log (data-flow) and export request types (docs/satori_api_052026.yaml) ──

/** The actionTypesFilter enum of the data-flow endpoints (e.g. 2540, 1697). */
export const DATA_FLOW_ACTION_TYPES = [
  "ACTION_NONE",
  "ACTION_ALERT",
  "ACTION_BLOCK",
  "ACTION_MASK",
  "ACTION_REQUEST_BLOCK",
  "ACTION_ROW_FILTER",
  "ACTION_ORCH_MASK_POLICY_EXECUTED",
  "ACTION_ORCH_ROW_FILTER_POLICY_EXECUTED",
] as const;
export type DataFlowActionType = (typeof DATA_FLOW_ACTION_TYPES)[number];

/** The governedQueries enum of the data-flow endpoints. */
export const GOVERNED_QUERY_TYPES = ["GOVERNED", "UNGOVERNED"] as const;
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

function exportPage(params: ExportPage): Record<string, unknown> {
  return { page: params.page, pageSize: params.pageSize };
}

// ── Masking and security policy request types (docs/satori_api_052026.yaml) ──

/** MaskConfig.type and MaskConfigProperties.type (10291-10370). */
export const MASK_TYPES = [
  "TRUNCATE",
  "TRUNCATE_END",
  "REPLACE_CHAR",
  "REPLACE_STRING",
  "HASH",
  "EMAIL_PREFIX",
  "EMAIL_SUFFIX",
  "EMAIL_FULL",
  "EMAIL_HASH",
  "CREDIT_CARD_PREFIX",
  "CREDIT_CARD_FULL",
  "CREDIT_CARD_HASH",
  "IP_SUFFIX",
  "IP_FULL",
  "IP_HASH",
  "DATE_YEAR_ONLY",
  "DATE_1970_AGAIN",
  "NO_ACTION",
  "REDACT",
  "NUMBER_ZERO",
  "NUMBER_ROUND",
  "TRANSFORM",
  "SQL_FUNCTION",
] as const;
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
export const DATA_ACCESS_IDENTITY_TYPES = [
  "USER",
  "DB_USER",
  "GROUP",
  "IDP_GROUP",
  "DATABRICKS_GROUP",
  "DATABRICKS_SERVICE_PRINCIPAL",
  "SNOWFLAKE_ROLE",
  "SNOWFLAKE_ACCOUNT_NAME",
  "SNOWFLAKE_DATABASE_ROLE",
  "CEL",
  "EVERYONE",
] as const;

/** DataFilterCriteria.condition (10554-10563). */
export const DATA_FILTER_CONDITIONS = ["IS", "IS_NOT"] as const;

/** DataFilterValues.type (10580-10595). */
export const DATA_FILTER_VALUE_TYPES = ["STRING", "NUMERIC", "CEL", "SQL", "ANY_VALUE", "ALL_OTHER_VALUES"] as const;

/** DataFilterDefaultValues.type (10564-10579). */
export const DATA_FILTER_DEFAULT_TYPES = ["STRING", "NUMERIC", "CEL", "SQL", "NO_VALUE", "ALL_OTHER_VALUES"] as const;

/** MaskingActionInput.type (10635-10645); ApplyMaskingProfileInput is its only subtype (10506). */
export const MASKING_ACTION_TYPES = ["APPLY_MASKING_PROFILE"] as const;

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
