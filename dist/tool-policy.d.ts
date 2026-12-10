/**
 * Tool policy: one place where every tool is registered, so the rules apply
 * to all of them.
 *
 * - Each tool has a policy entry (scope, effect, idempotency). A tool without
 *   one fails startup, and the tests check the table against the modules.
 * - Admin tools that change anything are registered only when
 *   SATORI_ENABLE_ADMIN_WRITES is true. Without it the agent can't see them.
 *   Data consumers' self-service actions (requesting access, cancelling a
 *   request, rotating their own credentials) stay available.
 * - MCP annotations (readOnlyHint, destructiveHint, idempotentHint,
 *   openWorldHint) come from the table.
 * - Results are redacted (secret-named fields), capped (per value and in
 *   total) and, for tools that return other people's text, marked as data.
 * - Calls are rate-limited per class, and the MCP request's AbortSignal is
 *   carried to every Satori API call the handler makes.
 * - A tool that changes something refuses an argument that carries one of
 *   this server's display markers (a value shortened or redacted for
 *   display), so a value copied from a result is never written back cut.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
/** The registration surface the tool modules use. */
export type ToolRegistrar = Pick<McpServer, "tool">;
export type ToolScope = "admin" | "self" | "auth" | "query";
export type ToolEffect = "read" | "write" | "destructive";
export interface ToolPolicy {
    scope: ToolScope;
    effect: ToolEffect;
    idempotent: boolean;
}
/**
 * Every tool's policy. scope: admin = Satori administration; self = a data
 * consumer acting on their own access; auth = sign-in; query = running SQL.
 * effect: read changes nothing; write creates or changes state but takes no
 * access, data, protection or stored credentials away (MCP's destructiveHint
 * false means "only additive updates"); destructive removes access or data,
 * or resets or rejects something. So is every update that can, given a
 * value, remove access, data, protection (masking, row-level security,
 * blocked network ranges, a rule's security policies) or stored credentials:
 * one that replaces a whole list, lowers or ends access, or re-points what a
 * policy or classification applies to.
 * Write and destructive differ only in the destructiveHint annotation: the
 * admin-write gate, the rate limits and the result notes treat them alike.
 */
export declare const TOOL_POLICIES: Record<string, ToolPolicy>;
/**
 * Tools that change state but whose results still carry text written by other
 * people (request messages, approver notes). Every read tool and
 * user_execute_query get the data notice anyway; see carriesThirdPartyText.
 */
export declare const THIRD_PARTY_TEXT_TOOLS: Set<string>;
/** Read tools whose results are written entirely by this server. */
export declare const NO_DATA_NOTICE_TOOLS: Set<string>;
/**
 * Read tools whose result an update copies a whole list from, as the
 * update's description says: the update, which replaces the list it is
 * given, and what to do instead of passing back a list from a cut result.
 * A result of these cut to fit the output limit says so in its note: the
 * read has no paging, so the rest of the list can't be read with it, and
 * passing what was shown would remove the entries left out.
 */
export declare const LIST_SOURCE_READS: Record<string, {
    update: string;
    instead: string;
}>;
/**
 * The parts of an update's arguments that keep their current value when a
 * call leaves them out, by tool, as each tool's description says: the update
 * reads the object first and sends back what the call leaves out (or, where
 * it can't read a current value, changes nothing and says what to pass). A
 * part is a top-level argument, or a field of one that the update keeps on
 * its own: a security policy's profiles and their active, rules and maps,
 * and a data store's network policy name and rule lists. No part is inside a
 * list, since a list passed replaces the whole current list with its entries
 * as passed; nor inside an object the update replaces whole (a classifier's
 * scope or config). Arguments that change something when given and nothing
 * when left out, such as addMembers or makePermanent, are not parts. A tool
 * not listed keeps nothing it isn't given: a create, an action, or an update
 * that replaces what it is given. The refusal of display markers names the
 * part to leave out whole (keptPart).
 */
export declare const KEPT_WHEN_LEFT_OUT: Record<string, readonly string[]>;
/**
 * The part of a write's arguments that holds the value at `parts` (keys, and
 * the indexes of list entries) and that the call can leave out whole to keep
 * its current value: the deepest part KEPT_WHEN_LEFT_OUT lists for the tool
 * that holds it. Undefined when none does: the tool keeps nothing it isn't
 * given, or keeps no part that holds this value.
 */
export declare function keptPart(name: string, parts: readonly (string | number)[]): string | undefined;
/**
 * Whether a tool's results can carry text written by other people or stored
 * in the data: rows, names, descriptions, request messages, audited SQL.
 * Every read is assumed to, so a new read tool is covered by default.
 */
export declare function carriesThirdPartyText(name: string): boolean;
/** Field names whose values are never returned (case-insensitive, exact
 * match, so nextPageToken or tokenExpiresAt are kept). */
export declare const SECRET_FIELD_NAMES: Set<string>;
export declare const DATA_NOTICE: string;
/** Deepest nesting walked; anything below is replaced by a placeholder. */
export declare const MAX_RESULT_DEPTH = 64;
/**
 * Top-level fields (case-insensitive) that continue a paged result: Satori's
 * nextPageToken (docs/satori_api_052026.yaml: DataFlowsQueriesOutput,
 * AssetSearchQueryOutput, ResourceQueryPageResponseOutput and
 * LocationHistoryQueryResponseOutput), and the usual other spellings. When
 * entries of a page are cut to fit the output limit, following its token
 * would skip them, so the token is left out.
 */
export declare const CONTINUATION_TOKEN_FIELDS: Set<string>;
export type RateClass = "read" | "write" | "query";
export interface PolicyOptions {
    /** Register admin tools that change state (SATORI_ENABLE_ADMIN_WRITES). */
    allowAdminWrites: boolean;
    /** user_execute_query accepts only read statements (SATORI_SQL_READ_ONLY). */
    readOnlySql: boolean;
    /** Characters returned per tool result before truncation. */
    maxOutputChars: number;
    /** Characters kept per string value inside a result. */
    maxValueChars: number;
    /** Calls allowed per class in any 60-second window. */
    ratePerMinute: Record<RateClass, number>;
    /** Clock, for tests. */
    now?: () => number;
}
export declare const DEFAULT_POLICY_OPTIONS: PolicyOptions;
/** Read the policy settings from the environment. Throws on invalid values. */
export declare function policyOptionsFromEnv(env: NodeJS.ProcessEnv): PolicyOptions;
/** MCP annotations for a tool. */
export declare function annotationsFor(name: string, policy: ToolPolicy, options: PolicyOptions): ToolAnnotations;
/** Whether a tool is registered under these options. */
export declare function isEnabled(policy: ToolPolicy, options: PolicyOptions): boolean;
export declare function rateClassFor(policy: ToolPolicy): RateClass;
/** Sliding-window limiter: at most `limit` calls per class in any 60 s. */
export declare class RateLimiter {
    private limits;
    private now;
    private calls;
    constructor(limits: Record<RateClass, number>, now?: () => number);
    /** Records the call and returns 0, or returns the seconds to wait. */
    take(cls: RateClass): number;
}
/** What this server shows in place of a secret value. */
export declare const REDACTED_MARKER = "[redacted]";
/** What this server shows in place of a part nested deeper than MAX_RESULT_DEPTH. */
export declare const TOO_DEEP_MARKER = "[removed: nested too deeply]";
/**
 * Replace the value of every secret-named field with "[redacted]", whatever
 * its type, cap long strings, and drop anything nested deeper than
 * MAX_RESULT_DEPTH. Returns the new value, the JSON paths that were redacted,
 * how many strings were shortened and their JSON paths, and how many
 * subtrees were dropped.
 */
export declare function sanitizeValue(value: unknown, opts: {
    redact: boolean;
    maxValueChars: number;
}): {
    value: unknown;
    redacted: string[];
    truncated: number;
    shortened: string[];
    tooDeep: number;
};
/**
 * The strings in a tool's arguments that carry one of this server's display
 * markers, so they are not the value Satori holds: a value shortened for
 * display (it contains "… [truncated N characters]"), a part nested too
 * deeply, or a secret shown as "[redacted]" under a secret-named field, where
 * this server puts it (elsewhere "[redacted]" may be a real value, such as a
 * masking replacement). The last two count with spaces around them. Returns
 * each one's path, as a string and as its keys and list indexes, and what
 * it is.
 */
export declare function displayMarkers(args: unknown): DisplayMarker[];
/** A value in a write's arguments that carries a display marker (displayMarkers). */
export interface DisplayMarker {
    /** Its JSON path, as the refusal names it. */
    path: string;
    /** The same path as keys and list indexes. */
    parts: (string | number)[];
    /** What it carries. */
    what: string;
}
/**
 * Where each record of a CSV text ends: the offset just after its line break,
 * or the length of the text for a last record without one. Empty lines are
 * skipped, and a line break inside a quoted field doesn't end a record.
 */
export declare function csvRecordEnds(csv: string): number[];
/**
 * The first `room` characters of a CSV text that is longer, ending after the
 * last whole record that fits, so a quoted field with a line break (SQL in an
 * audit export, say) is never split. A CSV whose quotes don't balance can't
 * be read that way, so it ends at the last line break instead. When no whole
 * record fits, the first `room` characters are returned as they are.
 */
export declare function cutCsv(csv: string, room: number): string;
/**
 * The call a result answers: its arguments, and the names of the tool's
 * parameters when they are known. The truncation note uses them to say which
 * page to ask for next.
 */
export interface CallInfo {
    args?: unknown;
    params?: readonly string[];
}
/**
 * Shorten a JSON result to at most `room` characters and keep it valid JSON,
 * by dropping trailing entries of its largest array (the rows of a query
 * result). Updates a query result's returned and truncated fields to match,
 * and leaves out a continuation token (nextPageToken) once entries are
 * dropped, since following it would skip them. Returns undefined when no
 * array can be shortened enough.
 */
export declare function fitJson(value: unknown, room: number): {
    text: string;
    kept: number;
    total: number;
    field: string;
    droppedTokens: string[];
} | undefined;
interface TextContent {
    type: "text";
    text: string;
}
/** A tool's result, as the policy layer takes and returns it. */
export interface ToolResult {
    content: Array<TextContent | {
        type: string;
        [k: string]: unknown;
    }>;
    isError?: boolean;
    [k: string]: unknown;
}
/**
 * Apply redaction, value caps, the total cap and the data notice to a result.
 * The notes count toward the total cap, so a result never returns more than
 * maxOutputChars characters, however many of its items are cut, as long as
 * the cap is longer than the notes that can't be cut (redaction and
 * shortened values, each naming up to 10 paths of up to 200 characters,
 * parts nested too deep, the data notice and the shortest truncation note,
 * under 6,000 characters together; SATORI_MAX_OUTPUT_CHARS is at least
 * 10,000). `call` is the call the result answers; when a page is cut, the
 * note uses its paging arguments to say which page to ask for next.
 */
export declare function shapeResult(name: string, result: ToolResult, options: PolicyOptions, call?: CallInfo): ToolResult;
/**
 * Wrap an McpServer so every tool registered through it gets its policy.
 * Returns the registrar to pass to the register*Tools functions, and the
 * names of tools that were left out (admin writes when they're disabled).
 */
export declare function createPolicyRegistrar(server: Pick<McpServer, "registerTool">, options: PolicyOptions): {
    registrar: ToolRegistrar;
    registered: string[];
    disabled: string[];
};
export {};
