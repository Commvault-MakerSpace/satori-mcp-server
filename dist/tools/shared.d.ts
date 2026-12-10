/**
 * Shared helpers for tool registration: zod parameter fragments, the paging
 * text of the list tools' descriptions, the error wrapper that converts
 * thrown errors into MCP error results, the approver argument and merge used
 * by the access-request rules and the datasets, the data store locations of
 * datasets and custom classifiers, the network policy rules of network
 * policies and data stores, the time window check, the quoting of Satori's
 * values in this server's errors and notes, the read that starts every
 * read-modify-write update, and the profile-name update that the admin and
 * user profile tools share.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import { z } from "zod";
import { DATA_STORE_TYPES, APPROVER_TYPES, type ApproverIdentity, type DataStoreLocationInput, type NetworkPolicyInput, type NetworkPolicyRule, type SatoriClient } from "../satori-client.js";
/** Largest int32: page and pageSize are int32 on every list endpoint of the spec. */
export declare const INT32_MAX = 2147483647;
/**
 * Paging of the list endpoints. In the spec page is a zero-based int32 that
 * defaults to 0, and pageSize an int32 that defaults to 5 on every list
 * endpoint but the audit log query (e.g. GET /api/v1/dataset, /api/users,
 * /api/v1/datastore). What count holds isn't the same on every endpoint
 * (GET .../direct-children counts the total only when asked to), so the
 * pageSize description doesn't say; a tool whose count is the total says so
 * in its description (pagedList).
 */
export declare const pageParams: {
    page: z.ZodOptional<z.ZodNumber>;
    pageSize: z.ZodOptional<z.ZodNumber>;
};
/**
 * How to read on from a page that the policy layer cut to fit the output
 * limit (src/tool-policy.ts), for the descriptions of the tools that page by
 * number. Such a page is shorter than Satori sent it, so it looks like the
 * last, and page + 1 skips the entries cut from it. Its note gives the page
 * and pageSize that read on; where no smaller page can, it says why, and then
 * to narrow the request if the tool takes something that narrows it, or else
 * where to view the rest (the Satori console or data portal).
 */
export declare const CUT_PAGE_HELP: string;
/**
 * How the spec's page/pageSize lists are paged (int32, defaults 0 and 5), for
 * tool descriptions.
 */
export declare function pagedList(what: string): string;
export declare const searchParam: {
    search: z.ZodOptional<z.ZodString>;
};
/**
 * An optional time window in epoch milliseconds (int64 in the spec). The tool
 * runs checkWindow on it before anything is sent.
 */
export declare const timeParams: {
    from: z.ZodOptional<z.ZodNumber>;
    to: z.ZodOptional<z.ZodNumber>;
};
export { DATA_STORE_TYPES, APPROVER_TYPES };
export type Json = Record<string, unknown>;
export declare function isRecord(v: unknown): v is Json;
/** Throw an error whose message the tool returns as it is. */
export declare function fail(message: string): never;
/** Longest value from Satori's answer that an error or a note of this server repeats. */
export declare const MAX_QUOTED_CHARS = 80;
/**
 * A value from Satori's answer as this server's own errors and notes repeat
 * it: on one line (control characters, NEL and the Unicode line and paragraph
 * separators become a space), cut to max characters with an ellipsis, and
 * JSON-quoted. Satori's records hold text that people write (group names,
 * purposes) and that can say anything, so a value is never repeated whole and
 * always reads as a quoted value, not as part of the server's own sentence.
 */
export declare function quoteServerValue(v: unknown, max?: number): string;
/**
 * Check a time window in epoch milliseconds before it is sent: a from or to
 * that looks like seconds is refused, and so is a from later than to when
 * both are given. Fills in nothing.
 */
export declare function checkWindow(from: number | undefined, to: number | undefined): void;
/** Refuse a window whose from is later than its to (checkWindow does this when both are given). */
export declare function refuseEmptyWindow(from: number, to: number): void;
/** How many of the entries an update drops or adds its result lists. */
export declare const MAX_LISTED_ENTRIES = 50;
/** Entries of a list as a write's result reports them: how many, and the first MAX_LISTED_ENTRIES. */
export interface ListedEntries {
    count: number;
    first: unknown[];
}
/** Entries as a write's result reports them. */
export declare function listedEntries(entries: readonly unknown[]): ListedEntries;
/**
 * The entries of before that after doesn't have, compared by key, as a
 * write's result reports them (each shown as show gives it).
 */
export declare function droppedEntries<T>(before: readonly T[], after: readonly T[], key: (x: T) => string, show?: (x: T) => unknown): ListedEntries;
/**
 * The sentence for an update's description about a list it replaces whole:
 * a list read from a result that was cut to fit this server's output limit is
 * not complete, and passing it back would remove what the cut left out.
 */
export declare function cutListWarning(lists: string, readTool: string): string;
/**
 * What each approver type takes, for the approvers of the access request
 * rules and the datasets. GroupApproverIdentity and DirectoryApproverIdentity
 * are both { id } with no description (11771-11816), so which kind of group
 * each takes is left to the existing approvers or the user.
 */
export declare const APPROVERS_HELP: string;
/**
 * An array of ApproverIdentity (User/Group/Directory/ManagerApproverIdentity,
 * 11771-11816). The spec's reads list approvers in the same shape
 * (DataSetOutput and DataAccessRequestRuleOutput list ApproverIdentity), so
 * it has no output-only keys to accept: a key other than type and id is
 * refused, not dropped, as in the other request objects, and the error names
 * the key and the approver. The JSON Schema says so (additionalProperties:
 * false). A tool that describes the list itself keeps APPROVERS_HELP in its
 * own description.
 */
export declare const approversArg: z.ZodArray<z.ZodObject<{
    type: z.ZodEnum<{
        USER: "USER";
        GROUP: "GROUP";
        DIRECTORY: "DIRECTORY";
        MANAGER: "MANAGER";
    }>;
    id: z.ZodOptional<z.ZodString>;
}, z.core.$strict>>;
export type ApproverArg = ApproverIdentity;
/** ApproverIdentity is {type, id} (11619-11630, 11771-11816), and
 * ManagerApproverIdentity (11805-11808) has no id: an id on a MANAGER
 * approver, or any other key a current approver read back has (the spec's
 * reads list none, but a live answer may), is not sent back. Works on
 * unchecked records too, for comparing before and after in the form the
 * update sends. */
export declare function approverFields(a: Json | ApproverIdentity): Json;
/** An approver as the ApproverIdentity the API takes: its type, and its id
 * unless it is MANAGER, whose subtype has none (11805-11808). */
export declare function approverIdentity(a: ApproverIdentity): ApproverIdentity;
/** A list of approvers as the ApproverIdentity list to send. Without its id
 * every MANAGER approver is the same { type: "MANAGER" }, so one is sent
 * however many are listed, at the place of the first. */
export declare function approverIdentities(list: readonly ApproverIdentity[]): ApproverIdentity[];
/**
 * The approvers to send in a read-modify-write update: the requested ones, or
 * the current ones, as ApproverIdentity (approverIdentities). None currently:
 * left out. Current approvers that can't be sent back as they are stop the
 * update.
 */
export declare function mergeApprovers(label: string, cur: Json, requested: ApproverArg[] | undefined): ApproverIdentity[] | undefined;
/**
 * A copy without null values. Satori's answers carry null for fields that are
 * not set, and a null field and a missing one mean the same in a request
 * body, so a value copied from a read is checked and sent without its nulls.
 */
export declare function withoutNulls(v: unknown): unknown;
/**
 * DataStoreLocationInput (11873-11890), the location of a dataset
 * (DataSetInput) and of a custom classifier's scope (ClassifierScopeInput).
 * Unknown keys are refused, not dropped: a dropped location_path or a
 * misspelled key would otherwise leave { dataStoreId } alone, which is the
 * whole data store. location is the deprecated AbstractLocationDto, checked
 * per subtype (legacyLocationCheck) and sent only when there is no
 * locationPath, as a location Satori returns may still carry it.
 * DatasetLocationOutput (11753-11770) has the same fields, so a location
 * copied from a read is accepted as it is: a null locationPath, path part type
 * or location counts as left out (locationInput).
 */
export declare const locationArg: z.ZodObject<{
    dataStoreId: z.ZodString;
    locationPath: z.ZodOptional<z.ZodNullable<z.ZodArray<z.ZodObject<{
        name: z.ZodString;
        type: z.ZodOptional<z.ZodNullable<z.ZodEnum<{
            TABLE: "TABLE";
            COLUMN: "COLUMN";
            SEMANTIC_MODEL: "SEMANTIC_MODEL";
            REPORT: "REPORT";
            DASHBOARD: "DASHBOARD";
            DATABASE: "DATABASE";
            SCHEMA: "SCHEMA";
            JSON_PATH: "JSON_PATH";
            WAREHOUSE: "WAREHOUSE";
            ENDPOINT: "ENDPOINT";
            TYPE: "TYPE";
            FIELD: "FIELD";
            EXTERNAL_LOCATION: "EXTERNAL_LOCATION";
            CATALOG: "CATALOG";
            BUCKET: "BUCKET";
            OBJECT: "OBJECT";
            COLLECTION: "COLLECTION";
            VIEW: "VIEW";
            ACCOUNT_ROLE: "ACCOUNT_ROLE";
            SHARED_DB: "SHARED_DB";
        }>>>;
    }, z.core.$strict>>>>;
    location: z.ZodOptional<z.ZodNullable<z.ZodObject<{
        type: z.ZodEnum<{
            RELATIONAL_LOCATION: "RELATIONAL_LOCATION";
            MYSQL_LOCATION: "MYSQL_LOCATION";
            ATHENA_LOCATION: "ATHENA_LOCATION";
            MONGO_LOCATION: "MONGO_LOCATION";
            S3_LOCATION: "S3_LOCATION";
            DATABRICKS_LOCATION: "DATABRICKS_LOCATION";
            DATABRICKS_EXTERNAL_LOCATION: "DATABRICKS_EXTERNAL_LOCATION";
            GRAPHQL_LOCATION: "GRAPHQL_LOCATION";
            SNOWFLAKE_WAREHOUSE_LOCATION: "SNOWFLAKE_WAREHOUSE_LOCATION";
            ASSET_LOCATION: "ASSET_LOCATION";
        }>;
    }, z.core.$loose>>>;
}, z.core.$strict>;
/** The location format, for the descriptions of the tools that take locations. */
export declare const LOCATION_FORMAT_HELP: string;
/**
 * A location in the DataStoreLocationInput shape (11873-11890), from a read
 * (DatasetLocationOutput, 11753-11770) or from the caller, or undefined if it
 * can't be sent back as it is. Path parts keep only name and type. The
 * deprecated location field is sent only when there is no locationPath, so a
 * location never silently widens to its whole data store, and without its
 * null fields.
 */
export declare function locationInput(loc: unknown): DataStoreLocationInput | undefined;
/**
 * What a location is, for comparing the locations before and after an
 * update: its data store and its path's names (a part's type, which Satori
 * can work out, aside), or its deprecated location, or the whole data store.
 */
export declare function locationKey(loc: DataStoreLocationInput): string;
/**
 * NetworkPolicyRule (10474-10482): IPRange items are { ipRange } (10425).
 * Strict: a misspelled key would be dropped, and the rules passed replace a
 * whole list. A rule needs at least one range: one without would allow or
 * block nothing. note may be null, as Satori shows a rule without one; null
 * is sent as left out (networkRuleBody).
 */
export declare const networkRuleArg: z.ZodObject<{
    ipRanges: z.ZodArray<z.ZodObject<{
        ipRange: z.ZodString;
    }, z.core.$strict>>;
    note: z.ZodOptional<z.ZodNullable<z.ZodString>>;
}, z.core.$strict>;
/** A caller's rule (checked by networkRuleArg) as NetworkPolicyRule: ipRanges, and note unless it is null. */
export declare function networkRuleBody(r: z.infer<typeof networkRuleArg>): NetworkPolicyRule;
export declare const NETWORK_POLICY_FIELDS: readonly ["name", "allowedRules", "blockedRules"];
export type NetworkPolicyField = (typeof NETWORK_POLICY_FIELDS)[number];
/**
 * NetworkPolicyInput (10483-10495) for an update, field by field: each of
 * name, allowedRules and blockedRules the caller gives replaces that field
 * (a list given replaces the whole list, [] empties it), and each one left
 * out is kept as the current policy has it, in the input shape. current()
 * gives the current policy (NetworkPolicyOutput, or a data store's
 * NetworkPolicyMinimalOutput), or undefined when there is none; it is called
 * only for a field the caller leaves out. A current value that isn't set is
 * left out; one that can't be sent back as it is stops the update
 * (unreadable).
 */
export declare function mergeNetworkPolicy(given: {
    name?: string;
    allowedRules?: NetworkPolicyRule[];
    blockedRules?: NetworkPolicyRule[];
}, current: () => Json | undefined, unreadable: (field: NetworkPolicyField) => never): NetworkPolicyInput;
/**
 * For each rule list the caller passes (allowedRules, blockedRules), the
 * address ranges of the current list that the new list doesn't cover, keyed
 * by prefix plus the list's name: what is no longer allowed or blocked. A
 * current list that can't be read is left out of this summary (the update
 * itself doesn't need it).
 */
export declare function droppedRuleRanges(given: {
    allowedRules?: NetworkPolicyRule[];
    blockedRules?: NetworkPolicyRule[];
}, current: () => Json | undefined, prefix?: string): Record<string, ListedEntries>;
/**
 * Read the object an update applies to. Any failure, or an answer that is not
 * a record with an id or a name (an empty 2xx body comes back as
 * { success, status }), stops the update before anything is written.
 */
export declare function readForUpdate(read: () => Promise<unknown>, label: string, listTool: string): Promise<Json>;
/**
 * Change a user's names: PUT /api/users/{id}/profile. UserProfileInput
 * requires both firstName and lastName, each at least one character
 * (11117-11128), so a name the caller leaves out is read and sent back as it
 * is. It is read from the user's record (GET /api/users/{id}, UserResourceDto,
 * 4032-4086 and 10926-10994). With ownProfile (the signed-in user changing
 * their own names), the caller's own profile is read first: GET
 * /api/users/me/profile, the Satori CLI's endpoint, which data consumers can
 * read but which isn't in the spec; data consumers usually can't read
 * /api/users/{id}. A read counts only when its record is the user's (see
 * recordsOfUser) and carries the name as a non-empty string. Nothing is sent
 * when neither name is given (refused before the user is resolved), or when
 * no read gives the name. Used by admin_update_user_profile and
 * user_update_profile.
 */
export declare function updateProfileNames(client: SatoriClient, resolveUserId: () => Promise<string>, given: {
    firstName?: string;
    lastName?: string;
}, label: string, options?: {
    ownProfile?: boolean;
}): Promise<unknown>;
/**
 * Run an admin-catalog read, falling back to its data-portal equivalent when a
 * user token is rejected — data consumers can't read /api/v1/dataset or
 * /api/v1/datastore, but the portal's access-details views cover the same data.
 */
export declare function withPortalFallback<T>(client: SatoriClient, adminRead: () => Promise<T>, portalRead: () => Promise<T>): Promise<T>;
export declare function safeCall(fn: () => Promise<unknown>): Promise<{
    content: {
        type: "text";
        text: string;
    }[];
    isError?: undefined;
} | {
    content: {
        type: "text";
        text: string;
    }[];
    isError: boolean;
}>;
