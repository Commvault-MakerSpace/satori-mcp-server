/**
 * End-user: catalog discovery, my-access views, credentials, and access requests.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export declare function registerUserCatalogTools(server: ToolRegistrar, client: SatoriClient): void;
/** Datasets with a pending request whose details are read, at most. */
export declare const PENDING_DATASET_CAP = 25;
/** Dataset detail calls in flight at once. */
export declare const PENDING_CONCURRENCY = 5;
/** Datasets read in the one call that looks for pending requests. */
export declare const PENDING_LIST_PAGE_SIZE = 50;
/** Past requests read in one call (the API's default page size is 5). */
export declare const HISTORY_PAGE_SIZE = 50;
/** The signed-in user as far as it could be determined; either part may be unknown. */
export interface Caller {
    id: string | null;
    email: string | null;
}
export interface PendingRequest {
    datasetId: string;
    datasetName?: string;
    requestId?: string;
    message?: string;
    purpose?: string;
}
/**
 * True only when the record provably names the caller as its requester.
 *
 * Spec (docs/satori_api_052026.yaml):
 * - user is a plain string on DataAccessRequestOutput only (9324-9325), the
 *   record GET /api/data-access-request/{id} returns, and the only field of
 *   its own that names a person (the endpoint's description lists "the user
 *   name" among what it returns, 874-876). When it is present it
 *   decides alone: it counts when it equals the caller's email or user id,
 *   and a user field naming anyone else (or not a string at all) means the
 *   record isn't the caller's, whatever identity says.
 * - identity is a DataAccessIdentityOutput {identityType, identity, id,
 *   displayName} (9012-9034). On DataAccessRequestOutput it comes from
 *   DataAccessRuleOutput through allOf (9318-9319, 13450-13451), so it names
 *   who the access is for, not necessarily who asked. It is the only
 *   requester field on DataAccessRequestOverviewOutput, the by-account-id
 *   record (9405-9406), so it is used only when user is absent or blank. It
 *   counts when its type is USER and its identity is the caller's email.
 *
 * Emails are compared with normalizeEmail (ASCII-only case folding).
 * Anything else is not the caller's: another user, a group or role identity,
 * or a record with no requester fields at all.
 */
export declare function isRequestedBy(record: unknown, caller: Caller): boolean;
