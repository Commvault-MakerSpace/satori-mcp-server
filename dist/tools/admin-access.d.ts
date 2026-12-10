/**
 * Admin: access rules (request/self-service/instant), approvals, and JIT grants.
 *
 * Rule updates are read-modify-write: the rule is read first and every setting
 * the caller leaves out is carried over from it, so an edit can't silently make
 * access permanent, stop revoking unused access, unsuspend the rule, or drop
 * policies or approvers. A current setting that can't be read stops the update
 * until the caller passes it. JIT grants always carry an expiry of at most
 * MAX_JIT_HOURS; Satori must confirm it after the grant is created (in the
 * future, and no later than requested) or the grant is removed again. An
 * instant access rule's expiration can't be moved more than MAX_JIT_HOURS from
 * now either.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
/** Longest JIT grant, in hours. Also the furthest an instant access rule's
 * expiration can be moved from now with admin_update_instant_access. */
export declare const MAX_JIT_HOURS = 72;
export declare function registerAdminAccessTools(server: ToolRegistrar, client: SatoriClient): void;
