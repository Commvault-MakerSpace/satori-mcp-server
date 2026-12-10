/**
 * End-user: direct SQL execution with the JIT access gate, and the guided session.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export interface UserQueryOptions {
    /** Accept only read statements and run them read-only (SATORI_SQL_READ_ONLY). */
    readOnlySql: boolean;
}
export declare function registerUserQueryTools(server: ToolRegistrar, client: SatoriClient, { readOnlySql }?: UserQueryOptions): void;
