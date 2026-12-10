/**
 * Admin: users, groups, service accounts, identity providers, and SAML certificates.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export interface AdminIdentityOptions {
    /** SATORI_SECRET_OUTPUT_DIR: where new service account keys are written. */
    secretOutputDir?: string;
}
export declare function registerAdminIdentityTools(server: ToolRegistrar, client: SatoriClient, options?: AdminIdentityOptions): void;
