/**
 * Admin: DACs, DAC tokens and packages, service accounts and network access
 * policies.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export declare function registerAdminInfraTools(server: ToolRegistrar, client: SatoriClient): void;
