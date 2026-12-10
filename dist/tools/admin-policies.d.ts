/**
 * Admin: security policies and masking profiles.
 *
 * The create and update bodies are typed after the spec's input objects
 * (MaskProfileInput, SecurityPolicyInput), enums included, with strict objects
 * so a misspelled key is refused instead of dropped. The updates are
 * read-modify-write: each PUT replaces the whole object, so the object is read
 * first and what the caller leaves out is sent back as Satori returned it. A
 * current value that can't be sent back as it is stops the update.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export declare function registerAdminPoliciesTools(server: ToolRegistrar, client: SatoriClient): void;
