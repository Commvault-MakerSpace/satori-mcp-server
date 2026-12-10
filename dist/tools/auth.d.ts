/**
 * Authentication tools — registered for every persona.
 *
 * Sign-in at runtime is OAuth only. Secrets (Personal Access Tokens,
 * service-account keys) are read from the server's environment and are never
 * accepted as tool arguments, so they don't pass through the conversation.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export declare function registerAuthTools(server: ToolRegistrar, client: SatoriClient): void;
