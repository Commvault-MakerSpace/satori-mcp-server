/**
 * Admin: account settings, data portal configuration, theme, and notifications.
 *
 * The two settings updates are PUTs of a whole object (AccountSettingsInput,
 * AccountDataPortalSettingsDto), so they read the account first
 * (GET /api/accounts/{id}, AccountOutput) and send back what the caller
 * leaves out. A setting the account record doesn't show is taken as not set,
 * except where the record or another read shows it must exist: SSO that is on
 * needs its SAML metadata, and the predefined purposes and default purpose
 * are checked against their own endpoint. Then the update stops instead. A
 * call that sets the purposes or the default purpose also stops if the
 * default would not be one of the purposes.
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export declare function registerAdminAccountTools(server: ToolRegistrar, client: SatoriClient): void;
