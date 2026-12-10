#!/usr/bin/env node
/**
 * Satori Data Governance MCP Server (JIT access flow, self-scoped user tools)
 *
 * Usage — service account (admin / headless):
 *   SATORI_BASE_URL=https://app.satoricyber.com \
 *   SATORI_SERVICE_ACCOUNT_ID=your-id \
 *   SATORI_SERVICE_ACCOUNT_KEY=your-key \
 *   SATORI_ACCOUNT_ID=your-account-id \
 *   SATORI_PERSONA=admin \
 *   node dist/index.js
 *
 * Usage — user token (analyst / end-user):
 *   SATORI_BASE_URL=https://app.satoricyber.com \
 *   SATORI_ACCOUNT_ID=your-account-id \
 *   SATORI_USER_TOKEN=<bearer token or PAT> \
 *   SATORI_PERSONA=user \
 *   node dist/index.js
 *
 * Usage — interactive auth (no credentials at startup):
 *   SATORI_BASE_URL=https://app.satoricyber.com \
 *   SATORI_ACCOUNT_ID=your-account-id \
 *   node dist/index.js
 *   → then call user_login in the conversation
 *
 * Persona modes:
 *   admin  — sign-in and admin tools (security/compliance team)
 *   user   — sign-in and end-user tools (analysts/data scientists)
 *   both   — all of them (the default)
 * Admin tools that change Satori are registered only with
 * SATORI_ENABLE_ADMIN_WRITES=true.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { SatoriClient, normalizeBaseUrl, pathSegment } from "./satori-client.js";
import { registerAuthTools } from "./tools/auth.js";
import { registerAdminAuditTools } from "./tools/admin-audit.js";
import { registerAdminAccessTools } from "./tools/admin-access.js";
import { registerAdminPoliciesTools } from "./tools/admin-policies.js";
import { registerAdminInventoryTools } from "./tools/admin-inventory.js";
import { registerAdminDataTools } from "./tools/admin-data.js";
import { registerAdminIdentityTools } from "./tools/admin-identity.js";
import { registerAdminInfraTools } from "./tools/admin-infra.js";
import { registerAdminAccountTools } from "./tools/admin-account.js";
import { registerUserCatalogTools } from "./tools/user-catalog.js";
import { registerUserQueryTools } from "./tools/user-query.js";
import { createPolicyRegistrar, policyOptionsFromEnv } from "./tool-policy.js";
import { SECRET_OUTPUT_DIR_ENV, SECRET_OUTPUT_DIR_REQUIREMENT, resolveSecretOutputDir } from "./secret-output.js";
import { VERSION } from "./version.js";

// ── Config ──────────────────────────────────────────────────────────

function requiredEnv(name: string): string {
  const val = process.env[name];
  if (!val) {
    console.error(`Missing required environment variable: ${name}`);
    process.exit(1);
  }
  return val;
}

const userToken = process.env.SATORI_USER_TOKEN;
const hasServiceAccount =
  process.env.SATORI_SERVICE_ACCOUNT_ID && process.env.SATORI_SERVICE_ACCOUNT_KEY;

/** Exit with a one-line message instead of a stack trace when a setting is invalid. */
function validated<T>(name: string, check: () => T): T {
  try {
    return check();
  } catch (err) {
    console.error(`Invalid ${name}: ${(err as Error).message}`);
    process.exit(1);
  }
}

const accountId = requiredEnv("SATORI_ACCOUNT_ID");
validated("SATORI_ACCOUNT_ID", () => pathSegment(accountId));

const config = {
  baseUrl: validated("SATORI_BASE_URL", () => normalizeBaseUrl(requiredEnv("SATORI_BASE_URL"))),
  accountId,
  serviceAccountId: process.env.SATORI_SERVICE_ACCOUNT_ID,
  serviceAccountKey: process.env.SATORI_SERVICE_ACCOUNT_KEY,
  userToken,
};

const PERSONAS = ["admin", "user", "both"] as const;
type Persona = (typeof PERSONAS)[number];

const personaInput = (process.env.SATORI_PERSONA ?? "both").toLowerCase();
if (!PERSONAS.includes(personaInput as Persona)) {
  console.error(
    `Invalid SATORI_PERSONA "${process.env.SATORI_PERSONA}" — must be one of: ${PERSONAS.join(", ")}.`
  );
  process.exit(1);
}
const persona = personaInput as Persona;

const policyOptions = validated("tool policy setting", () => policyOptionsFromEnv(process.env));

if (!userToken && !hasServiceAccount) {
  console.error(
    "[satori-mcp] No credentials configured at startup; running unauthenticated.\n" +
    "Call the user_login tool to sign in with OAuth, or set SATORI_USER_TOKEN\n" +
    "(a Personal Access Token) or SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY\n" +
    "in the server's environment and restart the server."
  );
}

const client = new SatoriClient(config);

// ── Server Setup ────────────────────────────────────────────────────

const server = new McpServer({
  name: "satori-governance",
  version: VERSION,
});

// ── Tool Registration ───────────────────────────────────────────────
// Tools are defined in src/tools/*, grouped by domain, and registered
// conditionally by persona. Every tool goes through the policy registrar
// (src/tool-policy.ts): annotations, admin-write gating, rate limits,
// refusing display markers in write arguments, result redaction and caps.

const { registrar: tools, registered, disabled } = createPolicyRegistrar(server, policyOptions);

registerAuthTools(tools, client);

if (persona === "admin" || persona === "both") {
  registerAdminAuditTools(tools, client, policyOptions);
  registerAdminAccessTools(tools, client);
  registerAdminPoliciesTools(tools, client);
  registerAdminInventoryTools(tools, client);
  registerAdminDataTools(tools, client);
  registerAdminIdentityTools(tools, client, { secretOutputDir: process.env[SECRET_OUTPUT_DIR_ENV] });
  registerAdminInfraTools(tools, client);
  registerAdminAccountTools(tools, client);
}

if (persona === "user" || persona === "both") {
  registerUserCatalogTools(tools, client);
  registerUserQueryTools(tools, client, { readOnlySql: policyOptions.readOnlySql });
}

// ── Start ───────────────────────────────────────────────────────────

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  const authSummary = config.userToken
    ? "user-token"
    : hasServiceAccount
    ? "service-account"
    : "unauthenticated (call user_login)";
  console.error(
    `Satori MCP server v${VERSION} running (persona: ${persona}, auth: ${authSummary}, base: ${config.baseUrl}, ` +
      `tools: ${registered.length}, SQL: ${policyOptions.readOnlySql ? "read-only" : "read-write"})`
  );
  if (disabled.length > 0) {
    console.error(
      `[satori-mcp] ${disabled.length} admin tools that change Satori are off. ` +
        "Set SATORI_ENABLE_ADMIN_WRITES=true to enable them."
    );
  }
  if (registered.includes("admin_create_service_account") && process.env[SECRET_OUTPUT_DIR_ENV]) {
    await resolveSecretOutputDir(process.env[SECRET_OUTPUT_DIR_ENV]).catch((err: Error) =>
      console.error(
        `[satori-mcp] ${err.message}. admin_create_service_account and admin_reset_service_account_key ` +
          `will refuse to run until it is set to ${SECRET_OUTPUT_DIR_REQUIREMENT}.`
      )
    );
  }
}

main().catch((err) => {
  console.error("Fatal:", err);
  process.exit(1);
});
