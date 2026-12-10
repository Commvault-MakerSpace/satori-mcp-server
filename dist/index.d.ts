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
export {};
