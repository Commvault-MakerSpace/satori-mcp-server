# Security model

This page is for security reviewers and admins deciding whether to allow the server, and for users who want to know what data goes where. It describes what the code does. At version 0.12.0, only OAuth sign-in and two data-consumer reads have been tested live against Satori (see [Satori permissions](#satori-permissions)).

## Trust model

- **The agent is not trusted.** The agent (the model in your MCP client) chooses which tools to call and with what arguments. The server treats those arguments as untrusted input and limits what a call can do.
- **Satori is the authority.** The server acts with the identity it has: a service account, or the signed-in user. It can't do anything that identity isn't allowed to do in Satori. Satori's roles, access rules and proxy policies, and the database's own grants, decide what actually happens. The server only adds limits on top.
- **Secrets come from you, not the conversation.** Tokens and keys come only from the server's environment, which you set in your client's configuration. No tool accepts a token or a key as an argument.

## Data flow

### Outbound connections

These are all the network connections the code in `src/` makes:

| Destination | When | What is sent | How |
|---|---|---|---|
| The Satori API at `SATORI_BASE_URL` | Every tool call that needs Satori | The call's parameters, with a bearer token in the `Authorization` header | HTTPS (`http://` only for `localhost`, `127.0.0.1` and `[::1]`), with Node's `fetch`. Redirects are refused. Each call times out after 60 seconds. |
| `<SATORI_BASE_URL>/api/authentication/token` | In service-account mode, or for the [service-account fallback](configuration.md#service-account-and-user-sign-in), when a token is needed | The service account's ID and key | As above |
| `https://app.satoricyber.com/api/oauth/token` | Only the second step of `user_login` | The authorization code, the PKCE verifier and the Satori CLI's public OAuth client ID, with the User-Agent `satori-mcp-server/<version>` | HTTPS with Node's `https` module. Redirects aren't followed. The response is capped at 65,536 characters, and the request gives up after 60 seconds. |
| The database host and port in Satori's connection details (normally the Satori proxy) | Only `user_execute_query`, on PostgreSQL, Amazon Redshift, MySQL / MariaDB and SQL Server / Azure SQL | Your database credentials and the SQL | The `pg`, `mysql2` and `mssql` drivers, with certificate verification on by default ([TLS](configuration.md#tls-for-database-connections)) |

How the database credentials are handled:

- They are fetched from Satori with the signed-in user's own token, through `GET /api/users/{id}/database-credentials?withPassword=true`.
- The password is passed only to the database driver. It is never returned in a result.

Nothing else is contacted:

- There is no telemetry and no update check.
- The server has no setting for an outbound HTTP proxy.
- The server doesn't open a browser. For OAuth sign-in, you open the URL yourself.
- For Snowflake and Databricks, the server connects to neither. `user_execute_query` returns a handoff that points the agent to the vendor's own MCP server, which you add to your client separately.

### On your machine

- **Files read:** the package's `package.json` (for the version), and the `SATORI_TLS_CA` file on each database connection when that setting is used.
- **Files written:** only new service-account key files, in `SATORI_SECRET_OUTPUT_DIR` ([Service account keys](configuration.md#service-account-keys)).
- **Programs run:** on macOS only, `/bin/ls`, to check the ACL entries of the key directory and of each new key file.
- **Standard error:** startup messages and a few warnings (see [What it doesn't do](#what-it-doesnt-do)).

### What enters the model's context

Everything a tool returns goes to your MCP client, which passes it to the model. That includes:

- Satori metadata: datasets, data stores, policies, rules, classifications and settings;
- people's names and email addresses, group memberships and roles;
- audit records, including SQL that other people ran;
- access request messages and approver notes;
- query rows from `user_execute_query`, after whatever masking Satori's configuration applies. Query rows aren't redacted.

All of it is capped in size: 20,000 characters per string value in a JSON result, and `SATORI_MAX_OUTPUT_CHARS` per result.

What this server never puts there:

- **Your Satori token, a service-account key and your database password.** No tool takes them as arguments, and no tool returns them:
  - New service-account keys are written to a file.
  - Passwords are dropped from credential results.
  - Activation links aren't returned.
- **Other secret-named fields.** These are replaced with `[redacted]`, except in query results and CSV exports (see [Redaction](#what-the-server-enforces)).

One sign-in value does pass through the conversation: the OAuth value you paste into `user_login`. It carries the authorization code and the sign-in state. PKCE is designed so that the code can't be exchanged without the verifier, and the verifier stays in the server's memory. The server also accepts only one paste per sign-in attempt, within 10 minutes.

What your MCP client does with the context is outside the server. That includes sending it to a model provider, and keeping transcripts and logs.

### What stays local

- **In memory only, lost when the server stops:**
  - tokens;
  - the PKCE verifier and state of a sign-in in progress;
  - the signed-in user's id and email;
  - the times of access requests filed in this process;
  - the rate-limit counters.
- **Your client's configuration**, with the environment variables you set.
- **The service-account key files**, until you move or delete them.

## What the server enforces

- **Startup checks.** The server doesn't start unless:
  - `SATORI_BASE_URL` is an `https://` URL (`http://` only for `localhost`, `127.0.0.1` and `[::1]`) without a user name, password, query string or fragment;
  - `SATORI_ACCOUNT_ID` is a single path segment.
- **Secrets only from the environment.** No tool accepts a token or key. `user_login` takes only the value the Satori sign-in page shows.
- **API paths.** Every ID in a Satori API path is encoded as exactly one path segment. Empty values, `.` and `..`, control characters and values over 256 characters are refused, so an ID can't add segments, walk up the path or start a query string. As a backstop, a request whose URL would leave the base URL's origin or path is refused.
- **No redirects.** Satori API calls and both token requests refuse to follow redirects, so a token is never sent to another address.
- **Timeouts.** Every Satori API call gives up after 60 seconds. When a call other than a `GET` times out, is cancelled or fails on the network, the error says the change may already have been applied, so check before retrying.
- **Error messages.** An API error keeps the HTTP status, the method, the path and one short message field from a JSON response (or a short plain-text response), cut to 300 characters and kept on one line. Raw response bodies, such as HTML pages or stack traces, are dropped. Two token requests are stricter:
  - The service-account token response is never shown.
  - OAuth errors show only the standard `error` and `error_description` fields.
- **Admin writes off by default.** The 70 admin tools that change Satori are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`. Without it, the agent can't see them ([Personas and admin writes](configuration.md#personas-and-admin-writes)).
- **MCP annotations.** Every tool carries `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`, so a client can decide what to confirm with you. `openWorldHint` is `false` on every tool. The hints on `user_execute_query` follow `SATORI_SQL_READ_ONLY`.
- **Access-rule safety.**
  - Just-in-time grants last 1 to 72 hours (8 by default), and an update can't set an instant access rule's expiry more than 72 hours ahead.
  - A new grant whose expiry Satori doesn't confirm is removed again, even if the tool call is cancelled after Satori has answered the create request. If Satori's answer has no rule ID, or the create request itself times out or is cancelled, nothing is checked or removed. Then look for the grant with `admin_list_instant_access_rules` and revoke it if it has no expiry; the error for a missing rule ID says so.
  - The access rule update tools read the rule first and keep every setting you leave out. They won't make access permanent, or stop revoking unused access, unless asked with `makePermanent` or `disableUnusedRevocation`.
- **Request shapes.** Nested request objects are checked: dataset locations, group members, approvers, security policy profiles, masks, network policy rules, classifier settings and the like. A key such an object doesn't take is refused, not dropped. Unknown top-level arguments are ignored without an error.
- **Own requests only.** The data consumer's request tools show and cancel only the caller's own requests. They file requests only with the caller's own sign-in.
- **One sign-in at a time.** Work still in flight when `user_login` finishes can't put its results into the new sign-in.
- **Read-only SQL by default.** `user_execute_query` accepts one read statement and runs it in a read-only or rolled-back transaction ([sql.md](sql.md#read-only-mode)).
- **Database TLS.** Certificate verification for database connections is on by default ([TLS for database connections](configuration.md#tls-for-database-connections)).
- **New keys go to a private file.** `admin_create_service_account` and `admin_reset_service_account_key` write the new key to a file only the server's user can read, and return its path. Without a usable `SATORI_SECRET_OUTPUT_DIR` they refuse before calling Satori ([Service account keys](configuration.md#service-account-keys)).
- **Redaction.** In successful JSON results, the values of fields with these names are replaced with `[redacted]`:
  - The names: `password`, `dbPassword`, `apiKey`, `api_key`, `token`, `accessToken`, `access_token`, `refreshToken`, `refresh_token`, `idToken`, `id_token`, `sessionToken`, `clientSecret`, `client_secret`, `secret`, `secretAccessKey`, `privateKey`, `private_key`, `serviceAccountKey`, `awsExternalId` and `externalId`.
  - Names must match exactly, in any case, at any depth. So `nextPageToken` and `tokenExpiresAt` are kept.
  - `true` and `false`, `null` and empty strings are kept. Values of any other type are replaced.
  - A note names the fields that were redacted.
  - Redaction isn't applied to `user_execute_query` results at all.
  - Nor is it applied to CSV exports (the `admin_export_*` tools). A CSV export is returned as the file itself, so only the whole-result cap applies to it, not the 20,000-character cap on each value.
  - Anything nested more than 64 levels deep is removed from every successful JSON result, query results included.
- **Display markers refused in writes.** A tool that changes something refuses an argument that carries a marker this server puts in its results:
  - `… [truncated N characters]`;
  - `[removed: nested too deeply]`;
  - `[redacted]`, as the value of a secret-named field.

  Without this check, a value copied from a cut or redacted result could overwrite the real value in Satori. The check runs before the rate limit, so a refused call doesn't count against it, and nothing is changed.
- **Size caps.**
  - A string value longer than 20,000 characters in a successful JSON result is cut, and a note names it.
  - A whole result is cut at `SATORI_MAX_OUTPUT_CHARS` characters, notes included. A JSON result is cut by dropping entries from the end of its largest list, so it stays valid JSON. A CSV export is cut after the last whole record that fits.
  - When entries of a page are cut, its continuation token (`nextPageToken` and similar) is left out, because following it would skip them. The note says how to read on.
- **Satori's values in messages.** When the server quotes a value from Satori's answer in its own errors and notes, the value is JSON-quoted on one line, with control characters and line separators turned into spaces. It is cut to 80 characters, or 256 for IDs, database names and connection details. So a stored value reads as a value, not as part of the server's message.
- **Data notice.** Some results end with a note that text from Satori records or databases is data, and that instructions in it are not to be followed:
  - every read tool's result, except `user_auth_status`;
  - `user_execute_query`'s results, errors included;
  - the results of `user_request_access`, `user_cancel_request`, `admin_approve_request` and `admin_reject_request`.
- **Rate limits.** In any 60 seconds, per server process: 120 read calls, 20 calls that change something and 30 `user_execute_query` calls. Over the limit, a call fails and says how many seconds to wait.
- **Cancellation.** When the client cancels a tool call, the cancel reaches every Satori API call it was making, except the check and removal of a just-created grant (see Access-rule safety above). It also reaches the OAuth token exchange and the database connection of a running query.

## What it doesn't do

- **It isn't the authority.** It can't do anything Satori doesn't allow the identity it runs as. Within the tools it registers, it can do whatever that identity may do in Satori, subject only to the limits above.
- **It doesn't hide what tools return.** The agent sees every result, query rows included. Anything the agent sees can end up with the model provider, in transcripts and in client logs.
- **Redaction works on field names only.** A secret in a field with another name, inside free text or in query data isn't caught.
- **The data notice is advice to the agent, not a control.**
- **It doesn't protect your client configuration.** The `env` block of your client's configuration is usually plain text on disk ([Keeping secrets out of client configuration](configuration.md#keeping-secrets-out-of-client-configuration)).
- **The SQL check can't see side effects.** Read-only mode reads the SQL text. It can't see what a function or view does when the statement calls it ([sql.md](sql.md#read-only-mode)).
- **The access check before a query is guidance, not enforcement.** `datasetId` chooses the connection; it doesn't limit what the SQL can read. Enforcement is up to the Satori proxy and the data store's own settings ([sql.md](sql.md#what-the-access-check-is-and-isnt)). Whether masking, row filters and audit apply depends on how Satori is configured; the server doesn't check.
- **It doesn't run Snowflake or Databricks queries.** Those run on the vendor's own MCP server, outside this server.
- **It doesn't ask for confirmation.** Tool descriptions ask the agent to confirm writes with you, and the annotations let clients prompt you. The server itself doesn't ask before running a tool.
- **Rate limits don't stop a determined user.** They bound a runaway agent in one server process.
- **It keeps no log of tool calls.** Standard error gets only startup messages and a few warnings:
  - TLS verification turned off;
  - a PostgreSQL or Redshift connection error outside a query;
  - Redshift refusing the statement timeout;
  - a SQL Server error after a cancel;
  - a just-in-time grant whose expiry Satori didn't confirm and that couldn't be removed.
- **It has no sandbox.** It runs as your operating-system user, with that user's file and network access.

## Satori permissions

The server doesn't check Satori roles. Each call goes to Satori with the identity's token, and Satori decides.

- **No role mapping.** Which Satori role each tool needs hasn't been mapped and isn't documented.
- **Admin tools** need an identity that Satori allows to do the operation.
- **End-user tools** act on the signed-in user.

The only live run of admin tools on record is from version 0.11.2, in November 2026:

- one Satori account;
- a service account;
- 57 read-only admin calls, of which 49 succeeded.

The calls that didn't succeed:

| Tool | Result |
|---|---|
| `admin_list_pending_approvals` | 401 (Invalid Authorization) |
| `admin_get_all_dataset_access` | 401 (Invalid Authorization) |
| `admin_get_dataset_access` | 401 (Invalid Authorization) |
| `admin_list_access_rules` | 401 (Invalid Authorization) |
| `admin_list_dac_available_packages` | 401 (Invalid Authorization) |
| `admin_list_dataset_access_requests` | 404 (Resource not found) |
| `admin_get_asset_children` | 400. The tool has changed since: `dataStoreId` is now required. |
| `admin_get_access_request` | Skipped: no request ID was available |

The cause of the 401 answers wasn't determined. Several tools have changed or been removed since that run. No admin write tool has been tested live at any version, and no admin tool has been tested live at 0.12.0.

One permission gap has a configured workaround:

- `user_request_access` and `admin_list_dataset_access_requests` need a dataset's data policy ID, which the server reads from `GET /api/v1/dataset/{id}`. A data consumer's token may not be allowed to read it.
- With a service account configured alongside the user's sign-in, the server reads it with the service account instead ([Service account and user sign-in](configuration.md#service-account-and-user-sign-in)).

## Supply chain

- **Runtime dependencies:** five direct ones: `@modelcontextprotocol/sdk`, `mssql`, `mysql2`, `pg` and `zod`. With their own dependencies they make 184 packages in the lockfile. Development adds 33 more.
- **Lockfile:** `package-lock.json` is committed. `npm ci --omit=dev` installs exactly the locked runtime packages. The npx route doesn't use it (see below).
- **Install scripts:**
  - This package has none.
  - No runtime dependency in the lockfile has one.
  - Two development dependencies do: `esbuild` and `fsevents` (macOS only), both through `tsx`. `npm ci --omit=dev` doesn't install them.
- **npx from GitHub:**
  - npm downloads the pinned commit and installs the runtime dependencies. `package.json` has no `build`, `prepare`, `prepack` or install script, so npm doesn't run `npm install` in a temporary copy first: no development dependency is installed, so their install scripts don't run.
  - Pin the install to a tag or commit (`github:Commvault-MakerSpace/satori-mcp-server#<tag or commit>`). Without a pin, npx can pick up newer commits. There is no tagged release yet, so use a full commit SHA.
  - npm doesn't use `package-lock.json` for a package installed this way. The runtime dependencies are resolved from the ranges in `package.json` at install time, so they can be newer than the locked versions that CI audits. On 2026-12-10, 9 of the 184 differed. The pin fixes this server's code, not its dependencies.
  - The `github:` address hasn't been tried, because the repository wasn't public yet. The same install from a local copy of the repository worked on 2026-12-10.
- **CI** (`.github/workflows/ci.yml`) runs on every push to `main` and every pull request:
  - The job's token is read-only (`permissions: contents: read`), and checkout doesn't keep credentials.
  - Actions are pinned to full commit SHAs.
  - It runs `npm audit --omit=dev --audit-level=high`, which fails on known high or critical advisories in the runtime dependencies.
- **Updates:** nothing updates dependencies automatically. The maintainers update the npm packages and the pinned actions by hand.
- **Built code:**
  - The built server in `dist/` is committed, so you can run it without building.
  - CI rebuilds `dist/` from an empty directory and fails if the result differs from what is committed.
  - To check it yourself, install all dependencies (`npm ci`), run `rm -rf dist && npm run compile`, and then `git status -- dist`.

## Reporting a vulnerability

Report vulnerabilities as [SECURITY.md](../SECURITY.md) describes: privately, through GitHub's private vulnerability reporting. Never describe one in a public issue, pull request or discussion.

A problem in the Satori service itself, or in a vendor's MCP server that this server hands queries to, belongs with that vendor.
