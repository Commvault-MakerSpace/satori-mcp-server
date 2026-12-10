# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while below 1.0, a minor version
may contain breaking changes).

## 0.12.0 — unreleased

**Breaking** marks a change that can break a caller written for 0.11.2: an
input that is now refused or read differently, or a result field that moved or
whose value is no longer returned. Notes added after a result, as separate
text parts, aren't marked, and nor is a value that is still returned but in a
new form, such as `user_execute_query`'s `dataStore` label or a date returned
as the database's text.

### Added

- Settings `SATORI_ENABLE_ADMIN_WRITES`, `SATORI_SQL_READ_ONLY`,
  `SATORI_MAX_OUTPUT_CHARS` and `SATORI_SECRET_OUTPUT_DIR`;
  [docs/configuration.md](docs/configuration.md#environment-variables)
  describes each.
- A policy table (`src/tool-policy.ts`) with an entry for every tool: scope,
  effect and idempotency. All tools are registered through it, and the server
  refuses to start if a tool has no entry.
- MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
  `openWorldHint`) on every tool. The hints on `user_execute_query` follow
  `SATORI_SQL_READ_ONLY`. Among tools that change something, `destructiveHint`
  is `false` only for changes that take no access, data, protection or stored
  credentials away, as far as the API spec says. An update that the spec shows
  can take any of them away is marked destructive: one that replaces a whole
  list, lowers or ends access, or re-points what a policy or classification
  applies to. Examples are `admin_update_dataset`,
  `admin_update_security_policy` and `admin_update_instant_access`. Where the
  spec leaves that open, the tool stays `write`, as
  `admin_update_custom_category` (moving a category),
  `admin_update_dac_upgrade_config` and `admin_create_dataset` do.
- Cancelling a tool call now stops it. The cancel reaches every Satori API
  call the tool makes and the OAuth token exchange. `user_execute_query`
  returns at once and closes its database connection (SQL Server is also
  asked to stop the statement; on MySQL nothing more is sent and the socket
  is closed too), and a cancel while it waits to retry after a fresh access
  grant stops the retries. If `admin_grant_instant_access` is cancelled
  after the grant exists, it still reads the grant back and removes it if
  Satori doesn't confirm the expiry; a failed removal is also logged to
  stderr.
- Results that can carry text written by other people or stored in the data
  end with a note that such text is data and that instructions in it are not
  to be followed. Every read tool except `user_auth_status` gets it, as do
  `user_execute_query` (errors included, since a database error can quote a
  value) and the request, approve and reject tools. The note says that
  top-level guidance the server adds, such as `nextSteps` and a vendor
  handoff's `governance` warning, is the server's own.
- `admin_grant_instant_access` takes `securityPolicyIds` and `approverNote`,
  and the rule update tools take `makePermanent` and
  `disableUnusedRevocation` (see Changed).
- `addMembers` and `removeMembers` on `admin_update_group`. They change the
  members the group's read returns, `removeMembers` first:
  - A `removeMembers` entry is matched to the current members on type and
    name, an IDP_GROUP member's `provider`, and a DB_ROLE member's `dsType`
    when the entry gives one. Nothing is changed if an entry matches no
    current member, or if a DB_ROLE entry without `dsType` matches roles of
    more than one data store type.
  - `addMembers` entries already present (matched the same way, so one without
    `dsType` matches a role of any data store type) are not sent twice, and
    their other fields aren't applied: to change a member's `email`, remove it
    and add it again in one call.
  - They can't be combined with `members`. A call that passes no name,
    description or `members` and leaves both lists empty is refused.
  - They can't be used when a current member can't be sent back as it is
    or a nested group isn't among the members. The refusal then says not to
    build `members` from an `admin_get_group` result whose output was cut,
    and to ask the user for the complete list or use the Satori console.

- Paging and filter arguments the API has and these tools lacked:
  - `admin_list_dacs` takes `search`, `type` (PUBLIC, PRIVATE or
    PRIVATE_MANAGED), `allowForCreation`, `page` and `pageSize`, and
    `admin_list_service_accounts` and `admin_list_network_policies` take
    `search`, `page` and `pageSize`. Before, they returned at most 5 records.
    These three ask for 50 records when `pageSize` is left out (Satori's own
    default is 5).
  - `admin_list_all_requests` and `admin_list_identity_providers` take
    `search`, `page` and `pageSize`, and `user_my_db_access` takes `page` and
    `pageSize`.
  - `admin_get_access_rule_history` takes `nextPageToken` for the pages after
    the first, and `page` is not sent with it.
  - `admin_search_assets` takes `datasetIds`, `assetTypes` and
    `nextPageToken`; `user_search_data_assets` takes `dataStoreIds`,
    `datasetIds`, `categories`, `assetTypes` and `nextPageToken`;
    `admin_get_asset_children` takes `calculateTotalCount`.
  - The four CSV exports (`admin_export_access_rules`,
    `admin_export_access_rule_history`, `admin_export_access_requests` and
    `admin_export_asset_inventory`) take `page` and `pageSize`.
- `admin_query_audit_log` takes `countriesFilter`, `ipsFilter` and
  `securityPoliciesFilter`, which its description promised, and returns the
  time window it used as `timeWindow`. `admin_export_audit_log` takes all of
  `admin_query_audit_log`'s filters, with the same `actionTypesFilter` and
  `governedQueries` values.
- `force` on `admin_delete_security_policy`, which also removes the policy
  from every dataset and rule that references it, and on `admin_delete_group`,
  where the API doesn't document what it does. It is sent only when given.
- `admin_update_data_portal_settings` takes `preDefinedDataAccessPurposes`,
  which replaces the list of purposes; its description promised it before.
- `admin_create_data_store` and `admin_update_data_store` take `projectIds`
  (BigQuery project IDs, the Athena AWS account ID or the CockroachDB cluster
  ID).
- Opt-ins for updates that could clear something the server can't read back,
  each to be passed only after the user agrees: `acceptCredentialRisk` on
  `admin_update_data_store`, `allowClearing` on `admin_update_azure_saml_idp`,
  `allowClearingColor` on `admin_update_custom_category`, and
  `allowClearingScope` and `allowClearingConfig` on
  `admin_update_custom_classifier` (see Changed).
- A contract test, `tests/spec-contract.test.ts`, that checks every tool's
  HTTP requests against Satori's API spec and needs no network. The spec
  itself isn't distributed with this repository (see Removed). The test runs
  each tool with its required arguments, all arguments, every flag, null, enum
  value and union option at any depth, and numbers at their limits (and as
  fractions where the schema takes them), and checks the path, method,
  parameters and every body field of each request. In every run but the number
  runs, each enum value the run passes must reach that run's own requests,
  unless a table in the test says why not. Departures known today are listed
  in the test. `yaml` 2.9.1 is a new, pinned dev dependency, used to read the
  spec. Its `fetch` and socket stubs are in place only while a tool runs, so
  the test files also pass in one process
  (`--experimental-test-isolation=none`).
- `npm run typecheck` type-checks `src/` and `tests/` together
  (`tsconfig.tests.json`), and CI runs it after the build.
- `SECURITY.md`, which says how to report a vulnerability privately.
- A `satori-mcp-server` command (`bin` in `package.json`) that runs the
  committed `dist/index.js`, for installs from git with npx (see "Or run it
  with npx" in the README). The `github:` address hasn't been tried yet; the
  same install from a local copy of the repository worked on macOS and
  Linux.
- Documentation pages for the public repository, checked against the code:
  - `docs/configuration.md`, for people setting up the server: client
    setups for Claude Code, Claude Desktop and other stdio clients, every
    environment variable, the limits that can't be changed, authentication
    and sessions, personas and admin writes, service-account key files, TLS
    for database connections, and the startup messages.
  - `docs/security.md`: the trust model; a data-flow statement (every
    outbound connection, what reaches the model's context and what stays
    local); what the server enforces and what it doesn't; what is known
    about the Satori permissions the tools need; and the supply chain.
  - `docs/tools.md`: how tools are registered, shared conventions (paging,
    cut results, time windows, which updates keep what you leave out), notes
    on specific tools and the four Claude Code skills, with a tool reference
    generated from the code.
  - `docs/sql.md`: how `user_execute_query` runs on each data store,
    read-only mode, timeouts, TLS, Amazon Redshift, the Snowflake and
    Databricks handoff, and what the access check is and isn't.
  - `docs/workflows.md`: worked examples for data consumers and admins.
  - `CONTRIBUTING.md`, for contributors: development setup, the tests and
    the contract test, CI, the committed `dist/` directory, design notes and
    how to add a tool.
- `npm run docs:tools`, which regenerates the tool reference in
  `docs/tools.md` from the registered tools (`tests/support/tool-docs.ts`),
  and `tests/tool-docs.test.ts`, which fails when the committed reference is
  out of date.

### Changed

- **Breaking:** admin tools that change Satori are no longer registered
  unless `SATORI_ENABLE_ADMIN_WRITES=true`; without it the agent doesn't see
  them. That is 70 tools: every admin tool except `admin_list_*`,
  `admin_get_*`, `admin_search_*`, `admin_query_*` and `admin_export_*`. Set
  it where the agent should create, update, delete, grant, revoke, approve or
  reset things in Satori. Data consumers' own actions (requesting access,
  cancelling their own request, rotating their own credentials, updating their
  profile) and `user_execute_query` don't depend on it.
- **Breaking:** `user_execute_query` is read-only by default. Each call takes
  one read statement (`SELECT` or `WITH`, and depending on the database
  `VALUES`, `TABLE`, `SHOW`, `EXPLAIN` or `DESCRIBE`). Anything else is
  refused before credentials are fetched, with an error that gives the reason
  and what is accepted. PostgreSQL, Redshift and MySQL run the statement in a
  read-only transaction, and SQL Server in a transaction that is always rolled
  back. SQL handed off to Snowflake or Databricks gets the same kind of check
  first. Table and column names that are also SQL keywords (`lock`, `copy`,
  `load`, `share`, `analyze`, and on SQL Server `open`, `close`, `set` and
  others), and names that start with a digit, now have to be quoted. Some
  names are refused even when quoted: on PostgreSQL, names that start with
  `lo_` or `dblink` and the names of the AWS, Azure and Google extension
  schemas (such as `aws_s3`), anywhere in the statement; on SQL Server, names
  that start with `sp_` or `xp_`, anywhere; and on PostgreSQL and Redshift, a
  column named like a refused function with a table or alias in front, such
  as `o.pg_txn_id`. [docs/sql.md](docs/sql.md#read-only-mode) lists these
  and the other cases, with what to write instead where there is a way. To
  let this tool run writes again, as before, set `SATORI_SQL_READ_ONLY=false`.
- **Breaking:** `user_login` takes only `code`. Its `token`,
  `serviceAccountId` and `serviceAccountKey` arguments are gone, so secrets
  never pass through the conversation: set `SATORI_USER_TOKEN` (a Personal
  Access Token), or `SATORI_SERVICE_ACCOUNT_ID` and
  `SATORI_SERVICE_ACCOUNT_KEY`, in the server's environment and restart. With
  no arguments it starts an OAuth sign-in; `code` must be the full value the
  Satori page shows (`code=…&state=…`, base64-encoded or decoded), and a bare
  code is refused. OAuth works only when `SATORI_BASE_URL` is
  `https://app.satoricyber.com`; use `SATORI_USER_TOKEN` for other addresses.
  The result is a short summary (mode, token expiry, and the user's email and
  id when they can be found) instead of the profile or account record. The
  "Not authenticated" error and the startup message no longer suggest copying
  a session token out of browser DevTools.
- **Breaking:** `admin_create_service_account` and
  `admin_reset_service_account_key` no longer return the API key. They write
  it to a new file with mode 0600 in `SATORI_SECRET_OUTPUT_DIR` and return the
  file's path as `keyFile`. When that directory is unset or doesn't meet the
  requirements in
  [docs/configuration.md](docs/configuration.md#service-account-keys), they
  refuse before calling Satori, so nothing is created or reset; on Windows
  they always refuse. Set the directory, or use the Satori console.
- **Breaking:** `admin_regenerate_user_credentials` returns only `username`,
  `expiredAt` and a note; the user sees the new password in the Satori data
  portal.
- **Breaking:** `admin_send_activation_mail` returns `{ sent, userId, note }`
  instead of Satori's response, which holds the activation link.
- For data store types it can't query, `user_execute_query` answers before
  fetching any credentials, and points at `user_my_connection_details` for
  the host and port and at the Satori data portal for the temporary username
  and password.
- **Breaking:** `user_my_access_requests` returns
  `{ scope, pending, history, notes }` (`history` and `notes` only when there
  is something to show) instead of `{ filteredToCurrentUser, records }` or the
  account-wide list. `pending` comes from the dataset views Satori scopes to
  the signed-in user (details for up to 25 datasets), `history` from one page
  of 50 past requests matched to the caller's email, and `notes` say what
  couldn't be listed. This tool, `user_get_request_status`,
  `user_cancel_request` and `user_request_access` need the user's own sign-in
  (OAuth or `SATORI_USER_TOKEN`) and refuse with a service account. Status
  and cancel refuse requests that aren't the caller's own; manage those in
  the Satori data portal.
- **Breaking:** `admin_grant_instant_access` follows the API spec.
  `identityType` must be USER, DB_USER, GROUP, IDP_GROUP or one of the
  Databricks and Snowflake identity types (not EVERYONE or CEL); `accessLevel`
  is READ_ONLY (the default), READ_WRITE or OWNER (`READ`, `WRITE` and blank
  are no longer accepted); `expireInHours` is a whole number from 1 to 72
  (default 8). It returns
  `{ ruleId, expiration, accessLevel, identity, revokeWith }` instead of
  Satori's raw response, and fails if Satori doesn't confirm the expiry (see
  Fixed).
- **Breaking:** `admin_update_instant_access`,
  `admin_update_access_request_rule` and `admin_update_self_service_rule` read
  the rule first and keep every setting you don't pass, instead of replacing
  the rule with the arguments. `accessLevel` is now optional. Making expiring
  access permanent needs `makePermanent: true`, and stopping revocation of
  unused access needs `disableUnusedRevocation: true`. If the rule can't be
  read, nothing is changed and the error says to check the rule ID. If one
  of its current settings can't be read, nothing is changed and the error
  asks for that setting; when the time limit of an instant access rule can't
  be read, it asks for a new `expiration` or `makePermanent: true`. A new
  `expiration` for `admin_update_instant_access` must be an ISO 8601
  date-time with `Z` or an offset, in the future and at most 72 hours from
  now; it is sent in UTC. A kept expiration is sent as an ISO 8601 date-time
  too: in UTC when Satori returned it as epoch milliseconds or with an
  offset, and unchanged when Satori returned it without a time zone. If it
  can't be read as a time, or is after the year 9999, nothing is changed and
  the error asks for `expiration`. Making permanent access expire needs a new
  `expiration`. The result shows the settings before and after.
- **Breaking:** `admin_create_access_request_rule` and
  `admin_create_self_service_rule` require `timeLimitShouldExpire` (with
  `timeLimitUnitType` and `timeLimitUnits` when it is true) instead of
  defaulting to access that never expires. `identity` is required unless
  `identityType` is EVERYONE, `identityType` and `timeLimitUnitType` accept
  only the spec's values, and `unusedDaysUntilRevocation` (1-180) is required
  when `unusedShouldRevoke` is true. The dataset ID is sent as the `parentId`
  query parameter, as the spec requires.
- **Breaking:** approvers on `admin_create_access_request_rule` and
  `admin_update_access_request_rule` are objects,
  `{ "type": "USER" | "GROUP" | "DIRECTORY", "id": "<id>" }` or
  `{ "type": "MANAGER" }`, instead of a list of user IDs. A MANAGER approver
  takes no id, as the API's ManagerApproverIdentity has none (an id given with
  it is accepted and not sent), and it is sent once, however many times it is
  listed. Keys other than `type` and `id` are refused. The approver
  descriptions of these tools and the dataset tools say where each ID comes
  from: a user ID from `admin_list_users`, and for GROUP and DIRECTORY a
  group ID from `admin_list_groups` or `admin_list_idp_groups`. The API
  doesn't document which kind of group each type takes, so they say to
  follow the types existing approvers show or ask the user.
- **Breaking:** `SATORI_BASE_URL` must use `https://` (`http://` only for
  `localhost`, `127.0.0.1` and `[::1]`) and contain no credentials, query
  string or fragment, and `SATORI_ACCOUNT_ID` must be usable as a single path
  segment. Invalid values stop the server at startup. So do invalid values of
  the new settings.
- **Breaking:** tool results are cut to fit `SATORI_MAX_OUTPUT_CHARS`
  characters (default 100,000), and single values over 20,000 characters are
  shortened, each with a note. The notes count toward the limit, however many
  parts of a result are cut. The note on shortened values names them and says
  not to copy them into a write. A JSON result is cut by dropping entries from
  the end of its largest top-level list, so it stays valid JSON, and a query
  result's `returned` and `truncated` fields match the rows left; a result
  without a top-level list, or one too long even with that list empty, is cut
  as text. CSV exports are returned as the file itself instead of
  `{ "csv": "…" }`, limited only by `SATORI_MAX_OUTPUT_CHARS` and cut after
  the last whole record that fits, so a quoted field that spans several lines
  is not split.
  - The note's last sentence names only what the tool takes to narrow the
    request ("a search", "filters" or both, a smaller page size, a shorter
    time range, a LIMIT). For a tool that takes none of these, it says to
    view the rest in the Satori console, or in the Satori data portal for a
    data consumer's tool. A cut result of a tool that changed something says
    instead that the change was made and not to call the tool again to see
    the rest.
  - A cut result of `admin_get_group`, `admin_get_dataset`,
    `admin_get_data_store`, `admin_get_network_policy`,
    `admin_get_security_policy`, `admin_get_masking_profile`,
    `admin_get_predefined_access_purposes` or `admin_get_user_roles` says not
    to pass a list from it to the update that replaces that list, which would
    remove the entries not shown, and what to do instead.
  - When entries of a page are cut, its continuation token (`nextPageToken`,
    `nextToken`, `nextCursor`, `continuationToken` or `next_page_token`) is
    left out, because following it would skip them.
  - The note on a cut page says that the page is not the end of the results,
    also for a page that had no token when entries of the list the page is
    made of were cut and the tool takes `pageSize` and either takes `page` or
    the call passed a token, and gives the call that reads on without skipping
    entries (the next page would skip the ones cut). After a call with a
    token, that is the same token with a smaller `pageSize`, or a start from
    the first page if Satori keeps the page size with the token. For a tool
    that takes `page`, it is the `page` and `pageSize` that start at or before
    the first entry not shown; on page 0, or when the cut page came back full,
    the note says how many entries of that page repeat, and otherwise that its
    first entries may repeat. After a call without a token, it is a smaller
    `pageSize` from the first page when the entries shown can't be counted,
    and for a tool that pages only with a token.
  - The page note counts only the list the page is made of: `records`, or
    the result's only list. When another list is cut, such as
    `dataStoreDetails` in `user_my_db_access`, the note says how many of that
    list's entries are shown and that every entry in `records` is.
  - When not even the first entry of a page fits, the note says a smaller
    page size won't show it (or may not, when earlier parts of the result
    took the room). When a call without a token got more entries than its
    `pageSize`, it says that Satori didn't apply it and may not apply a
    smaller one either. Where the tool takes a search or filters, the note
    then says to narrow the request with them.
- The descriptions of `admin_search_assets`, `user_search_data_assets` and
  `admin_get_access_rule_history` say that a page cut to fit the output limit
  has no `nextPageToken` even when more results follow, and that its note says
  how to read on. Every tool description that tells the caller to ask for
  page + 1 also says to follow the note of a page cut to fit the output limit
  instead, since page + 1 would skip the entries cut from it. The shared
  `pageSize` description says that such a page's note says how to read on.
- Calls are rate-limited per server process: 120 reads, 20 calls that change
  something and 30 queries in any 60 seconds.
- API error messages keep the status, method, path and a short message field;
  raw response bodies such as HTML pages and stack traces are no longer
  shown. Every Satori API call times out after 60 seconds, and redirects are
  refused. When a tool's API request other than a GET times out, is
  cancelled or fails on the network (the connection is refused or drops,
  also while the answer is read), its error names the method and path and
  says the change may already have been applied, so check before retrying.
- In read-only mode, PostgreSQL and Redshift queries use the extended query
  protocol. On MySQL, the read-only setup and the `ROLLBACK` count toward the
  call's 60 seconds, and a call that times out or is cancelled closes the
  connection without sending anything more, which ends the transaction
  without a commit. Timeout and cancel messages say whether the statement
  could have changed data. In read-only mode they also say how long it may
  keep running on the server: on PostgreSQL and Redshift until the server's
  own timeout stops it, and on MySQL, which has no server-side timeout here,
  until it finishes.
- `zod` is a direct dependency (`^4.0.0`), the `@modelcontextprotocol/sdk`
  range starts at 1.32.2, and `package.json` lists the files a package would
  include.
- `user_login`'s OAuth token exchange sends the User-Agent
  `satori-mcp-server/<version>`, with the version in `package.json`. Before,
  it sent a User-Agent naming the Satori CLI. Sign-in still uses the Satori
  CLI's public OAuth client ID, `satori-cli-83740771-1`. Satori accepted the
  new header in a live sign-in on 2026-12-10.
- The README is rewritten for people new to the project: what the server
  does, a disclaimer that it is a community project, what has and hasn't
  been tested live, installing from GitHub with `npm ci --omit=dev` (`dist/`
  is committed, so there is no build step) or with npx, client setup for
  Claude Code and Claude Desktop, sign-in, the settings, security, data flow
  and limitations. Its reference sections moved to the new pages under
  `docs/` and to `CONTRIBUTING.md` (see Added). The upgrade notes for 0.9
  and 0.11 are gone: the entries marked **Breaking** in this section cover
  the move from 0.11.2. Claims the code doesn't bear out are corrected:
  - On PostgreSQL, Redshift and MySQL, `user_execute_query` reads every row
    and discards those past `maxRows`, so `rowCount` is the total. Only SQL
    Server stops at the cap, and only there is `rowCount` `null`.
  - `maxRows` has no whole-number or minimum check.
  - The proxy applies whatever policies are configured in Satori; the
    server doesn't check that masking, row filters or audit logging apply.
  - Amazon Redshift's own types, such as `SUPER`, get no special handling,
    and how their values come back hasn't been tested.
  - The skills in `.claude/commands/` are Claude Code slash commands. Claude
    Desktop and other MCP clients don't see them.
  - The Claude Code setup uses `claude mcp add` instead of a
    `~/.claude/mcp.json` file.
  - The Snowflake and Databricks notes give only what the handoff itself
    carries.

- **Breaking:** Snowflake and Databricks datasets are no longer queried
  directly. After the just-in-time access check, `user_execute_query` returns
  a handoff to the vendor's own MCP server: the dataset's scope on that data
  store, the SQL to run, and how Satori governs that path. When the data store
  is governed through the Satori proxy, or its mode can't be determined, the
  handoff carries a warning to show the user, who decides whether to go ahead,
  because vendor MCP servers connect directly and Satori's proxy-enforced
  access rules, masking and audit logging may not apply. Orchestration-mode
  stores, where Satori's native integration applies its grants and policies
  inside the platform, get a note that this is the intended path instead of
  the warning.
- Users sign in to the vendor MCP server with their own Snowflake or
  Databricks credentials; the handoff's `credentials` field says so.
- No database credentials are fetched for Snowflake and Databricks datasets.
  For them, `maxRows` is passed on in the handoff as the limit to apply on the
  vendor server, and the `database` argument is not used.
- Node.js 22 or later is required (`engines` in `package.json`); the updated
  SQL Server driver needs it.

- Amazon Redshift, previously run through the PostgreSQL executor with
  PostgreSQL's defaults, has its own executor kind. It uses Redshift's
  defaults (port 5439 instead of 5432, database `dev` instead of
  `postgres`), sets the statement timeout with `SET` after connecting instead
  of as a connection parameter, and still runs through the Satori proxy with
  your temporary credentials. The result's `dataStore` label is now
  "PostgreSQL" or "Amazon Redshift" instead of "PostgreSQL / Redshift", and
  the unsupported-type error lists them separately.
- For PostgreSQL and Redshift, `user_execute_query` now connects to the
  dataset's database on the data store when the dataset names exactly one.
  It used to fall back to `postgres` (now `dev` on Redshift) whenever the
  connection details named no database, which they never do. It still falls
  back to that default when the dataset covers the whole data store or
  several databases including the default. **Breaking:** when the dataset
  covers several databases and the default isn't one of them, it asks for
  `database` instead.
- PostgreSQL and Redshift calls give up after 70 seconds in total, covering
  session setup and the query, in case the server-side statement timeout
  doesn't take effect. The error says the statement may still be running on
  the server.
- MySQL calls give up 60 seconds after they start, connecting included. A
  call that runs out of time fails at 60 seconds with an error that starts
  `Query timed out after 60 seconds.`, instead of with mysql2's
  `Query inactivity timeout` about 62 seconds after the query was sent
  (connecting not counted). The connection is then closed at once, socket
  included; before, the socket was only half-closed and kept reading rows
  until the server or proxy closed its side.
- When a query fails on a data store where Satori authentication is off
  (`satoriAuthEnabled: false`), the error says that the temporary credentials
  may not be accepted there.

- The tools' arguments and requests now follow Satori's API spec, which isn't
  distributed with this repository (see Removed). The entries below list what
  callers see.
- **Breaking:** `page` and `pageSize` must be whole numbers wherever a tool
  takes them: `page` from 0 and `pageSize` from 1, both at most 2,147,483,647
  (int32, as the API types them); `admin_query_audit_log`'s `pageSize` is 1 to
  1000. Before, fractions and negative numbers were passed on. The
  descriptions say that pages start at 0, that Satori returns 5 per page
  unless `pageSize` is set, and how to tell whether more pages exist.
- **Breaking:** `admin_list_security_policies` and `admin_get_custom_taxonomy`
  no longer take `page` or `pageSize`: their endpoints return everything at
  once. `admin_list_security_policies`' `search` (at most 256 characters)
  keeps the policies whose name contains it, ignoring case; the server applies
  it to the returned list, so `count` is the number of matches, and refuses it
  when Satori's count shows the list is incomplete.
- **Breaking:** `from` and `to` must be whole, non-negative epoch milliseconds
  on `admin_get_access_rule_history` and the six audit tools
  (`admin_query_audit_log`, `admin_get_dashboard_metrics`,
  `admin_get_violation_summary`, `admin_get_data_flow_counters`,
  `admin_get_tools_breakdown` and `admin_export_audit_log`). These tools
  refuse values from 10^9 up to 10^11, which look like seconds, and a `from`
  later than `to`, before anything is sent; the audit tools also refuse a
  `from` later than the time of the call when `to` is left out. When the
  audit tools' `from` and `to` are left out, `to` is the time of the call and
  `from` 7 days before it, so `admin_get_violation_summary` no longer
  requires them.
- **Breaking:** `actionTypesFilter` of `admin_query_audit_log` and
  `admin_get_violation_summary` takes only the API's values (`ACTION_NONE`,
  `ACTION_ALERT`, `ACTION_BLOCK`, `ACTION_MASK`, `ACTION_REQUEST_BLOCK`,
  `ACTION_ROW_FILTER`, `ACTION_ORCH_MASK_POLICY_EXECUTED` and
  `ACTION_ORCH_ROW_FILTER_POLICY_EXECUTED`), and `governedQueries` of
  `admin_query_audit_log` only `GOVERNED` and `UNGOVERNED`. A `nextPageToken`
  passed to `admin_query_audit_log` must come with the `from` and `to` of the
  query that returned it.
- **Breaking:** `admin_query_audit_log` fits a page longer than the output
  limit itself: it keeps the records that fit and leaves out `nextPageToken`,
  which would skip the others, and its `nextSteps` say how to read on.
- The four CSV exports send `page` 0 and `pageSize` 500 unless given; the API
  lists a default page size of 5 and doesn't say whether the exports honour
  paging. A note before the CSV says how to read on:
  - a full page: ask for the next page; the same rows again mean the export
    ignores `page`, and the rest is only in the Satori console;
  - fewer rows than `pageSize`: most likely the last page, but Satori may
    return fewer rows than asked for, so the note gives the page to check;
  - a CSV cut at the output limit: a `page` and `pageSize` that read on
    without skipping rows (its first rows may repeat rows shown before, and
    the note says how many);
  - more rows than `pageSize`: the export ignores `pageSize` or counts it in
    records of several rows; if the CSV was cut, the whole export is in the
    Satori console.
- `admin_export_audit_log` has no paging; its description says to narrow the
  window or the filters when the CSV is cut.
- **Breaking:** `admin_list_access_rules` takes `datasetId` instead of
  `parentId`, sent as the API's dataset filter, and an optional `type` filter
  (INSTANT_ACCESS, SELF_SERVICE, ACCESS_REQUEST or INSTANT_ACCESS_REQUEST).
- **Breaking:** `admin_create_dataset` and `admin_update_dataset`:
  - `approvers` are objects,
    `{ "type": "USER" | "GROUP" | "DIRECTORY", "id": "<id>" }` or
    `{ "type": "MANAGER" }`, instead of user-ID strings, which the API doesn't
    take. A MANAGER given with an id is accepted and sent without it, and one
    listed more than once is sent once. Keys other than `type` and `id` are
    refused.
  - `includeLocations` and `excludeLocations` are
    `{ dataStoreId, locationPath: [{ name, type }], location }` objects
    instead of free-form ones. Other keys are refused, and path part types are
    the API's. The deprecated `location` is sent only when there is no path,
    and is checked against its type: it takes only that type's fields and must
    name its outermost level, such as `db` or `bucket`. A null `locationPath`,
    part `type` or `location`, as `admin_get_dataset` may show them, counts as
    left out.
  - `name` and each `ownersIds` entry can't be empty.
- **Breaking:** `admin_update_dataset` sends exactly the dataset input fields
  (see Fixed), with the current locations and approvers converted to the input
  shape. When a current setting can't be sent back as it is, it changes
  nothing.
- **Breaking:** `admin_create_data_store` takes as `type` one of the API's
  data store types except MONGO, DATABRICKS and FABRIC, which need settings
  the tool doesn't send; it was any string. On create and update, `originPort`
  is a whole number from 1 to 65535, `name` and `hostname` can't be empty, and
  `networkPolicy` is `{ name, allowedRules, blockedRules }` with rules
  `{ ipRanges: [{ ipRange }], note }`, unknown keys refused; null fields, as
  `admin_get_data_store` shows them, count as left out.
- **Breaking:** `admin_update_data_store` sends only the data store input
  fields, never the stored credentials, whose secrets Satori doesn't return.
  For a data store with stored credentials it changes nothing unless
  `acceptCredentialRisk: true` is passed, and the result is then
  `{ warning, saved }` when Satori's answer no longer shows the credentials as
  set or can't show whether their secret was kept (see Security).
- **Breaking:** `admin_update_data_store` merges a `networkPolicy` passed
  with the current one field by field: `name`, `allowedRules` and
  `blockedRules` left out or null are kept, and a rule list passed replaces
  that list. When a kept field can't be sent back as it is, nothing is
  changed and the error asks for it (see Fixed).
- **Breaking:** five updates that replace a list return what a list passed
  drops, beside Satori's answer as `saved`. In 0.11.2 they returned Satori's
  answer alone.
  - `admin_update_dataset`: `{ removed, saved }`, per list passed (owners by
    ID, approvers by type and ID, locations by data store and path names).
  - `admin_update_data_store`: `{ removed, saved }` for the network policy's
    `allowedRules` and `blockedRules`, with `warning` when there is one.
  - `admin_update_network_policy`: `{ removed, saved }`, the address ranges
    the new rule lists no longer cover.
  - `admin_update_masking_profile`: `{ removedTags, saved }`, the tags the
    new `maskConfigs` no longer mask.
  - `admin_update_group`: `{ removedMembers, addedMembers, saved }` for
    `members`, `addMembers` or `removeMembers`, plus `alreadyMembers` and a
    `note` when there are any. When the read showed no member list, `members`
    gives `{ note, saved }`. With `members`, a member without a `provider` or
    `dsType`, in the read or in `members`, is compared on type and name alone,
    so the counts can miss a change of provider or data store type.

  Each is a count and the first 50 entries. A list whose current entries
  can't be read is left out; when none is left, the result is Satori's
  answer alone (or `{ warning, saved }` for a data store). The descriptions
  of these tools and of `admin_update_security_policy` say not to pass back
  a list from a read whose output was cut.
- `admin_get_dataset_access` and `admin_get_all_dataset_access` describe one
  user's access (`userId`, else the signed-in identity) rather than who has
  access. `admin_create_data_store` points to `admin_list_dacs` with
  `allowForCreation: true` for its DAC.
- **Breaking:** `admin_create_group` and `admin_update_group` take `members`
  as objects by type instead of user-ID strings, which the API doesn't take:
  `{ "type": "USERNAME", name, email }`,
  `{ "type": "IDP_GROUP", name, provider }`,
  `{ "type": "DB_ROLE", name, dsType }` or
  `{ "type": "DIRECTORY_GROUP", name }`. Every member needs `name`, and an
  IDP_GROUP member needs `provider` (OKTA, AZURE, ONELOGIN or SCIM). A
  USERNAME member's `email` is optional, and null or `""` counts as left out.
  A DB_ROLE member's `dsType` is optional, as in the API, and sent only when
  given. Any other key is refused (a misspelled `ds_type`, for example),
  except the output-only fields `admin_get_group` shows: the `id` of a
  USERNAME, IDP_GROUP or DIRECTORY_GROUP member and an IDP_GROUP member's
  `email` and `displayName` are accepted and not sent, so members can be
  copied from there. An IDP_GROUP copy may need `provider` added, as the API
  doesn't document it in `admin_get_group`'s answer.
- **Breaking:** `admin_update_group` reads the group and keeps the name,
  description and members left out, and refuses a call with nothing to
  change.
  Unless `members` is passed, it changes nothing if Satori's answer has no
  members list, if a current member can't be sent back as it is (an
  IDP_GROUP member without `provider`, or a DB_ROLE member shown without a
  `dsType` the tool takes, since sending it back without one could change
  it), or if a nested group listed under `subGroups` isn't among the
  members.
- **Breaking:** `admin_update_user_access_settings` needs both
  `credentialExpirationValue`, a whole number from 1, and
  `credentialExpirationTimeframe`, one of the API's units: `Nanos`, `Micros`,
  `Millis`, `Seconds`, `Minutes`, `Hours`, `HalfDays`, `Days`, `Weeks`,
  `Months`, `Years`, `Decades`, `Centuries`, `Millennia`, `Eras` or `Forever`
  (see Fixed). The call replaces the user's setting. The description says
  that the tool can't return a user to the account default, and how long the
  units last:
  `Nanos`, `Micros` and `Millis` are fractions of a second, so even the
  largest value lasts only about 2 seconds, 36 minutes or 25 days; `Decades`
  to `Eras` last decades or longer, and only `Forever` has no end.
- **Breaking:** `admin_update_user_profile` and `user_update_profile` refuse a
  call with neither `firstName` nor `lastName`, and empty names. The API takes
  both names, so a name left out is read and sent back: from the user's
  record, or for `user_update_profile` from the caller's own profile. If it
  can't be read, nothing is changed.
- **Breaking:** `admin_update_azure_saml_idp` keeps a setting left out only
  when Satori's record of the provider includes it; otherwise it changes
  nothing until the setting is passed or listed in `allowClearing`. Passing
  all five settings works as before, without a read.
- `admin_get_identity_provider` no longer promises a status or SAML settings,
  and the Azure SAML certificate tools say that `satoriPublicCert` comes from
  `satoriPublicCerts` in the result of any Azure SAML write and that no
  read-only tool returns certificates.
- **Breaking:** `admin_create_security_policy` and
  `admin_update_security_policy` take typed `profiles` (`masking`
  `{ active, rules }`, `rowLevelSecurity` `{ active, rules, maps }`): enums
  are checked, unknown keys are refused at every level, and null counts as
  left out. `name` can't be empty. On update `name` is optional, and what is
  left out is kept: the name, a whole profile, and within a profile passed,
  its `active`, `rules` or `maps` (a list passed replaces that list). The
  update changes nothing when Satori's answer lacks a profile it would keep,
  and refuses a call with nothing to change. In a row-level security rule's
  filter, the deprecated `locationPrefix` is not sent beside a `locationPath`;
  when it is the filter's only location, it is refused unless it names its
  outermost level (`db`; `catalog` or `db` for Athena; `bucket`; Databricks
  `catalog`; GraphQL `endpoint`). Rules kept from the current policy are sent
  back as they are.
- **Breaking:** `admin_create_masking_profile` and
  `admin_update_masking_profile` take typed `maskConfigs`: at least one mask,
  `type` from the API's mask types, unknown keys refused; null fields and a
  mask's `id`, as `admin_get_masking_profile` shows them, are accepted and not
  sent. `name` can't be empty. `admin_update_masking_profile` reads the
  profile: `name`, `description` and `maskConfigs` are optional and kept when
  left out, and a call with only `id` is refused.
- **Breaking:** the security policy tools refuse the ID `statistics`, and the
  masking profile tools the ID `templates`, in any case: they are fixed routes
  beside the API's `{id}` routes (see Fixed).
- **Breaking:** `admin_get_asset_children` and `user_browse_data_hierarchy`
  require `dataStoreId`, which the API needs, and `parentId` is optional. The
  descriptions say where to get the data store ID, and to find a starting
  asset with a search, since the API doesn't document what is listed without
  `parentId`.
- `user_browse_data_hierarchy` asks Satori to count the children
  (`calculateTotalCount: true`), so `count` in its result is the total, and
  its description says more pages exist while (page + 1) × pageSize is less
  than `count`.
- **Breaking:** the search filters keep their names but now reach Satori (see
  Fixed), so they narrow the results: `tags` on both search tools takes
  classifier IDs (e.g. `EMAIL`), and `categories` takes category IDs (e.g.
  `pii`). `admin_update_asset_classification` takes classifier IDs, not
  categories, as `addTags` and `removeTags`.
- **Breaking:** `admin_create_custom_classifier` and
  `admin_update_custom_classifier` take a typed `scope` (`datasetIds`,
  `includeLocations`) and `config` (`type` SATORI_BASED, CUSTOM or
  NON_AUTOMATIC, and that type's fields) instead of free-form objects; unknown
  keys are refused. `includeLocations` takes the dataset tools' locations,
  `{ dataStoreId, locationPath }`, where one with only `dataStoreId` is the
  whole data store. The deprecated `location` is checked against its type and
  sent only without a path, and a null `locationPath`, part `type` or
  `location` counts as left out.
- **Breaking:** `admin_update_custom_category` and
  `admin_update_custom_classifier` read the node and send it back whole:
  `name` (now optional), `description` and `parentNode` left out are kept, and
  `parentNode: null` sends the update without a parent, to move the node to
  the top level (the result has a note if Satori's answer still names a
  parent). Satori's documented record has no color, scope or config, so when
  the record doesn't show one the call leaves out, nothing is changed unless
  that value or the matching `allowClearing...` flag is passed. A node of the
  other kind, or an answer that isn't the node asked for, is refused.
- **Breaking:** `admin_create_network_policy` and
  `admin_update_network_policy` take rules as
  `{ ipRanges: [{ ipRange }], note }` instead of free-form records; other keys
  are refused, including the `start` and `end` the old description asked for.
  `name` can't be empty, and the create tool refuses a call with no name and
  no rules. A rule's `note` may be null, as reads show it, and counts as left
  out. `admin_update_network_policy` reads the policy, keeps what is left out
  and refuses a call with nothing to change.
- **Breaking:** `admin_update_dac_upgrade_config` takes `upgradeConfig`
  instead of `type`, `version` and `maintenanceWindow`:
  `{ "type": "MANUAL" }`, `{ "type": "AUTO", maintenanceWindow }` or
  `{ "type": "SELECTIVE", "version": "<version>" }`. Fields of another type
  are refused. An AUTO config's `maintenanceWindow` is
  `{ frequency, startTime, duration }`, all required: `frequency` is
  `{ "type": "WEEKLY", "day": "SUN" }` (any day of the week) or a MONTHLY one
  with a day from 1 to 31, `startTime` is HH:MM, such as `"02:00"`, and
  `duration` is in whole hours from 8.
- **Breaking:** `admin_update_dac_log_collection` takes `permission` (SATORI
  or CUSTOMER) instead of `config`, and refuses an empty `dacId` (see
  Fixed).
- **Breaking:** `admin_create_dac_access_token` and
  `admin_update_dac_access_token` refuse an `expirationTime` that isn't an ISO
  8601 date-time with a time zone, and an empty `name`.
  `admin_update_dac_access_token` reads the token and keeps what is left out;
  `name` is optional, and a call with nothing to change is refused.
- `admin_list_dac_access_tokens` and `admin_list_private_dacs` ask for 50
  records when `pageSize` is left out, instead of Satori's default of 5.
- **Breaking:** `admin_update_account_settings` reads the account and keeps
  what is left out; `name` is optional, `ssoValidLoginHours` is a whole number
  from 1, and a call with nothing to change is refused. It never sends SSO on
  without SAML metadata: it asks for `ssoMetadataXml` when Satori doesn't
  return the current metadata, and for `ssoEnabled` when the record has
  metadata but doesn't say whether SSO is on.
- **Breaking:** `admin_update_data_portal_settings` reads the account and
  keeps what is left out, and refuses a call with nothing to change.
  `defaultCredentialExpirationValue` (a whole number from 1) and
  `defaultCredentialExpirationTimeframe` (the units listed above; it was any
  string) go together. `defaultPurpose` must be one of the purposes the update
  sends, matched exactly, or `""` for none, so new purposes that drop the
  current default need `defaultPurpose` too. When the account record doesn't
  show the purposes or the default purpose, the predefined-purposes endpoint
  is checked before they are left out; if it shows them, or can't be read,
  nothing is changed.
- **Breaking:** `admin_update_account_notifications` takes a non-empty list of
  `{ notificationKeys, recipients, channel, active }` objects (`channel` EMAIL
  or SLACK; see Fixed); a setting's `updatedAt`, as the result's `before`
  shows it, is accepted and not sent. It reads the account first and changes
  nothing if that fails, and returns `{ before, saved }`: the settings the
  account had, and Satori's answer. The API doesn't say whether the list
  replaces the settings or adds to them, so a `note` names the settings in
  `before` that the list leaves out (matched on channel and
  notificationKeys); send them again to keep them.
- **Breaking:** empty strings are refused for many names, IDs and filter
  values, for example `userId` of `admin_get_dataset_access`,
  `dataStoresFilter` of `admin_list_datasets`, the ID, tag and category
  filters of `admin_search_assets` and `user_search_data_assets`, `addTags`
  and `removeTags`, and `name` and `parentNode` of
  `admin_create_custom_category`.
- `user_start_query_session` reads up to 500 data stores and 500 datasets, 100
  per page. When there are more, or a later page fails, its notes say so (with
  the reason) and its lists and totals cover only what was read.
- `/satori-audit` calls `admin_query_audit_log` at most 5 times (about 500
  records). When a page is cut to fit the output limit, it starts over with
  the smaller page size `nextSteps` gives only when the calls left can read
  past the records it has; otherwise it analyzes what it read. The report
  says how many of the matching entries it covers.
- `/satori-classify` pages through data stores, filters and tags with
  category and classifier IDs, and counts only active masking rules as
  coverage. It reads every page of a table's columns, until a page comes back
  shorter than the page size asked for and without a truncation note; for a
  page of columns cut to fit the output limit, it makes the call the note
  gives and keeps its smaller page size. A search page cut that way isn't
  taken for the last page: the review says it covers only the assets that
  came back, and offers to read on as the note says. When a column page's
  note gives no call to make, the review says that not all of that table's
  columns were read.
- `/satori-access` checks a user's access by user ID and a group's through
  every page of the dataset's instant access rules, and reads an existing
  rule's expiry from the rule. After a page cut to fit the output limit, it
  makes the call the note gives; when the note gives none, it says that not
  every rule could be read instead of concluding that the group has no rule.
- `/satori-query` reads the fields `user_start_query_session` returns:
  `totalAccessible`, `requestableDatasets` and `notes`. When `notes` says a
  list is partial and no accessible dataset came back, it doesn't tell the
  user they have no access, and follows `nextSteps` first. It shows each
  accessible dataset's name, ID and data stores, with no access level, since
  the records have none. Without access, it offers a dataset from
  `requestableDatasets`, and calls `user_browse_datasets` only when that list
  is empty.
- The `build` script is now `compile` (`npm run compile`). With a `build`
  script, npm ran `npm install` with the development dependencies, and
  esbuild's install script, in a temporary copy each time npx installed the
  package from git.

### Removed

- **Breaking:** `admin_list_alerts`, `admin_get_alert`, `admin_dismiss_alert`
  and `admin_resolve_alert`. They called `/api/v1/alert`, which isn't in the
  Satori API spec, and the two writes guessed at the request format. The
  `ACTION_ALERT` audit-log filters and `admin_update_account_notifications`
  stay.
- The `snowflake-sdk` and `@databricks/sql` dependencies.
- `docs/satori_api_052026.yaml`, Satori's API spec, which isn't distributed
  with this repository. Line references to `docs/satori_api_052026.yaml` in
  code comments are to a local copy kept there, which git ignores. The
  contract test reads the file `SATORI_API_SPEC` names or, when that isn't
  set, that local copy. Without that file, the tests that read the spec are
  skipped, and the first test's skip reason says how to provide it. With
  `SATORI_REQUIRE_API_SPEC=1`, the contract test fails instead: one test
  reports the missing spec, and the rest stay skipped. The file's SHA-256 must
  be `SPEC_SHA256` in `tests/spec-contract.test.ts`, the version the test's
  tables were built against, or the test fails and says how to re-pin. CI
  decodes the spec from the `SATORI_API_SPEC_BZ2_B64` repository secret, the
  output of `bzip2 -9 -c <spec> | base64 | tr -d '\n'`, and then requires it.
  Runs on pull requests from forks, and runs Dependabot triggered, don't get
  the secret, so there the contract test is skipped with a notice; in other
  runs, an empty secret skips it with a warning.

### Fixed

- `admin_grant_instant_access` sent a body that didn't match the API spec, so
  the requested expiry was never part of the request. It now sends an explicit
  expiration and reads the new rule back. If Satori doesn't confirm an expiry
  in the future and no more than 5 minutes later than requested, the grant is
  deleted again; if that delete fails, the error names the rule to revoke.
- Rule updates no longer make an expiring rule permanent, stop revoking unused
  access, or drop its security policies, approvers and suspended flag when
  those arguments are left out.
- `admin_approve_request` sends its note as `approverNote`, the field the API
  reads, instead of `note`.
- The signed-in user's email is now found for OAuth sign-ins whose token
  carries only an opaque `sub`, so their past requests can be matched.
- PostgreSQL and Redshift dates and timestamps are returned as the
  database's own text. They used to be converted to JavaScript dates in the
  server's local time zone, which shifted them in the JSON result and dropped
  microseconds. Floating-point `NaN` and `Infinity` are returned as text
  instead of `null`. Arrays of dates, timestamps, `NUMERIC` and floats come
  back as JSON arrays of those values; `NUMERIC` arrays no longer lose
  precision.
- A PostgreSQL or Redshift connection dropped by the server no longer
  crashes the MCP server.
- With `SATORI_USER_TOKEN` and a service account both set, the service
  account is kept as the fallback for reading a dataset's data policy, as
  after an OAuth sign-in, so `user_request_access` works.
- `user_auth_status` reports an expired sign-in as expired instead of
  active.

- Filters the API doesn't have were sent and ignored, so results came back
  unfiltered: `admin_list_access_rules` sent `parentId` and returned every
  rule in the account; `admin_search_assets` sent `dataStoreIds`, `tags` and
  `categories`, and `user_search_data_assets` sent `tags`, which are now sent
  as the API's `dataStoreId`, `tag` and `category`, repeated for each value;
  `admin_list_security_policies` sent `page`, `pageSize` and `search`.
- The audit tools sent no time window unless `from` and `to` were given, and
  the API requires both, so those calls failed with HTTP 400.
  `admin_export_audit_log` called the deprecated
  `/api/data-flow/{accountId}/export`; it now calls `/api/export/data-flow`.
- `admin_query_audit_log` and `admin_get_access_rule_history` send the empty
  `nextPageToken` the API asks for on the first page.
  `admin_query_audit_log`'s description gave action types without the
  `ACTION_` prefix.
- `admin_get_asset_children` and `user_browse_data_hierarchy` failed with HTTP
  400 without the required `dataStoreId`.
- `admin_list_dataset_access_requests` sent the dataset ID where the API takes
  the dataset's data policy ID. It now reads the dataset for that ID first,
  and refuses a dataset without one.
- `admin_create_custom_category` and `admin_create_custom_classifier` send the
  required `accountId`. `admin_list_masking_templates` no longer sends
  `accountId`, and `admin_get_custom_taxonomy` no longer sends paging, which
  those endpoints don't take.
- `admin_get_security_policy` with the ID `statistics` returned policy
  statistics, and `admin_get_masking_profile` with `templates` the masking
  templates.
- Updates sent only the arguments given to an API call that replaces the whole
  object, so what was left out could be cleared: `admin_update_group` (a
  rename could clear the members), `admin_update_masking_profile` (the
  description), `admin_update_security_policy` (passing one profile dropped
  the other), `admin_update_custom_category` and
  `admin_update_custom_classifier` (the parent, description and more),
  `admin_update_network_policy` (an id-only call sent `{}`),
  `admin_update_dac_access_token`, `admin_update_account_settings` (a rename
  could clear the SSO settings), `admin_update_data_portal_settings`,
  `admin_update_azure_saml_idp`, and the profile tools, which sent one name
  where the API takes both. `admin_update_dataset` left out the custom policy
  and default security policies, and `admin_update_data_store` sent back the
  whole record it read, output-only fields included.
- `admin_update_user_access_settings` could send `{}`, a value without a
  unit, or any string as the unit, and `admin_update_data_portal_settings`
  sent an expiration value without a unit and dropped a timeframe given
  without a value.
- `admin_update_data_store` sent a `networkPolicy` passed in place of the
  current one, whole, so a field left out of it, such as `blockedRules`, was
  sent without its current value.
- `admin_update_dac_upgrade_config` sent `version` and `maintenanceWindow`
  whatever the type, and `admin_update_dac_log_collection` and
  `admin_update_account_notifications` took free-form objects where the API
  defines each shape.
- `admin_update_dac_log_collection` with an empty `dacId` changed log
  collection for the whole account; an empty `dacId` is now refused.
- `admin_create_network_policy`'s description asked for IP ranges as
  `{ start, end }`, which the API doesn't have.
- `admin_list_dacs` left out DACs not available for a new data store, because
  of the API's `allowForCreation=true` default. It now sends
  `allowForCreation=false` unless `true` is passed.
- `user_start_query_session` read only Satori's default of 5 data stores and 5
  datasets, so its matches, totals and `dataStoreType` filter missed most of
  an account and it could report no access where there was some.
- The startup line no longer says `auth: service-account` when only
  `SATORI_SERVICE_ACCOUNT_ID` is set.
- The message that the server is running unauthenticated is printed only
  after the settings are checked, so a server that stops on a missing or
  invalid setting prints only the error.

### Security

- Dependencies updated within their existing version ranges, including the MCP
  TypeScript SDK (1.29.0 to 1.32.2). As of 2026-12-07, `npm audit --omit=dev`
  reports no known vulnerabilities; the 0.11.2 lockfile had 29 (2 critical, 20
  high).
- **Breaking:** every identifier in a Satori API path is URL-encoded as
  exactly one path segment; empty values, `.`, `..`, control characters and
  values over 256 characters are refused, and a request whose URL would leave
  the configured host or base path is refused too. Before, an ID passed to a
  self-service tool, such as
  `../../users/<id>/database-credentials?withPassword=true#`, could reach any
  endpoint the token allowed.
- **Breaking:** secrets stay out of tool arguments and results: sign-in
  secrets come only from the environment, new service account keys go to a
  private file, and values of secret-named fields (`password`, `apiKey`,
  `token`, `awsExternalId` and similar), whatever their type, are redacted
  from successful results at any depth, with a note that names them and says
  where to view them (the Satori console, or the data portal for a data
  consumer's tool); anything nested more than 64 levels deep is removed. Query
  rows are not redacted. The account activation link is no longer returned.
  The service-account token response is never quoted in an error, even when it
  isn't JSON, and a token that isn't a valid Bearer token is refused.
- **Breaking:** a tool that changes something (any but a read tool or
  `user_execute_query`) refuses, before it runs, an argument that carries a
  marker this server puts in results: a string containing
  `… [truncated N characters]` (also with `...`, other spacing or case, or
  commas in the number), `[removed: nested too deeply]`, or `[redacted]` as
  the value of a secret-named field. Such a value copied from a result would
  have replaced the full value in Satori with its start, or set a secret to
  `[redacted]`. The error names each argument (up to 10) and says that nothing
  was changed. For a marker in a part that an update keeps when it is left
  out, it names that part to leave out whole to keep its current value: the
  argument, or a part the update keeps on its own, such as
  `profiles.rowLevelSecurity.rules`, never a value inside a list or inside an
  object the update replaces whole. When the marker lies below that part, it
  says not to remove only the marked value or, inside a list, the entry that
  holds it: the part is sent as passed, so that would clear the value or
  delete the entry (a row-level security rule, say). For a marker anywhere
  else, it says that leaving the value out, or, for a nested value, the entry
  or field that holds it, would send the call without it: in any argument of a
  tool that keeps nothing it isn't given, and in an argument of a keeping
  update that no such part covers, such as an ID, or `addMembers` and
  `removeMembers` of `admin_update_group`. To make the change, the actual
  value has to come from the user or the Satori console (the data portal for a
  data consumer's tool). The refused call doesn't count against the rate
  limit.
- Errors and notes JSON-quote each of these values from Satori's answer on one
  line, with control characters and line and paragraph separators turned into
  spaces, and cut it to 80 characters (256 for rule IDs, data store IDs and
  database names, which are copied back, and for a connection's host and
  user): those about group members and nested groups, access rule time limits
  and expiries, the ID of a new instant access rule, the current default
  purpose, notification settings, and taxonomy node IDs, types and parents,
  and in `user_execute_query`'s answers the data store IDs and database names
  to choose from, a data store type it can't query, and the host, database and
  user of an incomplete PostgreSQL or Redshift connection. A number, a time
  the server can read, or a value it knows, such as a member type or a time
  unit, is shown in plain form. Text stored in Satori can't then read as part
  of the server's own message. Two kinds of error repeat text unquoted: API
  error messages repeat Satori's short message field, cut to 300 characters
  and kept on one line the same way, and a database driver's own error, such
  as a failed host lookup or a refused connection, is repeated as the driver
  gives it, so it can name the host, database or user from Satori's answer,
  line breaks included (the data notice on `user_execute_query`'s answers
  covers it).
- A `user_login` that finishes while other calls are in flight can't be
  undone by them: a service-account token fetched meanwhile no longer
  replaces the user's token (calls would otherwise have run as the service
  account), and a user identity looked up for the previous sign-in is
  discarded, so ownership checks and credential calls can't act on the
  previous user. `user_request_access` no longer files requests, or takes
  self-service grants, as the service account when nobody has signed in.
- OAuth sign-in requires the state, which is now 128 bits and compared in
  constant time. An attempt works once and expires after 10 minutes. The
  token is requested from, and sent to, `https://app.satoricyber.com` only.
  The exchange times out after 60 seconds, follows cancellation and caps the
  response size. Its errors show the HTTP status and only the standard
  `error` and `error_description` fields, and a successful response is never
  echoed. An access token that isn't a valid Bearer token is refused.
- A bearer token with characters an HTTP header can't carry, from OAuth or
  `SATORI_USER_TOKEN`, is refused before the request is sent, and the error
  doesn't quote it. Before, the request error quoted the whole
  `Authorization` header.
- `user_cancel_request` sends the same request an approver uses to reject, so
  an approver could reject someone else's request through it, and
  `user_get_request_status` showed any request. Both now read the request
  first and refuse unless its requester (the `user` field) is the caller's
  email address or user ID. `user_my_access_requests` no longer returns other
  people's requests. Email addresses are compared folding only ASCII letters,
  so Unicode look-alikes (such as the Kelvin sign for `k`) never match.
- `admin_update_instant_access` can no longer move an expiration more than 72
  hours ahead, which got around the limit on new grants. Making permanent
  access expire needs a new `expiration`, held to the same limit, so an old
  expiration the rule still stores, which could be weeks away, is never
  reused.
- `SATORI_SECRET_OUTPUT_DIR` is refused when it is writable by others, inside
  a git working tree, or, on macOS, has ACL entries that give access. A new
  key file that inherits such an entry is deleted before anything is written
  to it. `.gitignore` ignores `satori-service-account-*.key`.
- The read-only SQL check refuses SQL wherever the database might read it
  differently (comments, quoting, non-ASCII characters, or a keyword written
  right after a number, as in `1e1DELETE`), and a read-only setup step that
  fails refuses the query instead of running it unprotected. MySQL
  connections set `multipleStatements: false` explicitly. On SQL Server, table
  hints that take or hold locks (`TABLOCK`, `HOLDLOCK`, `PAGLOCK`, `ROWLOCK`,
  `SERIALIZABLE`, `REPEATABLEREAD`, `READCOMMITTEDLOCK`) are refused, so a
  query can't hold a table lock for the length of its transaction.
- The read-only SQL check also refuses calls that hide the call or the
  function's name. On PostgreSQL and Redshift: a refused function's name
  after a dot, which PostgreSQL can run as a call (`(x).f` is `f(x)`, and
  `t.f` is `f(t)` when `t` has no column `f`), and `TREAT(x AS f)`, which
  PostgreSQL runs as `pg_catalog.f(x)` whatever `f` is, as in
  `SELECT TREAT(12345 AS pg_terminate_backend)`. On PostgreSQL, two kinds of
  name after a dot are accepted, apart from the names refused anywhere
  (`lo_*`, `dblink*` and the AWS, Azure and Google extension schemas): a
  table with its schema in front right after FROM, JOIN or TABLE, a comma in
  the FROM list or the start of a parenthesized join
  (`FROM extensions.pg_stat_statements`), and a table between a schema and a
  column (`public.pg_transactions.amount`).
  [docs/sql.md](docs/sql.md#read-only-mode) lists the few places where such
  a table still needs a sub-select or a quoted label.
  On MySQL and MariaDB: a call to a quoted name with a non-ASCII or control
  character or a trailing space, which MySQL can match to a refused loadable
  function (`` `sys_éxec`('id') `` reaches `sys_exec`) and MariaDB to a
  refused built-in.
  Before a Snowflake or Databricks handoff: a function named through
  `IDENTIFIER(...)`, and a script transform whose command is a Databricks raw
  string (`USING r'...'`).
- CI runs with a read-only token, actions are pinned to commit SHAs and don't
  keep the token after checkout, and `npm audit --omit=dev --audit-level=high`
  fails the build on known high or critical advisories in runtime
  dependencies. Dependabot checks npm and GitHub Actions weekly.

- `admin_update_data_store` no longer sends a data store's stored credentials
  back: the API never returns their secrets, and it doesn't say whether Satori
  keeps credentials an update leaves out. A data store that has them is
  updated only with `acceptCredentialRisk: true`, and the result warns when
  Satori's answer no longer shows them as set or can't show whether their
  secret was kept.
- A dataset location with an unknown or misspelled key is refused. Before,
  `{ dataStoreId, location_path: [...] }` reached the API without its path,
  which can mean the whole data store.

## 0.11.2

Initial import into this repository.
