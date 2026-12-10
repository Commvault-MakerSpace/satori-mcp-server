# Tools

The server has 152 tools. Which of them an MCP client sees depends on two settings: the persona (`SATORI_PERSONA`) and whether admin writes are on (`SATORI_ENABLE_ADMIN_WRITES`).

The client shows each tool's full description to the agent. The description holds the details this page leaves out, such as what the tool returns and how to page through its results.

This page lists every tool with its effect, its arguments and the first sentence of its description. That list is generated from the code with `npm run docs:tools`, and a test fails when it is out of date. The rest of the page is written by hand.

## How tools are registered

### Personas

| `SATORI_PERSONA` | Tools registered |
|---|---|
| `user` | Sign-in tools and end-user tools |
| `admin` | Sign-in tools and admin tools |
| `both` (the default) | Sign-in tools, end-user tools and admin tools |

- The sign-in tools are `user_login` and `user_auth_status`. Every persona registers them.
- The end-user tools are the other `user_` tools. They act as the signed-in person: they browse the catalog, check and request your own access, and run SQL.
- The admin tools are the `admin_` tools. They administer the Satori account.

### Admin writes

- Admin tools whose names start with `admin_list_`, `admin_get_`, `admin_search_`, `admin_query_` or `admin_export_` only read. There are 59 of them.
- The other 70 admin tools change something in Satori. The server registers them only when `SATORI_ENABLE_ADMIN_WRITES=true`. Without it, the agent can't see them at all.
- No end-user tool needs `SATORI_ENABLE_ADMIN_WRITES`, `user_execute_query` included, and neither do the sign-in tools. That covers the end-user tools that change something: requesting access, cancelling your own request, rotating your own database credentials and changing your own name.

The [Tool counts](#tool-counts) table shows how many tools each combination registers. [configuration.md](configuration.md#personas-and-admin-writes) explains how to set both settings.

### Effects and annotations

Every tool has an entry in the policy table in `src/tool-policy.ts`. The entry gives the tool's effect and whether it is idempotent.

| Effect | Meaning |
|---|---|
| `read` | Changes nothing. |
| `write` | Creates or changes something, and takes nothing away as far as Satori's API spec describes the call. |
| `destructive` | Any other change. It can remove access or data, reset or reject something, or take away access, data, protection (masking, row-level security, blocked network ranges, a rule's security policies) or stored credentials, for example by replacing a whole list. |

Write and destructive tools are treated alike by the admin-writes setting and the rate limits. They differ only in the `destructiveHint` annotation.

Each tool carries these MCP annotations:

| Annotation | Value |
|---|---|
| `readOnlyHint` | `true` when the effect is `read` |
| `destructiveHint` | `true` when the effect is `destructive` |
| `idempotentHint` | From the policy table |
| `openWorldHint` | Always `false` |

`user_execute_query` is the exception. With read-only SQL (the default) it is annotated as read-only, not destructive and idempotent. With `SATORI_SQL_READ_ONLY=false` it is annotated as destructive and not idempotent. See [sql.md](sql.md#read-only-mode).

### Rate limits

Calls are counted per class, across the whole server process, in any 60-second window. The limits are fixed in the code.

| Class | Tools | Calls per 60 seconds |
|---|---|---|
| read | Every tool whose effect is `read` | 120 |
| write | Every tool whose effect is `write` or `destructive`, `user_login` included | 20 |
| query | `user_execute_query` | 30 |

A call over the limit is refused with the number of seconds to wait. See [security.md](security.md#what-the-server-enforces) for the other checks every tool call goes through.

## Conventions

### Paging

- Most list tools take `page` and `pageSize`. `page` is zero-based: 0, the default, is the first page. `pageSize` starts at 1. Both must be whole numbers.
- When `pageSize` is left out, Satori returns 5 entries per page (the default in its API spec).
- A few tools send their own page size when you leave `pageSize` out:
  - `admin_list_dacs`, `admin_list_service_accounts`, `admin_list_network_policies`, `admin_list_dac_access_tokens` and `admin_list_private_dacs` ask for 50.
  - `admin_export_access_rules`, `admin_export_access_rule_history`, `admin_export_access_requests` and `admin_export_asset_inventory` ask for 500 rows.
- `admin_query_audit_log` pages with `nextPageToken` only. Its `pageSize` is 1 to 1000, and Satori's default is 100.
- `user_search_data_assets`, `admin_search_assets` and `admin_get_access_rule_history` can also return a `nextPageToken`. Pass it back with the same filters and `pageSize`.
- `admin_list_security_policies` and `admin_get_custom_taxonomy` return the whole list in one response.
- `admin_list_pending_approvals` and `admin_export_audit_log` have no paging.

Each tool's description says how it pages and what `count` in its result means.

### Results cut to fit the output limit

A result longer than `SATORI_MAX_OUTPUT_CHARS` (100,000 characters by default) is cut to fit. The cut result has an `Output truncated:` note. The note says what was cut and how to see the rest: the call to make next (a page and a smaller `pageSize`), how to narrow the request, or where to see the rest in the Satori console or data portal.

- Follow the note instead of asking for `page + 1`. A cut page is shorter than the page Satori sent, so the next page would skip the entries cut from it.
- For the same reason, a cut page has no `nextPageToken`, even when more entries follow.
- When a tool that changes something has its result cut, the change was made. Only the result was cut.
- `admin_query_audit_log` and the four paged CSV exports (`admin_export_access_rules`, `admin_export_access_rule_history`, `admin_export_access_requests`, `admin_export_asset_inventory`) fit their pages themselves. The audit log says how to read on in `nextSteps`; those exports say it in a note before the CSV. `admin_export_audit_log` has no paging: it is cut like any other result, with the note after the CSV.

### Time windows

- `from` and `to` are in epoch milliseconds: 13 digits for current dates.
- A value that looks like seconds (10 or 11 digits) is refused. So is a `from` later than `to`.
- These tools default to the last 7 days. When you leave out `to`, it is the time of the call; when you leave out `from`, it is 7 days before `to`.
  - `admin_query_audit_log`
  - `admin_export_audit_log`
  - `admin_get_dashboard_metrics`
  - `admin_get_violation_summary`
  - `admin_get_data_flow_counters`
  - `admin_get_tools_breakdown`
- `admin_get_access_rule_history` has no default window.

### Updates and what you leave out

These 17 updates read the current values first, so anything you leave out keeps its current value.

- `admin_update_access_request_rule`
- `admin_update_self_service_rule`
- `admin_update_instant_access`
- `admin_update_security_policy`
- `admin_update_masking_profile`
- `admin_update_custom_category`
- `admin_update_custom_classifier`
- `admin_update_data_store`
- `admin_update_dataset`
- `admin_update_group`
- `admin_update_user_profile`
- `admin_update_azure_saml_idp`
- `admin_update_network_policy`
- `admin_update_dac_access_token`
- `admin_update_account_settings`
- `admin_update_data_portal_settings`
- `user_update_profile`

A list you pass to one of them still replaces the whole current list. To add an entry, pass the current entries plus the new one; `admin_update_group` also takes `addMembers` and `removeMembers`. If a current value can't be read, the tool changes nothing and says what to pass.

Five of these updates also report what a list you pass changes. Beside Satori's answer, as `saved`, they return a count and the first 50 entries:

| Tool | Field | What it lists |
|---|---|---|
| `admin_update_dataset` | `removed` | The owners, approvers and locations the new lists don't have |
| `admin_update_data_store` | `removed` | The address ranges the new network policy rules no longer cover |
| `admin_update_network_policy` | `removed` | The address ranges the new rules no longer cover |
| `admin_update_masking_profile` | `removedTags` | The tags the current masks cover and the new ones don't |
| `admin_update_group` | `removedMembers`, `addedMembers` | The members the update removes and adds |

A list whose current entries can't be read is left out of this summary.

These 9 updates send only what you give them:

| Tool | What it sends |
|---|---|
| `admin_update_user_roles` | The complete list of the user's roles. Roles not in the list are removed. |
| `admin_update_dac_upgrade_config` | A whole upgrade configuration, which replaces the current one. |
| `admin_update_dac_log_collection` | The log collection permission, for one DAC or for the whole account. |
| `admin_update_user_access_settings` | How long the user's temporary credentials stay valid, which replaces the current setting. |
| `admin_update_user_custom_attributes` | The attributes you pass. |
| `admin_update_asset_classification` | The tags to add and the tags to remove. |
| `admin_update_semi_structured_asset` | The new JSON path. |
| `admin_update_datastore_identity_provider` | The new identity provider. |
| `admin_update_account_notifications` | The notification settings you pass. The API doesn't say whether they replace the current settings or are added to them, so the tool reads the account first, returns the settings it had as `before`, and notes any that may have been removed. |

### Confirming changes

Every admin tool that changes Satori, except `admin_generate_datastore_ingress_port`, says in its description that the agent should confirm with the user before calling it. The server doesn't enforce this. Whether the user is asked depends on the agent and on the MCP client.

### Arguments

- Top-level arguments a tool doesn't declare are ignored without an error. A misspelt optional argument is therefore dropped silently.
- Inside nested objects, many tools refuse keys they don't know, for example in a security policy's `profiles` or a masking profile's `maskConfigs`.

### Reading the tables

| Column | Meaning |
|---|---|
| Effect | `read`, `write` or `destructive`, as described in [Effects and annotations](#effects-and-annotations). `not idempotent` means calling the tool again with the same arguments can do something again, such as create a second object. `keeps what you leave out` marks the updates that read the current object first ([Updates and what you leave out](#updates-and-what-you-leave-out)). For `user_execute_query` the column says it runs SQL, read-only unless `SATORI_SQL_READ_ONLY=false`. |
| Arguments | The tool's arguments in the order it declares them. `name` is required and `name?` is optional. `none` means the tool takes no arguments. |
| What it does | The first sentence of the tool's description. The agent sees the whole description. |

## Tool reference

Everything between the markers below is generated from the code by `npm run docs:tools`. Don't edit it by hand: change the tool's code, then run the script.

<!-- tool-reference:start: generated by npm run docs:tools, do not edit -->

### Tool counts

| Persona | Admin writes off (default) | `SATORI_ENABLE_ADMIN_WRITES=true` |
|---|---|---|
| user | 23 | 23 |
| admin | 61 | 131 |
| both | 82 | 152 |

### Sign-in

Registered in every persona. None of these tools needs `SATORI_ENABLE_ADMIN_WRITES`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `user_login` | write, not idempotent | `code?` | Sign in to Satori with OAuth in the browser, as the user. |
| `user_auth_status` | read | none | Check the current authentication status: mode (unauthenticated, user-token or service-account), whether a token is active, and when it expires. |

### End-user: catalog, access and requests

Registered when `SATORI_PERSONA` is `user` or `both` (the default). None of these tools needs `SATORI_ENABLE_ADMIN_WRITES`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `user_browse_datasets` | read | `search?`, `page?`, `pageSize?` | Browse available datasets in the data catalog. |
| `user_get_dataset_info` | read | `id` | Get details about a specific dataset: what data it contains, its description, and metadata. |
| `user_search_data_assets` | read | `search?`, `tags?`, `categories?`, `dataStoreIds?`, `datasetIds?`, `assetTypes?`, `page?`, `pageSize?`, `nextPageToken?` | Search for tables, columns, schemas and other data assets across all data stores. |
| `user_browse_data_hierarchy` | read | `dataStoreId`, `parentId?`, `page?`, `pageSize?` | List the direct children of an asset in a data store's asset tree (e.g. database → schema → table → column). |
| `user_get_asset_detail` | read | `id` | Get details about a specific data asset (table, column) including classification tags. |
| `user_my_dataset_access` | read | `search?`, `favorites?`, `recent?`, `page?`, `pageSize?` | List datasets with your access to each: hasPermission (true: you have access now), canRequest (true: you can request access) and hasPendingRequest (true: a request of yours is waiting), with each dataset's id, name, description and data stores. |
| `user_my_access_to_dataset` | read | `id` | Your access to one dataset (ID from user_my_dataset_access or user_browse_datasets): the dataset's access rules available to you (availableAccessRules, each with its id, type, accessLevel, security policy names, approvers, whether you can request it, and whether access under it expires: timeLimit.shouldExpire, without the time it ends), an instant access rule (instantAccessRule), your pending request if there is one (pendingRequest), and the dataset's administrators and approvers. |
| `user_my_connection_details` | read | `id` | Get connection strings and proxy host/port for a dataset you have access to. |
| `user_my_db_access` | read | `page?`, `pageSize?` | Your access at the data store level: records are datasets (id, name, description, dataStoreIds) and dataStoreDetails the data stores behind them (id, name, type, satoriHostname, port and databases in dbs). |
| `user_my_access_requests` | read | none | List your own access requests: your pending requests, and your past requests when your email address is known. |
| `user_get_request_status` | read | `id` | Check the status of one of your own access requests (pending, approved, rejected). |
| `user_list_self_service_rules` | read | `parentId`, `page?`, `pageSize?` | See a dataset's self-service access rules: access you can get at once, without approval. |
| `user_get_self_service_rule` | read | `id` | Get details of a specific self-service access rule. |
| `user_my_credentials` | read | none | Get the status of your Satori temporary database credentials — username and expiry. |
| `user_regenerate_credentials` | destructive, not idempotent | none | Regenerate your Satori temporary database credentials. |
| `user_update_profile` | write, keeps what you leave out | `firstName?`, `lastName?` | Change your own first name, last name or both in Satori. |
| `user_cancel_request` | destructive | `id`, `note?` | Cancel (withdraw) a pending data access request you submitted yourself. |
| `user_list_access_request_rules` | read | `datasetId`, `page?`, `pageSize?` | List the access request rules for a dataset — what access you can request, at what level, and who approves it. |
| `user_request_access` | write, not idempotent | `dataAccessRuleId`, `message?`, `purpose?`, `dataAccessLevel?`, `datasetId` | Request access to a dataset by submitting against one of its configured access rules. |

### End-user: SQL

Registered when `SATORI_PERSONA` is `user` or `both` (the default). None of these tools needs `SATORI_ENABLE_ADMIN_WRITES`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `user_execute_query` | runs SQL; read-only unless `SATORI_SQL_READ_ONLY=false` | `datasetId`, `sql`, `dataStoreId?`, `database?`, `maxRows?` | Query a dataset as the logged-in user (call user_login first). |
| `user_start_query_session` | read | `intent`, `dataStoreType?`, `search?` | Start a guided data query session. |

### Admin: audit log, metrics and exports

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). None of these tools needs `SATORI_ENABLE_ADMIN_WRITES`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_query_audit_log` | read | `from?`, `to?`, `dataStoreIdsFilter?`, `userNamesFilter?`, `toolsFilter?`, `actionTypesFilter?`, `tagsFilter?`, `countriesFilter?`, `ipsFilter?`, `governedQueries?`, `datasetsFilter?`, `securityPoliciesFilter?`, `hasIncidentsFilter?`, `pageSize?`, `nextPageToken?` | Query the audit log: the queries people and tools ran on the governed data stores, one page at a time. |
| `admin_get_dashboard_metrics` | read | `from?`, `to?`, `dataStoreIdsFilter?`, `userNamesFilter?` | Get aggregated dashboard metrics: total data stores, active data stores, governed vs total queries, distinct users count. |
| `admin_get_violation_summary` | read | `from?`, `to?`, `dataStoreIdsFilter?`, `userNamesFilter?`, `actionTypesFilter?`, `datasetsFilter?` | Get enforcement action counts: masked, blocked, alerted, others. |
| `admin_get_data_flow_counters` | read | `from?`, `to?`, `dataStoreIdsFilter?` | Aggregated data flow counters: data stores in use, distinct users, bytes processed, query counts. |
| `admin_get_tools_breakdown` | read | `from?`, `to?`, `dataStoreIdsFilter?` | See which BI/query tools (Python, Tableau, dbt, etc.) are accessing your data stores with query counts. |
| `admin_export_audit_log` | read | `from?`, `to?`, `dataStoreIdsFilter?`, `userNamesFilter?`, `toolsFilter?`, `actionTypesFilter?`, `tagsFilter?`, `countriesFilter?`, `ipsFilter?`, `governedQueries?`, `datasetsFilter?`, `securityPoliciesFilter?`, `hasIncidentsFilter?` | Export the audit log as CSV: the queries in one time window that match the filters, which are those of admin_query_audit_log. |
| `admin_export_access_rules` | read | `page?`, `pageSize?` | Export the account's data access rules, of every rule type, as CSV. |
| `admin_export_access_rule_history` | read | `page?`, `pageSize?` | Export the history of access rule changes (who created, changed or deleted rules, and when) as CSV. |
| `admin_export_access_requests` | read | `page?`, `pageSize?` | Export the account's access requests as CSV. |
| `admin_export_asset_inventory` | read | `page?`, `pageSize?` | Export the data inventory (assets) as CSV; Satori exports at most 100,000 assets. |

### Admin: access rules, requests and just-in-time grants

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 11 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_list_access_rules` | read | `datasetId`, `type?`, `page?`, `pageSize?` | List one dataset's data access rules of every type. |
| `admin_get_access_rule_history` | read | `from?`, `to?`, `performedBy?`, `page?`, `pageSize?`, `nextPageToken?` | View the history of access rule changes: who created, changed or deleted rules, and when; from and to limit it to a time range, in epoch milliseconds (values that look like seconds, and a from later than to, are refused). |
| `admin_list_instant_access_rules` | read | `parentId`, `page?`, `pageSize?` | List a dataset's instant access grants (rules). |
| `admin_get_instant_access_rule` | read | `id` | Get details of a specific instant access rule. |
| `admin_list_pending_approvals` | read | none | Get all data access requests waiting for your approval. |
| `admin_list_all_requests` | read | `search?`, `page?`, `pageSize?` | List data access requests across the whole account: each with its id, the identity it is for, the dataset, accessLevel, message, purpose and dates. |
| `admin_get_access_request` | read | `id` | Get full details of a specific access request. |
| `admin_approve_request` | destructive, not idempotent | `id`, `note?` | Approve a pending data access request. |
| `admin_reject_request` | destructive | `id`, `note?` | Reject a pending data access request. |
| `admin_list_access_request_rules` | read | `parentId`, `page?`, `pageSize?` | List a dataset's access request rules — who can request access, at what level, and who approves. |
| `admin_create_access_request_rule` | write, not idempotent | `datasetId`, `accessLevel`, `identityType`, `identity?`, `timeLimitShouldExpire`, `timeLimitUnitType?`, `timeLimitUnits?`, `unusedShouldRevoke?`, `unusedDaysUntilRevocation?`, `securityPolicyIds?`, `approvers?`, `requireApproverNote?`, `suspended?` | Create an access request rule for a dataset: who can request access, at what level, for how long, and who approves. |
| `admin_update_access_request_rule` | destructive, keeps what you leave out | `id`, `accessLevel?`, `timeLimitShouldExpire?`, `timeLimitUnitType?`, `timeLimitUnits?`, `makePermanent?`, `unusedShouldRevoke?`, `unusedDaysUntilRevocation?`, `disableUnusedRevocation?`, `securityPolicyIds?`, `approvers?`, `requireApproverNote?`, `suspended?` | Change an access request rule. |
| `admin_delete_access_request_rule` | destructive | `id` | Delete an access request rule. |
| `admin_create_self_service_rule` | write, not idempotent | `datasetId`, `accessLevel`, `identityType`, `identity?`, `timeLimitShouldExpire`, `timeLimitUnitType?`, `timeLimitUnits?`, `unusedShouldRevoke?`, `unusedDaysUntilRevocation?`, `securityPolicyIds?`, `suspended?` | Create a self-service access rule. |
| `admin_update_self_service_rule` | destructive, keeps what you leave out | `id`, `accessLevel?`, `timeLimitShouldExpire?`, `timeLimitUnitType?`, `timeLimitUnits?`, `makePermanent?`, `unusedShouldRevoke?`, `unusedDaysUntilRevocation?`, `disableUnusedRevocation?`, `securityPolicyIds?`, `suspended?` | Change a self-service access rule. |
| `admin_delete_self_service_rule` | destructive | `id` | Delete a self-service access rule. |
| `admin_grant_instant_access` | write, not idempotent | `datasetId`, `identityType`, `identityName`, `accessLevel?`, `expireInHours?`, `securityPolicyIds?`, `approverNote?` | Grant just-in-time (JIT) access to a dataset for one user, group or other named identity, ending after expireInHours (1-72, default 8). |
| `admin_revoke_instant_access` | destructive | `id` | Revoke a JIT instant access rule by ID. |
| `admin_update_instant_access` | destructive, keeps what you leave out | `id`, `accessLevel?`, `shouldExpire?`, `expiration?`, `makePermanent?`, `unusedShouldRevoke?`, `unusedDaysUntilRevocation?`, `disableUnusedRevocation?`, `securityPolicyIds?`, `suspended?` | Change an instant access rule (access level, expiration, unused-access revocation or security policies) without revoking and re-granting. |
| `admin_list_dataset_access_requests` | read | `datasetId`, `page?`, `pageSize?`, `search?` | List the data access requests of one dataset (datasetId from admin_list_datasets). |

### Admin: security policies and masking

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 6 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_list_security_policies` | read | `search?` | List the account's security policies (dynamic masking, row-level security) with each policy's id and name. |
| `admin_get_security_policy` | read | `id` | Get full details of a specific security policy. |
| `admin_get_policy_statistics` | read | none | Get usage statistics for security policies. |
| `admin_list_masking_profiles` | read | `page?`, `pageSize?` | List the account's masking profiles, with each profile's id, name and maskConfigs. |
| `admin_get_masking_profile` | read | `id` | Get details of a specific masking profile. |
| `admin_list_masking_templates` | read | none | List Satori's predefined masking profile templates: ready-made masking profiles, each with a name and its maskConfigs (mask types such as HASH, REDACT or EMAIL_PREFIX). |
| `admin_create_security_policy` | write, not idempotent | `name`, `profiles?` | Create a security policy: masking and row-level security rules that can be applied to datasets or access rules. |
| `admin_update_security_policy` | destructive, keeps what you leave out | `id`, `name?`, `profiles?` | Update a security policy (its id from admin_list_security_policies). |
| `admin_delete_security_policy` | destructive | `id`, `force?` | Delete a security policy (its id from admin_list_security_policies). |
| `admin_create_masking_profile` | write, not idempotent | `name`, `description?`, `maskConfigs` | Create a masking profile: a named set of masks, each for a classification tag (e.g. EMAIL_PREFIX for EMAIL). |
| `admin_update_masking_profile` | destructive, keeps what you leave out | `id`, `name?`, `description?`, `maskConfigs?` | Update a masking profile (its id from admin_list_masking_profiles). |
| `admin_delete_masking_profile` | destructive | `id` | Delete a masking profile. |

### Admin: datasets and data stores

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 8 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_list_datasets` | read | `search?`, `dataStoresFilter?`, `dataStoreTypeFilter?`, `page?`, `pageSize?` | List the account's datasets, optionally filtered by data store or data store type. |
| `admin_get_dataset` | read | `id` | Get full details of a dataset: name, description, locations, permissions, policies. |
| `admin_get_dataset_access` | read | `id`, `userId?` | One user's access details for one dataset: the access rules available to that user, the instant access rule that applies to them, their pending request, and the dataset's administrators and approvers. |
| `admin_get_all_dataset_access` | read | `userId?`, `search?`, `page?`, `pageSize?` | The datasets as one user sees them in the data portal: for each, hasPermission (the user has access now), canRequest (the user may request it) and hasPendingRequest. |
| `admin_list_data_stores` | read | `search?`, `page?`, `pageSize?` | List the data stores registered in Satori (Snowflake, PostgreSQL and so on), with each one's id, name, type and hostname. |
| `admin_get_data_store` | read | `id` | Get details of a specific data store. |
| `admin_create_data_store` | write, not idempotent | `name`, `hostname`, `type?`, `originPort?`, `dataAccessControllerId?`, `projectIds?`, `networkPolicy?` | Register a data store in Satori. |
| `admin_update_data_store` | destructive, keeps what you leave out | `id`, `name?`, `hostname?`, `originPort?`, `dataAccessControllerId?`, `projectIds?`, `networkPolicy?`, `acceptCredentialRisk?` | Update a data store's name, hostname, port, DAC, project IDs or network policy. |
| `admin_delete_data_store` | destructive | `id` | Delete (deregister) a data store from Satori. |
| `admin_create_dataset` | write, not idempotent | `name`, `description?`, `ownersIds`, `approvers?`, `includeLocations`, `excludeLocations?`, `permissionsEnabled?`, `customAccessRequestsEnabled?`, `externalUrl?` | Create a dataset: data from one or more data stores grouped as the unit of access control (users request and get access per dataset). |
| `admin_update_dataset` | destructive, keeps what you leave out | `id`, `name?`, `description?`, `ownersIds?`, `approvers?`, `includeLocations?`, `excludeLocations?`, `permissionsEnabled?`, `customAccessRequestsEnabled?`, `externalUrl?` | Update a dataset. |
| `admin_delete_dataset` | destructive | `id` | Permanently delete a dataset. |
| `admin_generate_datastore_ingress_port` | write, not idempotent | `id` | Generate or retrieve a custom ingress port for a data store. |
| `admin_update_datastore_identity_provider` | destructive | `id`, `identityProviderId` | Update the identity provider (IdP) that manages authentication for a data store. |

### Admin: inventory, classification and taxonomy

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 10 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_search_assets` | read | `search?`, `dataStoreIds?`, `datasetIds?`, `tags?`, `categories?`, `assetTypes?`, `page?`, `pageSize?`, `nextPageToken?` | Search the data inventory (databases, schemas, tables, columns and other assets) across all data stores. |
| `admin_get_asset` | read | `id` | Get details of a specific data asset including classification tags. |
| `admin_get_asset_children` | read | `dataStoreId`, `parentId?`, `page?`, `pageSize?`, `calculateTotalCount?` | List the direct children of an asset in a data store's asset tree (e.g. database → schema → table → column). |
| `admin_get_satori_taxonomy` | read | none | Get the built-in Satori classification taxonomy (PII, PHI, financial, etc.). |
| `admin_get_custom_taxonomy` | read | none | List the account's custom classification taxonomy: every custom category and classifier in one response (the API has no paging). |
| `admin_create_custom_category` | write, not idempotent | `name`, `description?`, `parentNode?`, `color?` | Create a custom classification category. |
| `admin_update_custom_category` | write, keeps what you leave out | `id`, `name?`, `description?`, `parentNode?`, `color?`, `allowClearingColor?` | Update a custom category (its id from admin_get_custom_taxonomy). |
| `admin_create_custom_classifier` | write, not idempotent | `name`, `description?`, `parentNode?`, `scope?`, `config?` | Create a custom classifier: a classification tag that Satori applies to matching columns. |
| `admin_update_custom_classifier` | destructive, keeps what you leave out | `id`, `name?`, `description?`, `parentNode?`, `scope?`, `config?`, `allowClearingScope?`, `allowClearingConfig?` | Update a custom classifier (its id from admin_get_custom_taxonomy). |
| `admin_delete_custom_taxonomy_node` | destructive | `id` | Delete a custom taxonomy node (category or classifier). |
| `admin_update_asset_classification` | destructive | `assetId`, `addTags?`, `removeTags?`, `notes?`, `forceDelete?` | Add or remove classifiers on a data asset (e.g. a column or table). |
| `admin_reset_asset_classification` | destructive | `assetId` | Reset all classification tags on an asset back to defaults. |
| `admin_remove_custom_classifier_from_locations` | destructive | `id` | Remove a custom classifier from all locations it is associated with, without deleting the classifier itself. |
| `admin_remove_satori_classifier_from_locations` | destructive | `id` | Remove a built-in Satori classifier from all locations it is associated with, without deleting the classifier. |
| `admin_update_semi_structured_asset` | destructive | `id`, `semiPart` | Update the JSON path for a semi-structured asset location (e.g., a JSON or Avro column). |

### Admin: users, groups, service accounts and identity providers

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 22 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_list_users` | read | `search?`, `page?`, `pageSize?` | List the account's users. |
| `admin_get_user` | read | `id` | Get details of a specific user including roles and status. |
| `admin_list_groups` | read | `search?`, `page?`, `pageSize?` | List the account's directory groups. |
| `admin_get_group` | read | `id` | Get a group's details and members. |
| `admin_create_group` | write, not idempotent | `name`, `description?`, `members?` | Create a directory group in Satori's user directory. |
| `admin_update_group` | destructive, keeps what you leave out | `id`, `name?`, `description?`, `members?`, `addMembers?`, `removeMembers?` | Update a directory group's name, description or members. |
| `admin_delete_group` | destructive | `id`, `force?` | Delete a directory group (ID from admin_list_groups). |
| `admin_get_user_roles` | read | `id` | Get all roles assigned to a specific user. |
| `admin_update_user_roles` | destructive | `id`, `rolesIds` | Replace all roles for a user. |
| `admin_get_service_account` | read | `id` | Get details of a specific service account, including its ID, description, and status. |
| `admin_create_service_account` | write, not idempotent | `description` | Create a new service account: a governed Satori identity for an agent or integration, separate from any human user. |
| `admin_delete_service_account` | destructive | `id` | Delete a service account. |
| `admin_reset_service_account_key` | destructive, not idempotent | `id` | Rotate a service account's API key, for example on a schedule or after a leak. |
| `admin_get_service_account_roles` | read | `id` | Get all roles assigned to a specific service account. |
| `admin_set_service_account_role` | destructive | `id`, `roleId` | Assign a specific role to a service account. |
| `admin_update_user_access_settings` | destructive | `id`, `credentialExpirationValue`, `credentialExpirationTimeframe` | Set how long a user's Satori temporary database credentials stay valid: credentialExpirationValue units of credentialExpirationTimeframe, e.g. 8 and Hours. |
| `admin_update_user_custom_attributes` | destructive | `id`, `attributes` | Set or update custom key-value attributes on a user. |
| `admin_reset_user_mfa` | destructive | `id` | Reset (clear) the MFA settings for a user. |
| `admin_send_activation_mail` | write, not idempotent | `id` | Send an activation email to a user. |
| `admin_toggle_user_password_login` | destructive, not idempotent | `id` | Toggle password-based login on or off for a user. |
| `admin_get_idp_group` | read | `id` | Get details of a specific IdP (identity provider) group including members and access settings. |
| `admin_list_idp_groups` | read | `search?`, `page?`, `pageSize?` | List IdP groups — groups from your identity provider (e.g. Okta, Azure AD). |
| `admin_get_identity_provider` | read | `id` | Get one identity provider (ID from admin_list_identity_providers): its name (providerName), the IDs of the data stores linked to it (linkedDataStores), and when it was created and last changed. |
| `admin_list_identity_providers` | read | `search?`, `page?`, `pageSize?` | List the identity providers configured for the account, each with its id, providerName and linkedDataStores. |
| `admin_delete_identity_provider` | destructive | `id` | Delete an identity provider configuration. |
| `admin_update_user_profile` | write, keeps what you leave out | `id`, `firstName?`, `lastName?` | Change a user's first name, last name or both (user ID from admin_list_users). |
| `admin_regenerate_user_credentials` | destructive, not idempotent | `id` | Regenerate Satori temporary database credentials for a user. |
| `admin_create_azure_saml_idp` | write, not idempotent | `provider`, `providerPublicCert?`, `providerIdentifier?`, `providerLoginUrl?`, `consumerEntityId?`, `consumerServiceUrl?` | Set up an Azure AD SAML identity provider for the account. |
| `admin_update_azure_saml_idp` | destructive, keeps what you leave out | `providerId`, `provider`, `providerPublicCert?`, `providerIdentifier?`, `providerLoginUrl?`, `consumerEntityId?`, `consumerServiceUrl?`, `allowClearing?` | Update an Azure AD SAML identity provider (providerId from admin_list_identity_providers). |
| `admin_generate_azure_saml_certificate` | write, not idempotent | `providerId` | Generate a new Satori certificate for an Azure SAML identity provider; the API allows 3 per provider. |
| `admin_activate_azure_saml_certificate` | destructive | `providerId`, `satoriPublicCert` | Make one Satori certificate of an Azure SAML identity provider the active one; Satori deactivates the others. |
| `admin_delete_azure_saml_certificate` | destructive | `providerId`, `satoriPublicCert` | Delete one Satori certificate from an Azure SAML identity provider. |
| `admin_extend_azure_saml_certificate` | write, not idempotent | `providerId` | Extend the expiry of the Satori certificate of an Azure SAML identity provider. |

### Admin: DACs, DAC tokens and network policies

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 10 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_list_dacs` | read | `search?`, `type?`, `allowForCreation?`, `page?`, `pageSize?` | List the account's Data Access Controllers (DACs), with each DAC's id, name, type, region, current version, upgradeConfig and logCollection. |
| `admin_list_service_accounts` | read | `search?`, `page?`, `pageSize?` | List the account's service accounts, with each one's id and description; pass an id to admin_get_service_account for details. |
| `admin_list_network_policies` | read | `search?`, `page?`, `pageSize?` | List the account's network access policies, with each policy's id, name, allowedRules, blockedRules and members (where it is assigned). |
| `admin_get_network_policy` | read | `id` | Get details of a specific network access policy including allowed/blocked IP rules. |
| `admin_create_network_policy` | write, not idempotent | `name?`, `allowedRules?`, `blockedRules?` | Create a network access policy for the account: the addresses allowed to connect (allowedRules) and blocked from connecting (blockedRules). |
| `admin_update_network_policy` | destructive, keeps what you leave out | `id`, `name?`, `allowedRules?`, `blockedRules?` | Update a network access policy's name, allowedRules or blockedRules. |
| `admin_delete_network_policy` | destructive | `id` | Delete a network access policy. |
| `admin_assign_network_policy_member` | destructive | `id`, `type`, `memberId` | Assign a network access policy to a data store or to management traffic. |
| `admin_list_dac_package_releases` | read | none | List available DAC package versions — recommended stable and beta releases. |
| `admin_update_dac_upgrade_config` | write | `id`, `upgradeConfig` | Set how a DAC is upgraded, replacing its current upgrade configuration (admin_list_dacs shows each DAC's upgradeConfig). |
| `admin_list_dac_access_tokens` | read | `page?`, `pageSize?`, `search?` | List DAC access tokens (the token values are not included). |
| `admin_get_dac_access_token` | read | `id` | Get details of a specific DAC access token including its permissions and expiration. |
| `admin_create_dac_access_token` | destructive, not idempotent | `dacId`, `name`, `expirationTime?`, `permissions?`, `enable?` | Create or renew a DAC access token for a specific DAC. |
| `admin_update_dac_access_token` | destructive, keeps what you leave out | `id`, `name?`, `expirationTime?`, `permissions?`, `enable?` | Update a DAC access token: rename it, change its permissions, enable or disable it, or change its expiration. |
| `admin_delete_dac_access_token` | destructive | `id` | Delete a DAC access token. |
| `admin_list_private_dacs` | read | `page?`, `pageSize?`, `search?` | List the account's private (self-hosted / BYOC) Data Access Controllers. |
| `admin_list_dac_available_packages` | read | `id`, `recommended?` | List all available package versions for a specific DAC. |
| `admin_trigger_dac_log_upload` | write, not idempotent | `id` | Trigger a log upload for a DAC. |
| `admin_update_dac_log_collection` | write | `dacId?`, `permission` | Set the log collection permission of DACs. |

### Admin: account and data portal settings

Registered when `SATORI_PERSONA` is `admin` or `both` (the default). The 3 tools here whose effect is write or destructive are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

| Tool | Effect | Arguments | What it does |
|---|---|---|---|
| `admin_update_account_settings` | destructive, keeps what you leave out | `name?`, `ssoEnabled?`, `ssoMetadataXml?`, `ssoValidLoginHours?` | Update the account's general settings: its name and SSO (ssoEnabled, ssoMetadataXml, ssoValidLoginHours). |
| `admin_get_account_theme` | read | none | Retrieve the account's visual theme settings: colors, logo, and design customizations for the data portal. |
| `admin_get_identities_with_custom_expiration` | read | none | List all users and groups that have a custom temporary credentials expiration time configured (different from the account default). |
| `admin_update_data_portal_settings` | destructive, keeps what you leave out | `defaultCredentialExpirationValue?`, `defaultCredentialExpirationTimeframe?`, `preDefinedDataAccessPurposes?`, `defaultPurpose?`, `enablePersonalAccessToken?` | Update the data portal settings: the default expiration of users' temporary credentials (defaultCredentialExpirationValue and defaultCredentialExpirationTimeframe, always passed together, e.g. 8 and Hours), the predefined data access purposes users pick from when they request access, the default purpose, and whether users may create personal access tokens. |
| `admin_update_account_notifications` | destructive, not idempotent | `notifications` | Send the account's notification settings for DAC alerts (DAC version updates and certificate expirations). |
| `admin_get_predefined_access_purposes` | read | none | Get the list of predefined data access purposes configured in the data portal. |

<!-- tool-reference:end -->

## Notes on specific tools

**`user_browse_datasets` and `user_get_dataset_info`.** Both try Satori's admin dataset endpoints first. If that fails and the server is signed in with a user token, they fall back to the data portal's views of your own access. `user_browse_datasets` then lists datasets as the data portal shows them to you, with `hasPermission`, `canRequest` and `hasPendingRequest`. `user_get_dataset_info` returns your access details for the dataset (the rules available to you, any pending request, the approvers) rather than its locations. Data consumers usually can't read the admin endpoints, so they usually get the fallback.

**Tools that need your own sign-in.** Eight tools act on the signed-in person and return an error without a user sign-in (an OAuth sign-in with `user_login`, or a personal access token in `SATORI_USER_TOKEN`). A service account isn't enough. The tools are `user_execute_query`, `user_my_credentials`, `user_regenerate_credentials`, `user_update_profile`, `user_my_access_requests`, `user_get_request_status`, `user_cancel_request` and `user_request_access`. See [configuration.md](configuration.md#tools-that-need-your-own-sign-in).

**`user_request_access` and `admin_list_dataset_access_requests`.** Satori files access requests under the dataset's data policy, so both tools first read the dataset for its data policy ID. When the server is signed in with a user token and that read fails, it is tried again with the service account, if `SATORI_SERVICE_ACCOUNT_ID` and `SATORI_SERVICE_ACCOUNT_KEY` are also set. Without them, a refused read (HTTP 401 or 403) returns an error that suggests setting them. See [configuration.md](configuration.md#service-account-and-user-sign-in).

**`user_my_access_requests`.** It reads one list of up to 50 of your datasets that have a pending request, and the request details for the first 25 of them. It reads your past requests only when your email address can be worked out from your sign-in, and then one page of up to 50. Notes in the result say when there are more; see the rest in the Satori data portal.

**`user_start_query_session`.** It reads up to 500 data stores and 500 datasets that match `search`. When there are more, its notes say so, and its lists and totals cover only what it read.

**`user_execute_query`.** It runs SQL as the signed-in user. [sql.md](sql.md) covers the supported data stores, read-only mode, limits and the Snowflake and Databricks handoff.

**`admin_grant_instant_access`.** `expireInHours` is a whole number from 1 to 72, and 8 by default. After creating the grant, the tool reads it back. If Satori doesn't confirm an expiry in the future and no later than the one requested (allowing 5 minutes for rounding), the tool removes the grant again and returns an error. If the removal fails too, the error says so and names the rule to revoke. This check needs Satori's answer to the create request. If that answer has no rule ID, or the create request times out or is cancelled, nothing is checked or removed: look for the grant with `admin_list_instant_access_rules` and revoke it if it has no expiry. On success it returns the rule ID to pass to `admin_revoke_instant_access`.

**`admin_create_data_store`.** It refuses the types MONGO, DATABRICKS and FABRIC, which need settings this tool doesn't send. Register those data stores in the Satori console.

**`admin_update_data_store`.** It reads the data store first and sends its settings back with your changes. Satori never returns stored credentials, so they can't be sent back, and Satori's API doesn't say whether it keeps credentials an update leaves out. For a data store with stored credentials, the tool changes nothing unless you pass `acceptCredentialRisk: true`, which its description tells the agent to do only after the user agrees.

**`admin_create_service_account` and `admin_reset_service_account_key`.** Satori shows a new service account key only once. These tools write the key to a new file in `SATORI_SECRET_OUTPUT_DIR`, readable only by the user running the server, and return the file's path as `keyFile`. The key itself never appears in the result. Without a usable directory, the tools refuse before calling Satori. See [configuration.md](configuration.md#service-account-keys).

**`admin_query_audit_log`.** It takes 11 filters (data stores, users, tools, action types, classification tags, countries, client IP addresses, governed or ungoverned queries, datasets, security policies and incidents) plus `from` and `to`. To read the next page, pass the `nextPageToken` with the same `from`, `to` and filters; the result's `timeWindow` shows the window used. A `nextPageToken` without `from` and `to` is refused.

**CSV exports.** `admin_export_access_rules`, `admin_export_access_rule_history`, `admin_export_access_requests` and `admin_export_asset_inventory` send `page` and `pageSize`. Satori's API doesn't say whether the CSV honours them, so a note before the CSV says how to read on. Satori's API documents a limit of 100,000 assets for the asset inventory export. `admin_export_audit_log` has no paging: when its CSV is cut, narrow the time window or the filters.

**`admin_generate_datastore_ingress_port`.** Satori's API defines this call as a GET, but it can generate a new port. The server classes it as a write, so it needs `SATORI_ENABLE_ADMIN_WRITES=true`.

## Skills

The four files in `.claude/commands/` are Claude Code custom slash commands. When you run Claude Code in a clone of this repository, they are available as `/satori-query`, `/satori-access`, `/satori-audit` and `/satori-classify`. To use them in another project, copy the files into that project's `.claude/commands/` directory. See Claude Code's documentation for the other places it reads commands from.

The server registers no MCP prompts or resources. The skills are not part of the server, so Claude Desktop and other MCP clients don't see them.

Skills are instructions for the agent. They add no permissions: a skill can only call the tools the server registers, and the server's settings decide which those are. Each skill checks the sign-in with `user_auth_status` before it calls other tools, and asks what you want when you give it no arguments.

| Skill | What it does | Tools it uses | Needs |
|---|---|---|---|
| `satori-query` | Finds datasets that match what you describe, then runs your SQL. Without access, it shows the dataset's configured access options and files a request for the one you choose. | `user_auth_status`, `user_start_query_session`, `user_execute_query`, `user_request_access`, `user_get_request_status`, `user_browse_datasets`, `user_login`; it may point you to `user_my_dataset_access`, `user_my_connection_details`, `user_my_credentials` or `user_cancel_request` | Persona `user` or `both`, and a user sign-in |
| `satori-access` | Grants just-in-time access to one user or group. It finds the dataset, checks the identity's current access, shows a summary to confirm, grants the access and gives you the rule ID to revoke it with. `revoke <rule-id>` revokes a grant. | `user_auth_status`, `admin_list_datasets`, `admin_list_users`, `admin_get_dataset_access`, `admin_list_access_rules` (for groups), `admin_get_instant_access_rule`, `admin_grant_instant_access`, `admin_revoke_instant_access`, `admin_update_instant_access`; if you ask, `admin_approve_request`, `admin_create_self_service_rule` or `admin_create_access_request_rule` | Persona `admin` or `both`, and admin writes. It stops when the grant or revoke tool isn't available. |
| `satori-audit` | Builds a compliance report for a time window (7 days by default): headline metrics and violation counts, up to 5 pages of the audit log, the security policies that applied, and recommendations. | `user_auth_status`, `admin_get_dashboard_metrics`, `admin_get_violation_summary`, `admin_query_audit_log`, `admin_list_data_stores`, `admin_get_security_policy`; if you ask, `admin_export_audit_log` and `admin_list_access_rules` | Persona `admin` or `both`. It uses admin reads only, so it works with admin writes off. |
| `satori-classify` | Reviews one data store's classification. It loads the taxonomy, finds untagged tables and columns, recommends classifiers from column names, applies the ones you confirm, and checks whether a masking policy covers the new tags. | `user_auth_status`, `admin_get_satori_taxonomy`, `admin_get_custom_taxonomy`, `admin_list_data_stores`, `admin_search_assets`, `admin_get_asset_children`, `admin_update_asset_classification`, `admin_list_security_policies`, `admin_get_security_policy`, `admin_get_masking_profile`, `admin_get_dataset`; if you ask, `admin_update_security_policy`, `admin_export_asset_inventory` and the tools that create custom classifiers and categories, masking profiles and security policies | Persona `admin` or `both`. Applying tags needs admin writes; without them the skill only reviews and recommends. |

Usage, from each file's `argument-hint` (the `revoke` form comes from the revoke step in `satori-access.md`):

```
/satori-query "what you want to query"
/satori-access "dataset name or id" [--user <email>] [--group <name>] [--hours <1-72>] [--level READ_ONLY|READ_WRITE|OWNER]
/satori-access revoke <rule-id>
/satori-audit [--user <email>] [--datastore <id-or-name>] [--days <N>] [--action BLOCK|MASK|ALERT]
/satori-classify [--datastore <id-or-name>] [--tag <TAG>] [--untagged-only]
```

Examples:

```
/satori-query "orders placed last week"
/satori-access "orders" --user alice@example.com --hours 4
/satori-access "orders" --group analysts --level READ_ONLY
/satori-audit --user alice@example.com --days 30 --action BLOCK
/satori-classify --datastore sales-postgres --tag PII
```
