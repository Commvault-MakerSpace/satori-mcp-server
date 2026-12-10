# Workflows

Worked examples of common tasks, for data consumers and for Satori admins.

**Testing status.** These sequences were checked against the tools' current arguments by reading the code. At 0.12.0, only [Sign in and check](#sign-in-and-check) has been run against a live Satori account (2026-12-10). The data consumer's just-in-time flow (sign-in, access check, self-service request, query) was last run live at v0.11.x, on MySQL.

**How to read the examples.** Each block is a sequence of tool calls, written as `tool(argument: value)`, with `→` and a summary of what comes back. You don't type these calls: you ask in plain words, and the agent in your MCP client makes them. Argument names are the tools' own. Values in angle brackets, such as `<dataset-id>`, are placeholders.

## Data consumers

These workflows need `SATORI_PERSONA` set to `user` or `both` (the default), and a sign-in as yourself: OAuth with `user_login`, or a personal access token in `SATORI_USER_TOKEN`. None of them needs `SATORI_ENABLE_ADMIN_WRITES`.

### Sign in and check

**Needs:** any persona for steps 1 to 3, and `user` or `both` for step 4. OAuth sign-in works only when `SATORI_BASE_URL` is `https://app.satoricyber.com`; see [OAuth sign-in](configuration.md#oauth-sign-in). With a personal access token in `SATORI_USER_TOKEN` you are signed in from the start, so go straight to step 3.

**Ask:** "Sign me in to Satori and check that it worked."

```
1. user_login()
   → a sign-in URL. Open it in a browser, sign in to Satori, and copy the
     full value the Satori page shows.

2. user_login(code: "<the full value you copied>")
   → "Signed in with OAuth.", the mode, when the token expires, and your
     email and user ID when the server can find them

3. user_auth_status()
   → Auth mode (user-token), whether the token is active, and when it
     expires ("does not expire (static token)" for a personal access token)

4. user_browse_datasets()
   → the first page of the datasets you can see. An error with an HTTP
     status means Satori didn't accept the call.
```

- `user_auth_status` reads only the server's own state and doesn't contact Satori. It shows any personal access token as active, even a wrong one. Step 4 is the step that checks your credentials with Satori.
- A sign-in attempt lasts 10 minutes and works once. If it fails, start again with `user_login()`.
- `user_login` takes only `code`. Never paste a token or key into the conversation: they belong in the server's environment.
- An OAuth sign-in is kept in memory only. When the server restarts, run `user_login` again. There is no logout tool, and the server doesn't refresh tokens: when yours expires, calls fail and tell you to call `user_login` again.

### Find data and query it

**Needs:** a sign-in as yourself, and access to the dataset.

**Ask:** "Show me the 50 most recent orders."

```
1. user_start_query_session(intent: "see the most recent orders", search: "orders")
   → matchingDataStores, yourAccessibleDatasets and requestableDatasets
     (up to 10 of each), totalDataStores, totalAccessible and nextSteps

2. user_execute_query(
     datasetId: "<dataset-id>",
     sql: "SELECT id, status, total FROM orders ORDER BY created_at DESC LIMIT 50"
   )
   → dataStore, rowCount, returned, truncated, fields and rows
```

- In read-only mode (the default) each call takes one read statement, which runs inside a read-only transaction where the database has one. See [Read-only mode](sql.md#read-only-mode).
- The query goes through the Satori proxy, which applies whatever policies are configured in Satori for you and that data. For example, if a masking policy covers a column, the proxy masks it. This server doesn't mask or filter anything itself.
- `maxRows` defaults to 100 and is capped at 500. On PostgreSQL, Redshift and MySQL the server still reads every row the query produces, so put a `LIMIT` in the SQL.
- On MySQL, pass `database` or qualify table names (`sales.orders`). See [Choosing the database](sql.md#choosing-the-database).
- For a Snowflake or Databricks dataset, step 2 returns a handoff to the vendor's MCP server instead of rows. See [Snowflake and Databricks handoff](sql.md#snowflake-and-databricks-handoff).
- `user_start_query_session` reads up to 500 data stores and 500 datasets. When it couldn't read everything, `notes` in its result say so; narrow `search` then. If you know the dataset's name, `user_my_dataset_access(search: "orders")` lists matching datasets with `hasPermission` for each.

### Query a dataset you don't have access to yet

**Needs:** a sign-in as yourself. A service account can't file requests.

**Ask:** "Query the customer-data dataset for last month's sign-ups. Request access if I need it."

```
1. user_execute_query(datasetId: "<dataset-id>", sql: "SELECT ...")
   → no access yet: instead of rows, access: "none", accessOptions
     { selfService, approvalRequired }, purposes (when there are approval
     rules) and nextSteps

With a self-service rule:

2. user_request_access(
     dataAccessRuleId: "<self-service-rule-id>",
     datasetId: "<dataset-id>"
   )
   → Satori's answer for the new request; self-service rules need no approver

3. user_execute_query(datasetId: "<dataset-id>", sql: "SELECT ...")
   → rows

With an approval rule:

2. user_request_access(
     dataAccessRuleId: "<approval-rule-id>",
     datasetId: "<dataset-id>",
     purpose: "<one of the purposes>",
     message: "Need sign-up counts for the monthly report"
   )
   → Satori's answer for the new request, which goes to the approvers

3. user_get_request_status(id: "<request-id>")
   → the request and its status. Ask again later until it is approved.

4. user_execute_query(datasetId: "<dataset-id>", sql: "SELECT ...")
   → rows
```

- Satori requires a message on every request. When you leave `message` out, the server sends the purpose, or a default text. `dataAccessLevel` (`READ_ONLY`, `READ_WRITE` or `OWNER`) is optional.
- If you can't find the request's ID, `user_my_access_requests()` lists your pending requests with their IDs.
- To file a request, the server reads the dataset's data policy ID from Satori, which your own sign-in may not be allowed to do. With a service account configured alongside your sign-in, the server uses it for that one read. Without one, `user_request_access` then fails with a 401 or 403 and a note that says so. See [Service account and user sign-in](configuration.md#service-account-and-user-sign-in).
- For 60 seconds after you file a request, a proxy denial of a query on that dataset is retried automatically, up to 5 times, 2 seconds apart. The 60 seconds count from when the request was filed, so after an approval that took longer, just run the query again. See [Retries after an access request](sql.md#retries-after-an-access-request).
- If a request is already pending, step 1 says so, and points you to `user_get_request_status` or `user_cancel_request`.
- A dataset with no access rules and no pending request skips the access options: the query goes on, and the proxy decides.
- The access check can miss access you have through a rule, and return the options anyway. See [How a query runs](sql.md#how-a-query-runs).

### Track or withdraw your requests

**Needs:** a sign-in as yourself.

**Ask:** "What access requests do I have open? Cancel the one for customer-data."

```
1. user_my_access_requests()
   → scope, pending (each with the dataset and, when Satori gives them, the
     request's requestId, message and purpose), history (your past requests,
     when your email address is known) and notes

2. user_get_request_status(id: "<request-id>")
   → that request, with its status

3. user_cancel_request(id: "<request-id>", note: "No longer needed")
   → the request is withdrawn
```

- These tools work only on your own requests. A request made by someone else is refused.
- `user_cancel_request` works only on a request that hasn't been approved or rejected yet.
- `user_my_access_requests` reads details for up to 25 datasets with a pending request, and one page of 50 past requests. When it couldn't read everything, `notes` says so; the Satori data portal shows the rest.

### Use your own SQL client

**Needs:** a sign-in as yourself, and access to the dataset.

**Ask:** "I want to connect to the orders dataset from my own SQL client. What do I need?"

```
1. user_my_connection_details(id: "<dataset-id>")
   → the dataset's data stores, each with its type and the proxy host
     (satoriHostname) and port to connect to

2. user_my_credentials()
   → your temporary database username and when the credentials expire
     (no password)

3. user_regenerate_credentials()          (only if they expired, or to rotate them)
   → new credentials, which replace the old ones at once
     (the new password is not returned)
```

- No tool returns your password. The tools point you to the Satori data portal to see it.
- After `user_regenerate_credentials`, `user_execute_query` uses the new credentials on its next call, because it fetches them for every query.
- Satori's temporary credentials work only on data stores where Satori authentication is enabled.
- For Snowflake and Databricks, sign in to the platform with your own credentials instead. Satori's temporary credentials aren't used there.

## Admins

These workflows need `SATORI_PERSONA` set to `admin` or `both` (the default), and a sign-in whose Satori role allows the calls: a service account, or your own sign-in. See [Satori permissions](security.md#satori-permissions).

Steps that change Satori use admin write tools. The server registers them only when `SATORI_ENABLE_ADMIN_WRITES=true`; see [Personas and admin writes](configuration.md#personas-and-admin-writes). Their descriptions tell the agent to confirm with you before running them.

In the one live run of admin reads on record (v0.11.2, signed in with a service account), Satori answered `admin_list_pending_approvals`, `admin_get_dataset_access` and `admin_list_access_rules` with 401. Some of these tools have changed since, and no admin tool has been run live at 0.12.0.

### Why was this user blocked?

**Needs:** admin reads only.

**Ask:** "Why were alice@example.com's queries blocked this week?"

```
1. admin_query_audit_log(
     userNamesFilter: ["alice@example.com"],
     actionTypesFilter: ["ACTION_BLOCK"]
   )
   → one page of matching queries: records, count, nextPageToken, and
     timeWindow (with no from and to, the 7 days up to the call)

2. admin_get_security_policy(id: "<policy-id>")
   → the policy's full details

3. admin_list_users(search: "alice@example.com")
   → her Satori user ID

4. admin_get_dataset_access(id: "<dataset-id>", userId: "<alice-user-id>")
   → the access rules available to her, the instant access rule that
     applies to her, her pending request, and the dataset's administrators
     and approvers
```

- `userNamesFilter` takes user names as the audit log shows them, usually email addresses.
- `from` and `to` are in epoch milliseconds (13 digits for current dates). Values that look like seconds are refused.
- For step 2, take the policy ID from the audit records if they name one, or find the policy with `admin_list_security_policies`. The audit records are Satori's, returned as they are.
- To read further pages, call again with `nextPageToken` and the same filters and `pageSize`. A page cut to fit the output limit has no `nextPageToken`: follow its note instead.
- Without `userId`, `admin_get_dataset_access` answers for the identity the server is signed in as, not for Alice.

### Review pending approvals

**Needs:** admin reads; `SATORI_ENABLE_ADMIN_WRITES=true` for step 3.

**Ask:** "What access requests are waiting for my approval? Approve the one for the orders dataset."

```
1. admin_list_pending_approvals()
   → every request waiting for your approval, in one response

2. admin_get_access_request(id: "<request-id>")
   → the request's details

3. admin_approve_request(id: "<request-id>", note: "Approved for the Q3 report")
   or
   admin_reject_request(id: "<request-id>", note: "Use the aggregated dataset instead")
```

- "Your approval" means the identity the server is signed in as.
- The Satori API has no paging for step 1. A list longer than the output limit is cut, with a note.
- On approval, `note` is sent as the approver's note. On rejection, it is the reason shown to the requester.

### Grant temporary access

**Needs:** `SATORI_ENABLE_ADMIN_WRITES=true`.

**Ask:** "Give alice@example.com read-only access to the orders dataset for 8 hours."

```
1. admin_list_datasets(search: "orders")
   → the dataset's ID

2. admin_grant_instant_access(
     datasetId: "<dataset-id>",
     identityType: "USER",
     identityName: "alice@example.com",
     accessLevel: "READ_ONLY",
     expireInHours: 8
   )
   → ruleId, expiration, accessLevel, identity and revokeWith

3. admin_revoke_instant_access(id: "<rule-id>")
   → ends the access before it expires
```

- `expireInHours` is a whole number from 1 to 72 (default 8). `accessLevel` is `READ_ONLY` (the default), `READ_WRITE` or `OWNER`.
- `identityType` is `USER`, `DB_USER`, `GROUP`, `IDP_GROUP`, or a Databricks or Snowflake identity type. `EVERYONE` and `CEL` aren't accepted: a grant always goes to one named identity.
- After creating the grant, the server reads it back. If Satori doesn't confirm an expiry no later than requested (allowing a few minutes for rounding), the server removes the grant again and the call fails. If that removal fails too, the error names the rule to revoke. If Satori's answer to the create request has no rule ID, or the create request times out or is cancelled, nothing is checked or removed: look for the grant with `admin_list_instant_access_rules` and revoke it if it has no expiry.
- Keep the `ruleId`: you need it to revoke the grant.
- To change the expiry without revoking and granting again, use `admin_update_instant_access(id: "<rule-id>", expiration: "<ISO 8601 date-time>")`. The new expiry must be in the future and at most 72 hours from now.

### List a dataset's access rules

**Needs:** admin reads only.

**Ask:** "Who can get access to the orders dataset, and how?"

```
1. admin_list_access_rules(datasetId: "<dataset-id>", pageSize: 50)
   → the dataset's rules of every type, and count (the total)

   while count is larger than the rules read so far:
   admin_list_access_rules(datasetId: "<dataset-id>", pageSize: 50, page: 1), then page: 2, ...

2. admin_get_instant_access_rule(id: "<instant-access-rule-id>")
   → that grant's details, including when it expires
```

- Satori returns 5 rules per page unless `pageSize` is set. Page 0 is the first.
- A page cut to fit the output limit has an `Output truncated:` note. Follow that note instead of asking for the next page, which would skip the rules cut from it.
- `type` narrows the list, for example `type: ["INSTANT_ACCESS"]` for just-in-time grants.
- `admin_get_dataset_access` answers a different question: one user's view of the dataset.

### Audit access rule changes in the last week

**Needs:** admin reads only.

**Ask:** "Who changed access rules in the first week of December 2026?"

```
1. admin_get_access_rule_history(
     from: 1796083200000,      // 2026-12-01T00:00:00Z
     to: 1796688000000,        // 2026-12-08T00:00:00Z
     pageSize: 50
   )
   → who created, changed or deleted rules, and when; count (the total)
     and nextPageToken

2. admin_get_access_rule_history(
     from: 1796083200000,
     to: 1796688000000,
     pageSize: 50,
     nextPageToken: "<the token from the previous result>"
   )
   → the next page
```

- `from` and `to` are in epoch milliseconds. Values that look like seconds, and a `from` later than `to`, are refused. This tool fills in no default window.
- `performedBy` narrows the history to who made the change.
- A page cut to fit the output limit has no `nextPageToken`: follow its note instead.
- Don't pass both `page` and `nextPageToken`.

### Find PII in a data store

**Needs:** admin reads only.

**Ask:** "What personal data is in the orders database?"

```
1. admin_list_data_stores(search: "orders")
   → the data store's ID

2. admin_search_assets(
     dataStoreIds: ["<data-store-id>"],
     categories: ["pii"],
     pageSize: 100
   )
   → assets classified under the pii category, each with its id,
     dataStoreId and tags, and nextPageToken when more follow

3. admin_get_asset(id: "<asset-id>")
   → that asset's details and classification tags

4. admin_get_satori_taxonomy()
   → the built-in categories and classifiers, if you're unsure what exists
```

- `categories` takes category IDs, such as `pii`, and `tags` takes classifier IDs, such as `EMAIL`. These formats are the examples Satori's API spec gives for the two parameters. That they match the `id` of the nodes `admin_get_satori_taxonomy` returns is inferred from the spec, not confirmed against a live account. Custom categories and classifiers are listed by `admin_get_custom_taxonomy`.
- To read further pages, pass `nextPageToken` back with the same filters and `pageSize`. A page cut to fit the output limit has no `nextPageToken`: follow its note instead.

### Register a data store

**Needs:** `SATORI_ENABLE_ADMIN_WRITES=true`.

**Ask:** "Register our PostgreSQL orders database in Satori."

```
1. admin_list_dacs(allowForCreation: true)
   → the Data Access Controllers a new data store can use

2. admin_create_data_store(
     name: "orders-db",
     hostname: "orders-db.example.com",
     type: "POSTGRESQL",
     originPort: 5432,
     dataAccessControllerId: "<dac-id>"
   )
   → Satori's record of the new data store
```

- `hostname` is the database's own hostname, not the Satori proxy's.
- With `allowForCreation: true`, Satori lists only the DACs available for a new data store. Without it, the tool sends `allowForCreation=false`, whose effect the API doesn't document.
- `MONGO`, `DATABRICKS` and `FABRIC` data stores need settings this tool doesn't send. Register those in the Satori console.
- BigQuery, Athena and CockroachDB data stores also need `projectIds`.

### Set up an access approval workflow

**Needs:** steps 3 and 5 use admin write tools, so the server each runs on needs `SATORI_PERSONA` `admin` or `both` and `SATORI_ENABLE_ADMIN_WRITES=true`. Step 4 is the requester's own call, in their own session, signed in as themselves.

**Ask:** "Let bob@example.com request read-only access to customer-data for 30 days, approved by carol@example.com."

```
1. admin_list_datasets(search: "customer-data")
   → the dataset's ID

2. admin_list_users(search: "carol@example.com")
   → the approver's user ID

3. admin_create_access_request_rule(
     datasetId: "<dataset-id>",
     accessLevel: "READ_ONLY",
     identityType: "USER",
     identity: "bob@example.com",
     timeLimitShouldExpire: true,
     timeLimitUnitType: "DAYS",
     timeLimitUnits: 30,
     approvers: [{ type: "USER", id: "<carol-user-id>" }]
   )
   → the new rule

4. Bob, in his own session:
   user_request_access(
     dataAccessRuleId: "<rule-id>",
     datasetId: "<dataset-id>",
     message: "Need access for the Q3 churn analysis"
   )

5. Carol, signed in as herself:
   admin_list_pending_approvals()
   admin_approve_request(id: "<request-id>", note: "Approved for Q3")
```

- `timeLimitShouldExpire` is required. `true` needs `timeLimitUnitType` (`MINUTES`, `HOURS`, `DAYS`, `WEEKS`, `MONTHS` or `YEARS`) and `timeLimitUnits`. `false` means access never expires; the tool's description tells the agent to confirm that with you first.
- `identity` is a user's email, a group name or another identity. Leave it out only for `identityType: "EVERYONE"`.
- Each approver is `{ type, id }`. `USER` takes a user ID from `admin_list_users`. `GROUP` and `DIRECTORY` take a group ID. `MANAGER`, the requester's manager, takes no `id`.
- Optional settings: `unusedShouldRevoke` with `unusedDaysUntilRevocation` (1 to 180), `requireApproverNote`, `suspended` and `securityPolicyIds`.
- `admin_list_pending_approvals` lists the requests waiting for the identity the server is signed in as, so Carol runs step 5 signed in as herself.

### Change how long access under a rule lasts

**Needs:** `SATORI_ENABLE_ADMIN_WRITES=true`.

**Ask:** "Shorten access under the customer-data request rule from 30 to 14 days."

```
1. admin_list_access_request_rules(parentId: "<dataset-id>")
   → the dataset's access request rules and their IDs

2. admin_update_access_request_rule(id: "<rule-id>", timeLimitUnits: 14)
   → ruleId, changed, before, after and saved
```

- The rule is read first, and every setting you leave out is kept. On a rule that gave 30 `DAYS`, access now lasts 14 `DAYS`.
- Passing a duration on a rule that never expired makes it expire. It then needs both `timeLimitUnitType` and `timeLimitUnits`.
- Making expiring access permanent needs `makePermanent: true`, and stopping the revocation of unused access needs `disableUnusedRevocation: true`. The tool's description tells the agent to ask you before using either.

### Export for offline review

**Needs:** admin reads only.

**Ask:** "Export the audit log for alice@example.com for the first week of December 2026 as CSV."

```
1. admin_export_audit_log(
     from: 1796083200000,
     to: 1796688000000,
     userNamesFilter: ["alice@example.com"]
   )
   → the matching queries as CSV (no paging)

2. admin_export_access_rules()
   → the account's access rules as CSV: page 0, 500 rows unless pageSize is
     given, with a note before the CSV that says how to read on
```

- The other exports work like step 2: `admin_export_access_rule_history`, `admin_export_access_requests` and `admin_export_asset_inventory`. Satori exports at most 100,000 assets.
- `admin_export_audit_log` takes the same filters as `admin_query_audit_log`. With no `from` and `to` it covers the 7 days up to the call.
- A CSV longer than the output limit is cut after the last whole record that fits, with a note. For the audit log, narrow the window or the filters. For the other exports, the note gives a `page` and `pageSize` that read on without skipping rows.
- The output limit is `SATORI_MAX_OUTPUT_CHARS` (default 100,000 characters). Whoever runs the server can raise it. See [Environment variables](configuration.md#environment-variables).

---

**Guided versions.** The repository has four Claude Code custom slash commands that run some of these workflows step by step. They are available when Claude Code runs in this repository; other MCP clients don't see them. See [Skills](tools.md#skills).

| Command | Covers |
|---|---|
| `/satori-query` | [Find data and query it](#find-data-and-query-it), [Query a dataset you don't have access to yet](#query-a-dataset-you-dont-have-access-to-yet) |
| `/satori-access` | [Grant temporary access](#grant-temporary-access), with a reminder to revoke. Needs admin writes |
| `/satori-audit` | [Why was this user blocked?](#why-was-this-user-blocked), as a compliance report over a period |
| `/satori-classify` | [Find PII in a data store](#find-pii-in-a-data-store), and applying tags when admin writes are on |

For the SQL details behind the consumer workflows, see [Direct SQL](sql.md).
