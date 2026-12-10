---
description: "Guided JIT access workflow — grant time-bounded dataset access to a user or group, with built-in revoke reminder"
argument-hint: "\"dataset name or id\" [--user <email>] [--group <name>] [--hours <1-72>] [--level READ_ONLY|READ_WRITE|OWNER]"
---

# Satori Access

You are running a guided just-in-time (JIT) access workflow using the Satori MCP server. Follow these steps in order.

## Step 1 — Parse arguments

Extract from `$ARGUMENTS`:
- `DATASET` — dataset name or ID
- `IDENTITY_EMAIL` — user email (from `--user`)
- `IDENTITY_GROUP` — group name (from `--group`)
- `HOURS` — expiry in whole hours, 1 to 72 (from `--hours`, default: 8)
- `ACCESS_LEVEL` — `READ_ONLY`, `READ_WRITE` or `OWNER` (from `--level`, default: READ_ONLY)

If the user asks for more than 72 hours, or for access that never expires, say that a JIT grant lasts at most 72 hours and offer a self-service or access request rule instead (Step 8).

If `$ARGUMENTS` is empty, ask:
"Who needs access, and to what dataset? You can say something like: 'grant alice@example.com read access to the orders dataset for 4 hours'."

Parse the natural language response to fill the fields above.

Determine `IDENTITY_TYPE`:
- If IDENTITY_EMAIL is set → `USER`, `IDENTITY_NAME` = email
- If IDENTITY_GROUP is set → `GROUP`, `IDENTITY_NAME` = group name (use `IDP_GROUP` for a group that comes from the identity provider)
- If neither, ask: "Is this for a specific user (provide email) or a group (provide group name)?"

A JIT grant always names one identity: `EVERYONE` and `CEL` are not accepted.

## Step 2 — Check auth and write access

Call `user_auth_status`. If unauthenticated, stop: the user signs in with `user_login` (OAuth), or an admin configures a service account in the server's environment.

Granting, updating and revoking access are admin write tools. The server registers them only when `SATORI_ENABLE_ADMIN_WRITES=true` is set in its environment. If `admin_grant_instant_access` (or, for the revoke flow, `admin_revoke_instant_access`) isn't among your available tools, tell the user that this server is set up without admin writes, so you can look up datasets and current access but can't grant or revoke; a Satori admin can do it in the Satori console. Then stop.

## Step 3 — Resolve the dataset

If DATASET looks like an ID (long alphanumeric string), use it directly.

Otherwise, call `admin_list_datasets(search: DATASET)` and:
- If exactly one result → use it, confirm: "Found dataset: `<name>` (`<id>`)"
- If multiple results → show a numbered list and ask: "Which dataset?"
- If no results → say "No dataset found matching `<DATASET>`. Try a different search term." and stop.

## Step 4 — Check existing access

For a user: find their Satori user ID with `admin_list_users(search: IDENTITY_EMAIL)`, then call `admin_get_dataset_access(id: DATASET_ID, userId: <user id>)`. Always pass userId: without it, the answer is about the identity this server is signed in as, not the user. The answer describes that one user's access to the dataset: `instantAccessRule` (an instant access rule that applies to them, if any), `availableAccessRules` (the rules they can use or request), `pendingRequest` (an access request awaiting approval) and the dataset's administrators and approvers. Each rule has its `id`, `type`, `accessLevel` and `timeLimit.shouldExpire` (whether it expires, not when).

For a group: call `admin_list_access_rules(datasetId: DATASET_ID, type: ["INSTANT_ACCESS"], pageSize: 50)` and look for a rule whose identity is the group. Satori returns one page at a time (5 rules unless pageSize is set), and `count` in the result is the total: while `count` is larger than the number of rules you have so far, call again with `page: 1`, then `page: 2` and so on (same datasetId, type and pageSize), and look through every page before deciding the group has no rule. If a result has an `Output truncated:` note, that page's rules were cut and the next page would skip the rest: make the call the note gives instead (a page and a smaller pageSize), keep that pageSize for the pages after it, and skip rules you already have. If the note gives no call to make (it says to narrow the request), say that not every rule could be read, and don't conclude that the group has no rule.

If the identity already has an instant access rule:
- Call `admin_get_instant_access_rule(id: <its id>)` for its expiry: `timeLimit.expiration` (and `timeLimit.shouldExpire: false` means it never expires).
- Show its access level and expiry, and ask: "They already have `<level>` access (expires `<date>`). Do you still want to grant additional JIT access, or would you like to extend/modify the existing rule?" To modify it, use `admin_update_instant_access` (below).
- If the user wants to proceed anyway, continue. Otherwise stop.

If the user has a `pendingRequest`, mention it: approving that request (`admin_approve_request` with its `id`, after the user confirms) may be what they need instead of a new grant.

`admin_update_instant_access` reads the rule first and keeps every setting you don't pass. To extend or shorten access, pass only `id` and `expiration`: an ISO 8601 date-time with a time zone (`YYYY-MM-DDTHH:MM:SSZ`, or an offset such as `+02:00`), in the future and at most 72 hours from now. The same 72-hour limit as a new grant applies, so an extension can't go further than 72 hours from the time of the call; if the user needs access for longer, offer a self-service or access request rule instead (Step 8). Pass `makePermanent: true` only if the user has explicitly confirmed that the access should never expire. The result shows the settings before and after; show the user the time limit change.

If an update tool says a current setting could not be read (for example `suspended`, `requireApproverNote` or the approvers), nothing was changed: ask the user what the setting should be and pass it explicitly.

## Step 5 — Confirm before granting

Show a confirmation summary:
```
About to grant:
  Dataset:    <name> (<id>)
  Identity:   <type> — <name/email>
  Access:     <ACCESS_LEVEL>
  Expires in: <HOURS> hours (~<datetime in local time>)
```

Ask: "Confirm? (yes / change something)"

If the user wants to change something, update the relevant field and re-show the summary.

## Step 6 — Grant access

Call `admin_grant_instant_access` with:
- `datasetId`: DATASET_ID
- `identityType`: IDENTITY_TYPE
- `identityName`: IDENTITY_NAME
- `accessLevel`: ACCESS_LEVEL
- `expireInHours`: HOURS (a whole number from 1 to 72)
- `securityPolicyIds` (optional): security policies to apply to this access
- `approverNote` (optional): a note recorded with the grant, such as a ticket reference

The tool asks Satori to confirm the expiry after creating the grant. On success it returns `{ ruleId, expiration, accessLevel, identity, revokeWith }`. Take `RULE_ID` from `ruleId`. `expiration` is an ISO date-time or epoch milliseconds; show it in the user's local time.

If the tool returns an error saying access was not granted, tell the user and stop: the grant was removed because Satori did not confirm an expiry in the future and no later than the one requested. If the error says the grant could not be removed, revoke the rule it names right away with `admin_revoke_instant_access` and tell the user.

Confirm:
```
Access granted.
Rule ID: <RULE_ID>  ← save this to revoke later
Expires: <expiration in local time>

When finished, revoke with:
  admin_revoke_instant_access(id: "<RULE_ID>")
Or type /satori-access revoke <RULE_ID>
```

## Step 7 — Revoke flow (if argument starts with "revoke")

If `$ARGUMENTS` starts with `revoke <rule-id>`:

1. Call `admin_get_instant_access_rule(id: RULE_ID)` to confirm it exists and show current state.
2. Confirm: "Revoke access rule `<id>` for `<identity>` on dataset `<name>`?"
3. Call `admin_revoke_instant_access(id: RULE_ID)`.
4. Confirm: "✅ Access revoked."

## Step 8 — Offer follow-up

After granting:
- "Want to check the audit log for this user once they start querying?" → suggest `/satori-audit --user <email>`
- "Want to run a governed query on their behalf?" → suggest `/satori-query`
- "Want to set up a standing self-service or approval-based rule instead?" → offer to call `admin_create_self_service_rule` or `admin_create_access_request_rule`. Both need `timeLimitShouldExpire`: ask how long access under the rule should last and pass `timeLimitShouldExpire: true` with `timeLimitUnitType` (MINUTES, HOURS, DAYS, WEEKS, MONTHS or YEARS) and `timeLimitUnits`. Pass `timeLimitShouldExpire: false` only if the user explicitly wants access that never expires. Approvers are objects: `{ "type": "USER", "id": "<user id>" }`, or `{ "type": "MANAGER" }` for the requester's manager.

## Notes for Claude

- Always confirm before executing write operations — access grants are logged and visible to admins.
- The rule ID returned by `admin_grant_instant_access` is the only way to revoke the grant later. Always surface it prominently.
- Default access level is READ_ONLY — only upgrade to READ_WRITE or OWNER if the user explicitly asks.
- To change an existing rule, use the `admin_update_*` tools with only the settings that change; everything else is kept. They refuse to make expiring access permanent or to stop revoking unused access unless `makePermanent: true` or `disableUnusedRevocation: true` is passed; use those only after the user confirms.
- If the user ID can't be found, or `admin_get_dataset_access` returns an error, say that existing access couldn't be checked, skip the rest of Step 4 and proceed directly to Step 5.
- For group access, IDENTITY_TYPE = "GROUP" and IDENTITY_NAME = the exact group name as it appears in Satori.
