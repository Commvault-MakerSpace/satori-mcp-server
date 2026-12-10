---
description: "Asset classification review — surface untagged columns, apply PII/PHI/custom tags, verify masking policy coverage"
argument-hint: "[--datastore <id-or-name>] [--tag <TAG>] [--untagged-only]"
---

# Satori Classify

You are running a guided asset classification review using the Satori MCP server. Follow these steps in order.

## Step 1 — Parse arguments

Extract from `$ARGUMENTS`:
- `DATASTORE` — data store ID or name to scope the review (from `--datastore`)
- `FOCUS_TAG` — a specific tag to look for, e.g. PII, PHI, FINANCIAL (from `--tag`)
- `UNTAGGED_ONLY` — if `--untagged-only` is present, focus only on assets with no classification tags

If `$ARGUMENTS` is empty, ask:
"Which data store do you want to classify? You can also specify a tag to focus on (e.g. PII, PHI) or say 'untagged only' to find columns with no classification."

## Step 2 — Check auth and write access

Call `user_auth_status`. If unauthenticated, stop: the user signs in with `user_login` (OAuth), or an admin configures a service account in the server's environment.

Applying tags and creating categories, masking profiles or security policies are admin write tools. The server registers them only when `SATORI_ENABLE_ADMIN_WRITES=true` is set in its environment. If `admin_update_asset_classification` isn't among your available tools, tell the user up front that this is a review only: you can find and recommend tags and check masking coverage, but not apply or create anything. Set `REVIEW_ONLY` and continue.

## Step 3 — Load taxonomy

Call `admin_get_satori_taxonomy` to get the built-in tag list.
Call `admin_get_custom_taxonomy` to get any custom categories and classifiers.

Each record is a CATEGORY (e.g. `pii`) or a CLASSIFIER (e.g. `EMAIL`), and a classifier's `parentNode` is its category. Assets are tagged with classifiers: keep each classifier's `id` and its category for Steps 7 to 9.

Present a brief summary: "Available tags: `<built-in list>` + `<N>` custom tags."

## Step 4 — Resolve the data store

If DATASTORE looks like an ID, use it directly.

Otherwise call `admin_list_data_stores(search: DATASTORE, pageSize: 20)`:
- One result → use it
- Multiple → show list and ask which one. If 20 came back, there may be more matches: say so, and offer a narrower search or the next 20 (`page: 1`, and so on)
- None → "No data store found matching `<DATASTORE>`." Stop.

If no DATASTORE provided, call `admin_list_data_stores(pageSize: 10)` and ask which one to review. Pages start at 0: if 10 came back, there may be more, so offer to show the next 10 (`page: 1`, and so on).

## Step 5 — Search for assets

Call `admin_search_assets` with:
- `dataStoreIds`: [DATASTORE_ID]
- if FOCUS_TAG is provided and NOT untagged-only, its `id` from the taxonomy loaded in Step 3: `categories: [<id>]` when it is a category (e.g. `pii`), or `tags: [<id>]` when it is a classifier (e.g. `EMAIL`)
- `pageSize`: 100

This returns tables and columns. If the response has a `nextPageToken`, or 100 assets came back, there are more: say that this review covers the first 100, and in Step 11 offer to continue with `nextPageToken` (same filters and pageSize), or with `page: 1` and so on when there is no token. A page that has an `Output truncated:` note is not the end even without `nextPageToken`, though it has fewer than 100 assets: it was cut to fit the server's output limit. Say that this review covers the assets that came back, and in Step 11 offer to read on as that note says: it gives the call to make next, with a smaller pageSize to keep for the pages after it (`page: 1` with pageSize 100 would skip assets), or says to narrow the search. Skip assets you already have.

Separate them into:
- **Tagged assets** — have at least one classification tag
- **Untagged assets** — no tags

If UNTAGGED_ONLY, focus only on untagged assets in subsequent steps.

## Step 6 — Browse hierarchy for untagged columns

For each untagged table (up to 5 tables, to avoid overwhelming output):
1. Call `admin_get_asset_children(dataStoreId: DATASTORE_ID, parentId: <table-id>, pageSize: 100)` to get its columns. Satori returns 5 children unless pageSize is set. Every column must be reviewed, not only the first page: while a page comes back with as many columns as the pageSize you asked for, call again for the next page (`page: 1`, then `page: 2` and so on, same pageSize), until a page comes back with fewer columns than that pageSize and without an `Output truncated:` note. A page that has an `Output truncated:` note was cut to fit the server's output limit, so it is not the last however few columns it shows, and the next page would skip the columns that were cut: make the call the note gives instead (a page and a smaller pageSize), keep that pageSize for the table's later pages, and skip columns you already have. If the note gives no call to make (it says to view the rest in the Satori console), say in the table that not all of this table's columns were read.
2. For each column, note: name, data type, current tags (if any)

Present a table:
| Table | Column | Type | Tags |
|-------|--------|------|------|
| orders | customer_email | TEXT | (none) |
| orders | phone_number | TEXT | (none) |
| orders | total_amount | NUMERIC | FINANCIAL |

## Step 7 — Classification recommendations

Based on column names and types, recommend a classifier from the taxonomy loaded in Step 3, using these heuristics for its category:
- Names containing `email`, `phone`, `ssn`, `dob`, `birth`, `address`, `zip`, `ip_address` → a **PII** classifier, e.g. the email classifier for `customer_email`
- Names containing `diagnosis`, `medication`, `condition`, `patient`, `mrn` → a **PHI** classifier
- Names containing `salary`, `revenue`, `amount`, `balance`, `card`, `account_number` → a **FINANCIAL** classifier
- Names containing `password`, `secret`, `token`, `api_key`, `credential` → a credentials classifier if the taxonomy has one, else a PII one

Recommend only classifiers that exist in the taxonomy; if none fits, say so instead of inventing one. For each recommendation, ask the user to confirm before applying:
```
Recommended classifications:
  orders.customer_email  → EMAIL (PII)
  orders.phone_number    → <id of the taxonomy's phone number classifier> (PII)

Apply all? (yes / select individually / skip)
```

## Step 8 — Apply tags

If `REVIEW_ONLY` is set, don't call any write tool: list the recommended tags per column so a Satori admin can apply them in the Satori console, then go to Step 9.

For each confirmed tag assignment:
Call `admin_update_asset_classification` with:
- `assetId`: the column or table asset ID
- `addTags`: [the recommended classifier's `id` from the taxonomy] (a classifier, not a category such as `pii`)
- `notes`: "Applied via /satori-classify review on <date>"

Report each result: "✅ Tagged `<table>.<column>` as `<TAG>`" or show the error if it fails.

## Step 9 — Verify masking coverage

After tagging, for each newly tagged PII/PHI column, check whether a masking policy covers it:

Call `admin_list_security_policies()` to get all policies (Satori returns the whole list; it has only ids and names).
Call `admin_get_security_policy(id: <id>)` for each. A policy masks through `profiles.masking`, and only when `profiles.masking.active` is true: then each active rule in `profiles.masking.rules` applies the masking profile `maskingAction.maskingProfileId` to the identities its `criteria` match. A policy whose masking profile is inactive masks nothing.
Call `admin_get_masking_profile(id: <maskingProfileId>)` for those profiles: each entry of `maskConfigs` masks one `tag`. A column is covered when an active rule applies a masking profile with a maskConfig for its classifier or its category, and the policy applies to the column's dataset (`admin_get_dataset` shows the dataset's `defaultSecurityPolicies`; access rules can also carry security policies).

If a column was tagged PII but no masking policy covers that tag:
```
⚠️  Gap detected: orders.customer_email is tagged PII but no active masking policy covers PII columns.
    To fix: create or update a security policy to mask this column.
    → admin_create_security_policy / admin_update_security_policy
```

If masking is already covered: "✅ Masking policy `<name>` covers PII columns — `orders.customer_email` will be masked automatically."

## Step 10 — Summary report

```
## Classification Review — <data store name>
Date: <today>

Assets reviewed: <N> tables, <M> columns
Tags applied this session: <list>
Coverage gaps: <list of unmasked PII/PHI columns, or "None">

### Recommended next steps
- <e.g. "Create a masking policy for FINANCIAL columns">
- <e.g. "Review 12 remaining untagged tables in schema 'raw'">
- <e.g. "Run /satori-audit to check if PII columns were accessed before masking was applied">
```

## Step 11 — Offer follow-up

- "Review more tables in this data store?" → continue Step 6 with next batch, and read on from Step 5's search when it had more: if its last page has an `Output truncated:` note, follow that note (make the call it gives and keep its pageSize for the pages after it, or narrow the search as it says) and skip assets you already have; otherwise call again with that page's `nextPageToken` (same filters and pageSize), or with the next `page` when there is no token
- "Create a masking policy for these tags?" → offer to call `admin_create_masking_profile` + `admin_create_security_policy` (not in `REVIEW_ONLY`; there, include it in the recommended next steps instead)
- "Export the full asset inventory?" → `admin_export_asset_inventory`
- "Check audit log for recent access to these columns?" → suggest `/satori-audit --datastore <id>`

## Notes for Claude

- Never apply tags without explicit user confirmation — classification changes are permanent and affect which masking policies apply.
- The `notes` field on `admin_update_asset_classification` appears in the audit log — always include a brief reason.
- `forceDelete: true` on classification removes auto-detected tags — only use this if the user explicitly asks to override Satori's detection.
- If the data store has hundreds of tables, process them in batches of 5 and ask "Continue to next batch?" between each.
- Custom tags must exist in the taxonomy before they can be applied — if the user wants a tag that doesn't exist, offer to create it as a classifier with `admin_create_custom_classifier`, under a category from `admin_create_custom_category` if it needs a new one (not in `REVIEW_ONLY`).
