# API Coverage — Satori MCP Server

**Spec:** Satori's API spec, `satori_api_052026.yaml`. It isn't distributed with this repository: maintainers keep a local copy at `docs/satori_api_052026.yaml`, which git ignores (see [How to update this document](#how-to-update-this-document)).  
**Version:** v0.12.0  
**Coverage:** 107 / 116 spec paths (92%) built by `src/satori-client.ts`; tools call 101 of them  
**Tools:** 152 — 2 sign-in, 129 admin, 21 end-user. 70 of the admin tools change Satori and are registered only when `SATORI_ENABLE_ADMIN_WRITES=true`.

Paths are counted the way the [audit script](#how-to-update-this-document) counts them: path parameter names are ignored, so `/api/locations/{id}` and `/api/locations/{locationId}` are one path, and a path is covered when the client builds it for any HTTP method. The tables below list the HTTP methods the client sends to each path.

- Six covered paths are built only by client methods that no tool calls, and five operations on covered paths have no client method: see [Not called by any tool](#not-called-by-any-tool).
- The 9 paths the script reports as gaps are listed, with the reason for each, under [Uncovered paths](#uncovered-paths-9).
- A few paths the client calls are not in the spec: see [Paths outside the spec](#paths-outside-the-spec).

---

## Covered Paths (107)

### Accounts
| Method | Path |
|--------|------|
| GET | `/api/accounts/{id}` |
| GET | `/api/accounts/{id}/identities` (no tool) |
| GET | `/api/accounts/{id}/identities-with-custom-expiration-time` |
| POST | `/api/accounts/{id}/notifications` |
| PUT | `/api/accounts/{id}/settings` |
| PUT | `/api/accounts/{id}/settings/data-portal` |
| GET | `/api/accounts/{id}/settings/data-portal/pre-defined-data-access-purposes` |
| GET | `/api/accounts/{id}/theme` |

### Audit Log
| Method | Path |
|--------|------|
| GET | `/api/data-flow/{accountId}/metrics` |
| GET | `/api/data-flow/{accountId}/query` |
| GET | `/api/data-flow/analytics/{accountId}/actions` |
| GET | `/api/data-flow/analytics/{accountId}/counters` |
| GET | `/api/data-flow/analytics/{accountId}/tools` |

The audit log export uses `GET /api/export/data-flow` (under Data Export); the spec's deprecated `GET /api/data-flow/{accountId}/export` is not called (see [Uncovered paths](#uncovered-paths-9)).

### DAC Access Tokens
| Method | Path |
|--------|------|
| GET | `/api/dac-access-token` |
| GET, POST, PUT, DELETE | `/api/dac-access-token/{id}` |

### Data Access Controllers (DACs)
| Method | Path |
|--------|------|
| GET | `/api/v1/data-access-controllers` |
| GET | `/api/v1/data-access-controllers/{id}` (no tool) |
| GET | `/api/v1/data-access-controllers/{id}/package/releases` |
| PUT | `/api/v1/data-access-controllers/{id}/upgrade-config` |
| POST | `/api/v1/data-access-controllers/{id}/upload-logs` |
| GET | `/api/v1/data-access-controllers/package/releases` |
| GET | `/api/v1/data-access-controllers/private` |
| POST | `/api/v1/data-access-controllers/update-log-collection` |

### Data Access Requests
| Method | Path |
|--------|------|
| GET | `/api/data-access-request` |
| GET, DELETE | `/api/data-access-request/{id}` |
| POST | `/api/data-access-request/{id}/approve` |
| GET | `/api/data-access-request/approvable-requests` |
| GET | `/api/data-access-request/by-account-id` |
| POST | `/api/data-access-request/submit-request` |

### Data Access Rules
| Method | Path |
|--------|------|
| GET | `/api/v1/data-access-rule` |
| GET, POST | `/api/v1/data-access-rule/access-request` |
| GET, PUT, DELETE | `/api/v1/data-access-rule/access-request/{id}` |
| GET | `/api/v1/data-access-rule/history` |
| GET, POST | `/api/v1/data-access-rule/instant-access` |
| GET, PUT, DELETE | `/api/v1/data-access-rule/instant-access/{id}` |
| GET, POST | `/api/v1/data-access-rule/self-service` |
| GET, PUT, DELETE | `/api/v1/data-access-rule/self-service/{id}` |

### Data Export
| Method | Path |
|--------|------|
| GET | `/api/enterprise-audit/{accountId}/snowflake` (no tool) |
| GET | `/api/export/asset` |
| GET | `/api/export/data-access-request-overview` |
| GET | `/api/export/data-access-rule-history` |
| GET | `/api/export/data-access-rule-overview` |
| GET | `/api/export/data-flow` |

### Data Inventory (Assets)
| Method | Path |
|--------|------|
| GET | `/api/v1/asset/{id}` |
| PUT | `/api/v1/asset/{assetId}/classification` |
| GET | `/api/v1/asset/{accountId}/direct-children` |
| GET | `/api/v1/asset/{dataStoreId}/export-tags-sql` (no tool) |
| GET | `/api/v1/asset/{assetId}/history` (no tool) |
| PUT | `/api/v1/asset/{assetId}/reset` |
| GET | `/api/v1/asset/{accountId}/search` |
| PUT | `/api/v1/asset/update-semi-location` |

### Data Stores
| Method | Path |
|--------|------|
| GET, POST | `/api/v1/datastore` |
| GET, PUT, DELETE | `/api/v1/datastore/{id}` |
| GET | `/api/v1/datastore/{id}/generate-custom-ingress-port` |
| PUT | `/api/v1/datastore/{id}/identity-provider` |

### Datasets
| Method | Path |
|--------|------|
| GET, POST | `/api/v1/dataset` |
| GET, PUT, DELETE | `/api/v1/dataset/{id}` |
| GET | `/api/v1/dataset/{id}/access-details` |
| GET | `/api/v1/dataset/{id}/connection-details` |
| GET | `/api/v1/dataset/access-details` |
| GET | `/api/v1/dataset/access-details-dbs` |

### Global Settings
| Method | Path |
|--------|------|
| GET | `/api/global-config/network/management-outbound-ips` (no tool) |

### Groups (IdP)
| Method | Path |
|--------|------|
| GET | `/api/v1/groups` |
| GET | `/api/v1/groups/{id}` |

### Identity Providers
| Method | Path |
|--------|------|
| GET | `/api/identity-providers` |
| GET | `/api/identity-providers/{id}` |
| DELETE | `/api/identity-providers/{accountId}/{id}` |
| POST | `/api/identity-providers/{accountId}/saml/azure` |
| PUT | `/api/identity-providers/{providerId}/saml/azure` |
| POST | `/api/identity-providers/{providerId}/saml/azure/activate-certificate` |
| POST | `/api/identity-providers/{providerId}/saml/azure/delete-certificate` |
| POST | `/api/identity-providers/{providerId}/saml/azure/extend` |
| POST | `/api/identity-providers/{providerId}/saml/azure/generate-certificate` |

### Masking Profiles
| Method | Path |
|--------|------|
| GET, POST | `/api/v1/masking` |
| GET, PUT, DELETE | `/api/v1/masking/{id}` |
| GET | `/api/v1/masking/templates` |

### Network Access Policies
| Method | Path |
|--------|------|
| GET | `/api/network-access-policy` |
| GET, PUT, DELETE | `/api/network-access-policy/{id}` |
| POST | `/api/network-access-policy/{accountId}` |
| POST | `/api/network-access-policy/assign/{id}/{type}/{memberId}` |

### Security Policies
| Method | Path |
|--------|------|
| GET, POST | `/api/v1/security-policies` |
| GET, PUT, DELETE | `/api/v1/security-policies/{id}` |
| GET | `/api/v1/security-policies/statistics` |

### Service Accounts
| Method | Path |
|--------|------|
| GET, POST | `/api/service-accounts` |
| GET, DELETE | `/api/service-accounts/{id}` |
| POST | `/api/service-accounts/{id}/reset-api-key` |
| GET | `/api/service-accounts/{id}/roles` |
| PUT | `/api/service-accounts/{id}/roles/{roleId}` |

### Taxonomy
| Method | Path |
|--------|------|
| GET | `/api/v1/taxonomy/custom` |
| GET, DELETE | `/api/v1/taxonomy/custom/{id}` |
| POST | `/api/v1/taxonomy/custom/category` |
| PUT | `/api/v1/taxonomy/custom/category/{id}` |
| POST | `/api/v1/taxonomy/custom/classifier` |
| PUT | `/api/v1/taxonomy/custom/classifier/{id}` |
| DELETE | `/api/v1/taxonomy/custom/remove-from-locations/{id}` |
| GET | `/api/v1/taxonomy/satori` |
| DELETE | `/api/v1/taxonomy/satori/remove-from-locations/{id}` |

### User Directory (Groups)
| Method | Path |
|--------|------|
| GET, POST | `/api/v1/directory/group` |
| GET, PUT, DELETE | `/api/v1/directory/group/{id}` |

### Users and Roles
| Method | Path |
|--------|------|
| GET | `/api/users` (deprecated in the spec; see `GET /api/v1/users` under [Uncovered paths](#uncovered-paths-9)) |
| GET | `/api/users/{id}` |
| PUT | `/api/users/{id}/access-settings` |
| PUT | `/api/users/{id}/attributes/custom` |
| GET, PUT | `/api/users/{id}/database-credentials` |
| PUT | `/api/users/{id}/profile` |
| DELETE | `/api/users/{id}/reset-mfa` |
| GET, PUT | `/api/users/{id}/roles` |
| PUT | `/api/users/{id}/send-activation-mail` |
| PUT | `/api/users/{id}/toggle-password-login` |

---

## Not called by any tool

The client has a method for each of these paths, but no tool calls it, so the server can't reach them:

| Method | Path | Client method | What the method reads |
|--------|------|---------------|-----------------------|
| GET | `/api/accounts/{id}/identities` | `listIdentities` | The account's identities |
| GET | `/api/enterprise-audit/{accountId}/snowflake` | `getSnowflakeExportSettings` | The settings for exporting audit data to Snowflake |
| GET | `/api/global-config/network/management-outbound-ips` | `getManagementIPs` | Satori's management outbound IP addresses |
| GET | `/api/v1/asset/{assetId}/history` | `getAssetHistory` | An asset's change history |
| GET | `/api/v1/asset/{dataStoreId}/export-tags-sql` | `exportTagsSQL` | A data store's classification tags, as SQL |
| GET | `/api/v1/data-access-controllers/{id}` | `getDAC` | One Data Access Controller |

These operations on covered paths are in the spec, but the client has no method for them:

| Method | Path |
|--------|------|
| PUT | `/api/accounts/{id}/theme` |
| POST | `/api/users` |
| DELETE | `/api/users/{id}` |
| PUT | `/api/v1/asset/{id}` |
| DELETE | `/api/v1/asset/{id}` |

---

## Uncovered paths (9)

These 9 paths are in the spec, but the client doesn't build them with the `api` template, so the audit script reports them as gaps.

| Path | Reason |
|------|--------|
| `POST /api/authentication/token` | **Auth internals.** The client calls it to get a service-account token, but not through the `api` template, so the script doesn't see it. Not a tool: it takes the service account's key, which stays out of the conversation. |
| `POST /api/authentication/oauth/token` | **Auth internals.** Not called: OAuth sign-in (`user_login`) exchanges its code at `https://app.satoricyber.com/api/oauth/token`, as the Satori CLI does. Not a tool, for the same reason as the row above. |
| `GET /api/data-flow/{accountId}/export` | **Deprecated.** The spec marks it deprecated and points to `/api/export/data-flow`, which `admin_export_audit_log` calls instead. |
| `DELETE /api/locations/{id}`, `PUT /api/locations/{locationId}` | **Deprecated.** The spec marks them deprecated. The `/api/v1/asset` endpoints replace them: `admin_update_asset_classification` sends the same classification update to `PUT /api/v1/asset/{assetId}/classification`. No tool deletes an inventory asset. |
| `GET /api/locations/{locationId}/history/v2` | **Deprecated.** The spec marks it deprecated. Its replacement, `GET /api/v1/asset/{assetId}/history`, has a client method but no tool (see [Not called by any tool](#not-called-by-any-tool)). |
| `PUT /api/locations/{locationId}/reset` | **Deprecated.** The spec marks it deprecated. Use `admin_reset_asset_classification` instead. |
| `GET /api/v1/data-access-controllers/{id}/package/download` | **Binary response.** Returns raw package bytes — not usable in a text/JSON MCP tool response. Run from a shell instead. |
| `POST /api/v1/datastore/demo` | **Out of scope.** Creates a demo data store; not needed to govern real data stores. |
| `GET /api/v1/users` | **Not called.** `admin_list_users`, and the server's lookup of the signed-in user, call `GET /api/users` instead, which the spec marks deprecated. `GET /api/v1/users` takes the same query parameters plus `idpGroups`. |

---

## Paths outside the spec

The client calls these paths, which the spec doesn't list:

| Path | Why |
|------|-----|
| `GET /api/users/me/profile`, `GET /api/users/me`, `GET /api/users/current` | **Identity lookup.** When the token's claims don't identify the signed-in user, the server tries these, in this order, to find the user's ID and email. `/api/users/me/profile` is the one the Satori CLI uses. `user_update_profile` also reads `/api/users/me/profile` for a name it isn't given. |
| `POST https://app.satoricyber.com/api/oauth/token` | **OAuth sign-in.** The code exchange for `user_login`, as the Satori CLI does it. |

The alert tools (`admin_list_alerts`, `admin_get_alert`, `admin_dismiss_alert`, `admin_resolve_alert`) were removed in v0.12.0: they called `/api/v1/alert`, which isn't in the spec.

---

## How to update this document

The spec isn't distributed with this repository, so these steps use your local copy: `docs/satori_api_052026.yaml` (git-ignored), or the file the `SATORI_API_SPEC` environment variable names. When a new API spec is available:

1. Replace your local copy with the new spec file.
2. Run the audit script:
   ```bash
   python3 - <<'EOF'
   import os, re
   client = open("src/satori-client.ts").read()
   spec = open(os.environ.get("SATORI_API_SPEC") or "docs/satori_api_052026.yaml").read()
   client_paths = set()
   # Every request but the two token requests builds its path with the api`...`
   # tagged template. The OAuth code exchange goes to a URL outside the spec, so
   # only /api/authentication/token shows up as a gap for this reason.
   for m in re.finditer(r'api`(/[^`]+)`', client):
       norm = re.sub(r'\$\{[^}]+\}', '__VAR__', m.group(1)).split('?')[0]
       client_paths.add(norm)
   spec_paths = set(re.sub(r'\{[^}]+\}', '__VAR__', m.group(1))
       for m in re.finditer(r"^  (/api/[^\n:]+):", spec, re.MULTILINE))
   gaps = spec_paths - client_paths
   print(f"Covered: {len(spec_paths - gaps)} / {len(spec_paths)}  |  Gaps: {len(gaps)}")
   for g in sorted(gaps): print(f"  {g}")
   EOF
   ```
   It finds which paths the client builds, not which HTTP methods it sends to them or whether a tool calls them: check new client methods and the [Not called by any tool](#not-called-by-any-tool) tables by hand.
3. For each new gap: add a method to `src/satori-client.ts` (build the path with the `api` tagged template) and a tool to the matching `src/tools/*.ts` module with its entry in `TOOL_POLICIES` (`src/tool-policy.ts`), or add it to the uncovered paths above with a reason.
4. Set `SPEC_SHA256` in `tests/spec-contract.test.ts` to the new file's SHA-256 (`shasum -a 256 <spec>` prints it). The contract test reads only the version it is pinned to, and fails on any other with a message that says so.
5. Run `npm test`: `tests/spec-contract.test.ts` checks every request the tools send against the spec file. Update its tables (`KNOWN_DEVIATIONS`, `ARG_OVERRIDES`, `RESPONSE_OVERRIDES` and the rest) until it passes, in the same change as the new `SPEC_SHA256`.
6. Update the `SATORI_API_SPEC_BZ2_B64` secret in each repository whose CI runs the contract test, so CI checks against the new version: its value is the output of `bzip2 -9 -c <spec> | base64 | tr -d '\n'` (see [Contract test](../CONTRIBUTING.md#contract-test) in CONTRIBUTING.md). One secret serves every branch, and CI fails on a spec of any version but the one the branch pins, so expect a short window: while the secret holds the old version, the change with the new `SPEC_SHA256` fails the pin check, and once it holds the new one, `main` and open pull requests without that change fail it. Update the secret when that change is ready to merge, re-run its CI and merge it, then update the other open pull requests from `main`. If the file name changes, change it everywhere it appears (`git grep satori_api_052026` lists the places).
