# Contributing

This page is for people who want to fix a bug, add a tool or run the tests. To use the server, start with the [README](README.md).

## Before you start

- This is a community project published by Commvault MakerSpace. It is not an official Satori or Commvault product.
- Bugs and feature requests go in [GitHub issues](https://github.com/Commvault-MakerSpace/satori-mcp-server/issues). For a larger change, such as a new group of tools or a change to the read-only SQL check or to how results are shaped, open an issue to discuss it before you write the code.
- Never report a security problem in a public issue, pull request or discussion. Follow [SECURITY.md](SECURITY.md) instead.
- Keep real data out of issues, pull requests, tests and logs: no tokens, keys, tenant addresses, user names, emails or query results. Use placeholders such as `https://app.example.com` and `<your-account-id>`.
- Satori's API spec isn't distributed with this repository. Don't commit it or copy any part of it into the repository.

## Development setup

You need Node.js 22 or later and git. The PostgreSQL wire tests also need the `openssl` command; without it they are skipped. The coverage audit script in [docs/coverage.md](docs/coverage.md) needs Python 3 and a copy of Satori's API spec, which isn't distributed (see [Contract test](#contract-test)).

```bash
git clone https://github.com/Commvault-MakerSpace/satori-mcp-server.git
cd satori-mcp-server
npm ci
```

Use `npm ci` without `--omit=dev`. Building and testing need the dev dependencies: TypeScript, tsx, the type packages, and `yaml`, which the contract test uses to read the spec.

npm 11.21 and later warn during `npm ci` that esbuild's install script isn't covered by `allowScripts`, and npm 12 blocks the script. You can ignore that: tsx, the type check and the tests work without it.

| Command | What it does |
|---|---|
| `npm run dev` | Runs the server from `src/` with tsx (`tsx src/index.ts`). No build step. |
| `npm run compile` | Compiles `src/` into `dist/` with `tsc`. |
| `npm start` | Runs the compiled server (`node dist/index.js`). |
| `npm test` | Runs every test file (`node --import tsx --test tests/*.test.ts`). |
| `npm run typecheck` | Type-checks `src/` and `tests/` together (`tsconfig.tests.json`). The build covers `src/` only, and tsx strips types without checking them. |
| `npm run docs:tools` | Regenerates the tool tables in [docs/tools.md](docs/tools.md) from the code. |

### Running it against Satori

The server reads its settings from environment variables. [docs/configuration.md](docs/configuration.md#environment-variables) lists them all. Only `SATORI_BASE_URL` and `SATORI_ACCOUNT_ID` are required:

```bash
SATORI_BASE_URL=https://app.satoricyber.com \
SATORI_ACCOUNT_ID="<your-account-id>" \
npm run dev
```

This starts it with no credentials, so you sign in with the `user_login` tool. To start signed in, also set a personal access token or a service account, as [Authentication](docs/configuration.md#authentication) describes.

The server speaks MCP over stdio. Started in a terminal, it prints its startup lines to stderr and then waits for a client on stdin. To try a change in an MCP client, configure the client as [docs/configuration.md](docs/configuration.md#client-configuration) describes, with one of these commands:

- `node /absolute/path/to/satori-mcp-server/dist/index.js`, after `npm run compile`.
- `/absolute/path/to/satori-mcp-server/node_modules/.bin/tsx /absolute/path/to/satori-mcp-server/src/index.ts`, to run the source without building.

Git ignores `.mcp.json` at the repository root, so a local Claude Code configuration there isn't committed. Still, keep secrets out of client configuration files where you can: see [Keeping secrets out of client configuration](docs/configuration.md#keeping-secrets-out-of-client-configuration).

## Tests

`npm test` runs about 2,000 tests with Node's test runner (`node:test`, through tsx). They take a few seconds and need no network, Satori account or database:

- `fetch` and the Satori client are stubbed. Some `SatoriClient` tests use local servers on 127.0.0.1 instead.
- The database drivers are faked. The PostgreSQL wire tests run against a fake TLS server on localhost. They need the `openssl` command and are skipped without it.
- The entry-point test starts `src/index.ts` over stdio, as an MCP client would, with a placeholder Satori address or a fake one on 127.0.0.1.

Each test file runs in its own process. The files also pass in one process:

```bash
node --import tsx --test --experimental-test-isolation=none tests/*.test.ts
```

Node.js 22 knows the flag only by that name (from 22.8). Node.js 24 also accepts `--test-isolation=none`.

To run one file, or the tests whose names match a pattern:

```bash
node --import tsx --test tests/sql-guard.test.ts
node --import tsx --test --test-name-pattern="OAuth" tests/satori-client.test.ts
```

The tests cover:

- The policy layer: a policy for every tool, admin-write gating, annotations, rate limits, redaction, output caps and their notes (`tool-policy.test.ts`, `registered-tools.test.ts`).
- The server's startup for each persona, kind of credentials and setting (`entry-point.test.ts`).
- The Satori client: auth modes, OAuth sign-in, path encoding, the request layer and network failures (`satori-client.test.ts`, `auth.test.ts`, `auth-state.test.ts`).
- The requests each admin tool sends, and the updates that read the current state first (`admin-*.test.ts`, `inventory.test.ts`).
- The end-user tools: discovery, the caller's own requests, the query session and `user_execute_query` (`user-*.test.ts`).
- The read-only SQL check and the query executors (`sql-guard.test.ts`, `query-executors.test.ts`, `pg-wire.test.ts`).
- Service-account key files and passwords kept out of results (`secrets.test.ts`), and the Snowflake and Databricks handoff (`vendor-mcp.test.ts`).
- The skills in `.claude/commands` (`skills.test.ts`) and the generated tables in `docs/tools.md` (`tool-docs.test.ts`).
- Every tool's requests against Satori's API spec (`spec-contract.test.ts`, the [contract test](#contract-test)).

## Contract test

`tests/spec-contract.test.ts` checks every tool's HTTP requests against Satori's API spec. The spec isn't distributed with this repository, so this test only runs where someone has a copy.

**How a run is built.** Each tool is registered through the policy layer with admin writes on. It is called with arguments built from its own input schema: its required arguments, all its arguments, and once for each flag, null, enum value and union option at any depth. It is also called with every number at the lowest and highest value its schema accepts, and as a fraction where the schema takes one. Each request is answered with a body built from the spec's response schema, so tools that read before they write reach their writes.

**What is checked.** Every request must match an operation in the spec: path, method, path and query parameters, and every body field at any depth (names, required fields, types, enums, ranges and formats). A null in a body fails, because the spec marks no field nullable. Every run except the number runs must finish without an error and send a request, and a tool that changes something must send a request other than GET. In those runs, every enum value the run passes must reach that run's own requests. The tables below list the exceptions.

**The tables.** Exceptions live in tables in the test file:

| Table | What it lists |
|---|---|
| `KNOWN_DEVIATIONS` | Requests that depart from the spec today, per tool and per run. Each is allowed in its own run only. |
| `ARG_OVERRIDES` | Arguments a tool needs to reach its requests beyond what its schema yields, and extra runs. |
| `RESPONSE_OVERRIDES` | Changes to the spec-built answers, so a tool reaches its next request or reads back each kind of value. |
| `NO_REQUESTS` | Tools that send Satori no request (`user_auth_status` and `user_login` today). |
| `WRITES_WITH_GET_ONLY` | Tools that change something but send only GET (`admin_generate_datastore_ingress_port` and `user_execute_query` today). |
| `UNSENT_VALUES` | Enum values a tool takes but never sends. |
| `IGNORED_BESIDE` | Arguments a tool ignores by design when another field beside them is given. |
| `STRING_VALUES` | Values for string arguments whose pattern the generated value doesn't fit. |

Every entry needs a reason. An entry that no longer applies fails as stale, and each failure names the entry to edit.

**What it doesn't catch.** It checks requests against the spec, not against what the caller asked for: a tool that sends a valid value other than the one it was given still passes. An enum value counts as reached wherever it appears in its run's requests. Spec-built answers hold one item per array and one shape per union, so other shapes are tried only where `RESPONSE_OVERRIDES` provides them.

**Where it finds the spec.** The test reads the file that `SATORI_API_SPEC` names. When that isn't set, it reads `docs/satori_api_052026.yaml`, which git ignores. While `SATORI_API_SPEC` is set, the copy in `docs/` isn't read, even if the named file is missing. A relative `SATORI_API_SPEC` is taken from your shell's directory, under `npm test` too.

- Without the file, the tests that read the spec are skipped, and the first test's skip reason says how to provide it. The self-tests that don't need the spec still run.
- With `SATORI_REQUIRE_API_SPEC=1`, a missing file fails the test instead of skipping it.
- The file's SHA-256 must equal `SPEC_SHA256` in the test, the version the tables were built against. Any other version fails, and the message says how to re-pin.

To move to a new version of the spec, follow [How to update this document](docs/coverage.md#how-to-update-this-document) in docs/coverage.md.

**In CI.** The spec comes from the repository secret `SATORI_API_SPEC_BZ2_B64`: the spec compressed with bzip2 and base64-encoded on one line. Create the value with:

```bash
bzip2 -9 -c <spec> | base64 | tr -d '\n'
```

and save it as an Actions secret with that name in the repository's settings. For the current version it is about 34 KB, under GitHub's 48 KB limit for a secret. When the secret is set, CI decodes it into `docs/satori_api_052026.yaml` and sets `SATORI_REQUIRE_API_SPEC=1`, so the contract test must run.

- Runs on pull requests from forks, and runs Dependabot triggered, don't get the secret. There CI adds a notice, the contract test is skipped and the other tests run.
- In any other run, an empty secret means it is unset or misnamed. CI adds a warning and the contract test is skipped too.

**Without the spec.** A passing `npm test` without the spec, for example on a fork, hasn't checked any new or changed request against the spec. Maintainers run the contract test with their copy.

## CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every pull request and every push to `main`. It runs on Node.js 22 on `ubuntu-latest`, with a read-only `GITHUB_TOKEN`. Actions are pinned to full commit SHAs, and checkout doesn't keep the token. The steps, in order:

1. `npm ci`
2. `npm audit --omit=dev --audit-level=high`: fails on known high or critical advisories in runtime dependencies.
3. `rm -rf dist && npm run compile`: builds from an empty `dist/`.
4. `npm run typecheck`
5. Checks that `dist/` matches the build, new files included (see [below](#the-committed-dist-directory)).
6. Decodes the API spec from its secret when the run gets it (see [Contract test](#contract-test)).
7. `npm test`

Nothing updates dependencies automatically. When you update a pinned action, change its commit SHA and the version comment beside it together.

## The committed dist/ directory

`dist/` is committed, so users can run the server without building it. That includes installs straight from GitHub with npx: the `bin` entry in `package.json` points at `dist/index.js`.

- After changing anything in `src/`, run `rm -rf dist && npm run compile` and commit `dist/` in the same change. Starting from an empty `dist/` makes sure files from removed sources don't linger.
- CI rebuilds `dist/` and fails if it differs from what is committed, including new files that were never committed.
- Keep `#!/usr/bin/env node` as the first line of `src/index.ts`. The build keeps it at the top of `dist/index.js`, which the `bin` entry runs.
- There is no `build`, `prepare`, `prepack` or install script, so an install from git compiles nothing and installs no development dependencies: the committed `dist/` is what runs. Don't add one: before npm installs a package from git that has any of them, it runs `npm install` with the development dependencies in a temporary copy.

## Project structure

```
src/
  index.ts             Entry point: reads the environment, registers tools by persona, starts the stdio server
  version.ts           The version, read from package.json
  tool-policy.ts       The policy layer: TOOL_POLICIES, admin-write gating, annotations, rate limits, redaction, output caps
  satori-client.ts     Satori API client: auth modes, OAuth sign-in, the api path template, the request layer, one method per call
  sql-guard.ts         Read-only SQL check, per database
  query-executors.ts   Runs SQL through the Satori proxy with pg, mysql2 and mssql: read-only transactions, timeouts, TLS
  vendor-mcp.ts        Snowflake and Databricks handoff to the vendors' own MCP servers
  secret-output.ts     Writes new service-account keys to SATORI_SECRET_OUTPUT_DIR
  tools/
    shared.ts          safeCall, shared argument schemas, the reads and merges behind updates
    auth.ts            user_login, user_auth_status
    admin-access.ts    Access rules, access requests and approvals, just-in-time grants
    admin-policies.ts  Security policies and masking profiles
    admin-data.ts      Datasets and data stores
    admin-inventory.ts Assets, classification and taxonomy
    admin-identity.ts  Users, groups, roles, service accounts, identity providers
    admin-infra.ts     DACs, DAC tokens and packages, network policies
    admin-account.ts   Account and data portal settings, notifications
    admin-audit.ts     Audit log, metrics and CSV exports
    user-catalog.ts    End-user discovery, own access, own requests, credentials
    user-query.ts      user_execute_query and user_start_query_session
tests/
  *.test.ts            One file per area (see Tests); spec-contract.test.ts is the contract test
  support/
    tool-harness.ts    Registers every tool module and builds schema-valid arguments for the tests
    openapi.ts         Reads the API spec for the contract test and checks requests against it
    tool-docs.ts       Renders the generated tables in docs/tools.md (npm run docs:tools)
dist/                  Compiled JavaScript, committed
docs/                  Configuration, security, tools, SQL and workflow guides, and the API coverage map
.claude/commands/      Claude Code slash commands (the skills)
.github/               CI workflow
```

## Design notes

**Persona routing.** `SATORI_PERSONA` decides which tool modules are registered at startup, so a client lists only the tools its user needs. Admin tools that change Satori are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.

**One policy layer.** Every tool is registered through `createPolicyRegistrar` in `src/tool-policy.ts`, which looks the tool up in `TOOL_POLICIES` (scope, effect, idempotent). A tool without an entry stops the server at startup, and the tests check the table against the tool modules in both directions. The layer leaves out admin writes unless they are on, sets the MCP annotations, refuses write arguments that carry the server's own display markers, applies the rate limits, passes the call's cancellation to every Satori API call, and redacts, caps and annotates results.

**Updates that keep what you leave out.** Some of Satori's update endpoints replace the whole object. For the update tools listed in `KEPT_WHEN_LEFT_OUT`, the tool reads the current object first and sends back what the call leaves out. If it can't read a current setting, or can't send it back as it is, it changes nothing and says what to pass. Updates not in that table send only what they are given.

**The API spec as the contract.** Tool inputs follow the request shapes in Satori's API spec: enums, whole numbers, ranges and required fields. The [contract test](#contract-test) checks each tool's requests against it. Where the spec leaves something open, the tool description says so rather than guess. Line references to `docs/satori_api_052026.yaml` in code comments are to the local copy that git ignores.

**Service-account fallback.** While a user is signed in (with `user_login` or `SATORI_USER_TOKEN`), configured service-account credentials are kept for one read only: a dataset's data policy ID (`getDatasetDataPolicyId`), which `user_request_access` and `admin_list_dataset_access_requests` need and data consumers' tokens usually can't read. When the user's read fails, the server repeats it with the service account. Everything else, database credentials included, uses the user's own token.

**Error handling.** Tool handlers are wrapped in `safeCall()` from `src/tools/shared.ts`. An error becomes a result with `isError: true` and the text `Error: ...` instead of an exception, so one failed call doesn't end the client's turn. API error messages keep the HTTP status, method, path and one short message field from a JSON response, or a short plain-text response, cut to 300 characters; HTML pages and long bodies are dropped.

**OAuth token exchange.** Sign-in uses the Satori CLI's public OAuth client ID and runs only against `https://app.satoricyber.com`. The token exchange is a POST sent with `node:https` rather than `fetch`, so it carries only the headers the code lists (`fetch` adds headers of its own). Its User-Agent is `satori-mcp-server/<version>`. Redirects aren't followed, the response is capped at 65,536 characters, and the request stops after 60 seconds or when the tool call is cancelled. The User-Agent changed in 0.12.0, and a live sign-in with it succeeded on 2026-12-10. If you change these headers, test sign-in against Satori and say so in your pull request.

## Adding a tool

1. Add a method to `SatoriClient` in `src/satori-client.ts`. Build the path with the `api` tagged template (``api`/api/v1/thing/${id}` ``), so every value is encoded as exactly one path segment. Follow the request shape in Satori's API spec.
2. Register the tool in the matching `src/tools/*.ts` module with the four-argument form `server.tool(name, description, schema, handler)`. The registrar refuses any other form. Admin tools start with `admin_` and end-user tools with `user_`. Admin reads start with `admin_list_`, `admin_get_`, `admin_search_`, `admin_query_` or `admin_export_`, and no admin write does.
3. Add the tool to `TOOL_POLICIES` in `src/tool-policy.ts`:
   - `scope`: `admin`, `self` (a data consumer acting on their own access), `auth` (sign-in) or `query` (running SQL).
   - `effect`: `read`, `write` or `destructive`. Use `write` only for a change that takes no access, data, protection or stored credentials away. An update that replaces a whole list, lowers or ends access, or re-points what a policy or classification applies to is `destructive`.
   - `idempotent`: whether calling it twice with the same arguments has the same effect as once.

   An admin tool whose effect isn't `read` is registered only with `SATORI_ENABLE_ADMIN_WRITES=true`.
4. Add the tool to the other tables in `src/tool-policy.ts` when they apply:
   - `KEPT_WHEN_LEFT_OUT`: an update that reads the object first and keeps what the call leaves out. List the optional arguments it keeps that way, and any field inside them that it keeps on its own.
   - `LIST_SOURCE_READS`: a read whose result an update copies a whole list from, with what to do instead of passing back a list from a cut result.
   - `THIRD_PARTY_TEXT_TOOLS`: a tool that changes something but returns text written by other people, such as request messages. Read tools get the data notice anyway.
   - `NO_DATA_NOTICE_TOOLS`: a read tool whose whole result is written by this server.
5. Wrap the handler in `safeCall()`.
6. For an admin tool that changes something, end the description the way most existing ones do: "This is a write operation — confirm before executing." Some irreversible ones, such as deletes, say "This is irreversible — confirm before executing." instead. This tells the agent to confirm with the user before it calls the tool.
7. Add tests for the requests the tool sends. `tests/tool-policy.test.ts` pins the list of admin write tools and the list of tools annotated as additive changes, so a new admin write tool, or any new tool whose effect is `write`, fails there until you add it to the list.
8. Run `npm test`, `npm run typecheck` and `npm run docs:tools`. With a copy of the spec, the contract test calls the new tool and checks its requests. If the tool needs other arguments or answers to reach its request, add an `ARG_OVERRIDES` or `RESPONSE_OVERRIDES` entry with the reason; the failure message names the table to edit.
9. Run `rm -rf dist && npm run compile` and commit `dist/`.
10. If the tool calls an API path no other tool called, update [docs/coverage.md](docs/coverage.md). Add a [changelog](#changelog) entry.

## Tool reference docs

The tool tables in [docs/tools.md](docs/tools.md) are generated from the code by `tests/support/tool-docs.ts`: each tool's effect, arguments and the first sentence of its description. They sit between the `tool-reference:start` and `tool-reference:end` markers. Everything outside the markers is written by hand.

Run `npm run docs:tools` after you add, remove or rename a tool, or change its description, arguments, entry in `TOOL_POLICIES` or `KEPT_WHEN_LEFT_OUT`, or which personas register it. `tests/tool-docs.test.ts` fails when the tables don't match the code.

The generator can't import `src/index.ts`, because that starts the server, so it keeps its own copy of which tool modules each persona registers. If you change that routing in `src/index.ts`, change `MODULES` in `tests/support/tool-docs.ts` to match.

## Skills

The skills are Claude Code slash commands in `.claude/commands/*.md`: `/satori-query`, `/satori-access`, `/satori-audit` and `/satori-classify`. [docs/tools.md](docs/tools.md#skills) describes what each one does.

`tests/skills.test.ts` checks phrases in the skills that follow from how the server shapes results, such as the wording of the `Output truncated:` note. When you edit a skill, keep those phrases, and run `npm test`.

## API coverage

[docs/coverage.md](docs/coverage.md) maps which Satori API paths the client builds and which tools call them, and why the rest aren't called. It also holds the audit script that counts the covered paths. Update it when a change adds or removes an API call.

## Commit messages

Use short, imperative subjects in the Conventional Commits style:

- A type: `feat`, `fix`, `docs`, `test`, `build`, `ci`, `chore` or `refactor`.
- An optional scope, as in `fix(spec):` or `test(security):`.
- Lowercase after the colon, no full stop, for example `fix: refuse a bare OAuth code` or `build: rebuild dist`.

## Changelog

Record every change that users or contributors would notice in [CHANGELOG.md](CHANGELOG.md):

- Add it under the unreleased version at the top, in the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) section that fits: Added, Changed, Removed, Fixed or Security.
- Start the entry with **Breaking:** when it can break a caller, as the rule at the top of the 0.12.0 section defines.
- Wrap lines at 78 columns, and don't break a code span across lines.

## Pull requests

Before you open a pull request:

- Run `npm test` and `npm run typecheck`.
- If you changed `src/`, run `rm -rf dist && npm run compile` and commit `dist/`.
- If you changed a tool, run `npm run docs:tools`.
- Add a changelog entry, and update the docs your change affects.

In the description, say what the change does and why. Say what you tested against a live Satori account, if anything, and on which version; or say that you tested offline only.

## Reporting security issues

Don't open a public issue. Report it privately as [SECURITY.md](SECURITY.md) describes.

## License

This project is licensed under the [Apache License 2.0](LICENSE). As section 5 of the license says, a contribution you submit is under the same license unless you explicitly state otherwise.
