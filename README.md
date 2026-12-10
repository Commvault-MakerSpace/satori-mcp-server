# Satori MCP Server

[![CI](https://github.com/Commvault-MakerSpace/satori-mcp-server/actions/workflows/ci.yml/badge.svg)](https://github.com/Commvault-MakerSpace/satori-mcp-server/actions/workflows/ci.yml)

A Model Context Protocol (MCP) server for Satori data access governance. It runs on your machine as a Node.js process that talks over stdio, and an MCP client such as Claude Code or Claude Desktop starts it.

Data consumers can find datasets, see their own access, request just-in-time access, and run SQL as themselves through the Satori proxy (read-only by default) on PostgreSQL, Amazon Redshift, MySQL / MariaDB and SQL Server / Azure SQL. For Snowflake and Databricks the server hands the query off to the vendor's own MCP server.

Admins can read the audit log, access rules and requests, security policies and masking, inventory and classification, users, groups and service accounts, data stores, Data Access Controllers (DACs) and network policies. Admin tools that change Satori are registered only when you set `SATORI_ENABLE_ADMIN_WRITES=true`. The data-consumer tools that file or cancel your own access requests, rotate your database credentials or change your name are always available when `SATORI_PERSONA` is `user` or `both` (the default).

> A community project published by Commvault MakerSpace. It is not an official Satori or Commvault product and is not supported by either. Provided under the Apache License 2.0 'as is', without warranty of any kind.

## Status

Version 0.12.0. See [CHANGELOG.md](CHANGELOG.md) for the history. The package isn't on the npm registry: install it from GitHub.

There is no tagged release yet: the CHANGELOG lists 0.12.0 as unreleased. To pin a version, use a full commit SHA from the repository's Commits page.

### What has been tested

| Area | Status |
|---|---|
| Offline test suite | 2,000+ tests that need no network, Satori account or database. CI runs them on every pull request and every push to `main`, on Node 22 on Linux. On 2026-12-10 they also passed on macOS with Node 24 and in fresh Linux containers with Node 22 and 24. They include a contract test that checks every tool's HTTP requests against Satori's API spec. It runs where a copy of the spec is available (maintainers and CI) and is skipped where it isn't, such as on pull requests from forks. |
| Live against a Satori account, version 0.12.0 | On 2026-12-10, on macOS with Node 24: OAuth sign-in with `user_login` (both steps, sending the new User-Agent), then `user_auth_status` and `user_browse_datasets`. Nothing else. |
| Live at earlier versions | v0.11.x: OAuth sign-in, identity lookup, credentials metadata and the just-in-time flow (access check, self-service access, query) on MySQL, and before that on PostgreSQL. v0.11.2: 57 read-only admin calls with a service account, of which 49 succeeded (see [Satori permissions](docs/security.md#satori-permissions)). |
| Never live-tested | Amazon Redshift, SQL Server, MariaDB, Azure SQL, the Snowflake and Databricks handoff, every admin tool that changes Satori, and the request shapes changed in 0.12.0 (checked against the API spec only). |
| Install | On 2026-12-10 the clone route (`git clone`, then `npm ci --omit=dev`) worked on macOS with Node 24 and in fresh Linux containers with Node 22 and 24. The npx route worked with a local copy of the repository in place of GitHub (a `git+file:` address pinned to a commit), on macOS with Node 24 and npm 11 and on Linux with Node 22 and npm 10. The `github:` address itself hasn't been tried, because the repository wasn't public yet. Against a stand-in for GitHub, a full commit SHA needed npm 11 or later, and npm 12 needed `--allow-git=root`. |
| MCP clients | Setups are documented for Claude Code and Claude Desktop. Neither client is exercised by the tests or CI. On 2026-12-10, on macOS, Claude Code 2.1.263 added the server with the `claude mcp add` command below, and `claude mcp list` showed it as connected, both from a clone and through npx from a local copy. A Claude Code session listed its 23 tools, but no tool was called through Claude Code; the tools were called from an MCP SDK client instead. Claude Desktop hasn't been tried. |
| Platforms | macOS and Linux, as above. Windows is untested, and the two tools that write service-account keys always refuse to run there. |

### Capabilities

`SATORI_PERSONA` decides which tools the server registers. The counts include the two sign-in tools, which every persona gets.

| `SATORI_PERSONA` | For | Tools (default) | Tools with `SATORI_ENABLE_ADMIN_WRITES=true` |
|---|---|---|---|
| `user` | Data consumers | 23 | 23 |
| `admin` | Satori admins | 61 | 131 |
| `both` (the default) | Both | 82 | 152 |

`user_execute_query` supports these data stores. See [docs/sql.md](docs/sql.md#supported-data-stores) for how each one runs.

| Data store | How queries run | Live-tested |
|---|---|---|
| PostgreSQL | Through the Satori proxy (`pg` driver) | Yes, v0.11.x or earlier |
| MySQL | Through the Satori proxy (`mysql2` driver) | Yes, v0.11.x |
| MariaDB | Through the Satori proxy (`mysql2` driver) | No |
| Amazon Redshift | Through the Satori proxy (`pg` driver) | No |
| SQL Server / Azure SQL | Through the Satori proxy (`mssql` driver) | No |
| Snowflake, Databricks | Not queried: handed off to the vendor's MCP server | No |
| Any other type | Not queried: the tool returns the connection details | No |

Admin tools: 59 read tools are registered with the `admin` and `both` personas. The 70 tools that change Satori (create, update, delete, grant, revoke, approve, reject and the like) are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`. The server's Satori API client builds 107 of the 116 paths in the version of Satori's API spec it was built against (a path counts once, whatever the HTTP method), and the tools reach 101 of them. See [docs/coverage.md](docs/coverage.md) for the details and [docs/tools.md](docs/tools.md) for every tool.

## Requirements

- Node.js 22 or later. The npx route also needs npm 11 or later (Node.js 22 comes with npm 10).
- git.
- A Satori account and its account ID. If you don't know your account ID, ask your Satori admin or see Satori's documentation. The server checks only the ID's format at startup, so a wrong ID shows up later, as errors from Satori on the first call.
- One way to authenticate:
  - OAuth sign-in in the browser. This works only when your Satori address is `https://app.satoricyber.com`.
  - A personal access token. This works with any Satori address. See [Personal access token](docs/configuration.md#personal-access-token) for where it comes from.
  - A service account, for admins.
- Network access to your Satori address. For SQL, also network access to the Satori proxy hosts of your data stores. The server has no setting of its own for an outbound HTTP proxy.
- An MCP client that can start a local stdio server.

## Quick start

### 1. Install

```bash
git clone https://github.com/Commvault-MakerSpace/satori-mcp-server.git
cd satori-mcp-server
npm ci --omit=dev
```

The built server in `dist/` is committed to the repository (CI checks that it matches `src/`), so there is nothing to build. Run `pwd` and note the folder: the server's entry point is that folder followed by `/dist/index.js`. Your MCP client needs this absolute path.

To update later, run `git pull` and `npm ci --omit=dev` in the same folder, then restart your MCP client.

#### Or run it with npx

Instead of cloning, you can let the MCP client start the server with npx. Use command `npx` and arguments `["-y", "--allow-git=root", "github:Commvault-MakerSpace/satori-mcp-server#<tag or commit>"]` in place of `node` and the path.

- The `github:` address hasn't been tried, because the repository wasn't public yet. The same install from a local copy of the repository, pinned to a commit, worked on 2026-12-10 on macOS with Node 24 and npm 11.
- This needs git on your machine.
- With a full commit SHA, this route needs npm 11 or later (check with `npm -v`). Node.js 22 comes with npm 10, which stops with `GitFetcher requires an Arborist constructor to pack a tarball` (your client shows only that the connection closed). Run `npm install -g npm@11` first (npm 11 needs Node.js 22.9 or later, and on Linux this may need `sudo`), or use the clone route.
- `--allow-git=root` lets npm 12 and later install this package from git. Without it they stop with `EALLOWGIT`. npm 10 ignores it, and some npm 11 versions print `Unknown cli config "--allow-git"`, which is harmless.
- Pin a tag or commit with `#<tag or commit>`, as above. Without a pin, npx may pick up newer commits from the default branch. There is no tagged release yet, so use a full commit SHA.
- npm doesn't use the repository's `package-lock.json` on this route. It installs the newest runtime dependencies that the ranges in `package.json` allow, so they can differ from the locked versions. For the locked versions, use the clone route.
- The first start downloads and installs the package, which can take a while. If your client gives up waiting, run `npx -y --allow-git=root github:Commvault-MakerSpace/satori-mcp-server#<tag or commit>` once in a terminal first, with the same address as in your client. The server's last line is `Missing required environment variable: SATORI_ACCOUNT_ID` (npm may print notices after it). That is expected: the package is now cached for your client. Each start still asks GitHub for the pinned commit, so it needs network access.
- npm installs only the runtime dependencies. See [Supply chain](docs/security.md#supply-chain).

### 2. Add it to your MCP client

Pick the setup that matches you:

| You are | Credentials in the client configuration | Persona |
|---|---|---|
| A data consumer on `https://app.satoricyber.com` | None. You sign in with `user_login` in the conversation. | `user` |
| A data consumer on another Satori address | A [personal access token](docs/configuration.md#personal-access-token) in `SATORI_USER_TOKEN` | `user` |
| An admin | A service account in `SATORI_SERVICE_ACCOUNT_ID` and `SATORI_SERVICE_ACCOUNT_KEY` | `admin` (read-only until you set `SATORI_ENABLE_ADMIN_WRITES=true`) |

The examples below are for the first row. [docs/configuration.md](docs/configuration.md#example-setups) has the personal access token, service account and combined setups.

**Claude Code.** Replace `<your-account-id>` and the path, then run:

```bash
claude mcp add satori --scope user \
  -e SATORI_BASE_URL=https://app.satoricyber.com \
  -e "SATORI_ACCOUNT_ID=<your-account-id>" \
  -e SATORI_PERSONA=user \
  -- node /absolute/path/to/satori-mcp-server/dist/index.js
```

The server's name comes first, then the options, then `--` and the command that starts the server. `--scope user` makes the server available in all your projects and keeps the entry out of project files. If you use a project's `.mcp.json` instead, don't put tokens or keys in a file that gets committed.

Run `claude mcp list` to check that it shows `satori` as connected, then start a new Claude Code session.

**Claude Desktop.** Add the server to the `mcpServers` block of Claude Desktop's configuration file, replacing `<your-account-id>` and the path, then restart Claude Desktop. On macOS the file is `~/Library/Application Support/Claude/claude_desktop_config.json`. For other platforms, see Claude Desktop's documentation.

```json
{
  "mcpServers": {
    "satori": {
      "command": "node",
      "args": ["/absolute/path/to/satori-mcp-server/dist/index.js"],
      "env": {
        "SATORI_BASE_URL": "https://app.satoricyber.com",
        "SATORI_ACCOUNT_ID": "<your-account-id>",
        "SATORI_PERSONA": "user"
      }
    }
  }
}
```

**Other clients.** Use the stdio transport, command `node`, the absolute path to `dist/index.js` as the only argument, and the same environment variables.

If a client can't find `node`, use the absolute path that `command -v node` prints as the command. For `npx` that isn't enough: npx itself starts `node` through `PATH`, so it fails with `env: node: No such file or directory`. Use the absolute path that `command -v npx` prints as the command, and add a `PATH` entry to the client's `env` that starts with the folder holding `node`, such as `"PATH": "/opt/homebrew/bin:/usr/bin:/bin"`. Or use the clone route.

### 3. Sign in

With OAuth (Satori address `https://app.satoricyber.com`, no credentials in the configuration):

- Ask the agent to sign you in to Satori. It calls `user_login` and shows you a URL.
- Open the URL in a browser and sign in to Satori. Copy the full value the page shows afterwards. It carries both the code and the sign-in state.
- Paste that value back into the conversation.
- The agent calls `user_login` with it and shows who you are signed in as (your email and Satori user ID, when the server can work them out).

A sign-in attempt lasts 10 minutes and can be completed once. The sign-in is kept in memory only: if the server or the client restarts, sign in again. There is no logout tool.

With a personal access token or a service account there is no sign-in step.

To confirm that Satori accepts your credentials, ask for something real:

- Data consumers: "List the datasets I can see" (the agent calls `user_browse_datasets`).
- Admins: "List the datasets in Satori" (the agent calls `admin_list_datasets`).

If the call returns without an error, even with an empty list, Satori accepted your credentials. If the token or key is wrong, that call fails. With a service account, the error gives the HTTP status and names `SATORI_SERVICE_ACCOUNT_ID` and `SATORI_SERVICE_ACCOUNT_KEY`. With a personal access token, it gives the HTTP status Satori answered with.

`user_auth_status` ("Check my Satori sign-in") doesn't help here. It shows only the server's own state and doesn't contact Satori. It shows any personal access token as active, even a wrong one, and a service account as `Token active: no` until its first call to Satori.

### 4. Try it

Data consumers:

- "Which datasets about orders can I query?"
- "Show me the 20 most recent rows in the orders dataset."
- "I don't have access to the customer-data dataset. What are my options?"

Admins:

- "Who was blocked by Satori in the last 7 days?"
- "List the access rules on the orders dataset."
- "Which columns in data store X are classified as PII?"

This repository also has four guided skills: `/satori-query`, `/satori-access`, `/satori-audit` and `/satori-classify`. They are Claude Code slash commands, available when Claude Code runs in a clone of this repository. See [docs/tools.md](docs/tools.md#skills) and [docs/workflows.md](docs/workflows.md). `/satori-query` works with `SATORI_PERSONA=user`. The other three use admin tools, so they need persona `admin` or `both`. `/satori-access` also needs `SATORI_ENABLE_ADMIN_WRITES=true`, and `/satori-classify` needs it to apply tags.

## Configuration

The server reads all its settings from environment variables. Your MCP client passes them in.

| Variable | Default | What it does |
|---|---|---|
| `SATORI_BASE_URL` | Required | Your Satori address, such as `https://app.satoricyber.com`. Must be `https://`; `http://` is allowed only for `localhost`, `127.0.0.1` and `[::1]`. |
| `SATORI_ACCOUNT_ID` | Required | Your Satori account ID. |
| `SATORI_USER_TOKEN` | Unset | A personal access token. Calls run as you. |
| `SATORI_SERVICE_ACCOUNT_ID`, `SATORI_SERVICE_ACCOUNT_KEY` | Unset | A service account's ID and key. Both are needed; one alone is ignored. |
| `SATORI_PERSONA` | `both` | `user`, `admin` or `both`: which tools are registered. |
| `SATORI_ENABLE_ADMIN_WRITES` | `false` | `true` registers the 70 admin tools that change Satori. |
| `SATORI_SQL_READ_ONLY` | `true` | `user_execute_query` accepts only one read statement. `false` lets it run other SQL. |
| `SATORI_MAX_OUTPUT_CHARS` | `100000` | The most characters in one tool result. Must be at least `10000`. |
| `SATORI_SECRET_OUTPUT_DIR` | Unset | A private directory for new service-account keys. `admin_create_service_account` and `admin_reset_service_account_key` refuse to run without it. |
| `SATORI_TLS_CA` | Unset | A PEM file of CA certificates to trust for database connections. |
| `SATORI_TLS_INSECURE` | Off | `1`, `true` or `yes` turns off certificate checks on database connections. Any other value leaves them on. |

`SATORI_ENABLE_ADMIN_WRITES` and `SATORI_SQL_READ_ONLY` accept `true`, `1`, `yes` or `on`, and `false`, `0`, `no` or `off`, in any case. `SATORI_TLS_INSECURE` is stricter, as the table says.

The server checks `SATORI_BASE_URL`, `SATORI_ACCOUNT_ID`, `SATORI_PERSONA`, `SATORI_ENABLE_ADMIN_WRITES`, `SATORI_SQL_READ_ONLY` and `SATORI_MAX_OUTPUT_CHARS` at startup: a missing required value, or an invalid value, stops it with a one-line message. The other settings are checked when a tool uses them. See [docs/configuration.md](docs/configuration.md#environment-variables) for the details.

## Security

- Admin tools that change Satori are off by default. They aren't registered until you set `SATORI_ENABLE_ADMIN_WRITES=true`. The data-consumer tools that change your own requests, database credentials or name don't need that setting: the `user` and `both` personas always register them.
- SQL is read-only by default. `user_execute_query` accepts one read statement and runs it in a transaction that is rolled back, read-only on PostgreSQL, Redshift and MySQL. See [docs/sql.md](docs/sql.md#read-only-mode).
- Tokens and keys come only from the server's environment. No tool takes one as an argument; `user_login` takes only the value the Satori sign-in page shows.
- OAuth sign-in only ever talks to `https://app.satoricyber.com`.
- Your Satori token, your service-account key and your database password are never included in tool results. New service-account keys are written to a private file instead. Other fields named like secrets are replaced with `[redacted]`, except in query results and CSV exports.
- Results are capped: each string value in a JSON result at 20,000 characters, and each whole result at `SATORI_MAX_OUTPUT_CHARS`. Calls are rate-limited per minute: 120 reads, 20 writes and 30 queries.
- Results that can carry text written by other people, such as audit records or query rows, end with a note that this text is data, not instructions.
- Every tool carries MCP annotations (read-only, destructive, idempotent), so your client can ask you before a tool changes something. The server itself doesn't ask.

Satori is the authority. The server can only do what the identity it runs as is allowed to do in Satori, and the Satori proxy applies the policies configured in Satori to the queries that run through it.

### Data flow

- **What leaves your machine:** HTTPS calls to `SATORI_BASE_URL`. For `user_login`, one token request to `app.satoricyber.com`. For `user_execute_query` on PostgreSQL, Redshift, MySQL or SQL Server, a database connection to the host in Satori's connection details (normally the Satori proxy). There is no telemetry.
- **What reaches the model:** whatever the tools return. That includes Satori metadata, audit records (including SQL that other people ran) and query rows after Satori's masking. The server doesn't redact query rows.
- **What stays local:** your configuration, the in-memory session, and the service-account key files.

See [docs/security.md](docs/security.md) for the trust model and [docs/security.md](docs/security.md#data-flow) for the full data flow. To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Limitations

- OAuth sign-in works only with `https://app.satoricyber.com`. With any other Satori address, use a personal access token.
- There is one session per server process. There is no logout tool, a sign-in is lost when the server restarts, and tokens aren't refreshed: sign in again when yours expires.
- Personal access tokens, and OAuth tokens for which Satori gives no lifetime, are treated as never expiring until Satori refuses them.
- Tools that act as you need your own sign-in. A service account can't run SQL or use the tools that file, view or cancel your own access requests. See [docs/configuration.md](docs/configuration.md#tools-that-need-your-own-sign-in).
- Direct SQL works only on PostgreSQL, Redshift, MySQL / MariaDB and SQL Server / Azure SQL. Snowflake and Databricks are handed off; other types aren't queried.
- `maxRows` caps the rows returned, not the work done. On PostgreSQL, Redshift and MySQL the server still reads every row the query returns.
- Query results enter the conversation without redaction.
- The access check before a query is guidance, not enforcement, and `datasetId` doesn't limit what the SQL can read. See [docs/sql.md](docs/sql.md#what-the-access-check-is-and-isnt).
- Some lists are bounded. `user_start_query_session` reads up to 500 data stores and 500 datasets. `user_my_access_requests` reads request details for up to 25 datasets and up to 50 past requests. `admin_list_pending_approvals` has no paging.
- Top-level arguments that a tool doesn't declare are ignored without an error.
- The server offers tools only: no MCP prompts or resources.
- Rate limits are fixed for each server process and can't be configured.
- The Satori role each tool needs isn't documented.
- Windows is untested.
- At version 0.12.0, only OAuth sign-in, `user_auth_status` and `user_browse_datasets` have been tested live against Satori (see [What has been tested](#what-has-been-tested)).

## Documentation

| Document | What it covers |
|---|---|
| [docs/configuration.md](docs/configuration.md) | Client setups, every setting, authentication and sessions |
| [docs/security.md](docs/security.md) | Trust model, data flow, what the server enforces, Satori permissions |
| [docs/tools.md](docs/tools.md) | Every tool, how tools are registered, and the skills |
| [docs/sql.md](docs/sql.md) | How queries run on each data store, read-only mode, and the Snowflake and Databricks handoff |
| [docs/workflows.md](docs/workflows.md) | Step-by-step workflows for data consumers and admins |
| [docs/coverage.md](docs/coverage.md) | Which paths of Satori's API the client builds |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, tests, the contract test, and how to add a tool |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |

## Support

This is a community project published by Commvault MakerSpace. Neither Satori nor Commvault supports it, and there is no promised response time.

- Report bugs and ask questions about this server in [GitHub issues](https://github.com/Commvault-MakerSpace/satori-mcp-server/issues).
- Questions about Satori itself go to Satori.
- Report vulnerabilities only as [SECURITY.md](SECURITY.md) describes, never in a public issue.
- To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
