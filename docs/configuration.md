# Configuration

The server reads all its settings from environment variables. Your MCP client passes them in when it starts the server. No tool takes a setting, a token or a key as an argument.

This page covers:

- how to add the server to an MCP client;
- every setting, and the limits you can't change;
- how authentication and sessions work;
- personas and admin writes;
- service-account key files and TLS for database connections;
- the messages the server prints at startup.

For what the tools do, see [tools.md](tools.md). For what data goes where, see [security.md](security.md#data-flow).

## Client configuration

The server is a local MCP server that uses the stdio transport. Your MCP client starts it as a child process and talks to it over standard input and output. The server writes only MCP messages to standard output. Its own messages go to standard error.

Every client needs the same three things: a command, its arguments, and the environment variables. There are two ways to run the server:

| Route | Command | Arguments |
|---|---|---|
| A clone of the repository (see the install steps in the [README](../README.md)) | `node` | `["/absolute/path/to/satori-mcp-server/dist/index.js"]` |
| npx, straight from GitHub | `npx` | `["-y", "--allow-git=root", "github:Commvault-MakerSpace/satori-mcp-server#<tag or commit>"]` |

Notes on the npx route:

- The `github:` address hasn't been tried, because the repository wasn't public yet. The same install from a local copy of the repository, pinned to a commit, worked on 2026-12-10 on macOS with Node 24 and npm 11.
- It needs git and network access on your machine.
- With a full commit SHA, this route needs npm 11 or later (check with `npm -v`). Node.js 22 comes with npm 10, which stops with `GitFetcher requires an Arborist constructor to pack a tarball` (your client shows only that the connection closed). Run `npm install -g npm@11` first (npm 11 needs Node.js 22.9 or later, and on Linux this may need `sudo`), or use the clone route.
- `--allow-git=root` lets npm 12 and later install this package from git. Without it they stop with `EALLOWGIT`. npm 10 ignores it, and some npm 11 versions print `Unknown cli config "--allow-git"`, which is harmless.
- Pin it with `#<tag or commit>`. Without a pin, npx can pick up newer commits from the default branch. There is no tagged release yet, so use a full commit SHA.
- npm doesn't use the repository's `package-lock.json` on this route. It installs the newest runtime dependencies that the ranges in `package.json` allow, so they can differ from the locked versions. For the locked versions, use the clone route.
- npm installs only the runtime dependencies. See [Supply chain](security.md#supply-chain).

If a client can't find `node`, use the absolute path that `command -v node` prints as the command. For `npx` that isn't enough: npx itself starts `node` through `PATH`, so it fails with `env: node: No such file or directory`. Use the absolute path that `command -v npx` prints as the command, and add a `PATH` entry to the client's `env` that starts with the folder holding `node`, such as `"PATH": "/opt/homebrew/bin:/usr/bin:/bin"`. Or use the clone route.

### Claude Code

Add the server with `claude mcp add`. The server's name comes first, then the options, then `--` and the command that starts the server. Replace the placeholders and the path:

```sh
claude mcp add satori --scope user \
  -e SATORI_BASE_URL=https://app.satoricyber.com \
  -e "SATORI_ACCOUNT_ID=<your-account-id>" \
  -e SATORI_PERSONA=user \
  -- node /absolute/path/to/satori-mcp-server/dist/index.js
```

Give one `-e NAME=value` for each variable. [Example setups](#example-setups) lists the variables for each kind of user.

`--scope` decides where Claude Code keeps the entry:

| Scope | Who gets the server | Where the entry is kept |
|---|---|---|
| `local` (the default) | You, in the current project only | Your own Claude Code configuration, outside the project |
| `user` | You, in every project | Your own Claude Code configuration, outside the project |
| `project` | Everyone who uses the project | A `.mcp.json` file in the project, which is meant to be committed |

Never put a token or a key in a project's `.mcp.json` if the project is committed. This repository's `.gitignore` ignores `.mcp.json`, but other projects may not. Use `local` or `user` scope for anything that holds a secret.

`claude mcp list` shows the servers you have added and whether each one connects; check that `satori` shows as connected, then start a new Claude Code session. To change a setting, remove the server with `claude mcp remove satori --scope user` and add it again.

### Claude Desktop

Add the server to the `mcpServers` block of Claude Desktop's configuration file, then restart Claude Desktop.

- On macOS the file is `~/Library/Application Support/Claude/claude_desktop_config.json`.
- For other platforms, see Claude Desktop's documentation.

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

To use npx instead, set `"command": "npx"` and `"args": ["-y", "--allow-git=root", "github:Commvault-MakerSpace/satori-mcp-server#<tag or commit>"]`.

### Other MCP clients

Configure a stdio server with:

- command `node`;
- one argument: the absolute path to `dist/index.js`;
- the environment variables from [Example setups](#example-setups).

For npx, use command `npx` and the arguments `-y`, `--allow-git=root` and `github:Commvault-MakerSpace/satori-mcp-server#<tag or commit>`.

Only Claude Code and Claude Desktop setups are documented here. Neither client is exercised by the tests or CI. On 2026-12-10, Claude Code 2.1.263 on macOS added the server with `claude mcp add` and showed it as connected in `claude mcp list`; no tool was called through Claude Code, and Claude Desktop hasn't been tried.

### Example setups

Each block below is the `env` part of a client entry. Replace the placeholders. Every setup needs `SATORI_BASE_URL` and `SATORI_ACCOUNT_ID`.

**1. Data consumer, OAuth sign-in.** No credentials in the configuration. You sign in during the conversation with `user_login`. This works only when your Satori address is `https://app.satoricyber.com` (see [OAuth sign-in](#oauth-sign-in)).

```json
{
  "SATORI_BASE_URL": "https://app.satoricyber.com",
  "SATORI_ACCOUNT_ID": "<your-account-id>",
  "SATORI_PERSONA": "user"
}
```

**2. Data consumer, personal access token.** This works with any Satori address: put yours in `SATORI_BASE_URL`. Calls run as you from the start; there is no sign-in step (see [Personal access token](#personal-access-token)).

```json
{
  "SATORI_BASE_URL": "https://app.satoricyber.com",
  "SATORI_ACCOUNT_ID": "<your-account-id>",
  "SATORI_PERSONA": "user",
  "SATORI_USER_TOKEN": "<your-personal-access-token>"
}
```

**3. Admin, service account.** With this block the admin tools only read.

```json
{
  "SATORI_BASE_URL": "https://app.satoricyber.com",
  "SATORI_ACCOUNT_ID": "<your-account-id>",
  "SATORI_PERSONA": "admin",
  "SATORI_SERVICE_ACCOUNT_ID": "<service-account-id>",
  "SATORI_SERVICE_ACCOUNT_KEY": "<service-account-key>"
}
```

To let the agent change Satori, add `"SATORI_ENABLE_ADMIN_WRITES": "true"`. If you will also create service accounts or rotate their keys, add `"SATORI_SECRET_OUTPUT_DIR": "/absolute/path/to/satori-keys"` (see [Service account keys](#service-account-keys)).

**4. Service account plus user sign-in.** The server starts as the service account. After `user_login`, every call runs as you, and the service account is kept only as a fallback (see [Service account and user sign-in](#service-account-and-user-sign-in)). `user_login` needs `https://app.satoricyber.com`. With another Satori address, set `SATORI_USER_TOKEN` as well instead of signing in.

```json
{
  "SATORI_BASE_URL": "https://app.satoricyber.com",
  "SATORI_ACCOUNT_ID": "<your-account-id>",
  "SATORI_PERSONA": "both",
  "SATORI_SERVICE_ACCOUNT_ID": "<service-account-id>",
  "SATORI_SERVICE_ACCOUNT_KEY": "<service-account-key>"
}
```

The values in these blocks are stored in plain text in your client's configuration. See [Keeping secrets out of client configuration](#keeping-secrets-out-of-client-configuration).

## Environment variables

An unset variable and a variable set to an empty string are treated the same, except `SATORI_PERSONA`, which refuses an empty value.

| Variable | Required / default | Accepted values | Effect | When checked |
|---|---|---|---|---|
| `SATORI_ACCOUNT_ID` | Required | One path segment: 1 to 256 characters, not `.` or `..`, no control characters | Your Satori account ID. If you don't know it, ask your Satori admin or see Satori's documentation. The server puts it in API paths and query strings. | At startup, before `SATORI_BASE_URL`, for its format only. A wrong ID shows up as errors from Satori on the first call. |
| `SATORI_BASE_URL` | Required | An `https://` URL. `http://` only for `localhost`, `127.0.0.1` and `[::1]`. No user name or password, query string or fragment. A path is allowed; trailing slashes are dropped. | The Satori address every API call goes to. OAuth sign-in works only when it is `https://app.satoricyber.com`. | At startup |
| `SATORI_USER_TOKEN` | Unset | A Satori personal access token | Starts the server in user-token mode: calls run as you. It wins over the service account, which then becomes the fallback. See [Personal access token](#personal-access-token). | Its characters are checked before each API call, not at startup |
| `SATORI_SERVICE_ACCOUNT_ID` and `SATORI_SERVICE_ACCOUNT_KEY` | Unset | A service account's ID and key | Used only when both are set. One without the other is ignored; with no `SATORI_USER_TOKEN` either, the server runs unauthenticated. See [Service account](#service-account). | Satori checks them when the server first asks for a token |
| `SATORI_PERSONA` | `both` | `admin`, `user` or `both`, in any case | Which groups of tools are registered. See [Personas and admin writes](#personas-and-admin-writes). | At startup |
| `SATORI_ENABLE_ADMIN_WRITES` | `false` | A boolean (see below) | `true` registers the 70 admin tools that change Satori. | At startup |
| `SATORI_SQL_READ_ONLY` | `true` | A boolean (see below) | `true`: `user_execute_query` accepts one read statement and runs it in a transaction that is rolled back. `false`: it runs other SQL too. The tool's MCP annotations follow this setting. See [sql.md](sql.md#read-only-mode). | At startup |
| `SATORI_MAX_OUTPUT_CHARS` | `100000` | An integer of at least `10000` | The most characters one tool result can have, notes included. | At startup |
| `SATORI_SECRET_OUTPUT_DIR` | Unset | The absolute path of a private directory | Where `admin_create_service_account` and `admin_reset_service_account_key` write new keys. Without a usable directory, both tools refuse to run. See [Service account keys](#service-account-keys). | At each call of those two tools. At startup the server only prints a warning if it is set but unusable. |
| `SATORI_TLS_CA` | Unset | The path of a PEM file of CA certificates | The CA certificates to trust for database connections. See [TLS for database connections](#tls-for-database-connections). | Read on every database connection. A file that can't be read fails that query, not startup. |
| `SATORI_TLS_INSECURE` | Off | Only `1`, `true` or `yes`, in any case, turn it on | Turns off certificate verification for database connections. Any other value, `on` included, means off without an error. Prints a warning once, at the first database connection made with it on. | On every database connection, never at startup |

The two booleans, `SATORI_ENABLE_ADMIN_WRITES` and `SATORI_SQL_READ_ONLY`, accept `1`, `true`, `yes` or `on`, and `0`, `false`, `no` or `off`. Spaces around the value are ignored, and so is case. Any other value stops the server with `Invalid tool policy setting: ...`. `SATORI_TLS_INSECURE` is not one of them: it reads its value differently, as the table says.

The server has no setting for an outbound HTTP proxy, for logging, or for the limits below.

## Fixed limits

These limits are set in the code. No environment variable changes them.

| Limit | Value |
|---|---|
| Characters in one string value of a successful JSON result | 20,000. A longer value is cut and ends with `… [truncated N characters]`. |
| Nesting depth of a successful JSON result | 64 levels. Deeper parts are replaced by `[removed: nested too deeply]`. |
| Rate limits, per server process, in any 60 seconds | 120 read calls; 20 calls of tools that change something (`user_login` counts as one); 30 `user_execute_query` calls |
| One Satori API call | 60 seconds |
| One OAuth sign-in attempt | 10 minutes, and it can be completed once |
| The value pasted into `user_login` | 4,096 characters |
| The OAuth token response | 65,536 characters, and 60 seconds |
| SQL in read-only mode | 64 KiB (UTF-8 bytes) |
| Rows returned by `user_execute_query` | `maxRows`: 100 by default, at most 500 |
| Connecting to a database | 15 seconds. For query timeouts, see [sql.md](sql.md#timeouts-and-cancellation). |
| A service-account token | Satori's `expiresIn`, or 3,600 seconds when Satori gives none. A new token is fetched on the first call within 60 seconds of expiry. |

The size of a whole result is the one size limit you can set, with `SATORI_MAX_OUTPUT_CHARS`.

## Authentication

The server runs in one of three modes. The environment it starts with picks the mode:

| Mode | When | Calls run as |
|---|---|---|
| `user-token` | `SATORI_USER_TOKEN` is set, or after a successful `user_login` | You |
| `service-account` | Both service-account variables are set and `SATORI_USER_TOKEN` isn't | The service account |
| `unauthenticated` | Neither | Nobody. Every call that needs Satori fails until you sign in with `user_login`, or restart the server with credentials. |

`SATORI_USER_TOKEN` wins when both kinds of credentials are set.

The `user_auth_status` tool shows the mode, whether a token is active and when it expires. It reads only the server's own state and doesn't contact Satori, so it can't tell you whether Satori accepts your credentials:

- A personal access token shows as active, even a wrong one.
- A service account shows `Token active: no` until its first call to Satori fetches a token.

To check your credentials, make a real call instead: for example `user_browse_datasets` ("List the datasets I can see") for a data consumer, or `admin_list_datasets` ("List the datasets in Satori") for an admin. If the token or key is wrong, that call fails. A service account's error gives the HTTP status and names the two variables to check; a personal access token's error gives the HTTP status Satori answered with.

No tool accepts a token or a key. `user_login` takes one argument, `code`: the value the Satori sign-in page shows. Tokens and keys come only from the server's environment, and the tool descriptions tell the agent not to ask you to paste them.

### Service account

Set `SATORI_SERVICE_ACCOUNT_ID` and `SATORI_SERVICE_ACCOUNT_KEY`. This mode is for admins. Create the service account in the Satori console, or with this server's `admin_create_service_account` tool (see [Service account keys](#service-account-keys)). What it may do depends on the roles Satori gives it (see [Satori permissions](security.md#satori-permissions)).

- The server gets a token with `POST <SATORI_BASE_URL>/api/authentication/token`, sending the ID and key. It fetches a new token on the first call within 60 seconds of the old one's expiry (see [Fixed limits](#fixed-limits)).
- If that fails, the error shows the HTTP status and names the two variables to check. The response body is never shown.
- A service account can't run SQL or act on access requests: see [Tools that need your own sign-in](#tools-that-need-your-own-sign-in).

### Personal access token

Set `SATORI_USER_TOKEN` to a Satori personal access token. Calls run as you.

- It works with any Satori address.
- The server treats it as never expiring: `user_auth_status` shows `does not expire (static token)`. When Satori stops accepting it, calls fail with Satori's error. Replace the token in the configuration and restart the server.
- Spaces, tabs and line breaks around the token are ignored. A token that still contains a space, or any character outside printable ASCII, is refused before a request is sent, and the error doesn't quote the token.
- Whether users may create personal access tokens is a Satori data portal setting that a Satori admin controls. This server's `admin_update_data_portal_settings` tool can change it (`enablePersonalAccessToken`).
- To create a token, see Satori's documentation.

### OAuth sign-in

Sign-in with `user_login` works only when `SATORI_BASE_URL` is `https://app.satoricyber.com` (the server compares the scheme, host and port). With any other address, `user_login` refuses and points you to `SATORI_USER_TOKEN`.

How it goes:

1. The agent calls `user_login` with no arguments. This sends no request. It returns a sign-in URL, `https://app.satoricyber.com/oauth/authorize?...`, with a PKCE challenge (S256) and a random `state`.
2. You open the URL in a browser and sign in to Satori. Copy the full value the page shows afterwards.
3. You paste the value into the conversation. The agent calls `user_login` with `code` set to it.
4. The server exchanges the code for a token. It answers with the mode, the token's expiry and, when it can work them out, the email and user ID you are signed in as.

The sign-in attempt:

- lasts 10 minutes and can be completed once;
- is used up before any network request, so any failure means starting again with no arguments;
- is replaced if a new one is started.

The pasted value must contain both `code=` and `state=`. The server accepts it base64-encoded, as the page shows it, or as a plain query string. A bare code is refused. The state is compared, in constant time, with the one from step 1. This paste format was last confirmed live at 0.12.0, on 2026-12-10.

The token exchange:

- is a `POST` to `https://app.satoricyber.com/api/oauth/token` with the parameters in the query string and an empty body;
- is sent with Node's `https` module;
- uses the Satori CLI's public OAuth client ID, `satori-cli-83740771-1`, and the User-Agent `satori-mcp-server/<version>`;
- doesn't follow redirects, reads at most 65,536 characters of response, and gives up after 60 seconds or when the tool call is cancelled;
- on failure, shows the HTTP status and only the `error` and `error_description` fields of the response;
- refuses an access token with characters a bearer token can't contain, instead of keeping it.

The User-Agent is new in 0.12.0. Satori accepted it in a live sign-in on 2026-12-10.

The token's lifetime:

- The server uses Satori's `expires_in` when it is more than 0 seconds and at most 10 years. Otherwise it treats the token as never expiring.
- Refresh tokens aren't used. When the token expires, calls fail with `User token expired at <time>. Call user_login again to re-authenticate.`
- How long a sign-in lasts in practice depends on Satori.

### Service account and user sign-in

You can configure a service account and also sign in as a user (setup 4 in [Example setups](#example-setups)):

- The server starts as the service account.
- After `user_login`, every call uses your token, admin tools included.
- The service-account credentials are then kept for one thing only: reading a dataset's data policy ID when your token can't. `user_request_access` and `admin_list_dataset_access_requests` need that ID. In user-token mode, any failed read of the dataset is tried again with the service account.
- Only a restart returns the server to the service account.

Starting with `SATORI_USER_TOKEN` and both service-account variables gives the same fallback from the start.

Without a fallback, a 401 or 403 on that read adds a hint to configure `SATORI_SERVICE_ACCOUNT_ID` and `SATORI_SERVICE_ACCOUNT_KEY` alongside your sign-in.

### How the server finds who you are

Tools that act as you need your Satori user ID. The server works it out from your token and keeps it until the next sign-in. It tries these in order and uses the first that works:

1. A `userId`, `user_id` or `uid` claim in the token that is shaped like a UUID.
2. A UUID found in `sub` or in any other claim. Each candidate is confirmed with `GET /api/users/{id}/database-credentials`, which the server relies on Satori to answer only for your own user.
3. An email-like claim (`email`, `preferred_username`, `username`, or `sub` when it contains `@`), matched against the account's users.
4. The current-user endpoints: `/api/users/me/profile`, then `/api/users/me`, then `/api/users/current`.
5. `sub` matched against the id, email or aliases of the account's first 500 users.

Claims are read without checking the token's signature. They are only a hint: Satori checks the token on every call. If every step fails, the error lists the shapes of the token's claims, never their values, and asks you to sign in again.

`user_login` shows only your email and user ID. The rest of your profile isn't returned.

### Tools that need your own sign-in

These tools act on the signed-in user. They work only in user-token mode, with `SATORI_USER_TOKEN` or after `user_login`:

| Tool | What it does as you |
|---|---|
| `user_execute_query` | Fetches your database credentials and runs SQL |
| `user_my_credentials` | Shows your temporary credentials' username and expiry |
| `user_regenerate_credentials` | Rotates your temporary credentials |
| `user_update_profile` | Changes your first and last name |
| `user_my_access_requests` | Lists your access requests |
| `user_get_request_status` | Shows one of your requests |
| `user_cancel_request` | Withdraws one of your pending requests |
| `user_request_access` | Files an access request for you |

In service-account or unauthenticated mode they refuse and ask you to call `user_login`. So a service account can't run SQL, and can't file, view or cancel access requests.

## Sessions

- Everything about a sign-in is kept in memory only: the token and its expiry, the PKCE state of a sign-in in progress, your user ID and email, and the access requests filed in this process.
- Nothing is written to disk except service-account key files (see [Service account keys](#service-account-keys)).
- There is no logout tool. A sign-in ends when the server process stops.
- After a restart, sign in again with `user_login`. A token or service account from the environment is used again without any step.
- The server holds one sign-in at a time for the whole process. If your client starts several server processes, each has its own.
- A new sign-in replaces the current one, whether that is a token from the environment, the service account or an earlier sign-in. Work still in flight for the old sign-in can't put its results into the new one.

## Personas and admin writes

`SATORI_PERSONA` decides which groups of tools are registered:

| Tools | `user` | `admin` | `both` |
|---|---|---|---|
| Sign-in tools (`user_login`, `user_auth_status`) | Yes | Yes | Yes |
| End-user tools (the other `user_*` tools, `user_execute_query` included) | Yes | No | Yes |
| Admin tools (`admin_*`) | No | Yes | Yes |

[Tool counts](tools.md#tool-counts) in tools.md gives the number of tools for each combination of the two settings.

Admin tools whose names start with `admin_list_`, `admin_get_`, `admin_search_`, `admin_query_` or `admin_export_` only read. All 59 of them are always registered with the `admin` and `both` personas. The other 70 admin tools change Satori. They are registered only with `SATORI_ENABLE_ADMIN_WRITES=true`; without it, the agent can't see them.

`SATORI_ENABLE_ADMIN_WRITES` doesn't affect end-user tools. The tools that act on your own access (requesting access, cancelling a request, rotating your credentials) and `user_execute_query` are registered whenever the persona includes end-user tools. What `user_execute_query` may run is set by `SATORI_SQL_READ_ONLY`.

For data consumers, use `SATORI_PERSONA=user`. Admin tools act with your token, so Satori refuses the ones your Satori role doesn't allow. With `user`, the agent sees only the tools meant for you.

See [tools.md](tools.md) for every tool.

## Service account keys

Satori shows a new service account key once and doesn't keep it. This server never returns a key in a tool result. So `admin_create_service_account` and `admin_reset_service_account_key` write the key to a file in `SATORI_SECRET_OUTPUT_DIR` and return the file's path as `keyFile`.

The directory must be:

- an absolute path (`~` isn't expanded);
- an existing directory, owned by the user running the server;
- not writable by its group or by other users;
- writable and searchable by the user the server runs as;
- not inside a git working tree (the server looks for a `.git` entry in the directory and every directory above it);
- on macOS, free of ACL entries that give other users access. The server checks this with `/bin/ls`.

For example, make a new directory outside any git repository with `mkdir -m 700 /absolute/path/to/satori-keys`. On macOS, it must also not inherit ACL entries from the directory above it.

How the key file is written:

- Each key goes into a new file named `satori-service-account-<id>-<UTC time>.key`. If that name is taken, a number is added.
- The file is created exclusively with mode `0600`. An existing file is never overwritten, and a symlink at that name is never followed.
- On macOS, if the new file inherits ACL entries that give other users access, it is deleted and nothing is written.
- Move the key to your secret store and delete the file. This repository's `.gitignore` ignores `satori-service-account-*.key`.
- If Satori created or reset the key but the file can't be written, the error says so. Satori doesn't keep the key, so it is lost: fix the directory, then reset the key again.

When the directory is checked:

- At each call of the two tools. If the directory isn't usable, the tool refuses before calling Satori, so nothing changes.
- At startup, when the two tools are registered and the variable is set but the directory isn't usable, the server prints a warning and keeps running.
- On Windows the directory is always refused, because the server can't check its owner there. Windows is untested.

## TLS for database connections

`user_execute_query` connects to your data stores through the Satori proxy. Certificate verification is on by default for all three database drivers (`pg`, `mysql2` and `mssql`).

- **A private CA:** set `SATORI_TLS_CA` to a PEM file of CA certificates. The server reads it on every database connection and passes it to the driver. Node then trusts the certificates in that file instead of its built-in list, so the file must hold every CA your connections need.
- **Turning verification off:** set `SATORI_TLS_INSECURE` to `1`, `true` or `yes`. Any other value leaves verification on, without an error. The server prints a warning once. Use this only to diagnose a problem.

These two settings apply only to database connections. Calls to the Satori API and the OAuth token exchange use Node's default certificate checks.

See [sql.md](sql.md#tls) for how each driver applies these settings.

## Startup messages and errors

The server prints these messages to standard error. Where you can see them depends on your client.

**No credentials.** Printed when neither `SATORI_USER_TOKEN` nor both service-account variables are set. The server keeps running:

```text
[satori-mcp] No credentials configured at startup; running unauthenticated.
Call the user_login tool to sign in with OAuth, or set SATORI_USER_TOKEN
(a Personal Access Token) or SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY
in the server's environment and restart the server.
```

**Running.** Printed once the server is ready:

```text
Satori MCP server v<version> running (persona: <persona>, auth: <mode>, base: <SATORI_BASE_URL>, tools: <N>, SQL: read-only|read-write)
```

`auth` is `user-token`, `service-account` or `unauthenticated (call user_login)`. It is `service-account` only when both service-account variables are set.

**Admin writes off.** Printed with the `admin` and `both` personas when `SATORI_ENABLE_ADMIN_WRITES` isn't on:

```text
[satori-mcp] 70 admin tools that change Satori are off. Set SATORI_ENABLE_ADMIN_WRITES=true to enable them.
```

**Key directory unusable.** Printed when `SATORI_SECRET_OUTPUT_DIR` is set, the key tools are registered, and the directory fails a check. The message says which check failed and what the directory must be. The server keeps running.

**Invalid settings.** Each of these stops the server with a one-line message:

| Message | Cause |
|---|---|
| `Missing required environment variable: SATORI_ACCOUNT_ID` (or `SATORI_BASE_URL`) | The variable is unset or empty |
| `Invalid SATORI_ACCOUNT_ID: ...` | Not one path segment (see [Environment variables](#environment-variables)) |
| `Invalid SATORI_BASE_URL: ...` | Not a URL, not `https://`, or it has a user name, password, query string or fragment |
| `Invalid SATORI_PERSONA "<value>" — must be one of: admin, user, both.` | Any other value, an empty one included |
| `Invalid tool policy setting: ...` | A value of `SATORI_ENABLE_ADMIN_WRITES`, `SATORI_SQL_READ_ONLY` or `SATORI_MAX_OUTPUT_CHARS` that isn't accepted. The message names the variable. |

These checks run before the no-credentials message, so a server that stops prints only the error.

Other settings aren't checked at startup. `SATORI_TLS_CA` and `SATORI_TLS_INSECURE` are read on each database connection. A bad token or service-account key shows up on the first call that uses it.

## Keeping secrets out of client configuration

The `env` values in your client's configuration usually sit in plain text in a file on disk. That includes a personal access token or a service-account key. Protect that file: make it readable only by you, and keep it out of anything you commit or share.

Or keep secrets out of the file altogether. Point the client at a small wrapper script that reads the secret from your secret manager and then starts the server:

```sh
#!/bin/sh
# Start the Satori MCP server with a token from a secret manager.
set -eu
SATORI_USER_TOKEN="$(your-secret-manager read satori-user-token)"
export SATORI_USER_TOKEN
exec node /absolute/path/to/satori-mcp-server/dist/index.js
```

- Replace `your-secret-manager read satori-user-token` with your secret manager's command that prints the secret.
- Make the script executable (`chmod 700`), and use its absolute path as the client's command, with no arguments.
- For a service account, read and export `SATORI_SERVICE_ACCOUNT_KEY` (and the ID, if you like) the same way.
- Keep the settings that aren't secret, such as `SATORI_BASE_URL` and `SATORI_ACCOUNT_ID`, in the client's `env` block. The script passes them on.
- The script must not write anything else to standard output: the client reads the MCP messages from it.
