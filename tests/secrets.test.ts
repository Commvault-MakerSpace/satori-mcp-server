/**
 * Tests for secrets in tool results and for the tools that were removed:
 * alert tools are gone, regenerated passwords stay out of results, and new
 * service-account keys go to a private file, never into the result. Nothing
 * connects anywhere: the Satori client is a stub.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  access,
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import type { SatoriClient } from "../src/satori-client.js";
import {
  TOOL_POLICIES,
  DEFAULT_POLICY_OPTIONS,
  createPolicyRegistrar,
  type ToolRegistrar,
} from "../src/tool-policy.js";
import { registerAdminAuditTools } from "../src/tools/admin-audit.js";
import { registerAdminIdentityTools } from "../src/tools/admin-identity.js";
import { aclGrants, enclosingGitWorkTree, writeSecretFile } from "../src/secret-output.js";

type Handler = (args: unknown, extra: { signal?: AbortSignal }) => Promise<{
  content: { type: string; text: string }[];
  isError?: boolean;
}>;

/** Register one module's tools (admin writes on) against a stub client. */
function register(
  registerModule: (s: ToolRegistrar, c: SatoriClient) => void,
  client: Partial<Record<string, unknown>> = {}
): Map<string, Handler> {
  const tools = new Map<string, Handler>();
  const server = {
    registerTool: (name: string, _config: unknown, handler: Handler) => {
      tools.set(name, handler);
      return {} as never;
    },
  } as unknown as Parameters<typeof createPolicyRegistrar>[0];
  const { registrar } = createPolicyRegistrar(server, { ...DEFAULT_POLICY_OPTIONS, allowAdminWrites: true });
  registerModule(registrar, client as unknown as SatoriClient);
  return tools;
}

describe("alert tools", () => {
  const ALERT_TOOLS = ["admin_list_alerts", "admin_get_alert", "admin_dismiss_alert", "admin_resolve_alert"];

  test("are not registered and have no policy entry", () => {
    const tools = register(registerAdminAuditTools);
    assert.ok(tools.has("admin_query_audit_log"));
    for (const name of ALERT_TOOLS) {
      assert.equal(tools.has(name), false, `${name} is registered`);
      assert.equal(name in TOOL_POLICIES, false, `${name} has a policy entry`);
    }
  });
});

/** A stub client that records calls and returns a fresh placeholder key. */
function keyClient() {
  const calls: string[] = [];
  const key = `placeholder-key-${randomUUID()}`;
  const accountId = `sa-${randomUUID()}`;
  const client = {
    createServiceAccount: async (description: string) => {
      calls.push("create");
      return { id: accountId, accountId: "acct-1", description, bot: true, apiKey: key };
    },
    resetServiceAccountKey: async (id: string) => {
      calls.push("reset");
      return { id, description: "existing", apiKey: key };
    },
  };
  return { client, calls, key, accountId };
}

/** Collect console output while fn runs. */
async function captureConsole<T>(fn: () => Promise<T>): Promise<{ result: T; output: string }> {
  const methods = ["log", "info", "warn", "error", "debug"] as const;
  const saved = methods.map((m) => console[m]);
  let output = "";
  for (const m of methods) console[m] = (...args: unknown[]) => void (output += args.map(String).join(" ") + "\n");
  try {
    return { result: await fn(), output };
  } finally {
    methods.forEach((m, i) => (console[m] = saved[i]));
  }
}

const POSIX = process.platform !== "win32";
const DARWIN = process.platform === "darwin";
const MY_UID = process.getuid?.() ?? -1;

/** Add a macOS ACL entry, e.g. "everyone allow read,file_inherit". */
async function addAclEntry(target: string, entry: string): Promise<void> {
  await promisify(execFile)("/bin/chmod", ["+a", entry, target]);
}

describe("service account keys", { skip: !POSIX && "needs POSIX ownership and modes" }, () => {
  let base: string;
  before(async () => {
    base = await mkdtemp(path.join(tmpdir(), "satori-secrets-test-"));
    const repo = await enclosingGitWorkTree(await realpath(base));
    assert.equal(repo, undefined, `the temp directory is inside the git working tree ${repo}; set TMPDIR elsewhere`);
  });
  after(async () => {
    await chmod(base, 0o700).catch(() => undefined);
    await rm(base, { recursive: true, force: true });
  });

  async function privateDir(): Promise<string> {
    const dir = await mkdtemp(path.join(base, "keys-"));
    await chmod(dir, 0o700);
    return dir;
  }

  test("create writes the key to a new 0600 file and returns the record without it", async () => {
    const dir = await privateDir();
    const { client, calls, key, accountId } = keyClient();
    const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);
    const { result: res, output } = await captureConsole(() =>
      tools.get("admin_create_service_account")!({ description: "reporting agent" }, {})
    );

    assert.equal(res.isError, undefined, res.content[0].text);
    assert.deepEqual(calls, ["create"]);
    const all = res.content.map((c) => c.text).join("\n");
    assert.doesNotMatch(all, new RegExp(key));
    assert.doesNotMatch(output, new RegExp(key));

    const body = JSON.parse(res.content[0].text);
    assert.equal(body.id, accountId);
    assert.equal(body.description, "reporting agent");
    assert.equal("apiKey" in body, false);
    assert.equal(path.dirname(body.keyFile), await realpath(dir));
    assert.match(
      path.basename(body.keyFile),
      new RegExp(`^satori-service-account-${accountId}-\\d{8}T\\d{9}Z\\.key$`)
    );
    assert.equal((await stat(body.keyFile)).mode & 0o777, 0o600);
    assert.equal(await readFile(body.keyFile, "utf8"), key);
  });

  test("reset writes the key under a safe file name inside the directory", async () => {
    const dir = await privateDir();
    const { client, calls, key } = keyClient();
    const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);
    const res = await tools.get("admin_reset_service_account_key")!({ id: "../../etc/x y" }, {});

    assert.equal(res.isError, undefined, res.content[0].text);
    assert.deepEqual(calls, ["reset"]);
    assert.doesNotMatch(res.content.map((c) => c.text).join("\n"), new RegExp(key));
    const { keyFile } = JSON.parse(res.content[0].text);
    assert.equal(path.dirname(keyFile), await realpath(dir));
    assert.match(path.basename(keyFile), /^satori-service-account-______etc_x_y-\d{8}T\d{9}Z\.key$/);
    assert.equal((await stat(keyFile)).mode & 0o777, 0o600);
    assert.equal(await readFile(keyFile, "utf8"), key);
  });

  test("two resets in a row write two files and never overwrite", async () => {
    const dir = await privateDir();
    const { client } = keyClient();
    const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);
    const reset = tools.get("admin_reset_service_account_key")!;
    const a = JSON.parse((await reset({ id: "sa-1" }, {})).content[0].text).keyFile;
    const b = JSON.parse((await reset({ id: "sa-1" }, {})).content[0].text).keyFile;
    assert.notEqual(a, b);
    assert.equal((await readdir(dir)).length, 2);
  });

  interface Refusal {
    label: string;
    makeDir: () => Promise<string | undefined>;
    reason: RegExp;
    /** Replaces something for the duration of the tool calls and returns the undo. */
    stub?: () => () => void;
    skip?: string | false;
  }

  /** Replace process.getuid while the tool calls run. */
  function stubGetuid(replacement: (() => number) | undefined): () => () => void {
    return () => {
      const saved = process.getuid;
      (process as { getuid?: () => number }).getuid = replacement;
      return () => void (process.getuid = saved);
    };
  }

  const refusals: Refusal[] = [
    { label: "unset", makeDir: async () => undefined, reason: /SATORI_SECRET_OUTPUT_DIR is not set/ },
    { label: "empty", makeDir: async () => "  ", reason: /SATORI_SECRET_OUTPUT_DIR is not set/ },
    { label: "relative", makeDir: async () => "keys", reason: /must be an absolute path/ },
    {
      label: "missing",
      makeDir: async () => path.join(base, `missing-${randomUUID()}`),
      reason: /does not exist/,
    },
    {
      label: "a file",
      makeDir: async () => {
        const file = path.join(base, `file-${randomUUID()}`);
        await writeFile(file, "");
        return file;
      },
      reason: /is not a directory/,
    },
    {
      label: "world-writable",
      makeDir: async () => {
        const dir = await privateDir();
        await chmod(dir, 0o777);
        return dir;
      },
      reason: /can be written by its group or by other users \(mode 777\)/,
    },
    {
      label: "group-writable",
      makeDir: async () => {
        const dir = await privateDir();
        await chmod(dir, 0o770);
        return dir;
      },
      reason: /can be written by its group or by other users \(mode 770\)/,
    },
    {
      // Without this check Satori would make the key and the write would then fail.
      label: "read-only (mode 500)",
      makeDir: async () => {
        const dir = await privateDir();
        await chmod(dir, 0o500);
        return dir;
      },
      reason: /is not writable by the user running this server/,
      skip: process.getuid?.() === 0 && "root ignores directory modes",
    },
    {
      label: "owned by another user",
      makeDir: privateDir,
      reason: /is owned by another user/,
      stub: stubGetuid(() => MY_UID + 1),
    },
    {
      label: "on a platform without user IDs",
      makeDir: privateDir,
      reason: /can't be checked on this platform/,
      stub: stubGetuid(undefined),
    },
    {
      label: "a git working tree",
      makeDir: async () => {
        const dir = await privateDir();
        await mkdir(path.join(dir, ".git"));
        return dir;
      },
      reason: /is inside the git working tree .*keys-.*, where a key file could be committed by mistake/,
    },
    {
      label: "inside a git working tree (a linked worktree with a .git file)",
      makeDir: async () => {
        const repo = await privateDir();
        await writeFile(path.join(repo, ".git"), "gitdir: /nonexistent/.git/worktrees/x\n");
        const dir = path.join(repo, "secrets", "keys");
        await mkdir(dir, { recursive: true, mode: 0o700 });
        return dir;
      },
      reason: /is inside the git working tree .*keys-[^/]*, where a key file could be committed/,
    },
    {
      // macOS checks ACL entries before the mode bits: drwx------ still lets everyone in.
      label: "mode 700 with an ACL entry that lets everyone in",
      makeDir: async () => {
        const dir = await privateDir();
        await addAclEntry(dir, "everyone allow read,write,add_file,delete_child,file_inherit,directory_inherit");
        return dir;
      },
      reason: /has ACL entries that give other users access \("0: group:everyone allow /,
      skip: !DARWIN && "macOS ACLs",
    },
    {
      label: "mode 700 but inheriting an ACL entry from its parent",
      makeDir: async () => {
        const parent = await privateDir();
        await addAclEntry(parent, "everyone allow read,file_inherit,directory_inherit");
        const dir = path.join(parent, "keys");
        await mkdir(dir, { mode: 0o700 });
        return dir;
      },
      reason: /has ACL entries that give other users access \("0: group:everyone inherited allow /,
      skip: !DARWIN && "macOS ACLs",
    },
  ];

  for (const { label, makeDir, reason, stub, skip } of refusals) {
    test(`refuses without calling Satori when the directory is ${label}`, { skip }, async () => {
      const dir = await makeDir();
      const { client, calls } = keyClient();
      const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);
      const undo = stub?.();
      try {
        for (const [name, args] of [
          ["admin_create_service_account", { description: "d" }],
          ["admin_reset_service_account_key", { id: "sa-1" }],
        ] as const) {
          const res = await tools.get(name)!(args, {});
          assert.equal(res.isError, true, name);
          const msg = res.content[0].text;
          assert.match(msg, new RegExp(`${name} did not run and nothing changed in Satori`));
          assert.match(msg, reason);
          assert.match(msg, /set SATORI_SECRET_OUTPUT_DIR/);
          assert.match(msg, /Satori console/);
        }
      } finally {
        undo?.();
      }
      assert.deepEqual(calls, []);
    });
  }

  test("an ACL entry that only denies access is accepted", { skip: !DARWIN && "macOS ACLs" }, async () => {
    const dir = await privateDir();
    await addAclEntry(dir, "everyone deny chown");
    const { client, calls, key } = keyClient();
    const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);
    const res = await tools.get("admin_reset_service_account_key")!({ id: "sa-1" }, {});

    assert.equal(res.isError, undefined, res.content[0].text);
    assert.deepEqual(calls, ["reset"]);
    const { keyFile } = JSON.parse(res.content[0].text);
    assert.equal((await stat(keyFile)).mode & 0o777, 0o600);
    assert.deepEqual(await aclGrants(keyFile), []);
    assert.equal(await readFile(keyFile, "utf8"), key);
  });

  describe("writeSecretFile", () => {
    const baseName = "satori-service-account-sa_1-20261208T000000000Z";

    test("never overwrites an existing file at the name it wants", async () => {
      const dir = await privateDir();
      const taken = path.join(dir, `${baseName}.key`);
      await writeFile(taken, "sentinel: an older key");
      const secret = `placeholder-key-${randomUUID()}`;

      const file = await writeSecretFile(dir, baseName, secret);
      assert.equal(file, path.join(dir, `${baseName}-2.key`));
      assert.equal(await readFile(taken, "utf8"), "sentinel: an older key");
      assert.equal(await readFile(file, "utf8"), secret);
      assert.equal((await stat(file)).mode & 0o777, 0o600);
    });

    for (const dangling of [false, true]) {
      test(`never follows a ${dangling ? "dangling " : ""}symlink planted at the name it wants`, async () => {
        const dir = await privateDir();
        const elsewhere = await privateDir();
        const target = path.join(elsewhere, "target.txt");
        if (!dangling) await writeFile(target, "sentinel: not a key file");
        const planted = path.join(dir, `${baseName}.key`);
        await symlink(target, planted);
        const secret = `placeholder-key-${randomUUID()}`;

        const file = await writeSecretFile(dir, baseName, secret);
        assert.equal(file, path.join(dir, `${baseName}-2.key`));
        assert.ok((await lstat(planted)).isSymbolicLink());
        if (dangling) {
          await assert.rejects(access(target), { code: "ENOENT" });
        } else {
          assert.equal(await readFile(target, "utf8"), "sentinel: not a key file");
        }
        assert.equal(await readFile(file, "utf8"), secret);
        assert.equal((await stat(file)).mode & 0o777, 0o600);
      });
    }

    test("gives up when five names are taken, without the secret in the error", async () => {
      const dir = await privateDir();
      const names = [`${baseName}.key`, ...[2, 3, 4, 5].map((n) => `${baseName}-${n}.key`)];
      for (const name of names) await writeFile(path.join(dir, name), "sentinel");
      const secret = `placeholder-key-${randomUUID()}`;

      await assert.rejects(writeSecretFile(dir, baseName, secret), (err: Error) => {
        assert.match(err.message, new RegExp(`files named ${baseName}\\.key already exist`));
        assert.doesNotMatch(err.message, new RegExp(secret));
        return true;
      });
      assert.deepEqual((await readdir(dir)).sort(), names.sort());
      for (const name of names) assert.equal(await readFile(path.join(dir, name), "utf8"), "sentinel");
    });

    test("deletes a new file that inherits an ACL entry and writes nothing", { skip: !DARWIN && "macOS ACLs" }, async () => {
      // The directory gains the entry after resolveSecretOutputDir checked it.
      const dir = await privateDir();
      await addAclEntry(dir, "everyone allow read,file_inherit");
      const secret = `placeholder-key-${randomUUID()}`;

      await assert.rejects(writeSecretFile(dir, baseName, secret), (err: Error) => {
        assert.match(err.message, /inherited ACL entries that give other users access/);
        assert.doesNotMatch(err.message, new RegExp(secret));
        return true;
      });
      assert.deepEqual(await readdir(dir), []);
    });
  });

  test("a failed write after Satori answered reports the lost key without the key", { skip: process.getuid?.() === 0 && "root ignores directory modes" }, async () => {
    const dir = await privateDir();
    const { client, key } = keyClient();
    const reset = client.resetServiceAccountKey;
    // The directory turns read-only between the check and the write.
    client.resetServiceAccountKey = async (id: string) => {
      await chmod(dir, 0o500);
      return reset(id);
    };
    const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);
    const res = await tools.get("admin_reset_service_account_key")!({ id: "sa-1" }, {});
    await chmod(dir, 0o700);

    assert.equal(res.isError, true);
    const msg = res.content[0].text;
    assert.doesNotMatch(msg, new RegExp(key));
    assert.match(msg, /could not be written/);
    assert.match(msg, /reset the key again/);
    assert.deepEqual(await readdir(dir), []);
  });

  test("an answer without a usable key is reported and no file is written", async () => {
    // Without the check, "" would be saved as an empty key file and other
    // values would fail as a write error that calls the key lost.
    for (const apiKey of [undefined, "", 12345, { value: "x" }]) {
      const label = JSON.stringify(apiKey) ?? "undefined";
      const dir = await privateDir();
      const accountId = `sa-${randomUUID()}`;
      const withKey = apiKey === undefined ? {} : { apiKey };
      const calls: string[] = [];
      const client = {
        createServiceAccount: async (description: string) => {
          calls.push("create");
          return { id: accountId, description, ...withKey };
        },
        // No id in the answer: the message names the ID the tool was given.
        resetServiceAccountKey: async () => {
          calls.push("reset");
          return { description: "existing", ...withKey };
        },
      };
      const tools = register((s, c) => registerAdminIdentityTools(s, c, { secretOutputDir: dir }), client);

      const created = await tools.get("admin_create_service_account")!({ description: "d" }, {});
      assert.equal(created.isError, true, label);
      assert.equal(
        created.content[0].text,
        `Error: Satori created the service account (${accountId}) but returned no key. ` +
          "Reset its key with admin_reset_service_account_key or in the Satori console."
      );
      const reset = await tools.get("admin_reset_service_account_key")!({ id: "sa-1" }, {});
      assert.equal(reset.isError, true, label);
      assert.equal(
        reset.content[0].text,
        "Error: Satori reset the service account key (sa-1) but returned no key. " +
          "Reset its key with admin_reset_service_account_key or in the Satori console."
      );
      assert.deepEqual(calls, ["create", "reset"], label);
      assert.deepEqual(await readdir(dir), [], label);
    }
  });
});

describe("admin_regenerate_user_credentials", () => {
  test("returns the username and expiry, never the password", async () => {
    const password = `placeholder-${randomUUID()}`;
    const client = {
      regenerateCredentials: async (id: string) => ({
        username: `temp_${id}`,
        password,
        expiredAt: "2026-12-09T00:00:00Z",
      }),
    };
    const tools = register(registerAdminIdentityTools, client);
    const res = await tools.get("admin_regenerate_user_credentials")!({ id: "u1" }, {});

    assert.equal(res.isError, undefined);
    const all = res.content.map((c) => c.text).join("\n");
    assert.doesNotMatch(all, new RegExp(password));
    const body = JSON.parse(res.content[0].text);
    assert.deepEqual(Object.keys(body).sort(), ["expiredAt", "note", "username"]);
    assert.equal(body.username, "temp_u1");
    assert.equal(body.expiredAt, "2026-12-09T00:00:00Z");
    assert.match(body.note, /Satori data portal/);
  });
});

describe("admin_send_activation_mail", () => {
  test("confirms the email was sent and never returns the activation link", async () => {
    const link = `https://app.satoricyber.com/activate?token=${randomUUID()}`;
    let sentTo: string | undefined;
    const client = {
      sendActivationMail: async (id: string) => {
        sentTo = id;
        return { uri: link };
      },
    };
    const tools = register(registerAdminIdentityTools, client);
    const res = await tools.get("admin_send_activation_mail")!({ id: "u1" }, {});

    assert.equal(res.isError, undefined);
    assert.equal(sentTo, "u1");
    assert.doesNotMatch(res.content.map((c) => c.text).join("\n"), /activate\?token=/);
    const body = JSON.parse(res.content[0].text);
    assert.deepEqual(Object.keys(body).sort(), ["note", "sent", "userId"]);
    assert.equal(body.sent, true);
  });
});
