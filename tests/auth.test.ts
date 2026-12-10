/**
 * Tests for the sign-in tools (src/tools/auth.ts): user_login takes only the
 * OAuth code, returns a short summary (never the profile or account record),
 * and nothing tells users to copy tokens out of the browser. The OAuth token
 * endpoint and the Satori API are stubbed — nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

import { SatoriClient, type OAuthTokenResponse, type OAuthTokenTransport } from "../src/satori-client.js";
import type { ToolRegistrar } from "../src/tool-policy.js";
import { registerAuthTools } from "../src/tools/auth.js";

const OAUTH_BASE = "https://app.satoricyber.com";
const ACCOUNT = "acct-123";
const USER_ID = "00000000-0000-4000-8000-00000000a11c";
const USER_EMAIL = "analyst@example.com";

type Result = { content: { type: string; text: string }[]; isError?: boolean };
type Handler = (args: Record<string, unknown>) => Promise<Result>;

interface Registered {
  description: string;
  shape: Record<string, z.ZodTypeAny>;
  handler: Handler;
}

function register(client: SatoriClient): Map<string, Registered> {
  const tools = new Map<string, Registered>();
  const server = {
    tool: (name: string, description: string, shape: Registered["shape"], handler: Handler) => {
      tools.set(name, { description, shape, handler });
    },
  };
  registerAuthTools(server as unknown as ToolRegistrar, client);
  return tools;
}

const realFetch = globalThis.fetch;

/** Stub the Satori API: `routes` maps a path to its JSON body; anything else is 404. */
function stubApi(routes: Record<string, unknown>): string[] {
  const paths: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input : input.url);
    paths.push(url.pathname);
    if (url.pathname in routes) {
      return new Response(JSON.stringify(routes[url.pathname]), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ message: "not found" }), { status: 404 });
  }) as typeof fetch;
  return paths;
}

function oauthClient(respond: () => OAuthTokenResponse, baseUrl = OAUTH_BASE) {
  let exchanges = 0;
  const send: OAuthTokenTransport = async () => {
    exchanges++;
    return respond();
  };
  const client = new SatoriClient({ baseUrl, accountId: ACCOUNT }, { oauthTransport: send });
  return { client, tools: register(client), exchanges: () => exchanges };
}

/** Start a sign-in through the tool and build what the Satori page would show. */
async function startAndPaste(tools: Map<string, Registered>): Promise<string> {
  const started = await tools.get("user_login")!.handler({});
  assert.ok(!started.isError, started.content[0].text);
  const url = started.content[0].text.match(/https:\/\/\S+/)![0];
  const state = new URL(url).searchParams.get("state")!;
  return Buffer.from(`code=code-1&state=${state}`).toString("base64");
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("user_login", () => {
  test("its only argument is code, a string of at most 4096 characters", () => {
    const { tools } = oauthClient(() => ({ status: 500, body: "" }));
    const login = tools.get("user_login")!;
    assert.deepEqual(Object.keys(login.shape), ["code"]);
    const schema = z.object(login.shape);
    assert.ok(schema.safeParse({}).success);
    assert.ok(schema.safeParse({ code: "x".repeat(4096) }).success);
    assert.ok(!schema.safeParse({ code: "x".repeat(4097) }).success);
    assert.ok(!schema.safeParse({ code: 5 }).success);
  });

  test("its description offers OAuth only and asks for no secrets", () => {
    const { tools } = oauthClient(() => ({ status: 500, body: "" }));
    const text = tools.get("user_login")!.description + JSON.stringify(Object.keys(tools.get("user_login")!.shape));
    assert.match(text, /OAuth/);
    assert.match(text, /never takes tokens/);
    assert.match(text, /valid for 10 minutes/);
    assert.doesNotMatch(text, /DevTools|serviceAccountKey|token=/);
  });

  test("with no arguments it returns the sign-in URL and plain instructions", async () => {
    const { tools } = oauthClient(() => ({ status: 500, body: "" }));
    const res = await tools.get("user_login")!.handler({});
    assert.ok(!res.isError);
    const text = res.content[0].text;
    assert.match(text, /https:\/\/app\.satoricyber\.com\/oauth\/authorize\?\S*state=[0-9a-f]{32}/);
    assert.match(text, /Open this URL/);
    assert.match(text, /full value the Satori page shows/);
    assert.match(text, /user_login with code/);
    assert.match(text, /expires in 10 minutes/);
  });

  test("with no arguments it refuses when the base URL isn't the Satori OAuth host", async () => {
    const { tools } = oauthClient(() => ({ status: 500, body: "" }), "https://satori.test.example.com");
    const res = await tools.get("user_login")!.handler({});
    assert.equal(res.isError, true);
    assert.match(res.content[0].text, /SATORI_USER_TOKEN/);
    assert.doesNotMatch(res.content[0].text, /oauth\/authorize/);
  });

  test("with a code it signs in and reports only mode, expiry, id and email", async () => {
    const sentinel = `sentinel-${randomUUID()}`;
    const paths = stubApi({
      "/api/users/me/profile": {
        id: USER_ID,
        email: USER_EMAIL,
        name: sentinel,
        phone: sentinel,
        roles: [sentinel],
        groups: [{ id: sentinel }],
        awsExternalId: sentinel,
        ssoMetadataXml: sentinel,
      },
      [`/api/accounts/${ACCOUNT}`]: { id: ACCOUNT, awsExternalId: sentinel, subscription: sentinel },
    });
    const { tools } = oauthClient(() => ({
      status: 200,
      body: JSON.stringify({ access_token: `oauth-${randomUUID()}`, expires_in: 3600 }),
    }));

    const res = await tools.get("user_login")!.handler({ code: await startAndPaste(tools) });

    assert.ok(!res.isError, res.content[0].text);
    assert.equal(res.content.length, 1);
    const text = res.content[0].text;
    assert.match(text, /^Signed in with OAuth\./);
    assert.match(text, /Mode: +user-token/);
    assert.match(text, /Token expires: +\d{4}-\d\d-\d\dT/);
    assert.match(text, new RegExp(`User: +${USER_EMAIL} \\(user id ${USER_ID}\\)`));
    assert.ok(!text.includes(sentinel), "no other profile or account field may appear");
    assert.doesNotMatch(text, /[{}[\]]/, "nothing is dumped as JSON");
    assert.ok(!paths.some((p) => p.startsWith("/api/accounts/")), "the account record is not read");
  });

  test("a user that can't be resolved still signs in, without details", async () => {
    stubApi({});
    const { tools } = oauthClient(() => ({ status: 200, body: JSON.stringify({ access_token: "tok" }) }));
    const res = await tools.get("user_login")!.handler({ code: await startAndPaste(tools) });
    assert.ok(!res.isError, res.content[0].text);
    const text = res.content[0].text;
    // The whole line is pinned: no diagnostic from the identity lookup may
    // follow it.
    assert.match(text, /^User: +not resolved yet \(tools that act as you will try again\)$/m);
    assert.equal(text.split("\n").length, 4, text);
    assert.doesNotMatch(text, /not found|404|Could not determine|claim|JWT/i);
  });

  test("an access token that can't go in a header is refused and never shown", async () => {
    const secret = `SECRET-${randomUUID()}`;
    stubApi({});
    const { tools, client } = oauthClient(() => ({
      status: 200,
      body: JSON.stringify({ access_token: `${secret}\nx`, expires_in: 3600 }),
    }));
    const res = await tools.get("user_login")!.handler({ code: await startAndPaste(tools) });
    assert.equal(res.isError, true);
    assert.match(res.content[0].text, /^Sign-in failed\. OAuth token exchange failed \(HTTP 200\): the response had no usable access token\./);
    assert.ok(!res.content[0].text.includes(secret), res.content[0].text);
    assert.equal(client.getAuthStatus().mode, "unauthenticated");
  });

  test("a failed sign-in is an error that says to start again", async () => {
    const { tools, exchanges } = oauthClient(() => ({ status: 200, body: "{}" }));
    await startAndPaste(tools);
    const bare = await tools.get("user_login")!.handler({ code: "bare-code" });
    assert.equal(bare.isError, true);
    assert.match(bare.content[0].text, /^Sign-in failed\. Paste the full value shown on the Satori page/);
    assert.match(bare.content[0].text, /user_login with no arguments/);

    const again = await tools.get("user_login")!.handler({ code: "bare-code" });
    assert.match(again.content[0].text, /No sign-in is in progress/);
    assert.equal(exchanges(), 0);
  });
});

describe("user_auth_status", () => {
  test("when nobody is signed in it points at OAuth and the environment, not DevTools", async () => {
    const { tools } = oauthClient(() => ({ status: 500, body: "" }));
    const res = await tools.get("user_auth_status")!.handler({});
    const text = res.content[0].text;
    assert.match(text, /Auth mode: +unauthenticated/);
    assert.match(text, /user_login \(OAuth\)/);
    assert.match(text, /SATORI_USER_TOKEN/);
    assert.match(text, /SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY/);
    assert.match(text, /restart/);
    assert.doesNotMatch(text, /DevTools|F12|Authorization header/i);
  });
});

describe("source text", () => {
  test("nothing in src/ tells users to copy a token out of browser DevTools", () => {
    const root = fileURLToPath(new URL("../src", import.meta.url));
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts")) files.push(p);
      }
    };
    walk(root);
    assert.ok(files.length > 5);
    for (const file of files) {
      assert.doesNotMatch(readFileSync(file, "utf8"), /DevTools|\(F12\)/, file);
    }
  });
});
