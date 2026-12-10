/**
 * Tests for the client's auth state (src/satori-client.ts): a sign-in that
 * lands while other work is in flight is never overwritten by that work, the
 * dual auth mode keeps its service-account fallback, the service-account
 * token response is never echoed, the status reports expiry, and request
 * tools refuse to act as a service account. The Satori API and the OAuth
 * token endpoint are stubbed, and every token and id is generated here.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

import { SatoriClient, type OAuthTokenTransport } from "../src/satori-client.js";
import type { ToolRegistrar } from "../src/tool-policy.js";
import { registerAuthTools } from "../src/tools/auth.js";
import { registerUserCatalogTools } from "../src/tools/user-catalog.js";

const BASE = "https://app.satoricyber.com";
const ACCOUNT = "acct-123";
const token = () => randomUUID().replace(/-/g, "");

type Result = { content: { type: string; text: string }[]; isError?: boolean };
type Handler = (args: Record<string, unknown>) => Promise<Result>;

const realFetch = globalThis.fetch;
const realNow = Date.now;
afterEach(() => {
  globalThis.fetch = realFetch;
  Date.now = realNow;
});

interface Call {
  method: string;
  path: string;
  bearer: string | undefined;
}

/** Stub fetch with a handler; records each call with the bearer it carried. */
function stubFetch(handle: (call: Call) => Promise<Response> | Response): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input : input.url);
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      bearer: headers.Authorization?.replace(/^Bearer /, ""),
    };
    calls.push(call);
    return handle(call);
  }) as typeof fetch;
  return calls;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

/** An OAuth transport that hands out the given access tokens in order. */
function oauthTokens(...tokens: string[]): OAuthTokenTransport {
  let i = 0;
  return async () => ({ status: 200, body: JSON.stringify({ access_token: tokens[i++], expires_in: 3600 }) });
}

async function signIn(client: SatoriClient): Promise<void> {
  const state = new URL(client.startOAuthFlow()).searchParams.get("state")!;
  await client.completeOAuthFlow(Buffer.from(`code=${randomUUID()}&state=${state}`).toString("base64"));
}

describe("a sign-in that lands while other work is in flight", () => {
  test("a late service-account token doesn't replace the user's token", async () => {
    const saToken = token();
    const userToken = token();
    const tokenResponse = deferred<Response>();
    const calls = stubFetch((c) => (c.path === "/api/authentication/token" ? tokenResponse.promise : json({ records: [] })));
    const client = new SatoriClient(
      { baseUrl: BASE, accountId: ACCOUNT, serviceAccountId: randomUUID(), serviceAccountKey: randomUUID() },
      { oauthTransport: oauthTokens(userToken) }
    );

    const adminCall = client.listUsers({});
    await signIn(client);
    tokenResponse.resolve(json({ token: saToken, expiresIn: 3600 }));
    await adminCall;

    await client.listUsers({});
    assert.equal(calls.at(-1)!.bearer, userToken);
    assert.equal(client.getAuthStatus().mode, "user-token");
  });

  test("an identity worked out for the previous user isn't cached for the next one", async () => {
    const [tokenA, tokenB] = [token(), token()];
    const [idA, idB] = [randomUUID(), randomUUID()];
    const profileA = deferred<void>();
    stubFetch(async (c) => {
      if (c.path !== "/api/users/me/profile") return json({ message: "not found" }, 404);
      if (c.bearer === tokenA) {
        await profileA.promise;
        return json({ id: idA, email: "a@example.com" });
      }
      return json({ id: idB, email: "b@example.com" });
    });
    const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT }, { oauthTransport: oauthTokens(tokenA, tokenB) });

    await signIn(client);
    const pending = client.getCurrentUserId();
    await new Promise((r) => setImmediate(r));
    await signIn(client);
    profileA.resolve();

    assert.equal(await pending, idB);
    assert.equal(await client.getCurrentUserId(), idB);
    assert.equal(await client.getCurrentUserEmail(), "b@example.com");
  });
});

describe("dual auth mode", () => {
  test("SATORI_USER_TOKEN with a service account uses the account for the data policy lookup", async () => {
    const pat = token();
    const saToken = token();
    const policyId = randomUUID();
    const calls = stubFetch((c) => {
      if (c.path === "/api/authentication/token") return json({ token: saToken, expiresIn: 3600 });
      if (c.path === "/api/v1/dataset/ds-1") {
        return c.bearer === saToken ? json({ id: "ds-1", dataPolicyId: policyId }) : json({ message: "Forbidden" }, 403);
      }
      return json({ message: "not found" }, 404);
    });
    const client = new SatoriClient({
      baseUrl: BASE,
      accountId: ACCOUNT,
      userToken: pat,
      serviceAccountId: randomUUID(),
      serviceAccountKey: randomUUID(),
    });

    assert.equal(await client.getDatasetDataPolicyId("ds-1"), policyId);
    assert.deepEqual(
      calls.map((c) => [c.path, c.bearer === pat ? "pat" : c.bearer === saToken ? "sa" : "none"]),
      [
        ["/api/v1/dataset/ds-1", "pat"],
        ["/api/authentication/token", "none"],
        ["/api/v1/dataset/ds-1", "sa"],
      ]
    );
  });
});

describe("service-account token response", () => {
  const client = () =>
    new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, serviceAccountId: randomUUID(), serviceAccountKey: randomUUID() });

  test("a body that isn't JSON is never quoted in the error", async () => {
    const secret = token();
    stubFetch(() => new Response(`token=${secret}`, { status: 200, headers: { "content-type": "text/plain" } }));
    await assert.rejects(client().listUsers({}), (err: Error) => {
      assert.match(err.message, /the response was not JSON/);
      assert.ok(!err.message.includes(secret.slice(0, 4)), err.message);
      assert.ok(!err.message.includes("token="), err.message);
      return true;
    });
  });

  test("a token that can't go in a header is refused", async () => {
    stubFetch(() => json({ token: "has spaces\r\nand breaks", expiresIn: 3600 }));
    await assert.rejects(client().listUsers({}), /returned no usable token/);
  });
});

describe("user_auth_status", () => {
  test("an expired sign-in is reported as expired, not active", async () => {
    const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT }, {
      oauthTransport: async () => ({ status: 200, body: JSON.stringify({ access_token: token(), expires_in: 60 }) }),
    });
    stubFetch(() => json({ message: "not found" }, 404));
    await signIn(client);
    const tools = new Map<string, Handler>();
    registerAuthTools({ tool: (n: string, _d: string, _s: unknown, h: Handler) => tools.set(n, h) } as unknown as ToolRegistrar, client);

    const active = await tools.get("user_auth_status")!({});
    assert.match(active.content[0].text, /Token active: yes/);

    const start = realNow();
    Date.now = () => start + 61_000;
    assert.equal(client.getAuthStatus().hasToken, false);
    const expired = await tools.get("user_auth_status")!({});
    assert.match(expired.content[0].text, /Token active: no, it has expired/);
    assert.match(expired.content[0].text, /Call user_login to sign in again/);
  });
});

describe("user_request_access", () => {
  test("with only a service account it refuses and files nothing", async () => {
    const calls = stubFetch((c) => (c.path === "/api/authentication/token" ? json({ token: token(), expiresIn: 3600 }) : json({})));
    const client = new SatoriClient({
      baseUrl: BASE,
      accountId: ACCOUNT,
      serviceAccountId: randomUUID(),
      serviceAccountKey: randomUUID(),
    });
    const tools = new Map<string, Handler>();
    registerUserCatalogTools(
      { tool: (n: string, _d: string, _s: unknown, h: Handler) => tools.set(n, h) } as unknown as ToolRegistrar,
      client
    );

    const res = await tools.get("user_request_access")!({ dataAccessRuleId: "rule-1", datasetId: "ds-1", purpose: "audit" });
    assert.equal(res.isError, true);
    assert.match(res.content[0].text, /files an access request for you, so it needs your own Satori sign-in/);
    assert.deepEqual(calls, []);
  });
});
