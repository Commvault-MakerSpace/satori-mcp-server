/**
 * Unit tests for SatoriClient.
 *
 * Runs via: node --import tsx --test tests/*.test.ts
 * The global fetch is stubbed, except in the token-redirect test, which calls
 * the real fetch against two local servers. That test and the OAuth token
 * transport tests listen on 127.0.0.1 only; nothing reaches a real service.
 */

import { test, describe, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import {
  Agent,
  createServer,
  request as httpRequest,
  type ClientRequest,
  type IncomingMessage,
  type RequestOptions,
  type ServerResponse,
} from "node:http";
import { PassThrough } from "node:stream";
import type { AddressInfo } from "node:net";
import {
  SatoriClient,
  parseOAuthCode,
  createTokenTransport,
  type OAuthTokenResponse,
  type OAuthTokenTransport,
  type RequestFunction,
  api,
  pathSegment,
  normalizeBaseUrl,
  summarizeErrorBody,
  requestContext,
} from "../src/satori-client.js";

const BASE = "https://satori.test.example.com";
const ACCOUNT = "acct-123";

const realFetch = globalThis.fetch;

interface FetchCall {
  url: string;
  init?: RequestInit;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** Replace globalThis.fetch with a stub; returns the recorded call list. */
function stubFetch(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response>
): FetchCall[] {
  const calls: FetchCall[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
        ? input.toString()
        : input.url;
    calls.push({ url, init });
    return handler(url, init);
  }) as typeof fetch;
  return calls;
}

function authHeader(call: FetchCall): string | undefined {
  return (call.init?.headers as Record<string, string> | undefined)?.Authorization;
}

/** Method, path, query string, JSON body and content type of a recorded call. */
function sentRequest(call: FetchCall) {
  const url = new URL(call.url);
  const body = call.init?.body;
  return {
    method: call.init?.method,
    path: url.pathname,
    query: url.search,
    body: typeof body === "string" ? JSON.parse(body) : body,
    contentType: (call.init?.headers as Record<string, string> | undefined)?.["Content-Type"],
  };
}

/** A local HTTP server on 127.0.0.1 that records each request it gets. */
async function localServer(handle: (req: IncomingMessage, res: ServerResponse) => void) {
  const seen: { method?: string; url?: string; body: string }[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body });
      handle(req, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    seen,
    stop: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

describe("SatoriClient", () => {
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  describe("unauthenticated mode", () => {
    test("requests reject with 'Not authenticated'", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT });
      await assert.rejects(client.getAccount(), /Not authenticated/);
      assert.equal(calls.length, 0, "no network call should be made");
    });

    test("the error points at OAuth sign-in and environment settings, never at DevTools", async () => {
      stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT });
      await assert.rejects(client.getAccount(), (err: Error) => {
        assert.match(err.message, /user_login/);
        assert.match(err.message, /SATORI_USER_TOKEN/);
        assert.match(err.message, /SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY/);
        assert.match(err.message, /restart/);
        assert.doesNotMatch(err.message, /DevTools|F12|Authorization header/i);
        return true;
      });
    });
  });

  describe("service-account mode", () => {
    let calls: FetchCall[];
    let tokenRequests: number;
    let tokenExpiresIn: number;

    beforeEach(() => {
      tokenRequests = 0;
      tokenExpiresIn = 3600;
      calls = stubFetch((url) => {
        if (url === `${BASE}/api/authentication/token`) {
          tokenRequests++;
          return jsonResponse({ token: `sa-token-${tokenRequests}`, expiresIn: tokenExpiresIn });
        }
        return jsonResponse({ id: ACCOUNT });
      });
    });

    function makeClient(): SatoriClient {
      return new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        serviceAccountId: "sa-id",
        serviceAccountKey: "sa-key",
      });
    }

    test("first call POSTs credentials to token endpoint then makes the real request with the bearer token", async () => {
      const client = makeClient();
      await client.getAccount();

      assert.equal(calls.length, 2);
      // Call 0: token exchange
      assert.equal(calls[0].url, `${BASE}/api/authentication/token`);
      assert.equal(calls[0].init?.method, "POST");
      assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
        serviceAccountId: "sa-id",
        serviceAccountKey: "sa-key",
      });
      // Call 1: the real request with Authorization: Bearer <token>
      assert.equal(calls[1].url, `${BASE}/api/accounts/${ACCOUNT}`);
      assert.equal(authHeader(calls[1]), "Bearer sa-token-1");
    });

    test("second call reuses the cached token (token endpoint hit exactly once)", async () => {
      const client = makeClient();
      await client.getAccount();
      await client.getAccount();

      assert.equal(tokenRequests, 1);
      assert.equal(calls.length, 3); // 1 token + 2 API calls
      assert.equal(authHeader(calls[1]), "Bearer sa-token-1");
      assert.equal(authHeader(calls[2]), "Bearer sa-token-1");
    });

    test("token expiring inside the 60s refresh buffer triggers re-auth on the next call", async () => {
      tokenExpiresIn = 30; // 30s < 60s buffer → cached token is never considered valid
      const client = makeClient();
      await client.getAccount();
      await client.getAccount();

      assert.equal(tokenRequests, 2);
      const apiCalls = calls.filter((c) => c.url !== `${BASE}/api/authentication/token`);
      assert.deepEqual(
        apiCalls.map((c) => authHeader(c)),
        ["Bearer sa-token-1", "Bearer sa-token-2"]
      );
    });
  });

  describe("service-account token request", () => {
    test("a redirect from the token endpoint fails the sign-in and never resends the key", async () => {
      // A 307 or 308 keeps the method and body, so a followed redirect would
      // send SATORI_SERVICE_ACCOUNT_KEY to whatever host the Location names.
      const key = `placeholder-key-${randomUUID()}`;
      const elsewhere = await localServer((_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ token: `elsewhere-${randomUUID()}`, expiresIn: 3600 }));
      });
      const satori = await localServer((_req, res) => {
        res.writeHead(307, { Location: `${elsewhere.origin}/collect` });
        res.end();
      });
      // The real fetch, recorded, so the redirect is handled as in production.
      const calls: FetchCall[] = [];
      globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
        calls.push({ url: String(input), init });
        return realFetch(input, init);
      }) as typeof fetch;
      try {
        const client = new SatoriClient({
          baseUrl: satori.origin,
          accountId: ACCOUNT,
          serviceAccountId: "sa-id",
          serviceAccountKey: key,
        });
        await assert.rejects(client.getAccount(), (err: Error) => {
          assert.ok(!err.message.includes(key), err.message);
          return true;
        });
        assert.equal(calls.length, 1, "fetch ran once: the token request, and nothing after it");
        assert.equal(calls[0].url, `${satori.origin}/api/authentication/token`);
        assert.equal(calls[0].init?.redirect, "error");
        assert.equal(satori.seen.length, 1);
        assert.equal(JSON.parse(satori.seen[0].body).serviceAccountKey, key);
        assert.equal(elsewhere.seen.length, 0, "the key was resent to the redirect target");
      } finally {
        await satori.stop();
        await elsewhere.stop();
      }
    });
  });

  describe("user-token mode (static)", () => {
    test("requests carry the token, no token-endpoint call, auth status reports non-expiring user-token", async () => {
      const calls = stubFetch(() => jsonResponse({ id: ACCOUNT }));
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        userToken: "static-user-token",
      });

      await client.getAccount();

      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, `${BASE}/api/accounts/${ACCOUNT}`);
      assert.equal(authHeader(calls[0]), "Bearer static-user-token");
      assert.ok(
        !calls.some((c) => c.url.includes("/api/authentication/token")),
        "token endpoint must not be called"
      );

      const status = client.getAuthStatus();
      assert.equal(status.mode, "user-token");
      assert.equal(status.hasToken, true);
      assert.equal(status.tokenExpiresAt, "does not expire (static token)");
    });

    test("a token that can't go in an HTTP header is refused before the request and never echoed", async () => {
      // This stub builds a Request the way fetch does, so an invalid header
      // value would throw fetch's own error (which quotes the header).
      const calls = stubFetch((url, init) => {
        new Request(url, init);
        return jsonResponse({ id: ACCOUNT });
      });
      const secret = `SECRET-${randomUUID()}`;
      for (const token of [`${secret}\nx`, `${secret}\r\nX-Extra: 1`, `${secret}\u0000`, `${secret} x`, `${secret}Ā`]) {
        const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: token });
        await assert.rejects(client.getAccount(), (err: Error) => {
          assert.match(err.message, /^The Satori bearer token contains characters that can't be sent in an HTTP header/);
          assert.match(err.message, /SATORI_USER_TOKEN.*restart the server.*user_login/);
          assert.ok(!err.message.includes(secret), err.message);
          return true;
        });
      }
      assert.equal(calls.length, 0, "nothing is sent with a broken token");
    });

    test("whitespace around a token from the environment is dropped, as fetch would", async () => {
      const calls = stubFetch((url, init) => {
        new Request(url, init);
        return jsonResponse({ id: ACCOUNT });
      });
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: " static-user-token\n" });
      await client.getAccount();
      assert.equal(authHeader(calls[0]), "Bearer static-user-token");
    });
  });

  describe("expired user token", () => {
    test("a user token whose expiresAt has passed rejects with 'expired' and 'user_login'", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT });
      // Negative expiresIn puts expiresAt deterministically in the past.
      client.setUserToken("t", -1);

      await assert.rejects(client.getAccount(), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /expired/);
        assert.match(err.message, /user_login/);
        return true;
      });
      assert.equal(calls.length, 0, "no network call should be made");
    });
  });

  describe("query param building", () => {
    test("array filters repeat the key, scalars serialize, undefined params are omitted", async () => {
      const calls = stubFetch(() => jsonResponse({ records: [] }));
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        userToken: "tok",
      });

      await client.queryAuditLog({
        from: 1,
        to: 2,
        userNamesFilter: ["a", "b"],
        pageSize: 5,
        toolsFilter: undefined,
      });

      assert.equal(calls.length, 1);
      const url = new URL(calls[0].url);
      assert.equal(url.pathname, `/api/data-flow/${ACCOUNT}/query`);
      assert.ok(calls[0].url.includes("userNamesFilter=a&userNamesFilter=b"));
      assert.deepEqual(url.searchParams.getAll("userNamesFilter"), ["a", "b"]);
      assert.equal(url.searchParams.get("pageSize"), "5");
      assert.ok(!url.searchParams.has("toolsFilter"), "undefined params must be omitted");
      assert.ok(!url.searchParams.has("countriesFilter"), "undefined params must be omitted");
    });
  });

  // Data-flow endpoints (docs/satori_api_052026.yaml: query 2540, metrics
  // 2263, counters 1433, tools 1161, actions 1697, export 7125): from and to
  // are required int64; the four CSV exports list page and pageSize.
  describe("audit log and export requests", () => {
    function makeClient(): SatoriClient {
      return new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
    }

    test("queryAuditLog sends the window, the named filters and an empty nextPageToken on the first page", async () => {
      const calls = stubFetch(() => jsonResponse({ records: [], count: 0, nextPageToken: "t2" }));
      await makeClient().queryAuditLog({
        from: 1_700_000_000_000,
        to: 1_700_000_100_000,
        dataStoreIdsFilter: ["ds-1"],
        userNamesFilter: ["u@example.com"],
        toolsFilter: ["dbt"],
        actionTypesFilter: ["ACTION_BLOCK", "ACTION_ORCH_MASK_POLICY_EXECUTED"],
        tagsFilter: ["EMAIL"],
        countriesFilter: ["Germany"],
        ipsFilter: ["10.0.0.1"],
        governedQueries: ["UNGOVERNED"],
        datasetsFilter: ["dset-1"],
        securityPoliciesFilter: ["pol-1"],
        hasIncidentsFilter: true,
        pageSize: 250,
        ...({ stray: "x" } as object),
      });
      const sent = sentRequest(calls[0]);
      assert.equal(sent.method, "GET");
      assert.equal(sent.path, `/api/data-flow/${ACCOUNT}/query`);
      assert.equal(
        sent.query,
        "?from=1700000000000&to=1700000100000&dataStoreIdsFilter=ds-1&userNamesFilter=u%40example.com" +
          "&toolsFilter=dbt&actionTypesFilter=ACTION_BLOCK&actionTypesFilter=ACTION_ORCH_MASK_POLICY_EXECUTED" +
          "&tagsFilter=EMAIL&countriesFilter=Germany&ipsFilter=10.0.0.1&governedQueries=UNGOVERNED" +
          "&datasetsFilter=dset-1&securityPoliciesFilter=pol-1&hasIncidentsFilter=true&pageSize=250&nextPageToken="
      );
    });

    test("queryAuditLog passes a later page's nextPageToken as given", async () => {
      const token = randomUUID();
      const calls = stubFetch(() => jsonResponse({ records: [] }));
      await makeClient().queryAuditLog({ from: 5, to: 6, nextPageToken: token });
      assert.equal(sentRequest(calls[0]).query, `?from=5&to=6&nextPageToken=${token}`);
    });

    test("the metrics, analytics and violation reads send from, to and only their own filters", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const client = makeClient();
      await client.getDashboardMetrics({ from: 1, to: 2, dataStoreIdsFilter: ["a"], userNamesFilter: ["b"] });
      await client.getViolationSummary({
        from: 1,
        to: 2,
        dataStoreIdsFilter: ["a"],
        userNamesFilter: ["b"],
        actionTypesFilter: ["ACTION_MASK"],
        datasetsFilter: ["c"],
      });
      await client.getDataFlowCounters({ from: 1, to: 2, dataStoreIdsFilter: ["a"] });
      await client.getToolsBreakdown({ from: 1, to: 2 });
      assert.deepEqual(
        calls.map((c) => {
          const s = sentRequest(c);
          return `${s.method} ${s.path}${s.query}`;
        }),
        [
          `GET /api/data-flow/${ACCOUNT}/metrics?from=1&to=2&dataStoreIdsFilter=a&userNamesFilter=b`,
          `GET /api/data-flow/analytics/${ACCOUNT}/actions?from=1&to=2&dataStoreIdsFilter=a&userNamesFilter=b` +
            "&actionTypesFilter=ACTION_MASK&datasetsFilter=c",
          `GET /api/data-flow/analytics/${ACCOUNT}/counters?from=1&to=2&dataStoreIdsFilter=a`,
          `GET /api/data-flow/analytics/${ACCOUNT}/tools?from=1&to=2`,
        ]
      );
    });

    test("exportDataFlow calls /api/export/data-flow with accountId, the window and the filters", async () => {
      const calls = stubFetch(() => new Response("a,b\n1,2\n", { headers: { "content-type": "text/csv" } }));
      const result = await makeClient().exportDataFlow({
        from: 10,
        to: 20,
        userNamesFilter: ["u"],
        actionTypesFilter: ["ACTION_ALERT"],
      });
      assert.deepEqual(result, { csv: "a,b\n1,2\n" });
      const sent = sentRequest(calls[0]);
      assert.equal(sent.path, "/api/export/data-flow");
      assert.equal(sent.query, `?accountId=${ACCOUNT}&from=10&to=20&userNamesFilter=u&actionTypesFilter=ACTION_ALERT`);
    });

    test("the CSV exports send accountId, page and pageSize and nothing else", async () => {
      const calls = stubFetch(() => new Response("h\n", { headers: { "content-type": "text/csv" } }));
      const client = makeClient();
      await client.exportAccessRules({ page: 2, pageSize: 50, ...({ search: "x" } as object) });
      await client.exportAccessRuleHistory({ page: 0, pageSize: 1000 });
      await client.exportAccessRequests({ pageSize: 7 });
      await client.exportAssetInventory();
      assert.deepEqual(
        calls.map((c) => {
          const s = sentRequest(c);
          return `${s.method} ${s.path}${s.query}`;
        }),
        [
          `GET /api/export/data-access-rule-overview?accountId=${ACCOUNT}&page=2&pageSize=50`,
          `GET /api/export/data-access-rule-history?accountId=${ACCOUNT}&page=0&pageSize=1000`,
          `GET /api/export/data-access-request-overview?accountId=${ACCOUNT}&pageSize=7`,
          `GET /api/export/asset?accountId=${ACCOUNT}`,
        ]
      );
    });
  });

  describe("response handling", () => {
    function makeClient(): SatoriClient {
      return new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
    }

    test("content-type text/csv resolves to { csv: ... }", async () => {
      const csvBody = "user,queries\nalice,10\nbob,3";
      stubFetch(
        () =>
          new Response(csvBody, {
            status: 200,
            headers: { "content-type": "text/csv" },
          })
      );
      const result = await makeClient().exportAccessRules();
      assert.deepEqual(result, { csv: csvBody });
    });

    test("status 204 resolves to { success: true, status: 204 }", async () => {
      stubFetch(() => new Response(null, { status: 204 }));
      const result = await makeClient().deleteDataset("ds-1");
      assert.deepEqual(result, { success: true, status: 204 });
    });

    test("status 202 with empty body resolves to success instead of a JSON parse error", async () => {
      stubFetch(() => new Response("", { status: 202 }));
      const result = await makeClient().createAccessRequest({ dataAccessRuleId: "rule-1" });
      assert.deepEqual(result, { success: true, status: 202 });
    });

    test("non-ok status rejects with a message containing the status code and path", async () => {
      stubFetch(
        () =>
          new Response("internal error", {
            status: 500,
            headers: { "content-type": "text/plain" },
          })
      );
      await assert.rejects(makeClient().getAccount(), (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /500/);
        assert.ok(err.message.includes(`/api/accounts/${ACCOUNT}`));
        return true;
      });
    });
  });

  describe("setUserToken preserves service-account fallback", () => {
    // getDatasetDataPolicyId is covered under "dataset data policy lookup";
    // the private method is exercised directly here to verify the token path.
    test("requestAsAdmin fetches a fresh SA token from the token endpoint and uses it", async () => {
      let tokenRequests = 0;
      const calls = stubFetch((url) => {
        if (url === `${BASE}/api/authentication/token`) {
          tokenRequests++;
          return jsonResponse({ token: "sa-fallback-token", expiresIn: 3600 });
        }
        return jsonResponse({ username: "alice" });
      });

      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        serviceAccountId: "sa-id",
        serviceAccountKey: "sa-key",
      });
      client.setUserToken("user-tok");
      assert.equal(client.getAuthStatus().mode, "user-token");

      // Private method — invoked directly since no public wrapper uses it today.
      await (client as unknown as {
        requestAsAdmin(path: string, params?: Record<string, unknown>): Promise<unknown>;
      }).requestAsAdmin("/api/users/user-1/database-credentials", { withPassword: true });

      // First call: SA token fetched from the token endpoint with the preserved credentials
      assert.equal(tokenRequests, 1);
      assert.equal(calls[0].url, `${BASE}/api/authentication/token`);
      assert.equal(calls[0].init?.method, "POST");
      assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
        serviceAccountId: "sa-id",
        serviceAccountKey: "sa-key",
      });

      // Second call: the credentials endpoint, authorized with the SA token (not the user token)
      const credsCall = calls[1];
      const url = new URL(credsCall.url);
      assert.equal(url.pathname, "/api/users/user-1/database-credentials");
      assert.equal(url.searchParams.get("withPassword"), "true");
      assert.equal(authHeader(credsCall), "Bearer sa-fallback-token");
    });
  });

  describe("current-user identity resolution", () => {
    const UUID_A = "11111111-2222-4333-8444-555555555555";
    const UUID_B = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    function makeJwt(claims: Record<string, unknown>): string {
      const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
      return `${enc({ alg: "none" })}.${enc(claims)}.sig`;
    }

    function makeClient(token: string): SatoriClient {
      return new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: token });
    }

    test("resolves from a userId claim without any network call, and caches", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const client = makeClient(makeJwt({ userId: UUID_A }));

      assert.equal(await client.getCurrentUserId(), UUID_A);
      assert.equal(await client.getCurrentUserId(), UUID_A);
      assert.equal(calls.length, 0, "claim resolution must not hit the network");
    });

    test("resolves from a UUID sub claim", async () => {
      stubFetch(() => jsonResponse({}));
      const client = makeClient(makeJwt({ sub: UUID_B }));
      assert.equal(await client.getCurrentUserId(), UUID_B);
    });

    test("non-UUID sub falls back to matching the email claim against the users list", async () => {
      const calls = stubFetch(() =>
        jsonResponse({
          records: [
            { id: UUID_A, email: "other@example.com" },
            { id: UUID_B, email: "Jane@Example.com" },
          ],
        })
      );
      const client = makeClient(makeJwt({ sub: "jane-not-a-uuid", email: "jane@example.com" }));

      assert.equal(await client.getCurrentUserId(), UUID_B);
      assert.equal(calls.length, 1);
      const url = new URL(calls[0].url);
      assert.equal(url.pathname, "/api/users");
      assert.equal(url.searchParams.get("search"), "jane@example.com");
      // Email learned during the lookup is cached too (record's canonical casing)
      assert.equal((await client.getCurrentUserEmail())?.toLowerCase(), "jane@example.com");
    });

    test("falls back to /api/users/me/profile (the Satori CLI's endpoint) when claims are unusable", async () => {
      // Live Satori OAuth tokens carry only { iss, exp, sub, sv, aud } with an
      // opaque sub — identity must come from the profile endpoint.
      const calls = stubFetch((url) => {
        if (new URL(url).pathname === "/api/users/me/profile") {
          return jsonResponse({ id: UUID_A, email: "me@example.com" });
        }
        return jsonResponse({ error: "not found" }, 404);
      });
      const client = makeClient(
        makeJwt({ iss: "satoricyber.com", sub: "opaque-subject-value" })
      );

      assert.equal(await client.getCurrentUserId(), UUID_A);
      assert.equal(await client.getCurrentUserEmail(), "me@example.com");
      assert.ok(
        calls.some((c) => new URL(c.url).pathname === "/api/users/me/profile"),
        "profile endpoint must be probed"
      );
    });

    test("opaque (non-JWT) token with no way to resolve rejects with guidance", async () => {
      stubFetch(() => jsonResponse({ records: [] }));
      const client = makeClient("opaque-token-no-claims");
      await assert.rejects(client.getCurrentUserId(), /Could not determine the current user/);
    });

    test("service-account mode rejects and points at user_login", async () => {
      stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        serviceAccountId: "sa-id",
        serviceAccountKey: "sa-key",
      });
      await assert.rejects(client.getCurrentUserId(), /user_login/);
    });

    test("setUserToken resets the cached identity", async () => {
      stubFetch(() => jsonResponse({}));
      const client = makeClient(makeJwt({ userId: UUID_A }));
      assert.equal(await client.getCurrentUserId(), UUID_A);

      client.setUserToken(makeJwt({ userId: UUID_B }));
      assert.equal(await client.getCurrentUserId(), UUID_B);
    });
  });

  describe("credentials metadata", () => {
    test("getUserCredentialsMetadata omits withPassword and strips password from the response", async () => {
      const passwordSentinel = "sentinel";
      const calls = stubFetch(() =>
        jsonResponse({
          username: "temp-user",
          password: passwordSentinel,
          expiredAt: "2026-09-01T00:00:00Z",
        })
      );
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });

      const result = (await client.getUserCredentialsMetadata("user-1")) as Record<
        string,
        unknown
      >;

      const url = new URL(calls[0].url);
      assert.equal(url.pathname, "/api/users/user-1/database-credentials");
      assert.ok(!url.searchParams.has("withPassword"), "withPassword must not be requested");
      assert.deepEqual(result, {
        username: "temp-user",
        expiredAt: "2026-09-01T00:00:00Z",
      });
    });
  });

  describe("OAuth code parsing", () => {
    const b64 = (s: string) => Buffer.from(s).toString("base64");

    test("decodes the base64 'code=…&state=…' form the Satori finish page shows", () => {
      assert.deepEqual(parseOAuthCode(b64("code=abc123&state=deadbeef")), { code: "abc123", state: "deadbeef" });
      assert.deepEqual(parseOAuthCode(`  ${b64("code=abc123&state=deadbeef")}\n`), {
        code: "abc123",
        state: "deadbeef",
      });
      const urlSafe = Buffer.from("code=a?b>c&state=s1").toString("base64url");
      assert.deepEqual(parseOAuthCode(urlSafe), { code: "a?b>c", state: "s1" });
    });

    test("accepts the decoded query string", () => {
      assert.deepEqual(parseOAuthCode("code=abc123&state=deadbeef"), { code: "abc123", state: "deadbeef" });
      assert.deepEqual(parseOAuthCode("?state=s2&code=c2"), { code: "c2", state: "s2" });
    });

    test("rejects a bare code", () => {
      for (const pasted of ["fake-bare-code", "  fake-bare-code  ", "not base64!", ""]) {
        assert.throws(
          () => parseOAuthCode(pasted),
          /^Error: Paste the full value shown on the Satori page \(it includes the sign-in state\)\.$/,
          pasted
        );
      }
    });

    test("rejects a code without its state", () => {
      for (const pasted of [b64("code=abc123"), "code=abc123", "code=abc123&state=", b64("code=abc123&other=1")]) {
        assert.throws(() => parseOAuthCode(pasted), /no sign-in state.*Paste the full value/, pasted);
      }
    });

    test("tries base64 only on input made of base64 characters", () => {
      // Node's base64 decoder skips characters outside its alphabet, so each
      // of these would decode to a valid "code=…&state=…" without the check.
      const encoded = b64("code=abc123&state=deadbeef");
      for (const stray of ["!", ".", "*", "%"]) {
        const pasted = `${encoded.slice(0, 8)}${stray}${encoded.slice(8)}`;
        assert.equal(Buffer.from(pasted, "base64").toString("utf8"), "code=abc123&state=deadbeef");
        assert.throws(
          () => parseOAuthCode(pasted),
          /^Error: Paste the full value shown on the Satori page \(it includes the sign-in state\)\.$/,
          pasted
        );
      }
    });

    test("rejects anything longer than 4096 characters", () => {
      const long = b64(`code=${"c".repeat(3100)}&state=s`);
      assert.ok(long.length > 4096);
      assert.throws(() => parseOAuthCode(long), /longer than 4096 characters/);
      assert.throws(() => parseOAuthCode(`code=c&state=${"s".repeat(4096)}`), /longer than 4096/);
    });
  });

  describe("OAuth sign-in", () => {
    const OAUTH_BASE = "https://app.satoricyber.com";

    /** A token transport that records each request and answers with `respond`. */
    function transport(
      respond: (url: URL, signal: AbortSignal) => OAuthTokenResponse | Promise<OAuthTokenResponse>
    ): { calls: URL[]; signals: AbortSignal[]; send: OAuthTokenTransport } {
      const calls: URL[] = [];
      const signals: AbortSignal[] = [];
      return {
        calls,
        signals,
        send: async (url, signal) => {
          calls.push(url);
          signals.push(signal);
          return respond(url, signal);
        },
      };
    }

    const ok = (body: unknown): OAuthTokenResponse => ({ status: 200, body: JSON.stringify(body) });

    function oauthClient(send: OAuthTokenTransport, baseUrl = OAUTH_BASE): SatoriClient {
      return new SatoriClient({ baseUrl, accountId: ACCOUNT }, { oauthTransport: send });
    }

    /** What the Satori finish page shows for this sign-in URL. */
    function pasteFor(authUrl: string, code = "auth-code-1", state?: string): string {
      const s = state ?? new URL(authUrl).searchParams.get("state")!;
      return Buffer.from(`code=${code}&state=${s}`).toString("base64");
    }

    test("start returns the Satori authorize URL with S256 PKCE and a 128-bit state", () => {
      const client = oauthClient(transport(() => ok({})).send);
      const url = new URL(client.startOAuthFlow());
      assert.equal(url.origin + url.pathname, `${OAUTH_BASE}/oauth/authorize`);
      assert.equal(url.searchParams.get("code_challenge_method"), "S256");
      assert.equal(url.searchParams.get("redirect_uri"), `${OAUTH_BASE}/oauth/authorize/finish`);
      assert.match(url.searchParams.get("state")!, /^[0-9a-f]{32}$/);
      const second = new URL(client.startOAuthFlow());
      assert.notEqual(second.searchParams.get("state"), url.searchParams.get("state"));
    });

    test("a valid paste exchanges the code with the verifier and signs the user in", async () => {
      const accessToken = `oauth-${randomUUID()}`;
      const t = transport(() => ok({ access_token: accessToken, expires_in: 3600 }));
      const client = oauthClient(t.send);
      const authUrl = client.startOAuthFlow();

      const before = Date.now();
      await client.completeOAuthFlow(pasteFor(authUrl, "the-code"));

      assert.equal(t.calls.length, 1);
      const sent = t.calls[0];
      assert.equal(sent.origin + sent.pathname, `${OAUTH_BASE}/api/oauth/token`);
      assert.equal(sent.searchParams.get("grant_type"), "authorization_code");
      assert.equal(sent.searchParams.get("code"), "the-code");
      const verifier = sent.searchParams.get("code_verifier")!;
      assert.equal(
        createHash("sha256").update(verifier).digest("base64url"),
        new URL(authUrl).searchParams.get("code_challenge")
      );

      const status = client.getAuthStatus();
      assert.equal(status.mode, "user-token");
      const expires = Date.parse(status.tokenExpiresAt!);
      assert.ok(expires >= before + 3600_000 && expires <= Date.now() + 3600_000);

      const calls = stubFetch(() => jsonResponse({ id: ACCOUNT }));
      await client.getAccount();
      assert.equal(authHeader(calls[0]), `Bearer ${accessToken}`);
    });

    test("a bare code is rejected without contacting the token endpoint", async () => {
      const t = transport(() => ok({ access_token: "never" }));
      const client = oauthClient(t.send);
      client.startOAuthFlow();
      await assert.rejects(client.completeOAuthFlow("bare-code"), (err: Error) => {
        assert.match(err.message, /Paste the full value shown on the Satori page/);
        assert.match(err.message, /user_login with no arguments/);
        return true;
      });
      assert.equal(t.calls.length, 0);
      assert.equal(client.getAuthStatus().mode, "unauthenticated");
    });

    test("a paste without state is rejected", async () => {
      const t = transport(() => ok({ access_token: "never" }));
      const client = oauthClient(t.send);
      client.startOAuthFlow();
      await assert.rejects(
        client.completeOAuthFlow(Buffer.from("code=abc").toString("base64")),
        /no sign-in state/
      );
      assert.equal(t.calls.length, 0);
    });

    test("a code whose state belongs to another sign-in is rejected", async () => {
      const t = transport(() => ok({ access_token: "never" }));
      const client = oauthClient(t.send);
      const authUrl = client.startOAuthFlow();
      const real = new URL(authUrl).searchParams.get("state")!;
      // Same length, one character different, then a different length.
      const sameLength = (real[0] === "a" ? "b" : "a") + real.slice(1);
      await assert.rejects(client.completeOAuthFlow(pasteFor(authUrl, "c", sameLength)), (err: Error) => {
        assert.match(err.message, /state mismatch/);
        assert.match(err.message, /user_login with no arguments/);
        return true;
      });
      const next = client.startOAuthFlow();
      await assert.rejects(client.completeOAuthFlow(pasteFor(next, "c", "not-this-flow")), /state mismatch/);
      assert.equal(t.calls.length, 0);
    });

    test("a sign-in older than 10 minutes is rejected", async () => {
      const t = transport(() => ok({ access_token: "never" }));
      const client = oauthClient(t.send);
      const realNow = Date.now;
      const startedAt = realNow();
      Date.now = () => startedAt;
      const authUrl = client.startOAuthFlow();
      // The limit is pinned as a literal here, not read from the code.
      Date.now = () => startedAt + 10 * 60_000 + 1_000;
      try {
        await assert.rejects(client.completeOAuthFlow(pasteFor(authUrl)), (err: Error) => {
          assert.match(err.message, /expired \(it is valid for 10 minutes\)/);
          assert.match(err.message, /user_login with no arguments/);
          return true;
        });
      } finally {
        Date.now = realNow;
      }
      assert.equal(t.calls.length, 0);
    });

    test("a sign-in completed within 10 minutes still works", async () => {
      const t = transport(() => ok({ access_token: `oauth-${randomUUID()}` }));
      const client = oauthClient(t.send);
      const realNow = Date.now;
      const startedAt = realNow();
      Date.now = () => startedAt;
      const authUrl = client.startOAuthFlow();
      Date.now = () => startedAt + 9 * 60_000 + 59_000;
      try {
        await client.completeOAuthFlow(pasteFor(authUrl));
      } finally {
        Date.now = realNow;
      }
      assert.equal(t.calls.length, 1);
      assert.equal(client.getAuthStatus().mode, "user-token");
    });

    test("a sign-in can be tried once: a failed exchange can't be replayed", async () => {
      const t = transport(() => ({ status: 400, body: JSON.stringify({ error: "invalid_grant" }) }));
      const client = oauthClient(t.send);
      const paste = pasteFor(client.startOAuthFlow());

      await assert.rejects(client.completeOAuthFlow(paste), /HTTP 400/);
      await assert.rejects(client.completeOAuthFlow(paste), /No sign-in is in progress.*user_login/);
      assert.equal(t.calls.length, 1, "the replay must not reach the token endpoint");
    });

    test("a successful sign-in can't be replayed either", async () => {
      const t = transport(() => ok({ access_token: "tok-1" }));
      const client = oauthClient(t.send);
      const paste = pasteFor(client.startOAuthFlow());
      await client.completeOAuthFlow(paste);
      await assert.rejects(client.completeOAuthFlow(paste), /No sign-in is in progress/);
      assert.equal(t.calls.length, 1);
    });

    test("a 2xx response that isn't JSON is never echoed", async () => {
      const sentinel = `sentinel-${randomUUID()}`;
      for (const body of [`access_token=${sentinel}`, `<html>${sentinel}</html>`]) {
        const client = oauthClient(transport(() => ({ status: 200, body })).send);
        await assert.rejects(client.completeOAuthFlow(pasteFor(client.startOAuthFlow())), (err: Error) => {
          assert.match(err.message, /^OAuth token exchange failed \(HTTP 200\): the response was not JSON\./);
          assert.ok(!err.message.includes(sentinel), err.message);
          return true;
        });
        assert.equal(client.getAuthStatus().mode, "unauthenticated");
      }
    });

    test("error bodies are reduced to the standard OAuth error fields", async () => {
      const sentinel = `sentinel-${randomUUID()}`;
      const cases: Array<[OAuthTokenResponse, RegExp]> = [
        [
          {
            status: 400,
            body: JSON.stringify({
              error: "invalid_grant",
              error_description: "Authorization code expired",
              message: sentinel,
              trace: sentinel,
            }),
          },
          /^OAuth token exchange failed \(HTTP 400\): Authorization code expired\. Call user_login/,
        ],
        [
          { status: 401, body: JSON.stringify({ error: "invalid_client", detail: sentinel }) },
          /^OAuth token exchange failed \(HTTP 401\): invalid_client\. Call user_login/,
        ],
        [{ status: 400, body: `plain text ${sentinel}` }, /^OAuth token exchange failed \(HTTP 400\)\. Call user_login/],
        [{ status: 502, body: `<html>${sentinel}</html>` }, /^OAuth token exchange failed \(HTTP 502\)\. Call user_login/],
        [{ status: 302, body: sentinel }, /^OAuth token exchange failed \(HTTP 302\)\. Call user_login/],
      ];
      for (const [response, expected] of cases) {
        const client = oauthClient(transport(() => response).send);
        await assert.rejects(client.completeOAuthFlow(pasteFor(client.startOAuthFlow())), (err: Error) => {
          assert.match(err.message, expected);
          assert.ok(!err.message.includes(sentinel), err.message);
          return true;
        });
      }
    });

    test("a response without a usable access token is rejected", async () => {
      for (const body of [{}, { access_token: "" }, { access_token: "  " }, { access_token: 42 }, null, []]) {
        const client = oauthClient(transport(() => ok(body)).send);
        await assert.rejects(
          client.completeOAuthFlow(pasteFor(client.startOAuthFlow())),
          /the response had no usable access token/,
          JSON.stringify(body)
        );
        assert.equal(client.getAuthStatus().mode, "unauthenticated");
      }
    });

    test("an access token a Bearer header can't carry is refused and never echoed", async () => {
      const secret = `SECRET-${randomUUID()}`;
      const bad = [`${secret}\nx`, `${secret}\r\nX-Extra: 1`, `${secret} x`, `${secret}\u0000`, `${secret}é`, `${secret}:x`, `=${secret}`];
      for (const access_token of bad) {
        const client = oauthClient(transport(() => ok({ access_token, expires_in: 3600 })).send);
        await assert.rejects(client.completeOAuthFlow(pasteFor(client.startOAuthFlow())), (err: Error) => {
          assert.match(err.message, /^OAuth token exchange failed \(HTTP 200\): the response had no usable access token\. Call user_login/);
          assert.ok(!err.message.includes(secret), err.message);
          return true;
        });
        assert.equal(client.getAuthStatus().mode, "unauthenticated", JSON.stringify(access_token));
      }
      // JWTs and other b64token values (RFC 6750) are accepted.
      for (const access_token of ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln-_", "abc~+/==", "a.b.c"]) {
        const client = oauthClient(transport(() => ok({ access_token })).send);
        await client.completeOAuthFlow(pasteFor(client.startOAuthFlow()));
        assert.equal(client.getAuthStatus().mode, "user-token", access_token);
      }
    });

    test("an expires_in that isn't a positive number is ignored", async () => {
      for (const expires_in of ["3600", -5, 0, null, 1e300]) {
        const client = oauthClient(transport(() => ok({ access_token: "tok", expires_in })).send);
        await client.completeOAuthFlow(pasteFor(client.startOAuthFlow()));
        assert.equal(client.getAuthStatus().mode, "user-token");
        assert.equal(client.getAuthStatus().tokenExpiresAt, "does not expire (static token)", String(expires_in));
      }
    });

    test("OAuth is refused when the base URL is not the Satori OAuth host", async () => {
      const refused = [
        BASE,
        "https://app.satoricyber.com.example.net",
        "https://evilsatoricyber.com",
        "https://other.satoricyber.com",
        "https://satoricyber.com",
        "https://app.satoricyber.com:8443",
        "http://localhost:8080",
      ];
      for (const base of refused) {
        const t = transport(() => ok({ access_token: "never" }));
        const client = oauthClient(t.send, base);
        assert.throws(() => client.startOAuthFlow(), (err: Error) => {
          assert.match(err.message, /SATORI_USER_TOKEN/);
          assert.match(err.message, /https:\/\/app\.satoricyber\.com/);
          return true;
        });
        await assert.rejects(
          client.completeOAuthFlow(Buffer.from("code=c&state=s").toString("base64")),
          /SATORI_USER_TOKEN/
        );
        assert.equal(t.calls.length, 0, base);
      }
      // A path under the OAuth host, or its default port written out, is the
      // same origin, so it's allowed.
      for (const base of [`${OAUTH_BASE}/satori`, "https://app.satoricyber.com:443"]) {
        const sameOrigin = oauthClient(transport(() => ok({})).send, base);
        assert.match(sameOrigin.startOAuthFlow(), /^https:\/\/app\.satoricyber\.com\/oauth\/authorize\?/, base);
      }
    });

    test("the token request follows the tool call's cancellation signal", async () => {
      const t = transport(
        (_url, signal) =>
          new Promise<OAuthTokenResponse>((_resolve, reject) => {
            signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
          })
      );
      const client = oauthClient(t.send);
      const paste = pasteFor(client.startOAuthFlow());
      const controller = new AbortController();
      const pending = requestContext.run({ signal: controller.signal }, () => client.completeOAuthFlow(paste));
      setImmediate(() => controller.abort());
      await assert.rejects(pending, (err: Error) => {
        assert.match(err.message, /^OAuth token exchange was cancelled\. Call user_login/);
        return true;
      });
      assert.equal(t.signals[0].aborted, true);
      assert.equal(client.getAuthStatus().mode, "unauthenticated");
    });

    test("a token request timeout and a network failure say what happened", async () => {
      const timeout = Object.assign(new Error("socket timeout"), { name: "TimeoutError" });
      let client = oauthClient(transport(() => Promise.reject(timeout)).send);
      await assert.rejects(
        client.completeOAuthFlow(pasteFor(client.startOAuthFlow())),
        /^Error: OAuth token exchange timed out after 60 seconds\. Call user_login/
      );

      const network = Object.assign(new Error(`connect ECONNREFUSED ${randomUUID()}`), { code: "ECONNREFUSED" });
      client = oauthClient(transport(() => Promise.reject(network)).send);
      await assert.rejects(client.completeOAuthFlow(pasteFor(client.startOAuthFlow())), (err: Error) => {
        assert.match(err.message, /failed: no usable response from https:\/\/app\.satoricyber\.com \(ECONNREFUSED\)/);
        assert.ok(!err.message.includes(network.message));
        return true;
      });
    });
  });

  describe("OAuth token transport", () => {
    /** A local HTTP server standing in for the token endpoint (the transport
     * is given node:http's request function instead of node:https's). */
    async function tokenServer(handle: (req: IncomingMessage, res: ServerResponse, body: string) => void) {
      const seen: { method?: string; url?: string; headers: IncomingMessage["headers"]; body: string }[] = [];
      let closed = 0;
      const server = createServer((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          seen.push({ method: req.method, url: req.url, headers: req.headers, body });
          handle(req, res, body);
        });
      });
      // Counted per connection, not per request: under load a client timeout
      // can close the socket before the server has parsed the request.
      server.on("connection", (socket) => socket.on("close", () => closed++));
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address() as AddressInfo;
      return {
        url: new URL(`http://127.0.0.1:${port}/api/oauth/token?grant_type=authorization_code&code=c`),
        seen,
        closed: () => closed,
        stop: () =>
          new Promise<void>((resolve) => {
            server.closeAllConnections();
            server.close(() => resolve());
          }),
      };
    }

    /** Polls until the condition holds. node --test has no default timeout, so
     * a regression fails here instead of hanging the suite. */
    async function waitFor(condition: () => boolean, failure: string, ms = 5_000) {
      const until = Date.now() + ms;
      while (!condition()) {
        if (Date.now() > until) assert.fail(failure);
        await new Promise((r) => setTimeout(r, 5));
      }
    }

    test("POSTs with an empty body and returns the status and body without following redirects", async () => {
      const srv = await tokenServer((_req, res) => {
        res.writeHead(302, { Location: "http://127.0.0.1:1/elsewhere" });
        res.end("moved");
      });
      try {
        const res = await createTokenTransport(httpRequest)(srv.url, AbortSignal.timeout(5_000));
        assert.deepEqual(res, { status: 302, body: "moved" });
        assert.equal(srv.seen.length, 1);
        assert.equal(srv.seen[0].method, "POST");
        assert.equal(srv.seen[0].url, "/api/oauth/token?grant_type=authorization_code&code=c");
        assert.equal(srv.seen[0].headers["content-length"], "0");
        assert.equal(srv.seen[0].body, "");
      } finally {
        await srv.stop();
      }
    });

    test("identifies itself as satori-mcp-server with the package version", async () => {
      const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
        version: string;
      };
      // A fake request function: it records the options and answers 200 with
      // a minimal JSON body, so nothing goes over the network.
      let captured: RequestOptions | undefined;
      const send: RequestFunction = (options, callback) => {
        captured = options;
        const req = Object.assign(new EventEmitter(), {
          end: () => {
            const res = Object.assign(new PassThrough(), { statusCode: 200 });
            callback(res as unknown as IncomingMessage);
            res.end(JSON.stringify({ access_token: "t" }));
          },
        });
        return req as unknown as ClientRequest;
      };
      const url = new URL("https://app.example.com/api/oauth/token?grant_type=authorization_code&code=c");
      const res = await createTokenTransport(send)(url, AbortSignal.timeout(5_000));
      assert.deepEqual(res, { status: 200, body: JSON.stringify({ access_token: "t" }) });
      const userAgent = (captured?.headers as Record<string, string> | undefined)?.["User-Agent"];
      assert.equal(userAgent, `satori-mcp-server/${version}`);
      assert.ok(!userAgent.includes("satori-cli"), userAgent);
    });

    test("stops the request when the signal aborts", async () => {
      const srv = await tokenServer(() => {
        // never answers
      });
      try {
        const controller = new AbortController();
        // A short idle timeout, so a transport that ignores the signal fails
        // here in 2 s (TimeoutError, not AbortError) rather than after 60 s.
        const pending = createTokenTransport(httpRequest, 2_000)(srv.url, controller.signal);
        await waitFor(() => srv.seen.length > 0, "the server never got the request");
        controller.abort();
        await assert.rejects(pending, { name: "AbortError" });
        await waitFor(() => srv.closed() > 0, "the socket was left open");
      } finally {
        await srv.stop();
      }
    });

    test("gives up after its own idle timeout when the server goes quiet", async () => {
      const srv = await tokenServer(() => {
        // accepts the request and never answers
      });
      // Node's global agent has a 5 s socket timeout of its own. This agent has
      // none, so only the transport's idle timeout can end the request.
      const agent = new Agent();
      const send: RequestFunction = (options, callback) => httpRequest({ ...options, agent }, callback);
      let guard: NodeJS.Timeout | undefined;
      try {
        const pending = createTokenTransport(send, 50)(srv.url, new AbortController().signal);
        const outcome = await Promise.race([
          pending.then(
            () => "the request was answered",
            (err: Error) => err
          ),
          new Promise<string>((resolve) => {
            guard = setTimeout(() => resolve("no timeout after 2 seconds"), 2_000);
          }),
        ]);
        assert.ok(outcome instanceof Error, String(outcome));
        assert.equal(outcome.name, "TimeoutError");
        assert.equal(outcome.message, "The token request timed out.");
        // The socket is closed, not left open. Whether the server parsed the
        // request first depends on scheduling, so that isn't asserted.
        await waitFor(() => srv.closed() > 0, "the socket was left open");
      } finally {
        clearTimeout(guard);
        agent.destroy();
        await srv.stop();
      }
    });

    test("refuses an oversized response", async () => {
      const srv = await tokenServer((_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "t", padding: "x".repeat(70 * 1024) }));
      });
      try {
        await assert.rejects(createTokenTransport(httpRequest)(srv.url, AbortSignal.timeout(5_000)), /too large/);
      } finally {
        await srv.stop();
      }
    });
  });

  describe("group, dataset and data store request shapes", () => {
    // The tools that build these bodies are tested in admin-groups.test.ts and
    // admin-data.test.ts; the method, path, query and body each client method
    // puts on the wire are pinned here, against docs/satori_api_052026.yaml.
    function makeClient() {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
      return { client, calls };
    }
    const json = "application/json";

    test("directory groups: GET and PUT by id with no query, POST with ?accountId=, body DirectoryObjectInput (spec 6319-6509)", async () => {
      const { client, calls } = makeClient();
      const body = {
        name: "Analysts",
        description: "Analytics team",
        members: [
          { type: "USERNAME" as const, name: "person@example.com", email: "person@example.com" },
          { type: "IDP_GROUP" as const, name: "Data Team", provider: "OKTA" as const },
          { type: "DB_ROLE" as const, name: "reporting", dsType: "SNOWFLAKE" as const },
          { type: "DIRECTORY_GROUP" as const, name: "Contractors" },
        ],
      };
      await client.getGroup("group-1");
      await client.createGroup(body);
      await client.updateGroup("group-1", body);
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/directory/group/group-1", query: "", body: undefined, contentType: undefined },
        { method: "POST", path: "/api/v1/directory/group", query: `?accountId=${ACCOUNT}`, body, contentType: json },
        { method: "PUT", path: "/api/v1/directory/group/group-1", query: "", body, contentType: json },
      ]);
    });

    test("datasets: GET and PUT by id with no query, POST with ?accountId=, body DataSetInput (spec 5480-5686)", async () => {
      const { client, calls } = makeClient();
      const body = {
        name: "Sales",
        ownersIds: ["owner-1"],
        approvers: [{ type: "USER" as const, id: "approver-1" }, { type: "MANAGER" as const }],
        includeLocations: [{ dataStoreId: "store-1", locationPath: [{ name: "sales", type: "DATABASE" as const }] }],
        excludeLocations: [],
        customPolicy: { priority: 100, rulesYaml: "rules: []" },
        defaultSecurityPolicies: { defaultSecurityPolicyIds: ["policy-1"] },
      };
      await client.getDataset("ds-1");
      await client.createDataset(body);
      await client.updateDataset("ds-1", body);
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/dataset/ds-1", query: "", body: undefined, contentType: undefined },
        { method: "POST", path: "/api/v1/dataset", query: `?accountId=${ACCOUNT}`, body, contentType: json },
        { method: "PUT", path: "/api/v1/dataset/ds-1", query: "", body, contentType: json },
      ]);
    });

    test("data stores: GET and PUT by id with no query, POST with ?accountId=, body DataStoreInput (spec 5933-6097, 6163-6252)", async () => {
      const { client, calls } = makeClient();
      const body = {
        name: "Warehouse",
        hostname: "warehouse.db.example.com",
        type: "POSTGRESQL" as const,
        originPort: 5432,
        networkPolicy: { allowedRules: [{ ipRanges: [{ ipRange: "203.0.113.0/24" }] }] },
        satoriAuthSettings: { enabled: true },
      };
      await client.getDataStore("store-1");
      await client.createDataStore(body);
      await client.updateDataStore("store-1", body);
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/datastore/store-1", query: "", body: undefined, contentType: undefined },
        { method: "POST", path: "/api/v1/datastore", query: `?accountId=${ACCOUNT}`, body, contentType: json },
        { method: "PUT", path: "/api/v1/datastore/store-1", query: "", body, contentType: json },
      ]);
    });
  });

  describe("dataset data policy lookup", () => {
    test("a user token rejected on the dataset falls back to the service account", async () => {
      const calls = stubFetch((url, init) => {
        if (url === `${BASE}/api/authentication/token`) {
          return jsonResponse({ token: "sa-fallback-token", expiresIn: 3600 });
        }
        const auth = (init?.headers as Record<string, string>).Authorization;
        if (auth === "Bearer user-tok") return jsonResponse({ status: "fail" }, 401);
        return jsonResponse({ id: "ds-1", dataPolicyId: "policy-9" });
      });
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        serviceAccountId: "sa-id",
        serviceAccountKey: "sa-key",
      });
      client.setUserToken("user-tok");

      assert.equal(await client.getDatasetDataPolicyId("ds-1"), "policy-9");
      const datasetCalls = calls.filter((c) => c.url.startsWith(`${BASE}/api/v1/dataset/ds-1`));
      assert.deepEqual(datasetCalls.map(authHeader), ["Bearer user-tok", "Bearer sa-fallback-token"]);
    });

    test("without a service account the 401 surfaces with configuration guidance", async () => {
      stubFetch(() => jsonResponse({ status: "fail" }, 401));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "user-tok" });
      await assert.rejects(
        client.getDatasetDataPolicyId("ds-1"),
        /401[\s\S]*SATORI_SERVICE_ACCOUNT_ID/
      );
    });

    test("without a service account, a user token's 404 surfaces as it is: the advice is for a refused read", async () => {
      stubFetch(() => jsonResponse({ message: "not found" }, 404));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "user-tok" });
      await assert.rejects(client.getDatasetDataPolicyId("ds-x"), (err: Error) => {
        assert.match(err.message, /^Satori API error 404 on GET \/api\/v1\/dataset\/ds-x/);
        assert.doesNotMatch(err.message, /SATORI_SERVICE_ACCOUNT_ID|user tokens|user sign-in/);
        return true;
      });
    });

    test("signed in as the service account, a failed read surfaces as it is, without the user-token advice", async () => {
      stubFetch((url) => {
        if (url === `${BASE}/api/authentication/token`) return jsonResponse({ token: randomUUID(), expiresIn: 3600 });
        return jsonResponse({ message: "not found" }, 404);
      });
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        serviceAccountId: randomUUID(),
        serviceAccountKey: randomUUID(),
      });
      await assert.rejects(client.getDatasetDataPolicyId("ds-x"), (err: Error) => {
        assert.match(err.message, /404 on GET \/api\/v1\/dataset\/ds-x/);
        assert.doesNotMatch(err.message, /SATORI_SERVICE_ACCOUNT_ID|user tokens/);
        return true;
      });
    });
  });
  describe("access request tracking", () => {
    test("records when this session requested access, and a new login clears it", () => {
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
      assert.equal(client.msSinceAccessRequested("ds-1"), null);

      client.noteAccessRequested("ds-1");
      const since = client.msSinceAccessRequested("ds-1");
      assert.ok(since !== null && since >= 0 && since < 1_000);

      client.setUserToken("someone-else");
      assert.equal(client.msSinceAccessRequested("ds-1"), null);
    });
  });

  describe("request paths", () => {
    test("api`` encodes each interpolated value as exactly one segment", () => {
      assert.equal(api`/api/v1/dataset/${"a/b?c#d e"}/x`, "/api/v1/dataset/a%2Fb%3Fc%23d%20e/x");
      assert.equal(api`/api/v1/dataset/${"%2e%2e"}`, "/api/v1/dataset/%252e%252e");
      assert.equal(api`/api/v1/dataset/${"..\\..\\users"}`, "/api/v1/dataset/..%5C..%5Cusers");
      assert.equal(api`/api/users/me/profile`, "/api/users/me/profile");
    });

    test("pathSegment rejects values that would change the request's shape", () => {
      for (const bad of ["", ".", "..", "a\nb", "x".repeat(257), undefined, null, {}]) {
        assert.throws(() => pathSegment(bad), /Invalid identifier/, JSON.stringify(bad));
      }
      // Control characters: C0, DEL and C1 (NEL among them), as the docs and the error say.
      for (const ctl of ["\u0000", "\u0007", "\u001f", "\u007f", "\u0080", "\u0085", "\u009f"]) {
        assert.throws(() => pathSegment(`a${ctl}b`), /control characters are not allowed/, JSON.stringify(ctl));
      }
      // Line separators and a non-breaking space aren't control characters: they are encoded in the one segment.
      assert.equal(pathSegment("a b"), "a%E2%80%A8b");
      assert.equal(pathSegment("a b"), "a%E2%80%A9b");
      assert.equal(pathSegment("a b"), "a%C2%A0b");
      assert.equal(pathSegment("ds-1"), "ds-1");
      assert.equal(pathSegment(42), "42");
    });

    test("a traversal attempt stays inside its own path segment", async () => {
      const calls = stubFetch(() => jsonResponse({ id: "x" }));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
      await client.getDataset("../../users/U1/database-credentials?withPassword=true#");
      assert.equal(calls.length, 1);
      const url = new URL(calls[0].url);
      assert.equal(url.origin, BASE);
      assert.equal(
        url.pathname,
        "/api/v1/dataset/..%2F..%2Fusers%2FU1%2Fdatabase-credentials%3FwithPassword%3Dtrue%23"
      );
      assert.equal(url.search, "");
    });

    test("'..' never reaches the network", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
      await assert.rejects(client.deleteDataset(".."), /Invalid identifier/);
      await assert.rejects(client.cancelAccessRequest(""), /Invalid identifier/);
      assert.equal(calls.length, 0);
    });

    test("the URL backstop refuses a raw path that leaves the configured host or path", async () => {
      // Every client method builds its path with api``; a raw string stands in
      // for a caller that doesn't, which only the backstop then stops.
      const calls = stubFetch(() => jsonResponse({}));
      const rawRequest = (client: SatoriClient, path: string) =>
        (client as unknown as { request(path: string): Promise<unknown> }).request(path);
      const userToken = randomUUID();
      const atRoot = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken });
      const underPath = new SatoriClient({ baseUrl: `${BASE}/satori`, accountId: ACCOUNT, userToken });
      const refused: Array<[SatoriClient, string]> = [
        [atRoot, "@evil.example.net/api/x"], // becomes userinfo: the host is evil.example.net
        [atRoot, ".evil.example.net/api/x"], // extends the host name
        [atRoot, ":8443/api/x"], // another port
        [atRoot, "/api/v1/dataset/../../users"], // dot segments
        [atRoot, "/api/v1/dataset/%2e%2e/users"], // encoded dot segment
        [atRoot, "/api\\users"], // a backslash is read as a slash
        [atRoot, "/api/users/u1/database-credentials?withPassword=true"],
        [atRoot, "/api/x#fragment"],
        [atRoot, " /api/x"], // no leading slash, and the URL can't be parsed
        [atRoot, "%2Fapi/x"], // no leading slash, and the URL can't be parsed
        [underPath, "/../api/x"], // leaves the base path
        [underPath, "x/api/users"], // no leading slash: /satorix/api/users
        [underPath, "-admin/api/users"], // no leading slash: /satori-admin/api/users
      ];
      for (const [client, path] of refused) {
        await assert.rejects(rawRequest(client, path), (err: Error) => {
          assert.equal(err.message, `Refusing to call an unexpected URL for GET ${path}.`);
          return true;
        });
      }
      assert.equal(calls.length, 0, "nothing is sent for a refused path");

      // A plain path is still sent, under the base path.
      await rawRequest(underPath, "/api/accounts/x");
      assert.deepEqual(
        calls.map((c) => c.url),
        [`${BASE}/satori/api/accounts/x`]
      );
    });

    test("requests refuse redirects and carry an abort signal", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
      await client.getDataset("ds-1");
      assert.equal(calls[0].init?.redirect, "error");
      assert.ok(calls[0].init?.signal instanceof AbortSignal);
    });

    test("a cancelled MCP request cancels its API call", async () => {
      stubFetch((_url, init) => {
        if (init?.signal?.aborted) throw init.signal.reason;
        return jsonResponse({});
      });
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
      const controller = new AbortController();
      controller.abort();
      await assert.rejects(
        requestContext.run({ signal: controller.signal }, () => client.getDataset("ds-1")),
        /GET \/api\/v1\/dataset\/ds-1 was cancelled\.$/
      );
      await assert.rejects(
        requestContext.run({ signal: controller.signal }, () => client.deleteDataset("ds-1")),
        /was cancelled\. The change may already have been applied/
      );
    });
  });

  describe("network failures", () => {
    const MAY_HAVE_APPLIED = " The change may already have been applied; check before retrying.";
    const client = () => new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
    const dataset = (name: string) => ({ name, ownersIds: [], includeLocations: [], excludeLocations: [] });
    /** A 200 (or other status) whose body breaks off after its first characters, as a dropped connection does. */
    const brokenBody = (status = 200) =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"id": "'));
            controller.error(new TypeError("terminated"));
          },
        }),
        { status, headers: { "content-type": "application/json" } }
      );

    test("a write whose request fails on the network says it may have been applied", async () => {
      stubFetch(() => {
        throw new TypeError("fetch failed");
      });
      await assert.rejects(client().createDataset(dataset("sales")), (err: Error) => {
        assert.equal(err.message, `Satori API POST /api/v1/dataset failed (fetch failed).${MAY_HAVE_APPLIED}`);
        return true;
      });
      await assert.rejects(client().deleteDataset("ds-1"), { message: `Satori API DELETE /api/v1/dataset/ds-1 failed (fetch failed).${MAY_HAVE_APPLIED}` });
    });

    test("so does a write whose answer arrived but couldn't be read", async () => {
      stubFetch(() => brokenBody());
      await assert.rejects(client().updateDataset("ds-1", dataset("sales")), {
        message: `Satori API PUT /api/v1/dataset/ds-1 failed (terminated).${MAY_HAVE_APPLIED}`,
      });
      // A CSV export's body is read the same way.
      stubFetch(() => new Response(new ReadableStream({ start: (c) => c.error(new TypeError("terminated")) }), { headers: { "content-type": "text/csv" } }));
      await assert.rejects(client().exportAccessRules(), { message: "Satori API GET /api/export/data-access-rule-overview failed (terminated)." });
    });

    test("against a server that takes the write, answers 200 and drops the connection mid-body", async () => {
      globalThis.fetch = realFetch;
      const server = await localServer((_req, res) => {
        res.writeHead(200, { "content-type": "application/json", "content-length": "1000" });
        res.write('{"id": "');
        setImmediate(() => res.socket?.destroy());
      });
      try {
        const local = new SatoriClient({ baseUrl: server.origin, accountId: ACCOUNT, userToken: randomUUID() });
        await assert.rejects(local.createDataset(dataset("sales")), (err: Error) => {
          assert.match(err.message, /^Satori API POST \/api\/v1\/dataset failed \(.+\)\. The change may already have been applied; check before retrying\.$/);
          return true;
        });
        assert.deepEqual(server.seen.map((r) => r.method), ["POST"]);
      } finally {
        await server.stop();
      }
    });

    test("a read that fails on the network, and an HTTP error status, get no such warning", async () => {
      stubFetch(() => {
        throw new TypeError("fetch failed");
      });
      await assert.rejects(client().getDataset("ds-1"), { message: "Satori API GET /api/v1/dataset/ds-1 failed (fetch failed)." });
      stubFetch(() => brokenBody());
      await assert.rejects(client().getDataset("ds-1"), { message: "Satori API GET /api/v1/dataset/ds-1 failed (terminated)." });
      // The status says the write was refused; an error body that can't be read only loses its detail.
      stubFetch(() => jsonResponse({ message: "name is required" }, 400));
      await assert.rejects(client().createDataset(dataset("")), { message: "Satori API error 400 on POST /api/v1/dataset: name is required" });
      stubFetch(() => brokenBody(400));
      await assert.rejects(client().createDataset(dataset("")), { message: "Satori API error 400 on POST /api/v1/dataset" });
    });

    test("a request refused before it is sent gets no such warning", async () => {
      const calls = stubFetch(() => jsonResponse({}));
      const broken = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: `${randomUUID()}\nx` });
      await assert.rejects(broken.createDataset(dataset("sales")), (err: Error) => {
        assert.match(err.message, /^The Satori bearer token contains characters that can't be sent in an HTTP header/);
        assert.doesNotMatch(err.message, /may already have been applied/);
        return true;
      });
      assert.equal(calls.length, 0);
    });
  });

  describe("write request shapes", () => {
    // The tools that make these calls are tested against a fake client, so the
    // method, path, query and body sent on the wire are pinned here, against
    // docs/satori_api_052026.yaml.
    function makeClient() {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
      return { client, calls };
    }

    test("rule updates PUT the rule to its own path, with no query string (spec 8069, 8249, 8644)", async () => {
      const { client, calls } = makeClient();
      const body = {
        accessLevel: "READ_ONLY",
        timeLimit: { shouldExpire: true, expiration: "2026-12-31T00:00:00.000Z" },
      };
      await client.updateInstantAccessRule("rule-1", body);
      await client.updateAccessRequestRule("rule-2", body);
      await client.updateSelfServiceRule("rule-3", body);
      assert.deepEqual(calls.map(sentRequest), [
        { method: "PUT", path: "/api/v1/data-access-rule/instant-access/rule-1", query: "", body, contentType: "application/json" },
        { method: "PUT", path: "/api/v1/data-access-rule/access-request/rule-2", query: "", body, contentType: "application/json" },
        { method: "PUT", path: "/api/v1/data-access-rule/self-service/rule-3", query: "", body, contentType: "application/json" },
      ]);
    });

    test("revoking instant access DELETEs the rule, with no query string or body (spec 8104)", async () => {
      const { client, calls } = makeClient();
      await client.deleteInstantAccessRule("rule-1");
      assert.deepEqual(calls.map(sentRequest), [
        { method: "DELETE", path: "/api/v1/data-access-rule/instant-access/rule-1", query: "", body: undefined, contentType: undefined },
      ]);
    });

    test("creating a service account POSTs ApiIdentityInput { accountId, description } (spec 539-552, 9180-9190)", async () => {
      const { client, calls } = makeClient();
      await client.createServiceAccount("Reporting agent");
      assert.deepEqual(calls.map(sentRequest), [
        {
          method: "POST",
          path: "/api/service-accounts",
          query: "",
          body: { accountId: ACCOUNT, description: "Reporting agent" },
          contentType: "application/json",
        },
      ]);
    });

    test("resetting a service account key is a POST with no body (spec 598-629)", async () => {
      const { client, calls } = makeClient();
      await client.resetServiceAccountKey("sa-1");
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path: "/api/service-accounts/sa-1/reset-api-key", query: "", body: undefined, contentType: undefined },
      ]);
    });

    test("reject and cancel DELETE the request with DeleteAccessRequestInput { rejectionNote } (spec 899-927, 9370-9374)", async () => {
      const { client, calls } = makeClient();
      await client.rejectAccessRequest("req-1", { note: "Not approved for this project" });
      await client.cancelAccessRequest("req-2", "No longer needed");
      await client.rejectAccessRequest("req-3");
      await client.cancelAccessRequest("req-4");
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "DELETE", path: "/api/data-access-request/req-1", query: "", body: { rejectionNote: "Not approved for this project" }, contentType: json },
        { method: "DELETE", path: "/api/data-access-request/req-2", query: "", body: { rejectionNote: "No longer needed" }, contentType: json },
        // Without a note there is no body at all.
        { method: "DELETE", path: "/api/data-access-request/req-3", query: "", body: undefined, contentType: undefined },
        { method: "DELETE", path: "/api/data-access-request/req-4", query: "", body: undefined, contentType: undefined },
      ]);
    });
  });

  describe("inventory and taxonomy request shapes", () => {
    // Pinned against docs/satori_api_052026.yaml: query names, required
    // parameters and bodies of the inventory and custom-taxonomy calls.
    function makeClient() {
      const calls = stubFetch(() => jsonResponse({}));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
      return { client, calls };
    }

    test("asset search sends the spec's names, each array as a repeated parameter", async () => {
      const { client, calls } = makeClient();
      await client.searchAssets({
        search: "email",
        dataStoreId: ["ds-1", "ds-2"],
        datasetId: ["dset-1"],
        tag: ["EMAIL", "PHONE_NUMBER"],
        category: ["pii"],
        assetType: ["COLUMN", "VIEW"],
        page: 0,
        pageSize: 25,
      });
      await client.searchAssets();
      assert.deepEqual(calls.map(sentRequest), [
        {
          method: "GET",
          path: `/api/v1/asset/${ACCOUNT}/search`,
          query:
            "?search=email&dataStoreId=ds-1&dataStoreId=ds-2&datasetId=dset-1&tag=EMAIL&tag=PHONE_NUMBER" +
            "&category=pii&assetType=COLUMN&assetType=VIEW&page=0&pageSize=25",
          body: undefined,
          contentType: undefined,
        },
        { method: "GET", path: `/api/v1/asset/${ACCOUNT}/search`, query: "", body: undefined, contentType: undefined },
      ]);
    });

    test("asset search never forwards names the spec doesn't have", async () => {
      // Satori ignores unknown names, so a filter sent under one would leave
      // the results unfiltered without saying so.
      const { client, calls } = makeClient();
      await client.searchAssets({ tags: ["EMAIL"], categories: ["pii"], dataStoreIds: ["ds-1"] } as never);
      assert.equal(sentRequest(calls[0]).query, "");
    });

    test("direct children send the required dataStoreId, and parentId when given", async () => {
      const { client, calls } = makeClient();
      await client.getAssetChildren({ dataStoreId: "ds-1" });
      await client.getAssetChildren({ dataStoreId: "ds-1", parentId: "asset-1", page: 2, pageSize: 50 });
      assert.deepEqual(
        calls.map((c) => [sentRequest(c).method, sentRequest(c).path, sentRequest(c).query]),
        [
          ["GET", `/api/v1/asset/${ACCOUNT}/direct-children`, "?dataStoreId=ds-1"],
          ["GET", `/api/v1/asset/${ACCOUNT}/direct-children`, "?dataStoreId=ds-1&parentId=asset-1&page=2&pageSize=50"],
        ]
      );
    });

    test("direct children send calculateTotalCount only when given (spec 4614-4700)", async () => {
      const { client, calls } = makeClient();
      await client.getAssetChildren({ dataStoreId: "ds-1", parentId: "t-1", pageSize: 100, calculateTotalCount: true });
      await client.getAssetChildren({ dataStoreId: "ds-1", calculateTotalCount: false });
      assert.deepEqual(
        calls.map((c) => sentRequest(c).query),
        ["?dataStoreId=ds-1&parentId=t-1&pageSize=100&calculateTotalCount=true", "?dataStoreId=ds-1&calculateTotalCount=false"]
      );
    });

    test("direct children without a dataStoreId are refused before anything is sent", async () => {
      const { client, calls } = makeClient();
      await assert.rejects(client.getAssetChildren({ dataStoreId: "" }), /dataStoreId is required/);
      await assert.rejects(client.getAssetChildren({ parentId: "asset-1" } as never), /dataStoreId is required/);
      assert.equal(calls.length, 0);
    });

    test("the custom taxonomy is read with accountId only: the endpoint has no paging", async () => {
      const { client, calls } = makeClient();
      await (client.getCustomTaxonomy as (params?: unknown) => Promise<unknown>)({ page: 2, pageSize: 10 });
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/taxonomy/custom", query: `?accountId=${ACCOUNT}`, body: undefined, contentType: undefined },
      ]);
    });

    test("creating a category or classifier POSTs its input with the required accountId", async () => {
      const { client, calls } = makeClient();
      const category = { name: "Finance", description: "Financial data", parentNode: "cat-0", color: "#FF5733" };
      const classifier = {
        name: "Customer ID",
        parentNode: "cat-1",
        scope: {
          datasetIds: ["dset-1"],
          includeLocations: [{ dataStoreId: "ds-1", locationPath: [{ name: "sales", type: "DATABASE" as const }, { name: "public" }] }],
        },
        config: {
          type: "CUSTOM" as const,
          fieldNamePattern: "^cust_",
          fieldType: "TEXT" as const,
          values: { values: ["CUST-1"], caseInsensitive: true, regex: false },
          additionalSatoriCategoriesToTag: ["pii"],
        },
      };
      await client.createCustomCategory(category);
      await client.createCustomClassifier(classifier);
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path: "/api/v1/taxonomy/custom/category", query: `?accountId=${ACCOUNT}`, body: category, contentType: json },
        { method: "POST", path: "/api/v1/taxonomy/custom/classifier", query: `?accountId=${ACCOUNT}`, body: classifier, contentType: json },
      ]);
    });

    test("updates PUT to the node's own path and deletes send no query; only the Satori removal names the account", async () => {
      const { client, calls } = makeClient();
      await client.updateCustomCategory("cat-1", { name: "Finance" });
      await client.updateCustomClassifier("cls-1", { name: "Customer ID", config: { type: "NON_AUTOMATIC" } });
      await client.deleteCustomTaxonomyNode("cls-1");
      await client.removeCustomClassifierFromLocations("cls-1");
      await client.removeSatoriClassifierFromLocations("EMAIL");
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "PUT", path: "/api/v1/taxonomy/custom/category/cat-1", query: "", body: { name: "Finance" }, contentType: json },
        {
          method: "PUT",
          path: "/api/v1/taxonomy/custom/classifier/cls-1",
          query: "",
          body: { name: "Customer ID", config: { type: "NON_AUTOMATIC" } },
          contentType: json,
        },
        { method: "DELETE", path: "/api/v1/taxonomy/custom/cls-1", query: "", body: undefined, contentType: undefined },
        { method: "DELETE", path: "/api/v1/taxonomy/custom/remove-from-locations/cls-1", query: "", body: undefined, contentType: undefined },
        {
          method: "DELETE",
          path: "/api/v1/taxonomy/satori/remove-from-locations/EMAIL",
          query: `?accountId=${ACCOUNT}`,
          body: undefined,
          contentType: undefined,
        },
      ]);
    });
  });

  describe("access rule, security policy and masking request shapes", () => {
    // Pinned against docs/satori_api_052026.yaml: only the spec's query
    // parameters for each endpoint, under the spec's names.
    function makeClient() {
      const calls = stubFetch(() => jsonResponse({ records: [], count: 0 }));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
      return { client, calls };
    }

    test("listAccessRules sends datasetId and type as repeated keys, never parentId (spec 8308-8422)", async () => {
      const { client, calls } = makeClient();
      await client.listAccessRules({ datasetId: ["ds-1"], type: ["SELF_SERVICE", "ACCESS_REQUEST"], page: 0, pageSize: 20 });
      await client.listAccessRules({ datasetId: ["ds-1"] });
      // A field the spec doesn't have is not passed through.
      await client.listAccessRules({ datasetId: ["ds-2"], parentId: "ds-2" } as unknown as Parameters<SatoriClient["listAccessRules"]>[0]);
      assert.deepEqual(calls.map(sentRequest), [
        {
          method: "GET",
          path: "/api/v1/data-access-rule",
          query: `?accountId=${ACCOUNT}&datasetId=ds-1&type=SELF_SERVICE&type=ACCESS_REQUEST&page=0&pageSize=20`,
          body: undefined,
          contentType: undefined,
        },
        { method: "GET", path: "/api/v1/data-access-rule", query: `?accountId=${ACCOUNT}&datasetId=ds-1`, body: undefined, contentType: undefined },
        { method: "GET", path: "/api/v1/data-access-rule", query: `?accountId=${ACCOUNT}&datasetId=ds-2`, body: undefined, contentType: undefined },
      ]);
    });

    test("listSecurityPolicies sends only accountId: the endpoint has no paging or search (spec 3924-3961)", async () => {
      const { client, calls } = makeClient();
      await client.listSecurityPolicies();
      // Old callers' paging and search arguments are not passed through.
      await (client.listSecurityPolicies as unknown as (p: unknown) => Promise<unknown>)({ page: 1, pageSize: 10, search: "pii" });
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/security-policies", query: `?accountId=${ACCOUNT}`, body: undefined, contentType: undefined },
        { method: "GET", path: "/api/v1/security-policies", query: `?accountId=${ACCOUNT}`, body: undefined, contentType: undefined },
      ]);
    });

    test("listMaskingProfiles sends accountId, page and pageSize and nothing else (spec 3484-3538)", async () => {
      const { client, calls } = makeClient();
      await client.listMaskingProfiles({ page: 0, pageSize: 20 });
      await client.listMaskingProfiles();
      await client.listMaskingProfiles({ page: 1, parentId: "x" } as unknown as Parameters<SatoriClient["listMaskingProfiles"]>[0]);
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/masking", query: `?accountId=${ACCOUNT}&page=0&pageSize=20`, body: undefined, contentType: undefined },
        { method: "GET", path: "/api/v1/masking", query: `?accountId=${ACCOUNT}`, body: undefined, contentType: undefined },
        { method: "GET", path: "/api/v1/masking", query: `?accountId=${ACCOUNT}&page=1`, body: undefined, contentType: undefined },
      ]);
    });

    test("listMaskingTemplates sends no query parameters, accountId included (spec 3573-3595)", async () => {
      const { client, calls } = makeClient();
      await client.listMaskingTemplates();
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/masking/templates", query: "", body: undefined, contentType: undefined },
      ]);
    });

    test("a security policy ID that names the statistics endpoint is refused before any request", async () => {
      // GET /api/v1/security-policies/statistics has the shape of /api/v1/security-policies/{id}.
      const { client, calls } = makeClient();
      for (const id of ["statistics", "Statistics", "STATISTICS"]) {
        await assert.rejects(client.getSecurityPolicy(id), /Invalid security policy ID.*admin_list_security_policies/);
        await assert.rejects(client.updateSecurityPolicy(id, { name: "x" }), /Invalid security policy ID/);
        await assert.rejects(client.deleteSecurityPolicy(id), /Invalid security policy ID/);
      }
      assert.equal(calls.length, 0);
      // Other IDs, including ones that only contain the word, are sent as before.
      await client.getSecurityPolicy("policy-statistics");
      await client.deleteSecurityPolicy("policy-1");
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/security-policies/policy-statistics", query: "", body: undefined, contentType: undefined },
        { method: "DELETE", path: "/api/v1/security-policies/policy-1", query: "", body: undefined, contentType: undefined },
      ]);
    });

    test("security policy writes: POST with ?accountId=, PUT and DELETE by id, force only when given (spec 3819-3961)", async () => {
      const { client, calls } = makeClient();
      const body = {
        name: "Contacts",
        profiles: {
          masking: {
            active: true,
            rules: [{ active: true, maskingAction: { type: "APPLY_MASKING_PROFILE", maskingProfileId: "profile-1" } }],
          },
        },
      };
      await client.createSecurityPolicy(body);
      await client.updateSecurityPolicy("policy-1", body);
      await client.deleteSecurityPolicy("policy-1");
      await client.deleteSecurityPolicy("policy-1", { force: true });
      await client.deleteSecurityPolicy("policy-1", {});
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path: "/api/v1/security-policies", query: `?accountId=${ACCOUNT}`, body, contentType: json },
        { method: "PUT", path: "/api/v1/security-policies/policy-1", query: "", body, contentType: json },
        { method: "DELETE", path: "/api/v1/security-policies/policy-1", query: "", body: undefined, contentType: undefined },
        { method: "DELETE", path: "/api/v1/security-policies/policy-1", query: "?force=true", body: undefined, contentType: undefined },
        { method: "DELETE", path: "/api/v1/security-policies/policy-1", query: "", body: undefined, contentType: undefined },
      ]);
    });

    test("masking profile writes: POST with ?accountId=, PUT by id with no query, body MaskProfileInput (spec 3394-3572)", async () => {
      const { client, calls } = makeClient();
      const body = {
        name: "Contacts",
        description: "Masks contact details",
        maskConfigs: [
          { tag: "EMAIL", type: "EMAIL_PREFIX" as const },
          { tag: "PHONE_NUMBER", type: "REPLACE_CHAR" as const, replacement: "*", continueWith: { type: "HASH" as const } },
        ],
      };
      await client.createMaskingProfile(body);
      await client.updateMaskingProfile("profile-1", body);
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path: "/api/v1/masking", query: `?accountId=${ACCOUNT}`, body, contentType: json },
        { method: "PUT", path: "/api/v1/masking/profile-1", query: "", body, contentType: json },
      ]);
    });

    test("a masking profile ID that names the templates endpoint is refused before any request", async () => {
      // GET /api/v1/masking/templates has the shape of /api/v1/masking/{id}.
      const { client, calls } = makeClient();
      for (const id of ["templates", "Templates"]) {
        await assert.rejects(client.getMaskingProfile(id), /Invalid masking profile ID.*admin_list_masking_profiles/);
        await assert.rejects(client.updateMaskingProfile(id, { name: "x", maskConfigs: [] }), /Invalid masking profile ID/);
        await assert.rejects(client.deleteMaskingProfile(id), /Invalid masking profile ID/);
      }
      assert.equal(calls.length, 0);
      await client.getMaskingProfile("profile-templates");
      assert.deepEqual(calls.map(sentRequest), [
        { method: "GET", path: "/api/v1/masking/profile-templates", query: "", body: undefined, contentType: undefined },
      ]);
    });
  });

  describe("access request, user and identity provider request shapes", () => {
    // Pinned against docs/satori_api_052026.yaml: the spec's names for each
    // endpoint, and nothing a caller passes beyond them.
    function makeClient() {
      const calls = stubFetch(() => jsonResponse({ records: [], count: 0 }));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
      return { client, calls };
    }
    const json = "application/json";
    const get = (path: string, query: string) => ({ method: "GET", path, query, body: undefined, contentType: undefined });

    test("rule history: an empty nextPageToken on the first page, then the token alone (spec 8423-8520)", async () => {
      const { client, calls } = makeClient();
      const token = randomUUID();
      await client.getAccessRuleHistory();
      await client.getAccessRuleHistory({ from: 1000, to: 2000, performedBy: ["a@example.com", "b@example.com"], pageSize: 20 });
      await client.getAccessRuleHistory({ page: 0, pageSize: 20 });
      await client.getAccessRuleHistory({ pageSize: 20, nextPageToken: token });
      // The token says which page comes next, so page isn't sent with it.
      await client.getAccessRuleHistory({ page: 3, pageSize: 20, nextPageToken: token });
      // An empty token marks the first page, so a later page by number goes without one.
      await client.getAccessRuleHistory({ page: 2, search: "x" } as unknown as Parameters<SatoriClient["getAccessRuleHistory"]>[0]);
      await client.getAccessRuleHistory({ page: 2, nextPageToken: "" });
      const h = "/api/v1/data-access-rule/history";
      assert.deepEqual(calls.map(sentRequest), [
        get(h, `?accountId=${ACCOUNT}&nextPageToken=`),
        get(
          h,
          `?accountId=${ACCOUNT}&pageSize=20&from=1000&to=2000&performedBy=a%40example.com&performedBy=b%40example.com&nextPageToken=`
        ),
        get(h, `?accountId=${ACCOUNT}&page=0&pageSize=20&nextPageToken=`),
        get(h, `?accountId=${ACCOUNT}&pageSize=20&nextPageToken=${token}`),
        get(h, `?accountId=${ACCOUNT}&pageSize=20&nextPageToken=${token}`),
        get(h, `?accountId=${ACCOUNT}&page=2`),
        get(h, `?accountId=${ACCOUNT}&page=2`),
      ]);
    });

    test("one dataset's requests: GET /api/data-access-request with parentId and paging, no accountId (spec 928-984)", async () => {
      const { client, calls } = makeClient();
      await client.listDatasetAccessRequests({ parentId: "policy-1", page: 1, pageSize: 50, search: "finance" });
      await client.listDatasetAccessRequests({ parentId: "policy-1", datasetId: "ds-1" } as unknown as Parameters<
        SatoriClient["listDatasetAccessRequests"]
      >[0]);
      assert.deepEqual(calls.map(sentRequest), [
        get("/api/data-access-request", "?parentId=policy-1&page=1&pageSize=50&search=finance"),
        get("/api/data-access-request", "?parentId=policy-1"),
      ]);
    });

    test("account requests: by-account-id takes search, filters and paging, nothing else (spec 985-1083)", async () => {
      const { client, calls } = makeClient();
      await client.getAllAccessRequests();
      await client.getAllAccessRequests({ search: "finance", page: 2, pageSize: 100 });
      await client.getAllAccessRequests({ identity: ["me@example.com"], identityType: ["USER"], datasetId: ["ds-1"] });
      await client.getAllAccessRequests({ parentId: "p" } as unknown as Parameters<SatoriClient["getAllAccessRequests"]>[0]);
      assert.deepEqual(calls.map(sentRequest), [
        get("/api/data-access-request/by-account-id", `?accountId=${ACCOUNT}`),
        get("/api/data-access-request/by-account-id", `?accountId=${ACCOUNT}&search=finance&page=2&pageSize=100`),
        get(
          "/api/data-access-request/by-account-id",
          `?accountId=${ACCOUNT}&identity=me%40example.com&identityType=USER&datasetId=ds-1`
        ),
        get("/api/data-access-request/by-account-id", `?accountId=${ACCOUNT}`),
      ]);
    });

    test("identity providers: list with search and paging (spec 3132-3189), get by id with no query", async () => {
      const { client, calls } = makeClient();
      await client.listIdentityProviders();
      await client.listIdentityProviders({ search: "azure", page: 1, pageSize: 25 });
      await client.listIdentityProviders({ dataStoreId: "store-1" });
      await client.getIdentityProvider("idp-1");
      assert.deepEqual(calls.map(sentRequest), [
        get("/api/identity-providers", `?accountId=${ACCOUNT}`),
        get("/api/identity-providers", `?accountId=${ACCOUNT}&search=azure&page=1&pageSize=25`),
        get("/api/identity-providers", `?accountId=${ACCOUNT}&dataStoreId=store-1`),
        get("/api/identity-providers/idp-1", ""),
      ]);
    });

    test("data store access details take paging and userId (spec 5872-5932)", async () => {
      const { client, calls } = makeClient();
      await client.getDataStoreAccessDetails();
      await client.getDataStoreAccessDetails({ page: 1, pageSize: 100 });
      await client.getDataStoreAccessDetails({ userId: "user-1", search: "x" } as unknown as Parameters<
        SatoriClient["getDataStoreAccessDetails"]
      >[0]);
      assert.deepEqual(calls.map(sentRequest), [
        get("/api/v1/dataset/access-details-dbs", `?accountId=${ACCOUNT}`),
        get("/api/v1/dataset/access-details-dbs", `?accountId=${ACCOUNT}&page=1&pageSize=100`),
        get("/api/v1/dataset/access-details-dbs", `?accountId=${ACCOUNT}&userId=user-1`),
      ]);
    });

    test("a profile update PUTs UserProfileInput with both names and nothing else (spec 4469-4503, 11117-11128)", async () => {
      const { client, calls } = makeClient();
      await client.updateUserProfile("user-1", { firstName: "Test", lastName: "User" });
      await client.updateUserProfile("user-1", { firstName: "Test", lastName: "User", email: "x" } as unknown as {
        firstName: string;
        lastName: string;
      });
      const put = { method: "PUT", path: "/api/users/user-1/profile", query: "", body: { firstName: "Test", lastName: "User" }, contentType: json };
      assert.deepEqual(calls.map(sentRequest), [put, put]);
    });

    test("access settings PUT AccessSettingsDto with a value and a timeframe (spec 4399-4431, 8882-8908)", async () => {
      const { client, calls } = makeClient();
      await client.updateUserAccessSettings("user-1", { temporaryCredentialsExpirationTime: { value: 8, timeframe: "Hours" } });
      await client.updateUserAccessSettings("user-1", {
        temporaryCredentialsExpirationTime: { value: 2, timeframe: "Days", description: "old" },
      } as unknown as Parameters<SatoriClient["updateUserAccessSettings"]>[1]);
      assert.deepEqual(calls.map(sentRequest), [
        {
          method: "PUT",
          path: "/api/users/user-1/access-settings",
          query: "",
          body: { temporaryCredentialsExpirationTime: { value: 8, timeframe: "Hours" } },
          contentType: json,
        },
        {
          method: "PUT",
          path: "/api/users/user-1/access-settings",
          query: "",
          body: { temporaryCredentialsExpirationTime: { value: 2, timeframe: "Days" } },
          contentType: json,
        },
      ]);
    });

    test("deleting a group sends force only when it is given (spec 6481-6509)", async () => {
      const { client, calls } = makeClient();
      await client.deleteGroup("group-1");
      await client.deleteGroup("group-1", true);
      await client.deleteGroup("group-1", false);
      const del = (query: string) => ({ method: "DELETE", path: "/api/v1/directory/group/group-1", query, body: undefined, contentType: undefined });
      assert.deepEqual(calls.map(sentRequest), [del(""), del("?force=true"), del("?force=false")]);
    });

    test("an Azure SAML update PUTs AzureSamlIdentityProviderInput to the provider's path (spec 3190-3224)", async () => {
      const { client, calls } = makeClient();
      const body = {
        provider: "AZURE_SAML",
        providerPublicCert: "cert",
        providerIdentifier: "https://sts.example.net/tenant/",
        providerLoginUrl: "https://login.example.net/tenant/saml2",
        consumerEntityId: "https://satori.example.com/entity",
        consumerServiceUrl: "https://satori.example.com/acs",
      };
      await client.updateAzureSamlIdp("idp-1", body);
      assert.deepEqual(calls.map(sentRequest), [
        { method: "PUT", path: "/api/identity-providers/idp-1/saml/azure", query: "", body, contentType: json },
      ]);
    });
  });

  describe("infrastructure, DAC token and account request shapes", () => {
    // Pinned against docs/satori_api_052026.yaml: only the spec's query
    // parameters and body fields for each endpoint, under the spec's names.
    function makeClient() {
      const calls = stubFetch(() => jsonResponse({ records: [], count: 0 }));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: randomUUID() });
      return { client, calls };
    }
    const get = (path: string, query: string) => ({ method: "GET", path, query, body: undefined, contentType: undefined });

    test("listDACs sends allowForCreation=false unless asked for true, and only the spec's filters (spec 5170-5257)", async () => {
      const { client, calls } = makeClient();
      await client.listDACs();
      await client.listDACs({ allowForCreation: true, page: 1, pageSize: 20, search: "eu", type: "PRIVATE" });
      await client.listDACs({ allowForCreation: false, pageSize: 50 });
      // A field the method doesn't name is not passed through.
      await client.listDACs({ region: "us-east-1", accountId: "other" } as unknown as Parameters<SatoriClient["listDACs"]>[0]);
      const path = "/api/v1/data-access-controllers";
      assert.deepEqual(calls.map(sentRequest), [
        get(path, `?accountId=${ACCOUNT}&allowForCreation=false`),
        get(path, `?accountId=${ACCOUNT}&allowForCreation=true&page=1&pageSize=20&search=eu&type=PRIVATE`),
        get(path, `?accountId=${ACCOUNT}&allowForCreation=false&pageSize=50`),
        get(path, `?accountId=${ACCOUNT}&allowForCreation=false`),
      ]);
    });

    for (const [method, path, lines] of [
      ["listPrivateDACs", "/api/v1/data-access-controllers/private", "5258-5326"],
      ["listServiceAccounts", "/api/service-accounts", "483-567"],
      ["listNetworkPolicies", "/api/network-access-policy", "3759-3818"],
      ["listDACAccessTokens", "/api/dac-access-token", "781-836"],
    ] as const) {
      test(`${method} sends accountId, page, pageSize and search and nothing else (spec ${lines})`, async () => {
        const { client, calls } = makeClient();
        const list = client[method].bind(client) as (p?: Record<string, unknown>) => Promise<unknown>;
        await list({ page: 2, pageSize: 25, search: "ops" });
        await list();
        await list({ page: 0, search: "a b" });
        await list({ pageSize: 10, orderBy: ["name"], memberId: "m-1" });
        assert.deepEqual(calls.map(sentRequest), [
          get(path, `?accountId=${ACCOUNT}&page=2&pageSize=25&search=ops`),
          get(path, `?accountId=${ACCOUNT}`),
          get(path, `?accountId=${ACCOUNT}&page=0&search=a+b`),
          get(path, `?accountId=${ACCOUNT}&pageSize=10`),
        ]);
      });
    }

    test("createDACAccessToken and updateDACAccessToken send DacAccessTokenInput fields only (spec 659-780, 9247-9266)", async () => {
      const { client, calls } = makeClient();
      const full = {
        name: "ci",
        expirationTime: "2027-01-01T00:00:00Z",
        permissions: ["CLIENT_ACCESS", "SPECIAL_URL"] as ("CLIENT_ACCESS" | "SPECIAL_URL")[],
        enable: false,
      };
      await client.createDACAccessToken("dac-1", full);
      await client.createDACAccessToken("dac-1", { name: "ci-2", enable: true });
      await client.updateDACAccessToken("tok-1", { ...full, enable: true });
      // An output-only field, such as the token value, is never sent back.
      await client.updateDACAccessToken("tok-1", { name: "ci", token: randomUUID(), id: "tok-1" } as unknown as Parameters<
        SatoriClient["updateDACAccessToken"]
      >[1]);
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path: "/api/dac-access-token/dac-1", query: "", body: full, contentType: json },
        { method: "POST", path: "/api/dac-access-token/dac-1", query: "", body: { name: "ci-2", enable: true }, contentType: json },
        { method: "PUT", path: "/api/dac-access-token/tok-1", query: "", body: { ...full, enable: true }, contentType: json },
        { method: "PUT", path: "/api/dac-access-token/tok-1", query: "", body: { name: "ci" }, contentType: json },
      ]);
    });

    test("updateDACLogCollection sends LogCollection { permission } with accountId and the optional dacId (spec 5408-5444)", async () => {
      const { client, calls } = makeClient();
      await client.updateDACLogCollection({ permission: "CUSTOMER" }, "dac-1");
      await client.updateDACLogCollection({ permission: "SATORI", config: {} } as unknown as { permission: "SATORI" });
      const path = "/api/v1/data-access-controllers/update-log-collection";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path, query: `?accountId=${ACCOUNT}&dacId=dac-1`, body: { permission: "CUSTOMER" }, contentType: "application/json" },
        { method: "POST", path, query: `?accountId=${ACCOUNT}`, body: { permission: "SATORI" }, contentType: "application/json" },
      ]);
    });

    test("updateDACUpgradeConfig sends only the fields of the chosen type (spec 5445-5479, 11404-11482)", async () => {
      const { client, calls } = makeClient();
      const window = { frequency: { type: "WEEKLY" as const, day: "SAT" as const }, startTime: "01:30", duration: 8 };
      type Body = Parameters<SatoriClient["updateDACUpgradeConfig"]>[1];
      await client.updateDACUpgradeConfig("dac-1", { type: "MANUAL", version: "1.0", maintenanceWindow: window } as unknown as Body);
      await client.updateDACUpgradeConfig("dac-1", {
        type: "AUTO",
        version: "1.0",
        maintenanceWindow: { ...window, frequency: { ...window.frequency, extra: 1 }, timezone: "UTC" },
      } as unknown as Body);
      await client.updateDACUpgradeConfig("dac-1", { type: "SELECTIVE", version: "1.2345", maintenanceWindow: window } as unknown as Body);
      const path = "/api/v1/data-access-controllers/dac-1/upgrade-config";
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "PUT", path, query: "", body: { type: "MANUAL" }, contentType: json },
        { method: "PUT", path, query: "", body: { type: "AUTO", maintenanceWindow: window }, contentType: json },
        { method: "PUT", path, query: "", body: { type: "SELECTIVE", version: "1.2345" }, contentType: json },
      ]);
    });

    test("createNetworkPolicy and updateNetworkPolicy send NetworkPolicyInput fields only (spec 3636-3758, 10483-10495)", async () => {
      const { client, calls } = makeClient();
      const rules = [{ ipRanges: [{ ipRange: "203.0.113.0/24" }], note: "office" }];
      await client.createNetworkPolicy({ name: "Office", allowedRules: rules, parentId: ACCOUNT } as unknown as Parameters<
        SatoriClient["createNetworkPolicy"]
      >[0]);
      await client.updateNetworkPolicy("pol-1", { name: "Office", blockedRules: rules, members: [], id: "pol-1" } as unknown as Parameters<
        SatoriClient["updateNetworkPolicy"]
      >[1]);
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "POST", path: `/api/network-access-policy/${ACCOUNT}`, query: "", body: { name: "Office", allowedRules: rules }, contentType: json },
        { method: "PUT", path: "/api/network-access-policy/pol-1", query: "", body: { name: "Office", blockedRules: rules }, contentType: json },
      ]);
    });

    test("updateAccountSettings, updateDataPortalSettings and updateAccountNotifications send the spec's fields only (spec 331-430)", async () => {
      const { client, calls } = makeClient();
      const settings = { name: "Example", ssoEnabled: true, ssoMetadataXml: "<EntityDescriptor/>", ssoValidLoginHours: 12 };
      await client.updateAccountSettings({ ...settings, id: ACCOUNT, awsExternalId: randomUUID() } as unknown as typeof settings);
      const portal = {
        defaultTemporaryCredentialsExpirationTime: { value: 8, timeframe: "Hours" },
        preDefinedDataAccessPurposes: [{ purpose: "Audit", requiredReason: true }],
        defaultPurpose: "Audit",
        enablePersonalAccessToken: false,
      };
      await client.updateDataPortalSettings({ ...portal, notificationsSettings: [] } as unknown as typeof portal);
      const setting = { notificationKeys: ["DAC_VERSION_UPDATE"], recipients: ["ops@example.com"], channel: "EMAIL" as const, active: true };
      await client.updateAccountNotifications([{ ...setting, id: "n-1" } as unknown as typeof setting]);
      const json = "application/json";
      assert.deepEqual(calls.map(sentRequest), [
        { method: "PUT", path: `/api/accounts/${ACCOUNT}/settings`, query: "", body: settings, contentType: json },
        { method: "PUT", path: `/api/accounts/${ACCOUNT}/settings/data-portal`, query: "", body: portal, contentType: json },
        { method: "POST", path: `/api/accounts/${ACCOUNT}/notifications`, query: "", body: [setting], contentType: json },
      ]);
    });
  });

  describe("base URL", () => {
    test("accepts https and localhost http, and drops a trailing slash", () => {
      assert.equal(normalizeBaseUrl("https://app.example.com/"), "https://app.example.com");
      assert.equal(normalizeBaseUrl("https://app.example.com/satori/"), "https://app.example.com/satori");
      assert.equal(normalizeBaseUrl("http://localhost:8080"), "http://localhost:8080");
    });

    test("rejects plain http, credentials, queries and fragments", () => {
      assert.throws(() => normalizeBaseUrl("http://app.example.com"), /https/);
      assert.throws(() => normalizeBaseUrl("https://u:p@app.example.com"), /credentials/);
      assert.throws(() => normalizeBaseUrl("https://app.example.com?x=1"), /query/);
      assert.throws(() => normalizeBaseUrl("https://app.example.com#x"), /fragment/);
      assert.throws(() => normalizeBaseUrl("not a url"), /valid URL/);
      assert.throws(() => new SatoriClient({ baseUrl: "http://app.example.com", accountId: ACCOUNT }), /https/);
    });
  });

  describe("error bodies", () => {
    test("keep a short message and drop pages and long bodies", () => {
      assert.equal(summarizeErrorBody(JSON.stringify({ message: "Dataset not found" })), "Dataset not found");
      assert.equal(summarizeErrorBody(JSON.stringify({ error: "x".repeat(500) })).length, 300);
      assert.equal(summarizeErrorBody(JSON.stringify({ stack: "secret internals" })), "");
      assert.equal(summarizeErrorBody("<html><body>Forbidden</body></html>"), "");
      assert.equal(summarizeErrorBody("y".repeat(301)), "");
      assert.equal(summarizeErrorBody("Bad request"), "Bad request");
    });

    test("keep the message on one line: control characters and line separators become spaces", () => {
      // C0, DEL, C1 (NEL among them) and the Unicode line and paragraph separators, as quoteServerValue treats them.
      const message = "a\u0085b\u2028c\u2029d\u0007e\u009ff\u007fg\r\nh";
      assert.equal(summarizeErrorBody(JSON.stringify({ message })), "a b c d e f g h");
      assert.equal(summarizeErrorBody(message), "a b c d e f g h");
      // Other text, such as a non-breaking space, is kept.
      assert.equal(summarizeErrorBody(JSON.stringify({ message: "a\u00a0b" })), "a\u00a0b");
    });

    test("the 300-character cut never splits a character", () => {
      // An emoji is two UTF-16 code units; one that starts at the 300th place is kept whole.
      const kept = summarizeErrorBody(JSON.stringify({ message: "a".repeat(299) + "\u{1F600}" + "b" }));
      assert.equal(kept, "a".repeat(299) + "\u{1F600}");
      assert.doesNotMatch(kept, /[\ud800-\udbff]$/);
      assert.equal(Array.from(summarizeErrorBody(JSON.stringify({ message: "\u{1F600}".repeat(400) }))).length, 300);
    });

    test("API errors carry status, method and path but not raw bodies", async () => {
      stubFetch(() => new Response("<html>internal trace</html>", { status: 502 }));
      const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "tok" });
      await assert.rejects(client.getDataset("ds-1"), (err: Error) => {
        assert.equal(err.message, "Satori API error 502 on GET /api/v1/dataset/ds-1");
        return true;
      });
    });

    test("a failed service-account sign-in never echoes the response body", async () => {
      stubFetch(() => new Response(JSON.stringify({ message: "key sk-live-abc is revoked" }), { status: 401 }));
      const client = new SatoriClient({
        baseUrl: BASE,
        accountId: ACCOUNT,
        serviceAccountId: "sa",
        serviceAccountKey: "k",
      });
      await assert.rejects(client.getAccount(), (err: Error) => {
        assert.match(err.message, /sign-in failed \(HTTP 401\)/);
        assert.doesNotMatch(err.message, /sk-live/);
        return true;
      });
    });
  });
});
