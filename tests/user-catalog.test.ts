/**
 * Tests for the data consumer's access-request tools (src/tools/user-catalog.ts):
 * user_my_access_requests, user_get_request_status and user_cancel_request may
 * only ever show or act on the caller's own requests; user_search_data_assets
 * sends the spec's category filter. The Satori client is a stub for the
 * handler tests; the client tests stub global fetch. Nothing connects
 * anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { z } from "zod";

import { SatoriClient } from "../src/satori-client.js";
import type { ToolRegistrar } from "../src/tool-policy.js";
import {
  registerUserCatalogTools,
  isRequestedBy,
  PENDING_DATASET_CAP,
  PENDING_CONCURRENCY,
  HISTORY_PAGE_SIZE,
} from "../src/tools/user-catalog.js";

const ME_ID = randomUUID();
const ME_EMAIL = "me@example.com";
const OTHER_ID = randomUUID();
const OTHER_EMAIL = "someone.else@example.com";

type Handler = (args: Record<string, unknown>) => Promise<{ content: { text: string }[]; isError?: boolean }>;

interface StubOptions {
  mode?: "user-token" | "service-account" | "unauthenticated";
  userId?: string | null; // null → getCurrentUserId throws
  email?: string | null;
  datasetAccess?: unknown;
  details?: Record<string, unknown>;
  detailsDelayMs?: number;
  detailsFail?: Set<string>;
  history?: unknown;
  historyError?: Error;
  request?: unknown;
}

interface Call {
  name: string;
  args: unknown[];
}

function setup(opts: StubOptions = {}) {
  const calls: Call[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const record = (name: string, args: unknown[]) => calls.push({ name, args });
  const client = {
    getAuthStatus: () => ({ mode: opts.mode ?? "user-token", hasToken: true, tokenExpiresAt: null }),
    getCurrentUserId: async () => {
      record("getCurrentUserId", []);
      const id = opts.userId === undefined ? ME_ID : opts.userId;
      if (id === null) throw new Error("Could not determine the current user");
      return id;
    },
    getCurrentUserEmail: async () => {
      record("getCurrentUserEmail", []);
      return opts.email === undefined ? ME_EMAIL : opts.email;
    },
    getAllDatasetAccess: async (...args: unknown[]) => {
      record("getAllDatasetAccess", args);
      return opts.datasetAccess ?? { records: [], count: 0 };
    },
    getDatasetAccessDetails: async (...args: unknown[]) => {
      record("getDatasetAccessDetails", args);
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      try {
        if (opts.detailsDelayMs) await new Promise((r) => setTimeout(r, opts.detailsDelayMs));
        const id = args[0] as string;
        if (opts.detailsFail?.has(id)) throw new Error("Satori API error 500");
        return (
          opts.details?.[id] ?? {
            id,
            name: `Dataset ${id}`,
            pendingRequest: { id: `req-${id}`, message: `msg ${id}`, purpose: "Analytics", originRuleId: "rule-1" },
          }
        );
      } finally {
        inFlight--;
      }
    },
    getAllAccessRequests: async (...args: unknown[]) => {
      record("getAllAccessRequests", args);
      if (opts.historyError) throw opts.historyError;
      return opts.history ?? { records: [], count: 0 };
    },
    getAccessRequest: async (...args: unknown[]) => {
      record("getAccessRequest", args);
      return opts.request ?? {};
    },
    cancelAccessRequest: async (...args: unknown[]) => {
      record("cancelAccessRequest", args);
      return { success: true, status: 204 };
    },
  };
  const handlers: Record<string, Handler> = {};
  const server = {
    tool: (name: string, ...rest: unknown[]) => {
      handlers[name] = rest[rest.length - 1] as Handler;
    },
  };
  registerUserCatalogTools(server as unknown as ToolRegistrar, client as unknown as SatoriClient);
  const run = async (name: string, args: Record<string, unknown> = {}) => {
    const res = await handlers[name](args);
    const text = res.content[0].text;
    const json = res.isError ? null : JSON.parse(text);
    return { isError: res.isError === true, text, json };
  };
  const called = (name: string) => calls.filter((c) => c.name === name);
  return { run, calls, called, maxInFlight: () => maxInFlight };
}

/** A by-account-id record (DataAccessRequestOverviewOutput) for an identity. */
function overview(id: string, identityType: string, identity: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    identity: { identityType, identity, id: randomUUID(), displayName: identity },
    accessLevel: "READ_ONLY",
    message: `message for ${id}`,
    purpose: "Reporting",
    dataset: { id: `ds-${id}`, name: `Dataset of ${id}` },
    nameCreatedBy: identity,
    ...extra,
  };
}

function pendingDatasets(n: number) {
  return Array.from({ length: n }, (_, i) => ({ id: `ds${i}`, name: `Dataset ${i}`, hasPendingRequest: true }));
}

describe("user_my_access_requests: only the caller's own requests", () => {
  test("other users' records are never returned", async () => {
    const s = setup({
      history: {
        records: [
          overview("mine-1", "USER", "Me@Example.com"),
          overview("other-1", "USER", OTHER_EMAIL),
          overview("group-1", "GROUP", ME_EMAIL), // a group named like the caller is not the caller
          overview("idp-1", "IDP_GROUP", "analysts"),
          { id: "user-field-other", user: OTHER_EMAIL, message: "other user's message" },
          { id: "user-field-other-id", user: OTHER_ID },
          { id: "user-field-mine-id", user: ME_ID, message: "mine by id" },
          { id: "user-field-mine-email", user: "ME@example.com" },
          // requested by someone else for the caller: user decides, not identity
          { ...overview("for-me-by-other", "USER", ME_EMAIL), user: OTHER_EMAIL },
        ],
        count: 9,
      },
    });
    const r = await s.run("user_my_access_requests");
    assert.equal(r.isError, false);
    const ids = r.json.history.map((h: { requestId: string }) => h.requestId).sort();
    assert.deepEqual(ids, ["mine-1", "user-field-mine-email", "user-field-mine-id"]);
    assert.ok(!r.text.includes(OTHER_EMAIL), "another user's email must not appear anywhere");
    assert.ok(!r.text.includes(OTHER_ID), "another user's id must not appear anywhere");
    assert.ok(!r.text.includes("group-1") && !r.text.includes("idp-1"));
    assert.equal(r.json.filteredToCurrentUser, undefined);
  });

  test("history is asked for by the caller's email and identity type, with a bounded page size", async () => {
    const s = setup();
    await s.run("user_my_access_requests");
    const [call] = s.called("getAllAccessRequests");
    assert.deepEqual(call.args[0], { identity: [ME_EMAIL], identityType: ["USER"], pageSize: HISTORY_PAGE_SIZE });
    assert.ok(HISTORY_PAGE_SIZE > 0 && HISTORY_PAGE_SIZE <= 100);
  });

  test("the server's identity filter isn't trusted: unmatched records are dropped anyway", async () => {
    const s = setup({
      history: { records: [overview("other-1", "USER", OTHER_EMAIL), overview("other-2", "USER", OTHER_EMAIL)], count: 2 },
    });
    const r = await s.run("user_my_access_requests");
    assert.deepEqual(r.json.history, []);
    assert.ok(!r.text.includes(OTHER_EMAIL));
  });

  test("an address that only matches under Unicode case folding is someone else's", async () => {
    // U+212A KELVIN SIGN lowercases to ASCII "k" with String.prototype.toLowerCase
    const s = setup({
      email: "kim@example.com",
      history: {
        records: [overview("kelvin-1", "USER", "Kim@example.com"), overview("mine-1", "USER", "Kim@Example.com")],
        count: 2,
      },
    });
    const r = await s.run("user_my_access_requests");
    assert.deepEqual(r.json.history.map((h: { requestId: string }) => h.requestId), ["mine-1"]);
    assert.ok(!r.text.includes("kelvin-1"));
  });

  test("records without requester fields are dropped", async () => {
    const s = setup({
      history: {
        records: [
          { id: "bare-1", message: "no requester", dataset: { id: "x", name: "X" } },
          { id: "bare-2", identity: null, user: null },
          { id: "bare-3", identity: { identityType: "USER" } },
          { id: "bare-4", user: { email: ME_EMAIL } }, // not a string user field
          "not a record",
        ],
        count: 5,
      },
    });
    const r = await s.run("user_my_access_requests");
    assert.deepEqual(r.json.history, []);
    assert.ok(!r.text.includes("no requester"));
  });

  test("an unknown email leaves history out with a note and never lists the account's requests", async () => {
    const s = setup({
      email: null,
      history: { records: [overview("other-1", "USER", OTHER_EMAIL), { id: "x", user: ME_ID }], count: 2 },
      datasetAccess: { records: pendingDatasets(1), count: 1 },
    });
    const r = await s.run("user_my_access_requests");
    assert.equal(r.isError, false);
    assert.equal(r.json.history, undefined);
    assert.equal(s.called("getAllAccessRequests").length, 0, "the account-wide list must not be read");
    assert.ok(r.json.notes.some((n: string) => /email address could not be determined/.test(n)));
    assert.ok(!r.text.includes(OTHER_EMAIL));
    assert.equal(r.json.pending.length, 1, "pending requests still come from the scoped endpoints");
  });

  test("an unknown email and unknown id still return no one else's records", async () => {
    const s = setup({
      email: null,
      userId: null,
      history: { records: [overview("other-1", "USER", OTHER_EMAIL)], count: 1 },
    });
    const r = await s.run("user_my_access_requests");
    assert.equal(r.json.history, undefined);
    assert.ok(!r.text.includes(OTHER_EMAIL));
  });

  test("a response with no records array is never passed through", async () => {
    const s = setup({ history: { content: [overview("other-1", "USER", OTHER_EMAIL)] } });
    const r = await s.run("user_my_access_requests");
    assert.equal(r.json.history, undefined);
    assert.ok(!r.text.includes(OTHER_EMAIL));
    assert.ok(r.json.notes.some((n: string) => /unexpected shape/.test(n)));
  });

  test("a failed history call leaves history out with a note; pending is still returned", async () => {
    const s = setup({
      historyError: new Error("Satori API error 403 on GET /api/data-access-request/by-account-id"),
      datasetAccess: { records: pendingDatasets(2), count: 2 },
    });
    const r = await s.run("user_my_access_requests");
    assert.equal(r.isError, false);
    assert.equal(r.json.history, undefined);
    assert.equal(r.json.pending.length, 2);
    assert.ok(r.json.notes.some((n: string) => /Past requests could not be read/.test(n)));
  });

  test("requests are de-duplicated by id, across pending and history", async () => {
    const s = setup({
      datasetAccess: { records: pendingDatasets(1), count: 1 }, // pending request id: req-ds0
      history: {
        records: [
          overview("req-ds0", "USER", ME_EMAIL),
          overview("old-1", "USER", ME_EMAIL),
          overview("old-1", "USER", ME_EMAIL),
        ],
        count: 3,
      },
    });
    const r = await s.run("user_my_access_requests");
    assert.deepEqual(r.json.pending.map((p: { requestId: string }) => p.requestId), ["req-ds0"]);
    assert.deepEqual(r.json.history.map((h: { requestId: string }) => h.requestId), ["old-1"]);
  });
});

describe("user_my_access_requests: pending requests from the scoped endpoints", () => {
  test("lists datasets with hasPendingRequest and reads each one's pending request, with no userId", async () => {
    const s = setup({
      datasetAccess: {
        records: [...pendingDatasets(2), { id: "ds-granted", name: "Granted", hasPendingRequest: false, hasPermission: true }],
        count: 3,
      },
    });
    const r = await s.run("user_my_access_requests");

    const [list] = s.called("getAllDatasetAccess");
    const params = list.args[0] as Record<string, unknown>;
    assert.equal(params.hasPendingRequest, true);
    assert.ok(!("userId" in params), "the server must apply the current user");

    const detailCalls = s.called("getDatasetAccessDetails");
    assert.deepEqual(detailCalls.map((c) => c.args), [["ds0"], ["ds1"]], "no userId, and only datasets with a pending request");

    assert.deepEqual(r.json.pending, [
      { datasetId: "ds0", datasetName: "Dataset ds0", requestId: "req-ds0", message: "msg ds0", purpose: "Analytics" },
      { datasetId: "ds1", datasetName: "Dataset ds1", requestId: "req-ds1", message: "msg ds1", purpose: "Analytics" },
    ]);
  });

  test("detail reads are capped and run with bounded concurrency", async () => {
    const s = setup({ datasetAccess: { records: pendingDatasets(30), count: 30 }, detailsDelayMs: 5 });
    const r = await s.run("user_my_access_requests");
    assert.equal(s.called("getDatasetAccessDetails").length, PENDING_DATASET_CAP);
    assert.equal(r.json.pending.length, PENDING_DATASET_CAP);
    assert.ok(s.maxInFlight() <= PENDING_CONCURRENCY, `at most ${PENDING_CONCURRENCY} in flight, saw ${s.maxInFlight()}`);
    assert.ok(s.maxInFlight() > 1, "detail reads run in parallel");
    assert.ok(r.json.notes.some((n: string) => /pending requests on 30 datasets/.test(n)));
  });

  test("a dataset whose details fail is reported in a note, not fatal", async () => {
    const s = setup({ datasetAccess: { records: pendingDatasets(3), count: 3 }, detailsFail: new Set(["ds1"]) });
    const r = await s.run("user_my_access_requests");
    assert.deepEqual(r.json.pending.map((p: { datasetId: string }) => p.datasetId), ["ds0", "ds2"]);
    assert.ok(r.json.notes.some((n: string) => /1 dataset\(s\) could not be read/.test(n)));
  });

  test("a dataset with no pending request in its details is skipped", async () => {
    const s = setup({
      datasetAccess: { records: pendingDatasets(1), count: 1 },
      details: { ds0: { id: "ds0", name: "Dataset 0", pendingRequest: null } },
    });
    const r = await s.run("user_my_access_requests");
    assert.deepEqual(r.json.pending, []);
  });
});

describe("own-sign-in requirement", () => {
  for (const mode of ["service-account", "unauthenticated"] as const) {
    for (const [tool, args] of [
      ["user_my_access_requests", {}],
      ["user_get_request_status", { id: "req-1" }],
      ["user_cancel_request", { id: "req-1" }],
    ] as const) {
      test(`${tool} is refused in ${mode} mode and calls nothing`, async () => {
        const s = setup({ mode, request: { id: "req-1", user: ME_EMAIL } });
        const r = await s.run(tool, { ...args });
        assert.equal(r.isError, true);
        assert.match(r.text, /user_login/);
        assert.equal(s.calls.length, 0, "no Satori call is made");
      });
    }
  }
});

describe("user_cancel_request / user_get_request_status: ownership guard", () => {
  const someoneElses = [
    ["a user field naming someone else", { id: "req-1", user: OTHER_EMAIL }],
    ["a user field holding someone else's id", { id: "req-1", user: OTHER_ID }],
    ["a USER identity naming someone else", { id: "req-1", identity: { identityType: "USER", identity: OTHER_EMAIL } }],
    ["a group identity", { id: "req-1", identity: { identityType: "GROUP", identity: ME_EMAIL } }],
    // The requester is user (DataAccessRequestOutput); identity is who the access is for
    [
      "a user field naming someone else and a USER identity naming the caller",
      { id: "req-1", user: OTHER_EMAIL, identity: { identityType: "USER", identity: ME_EMAIL } },
    ],
    [
      "a user field holding someone else's id and a USER identity naming the caller",
      { id: "req-1", user: OTHER_ID, identity: { identityType: "USER", identity: ME_EMAIL } },
    ],
  ] as const;
  const unconfirmed = [
    ["no requester fields", { id: "req-1", message: "hello" }],
    ["a display-name user field", { id: "req-1", user: "Me Myself" }],
    [
      "a display-name user field and a USER identity naming the caller",
      { id: "req-1", user: "Me Myself", identity: { identityType: "USER", identity: ME_EMAIL } },
    ],
    [
      "a non-string user field and a USER identity naming the caller",
      { id: "req-1", user: { email: OTHER_EMAIL }, identity: { identityType: "USER", identity: ME_EMAIL } },
    ],
    ["an empty response", {}],
  ] as const;

  for (const [label, request] of [...someoneElses, ...unconfirmed]) {
    test(`cancel is refused for a request with ${label}, and no DELETE is sent`, async () => {
      const s = setup({ request });
      const r = await s.run("user_cancel_request", { id: "req-1", note: "done" });
      assert.equal(r.isError, true);
      assert.match(r.text, /not one of your own requests, or its owner couldn't be confirmed/);
      assert.match(r.text, /Satori data portal/);
      assert.equal(s.called("cancelAccessRequest").length, 0);
    });

    test(`status is refused for a request with ${label}, and the record isn't shown`, async () => {
      const s = setup({ request: { ...request, message: "private message" } });
      const r = await s.run("user_get_request_status", { id: "req-1" });
      assert.equal(r.isError, true);
      assert.match(r.text, /Satori data portal/);
      assert.ok(!r.text.includes("private message"));
      assert.ok(!r.text.includes(OTHER_EMAIL));
    });
  }

  for (const [label, request] of [
    ["user field", { id: "req-1", user: "Kim@example.com" }],
    ["USER identity", { id: "req-1", identity: { identityType: "USER", identity: "Kim@example.com" } }],
  ] as const) {
    test(`cancel is refused for a ${label} that only matches under Unicode case folding`, async () => {
      // U+212A KELVIN SIGN lowercases to ASCII "k" with String.prototype.toLowerCase
      const s = setup({ email: "kim@example.com", request });
      const r = await s.run("user_cancel_request", { id: "req-1" });
      assert.equal(r.isError, true);
      assert.match(r.text, /not one of your own requests/);
      assert.equal(s.called("cancelAccessRequest").length, 0);
    });
  }

  test("cancel is refused when the caller can't be identified at all", async () => {
    const s = setup({ userId: null, email: null, request: { id: "req-1", user: ME_EMAIL } });
    const r = await s.run("user_cancel_request", { id: "req-1" });
    assert.equal(r.isError, true);
    assert.equal(s.called("cancelAccessRequest").length, 0);
  });

  const mine = [
    ["the caller's email in the user field", { id: "req-1", user: "ME@EXAMPLE.COM" }],
    ["the caller's id in the user field", { id: "req-1", user: ME_ID }],
    ["a USER identity with the caller's email", { id: "req-1", identity: { identityType: "USER", identity: ME_EMAIL } }],
    [
      "the caller's email in the user field and a USER identity naming someone else",
      { id: "req-1", user: ME_EMAIL, identity: { identityType: "USER", identity: OTHER_EMAIL } },
    ],
    [
      "a blank user field and a USER identity with the caller's email",
      { id: "req-1", user: " ", identity: { identityType: "USER", identity: ME_EMAIL } },
    ],
  ] as const;

  for (const [label, request] of mine) {
    test(`cancel goes ahead for a request with ${label}`, async () => {
      const s = setup({ request });
      const r = await s.run("user_cancel_request", { id: "req-1", note: "no longer needed" });
      assert.equal(r.isError, false);
      assert.deepEqual(s.called("getAccessRequest").map((c) => c.args), [["req-1"]]);
      assert.deepEqual(s.called("cancelAccessRequest").map((c) => c.args), [["req-1", "no longer needed"]]);
      const order = s.calls.map((c) => c.name);
      assert.ok(order.indexOf("getAccessRequest") < order.indexOf("cancelAccessRequest"), "ownership is checked first");
    });

    test(`status returns a request with ${label}`, async () => {
      const s = setup({ request: { ...request, message: "my message" } });
      const r = await s.run("user_get_request_status", { id: "req-1" });
      assert.equal(r.isError, false);
      assert.equal(r.json.message, "my message");
    });
  }

  test("a caller known only by id can still cancel a request whose user field is that id", async () => {
    const s = setup({ email: null, request: { id: "req-1", user: ME_ID } });
    const r = await s.run("user_cancel_request", { id: "req-1" });
    assert.equal(r.isError, false);
    assert.equal(s.called("cancelAccessRequest").length, 1);
  });
});

describe("isRequestedBy", () => {
  const me = { id: ME_ID, email: ME_EMAIL };

  test("an empty caller matches nothing, even records with empty requester fields", () => {
    const nobody = { id: null, email: null };
    assert.equal(isRequestedBy({ user: "" }, nobody), false);
    assert.equal(isRequestedBy({ identity: { identityType: "USER", identity: "" } }, nobody), false);
    assert.equal(isRequestedBy({ user: ME_EMAIL }, nobody), false);
  });

  test("non-records never match", () => {
    for (const v of [null, undefined, "x", 1, [], [{ user: ME_EMAIL }]]) {
      assert.equal(isRequestedBy(v, me), false);
    }
  });

  test("an identity id equal to the caller's id isn't enough on its own", () => {
    // DataAccessIdentityOutput.id identifies the identity entry, not provably the requester
    assert.equal(isRequestedBy({ identity: { identityType: "USER", identity: OTHER_EMAIL, id: ME_ID } }, me), false);
  });

  test("a user field decides on its own; identity is used only when user is absent or blank", () => {
    const mineIdentity = { identityType: "USER", identity: ME_EMAIL };
    assert.equal(isRequestedBy({ user: OTHER_EMAIL, identity: mineIdentity }, me), false);
    assert.equal(isRequestedBy({ user: OTHER_ID, identity: mineIdentity }, me), false);
    assert.equal(isRequestedBy({ user: "Me Myself", identity: mineIdentity }, me), false);
    assert.equal(isRequestedBy({ user: 42, identity: mineIdentity }, me), false);
    assert.equal(isRequestedBy({ user: [ME_EMAIL], identity: mineIdentity }, me), false);
    assert.equal(isRequestedBy({ user: ME_EMAIL, identity: { identityType: "USER", identity: OTHER_EMAIL } }, me), true);
    for (const user of [undefined, null, "", "  "]) {
      assert.equal(isRequestedBy({ user, identity: mineIdentity }, me), true, `user=${JSON.stringify(user)}`);
    }
  });

  test("emails are case-folded for ASCII letters only", () => {
    const kim = { id: null, email: "kim@example.com" };
    const kelvin = "Kim@example.com"; // KELVIN SIGN, lowercases to ASCII "k"
    assert.equal(kelvin.toLowerCase(), "kim@example.com", "the look-alike this test is about");
    assert.equal(isRequestedBy({ identity: { identityType: "USER", identity: kelvin } }, kim), false);
    assert.equal(isRequestedBy({ user: kelvin }, kim), false);
    // and the other way round: a caller with the look-alike doesn't match the ASCII address
    const kelvinCaller = { id: null, email: kelvin };
    assert.equal(isRequestedBy({ identity: { identityType: "USER", identity: "kim@example.com" } }, kelvinCaller), false);
    assert.equal(isRequestedBy({ user: "Kim@example.com" }, kelvinCaller), false);
    // ASCII case still doesn't matter; non-ASCII must match exactly
    assert.equal(isRequestedBy({ user: "KIM@EXAMPLE.COM" }, kim), true);
    assert.equal(isRequestedBy({ user: " Kim@Example.com\t" }, kim), true);
    const accented = { id: null, email: "josé@example.com" };
    assert.equal(isRequestedBy({ user: "José@example.com" }, accented), true);
    assert.equal(isRequestedBy({ user: "JosÉ@example.com" }, accented), false);
  });

  test("only ASCII whitespace is trimmed", () => {
    assert.equal(isRequestedBy({ user: ` ${ME_EMAIL}` }, me), false);
    assert.equal(isRequestedBy({ user: `${ME_ID}﻿` }, me), false);
    assert.equal(isRequestedBy({ identity: { identityType: "USER", identity: `${ME_EMAIL} ` } }, me), false);
  });
});

describe("SatoriClient: current-user email and the by-account-id filters", () => {
  const BASE = "https://satori.test.example.com";
  const ACCOUNT = "acct-123";
  const realFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  function makeJwt(claims: Record<string, unknown>): string {
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
    return `${enc({ alg: "none" })}.${enc(claims)}.sig`;
  }

  function stubFetch(handler: (url: URL) => Response): URL[] {
    const urls: URL[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      urls.push(url);
      return handler(url);
    }) as typeof fetch;
    return urls;
  }

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  test("getCurrentUserEmail uses the email learned while resolving the user id", async () => {
    // Opaque sub, no email claim: the id comes from /api/users/me/profile,
    // which also gives the email. /api/users/{id} is closed to data consumers.
    const id = randomUUID();
    const urls = stubFetch((url) => {
      if (url.pathname === "/api/users/me/profile") return json({ id, email: ME_EMAIL });
      if (url.pathname === `/api/users/${id}`) return json({ message: "forbidden" }, 403);
      return json({ message: "not found" }, 404);
    });
    const client = new SatoriClient({
      baseUrl: BASE,
      accountId: ACCOUNT,
      userToken: makeJwt({ iss: "issuer", sub: "opaque-subject" }),
    });

    assert.equal(await client.getCurrentUserEmail(), ME_EMAIL);
    assert.ok(!urls.some((u) => u.pathname === `/api/users/${id}`), "getUser is not called when the email is known");
  });

  test("getCurrentUserId doesn't take a users-list entry that only matches under Unicode case folding", async () => {
    // The token names kim@example.com; the users list has a different person
    // whose address uses the Kelvin sign (lowercases to ASCII "k").
    const lookAlikeId = randomUUID();
    const realId = randomUUID();
    stubFetch((url) => {
      if (url.pathname === "/api/users") {
        return json({ records: [{ id: lookAlikeId, email: "Kim@example.com" }], count: 1 });
      }
      if (url.pathname === "/api/users/me/profile") return json({ id: realId, email: "kim@example.com" });
      return json({ message: "not found" }, 404);
    });
    const client = new SatoriClient({
      baseUrl: BASE,
      accountId: ACCOUNT,
      userToken: makeJwt({ iss: "issuer", sub: "opaque-subject", email: "kim@example.com" }),
    });
    assert.equal(await client.getCurrentUserId(), realId);
  });

  test("getCurrentUserId still matches a users-list entry that differs only in ASCII case", async () => {
    const id = randomUUID();
    stubFetch((url) =>
      url.pathname === "/api/users"
        ? json({ records: [{ id, email: "Kim@Example.com" }], count: 1 })
        : json({ message: "not found" }, 404)
    );
    const client = new SatoriClient({
      baseUrl: BASE,
      accountId: ACCOUNT,
      userToken: makeJwt({ iss: "issuer", sub: "opaque-subject", email: "kim@example.com" }),
    });
    assert.equal(await client.getCurrentUserId(), id);
  });

  test("getCurrentUserEmail is null outside user-token mode, even if the service token names an email", async () => {
    const urls = stubFetch((url) =>
      url.pathname === "/api/authentication/token"
        ? json({ token: makeJwt({ email: "service@example.com" }), expiresIn: 3600 })
        : json({ id: ACCOUNT })
    );
    const client = new SatoriClient({
      baseUrl: BASE,
      accountId: ACCOUNT,
      serviceAccountId: "sa-placeholder",
      serviceAccountKey: "sa-placeholder-key",
    });
    await client.getAccount(); // the service-account token is now held
    const before = urls.length;
    assert.equal(await client.getCurrentUserEmail(), null);
    assert.equal(urls.length, before, "no network call");
  });

  test("getAllAccessRequests sends the identity filters and page size as query parameters", async () => {
    const urls = stubFetch(() => json({ records: [], count: 0 }));
    const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: "placeholder-token" });
    await client.getAllAccessRequests({ identity: [ME_EMAIL], identityType: ["USER"], pageSize: 50 });
    const [url] = urls;
    assert.equal(url.pathname, "/api/data-access-request/by-account-id");
    assert.equal(url.searchParams.get("accountId"), ACCOUNT);
    assert.deepEqual(url.searchParams.getAll("identity"), [ME_EMAIL]);
    assert.deepEqual(url.searchParams.getAll("identityType"), ["USER"]);
    assert.equal(url.searchParams.get("pageSize"), "50");
  });
});

describe("user_search_data_assets: the spec's category filter", () => {
  const BASE = "https://satori.test.example.com";
  const ACCOUNT = "acct-123";
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  test("categories go out as the repeated category query parameter, beside tag", async () => {
    const urls: URL[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      urls.push(new URL(String(input)));
      return new Response(JSON.stringify({ records: [], count: 0 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;
    const client = new SatoriClient({ baseUrl: BASE, accountId: ACCOUNT, userToken: `placeholder-${randomUUID()}` });
    const tools: Record<string, { shape: z.ZodRawShape; handler: Handler }> = {};
    const server = {
      tool: (name: string, _d: string, shape: z.ZodRawShape, handler: Handler) => (tools[name] = { shape, handler }),
    };
    registerUserCatalogTools(server as unknown as ToolRegistrar, client);
    const { shape, handler } = tools.user_search_data_assets;
    const res = await handler(
      z.object(shape).parse({ search: "customer", tags: ["EMAIL"], categories: ["pii", "custom-category-uuid"] }) as Record<
        string,
        unknown
      >
    );
    assert.notEqual(res.isError, true, res.content[0].text);
    assert.equal(urls.length, 1);
    assert.equal(urls[0].pathname, `/api/v1/asset/${ACCOUNT}/search`);
    assert.equal(urls[0].search, "?search=customer&tag=EMAIL&category=pii&category=custom-category-uuid");
  });

  test("categories are non-empty strings, and the description says they are category IDs", () => {
    const tools: Record<string, { shape: z.ZodRawShape }> = {};
    const server = { tool: (name: string, _d: string, shape: z.ZodRawShape) => (tools[name] = { shape }) };
    registerUserCatalogTools(server as unknown as ToolRegistrar, {} as SatoriClient);
    const schema = z.object(tools.user_search_data_assets.shape);
    assert.equal(schema.safeParse({ categories: [""] }).success, false);
    assert.equal(schema.safeParse({ categories: "pii" }).success, false);
    assert.equal(schema.safeParse({ categories: ["pii"] }).success, true);
    assert.match((tools.user_search_data_assets.shape.categories as z.ZodType).description ?? "", /Category IDs .*e\.g\. pii/);
  });
});
