/**
 * Checks that the generated tool reference in docs/tools.md matches the code,
 * as CI checks that dist/ matches src/: the text between the markers is what
 * tests/support/tool-docs.ts renders from the tool modules and the policy
 * table, every tool has exactly one row, and the tool counts per persona are
 * the ones pinned here. Reads docs/tools.md; nothing connects anywhere.
 *
 * When it fails because the page is out of date: npm run docs:tools
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { TOOL_POLICIES } from "../src/tool-policy.js";
import {
  END_MARKER,
  START_MARKER,
  TOOL_DOC_PATH,
  renderToolReference,
  replaceToolReference,
} from "./support/tool-docs.js";

/** How often needle occurs in text. */
function occurrences(text: string, needle: string): number {
  return text.split(needle).length - 1;
}

/** The tool names of the table rows in a rendered block, in order. */
function toolRows(block: string): string[] {
  return [...block.matchAll(/^\| `([a-z0-9_]+)` \|/gm)].map((m) => m[1]);
}

describe("docs/tools.md tool reference", () => {
  const doc = readFileSync(TOOL_DOC_PATH, "utf8");
  const rendered = renderToolReference();

  test("holds one start marker and one end marker, in that order", () => {
    assert.equal(occurrences(doc, START_MARKER), 1, "start marker");
    assert.equal(occurrences(doc, END_MARKER), 1, "end marker");
    assert.ok(doc.indexOf(START_MARKER) < doc.indexOf(END_MARKER), "the start marker comes after the end marker");
  });

  test("matches what the code renders", () => {
    const between = doc.slice(doc.indexOf(START_MARKER) + START_MARKER.length, doc.indexOf(END_MARKER));
    assert.equal(between, rendered, "docs/tools.md is out of date: run npm run docs:tools and commit the result");
  });

  test("has one table row for every tool in the policy table, and no other", () => {
    const rows = toolRows(rendered);
    for (const name of Object.keys(TOOL_POLICIES)) {
      assert.equal(rows.filter((r) => r === name).length, 1, `${name} should have exactly one row`);
    }
    assert.deepEqual(rows.filter((r) => !(r in TOOL_POLICIES)), [], "rows for tools not in TOOL_POLICIES");
    assert.equal(rows.length, Object.keys(TOOL_POLICIES).length);
  });

  test("counts the tools each persona registers, with admin writes off and on", () => {
    // Pinned: a change to the persona routing in src/index.ts shows here as well as in
    // tests/entry-point.test.ts, which lists the tools of a running server.
    const start = rendered.indexOf("### Tool counts");
    assert.ok(start >= 0, "no Tool counts section");
    const counts = rendered.slice(start, rendered.indexOf("\n### ", start));
    const rows = [...counts.matchAll(/^\| (user|admin|both) \| (\d+) \| (\d+) \|$/gm)].map((m) => [
      m[1],
      Number(m[2]),
      Number(m[3]),
    ]);
    assert.deepEqual(rows, [
      ["user", 23, 23],
      ["admin", 61, 131],
      ["both", 82, 152],
    ]);
  });
});

describe("replaceToolReference", () => {
  const block = "\n\nnew\n\n";

  test("replaces only the text between the markers", () => {
    const doc = `before\n${START_MARKER}\nold\n${END_MARKER}\nafter\n`;
    assert.equal(replaceToolReference(doc, block), `before\n${START_MARKER}${block}${END_MARKER}\nafter\n`);
  });

  test("refuses a page whose markers are missing, repeated or out of order", () => {
    for (const doc of [
      "no markers",
      `${START_MARKER}\n`,
      `${END_MARKER}\n`,
      `${START_MARKER}\n${START_MARKER}\n${END_MARKER}\n`,
      `${START_MARKER}\n${END_MARKER}\n${END_MARKER}\n`,
      `${END_MARKER}\n${START_MARKER}\n`,
    ]) {
      assert.throws(() => replaceToolReference(doc, block), /marker/, JSON.stringify(doc));
    }
  });
});
