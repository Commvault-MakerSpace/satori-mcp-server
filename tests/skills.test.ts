/**
 * Checks on the skills in .claude/commands that follow from how the server
 * shapes results: a result cut to fit the output limit has an
 * `Output truncated:` note, which read tools follow with the data notice, and
 * the note gives the call that reads on from a cut page, or says what to do
 * when there is none (src/tool-policy.ts). Nothing connects anywhere.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { DEFAULT_POLICY_OPTIONS, shapeResult } from "../src/tool-policy.js";
import { rawRegistrar, registerEveryModule } from "./support/tool-harness.js";

const COMMANDS = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", ".claude", "commands");
const skill = (name: string) => readFileSync(path.join(COMMANDS, name), "utf8");

/** The text of one "## Step" section of a skill, up to the next heading of that level. */
function section(text: string, heading: string): string {
  const start = text.indexOf(`## ${heading}`);
  assert.ok(start >= 0, `no section "${heading}"`);
  const end = text.indexOf("\n## ", start + 1);
  return text.slice(start, end < 0 ? undefined : end);
}

describe("skills read cut results as the server returns them", () => {
  test("no skill says a result ends with the truncation note: on read tools the data notice follows it", () => {
    const files = readdirSync(COMMANDS).filter((f) => f.endsWith(".md"));
    assert.ok(files.length >= 4, files.join());
    for (const file of files) {
      assert.doesNotMatch(skill(file), /ends? with (an|the) `Output truncated:` note/, file);
    }
    for (const file of ["satori-audit.md", "satori-query.md", "satori-classify.md", "satori-access.md"]) {
      assert.match(skill(file), /(a|the) (result|page) (that )?has an `Output truncated:` note/i, file);
    }
  });

  test("satori-classify reads on from a cut search page with the call its note gives", () => {
    const followUp = section(skill("satori-classify.md"), "Step 11");
    assert.doesNotMatch(followUp, /fetch the next page of Step 5's search/);
    assert.match(
      followUp,
      /read on from Step 5's search when it had more: if its last page has an `Output truncated:` note, follow that note \(make the call it gives and keep its pageSize for the pages after it, or narrow the search as it says\)/
    );
  });

  test("satori-access follows a cut page's note instead of starting over at half the pageSize", () => {
    const check = section(skill("satori-access.md"), "Step 4");
    assert.doesNotMatch(check, /half the pageSize/);
    assert.match(
      check,
      /If a result has an `Output truncated:` note, that page's rules were cut and the next page would skip the rest: make the call the note gives instead \(a page and a smaller pageSize\), keep that pageSize for the pages after it, and skip rules you already have\./
    );
    assert.match(check, /don't conclude that the group has no rule/);
  });

  test("when a cut page's note gives no call, the skills say what it says instead, as the server words it", () => {
    // A page whose first entry doesn't fit gets no call; the note's last sentence depends on what the tool takes.
    const { registrar, tools } = rawRegistrar();
    registerEveryModule(registrar, {} as never);
    const lastSentence = (tool: string) => {
      const params = Object.keys(tools.get(tool)!.shape);
      const body = { records: [{ id: "e-0", description: "d".repeat(50_000) }], count: 9 };
      const out = shapeResult(tool, { content: [{ type: "text", text: JSON.stringify(body, null, 2) }] }, { ...DEFAULT_POLICY_OPTIONS, maxOutputChars: 20_000 }, { params, args: { pageSize: 50 } });
      const note = out.content.map((c) => String(c.text)).find((t) => t.startsWith("Output truncated:"))!;
      assert.doesNotMatch(note, /page: \d/, tool);
      return note.replace(/^.*\. (?=Narrow the request|Nothing this tool)/, "");
    };
    // admin_get_asset_children takes nothing that filters a table's columns.
    assert.equal(lastSentence("admin_get_asset_children"), "Nothing this tool takes narrows the request: view the rest in the Satori console.");
    assert.match(section(skill("satori-classify.md"), "Step 6"), /If the note gives no call to make \(it says to view the rest in the Satori console\)/);
    // admin_list_access_rules takes the rule type, a filter.
    assert.match(lastSentence("admin_list_access_rules"), /^Narrow the request \(filters\)/);
    assert.match(section(skill("satori-access.md"), "Step 4"), /If the note gives no call to make \(it says to narrow the request\)/);
  });
});

describe("satori-query reads user_start_query_session's result as the tool returns it", () => {
  const text = skill("satori-query.md");

  test("Step 3 lists every field the result has, notes included", () => {
    const step3 = section(text, "Step 3");
    for (const field of ["matchingDataStores", "yourAccessibleDatasets", "totalAccessible", "requestableDatasets", "notes", "nextSteps"]) {
      assert.match(step3, new RegExp(`\`${field}\``), field);
    }
  });

  test("with notes and no accessible dataset, it says the list is partial and follows nextSteps before saying there is no access", () => {
    assert.match(
      text,
      /If `notes` is present and `yourAccessibleDatasets` is empty, the dataset list is partial: don't tell the user they have no access\..*follow `nextSteps`/
    );
  });

  test("Branch B picks from requestableDatasets first, and browses only when it is empty", () => {
    const branchB = text.slice(text.indexOf("### Branch B"), text.indexOf("## Step 5"));
    assert.match(branchB, /Pick the dataset from `requestableDatasets`.*Only if that list is empty, call `user_browse_datasets`/);
  });

  test("Branch A shows fields the dataset records have, and no access level", () => {
    const branchA = text.slice(text.indexOf("### Branch A"), text.indexOf("### Branch B"));
    assert.doesNotMatch(branchA, /dataset name, access level/);
    assert.match(branchA, /dataset name \(ID\), and its data stores' names and types/);
    assert.match(branchA, /The records have no access level, so don't show or guess one/);
  });
});
