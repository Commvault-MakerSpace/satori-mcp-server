/**
 * Admin: audit log, dashboards, analytics, and CSV exports.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import {
  DEFAULT_POLICY_OPTIONS,
  csvRecordEnds,
  sanitizeValue,
  type PolicyOptions,
  type ToolRegistrar,
} from "../tool-policy.js";
import { z } from "zod";
import {
  SatoriClient,
  DATA_FLOW_ACTION_TYPES,
  GOVERNED_QUERY_TYPES,
  type DataFlowWindow,
  type ExportPage,
} from "../satori-client.js";
import { safeCall, pageParams, isRecord, fail, checkWindow, refuseEmptyWindow, type Json } from "./shared.js";

const DAY_MS = 86_400_000;

/** Days the data-flow tools look back when the call leaves from out. */
export const DEFAULT_WINDOW_DAYS = 7;

/** pageSize of the audit log query: 1 to 1000, Satori's default 100 (2540, pageSize). */
const AUDIT_PAGE_SIZE_MAX = 1000;

/** The pageSize this server sends to a CSV export when the call leaves it out. */
export const EXPORT_DEFAULT_PAGE_SIZE = 500;

/**
 * Characters left free below the policy layer's output limit when this module
 * fits a result into it: room for the notes the policy layer adds (the data
 * notice, a redaction note) and for this module's own note, so the policy
 * layer never cuts the result again.
 */
export const OUTPUT_RESERVE = 3_000;

/** The policy layer's output limits (PolicyOptions) that this module fits its results into. */
export type AdminAuditOptions = Partial<Pick<PolicyOptions, "maxOutputChars" | "maxValueChars">>;

type Limits = Required<AdminAuditOptions>;

// ── Time window ─────────────────────────────────────────────────────

const epochMs = z.number().int().min(0);

/**
 * from and to of the data-flow tools. Every data-flow endpoint requires both
 * (int64, epoch ms); this server fills in the ones a call leaves out.
 */
const windowArgs = {
  from: epochMs
    .optional()
    .describe(
      "Start of the time window, in milliseconds since 1970-01-01T00:00:00Z (13 digits for current dates: " +
        `1796083200000 is 2026-12-01T00:00:00Z). Left out: ${DEFAULT_WINDOW_DAYS} days before to`
    ),
  to: epochMs
    .optional()
    .describe(
      "End of the time window, in milliseconds since 1970-01-01T00:00:00Z (13 digits for current dates). " +
        "Left out: the time of the call"
    ),
};

const WINDOW_SENTENCE =
  "It covers one time window, from and to in epoch milliseconds (13 digits for current dates; values that look " +
  "like seconds are refused). When they are left out, to is the time of the call and from " +
  `${DEFAULT_WINDOW_DAYS} days before to. `;

/**
 * The window a call asks for, with the defaults filled in. A from or to in
 * seconds is refused (checkWindow), and so is an empty window, also one that
 * is empty only once the defaults are filled in (a from later than now).
 */
function resolveWindow(args: { from?: number; to?: number }): DataFlowWindow {
  checkWindow(args.from, args.to);
  const to = args.to ?? Date.now();
  const from = args.from ?? Math.max(0, to - DEFAULT_WINDOW_DAYS * DAY_MS);
  refuseEmptyWindow(from, to);
  return { from, to };
}

function isoTime(ms: number): string | undefined {
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/** The window a result covers, in epoch ms and as UTC times. */
function describeWindow({ from, to }: DataFlowWindow) {
  return { from, to, fromUtc: isoTime(from), toUtc: isoTime(to) };
}

// ── Filters ─────────────────────────────────────────────────────────

const dataStoreIdsFilter = z
  .array(z.string())
  .optional()
  .describe("Only queries on these data stores: data store IDs, from admin_list_data_stores");
const userNamesFilter = z
  .array(z.string())
  .optional()
  .describe("Only queries by these users, by user name as the audit log shows it (usually an email address)");
const actionTypesFilter = z
  .array(z.enum(DATA_FLOW_ACTION_TYPES))
  .optional()
  .describe(
    "Only queries on which Satori took one of these actions: ACTION_NONE, ACTION_ALERT, ACTION_BLOCK, ACTION_MASK, " +
      "ACTION_REQUEST_BLOCK, ACTION_ROW_FILTER, ACTION_ORCH_MASK_POLICY_EXECUTED or " +
      "ACTION_ORCH_ROW_FILTER_POLICY_EXECUTED"
  );
const datasetsFilter = z
  .array(z.string())
  .optional()
  .describe("Only queries on these datasets: dataset IDs, from admin_list_datasets");

/** The filters of admin_query_audit_log and admin_export_audit_log (GET /api/data-flow/{accountId}/query, 2540). */
const auditFilterArgs = {
  dataStoreIdsFilter,
  userNamesFilter,
  toolsFilter: z.array(z.string()).optional().describe("Only queries from these tools (e.g. Tableau, Python, dbt)"),
  actionTypesFilter,
  tagsFilter: z.array(z.string()).optional().describe("Only queries with these classification tags"),
  countriesFilter: z
    .array(z.string())
    .optional()
    .describe("Only queries from these countries, named as the audit log records show them"),
  ipsFilter: z.array(z.string()).optional().describe("Only queries from these client IP addresses"),
  governedQueries: z
    .array(z.enum(GOVERNED_QUERY_TYPES))
    .optional()
    .describe("GOVERNED, UNGOVERNED or both. Leave out for every query"),
  datasetsFilter,
  securityPoliciesFilter: z
    .array(z.string())
    .optional()
    .describe(
      "Only queries to which these security policies applied. Pass security policy IDs, from " +
        "admin_list_security_policies; the API names this filter without saying whether it takes IDs or names"
    ),
  hasIncidentsFilter: z
    .boolean()
    .optional()
    .describe(
      "Sent to Satori as hasIncidentsFilter, which the API doesn't describe; true most likely keeps only " +
        "queries that raised incidents. Leave out for every query"
    ),
};

const AUDIT_FILTERS_SENTENCE =
  "Filters: data stores, users, tools, action types (ACTION_* values such as ACTION_BLOCK or ACTION_MASK), " +
  "classification tags, countries, client IP addresses, governed or ungoverned queries, datasets, security " +
  "policies and incidents. ";

// ── CSV exports ─────────────────────────────────────────────────────

/** page and pageSize of the four CSV exports (int32 in the spec, defaulting to 0 and 5). */
const exportPageArgs = {
  page: pageParams.page,
  pageSize: pageParams.pageSize.describe(
    `Rows per page, from 1. This server asks for ${EXPORT_DEFAULT_PAGE_SIZE} when this is left out (the API ` +
      "lists a default of 5)"
  ),
};

const EXPORT_PAGING =
  "The Satori API lists page and pageSize for this export without saying whether the CSV honours them, so this " +
  `server sends both: page 0 (the first page; pages are zero-based) and pageSize ${EXPORT_DEFAULT_PAGE_SIZE} unless ` +
  "given. A note before the CSV says how to read on; follow it. When the CSV holds exactly pageSize rows below its " +
  "header line, more rows may follow on the next page. Fewer rows most likely mean the last page, but Satori may " +
  "return fewer rows than pageSize asks for without saying so, so the note gives the page that tells. When the CSV " +
  "is longer than this server's output limit, it stops after the last whole row that fits, and the note gives a " +
  "page and pageSize that read on from there without skipping rows. That is not simply the next page, and its " +
  "first rows may repeat rows shown before (the note says how many): use those.";

/**
 * The way out of the next-page notes for an export that ignores page and
 * returns the same rows each time. After a full page, the rows after these
 * most likely exist but no page reaches them; after a short page, these are
 * all the rows there are.
 */
const SAME_ROWS_FULL =
  "If that call returns these same rows again, the export ignores page, so the rows after these can't be reached " +
  "page by page: download the whole export from the Satori console.";
const SAME_ROWS_SHORT =
  "If that call returns these same rows again, the export ignores paging and this CSV is all of it.";

// csvRecordEnds lives in the policy layer, which cuts every CSV after a whole record.
export { csvRecordEnds };

/** Records in a CSV text, not counting empty lines. A line break inside a quoted field doesn't end a record. */
export function csvRecordCount(csv: string): number {
  return csvRecordEnds(csv).length;
}

/**
 * One page of a CSV export, cut after the last whole row that fits in `room`
 * characters, with a note that says how to read on, or no note. The first
 * record is taken as the header line.
 *
 * - The CSV has more rows than pageSize: the export ignores pageSize, or
 *   counts it in records of several rows each. Which rows another page or
 *   pageSize would return is unknown, so a cut points to the Satori console.
 * - The CSV fits and holds exactly pageSize rows: more may follow on the next page.
 * - The CSV fits and holds fewer rows: most likely the last page, but Satori
 *   may cap pageSize without saying so, and the next page tells. On page 0
 *   that check asks for page 1 with pageSize set to the rows returned, which
 *   starts right after them whether or not there is a cap, and whether a cap
 *   is applied before or after the offset is taken. Later pages keep their
 *   pageSize: earlier pages that came back full rule a cap out.
 * - The CSV is cut after row k of this page: the rows after it are on no page
 *   of this pageSize that the model would ask for next, so the note names a
 *   pageSize (k) and page that start at or just before the first row not
 *   shown. A later page with fewer rows than pageSize is taken as the last
 *   page; the note gives the start that holds if it was capped instead.
 */
export function fitExportPage(
  csv: string,
  at: { page: number; pageSize: number },
  room: number
): { csv: string; note?: string } {
  const { page, pageSize } = at;
  const ends = csvRecordEnds(csv);
  const rows = Math.max(0, ends.length - 1);
  const overPageSize = rows > pageSize;
  const overNote =
    `Satori returned ${rows} rows below the header although pageSize was ${pageSize}, so this export ignores ` +
    "pageSize, or counts it in records that take more than one CSV row each.";

  if (csv.length <= room) {
    if (overPageSize) {
      return {
        csv,
        note:
          `${overNote} The CSV below is what it returned for page ${page}. To tell whether more rows exist, call ` +
          `again with page: ${page + 1} and pageSize: ${pageSize}: the same rows again mean the export ignores ` +
          "paging and this CSV is all of it, a CSV with only its header line means the export ended, and other " +
          "rows continue it.",
      };
    }
    if (rows === pageSize && rows > 0) {
      return {
        csv,
        note:
          `This CSV holds ${rows} rows below its header, as many as pageSize, so the export may continue: call ` +
          `again with page: ${page + 1} and pageSize: ${pageSize} for the next rows. ${SAME_ROWS_FULL}`,
      };
    }
    if (rows > 0) {
      // On page 0, pageSize = rows continues right after these rows even if
      // Satori caps pageSize; later pages came after full ones, so keep theirs.
      const checkSize = page === 0 ? rows : pageSize;
      return {
        csv,
        note:
          `This CSV holds ${rows} rows below its header, fewer than pageSize (${pageSize}), so it is most likely ` +
          "the export's last page. Satori may return fewer rows than pageSize asks for without saying so, though. " +
          `To make sure, call again with page: ${page + 1} and pageSize: ${checkSize}` +
          (checkSize !== pageSize ? ", and keep that pageSize for the pages after it" : "") +
          `. A CSV with only its header line means the export ended, and other rows continue it. ${SAME_ROWS_SHORT}`,
      };
    }
    return { csv };
  }

  // Not even the header fits: leave the cut to the policy layer, whose note
  // points to the Satori console.
  if (ends.length === 0 || ends[0] > room) return { csv };
  let kept = 0;
  while (kept < rows && ends[kept + 1] <= room) kept++;
  const shown = csv.slice(0, ends[kept]);

  if (kept === 0) {
    return {
      csv: shown,
      note:
        "The first row of this page is longer than this server's output limit, so only the header is shown. " +
        "For the rows, download the export from the Satori console.",
    };
  }
  if (overPageSize) {
    return {
      csv: shown,
      note:
        `${overNote} Only the first ${kept} of those rows fit in this server's output limit, so the CSV below ` +
        "stops there. Which page and pageSize would return the rows after it can't be told, so for the whole " +
        "export, download it from the Satori console.",
    };
  }
  // Where to read on: a page of size kept that starts at or just before the
  // first row not shown (zero-based, across the whole export).
  const resume = (firstNotShown: number) => {
    const at = Math.floor(firstNotShown / kept);
    return { at, repeated: firstNotShown - at * kept };
  };
  const next = resume(page * pageSize + kept);
  // A later page with fewer rows than pageSize is the last page, unless Satori
  // caps pageSize at that many rows; then the page started at page * rows.
  const capped = page > 0 && rows < pageSize ? resume(page * rows + kept) : undefined;
  // How many rows from the capped alternative on were shown before, when this
  // is the last page after all (always more than 0: the page started later).
  const cappedRepeatsOnLastPage = capped ? page * pageSize + kept - capped.at * kept : 0;
  return {
    csv: shown,
    note:
      `Only the first ${kept} of the ${rows} rows of this page fit in this server's output limit, so the CSV ` +
      `below stops after row ${kept}. The rows after it are not on page ${page + 1}. To read on without a gap, ` +
      `call again with page: ${next.at} and pageSize: ${kept}, and keep that pageSize for the pages after it` +
      (next.repeated > 0 ? `; the first ${next.repeated} rows of that page repeat rows shown here.` : ".") +
      (capped
        ? ` This page has fewer rows than pageSize (${pageSize}). That is expected on the export's last page, ` +
          `and the page above assumes it is. If the earlier pages at pageSize ${pageSize} didn't each hold ` +
          `${pageSize} rows, or you haven't read them, Satori may return at most ${rows} rows per page: then ` +
          `use page ${capped.at} instead, with the same pageSize (${kept}), which skips no row either way. ` +
          (capped.repeated > 0
            ? `Its first ${capped.repeated} rows repeat rows shown here if Satori caps pageSize`
            : "It starts right after the rows shown here if Satori caps pageSize") +
          `; if this is the export's last page, the first ${cappedRepeatsOnLastPage} rows from there on repeat ` +
          "rows shown before."
        : ""),
  };
}

/** A CSV export as the client returns it: { csv: "<file>" }. */
function isCsvResult(v: unknown): v is { csv: string } {
  return isRecord(v) && typeof v.csv === "string" && Object.keys(v).length === 1;
}

/** Run one CSV export page, fitted into the output limit, with its note before the CSV. */
async function exportCsv(
  read: (p: Required<ExportPage>) => Promise<unknown>,
  args: ExportPage,
  limits: Limits
) {
  const page = args.page ?? 0;
  const pageSize = args.pageSize ?? EXPORT_DEFAULT_PAGE_SIZE;
  let note: string | undefined;
  const out = await safeCall(async () => {
    const result = await read({ page, pageSize });
    if (!isCsvResult(result)) return result;
    const fitted = fitExportPage(result.csv, { page, pageSize }, limits.maxOutputChars - OUTPUT_RESERVE);
    note = fitted.note;
    return { csv: fitted.csv };
  });
  if (note) out.content.unshift({ type: "text" as const, text: note });
  return out;
}

// ── Audit log pages ─────────────────────────────────────────────────

/**
 * Fit one page of the audit log into the output limit. A page that doesn't
 * fit keeps its first records and loses its nextPageToken, because following
 * the token would skip the records that were cut; nextSteps says how to read
 * on. Sizes are measured as the policy layer will see them: secret-named
 * fields redacted and long values shortened.
 */
export function fitAuditPage(page: Json, limits: Limits): Json {
  const room = limits.maxOutputChars - OUTPUT_RESERVE;
  const shaped = sanitizeValue(page, { redact: true, maxValueChars: limits.maxValueChars }).value as Json;
  if (JSON.stringify(shaped, null, 2).length <= room) return page;
  if (!Array.isArray(page.records) || !Array.isArray(shaped.records)) return page;

  const records = page.records;
  const shapedRecords = shaped.records;
  const hadToken = typeof page.nextPageToken === "string" && page.nextPageToken !== "";
  const tokenNote = hadToken ? ", and so is nextPageToken: following it would skip them" : "";
  const steps = (kept: number) =>
    kept === 0
      ? `Even the first of the ${records.length} records of this page is longer than this server's output limit, ` +
        `so no record is shown${tokenNote}. Narrow the time window or the filters.`
      : `Only the first ${kept} of the ${records.length} records of this page fit in this server's output limit, ` +
        `so the others are left out${tokenNote}. To read every record, start again: call with the same from and ` +
        "to (see timeWindow) and filters, no nextPageToken, and " +
        `pageSize: ${Math.max(1, Math.floor((kept * 3) / 4))}, and keep that pageSize for the pages after it. ` +
        "Or narrow the time window or the filters.";
  const build = (base: Json, items: unknown[], kept: number): Json => {
    const { nextPageToken: _dropped, ...rest } = base;
    return { ...rest, records: items.slice(0, kept), nextSteps: steps(kept) };
  };
  const fits = (kept: number) => JSON.stringify(build(shaped, shapedRecords, kept), null, 2).length <= room;

  let lo = 0;
  let hi = records.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid)) lo = mid;
    else hi = mid - 1;
  }
  return build(page, records, lo);
}

/**
 * Register the audit, analytics and export tools. `options` are the policy
 * layer's output limits (index.ts passes its PolicyOptions), so the tools can
 * fit a long page themselves and say how to read on without skipping rows.
 */
export function registerAdminAuditTools(
  server: ToolRegistrar,
  client: SatoriClient,
  options: AdminAuditOptions = {}
): void {
  const limits: Limits = {
    maxOutputChars: options.maxOutputChars ?? DEFAULT_POLICY_OPTIONS.maxOutputChars,
    maxValueChars: options.maxValueChars ?? DEFAULT_POLICY_OPTIONS.maxValueChars,
  };

  // ── Audit & Monitoring ──────────────────────────────────────────

  server.tool(
    "admin_query_audit_log",
    "Query the audit log: the queries people and tools ran on the governed data stores, one page at a time. " +
      WINDOW_SENTENCE +
      AUDIT_FILTERS_SENTENCE +
      "The result has records, count (the number of matching queries), nextPageToken, and timeWindow (the from " +
      "and to used). Paging: leave nextPageToken out on the first call. While the result's nextPageToken is not " +
      "empty and fewer than count records have been read, call again with that nextPageToken and the same from, " +
      "to, filters and pageSize for the next page. A page longer than this server's output limit keeps only the " +
      "records that fit and has no nextPageToken, because following it would skip the others; its nextSteps say " +
      "how to read on.",
    {
      ...windowArgs,
      ...auditFilterArgs,
      pageSize: z
        .number()
        .int()
        .min(1)
        .max(AUDIT_PAGE_SIZE_MAX)
        .optional()
        .describe("Records per page, 1 to 1000. Satori returns 100 when this is left out"),
      nextPageToken: z
        .string()
        .optional()
        .describe(
          "Leave out for the first page. For the next page: the nextPageToken of the previous result, with the " +
            "same from, to (as its timeWindow shows them) and filters"
        ),
    },
    async (args) =>
      safeCall(async () => {
        // The token continues the query that returned it, so the window must
        // be that query's, not a new default one.
        if (args.nextPageToken && (args.from === undefined || args.to === undefined)) {
          fail(
            "A nextPageToken continues an earlier query, so pass that query's from and to as well (the timeWindow " +
              "of the result that returned the token shows them), with the same filters. Nothing was queried."
          );
        }
        const window = resolveWindow(args);
        const result = await client.queryAuditLog({ ...args, ...window });
        return isRecord(result) ? fitAuditPage({ ...result, timeWindow: describeWindow(window) }, limits) : result;
      })
  );

  server.tool(
    "admin_get_dashboard_metrics",
    "Get aggregated dashboard metrics: total data stores, active data stores, governed vs total queries, distinct users count. " +
      WINDOW_SENTENCE,
    { ...windowArgs, dataStoreIdsFilter, userNamesFilter },
    async (args) => safeCall(() => client.getDashboardMetrics({ ...args, ...resolveWindow(args) }))
  );

  server.tool(
    "admin_get_violation_summary",
    "Get enforcement action counts: masked, blocked, alerted, others. Essential for compliance posture. " +
      WINDOW_SENTENCE,
    { ...windowArgs, dataStoreIdsFilter, userNamesFilter, actionTypesFilter, datasetsFilter },
    async (args) => safeCall(() => client.getViolationSummary({ ...args, ...resolveWindow(args) }))
  );

  server.tool(
    "admin_get_data_flow_counters",
    "Aggregated data flow counters: data stores in use, distinct users, bytes processed, query counts. " +
      WINDOW_SENTENCE,
    { ...windowArgs, dataStoreIdsFilter },
    async (args) => safeCall(() => client.getDataFlowCounters({ ...args, ...resolveWindow(args) }))
  );

  server.tool(
    "admin_get_tools_breakdown",
    "See which BI/query tools (Python, Tableau, dbt, etc.) are accessing your data stores with query counts. " +
      WINDOW_SENTENCE,
    { ...windowArgs, dataStoreIdsFilter },
    async (args) => safeCall(() => client.getToolsBreakdown({ ...args, ...resolveWindow(args) }))
  );

  server.tool(
    "admin_export_audit_log",
    "Export the audit log as CSV: the queries in one time window that match the filters, which are those of " +
      "admin_query_audit_log. " +
      WINDOW_SENTENCE +
      "This export has no paging. A CSV longer than this server's output limit is cut after the last whole record " +
      "that fits (a query that spans several lines is never split), with a note; narrow the window or the filters " +
      "then.",
    { ...windowArgs, ...auditFilterArgs },
    async (args) => safeCall(() => client.exportDataFlow({ ...args, ...resolveWindow(args) }))
  );

  // ── Exports ─────────────────────────────────────────────────────

  server.tool(
    "admin_export_access_rules",
    "Export the account's data access rules, of every rule type, as CSV. " +
      EXPORT_PAGING,
    exportPageArgs,
    async (args) => exportCsv((p) => client.exportAccessRules(p), args, limits)
  );

  server.tool(
    "admin_export_access_rule_history",
    "Export the history of access rule changes (who created, changed or deleted rules, and when) as CSV. " +
      EXPORT_PAGING,
    exportPageArgs,
    async (args) => exportCsv((p) => client.exportAccessRuleHistory(p), args, limits)
  );

  server.tool(
    "admin_export_access_requests",
    "Export the account's access requests as CSV. " + EXPORT_PAGING,
    exportPageArgs,
    async (args) => exportCsv((p) => client.exportAccessRequests(p), args, limits)
  );

  server.tool(
    "admin_export_asset_inventory",
    "Export the data inventory (assets) as CSV; Satori exports at most 100,000 assets. " + EXPORT_PAGING,
    exportPageArgs,
    async (args) => exportCsv((p) => client.exportAssetInventory(p), args, limits)
  );
}
