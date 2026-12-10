/**
 * Admin: audit log, dashboards, analytics, and CSV exports.
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import { csvRecordEnds, type PolicyOptions, type ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
import { type Json } from "./shared.js";
/** Days the data-flow tools look back when the call leaves from out. */
export declare const DEFAULT_WINDOW_DAYS = 7;
/** The pageSize this server sends to a CSV export when the call leaves it out. */
export declare const EXPORT_DEFAULT_PAGE_SIZE = 500;
/**
 * Characters left free below the policy layer's output limit when this module
 * fits a result into it: room for the notes the policy layer adds (the data
 * notice, a redaction note) and for this module's own note, so the policy
 * layer never cuts the result again.
 */
export declare const OUTPUT_RESERVE = 3000;
/** The policy layer's output limits (PolicyOptions) that this module fits its results into. */
export type AdminAuditOptions = Partial<Pick<PolicyOptions, "maxOutputChars" | "maxValueChars">>;
type Limits = Required<AdminAuditOptions>;
export { csvRecordEnds };
/** Records in a CSV text, not counting empty lines. A line break inside a quoted field doesn't end a record. */
export declare function csvRecordCount(csv: string): number;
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
export declare function fitExportPage(csv: string, at: {
    page: number;
    pageSize: number;
}, room: number): {
    csv: string;
    note?: string;
};
/**
 * Fit one page of the audit log into the output limit. A page that doesn't
 * fit keeps its first records and loses its nextPageToken, because following
 * the token would skip the records that were cut; nextSteps says how to read
 * on. Sizes are measured as the policy layer will see them: secret-named
 * fields redacted and long values shortened.
 */
export declare function fitAuditPage(page: Json, limits: Limits): Json;
/**
 * Register the audit, analytics and export tools. `options` are the policy
 * layer's output limits (index.ts passes its PolicyOptions), so the tools can
 * fit a long page themselves and say how to read on without skipping rows.
 */
export declare function registerAdminAuditTools(server: ToolRegistrar, client: SatoriClient, options?: AdminAuditOptions): void;
