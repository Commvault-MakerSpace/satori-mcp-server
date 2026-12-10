/**
 * Admin: account settings, data portal configuration, theme, and notifications.
 *
 * The two settings updates are PUTs of a whole object (AccountSettingsInput,
 * AccountDataPortalSettingsDto), so they read the account first
 * (GET /api/accounts/{id}, AccountOutput) and send back what the caller
 * leaves out. A setting the account record doesn't show is taken as not set,
 * except where the record or another read shows it must exist: SSO that is on
 * needs its SAML metadata, and the predefined purposes and default purpose
 * are checked against their own endpoint. Then the update stops instead. A
 * call that sets the purposes or the default purpose also stops if the
 * default would not be one of the purposes.
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import { SatoriClient } from "../satori-client.js";
import { safeCall, isRecord, fail, quoteServerValue, type Json } from "./shared.js";

/** int32 fields in the spec. */
const INT32_MAX = 2_147_483_647;

/**
 * ExpirationTimeDto.timeframe (8882-8908): Java ChronoUnit names,
 * case-sensitive. The input takes all of them, as admin_update_user_access_settings
 * does for the same DTO, and a current value in any of them can be sent back.
 */
const EXPIRATION_TIMEFRAMES = [
  "Nanos",
  "Micros",
  "Millis",
  "Seconds",
  "Minutes",
  "Hours",
  "HalfDays",
  "Days",
  "Weeks",
  "Months",
  "Years",
  "Decades",
  "Centuries",
  "Millennia",
  "Eras",
  "Forever",
] as const;

interface ExpirationTime {
  value: number;
  timeframe: string;
  description?: string;
}

interface PreDefinedPurpose {
  purpose: string;
  requiredReason?: boolean;
}

/** PreDefinedDataAccessPurposeDto (8942-8948). */
const purposeArg = z.strictObject({
  purpose: z.string().min(1).describe("The purpose as users see it, e.g. Quarterly reporting"),
  requiredReason: z
    .boolean()
    .optional()
    .describe("true if a user who picks this purpose must also give a reason"),
});

/**
 * NotificationSettingDto (9060-9077). Strict, so that a misspelled key is
 * refused rather than dropped, except for updatedAt: NotificationSettingOutput
 * (8921-8941) has it and the input doesn't, so a setting copied from before
 * (the result of this tool) is accepted with it, and it is not sent.
 */
const notificationArg = z.strictObject({
  notificationKeys: z
    .array(z.string().min(1))
    .min(1)
    .describe(
      "The DAC alerts this setting covers, as Satori names them. The API doesn't list the names; take them " +
        "from the Satori console or ask the user."
    ),
  recipients: z
    .array(z.string().min(1))
    .min(1)
    .describe("Who is notified: email addresses for EMAIL; for SLACK, the recipients as the Satori console takes them"),
  channel: z.enum(["EMAIL", "SLACK"]).describe("EMAIL or SLACK"),
  active: z.boolean().describe("true to turn this setting on, false to turn it off"),
  updatedAt: z
    .unknown()
    .optional()
    .describe("As before shows it: accepted, with any value, and not sent, since the API doesn't take it"),
});

/**
 * Read the account (GET /api/accounts/{id}, AccountOutput 8790-8850) before
 * changing its settings. Any failure, or an answer that is not a record with
 * an id or a name, stops the update before anything is written.
 */
async function readAccount(client: SatoriClient): Promise<Json> {
  let cur: unknown;
  try {
    cur = await client.getAccount();
  } catch (err) {
    fail(
      `Could not read the account's current settings, so nothing was changed (${String((err as Error)?.message ?? err)}).`
    );
  }
  if (!isRecord(cur) || (typeof cur.id !== "string" && typeof cur.name !== "string")) {
    fail("Satori returned no readable account record, so the current settings can't be kept. Nothing was changed.");
  }
  return cur;
}

/** Most settings a notifications note names one by one. */
const MAX_NAMED_SETTINGS = 10;

/**
 * The note for a notifications update whose list leaves out settings the
 * account has (NotificationSettingOutput, 8921-8941): each current setting
 * that no setting passed matches on channel and the set of notificationKeys,
 * named by its place in before and by those two fields (Satori's values,
 * quoted on one line and cut: quoteServerValue). undefined when none is left
 * out. Nothing is refused: the API doesn't say whether the list replaces the
 * account's settings or is added to them.
 */
function leftOutNotifications(
  before: unknown[],
  given: readonly { notificationKeys: string[]; channel: string }[]
): string | undefined {
  const keySet = (keys: readonly unknown[]) => JSON.stringify([...new Set(keys.map(String))].sort());
  const passed = new Set(given.map((n) => JSON.stringify([n.channel, keySet(n.notificationKeys)])));
  const left: string[] = [];
  before.forEach((s, i) => {
    const rec = isRecord(s) ? s : {};
    const keys = Array.isArray(rec.notificationKeys) ? rec.notificationKeys : [];
    if (passed.has(JSON.stringify([rec.channel, keySet(keys)]))) return;
    const shownKeys = keys.length > 0 ? keys.map((k) => quoteServerValue(k)).join(", ") : "no notificationKeys";
    left.push(`before[${i}] (${quoteServerValue(rec.channel)}: ${shownKeys})`);
  });
  if (left.length === 0) return undefined;
  const more = left.length - MAX_NAMED_SETTINGS;
  const named = left.slice(0, MAX_NAMED_SETTINGS).join("; ") + (more > 0 ? `; and ${more} more` : "");
  return (
    `The list sent leaves out ${left.length} of the ${before.length} notification settings the account had: ` +
    `${named}. The API doesn't say whether the list replaces the account's settings or is added to them, so ` +
    "these may have been removed. To keep them, send them again as before shows them (updatedAt is accepted and " +
    "not sent)."
  );
}

/**
 * The value to send for one field of a read-modify-write update: the
 * requested one, else the current one if it is set and of the expected type.
 * A current value that isn't set (absent or null) is left out; one of another
 * type stops the update.
 */
function keepField<T>(
  requested: T | undefined,
  current: unknown,
  isType: (v: unknown) => v is T,
  unreadable: () => never
): T | undefined {
  if (requested !== undefined) return requested;
  if (current === undefined || current === null) return undefined;
  return isType(current) ? current : unreadable();
}

const isBoolean = (v: unknown): v is boolean => typeof v === "boolean";
const isString = (v: unknown): v is string => typeof v === "string";
const isInt32 = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && Math.abs(v) <= INT32_MAX;

/** ExpirationTimeDto as the GET returns it, in the input shape; undefined if it can't be sent back. */
function expirationInput(v: unknown): ExpirationTime | undefined {
  if (!isRecord(v) || !isInt32(v.value)) return undefined;
  if (typeof v.timeframe !== "string" || !(EXPIRATION_TIMEFRAMES as readonly string[]).includes(v.timeframe)) {
    return undefined;
  }
  const out: ExpirationTime = { value: v.value, timeframe: v.timeframe };
  if (v.description !== undefined && v.description !== null) {
    if (typeof v.description !== "string") return undefined;
    out.description = v.description;
  }
  return out;
}

/** PreDefinedDataAccessPurposeDto list as the GET returns it, in the input shape; undefined if it can't be. */
function purposesInput(v: unknown): PreDefinedPurpose[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: PreDefinedPurpose[] = [];
  for (const p of v) {
    if (!isRecord(p) || typeof p.purpose !== "string") return undefined;
    const item: PreDefinedPurpose = { purpose: p.purpose };
    if (p.requiredReason !== undefined && p.requiredReason !== null) {
      if (typeof p.requiredReason !== "boolean") return undefined;
      item.requiredReason = p.requiredReason;
    }
    out.push(item);
  }
  return out;
}

/** A record in the shape of PreDefinedDataAccessPurposesOutput (8969-8977): it has purposes or defaultPurpose. */
function isPurposesOutput(v: unknown): v is Json {
  return isRecord(v) && ("purposes" in v || "defaultPurpose" in v);
}

/**
 * Whether GET /api/accounts/{id}/settings/data-portal/pre-defined-data-access-purposes
 * shows any purpose and a default purpose (spec 143-170). The spec's answer
 * is a list of PreDefinedDataAccessPurposesOutput { purposes, defaultPurpose }
 * (8969-8977); a single such record is read the same way. undefined if the
 * answer can't be read that way, including a list with an item of another
 * shape (such as {} or a bare { purpose }), which says nothing about whether
 * the account has purposes or a default purpose.
 */
function shownByPurposesEndpoint(answer: unknown): { purposes: boolean; defaultPurpose: boolean } | undefined {
  let items: unknown[];
  if (Array.isArray(answer)) items = answer;
  else if (isPurposesOutput(answer)) items = [answer];
  else return undefined;
  const shown = { purposes: false, defaultPurpose: false };
  for (const item of items) {
    if (!isPurposesOutput(item)) return undefined;
    if (item.purposes !== undefined && item.purposes !== null) {
      if (!Array.isArray(item.purposes)) return undefined;
      if (item.purposes.length > 0) shown.purposes = true;
    }
    if (item.defaultPurpose !== undefined && item.defaultPurpose !== null) {
      if (typeof item.defaultPurpose !== "string") return undefined;
      if (item.defaultPurpose !== "") shown.defaultPurpose = true;
    }
  }
  return shown;
}

export function registerAdminAccountTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Account Settings ────────────────────────────────────────────

  server.tool(
    "admin_update_account_settings",
    "Update the account's general settings: its name and SSO (ssoEnabled, ssoMetadataXml, ssoValidLoginHours). " +
      "The account is read first and the settings you leave out are sent back as they are. " +
      "ssoMetadataXml is the SAML metadata XML from your identity provider (Okta, Azure AD, etc.); " +
      "ssoValidLoginHours is how many hours an SSO login stays valid. While SSO is on (or being turned on), the " +
      "metadata is always sent: if Satori doesn't return the current metadata and you don't pass ssoMetadataXml, " +
      "nothing is changed and the error asks for it. Pass at least one setting. If a current setting can't be " +
      "sent back as it is, nothing is changed and the error says what to pass. " +
      "This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).optional().describe("New account name. Leave out to keep the current one."),
      ssoEnabled: z.boolean().optional().describe("Enable or disable SSO. Leave out to keep the current setting."),
      ssoMetadataXml: z
        .string()
        .optional()
        .describe("SAML metadata XML from your identity provider. Leave out to keep the current metadata."),
      ssoValidLoginHours: z
        .number()
        .int()
        .min(1)
        .max(INT32_MAX)
        .optional()
        .describe("Hours an SSO login stays valid, a whole number. Leave out to keep the current value."),
    },
    async (args) =>
      safeCall(async () => {
        if (
          args.name === undefined &&
          args.ssoEnabled === undefined &&
          args.ssoMetadataXml === undefined &&
          args.ssoValidLoginHours === undefined
        ) {
          fail(
            "Nothing to change: pass at least one of name, ssoEnabled, ssoMetadataXml and ssoValidLoginHours. " +
              "Nothing was changed."
          );
        }
        const cur = await readAccount(client);
        const unreadable = (field: string) => (): never =>
          fail(`The account's current ${field} could not be read and so can't be kept. Nothing was changed. Pass ${field}.`);
        // AccountSettingsInput (9078-9091): name is required.
        const name = args.name ?? cur.name;
        if (typeof name !== "string" || name === "") unreadable("name")();
        const body: { name: string; ssoEnabled?: boolean; ssoMetadataXml?: string; ssoValidLoginHours?: number } = {
          name: name as string,
        };
        const ssoEnabled = keepField(args.ssoEnabled, cur.ssoEnabled, isBoolean, unreadable("ssoEnabled"));
        if (ssoEnabled !== undefined) body.ssoEnabled = ssoEnabled;
        const ssoMetadataXml = keepField(args.ssoMetadataXml, cur.ssoMetadataXml, isString, unreadable("ssoMetadataXml"));
        if (ssoMetadataXml !== undefined) body.ssoMetadataXml = ssoMetadataXml;
        const hours = keepField(args.ssoValidLoginHours, cur.ssoValidLoginHours, isInt32, unreadable("ssoValidLoginHours"));
        if (hours !== undefined) body.ssoValidLoginHours = hours;
        // A setting the record doesn't show is left out above, but SSO that is on can't work without its SAML
        // metadata, and Satori may leave the metadata out of the record. Sending SSO on without it could clear it.
        if (body.ssoEnabled === true && !body.ssoMetadataXml?.trim()) {
          fail(
            (args.ssoMetadataXml !== undefined
              ? "ssoMetadataXml is empty, but SSO would be on."
              : "SSO is on (or being turned on), but Satori returned no SAML metadata for the account, so the " +
                "current metadata can't be kept.") +
              " Nothing was changed. Pass ssoMetadataXml with the SAML metadata XML from your identity provider, " +
              "or ssoEnabled: false."
          );
        }
        // Metadata with no word on whether SSO is on: leaving ssoEnabled out could turn SSO off.
        if (body.ssoEnabled === undefined && body.ssoMetadataXml?.trim()) {
          unreadable("ssoEnabled")();
        }
        return client.updateAccountSettings(body);
      })
  );

  // ── Account Theme, Portal, Notifications ───────────────────────

  server.tool(
    "admin_get_account_theme",
    "Retrieve the account's visual theme settings: colors, logo, and design customizations for the data portal.",
    {},
    async () => safeCall(() => client.getAccountTheme())
  );

  server.tool(
    "admin_get_identities_with_custom_expiration",
    "List all users and groups that have a custom temporary credentials expiration time configured " +
      "(different from the account default).",
    {},
    async () => safeCall(() => client.getIdentitiesWithCustomExpiration())
  );

  server.tool(
    "admin_update_data_portal_settings",
    "Update the data portal settings: the default expiration of users' temporary credentials " +
      "(defaultCredentialExpirationValue and defaultCredentialExpirationTimeframe, always passed together, e.g. 8 " +
      "and Hours), the predefined data access purposes users pick from when they request access, the default " +
      "purpose, and whether users may create personal access tokens. Check the expiration unit with the user: " +
      "Nanos, Micros and Millis are fractions of a second, so even the largest value (2147483647) lasts only " +
      "about 2 seconds in Nanos, 36 minutes in Micros or 25 days in Millis; Decades, Centuries, Millennia and Eras " +
      "are finite but very long (1 Decades is 10 years); only Forever has no end. The account is read first and " +
      "the settings you leave out are sent back as they are. preDefinedDataAccessPurposes replaces the whole " +
      "list: pass every purpose the portal should offer, including the current ones you keep " +
      "(admin_get_predefined_access_purposes shows them). defaultPurpose is the purpose text of one of those " +
      'purposes, written exactly as it is there (case and spaces count), or "" for no default; a default that ' +
      "isn't among the purposes is refused, so when the new list drops the current default, pass defaultPurpose " +
      "too. If the account record doesn't show the purposes or the default purpose, they are checked with the " +
      "endpoint admin_get_predefined_access_purposes uses; if that shows them or can't be read, nothing is changed " +
      "and the error asks for them. Pass at least one setting. If a current setting can't be sent back as it is, " +
      "nothing is changed and the error says what to pass. " +
      "This is a write operation — confirm before executing.",
    {
      defaultCredentialExpirationValue: z
        .number()
        .int()
        .min(1)
        .max(INT32_MAX)
        .optional()
        .describe("How many timeframe units temporary credentials last by default, a whole number from 1, e.g. 8"),
      defaultCredentialExpirationTimeframe: z
        .enum(EXPIRATION_TIMEFRAMES)
        .optional()
        .describe(
          "The unit of defaultCredentialExpirationValue, spelled and capitalised exactly as listed: usually " +
            "Minutes, Hours, HalfDays (12 hours), Days or Weeks. The API also takes Nanos, Micros, Millis, Seconds, " +
            "Months, Years, Decades, Centuries, Millennia, Eras and Forever."
        ),
      preDefinedDataAccessPurposes: z
        .array(purposeArg)
        .optional()
        .describe(
          'The complete list of purposes, each { "purpose": "<text>", "requiredReason": true|false }. ' +
            "Leave out to keep the current ones."
        ),
      defaultPurpose: z
        .string()
        .optional()
        .describe(
          "The purpose preselected for users: the purpose text of one of the purposes (those in " +
            "preDefinedDataAccessPurposes, or the current ones if you leave that out), written exactly as it is " +
            'there, or "" for no default. Leave out to keep the current one.'
        ),
      enablePersonalAccessToken: z
        .boolean()
        .optional()
        .describe("Whether users may create personal access tokens. Leave out to keep the current setting."),
    },
    async (args) =>
      safeCall(async () => {
        const value = args.defaultCredentialExpirationValue;
        const timeframe = args.defaultCredentialExpirationTimeframe;
        if (
          value === undefined &&
          timeframe === undefined &&
          args.preDefinedDataAccessPurposes === undefined &&
          args.defaultPurpose === undefined &&
          args.enablePersonalAccessToken === undefined
        ) {
          fail(
            "Nothing to change: pass at least one of defaultCredentialExpirationValue with " +
              "defaultCredentialExpirationTimeframe, preDefinedDataAccessPurposes, defaultPurpose and " +
              "enablePersonalAccessToken. Nothing was changed."
          );
        }
        // ExpirationTimeDto (8882-8908) needs both: a value without a unit, or a unit without a value, means nothing.
        if ((value === undefined) !== (timeframe === undefined)) {
          fail(
            "Pass defaultCredentialExpirationValue and defaultCredentialExpirationTimeframe together, e.g. 8 and " +
              "Hours. Nothing was changed."
          );
        }
        const account = await readAccount(client);
        const unreadable = (what: string, pass: string) => (): never =>
          fail(`The account's current ${what} could not be read and so can't be kept. Nothing was changed. Pass ${pass}.`);
        // AccountOutput.dataPortalSettings is an AccountDataPortalSettingsDto (8777-8789); none set means nothing
        // to keep. Settings in another form can't be kept, so then every setting has to be passed.
        const dps = account.dataPortalSettings;
        const everySettingPassed =
          value !== undefined &&
          args.preDefinedDataAccessPurposes !== undefined &&
          args.defaultPurpose !== undefined &&
          args.enablePersonalAccessToken !== undefined;
        if (dps !== undefined && dps !== null && !isRecord(dps) && !everySettingPassed) {
          unreadable(
            "data portal settings",
            "every setting: the expiration value and timeframe, preDefinedDataAccessPurposes, defaultPurpose and " +
              "enablePersonalAccessToken"
          )();
        }
        const cur: Json = isRecord(dps) ? dps : {};

        const body: {
          defaultTemporaryCredentialsExpirationTime?: ExpirationTime;
          preDefinedDataAccessPurposes?: PreDefinedPurpose[];
          defaultPurpose?: string;
          enablePersonalAccessToken?: boolean;
        } = {};
        if (value !== undefined && timeframe !== undefined) {
          body.defaultTemporaryCredentialsExpirationTime = { value, timeframe };
        } else {
          const c = cur.defaultTemporaryCredentialsExpirationTime;
          if (c !== undefined && c !== null) {
            body.defaultTemporaryCredentialsExpirationTime =
              expirationInput(c) ??
              unreadable(
                "default credential expiration",
                "defaultCredentialExpirationValue and defaultCredentialExpirationTimeframe"
              )();
          }
        }
        if (args.preDefinedDataAccessPurposes !== undefined) {
          body.preDefinedDataAccessPurposes = args.preDefinedDataAccessPurposes.map((p) =>
            p.requiredReason === undefined ? { purpose: p.purpose } : { purpose: p.purpose, requiredReason: p.requiredReason }
          );
        } else {
          const c = cur.preDefinedDataAccessPurposes;
          if (c !== undefined && c !== null) {
            body.preDefinedDataAccessPurposes =
              purposesInput(c) ?? unreadable("predefined data access purposes", "preDefinedDataAccessPurposes")();
          }
        }
        const defaultPurpose = keepField(
          args.defaultPurpose,
          cur.defaultPurpose,
          isString,
          unreadable("default purpose", "defaultPurpose")
        );
        if (defaultPurpose !== undefined) body.defaultPurpose = defaultPurpose;

        const pat = keepField(
          args.enablePersonalAccessToken,
          cur.enablePersonalAccessToken,
          isBoolean,
          unreadable("personal access token setting", "enablePersonalAccessToken")
        );
        if (pat !== undefined) body.enablePersonalAccessToken = pat;

        // The account record may leave the purposes or the default purpose out although the account has them.
        // Before leaving either out, ask their own endpoint; if it shows them, or can't be read, stop.
        const missing = [
          ...(body.preDefinedDataAccessPurposes === undefined ? ["preDefinedDataAccessPurposes"] : []),
          ...(body.defaultPurpose === undefined ? ["defaultPurpose"] : []),
        ];
        if (missing.length > 0) {
          const stop = (why: string, pass: string[]): never =>
            fail(
              `The account record doesn't show its ${missing.join(" or ")}, ${why} Nothing was changed. ` +
                `Pass ${pass.join(" and ")}` +
                (pass.includes("preDefinedDataAccessPurposes") ? " ([] for no purposes)" : "") +
                "; admin_get_predefined_access_purposes shows the current ones."
            );
          let answer: unknown;
          try {
            answer = await client.getPreDefinedDataAccessPurposes();
          } catch (err) {
            stop(`and checking them failed (${String((err as Error)?.message ?? err)}).`, missing);
          }
          const shown =
            shownByPurposesEndpoint(answer) ??
            stop("and their own endpoint gave an answer that couldn't be read.", missing);
          const keptOut = missing.filter((f) => (f === "defaultPurpose" ? shown.defaultPurpose : shown.purposes));
          if (keptOut.length > 0) {
            stop("but admin_get_predefined_access_purposes shows them, so they can't be kept as they are.", keptOut);
          }
        }

        // The default purpose is one of the purposes users pick from. When this call sets the purposes or the
        // default, don't send a default the purposes no longer offer. Purposes still left out of the body here
        // are ones the endpoint showed none of. The match is exact: "Audit " or "audit" is not "Audit".
        if (args.preDefinedDataAccessPurposes !== undefined || args.defaultPurpose !== undefined) {
          const dflt = body.defaultPurpose;
          const offered = (body.preDefinedDataAccessPurposes ?? []).map((p) => p.purpose);
          if (dflt !== undefined && dflt !== "" && !offered.includes(dflt)) {
            // Quoted as JSON so that leading or trailing spaces show. The current default is Satori's value, so
            // it is quoted on one line and cut (quoteServerValue); the caller's own is quoted whole.
            const quoted = args.defaultPurpose === undefined ? quoteServerValue(dflt) : JSON.stringify(dflt);
            const exact = "The purpose text must match exactly, case and spaces included.";
            if (args.defaultPurpose === undefined) {
              fail(
                `The account's current default purpose, ${quoted}, is not one of the new ` +
                  `preDefinedDataAccessPurposes. ${exact} Nothing was changed. Pass defaultPurpose too: the ` +
                  'purpose text of one of the new purposes, or "" for no default.'
              );
            }
            fail(
              args.preDefinedDataAccessPurposes !== undefined
                ? `defaultPurpose ${quoted} is not one of the purposes in preDefinedDataAccessPurposes. ${exact} ` +
                    'Nothing was changed. Pass defaultPurpose as the purpose text of one of them, or "" for no ' +
                    "default, or add it to preDefinedDataAccessPurposes."
                : `defaultPurpose ${quoted} is not one of the account's purposes (admin_get_predefined_access_purposes ` +
                    `shows them). ${exact} Nothing was changed. Pass defaultPurpose as the purpose text of one of ` +
                    'them, or "" for no default, or pass preDefinedDataAccessPurposes with every purpose, this one ' +
                    "included."
            );
          }
        }
        return client.updateDataPortalSettings(body);
      })
  );

  server.tool(
    "admin_update_account_notifications",
    "Send the account's notification settings for DAC alerts (DAC version updates and certificate expirations). " +
      'notifications is a list of settings, each { "notificationKeys": ["<alert name>"], "recipients": ' +
      '["<recipient>"], "channel": "EMAIL" or "SLACK", "active": true or false }. The account is read first, and ' +
      "if that fails nothing is sent. The result is { before, saved }: before is the notification settings the " +
      "account had before this call (null if its record doesn't show them), and saved is Satori's answer. The API " +
      "calls this an update and doesn't say whether the list replaces the account's settings or is added to " +
      "them. When the list leaves out a setting before has (one with the same channel and notificationKeys), the " +
      "result also has a note naming it, since it may have been removed; to keep it, send it again as before " +
      "shows it (its updatedAt is accepted and not sent). Confirm with the user which settings the account " +
      "should have. " +
      "This is a write operation — confirm before executing.",
    {
      notifications: z
        .array(notificationArg)
        .min(1)
        .describe("The notification settings, each an object as described above"),
    },
    async (args) =>
      safeCall(async () => {
        const cur = await readAccount(client);
        const v = cur.notificationsSettings;
        const before = Array.isArray(v) ? v : null;
        const note = before && leftOutNotifications(before, args.notifications);
        const saved = await client.updateAccountNotifications(
          args.notifications.map(({ notificationKeys, recipients, channel, active }) => ({
            notificationKeys,
            recipients,
            channel,
            active,
          }))
        );
        return note ? { note, before, saved } : { before, saved };
      })
  );

  // ── Pre-Defined Access Purposes ─────────────────────────────────

  server.tool(
    "admin_get_predefined_access_purposes",
    "Get the list of predefined data access purposes configured in the data portal. " +
      "These purposes appear as selectable options when users submit access requests.",
    {},
    async () => safeCall(() => client.getPreDefinedDataAccessPurposes())
  );
}
