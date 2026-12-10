/**
 * Admin: users, groups, service accounts, identity providers, and SAML certificates.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import {
  SatoriClient,
  DATA_STORE_TYPES,
  IDP_GROUP_PROVIDERS,
  type DataStoreType,
  type DirectoryObjectInput,
  type GroupMemberInput,
} from "../satori-client.js";
import {
  SECRET_OUTPUT_DIR_ENV,
  SECRET_OUTPUT_DIR_REQUIREMENT,
  SecretOutputDirError,
  fileTimestamp,
  resolveSecretOutputDir,
  safeFileComponent,
  writeSecretFile,
} from "../secret-output.js";
import {
  safeCall,
  pageParams,
  searchParam,
  pagedList,
  updateProfileNames,
  readForUpdate,
  isRecord,
  fail,
  quoteServerValue,
  listedEntries,
  type ListedEntries,
  type Json,
} from "./shared.js";

export interface AdminIdentityOptions {
  /** SATORI_SECRET_OUTPUT_DIR: where new service account keys are written. */
  secretOutputDir?: string;
}

/**
 * Satori generates a service account key once and doesn't keep it (spec:
 * POST /api/service-accounts and POST /api/service-accounts/{id}/reset-api-key,
 * docs/satori_api_052026.yaml:545-546 and 606-607), and the policy layer never
 * returns apiKey. So the key is written to a private file, and without a
 * usable SATORI_SECRET_OUTPUT_DIR the tool refuses before calling Satori:
 * creating or resetting without keeping the key would leave the account with
 * a key nobody has.
 */
async function keyDirOrRefuse(options: AdminIdentityOptions, tool: string, consoleAction: string): Promise<string> {
  try {
    return await resolveSecretOutputDir(options.secretOutputDir);
  } catch (err) {
    const reason =
      err instanceof SecretOutputDirError
        ? err.message
        : `${SECRET_OUTPUT_DIR_ENV} could not be checked (${(err as Error).message})`;
    throw new Error(
      `${tool} did not run and nothing changed in Satori: ${reason}. ` +
        "Satori shows a new service account key only once and doesn't keep it, and this server never " +
        "returns keys in tool results, so it writes the key to a file instead. Ask the user to set " +
        `${SECRET_OUTPUT_DIR_ENV} to ${SECRET_OUTPUT_DIR_REQUIREMENT} and restart the server, or to ` +
        `${consoleAction} in the Satori console.`
    );
  }
}

/** Write the key from a create or reset response to a file; return the record without it. */
async function saveServiceAccountKey(
  response: unknown,
  dir: string,
  fallbackId: string | undefined,
  what: "created" | "reset"
): Promise<Record<string, unknown>> {
  const done = what === "created" ? "created the service account" : "reset the service account key";
  const findIt =
    what === "created" ? "Find the new service account with admin_list_service_accounts, then reset" : "Reset";
  if (response === null || typeof response !== "object" || Array.isArray(response)) {
    throw new Error(
      `Satori ${done} but returned an unexpected response, so no key was saved. ` +
        `${findIt} its key with admin_reset_service_account_key or in the Satori console.`
    );
  }
  const { apiKey, ...record } = response as Record<string, unknown>;
  const id = typeof record.id === "string" && record.id !== "" ? record.id : fallbackId ?? "unknown";
  if (typeof apiKey !== "string" || apiKey === "") {
    throw new Error(
      `Satori ${done} (${id}) but returned no key. ` +
        "Reset its key with admin_reset_service_account_key or in the Satori console."
    );
  }
  let keyFile: string;
  try {
    keyFile = await writeSecretFile(dir, `satori-service-account-${safeFileComponent(id)}-${fileTimestamp()}`, apiKey);
  } catch (err) {
    throw new Error(
      `Satori ${done} (${id}), but the key could not be written to ${dir} (${(err as Error).message}). ` +
        "Satori doesn't keep the key, so it is lost. Fix the directory, then reset the key again with " +
        "admin_reset_service_account_key or in the Satori console."
    );
  }
  return {
    ...record,
    keyFile,
    note:
      "The API key is in keyFile, readable only by the user running this server. Satori doesn't keep it. " +
      "Move it to your secret store and delete the file.",
  };
}

// ── Directory group members ─────────────────────────────────────────
// Spec references are to docs/satori_api_052026.yaml.

/** Where an IDP_GROUP member's provider comes from; the API has no read that returns it. */
const IDP_PROVIDER_HELP =
  "the kind of identity provider the group comes from: OKTA, AZURE, ONELOGIN or SCIM. admin_list_identity_providers " +
  "lists the account's identity providers by providerName but doesn't return this value, so if providerName " +
  "doesn't make it clear, ask the user";

type MemberType = GroupMemberInput["type"];

/**
 * The keys each member type takes (the GroupMemberInput subtypes, 13085-13178),
 * and the keys admin_get_group shows for it that the input doesn't take (the
 * GroupMemberOutput subtypes, 12971-13084: UsernameMemberOutput id,
 * IdpGroupMemberOutput id, email and displayName, DirectoryGroupMemberOutput
 * id; DbRoleMemberOutput has only dsType besides type and name). Output-only
 * keys are accepted, with any value, and not sent, so a member can be copied
 * from admin_get_group. Any other key is refused: a misspelled ds_type or
 * Provider would otherwise be dropped and the member sent without it.
 */
const MEMBER_KEYS: Record<MemberType, { input: readonly string[]; outputOnly: readonly string[] }> = {
  USERNAME: { input: ["type", "name", "email"], outputOnly: ["id"] },
  IDP_GROUP: { input: ["type", "name", "provider"], outputOnly: ["id", "email", "displayName"] },
  DB_ROLE: { input: ["type", "name", "dsType"], outputOnly: [] },
  DIRECTORY_GROUP: { input: ["type", "name"], outputOnly: ["id"] },
};

function listKeys(keys: readonly string[]): string {
  return keys.length <= 1 ? keys.join("") : `${keys.slice(0, -1).join(", ")} and ${keys[keys.length - 1]}`;
}

/**
 * GroupMemberInput (13138-13157): a union on type, one subtype each with its
 * own fields (UsernameMemberInput 13171-13178, IdpGroupMemberInput 13158-13170,
 * DbRoleMemberInput 13085-13122, DirectoryGroupMemberInput 13123-13126). The
 * spec marks no field required. name is required here because a member
 * without one names nobody, and an IDP_GROUP member's provider because a
 * current member without one is never sent back (memberInput): a member
 * passed is held to the same rule. A DB_ROLE member's dsType follows the
 * spec instead: optional, and sent only when given. A current DB_ROLE member
 * that the GET shows without one this tool takes is still never sent back
 * (memberInput says why). A USERNAME member's email of null or "", as
 * admin_get_group may show it, counts as left out, as it does for a kept
 * member. The variants are loose so that the refinement sees every key given
 * (MEMBER_KEYS); memberBody sends only the input keys.
 *
 * described: whether each field carries its description. The tool
 * descriptions explain the member objects in full (GROUP_MEMBERS_HELP), so
 * admin_update_group's addMembers and removeMembers take the same schema
 * without them, rather than repeat them in tools/list three times.
 */
function groupMemberSchema(described: boolean) {
  const d = <T extends z.ZodType>(schema: T, text: string): T => (described ? schema.describe(text) : schema);
  return z
    .discriminatedUnion("type", [
      z.looseObject({
        type: z.enum(["USERNAME"]),
        name: d(z.string().min(1), "The username Satori identifies the user by, e.g. their email from admin_list_users"),
        email: d(
          z.string().nullable().optional(),
          'The user\'s email address (optional; null or "", as admin_get_group may show it, counts as left out)'
        ),
      }),
      z.looseObject({
        type: z.enum(["IDP_GROUP"]),
        name: d(z.string().min(1), "The identity provider group's name, from admin_list_idp_groups"),
        provider: d(z.enum(IDP_GROUP_PROVIDERS), `Required: ${IDP_PROVIDER_HELP}`),
      }),
      z.looseObject({
        type: z.enum(["DB_ROLE"]),
        name: d(z.string().min(1), "The database role's name"),
        dsType: d(
          z.enum(DATA_STORE_TYPES).optional(),
          "Type of the data store the role belongs to, as admin_list_data_stores shows it. Optional, as in the " +
            "API, and sent only when given; pass it when you know it"
        ),
      }),
      z.looseObject({
        type: z.enum(["DIRECTORY_GROUP"]),
        name: d(z.string().min(1), "Name of another directory group, from admin_list_groups"),
      }),
    ])
    .superRefine((m, ctx) => {
      const { input, outputOnly } = MEMBER_KEYS[m.type];
      for (const key of Object.keys(m)) {
        if (input.includes(key) || outputOnly.includes(key)) continue;
        ctx.addIssue({
          code: "custom",
          path: [key],
          message:
            `Unknown key "${key}" in ${m.type === "IDP_GROUP" ? "an" : "a"} ${m.type} member, which takes ` +
            listKeys(input) +
            (outputOnly.length === 1
              ? ` (${outputOnly[0]}, as admin_get_group shows it, is accepted and not sent)`
              : outputOnly.length > 1
                ? ` (${listKeys(outputOnly)}, as admin_get_group shows them, are accepted and not sent)`
                : ""),
        });
      }
    });
}
const groupMemberArg = groupMemberSchema(true);
const groupMembersArg = z.array(groupMemberArg);
/** The same members, without field descriptions (groupMemberSchema). */
const groupMemberChangesArg = z.array(groupMemberSchema(false));

/** A member passed to the create or update tool, with only its input keys. */
function memberBody(m: z.infer<typeof groupMemberArg>): GroupMemberInput {
  switch (m.type) {
    case "USERNAME":
      return typeof m.email === "string" && m.email !== ""
        ? { type: m.type, name: m.name, email: m.email }
        : { type: m.type, name: m.name };
    case "IDP_GROUP":
      return { type: m.type, name: m.name, provider: m.provider };
    case "DB_ROLE":
      return m.dsType === undefined
        ? { type: m.type, name: m.name }
        : { type: m.type, name: m.name, dsType: m.dsType };
    case "DIRECTORY_GROUP":
      return { type: m.type, name: m.name };
  }
}

const GROUP_MEMBERS_HELP =
  "Each member is an object with a type and a name: " +
  '{ "type": "USERNAME", "name": "<username, e.g. the email from admin_list_users>", "email": "<optional>" }, ' +
  '{ "type": "IDP_GROUP", "name": "<group name from admin_list_idp_groups>", "provider": "<OKTA, AZURE, ONELOGIN ' +
  'or SCIM>" }, { "type": "DB_ROLE", "name": "<database role>", "dsType": "<type of its data store from ' +
  'admin_list_data_stores, e.g. SNOWFLAKE>" } or { "type": "DIRECTORY_GROUP", "name": "<another group\'s name ' +
  'from admin_list_groups>" }. provider is required. dsType is optional and sent only when given; pass it ' +
  "when you know it, because admin_update_group can't keep a DB_ROLE member that admin_get_group shows " +
  "without one when members is left out. " +
  `An IDP_GROUP member's provider is ${IDP_PROVIDER_HELP}; the API doesn't document it in admin_get_group's ` +
  "answer either, so a member copied from there may need it added. The fields admin_get_group shows that " +
  "these objects don't take (the id of a USERNAME, IDP_GROUP or DIRECTORY_GROUP member, and an IDP_GROUP " +
  "member's email and displayName) are accepted and not sent, and a USERNAME member's email of null or \"\" " +
  "counts as left out; any other key is refused.";

function isIdpProvider(v: unknown): v is (typeof IDP_GROUP_PROVIDERS)[number] {
  return typeof v === "string" && (IDP_GROUP_PROVIDERS as readonly string[]).includes(v);
}

function isDataStoreType(v: unknown): v is DataStoreType {
  return typeof v === "string" && (DATA_STORE_TYPES as readonly string[]).includes(v);
}

/** The member types this tool can send back. */
const MEMBER_TYPES: readonly unknown[] = ["USERNAME", "IDP_GROUP", "DB_ROLE", "DIRECTORY_GROUP"];

/**
 * A member as the GET returns it (GroupMemberOutput, 13050-13084) in the input
 * shape, or why it can't be. The output and input shapes differ: the output
 * carries ids and display fields the input doesn't take, and the spec's
 * IdpGroupMemberOutput has no provider. What the GET didn't give is never
 * guessed. An IDP_GROUP member without its provider can't be sent back,
 * because the input needs one. Nor can a DB_ROLE member without a dsType this
 * tool takes: the input doesn't need one, but the GET may leave out a dsType
 * the member has, and sending the member back without it could change it.
 */
function memberInput(m: unknown): GroupMemberInput | string {
  if (!isRecord(m)) return "not an object";
  if (typeof m.name !== "string" || m.name === "") {
    // A type this tool doesn't know is quoted, as the unknown type below.
    const what =
      typeof m.type !== "string"
        ? "member"
        : MEMBER_TYPES.includes(m.type)
          ? m.type
          : `unknown type ${quoteServerValue(m.type)}`;
    return `${what} without a name`;
  }
  switch (m.type) {
    case "USERNAME":
      return typeof m.email === "string" && m.email !== ""
        ? { type: "USERNAME", name: m.name, email: m.email }
        : { type: "USERNAME", name: m.name };
    case "IDP_GROUP":
      return isIdpProvider(m.provider)
        ? { type: "IDP_GROUP", name: m.name, provider: m.provider }
        : "IDP_GROUP without its provider";
    case "DB_ROLE":
      if (isDataStoreType(m.dsType)) return { type: "DB_ROLE", name: m.name, dsType: m.dsType };
      return typeof m.dsType === "string" && m.dsType !== ""
        ? `DB_ROLE whose dsType ${quoteServerValue(m.dsType)} this tool doesn't take`
        : "DB_ROLE without its data store type (dsType)";
    case "DIRECTORY_GROUP":
      return { type: "DIRECTORY_GROUP", name: m.name };
    default:
      return typeof m.type === "string" ? `unknown type ${quoteServerValue(m.type)}` : "no type";
  }
}

/**
 * Said by each refusal that asks for members (the whole list), which
 * addMembers and removeMembers can't replace there: they start from the same
 * current members. A list built from a read whose output was cut would remove
 * the members the cut left out.
 */
const CUT_MEMBERS_WARNING =
  "If admin_get_group's result has an `Output truncated:` note, the members it shows are incomplete: don't " +
  "build members from them, since the members it left out would be removed. Ask the user for the complete " +
  "list, or make the change in the Satori console.";

/**
 * Nested groups that DirectoryGroupOutput lists under subGroups (13016-13049)
 * but not as a DIRECTORY_GROUP member (matched by id or name). Sending the
 * members list back without them could take them out of the group.
 */
function nestedGroupsNotInMembers(label: string, cur: Json, members: unknown[]): string[] {
  const subs = cur.subGroups;
  if (subs === undefined || subs === null) return [];
  const unreadable = () =>
    fail(
      `Satori's answer for ${label} lists nested groups (subGroups) that can't be read, so it can't be checked that ` +
        "keeping the current members keeps them. Nothing was changed. Pass members explicitly: the complete list, " +
        'with { "type": "DIRECTORY_GROUP", "name": "<group name>" } for each nested group the group should keep ' +
        `(admin_get_group shows them). ${CUT_MEMBERS_WARNING}`
    );
  if (!Array.isArray(subs)) return unreadable();
  const missing: string[] = [];
  for (const sub of subs) {
    if (!isRecord(sub)) return unreadable();
    const id = typeof sub.id === "string" && sub.id !== "" ? sub.id : undefined;
    const name = typeof sub.name === "string" && sub.name !== "" ? sub.name : undefined;
    if (id === undefined && name === undefined) return unreadable();
    const listed = members.some(
      (m) =>
        isRecord(m) &&
        m.type === "DIRECTORY_GROUP" &&
        ((id !== undefined && m.id === id) || (name !== undefined && m.name === name))
    );
    if (!listed) missing.push(name !== undefined ? quoteServerValue(name) : `ID ${quoteServerValue(id)}`);
  }
  return missing;
}

/**
 * The current members of a group, to send back in an update that doesn't
 * change them. The PUT takes the whole DirectoryObjectInput, so members left
 * out could be cleared; members that can't be read, or that can't be sent
 * back as they are, stop the update, and so do nested groups listed only
 * under subGroups.
 */
function currentGroupMembers(label: string, cur: Json): GroupMemberInput[] {
  const v = cur.members;
  if (!Array.isArray(v)) {
    fail(
      `Satori's answer for ${label} doesn't list its members, so they can't be kept. Nothing was changed. ` +
        "Ask the user which members the group should have and pass members: the complete list " +
        "([] only if the group should have none)."
    );
  }
  const out: GroupMemberInput[] = [];
  const problems: string[] = [];
  v.forEach((m, i) => {
    const r = memberInput(m);
    if (typeof r === "string") problems.push(`member ${i + 1}: ${r}`);
    else out.push(r);
  });
  if (problems.length > 0) {
    fail(
      `${problems.length} of the current members of ${label} could not be read completely ` +
        `(${problems.slice(0, 5).join("; ")}${problems.length > 5 ? "; ..." : ""}), so they can't be kept. ` +
        "Nothing was changed. Pass members explicitly: the complete list the group should have, with each " +
        `IDP_GROUP member's provider (${IDP_PROVIDER_HELP}). Keep the dsType admin_get_group shows for a DB_ROLE ` +
        "member. For one it shows without a dsType this tool takes, give dsType (the type of the data store the " +
        "role is in) only if the user knows it: admin_list_data_stores gives each store's type but not which " +
        "store a role is in, so ask the user rather than picking a type. A DB_ROLE member passed without dsType " +
        `is sent without one, which could change it if Satori has a type for it. ${CUT_MEMBERS_WARNING}`
    );
  }
  const missing = nestedGroupsNotInMembers(label, cur, v);
  if (missing.length > 0) {
    fail(
      `Satori's answer for ${label} lists nested groups under subGroups that aren't in its members list ` +
        `(${missing.slice(0, 5).join(", ")}${missing.length > 5 ? ", ..." : ""}), so sending the current members ` +
        "back could take them out of the group. Nothing was changed. Pass members explicitly: the complete list, " +
        'with { "type": "DIRECTORY_GROUP", "name": "<group name>" } for each nested group the group should keep ' +
        `(admin_get_group shows a group's name). ${CUT_MEMBERS_WARNING}`
    );
  }
  return out;
}

/**
 * The field that tells apart members of one type that share a name: an
 * IDP_GROUP member's provider (groups of different identity providers may
 * have the same name) and a DB_ROLE member's dsType (roles of different data
 * store types may). Other types have none.
 */
function qualifierOf(type: unknown): "provider" | "dsType" | undefined {
  return type === "IDP_GROUP" ? "provider" : type === "DB_ROLE" ? "dsType" : undefined;
}

/** A member's provider or dsType (qualifierOf) when it gives one, else undefined. */
function qualifierValue(m: Json | GroupMemberInput): unknown {
  const key = qualifierOf(m.type);
  const v = key === undefined ? undefined : (m as Json)[key];
  return v === undefined || v === null || v === "" ? undefined : v;
}

/**
 * A member as a group update's result lists it: its type and name, and its
 * provider or dsType when it gives one, so that members sharing a name can
 * be told apart.
 */
function memberRef(m: Json | GroupMemberInput): Json {
  const key = qualifierOf(m.type);
  const v = qualifierValue(m);
  return key === undefined || v === undefined ? { type: m.type, name: m.name } : { type: m.type, name: m.name, [key]: v };
}

/**
 * Whether two members are the same member: the same type and name, and the
 * same provider for IDP_GROUP members and dsType for DB_ROLE members when
 * both give one (qualifierOf). A current member that admin_get_group shows
 * without one can't be told apart from a same-named member that has one, so
 * the two count as the same. The members changedMembers compares always have
 * an IDP_GROUP member's provider (memberInput, groupMemberArg), so there an
 * IDP_GROUP member is matched on its provider too.
 */
function sameMember(a: Json | GroupMemberInput, b: Json | GroupMemberInput): boolean {
  if (a.type !== b.type || a.name !== b.name) return false;
  const x = qualifierValue(a);
  const y = qualifierValue(b);
  return x === undefined || y === undefined || x === y;
}

/** A member the caller names, as an error names it. */
function namedMember(m: z.infer<typeof groupMemberArg>): string {
  const extra =
    m.type === "IDP_GROUP" ? ` (provider ${m.provider})` : m.type === "DB_ROLE" && m.dsType ? ` (dsType ${m.dsType})` : "";
  return `${m.type} ${quoteServerValue(m.name)}${extra}`;
}

/** What a group update did to the member list, as its result reports it beside Satori's answer. */
interface MemberChanges {
  removedMembers?: ListedEntries;
  addedMembers?: ListedEntries;
  alreadyMembers?: ListedEntries;
  note?: string;
}

/**
 * The member list of an update that adds or removes members: the current
 * members (currentGroupMembers, with all its refusals), without each member
 * removeMembers names, then with each addMembers entry that isn't already a
 * member. A removeMembers entry that matches no current member, or a DB_ROLE
 * entry without dsType that matches roles of more than one dsType, stops the
 * update: removing something else, or nothing, without a word would not be
 * what was asked.
 */
function changedMembers(
  label: string,
  cur: Json,
  add: z.infer<typeof groupMembersArg>,
  remove: z.infer<typeof groupMembersArg>
): { members: GroupMemberInput[]; changes: MemberChanges } {
  const current = currentGroupMembers(label, cur);
  const removed = new Set<number>();
  const problems: string[] = [];
  for (const entry of remove) {
    const matches = current.flatMap((m, i) => (sameMember(m, entry) ? [i] : []));
    if (matches.length === 0) {
      problems.push(`${namedMember(entry)} is not a current member`);
      continue;
    }
    const dsTypes = new Set(matches.map((i) => (current[i] as Json).dsType));
    if (entry.type === "DB_ROLE" && entry.dsType === undefined && dsTypes.size > 1) {
      problems.push(`${namedMember(entry)} matches roles of ${dsTypes.size} data store types; pass its dsType`);
      continue;
    }
    for (const i of matches) removed.add(i);
  }
  if (problems.length > 0) {
    fail(
      `removeMembers can't be applied to ${label}: ${problems.slice(0, 5).join("; ")}${problems.length > 5 ? "; ..." : ""}. ` +
        "Nothing was changed. A member is matched on its type and name, as admin_get_group shows them, and on " +
        "an IDP_GROUP member's provider and a DB_ROLE member's dsType (when given)."
    );
  }
  const kept = current.filter((_, i) => !removed.has(i));
  const added: GroupMemberInput[] = [];
  const already: GroupMemberInput[] = [];
  for (const entry of add) {
    const m = memberBody(entry);
    if (kept.some((k) => sameMember(k, m)) || added.some((k) => sameMember(k, m))) already.push(m);
    else added.push(m);
  }
  const changes: MemberChanges = {
    removedMembers: listedEntries(current.filter((_, i) => removed.has(i)).map(memberRef)),
    addedMembers: listedEntries(added.map(memberRef)),
  };
  if (already.length > 0) changes.alreadyMembers = listedEntries(already.map(memberRef));
  return { members: [...kept, ...added], changes };
}

/**
 * What a members list passed whole changes, compared with the members
 * Satori's read showed: the current members it doesn't have, and the members
 * it adds. Members the read shows without a type or name can't be compared,
 * and the note says how many.
 */
function replacedMembers(cur: Json, members: GroupMemberInput[]): MemberChanges {
  const v = cur.members;
  if (!Array.isArray(v)) {
    return {
      note:
        "Satori's answer before the update didn't list the group's members, so this result can't say which " +
        "members were removed or added.",
    };
  }
  const readable = v.filter(
    (m): m is Json => isRecord(m) && typeof m.type === "string" && typeof m.name === "string" && m.name !== ""
  );
  const changes: MemberChanges = {
    removedMembers: listedEntries(readable.filter((c) => !members.some((m) => sameMember(c, m))).map(memberRef)),
    addedMembers: listedEntries(members.filter((m) => !readable.some((c) => sameMember(c, m))).map(memberRef)),
  };
  const unreadable = v.length - readable.length;
  if (unreadable > 0) {
    changes.note =
      `${unreadable} of the members Satori's answer showed before the update have no type or name, so they are ` +
      "not in removedMembers even if the update removed them.";
  }
  return changes;
}

// ── User settings ───────────────────────────────────────────────────

/** ExpirationTimeDto.value is int32 (8882-8908). */
const INT32_MAX = 2_147_483_647;

/** ExpirationTimeDto.timeframe (8882-8908), case-sensitive as the spec writes it. */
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

// ── Azure SAML identity provider settings ───────────────────────────

/** AzureSamlIdentityProviderInput.provider (9699-9721). */
const IDP_PROVIDER_TYPES = ["OKTA_API", "AZURE_SAML", "AZURE_API", "ONELOGIN_API", "SCIM"] as const;

/** The settings of AzureSamlIdentityProviderInput (9699-9721) besides provider. */
const AZURE_SAML_FIELDS = [
  "providerPublicCert",
  "providerIdentifier",
  "providerLoginUrl",
  "consumerEntityId",
  "consumerServiceUrl",
] as const;
type AzureSamlField = (typeof AZURE_SAML_FIELDS)[number];

/**
 * Where the satoriPublicCert of the certificate tools comes from. Only
 * SamlIdpOutput, which every SAML write returns (the provider create and
 * update, and the certificate generate, activate, delete and extend), carries
 * the certificates.
 */
const SATORI_CERT_SOURCE =
  "a publicCert value from the satoriPublicCerts list (each entry has publicCert, expiryDate and active) in the " +
  "result of any of admin_generate_azure_saml_certificate, admin_activate_azure_saml_certificate, " +
  "admin_delete_azure_saml_certificate, admin_extend_azure_saml_certificate, admin_create_azure_saml_idp or " +
  "admin_update_azure_saml_idp for this provider (the latest such result has the most recent list). No read-only " +
  "tool returns the certificates (admin_get_identity_provider doesn't), and each of those tools changes the " +
  "provider, so if no such result is in the conversation, ask the user for the certificate rather than running " +
  "one of them just to get the list";

/**
 * Read an identity provider before replacing its SAML settings. The record
 * must be the provider asked for (its id). GET /api/identity-providers/{id}
 * returns IdentityProviderOutput (2928-2957, 9670-9698), which documents none
 * of the SAML settings, so the caller checks each one it needs.
 */
async function readIdentityProvider(client: SatoriClient, id: string, label: string): Promise<Json> {
  let cur: unknown;
  try {
    cur = await client.getIdentityProvider(id);
  } catch (err) {
    fail(
      `Could not read ${label} before changing it, so nothing was changed (${String((err as Error)?.message ?? err)}). ` +
        `Check the ID with admin_list_identity_providers, or pass all of ${AZURE_SAML_FIELDS.join(", ")}.`
    );
  }
  if (!isRecord(cur) || cur.id !== id) {
    fail(
      `Satori's answer for ${label} is not that provider's record, so its current settings are unknown. ` +
        "Nothing was changed. Check the ID with admin_list_identity_providers."
    );
  }
  return cur;
}

export function registerAdminIdentityTools(
  server: ToolRegistrar,
  client: SatoriClient,
  options: AdminIdentityOptions = {}
): void {
  // ── Users & Groups ──────────────────────────────────────────────

  server.tool(
    "admin_list_users",
    `List the account's users. ${pagedList("users")}`,
    { ...searchParam, ...pageParams },
    async (args) => safeCall(() => client.listUsers(args))
  );

  server.tool(
    "admin_get_user",
    "Get details of a specific user including roles and status.",
    { id: z.string().describe("User ID") },
    async (args) => safeCall(() => client.getUser(args.id))
  );

  server.tool(
    "admin_list_groups",
    `List the account's directory groups. ${pagedList("groups")}`,
    { ...searchParam, ...pageParams },
    async (args) => safeCall(() => client.listGroups(args))
  );

  server.tool(
    "admin_get_group",
    "Get a group's details and members.",
    { id: z.string().describe("Group ID") },
    async (args) => safeCall(() => client.getGroup(args.id))
  );

  server.tool(
    "admin_create_group",
    "Create a directory group in Satori's user directory. Groups can be used as identities in access rules " +
      `and policies. ${GROUP_MEMBERS_HELP} ` +
      "This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).describe("Group name"),
      description: z.string().optional().describe("Group description"),
      members: groupMembersArg.optional().describe("Initial members, each an object as described above"),
    },
    async (args) =>
      safeCall(() =>
        client.createGroup({
          name: args.name,
          description: args.description,
          members: args.members?.map(memberBody),
        })
      )
  );

  server.tool(
    "admin_update_group",
    "Update a directory group's name, description or members. The group is read first and the name, " +
      "description and members you leave out are sent back as they are. To add or remove some members, pass " +
      "addMembers, removeMembers or both: they apply to the members Satori returns on that read. removeMembers " +
      "goes first: each entry is matched to a current member on its type and name, an IDP_GROUP member's " +
      "provider, and a DB_ROLE member's dsType when given. An entry that matches no current member stops the " +
      "update, and so does a DB_ROLE entry without dsType that matches roles of more than one data store type. " +
      "An addMembers entry that is already a member (matched the same way, so one without dsType matches a role " +
      "of any data store type) changes nothing, not even the member's email: to change a member, remove it and " +
      "add it again in one call. members instead replaces the whole list, and can't be passed with addMembers " +
      "or removeMembers: pass it only to set the complete list, every member the group should have, including " +
      "the ones it already has and each nested group listed under subGroups as a DIRECTORY_GROUP member. If " +
      "admin_get_group's result has an `Output truncated:` note, the " +
      "members it shows are incomplete: use addMembers and removeMembers, not members built from that list, " +
      "since members it left out would be removed. With members, addMembers or removeMembers, " +
      "the result is { removedMembers, addedMembers, saved }: how many members the update removes and adds, " +
      "compared with the members read first, with the first 50 of each (type and name, with the provider or " +
      "dsType when known), and Satori's answer as saved; alreadyMembers lists addMembers entries that were " +
      "members already, and a note says when the members read first can't all be compared. With members, a " +
      "member without a provider or dsType, in the read or in members, is compared on type and name alone, so " +
      "removedMembers and addedMembers can miss a change of provider or data store type. " +
      `${GROUP_MEMBERS_HELP} Unless you pass members, nothing is changed if a current member can't be sent ` +
      "back as it is, for example an IDP_GROUP member without its provider, or a DB_ROLE member that " +
      "admin_get_group shows without a dsType or with one this tool doesn't take, since sending it back without " +
      "one could change it, or if a nested group under subGroups isn't in the members list. addMembers and " +
      "removeMembers can't be used then, and if admin_get_group's result was cut, members must not be built " +
      "from it: ask the user for the complete list, or make the change in the Satori console. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("Group ID, from admin_list_groups"),
      name: z.string().min(1).optional().describe("New group name. Leave out to keep the current name."),
      description: z.string().optional().describe("New description (\"\" clears it). Leave out to keep the current one."),
      members: groupMembersArg
        .optional()
        .describe(
          "The complete new member list, each an object as described above. Leave out to keep the current " +
            "members. Not with addMembers or removeMembers."
        ),
      addMembers: groupMemberChangesArg
        .optional()
        .describe(
          "Members to add to the current ones, each an object as described above. One that is already a member " +
            "(same type, name and IDP_GROUP provider, and the same dsType for a DB_ROLE member when both give " +
            "one) is not added again."
        ),
      removeMembers: groupMemberChangesArg
        .optional()
        .describe(
          "Members to take out of the current ones, each an object as described above, matched on type, name " +
            "and IDP_GROUP provider (and dsType for a DB_ROLE member, when given). One that matches no current " +
            "member stops the update."
        ),
    },
    async (args) =>
      safeCall(async () => {
        const add = args.addMembers ?? [];
        const remove = args.removeMembers ?? [];
        if (args.members !== undefined && (args.addMembers !== undefined || args.removeMembers !== undefined)) {
          fail(
            "Pass either members (the complete list) or addMembers and removeMembers (changes to the current " +
              "list), not both. Nothing was changed."
          );
        }
        if (args.name === undefined && args.description === undefined && args.members === undefined && add.length + remove.length === 0) {
          fail(
            "Pass name, description, members, addMembers or removeMembers: as it is, the call changes nothing. " +
              "Nothing was changed."
          );
        }
        const label = `group ${args.id}`;
        const cur = await readForUpdate(() => client.getGroup(args.id), label, "admin_list_groups");
        const name = args.name ?? cur.name;
        if (typeof name !== "string" || name === "") {
          fail(`The current name of ${label} could not be read, so it can't be kept. Nothing was changed. Pass name.`);
        }
        const body: DirectoryObjectInput = { name };
        const description = args.description ?? cur.description;
        if (typeof description === "string") body.description = description;
        let changes: MemberChanges | undefined;
        if (args.members !== undefined) {
          body.members = args.members.map(memberBody);
          changes = replacedMembers(cur, body.members);
        } else if (add.length + remove.length > 0) {
          const changed = changedMembers(label, cur, add, remove);
          body.members = changed.members;
          changes = changed.changes;
        } else {
          body.members = currentGroupMembers(label, cur);
        }
        const saved = await client.updateGroup(args.id, body);
        return changes ? { ...changes, saved } : saved;
      })
  );

  server.tool(
    "admin_delete_group",
    "Delete a directory group (ID from admin_list_groups). The API takes a force flag for this delete, false " +
      "unless passed, but doesn't document what it does; on the security policy delete the same flag removes " +
      "the deleted object from everything that references it. So Satori may refuse to delete a group that " +
      "access rules, policies or other groups still use unless force is true, and force: true may take the " +
      "group out of all of them. Pass force: true only when a delete without it is refused and the user " +
      "confirms. This is irreversible — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("Group ID, from admin_list_groups"),
      force: z
        .boolean()
        .optional()
        .describe("Sent as the API's force query flag (default false). Pass true only after the user confirms."),
    },
    async (args) => safeCall(() => client.deleteGroup(args.id, args.force))
  );

  server.tool(
    "admin_get_user_roles",
    "Get all roles assigned to a specific user.",
    { id: z.string().describe("User ID") },
    async (args) => safeCall(() => client.getUserRoles(args.id))
  );

  server.tool(
    "admin_update_user_roles",
    "Replace all roles for a user. Pass the complete list of role IDs to assign — " +
      "any roles not in the list are removed. Call admin_get_user_roles first to see current roles. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("User ID"),
      rolesIds: z.array(z.string()).describe("Complete list of role IDs to assign"),
    },
    async (args) => safeCall(() => client.updateUserRoles(args.id, args.rolesIds))
  );

  // ── Service Account Management ──────────────────────────────────

  server.tool(
    "admin_get_service_account",
    "Get details of a specific service account, including its ID, description, and status. " +
      "Use this to look up service accounts created for agent identities.",
    { id: z.string().describe("Service account ID") },
    async (args) => safeCall(() => client.getServiceAccount(args.id))
  );

  server.tool(
    "admin_create_service_account",
    "Create a new service account: a governed Satori identity for an agent or integration, separate from " +
      "any human user. Satori generates its API key once and doesn't keep it. This tool writes the key to a " +
      `new file (readable only by the user running this server) in ${SECRET_OUTPUT_DIR_ENV} and returns the ` +
      `file path as keyFile, never the key. If ${SECRET_OUTPUT_DIR_ENV} isn't set to a private directory, ` +
      "the tool refuses and creates nothing. This is a write operation — confirm with the user before executing.",
    {
      description: z
        .string()
        .describe("Human-readable description, e.g. 'Reporting agent — data science team'"),
    },
    async (args) =>
      safeCall(async () => {
        const dir = await keyDirOrRefuse(options, "admin_create_service_account", "create the service account");
        return saveServiceAccountKey(await client.createServiceAccount(args.description), dir, undefined, "created");
      })
  );

  server.tool(
    "admin_delete_service_account",
    "Delete a service account. All API keys associated with it are immediately invalidated. " +
      "This is irreversible — confirm with the user before executing.",
    { id: z.string().describe("Service account ID to delete") },
    async (args) => safeCall(() => client.deleteServiceAccount(args.id))
  );

  server.tool(
    "admin_reset_service_account_key",
    "Rotate a service account's API key, for example on a schedule or after a leak. The old key stops " +
      "working immediately, so anything using it needs the new one. Satori doesn't keep the new key. This tool " +
      `writes it to a new file (readable only by the user running this server) in ${SECRET_OUTPUT_DIR_ENV} and ` +
      `returns the file path as keyFile, never the key. If ${SECRET_OUTPUT_DIR_ENV} isn't set to a private ` +
      "directory, the tool refuses and the key is not reset. " +
      "This is a write operation — confirm with the user before executing.",
    { id: z.string().describe("Service account ID whose key should be rotated") },
    async (args) =>
      safeCall(async () => {
        const dir = await keyDirOrRefuse(options, "admin_reset_service_account_key", "reset the key");
        return saveServiceAccountKey(await client.resetServiceAccountKey(args.id), dir, args.id, "reset");
      })
  );

  // ── Service Account Roles ───────────────────────────────────────

  server.tool(
    "admin_get_service_account_roles",
    "Get all roles assigned to a specific service account.",
    { id: z.string().describe("Service account ID") },
    async (args) => safeCall(() => client.getServiceAccountRoles(args.id))
  );

  server.tool(
    "admin_set_service_account_role",
    "Assign a specific role to a service account. " +
      "Use admin_list_service_accounts and admin_get_service_account_roles to find IDs. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("Service account ID"),
      roleId: z.string().describe("Role ID to assign"),
    },
    async (args) => safeCall(() => client.setServiceAccountRole(args.id, args.roleId))
  );

  // ── User Admin Ops ──────────────────────────────────────────────

  server.tool(
    "admin_update_user_access_settings",
    "Set how long a user's Satori temporary database credentials stay valid: credentialExpirationValue units " +
      "of credentialExpirationTimeframe, e.g. 8 and Hours. Both are required. This is the only access setting " +
      "the API takes, and the call replaces the user's current one (admin_get_user shows it under " +
      "accessSettings.temporaryCredentialsExpirationTime). It can't remove a user's own setting to put them back " +
      "on the account's default (admin_get_identities_with_custom_expiration lists who has one). Check the unit " +
      "with the user: Nanos, Micros and Millis are fractions of a second, so even the largest value (2147483647) " +
      "keeps the credentials valid only about 2 seconds in Nanos, 36 minutes in Micros or 25 days in Millis, while " +
      "Decades, Centuries, Millennia and Eras keep them valid for decades or longer, and Forever means they don't " +
      "expire. This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("Satori user ID, from admin_list_users"),
      credentialExpirationValue: z
        .number()
        .int()
        .min(1)
        .max(INT32_MAX)
        .describe("Number of credentialExpirationTimeframe units, a whole number from 1, e.g. 8"),
      credentialExpirationTimeframe: z
        .enum(EXPIRATION_TIMEFRAMES)
        .describe(
          "The unit, spelled and capitalised exactly as listed: usually Minutes, Hours, HalfDays, Days or Weeks. " +
            "The API also takes Nanos, Micros, Millis, Seconds, Months, Years, Decades, Centuries, Millennia, " +
            "Eras and Forever."
        ),
    },
    async (args) =>
      safeCall(() =>
        // AccessSettingsDto (10919-10923) with a complete ExpirationTimeDto.
        client.updateUserAccessSettings(args.id, {
          temporaryCredentialsExpirationTime: {
            value: args.credentialExpirationValue,
            timeframe: args.credentialExpirationTimeframe,
          },
        })
      )
  );

  server.tool(
    "admin_update_user_custom_attributes",
    "Set or update custom key-value attributes on a user. " +
      "Attributes can be strings, numbers, or booleans. " +
      "Pass an object where each key is the attribute name. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("User ID"),
      attributes: z
        .record(z.string(), z.unknown())
        .describe("Key-value pairs of custom attributes to set, e.g. { 'team': 'data-science', 'clearance': 2 }"),
    },
    async (args) => safeCall(() => client.updateUserCustomAttributes(args.id, args.attributes))
  );

  server.tool(
    "admin_reset_user_mfa",
    "Reset (clear) the MFA settings for a user. The user will need to re-enroll MFA on next login. " +
      "Use when a user is locked out of MFA or needs to switch MFA methods. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("User ID whose MFA should be reset") },
    async (args) => safeCall(() => client.resetUserMFA(args.id))
  );

  server.tool(
    "admin_send_activation_mail",
    "Send an activation email to a user. The email contains a link to activate their account. " +
      "Use for newly created users who haven't activated yet or to re-send the activation link. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("User ID to send activation email to") },
    // Satori answers with the activation link itself, which lets whoever holds
    // it activate the account and set its password. Only the user gets it.
    async (args) =>
      safeCall(async () => {
        await client.sendActivationMail(args.id);
        return { sent: true, userId: args.id, note: "The activation link was emailed to the user. It is not shown here." };
      })
  );

  server.tool(
    "admin_toggle_user_password_login",
    "Toggle password-based login on or off for a user. " +
      "Disabling forces the user to authenticate via SSO or MFA only. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("User ID") },
    async (args) => safeCall(() => client.togglePasswordLogin(args.id))
  );

  // ── IdP Groups ──────────────────────────────────────────────────

  server.tool(
    "admin_get_idp_group",
    "Get details of a specific IdP (identity provider) group including members and access settings. " +
      "Use admin_list_idp_groups to discover group IDs.",
    { id: z.string().describe("IdP group ID") },
    async (args) => safeCall(() => client.getIdpGroup(args.id))
  );

  server.tool(
    "admin_list_idp_groups",
    "List IdP groups — groups from your identity provider (e.g. Okta, Azure AD). " +
      "These groups can be used as identities in access rules and policies. " +
      pagedList("IdP groups"),
    { ...searchParam, ...pageParams },
    async (args) => safeCall(() => client.listIdpGroups(args))
  );

  // ── Identity Providers ──────────────────────────────────────────

  server.tool(
    "admin_get_identity_provider",
    "Get one identity provider (ID from admin_list_identity_providers): its name (providerName), the IDs of " +
      "the data stores linked to it (linkedDataStores), and when it was created and last changed. The API " +
      "documents no SAML settings or certificates in the answer; the Azure SAML write tools return those.",
    { id: z.string().min(1).describe("Identity provider ID, from admin_list_identity_providers") },
    async (args) => safeCall(() => client.getIdentityProvider(args.id))
  );

  server.tool(
    "admin_list_identity_providers",
    "List the identity providers configured for the account, each with its id, providerName and " +
      `linkedDataStores. ${pagedList("identity providers")}`,
    { ...searchParam, ...pageParams },
    async (args) =>
      safeCall(() =>
        client.listIdentityProviders({ search: args.search, page: args.page, pageSize: args.pageSize })
      )
  );

  server.tool(
    "admin_delete_identity_provider",
    "Delete an identity provider configuration. This is irreversible — confirm before executing.",
    { id: z.string().describe("Identity provider ID to delete") },
    async (args) => safeCall(() => client.deleteIdentityProvider(args.id))
  );

  // ── User Profile (admin view) ───────────────────────────────────

  server.tool(
    "admin_update_user_profile",
    "Change a user's first name, last name or both (user ID from admin_list_users). Satori takes both names " +
      "together, so a name you leave out is read from the user's record and sent back unchanged; if it can't " +
      "be read, nothing is changed and you need to pass both. " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().min(1).max(256).describe("Satori user ID, from admin_list_users"),
      firstName: z.string().min(1).optional().describe("New first name. Leave out to keep the current one."),
      lastName: z.string().min(1).optional().describe("New last name. Leave out to keep the current one."),
    },
    async (args) =>
      safeCall(() => updateProfileNames(client, async () => args.id, args, `user ${args.id}`))
  );

  // ── Credential Regeneration (admin view) ─────────────────────────

  server.tool(
    "admin_regenerate_user_credentials",
    "Regenerate Satori temporary database credentials for a user. " +
      "The user's old credentials stop working immediately. Returns the username and expiry; the new " +
      "password is not returned — the user sees it in the Satori data portal. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("User ID whose credentials to regenerate") },
    async (args) =>
      safeCall(async () => {
        const res = await client.regenerateCredentials(args.id);
        const creds = res !== null && typeof res === "object" ? (res as Record<string, unknown>) : {};
        return {
          username: creds.username,
          expiredAt: creds.expiredAt,
          note: "The new password is not shown here. The user can see it in the Satori data portal.",
        };
      })
  );

  // ── Azure SAML Identity Provider ─────────────────────────────────

  server.tool(
    "admin_create_azure_saml_idp",
    "Set up an Azure AD SAML identity provider for the account. " +
      "provider must be 'AZURE_SAML'. providerPublicCert is the X.509 cert from Azure. " +
      "providerIdentifier is the Azure AD entity ID. providerLoginUrl is the SAML SSO URL. " +
      "This is a write operation — confirm before executing.",
    {
      provider: z
        .enum(["OKTA_API", "AZURE_SAML", "AZURE_API", "ONELOGIN_API", "SCIM"])
        .describe("IdP type — typically AZURE_SAML for this endpoint"),
      providerPublicCert: z.string().optional().describe("X.509 public certificate from the IdP"),
      providerIdentifier: z.string().optional().describe("IdP entity ID / issuer URL"),
      providerLoginUrl: z.string().optional().describe("IdP SAML SSO login URL"),
      consumerEntityId: z.string().optional().describe("Satori consumer entity ID"),
      consumerServiceUrl: z.string().optional().describe("Satori assertion consumer service URL"),
    },
    async (args) =>
      safeCall(() =>
        client.createAzureSamlIdp({
          provider: args.provider,
          providerPublicCert: args.providerPublicCert,
          providerIdentifier: args.providerIdentifier,
          providerLoginUrl: args.providerLoginUrl,
          consumerEntityId: args.consumerEntityId,
          consumerServiceUrl: args.consumerServiceUrl,
        })
      )
  );

  server.tool(
    "admin_update_azure_saml_idp",
    "Update an Azure AD SAML identity provider (providerId from admin_list_identity_providers). The API " +
      "replaces the whole SAML configuration: provider and the settings providerPublicCert, providerIdentifier, " +
      "providerLoginUrl, consumerEntityId and consumerServiceUrl. A setting you leave out is kept only if " +
      "Satori's record of the provider includes it, which the API doesn't document; if it doesn't, nothing is " +
      "changed until you pass that setting or, once the user accepts that it may be cleared, list it in " +
      "allowClearing (a cleared Azure setting can stop SAML sign-in). Pass all five settings to replace them " +
      "without reading the record. The result includes the provider's Satori certificates (satoriPublicCerts). " +
      "This is a write operation — confirm before executing.",
    {
      providerId: z.string().min(1).describe("ID of the Azure SAML identity provider, from admin_list_identity_providers"),
      provider: z
        .enum(IDP_PROVIDER_TYPES)
        .describe("AZURE_SAML for an Azure AD SAML provider (the API's list has other kinds too)"),
      providerPublicCert: z
        .string()
        .optional()
        .describe("X.509 public certificate from Azure AD. Leave out to keep the current one (see above)."),
      providerIdentifier: z
        .string()
        .optional()
        .describe("Azure AD identifier (entity ID / issuer URL). Leave out to keep the current one (see above)."),
      providerLoginUrl: z
        .string()
        .optional()
        .describe("Azure AD SAML sign-in URL. Leave out to keep the current one (see above)."),
      consumerEntityId: z
        .string()
        .optional()
        .describe(
          "Satori's entity ID as registered in Azure AD (consumerEntityId in earlier results for this provider). " +
            "Leave out to keep the current one (see above)."
        ),
      consumerServiceUrl: z
        .string()
        .optional()
        .describe(
          "Satori's assertion consumer service (reply) URL as registered in Azure AD (consumerServiceUrl in " +
            "earlier results for this provider). Leave out to keep the current one (see above)."
        ),
      allowClearing: z
        .array(z.enum(AZURE_SAML_FIELDS))
        .min(1)
        .optional()
        .describe(
          "Settings left out above that may be sent without a value, which may clear them, when Satori's record " +
            "of the provider doesn't include them. List one only after the user confirms it may be cleared."
        ),
    },
    async (args) =>
      safeCall(async () => {
        const label = `identity provider ${args.providerId}`;
        // AzureSamlIdentityProviderInput (9699-9721). A value passed wins.
        // Only a setting left out needs the read: one Satori's record carries
        // as a string is kept, and allowClearing counts only for the rest.
        const allow = new Set<AzureSamlField>(args.allowClearing ?? []);
        const someLeftOut = AZURE_SAML_FIELDS.some((f) => args[f] === undefined);
        const cur = someLeftOut ? await readIdentityProvider(client, args.providerId, label) : {};
        const body: Parameters<SatoriClient["updateAzureSamlIdp"]>[1] = { provider: args.provider };
        const unknown: AzureSamlField[] = [];
        for (const f of AZURE_SAML_FIELDS) {
          const v = args[f] ?? cur[f];
          if (typeof v === "string") body[f] = v;
          else if (!allow.has(f)) unknown.push(f);
        }
        if (unknown.length > 0) {
          const them = unknown.length === 1 ? "it" : "them";
          fail(
            `The update sends the whole SAML configuration of ${label}, and Satori's record of it doesn't include ` +
              `the current ${unknown.join(", ")} (the API documents no read that returns these settings), so ` +
              `${unknown.length === 1 ? "it" : "they"} can't be kept. Nothing was changed. Ask the user for ` +
              `${unknown.length === 1 ? "this setting" : "these settings"} and pass ${them}, or, if the user has ` +
              `confirmed that ${them} may be cleared, list ${them} in allowClearing.`
          );
        }
        return client.updateAzureSamlIdp(args.providerId, body);
      })
  );

  server.tool(
    "admin_generate_azure_saml_certificate",
    "Generate a new Satori certificate for an Azure SAML identity provider; the API allows 3 per provider. " +
      "The result lists all of the provider's Satori certificates in satoriPublicCerts (publicCert, expiryDate, " +
      "active); pass the new one's publicCert to admin_activate_azure_saml_certificate to make it active. " +
      "This is a write operation — confirm before executing.",
    { providerId: z.string().min(1).describe("ID of the Azure SAML identity provider, from admin_list_identity_providers") },
    async (args) => safeCall(() => client.generateAzureSamlCertificate(args.providerId))
  );

  server.tool(
    "admin_activate_azure_saml_certificate",
    "Make one Satori certificate of an Azure SAML identity provider the active one; Satori deactivates the " +
      `others. satoriPublicCert is ${SATORI_CERT_SOURCE}. The result lists the certificates again. ` +
      "This is a write operation — confirm before executing.",
    {
      providerId: z.string().min(1).describe("ID of the Azure SAML identity provider, from admin_list_identity_providers"),
      satoriPublicCert: z.string().min(1).describe("The certificate to activate: a satoriPublicCerts[].publicCert value"),
    },
    async (args) =>
      safeCall(() => client.activateAzureSamlCertificate(args.providerId, args.satoriPublicCert))
  );

  server.tool(
    "admin_delete_azure_saml_certificate",
    "Delete one Satori certificate from an Azure SAML identity provider. Satori refuses to delete the active " +
      `certificate or the last one. satoriPublicCert is ${SATORI_CERT_SOURCE}. The result lists the remaining ` +
      "certificates. This is a write operation — confirm before executing.",
    {
      providerId: z.string().min(1).describe("ID of the Azure SAML identity provider, from admin_list_identity_providers"),
      satoriPublicCert: z.string().min(1).describe("The certificate to delete: a satoriPublicCerts[].publicCert value"),
    },
    async (args) =>
      safeCall(() => client.deleteAzureSamlCertificate(args.providerId, args.satoriPublicCert))
  );

  server.tool(
    "admin_extend_azure_saml_certificate",
    "Extend the expiry of the Satori certificate of an Azure SAML identity provider. The result lists the " +
      "provider's certificates with their expiry dates (satoriPublicCerts). " +
      "This is a write operation — confirm before executing.",
    { providerId: z.string().min(1).describe("ID of the Azure SAML identity provider, from admin_list_identity_providers") },
    async (args) => safeCall(() => client.extendAzureSamlCertificate(args.providerId))
  );

}
