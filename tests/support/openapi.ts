/**
 * Reads Satori's API spec (OpenAPI 3.0) for tests/spec-contract.test.ts:
 * finds the operation an HTTP request reaches, lists where the request
 * departs from that operation, and builds a response body from the
 * operation's response schema. Not a test file itself (the runner picks up
 * tests/*.test.ts).
 *
 * The spec isn't distributed with this repository. loadSpec reads the file
 * SATORI_API_SPEC names or, when that isn't set, docs/satori_api_052026.yaml
 * (git-ignored), and checks that it is the pinned version. Line references
 * to docs/satori_api_052026.yaml in comments are to that file.
 *
 * Only what the spec uses is supported: $ref to components/schemas, allOf,
 * oneOf and anyOf, discriminators whose subtypes are listed in oneOf or
 * extend the base with allOf, additionalProperties, query and path
 * parameters, and JSON bodies. The spec has no `nullable`, so a null value
 * never fits. A discriminator value that names no subtype (knownFields says
 * how a value names one) is checked against every subtype's fields; in this
 * spec those are DataStoreCredentialsInput's values without a subtype of
 * their own, and DataAccessRuleOutput's, a response's.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";

export type Schema = {
  $ref?: string;
  type?: string;
  format?: string;
  enum?: unknown[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  minItems?: number;
  uniqueItems?: boolean;
  required?: string[];
  properties?: Record<string, Schema>;
  additionalProperties?: boolean | Schema;
  items?: Schema;
  allOf?: Schema[];
  oneOf?: Schema[];
  anyOf?: Schema[];
  discriminator?: { propertyName: string; mapping?: Record<string, string> };
};

export interface Parameter {
  name: string;
  in: string;
  required?: boolean;
  schema?: Schema;
}

interface MediaType {
  schema?: Schema;
}

export interface Operation {
  parameters?: Parameter[];
  requestBody?: { required?: boolean; content?: Record<string, MediaType> };
  responses?: Record<string, { content?: Record<string, MediaType> }>;
}

interface OpenApiDocument {
  paths: Record<string, Record<string, Operation | Parameter[]>>;
  components?: { schemas?: Record<string, Schema> };
}

const HTTP_METHODS = ["get", "put", "post", "delete", "patch", "head", "options"] as const;

/** One HTTP request as the client sent it. */
export interface SentRequest {
  method: string;
  /** The full URL, query string included. */
  url: string;
  /** The JSON body, parsed; undefined when none was sent. */
  body?: unknown;
  /**
   * The Content-Type header sent with the body ("" for none). Left
   * undefined, it isn't checked.
   */
  contentType?: string;
}

interface Template {
  path: string;
  /** Per segment: the literal text, or null for a {parameter}. */
  segments: { literal: string | null; name?: string }[];
  literals: number;
  item: Record<string, Operation | Parameter[]>;
}

/** The operation a request reaches, or why there is none. */
export interface Match {
  /** The path template, e.g. /api/v1/dataset/{id}. */
  template: string;
  method: string;
  /** Undefined when the template has no operation for this method. */
  operation?: Operation;
  /** The methods the template does have, upper case. */
  methods: string[];
  /** Decoded path parameter values by name. */
  pathParams: Record<string, string>;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export class ApiSpec {
  private readonly schemas: Record<string, Schema>;
  private readonly templates: Template[];
  /** Base schema name -> the schemas that extend it with allOf. */
  private readonly subtypes = new Map<string, string[]>();

  constructor(doc: OpenApiDocument) {
    this.schemas = doc.components?.schemas ?? {};
    this.templates = Object.entries(doc.paths).map(([path, item]) => {
      const segments = path
        .split("/")
        .slice(1)
        .map((s) => {
          const m = /^\{([^}]+)\}$/.exec(s);
          if (!m && s.includes("{")) throw new Error(`Unsupported path segment "${s}" in ${path}`);
          return m ? { literal: null, name: m[1] } : { literal: s };
        });
      return { path, segments, literals: segments.filter((s) => s.literal !== null).length, item };
    });
    for (const [name, schema] of Object.entries(this.schemas)) {
      for (const part of schema.allOf ?? []) {
        const base = part.$ref ? refName(part.$ref) : undefined;
        if (base) this.subtypes.set(base, [...(this.subtypes.get(base) ?? []), name]);
      }
    }
  }

  /** Follow $ref until a schema that isn't one. */
  resolve(schema: Schema | undefined): Schema {
    let s = schema ?? {};
    for (let hops = 0; s.$ref; hops++) {
      if (hops > 32) throw new Error(`$ref loop at ${s.$ref}`);
      const name = refName(s.$ref);
      const target = this.schemas[name];
      if (!target) throw new Error(`Unresolved $ref ${s.$ref}`);
      s = target;
    }
    return s;
  }

  /**
   * The operation a request reaches. As in OpenAPI, a concrete path wins
   * over a templated one: of the templates the path fits, only those with
   * the most literal segments count, so DELETE
   * /api/v1/security-policies/statistics reaches the statistics path (which
   * has no DELETE) and never /api/v1/security-policies/{id}. Only among
   * those does the method choose: POST /api/network-access-policy/x reaches
   * /api/network-access-policy/{accountId}, PUT reaches
   * /api/network-access-policy/{id}.
   */
  match(method: string, pathname: string): Match | undefined {
    const parts = pathname.split("/").slice(1);
    const lower = method.toLowerCase();
    const fits = this.templates.filter(
      (t) =>
        t.segments.length === parts.length &&
        t.segments.every((s, i) => (s.literal === null ? parts[i].length > 0 : s.literal === parts[i]))
    );
    if (fits.length === 0) return undefined;
    const most = Math.max(...fits.map((t) => t.literals));
    const specific = fits.filter((t) => t.literals === most);
    const best = specific.find((t) => lower in t.item) ?? specific[0];
    const pathParams: Record<string, string> = {};
    best.segments.forEach((s, i) => {
      if (s.literal === null) pathParams[s.name!] = safeDecode(parts[i]);
    });
    return {
      template: best.path,
      method: method.toUpperCase(),
      operation: lower in best.item ? (best.item[lower] as Operation) : undefined,
      methods: HTTP_METHODS.filter((m) => m in best.item).map((m) => m.toUpperCase()),
      pathParams,
    };
  }

  /** The operation's parameters of one kind, path-level ones included, by name. */
  parameters(match: Match, where: "query" | "path"): Map<string, Parameter> {
    const item = this.templates.find((t) => t.path === match.template)!.item;
    const shared = Array.isArray(item.parameters) ? item.parameters : [];
    const all = [...shared, ...(match.operation?.parameters ?? [])];
    return new Map(all.filter((p) => p.in === where).map((p) => [p.name, p]));
  }

  /**
   * Everything about one request that the spec doesn't allow: an unknown
   * path or method, query names the operation doesn't have, a missing
   * required query parameter, a value outside a parameter's enum, type or
   * range (its minimum and maximum, and int32's for format int32), a body
   * where the operation takes none, no body where it takes one (a POST, PUT
   * or PATCH, or any request whose body is required), a body not sent as
   * JSON (by its Content-Type, when the request says), and anywhere in the
   * body, at any depth: a field its schema doesn't have, a required field
   * left out, a value of the wrong JSON type (a fraction where it takes an
   * integer), outside its enum or range, a string that isn't the date-time
   * or email its format says, an empty string or array where the spec wants
   * at least one, repeated items where it wants them unique. With
   * `accountId`, the account's ID must be in every parameter that carries it
   * (accountId, and {id} under /api/accounts/{id}); this also catches a POST
   * sent by mistake to /api/network-access-policy/{id}, which reaches the
   * create path /api/network-access-policy/{accountId}. Each message starts
   * with the method and the path template.
   */
  check(req: SentRequest, context: { accountId?: string } = {}): string[] {
    const url = new URL(req.url);
    const method = req.method.toUpperCase();
    const match = this.match(method, url.pathname);
    if (!match) return [`${method} ${url.pathname}: no path in the spec matches`];
    const at = `${method} ${match.template}`;
    if (!match.operation) return [`${at}: the spec has no ${method} on this path (it has ${match.methods.join(", ")})`];
    const out: string[] = [];

    for (const [name, p] of this.parameters(match, "path")) {
      const value = match.pathParams[name];
      if (value === undefined) continue;
      const bad =
        this.paramProblem(p.schema, value) ?? accountProblem(match.template, name, value, context.accountId);
      if (bad) out.push(`${at}: path parameter ${name} ${bad}`);
    }

    const query = this.parameters(match, "query");
    const sent = new Map<string, string[]>();
    for (const [name, value] of url.searchParams) sent.set(name, [...(sent.get(name) ?? []), value]);
    for (const [name, values] of sent) {
      const p = query.get(name);
      if (!p) {
        out.push(`${at}: query parameter ${name} is not in the spec`);
        continue;
      }
      const schema = this.resolve(p.schema);
      if (schema.type !== "array" && values.length > 1) {
        out.push(`${at}: query parameter ${name} is sent ${values.length} times but takes one value`);
      }
      const itemSchema = schema.type === "array" ? schema.items : schema;
      for (const v of values) {
        const bad = this.paramProblem(itemSchema, v) ?? accountProblem(match.template, name, v, context.accountId);
        if (bad) out.push(`${at}: query parameter ${name} ${bad}`);
      }
    }
    for (const [name, p] of query) {
      if (p.required && !sent.has(name)) out.push(`${at}: required query parameter ${name} is missing`);
    }

    out.push(...this.bodyProblems(method, match.operation, req).map((p) => `${at}: ${p}`));
    return out;
  }

  /** Why a path or query parameter value (always text) doesn't fit its schema, or undefined. */
  private paramProblem(schema: Schema | undefined, value: string): string | undefined {
    const s = this.resolve(schema);
    if (s.enum && !s.enum.includes(value)) return `is "${value}", not one of ${s.enum.join(", ")}`;
    if (s.type === "integer" && !/^-?\d+$/.test(value)) return `is "${value}", not an integer`;
    if (s.type === "number" && !Number.isFinite(Number(value))) return `is "${value}", not a number`;
    if (s.type === "boolean" && value !== "true" && value !== "false") return `is "${value}", not true or false`;
    if (s.type === "integer" || s.type === "number") return rangeProblem(s, Number(value), value);
    return undefined;
  }

  private bodyProblems(method: string, op: Operation, req: SentRequest): string[] {
    const rb = op.requestBody;
    const body = req.body;
    if (body === undefined) {
      if (!rb) return [];
      if (rb.required) return ["the spec requires a request body and none was sent"];
      // The spec leaves `required` out of most request bodies, required or
      // not. A write that takes a body must send one; elsewhere (an optional
      // DELETE body) no body is fine, unless its schema requires fields.
      if (BODY_METHODS.has(method)) return ["the spec takes a request body here and none was sent"];
      const json = rb.content?.["application/json"];
      return json ? this.fieldProblems(json.schema, {}, "body") : [];
    }
    if (!rb) return ["a request body was sent, but the spec takes none here"];
    const json = rb.content?.["application/json"];
    if (!json) return [`a JSON body was sent, but the spec takes ${Object.keys(rb.content ?? {}).join(", ")}`];
    const out: string[] = [];
    if (req.contentType !== undefined && !/^application\/json\b/i.test(req.contentType)) {
      out.push(
        req.contentType
          ? `the body is sent as ${req.contentType}, but the spec takes application/json`
          : "the body is sent without a Content-Type, but the spec takes application/json"
      );
    }
    // The spec types one body (custom user attributes) as a bare string: the
    // server reads the raw JSON text itself, so any JSON fits.
    if (this.resolve(json.schema).type === "string") return out;
    return [...out, ...this.valueProblems(json.schema, body, "body")];
  }

  /**
   * Where a JSON value departs from its schema, at any depth: the wrong JSON
   * type, a value outside the enum or range (int32's included), a string that isn't the
   * date-time or email its format says, an empty string or array where the
   * spec wants at least one, repeated items where it wants them unique, and
   * in objects the fields fieldProblems reports. `where` names the value
   * (body, body.members[], body.members[].type).
   */
  private valueProblems(schema: Schema | undefined, value: unknown, where: string): string[] {
    const s = this.resolve(schema);
    const type = expectedType(s);
    if (type !== undefined && !fitsType(type, value)) {
      return [`${where} is ${describeValue(value)}, but the spec takes ${withArticle(type)}`];
    }
    if (s.enum && !s.enum.includes(value)) return [`${where} is ${JSON.stringify(value)}, not one of ${s.enum.join(", ")}`];
    const out: string[] = [];
    if (typeof value === "string" && s.format && FORMATS[s.format] && !FORMATS[s.format].test(value)) {
      out.push(`${where} is ${JSON.stringify(value)}, not ${FORMAT_NAMES[s.format]}`);
    }
    if (typeof value === "string" && s.minLength !== undefined && value.length < s.minLength) {
      out.push(`${where} is ${JSON.stringify(value)}, shorter than its minimum length ${s.minLength}`);
    }
    if (typeof value === "number") {
      const bad = rangeProblem(s, value, String(value));
      if (bad) out.push(`${where} ${bad}`);
    }
    if (Array.isArray(value)) {
      if (s.minItems !== undefined && value.length < s.minItems) {
        out.push(`${where} has ${value.length} items, fewer than its minimum ${s.minItems}`);
      }
      if (s.uniqueItems && new Set(value.map((v) => JSON.stringify(v))).size < value.length) {
        out.push(`${where} repeats an item, but the spec wants them unique`);
      }
      out.push(...value.flatMap((item) => this.valueProblems(s.items, item, `${where}[]`)));
    }
    if (isObject(value)) out.push(...this.fieldProblems(schema, value, where));
    return [...new Set(out)];
  }

  /**
   * The fields of an object that its schema doesn't have, the fields it
   * requires that the object leaves out, and, through valueProblems, what is
   * wrong with each field's value.
   */
  private fieldProblems(schema: Schema | undefined, value: Record<string, unknown>, where: string): string[] {
    const known = this.knownFields(schema, value);
    if (known === "any") return [];
    const out: string[] = [];
    for (const [key, v] of Object.entries(value)) {
      const field = known.fields.get(key) ?? known.extra;
      if (!field) out.push(`${where}.${key} is not in the request schema`);
      else out.push(...this.valueProblems(field, v, `${where}.${key}`));
    }
    for (const key of known.required) {
      if (!(key in value)) out.push(`${where}.${key} is required by the request schema and was not sent`);
    }
    return out;
  }

  /**
   * The properties a schema allows at its top level, with their schemas,
   * the ones it requires, and the schema of any other key
   * (additionalProperties); or "any" for a free-form object. allOf adds up
   * its parts. A discriminator allows the fields of the subtype the value
   * names: by mapping, by schema name, by the one subtype whose name starts
   * with the value (AUTO names AutoUpgradeConfigDto, DB_ROLE names
   * DbRoleMemberInput), or else, when it is the only value of the
   * discriminator's that names none and one subtype is named by none, that
   * subtype (SNOWFLAKE_WAREHOUSE_LOCATION names SnowflakeWorkhouseLocationDto,
   * which the spec misspells). A value that still names none
   * (valuesNamingNoSubtype) allows every subtype's fields and requires none
   * of them. Other oneOf and anyOf options allow their fields, and require
   * none of them, the same way.
   */
  knownFields(schema: Schema | undefined, value: Record<string, unknown> = {}, seen = new Set<string>()): Fields | "any" {
    const name = schema?.$ref ? refName(schema.$ref) : undefined;
    if (name) {
      // A subtype's allOf names its base again: its fields are already in.
      if (seen.has(name)) return { fields: new Map(), required: new Set() };
      seen = new Set([...seen, name]);
    }
    const s = this.resolve(schema);
    const out: Fields = { fields: new Map(Object.entries(s.properties ?? {})), required: new Set(s.required ?? []) };
    if (s.additionalProperties === true) return "any";
    if (isObject(s.additionalProperties)) out.extra = s.additionalProperties;
    const add = (part: Schema, withRequired: boolean): boolean => {
      const more = this.knownFields(part, value, seen);
      if (more === "any") return false;
      for (const [k, v] of more.fields) if (!out.fields.has(k)) out.fields.set(k, v);
      if (withRequired) for (const k of more.required) out.required.add(k);
      out.extra ??= more.extra;
      return true;
    };
    for (const part of s.allOf ?? []) if (!add(part, true)) return "any";
    const subtypes = s.discriminator && name ? this.discriminatedSubtypes(name, s) : [];
    if (subtypes.length > 0) {
      const chosen = chooseSubtype(s.discriminator!, subtypes, value, this.discriminatorTags(s));
      for (const sub of chosen ?? subtypes) if (!add({ $ref: `${SCHEMA_REF}${sub}` }, chosen !== undefined)) return "any";
    } else {
      for (const part of [...(s.oneOf ?? []), ...(s.anyOf ?? [])]) if (!add(part, false)) return "any";
    }
    const free =
      out.fields.size === 0 &&
      out.extra === undefined &&
      !s.allOf &&
      !s.oneOf &&
      !s.anyOf &&
      (s.type === undefined || s.type === "object");
    return free ? "any" : out;
  }

  /** A discriminated base's subtypes: its oneOf, else the schemas that extend it with allOf. */
  private discriminatedSubtypes(name: string, s: Schema): string[] {
    const listed = (s.oneOf ?? []).flatMap((o) => (o.$ref ? [refName(o.$ref)] : []));
    return listed.length > 0 ? listed : this.subtypes.get(name) ?? [];
  }

  /** The values a discriminated base's discriminator takes: its mapping's, and its property's enum. */
  private discriminatorTags(s: Schema): string[] {
    const d = s.discriminator!;
    const enumValues = this.resolve(s.properties?.[d.propertyName]).enum ?? [];
    return [...Object.keys(d.mapping ?? {}), ...enumValues.filter((v): v is string => typeof v === "string")];
  }

  /**
   * The discriminator values that name no subtype, by discriminated schema:
   * such a value allows every subtype's fields and requires none of them.
   */
  valuesNamingNoSubtype(): Record<string, string[]> {
    const out: Record<string, string[]> = {};
    for (const [name, s] of Object.entries(this.schemas)) {
      const subtypes = s.discriminator ? this.discriminatedSubtypes(name, s) : [];
      if (subtypes.length === 0) continue;
      const tags = this.discriminatorTags(s);
      const none = tags.filter((t) => !chooseSubtype(s.discriminator!, subtypes, { [s.discriminator!.propertyName]: t }, tags));
      if (none.length > 0) out[name] = none;
    }
    return out;
  }

  /**
   * What the operation answers with: the first 2xx status, and a body built
   * from its JSON schema (every property, one item per array, the first enum
   * value, the subtype a discriminator's first value names), or no body when
   * the spec documents none.
   */
  sampleResponse(match: Match, values: SampleValues): { status: number; body?: unknown } {
    const responses = match.operation?.responses ?? {};
    const code = Object.keys(responses).find((c) => /^2\d\d$/.test(c)) ?? "200";
    const schema = responses[code]?.content?.["application/json"]?.schema;
    const status = Number(code);
    if (!schema) return { status };
    return { status, body: this.sample(schema, values, "", 0, new Set()) };
  }

  private sample(schema: Schema, values: SampleValues, key: string, depth: number, seen: Set<string>): unknown {
    const name = schema.$ref ? refName(schema.$ref) : undefined;
    if (name) {
      // A schema that contains itself stops at the second visit.
      if (seen.has(name)) return this.resolve(schema).type === "array" ? [] : undefined;
      seen = new Set([...seen, name]);
    }
    const s = this.resolve(schema);
    if (s.enum) return s.enum[0];
    const subtypes = s.discriminator && name ? this.discriminatedSubtypes(name, s) : [];
    if (subtypes.length > 0) {
      // A discriminated union answers as one subtype, with the value that
      // names it, so the answer is one the server could give.
      if (depth > 8) return {};
      const out = this.sampleObject(s, values, depth, seen);
      const { subtype, tag } = taggedSubtype(s, subtypes, this.discriminatorTags(s));
      const sub = this.sample({ $ref: `${SCHEMA_REF}${subtype}` }, values, key, depth + 1, seen);
      if (isObject(sub)) Object.assign(out, sub);
      if (tag !== undefined) out[s.discriminator!.propertyName] = tag;
      return out;
    }
    const options = s.oneOf ?? s.anyOf;
    if (options?.length) {
      // Any other union answers as its richest option (DirectoryGroupOutput
      // over DirectoryObjectOutput).
      const base = this.sampleObject(s, values, depth, seen);
      const samples = options.map((o) => this.sample(o, values, key, depth + 1, seen));
      const size = (v: unknown) => (isObject(v) ? Object.keys(v).length : 0);
      const option = samples.reduce((a, b) => (size(b) > size(a) ? b : a));
      return isObject(option) ? { ...base, ...option } : option;
    }
    if (s.allOf || s.properties || s.type === "object") {
      if (depth > 8) return {};
      return this.sampleObject(s, values, depth, seen);
    }
    switch (s.type) {
      case "array":
        if (depth > 8 || !s.items) return [];
        return [this.sample(s.items, values, key, depth + 1, seen)].filter((v) => v !== undefined);
      case "integer":
      case "number":
        return values.number(key, s);
      case "boolean":
        return values.boolean(key);
      case "string":
        return values.string(key, s);
      default:
        return values.string(key, s);
    }
  }

  private sampleObject(s: Schema, values: SampleValues, depth: number, seen: Set<string>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const part of s.allOf ?? []) {
      const v = this.sample(part, values, "", depth + 1, seen);
      if (isObject(v)) Object.assign(out, v);
    }
    for (const [prop, ps] of Object.entries(s.properties ?? {})) {
      const v = this.sample(ps, values, prop, depth + 1, seen);
      if (v !== undefined) out[prop] = v;
    }
    return out;
  }
}

// ── Finding the spec ────────────────────────────────────────────────

/** docs/satori_api_052026.yaml in this repository, whatever the current directory. */
export const DEFAULT_SPEC_FILE = fileURLToPath(new URL("../../docs/satori_api_052026.yaml", import.meta.url));

/**
 * The spec as loadSpec found it, in `file`: `spec` when it is there and is
 * the pinned version; `skip`, why the contract test is skipped, when it
 * isn't there and needn't be; `error`, why the contract test fails, when it
 * isn't there and must be (SATORI_REQUIRE_API_SPEC=1), can't be read, or
 * isn't the pinned version. Either way, the tests that read the spec are
 * skipped; with `error`, the test that reports it fails.
 */
export type SpecLoad =
  | { file: string; spec: ApiSpec; skip?: undefined; error?: undefined }
  | { file: string; spec?: undefined; skip: string; error?: undefined }
  | { file: string; spec?: undefined; skip?: undefined; error: string };

/**
 * Reads the spec for the contract test. The file is SATORI_API_SPEC when set,
 * even if that file is missing, else `defaultFile` (DEFAULT_SPEC_FILE). A
 * relative SATORI_API_SPEC is taken from the shell's directory: under an npm
 * script (npm_lifecycle_event set), INIT_CWD, which npm sets to the
 * directory it was run in (npm test itself runs in the repository root);
 * otherwise the current directory, so an INIT_CWD inherited from an
 * enclosing npm process doesn't apply to node run directly. The SHA-256 of the
 * file's bytes, as read, must be `sha256`: the version the contract test's
 * tables were built against.
 */
export function loadSpec(
  sha256: string,
  env: NodeJS.ProcessEnv = process.env,
  defaultFile: string = DEFAULT_SPEC_FILE,
): SpecLoad {
  const base = env.npm_lifecycle_event && env.INIT_CWD ? env.INIT_CWD : process.cwd();
  const named = env.SATORI_API_SPEC ? path.resolve(base, env.SATORI_API_SPEC) : undefined;
  const file = named ?? defaultFile;
  let bytes: Buffer;
  try {
    bytes = readFileSync(file);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") {
      return { file, error: `Satori's API spec at ${file} can't be read: ${(e as Error).message}` };
    }
    // While SATORI_API_SPEC is set, docs/satori_api_052026.yaml isn't read.
    const [where, provide] = named
      ? [
          `SATORI_API_SPEC is ${file}, which isn't there`,
          "set SATORI_API_SPEC to the path of a copy, or unset it to use docs/satori_api_052026.yaml",
        ]
      : [
          `there is no copy at ${file}`,
          "put a copy at docs/satori_api_052026.yaml, or set SATORI_API_SPEC to the path of one",
        ];
    if (env.SATORI_REQUIRE_API_SPEC === "1") {
      return {
        file,
        error:
          `SATORI_REQUIRE_API_SPEC=1, but ${where}: ${provide}. In CI, the SATORI_API_SPEC_BZ2_B64 ` +
          `secret is decoded into docs/satori_api_052026.yaml before npm test.`,
      };
    }
    return {
      file,
      skip:
        `Satori's API spec isn't distributed with this repository, and ${where}. To run the contract test, ` +
        `${provide}; with SATORI_REQUIRE_API_SPEC=1, a missing spec fails instead of skipping`,
    };
  }
  const found = createHash("sha256").update(bytes).digest("hex");
  if (found !== sha256) {
    return {
      file,
      error:
        `${file} has SHA-256 ${found}, but the contract tables in tests/spec-contract.test.ts ` +
        `(KNOWN_DEVIATIONS, ARG_OVERRIDES, RESPONSE_OVERRIDES, IGNORED_BESIDE, UNSENT_VALUES and the rest) ` +
        `were built against the version with SHA-256 ${sha256}. Use a copy of that version; or, to move to ` +
        `this one, update the tables and re-pin in the same change: set SPEC_SHA256 in ` +
        `tests/spec-contract.test.ts to ${found} (the test reads this version only once it is pinned), then ` +
        `run npm test and update the tables until it passes.`,
    };
  }
  return { file, spec: new ApiSpec(parse(bytes.toString("utf8")) as OpenApiDocument) };
}

/** The fields a request schema allows at its top level, those it requires, and the schema of any other key. */
export interface Fields {
  fields: Map<string, Schema>;
  required: Set<string>;
  extra?: Schema;
}

/** How sampleResponse fills scalar fields; `key` is the property name. */
export interface SampleValues {
  string(key: string, schema: Schema): string;
  number(key: string, schema: Schema): number;
  boolean(key: string): boolean;
}

const SCHEMA_REF = "#/components/schemas/";

/** The string formats the spec uses that are checked (int32 and int64 are integers). */
const FORMATS: Record<string, RegExp> = {
  // RFC 3339, as OpenAPI's date-time.
  "date-time": /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/i,
  email: /^[^@\s]+@[^@\s]+$/,
};
const FORMAT_NAMES: Record<string, string> = {
  "date-time": "an RFC 3339 date-time (2026-01-31T09:00:00Z)",
  email: "an email address",
};

/** The range of format int32 (int64 is checked as a JSON number, which can't exceed it). */
const INT32 = { min: -(2 ** 31), max: 2 ** 31 - 1 };

/** Why a number is outside its schema's minimum, maximum or int32 range, or undefined. */
function rangeProblem(s: Schema, n: number, text: string): string | undefined {
  if (s.minimum !== undefined && n < s.minimum) return `is ${text}, below its minimum ${s.minimum}`;
  if (s.maximum !== undefined && n > s.maximum) return `is ${text}, above its maximum ${s.maximum}`;
  if (s.format === "int32" && n < INT32.min) return `is ${text}, below the int32 minimum ${INT32.min}`;
  if (s.format === "int32" && n > INT32.max) return `is ${text}, above the int32 maximum ${INT32.max}`;
  return undefined;
}

/** Methods whose operations, when they take a body, must be sent one. */
const BODY_METHODS = new Set(["POST", "PUT", "PATCH"]);

/** True when a parameter carries the account's ID: any accountId, and {id} under /api/accounts/{id}. */
function isAccountParam(template: string, name: string): boolean {
  return name === "accountId" || (name === "id" && /^\/api\/accounts\/\{id\}(\/|$)/.test(template));
}

function accountProblem(template: string, name: string, value: string, accountId: string | undefined): string | undefined {
  if (accountId === undefined || value === accountId || !isAccountParam(template, name)) return undefined;
  return `is "${value}", not the account's ID`;
}

type JsonType = "object" | "array" | "string" | "integer" | "number" | "boolean";

/** The JSON type a schema takes, or undefined when it takes any value. */
function expectedType(s: Schema): JsonType | undefined {
  if (s.type) return s.type as JsonType;
  if (s.properties || s.allOf || s.oneOf || s.anyOf || s.additionalProperties !== undefined) return "object";
  return undefined;
}

function fitsType(type: JsonType, value: unknown): boolean {
  switch (type) {
    case "object":
      return isObject(value);
    case "array":
      return Array.isArray(value);
    case "integer":
      return Number.isInteger(value);
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    default:
      return typeof value === type;
  }
}

function describeValue(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  if (typeof value === "object") return "an object";
  if (typeof value === "string") return `the string ${JSON.stringify(value.length > 40 ? `${value.slice(0, 40)}...` : value)}`;
  return `the ${typeof value} ${String(value)}`;
}

function withArticle(type: JsonType): string {
  return /^[aeiou]/.test(type) ? `an ${type}` : `a ${type}`;
}

function refName(ref: string): string {
  if (!ref.startsWith(SCHEMA_REF)) throw new Error(`Unsupported $ref ${ref}`);
  return ref.slice(SCHEMA_REF.length);
}

/**
 * The subtype a discriminator value names, or undefined when it names none
 * or several. `tags` are all the values the discriminator takes.
 */
function chooseSubtype(
  d: NonNullable<Schema["discriminator"]>,
  subtypes: string[],
  value: Record<string, unknown>,
  tags: string[]
): string[] | undefined {
  const tag = value[d.propertyName];
  if (typeof tag !== "string") return undefined;
  const named = namedSubtype(d, subtypes, tag);
  if (named) return [named];
  // The one value left names the one subtype left.
  if (!tags.includes(tag)) return undefined;
  const byTag = tags.map((t) => namedSubtype(d, subtypes, t));
  const tagsLeft = tags.filter((_, i) => byTag[i] === undefined);
  const subtypesLeft = subtypes.filter((sub) => !byTag.includes(sub));
  return tagsLeft.length === 1 && subtypesLeft.length === 1 ? subtypesLeft : undefined;
}

/** The subtype a value names by mapping, by schema name, or as the one subtype whose name starts with it. */
function namedSubtype(d: NonNullable<Schema["discriminator"]>, subtypes: string[], tag: string): string | undefined {
  const mapped = d.mapping?.[tag];
  if (mapped) return refName(mapped);
  if (subtypes.includes(tag)) return tag;
  const norm = (x: string) => x.toLowerCase().replace(/[^a-z0-9]/g, "");
  const named = subtypes.filter((n) => norm(n).startsWith(norm(tag)));
  return named.length === 1 ? named[0] : undefined;
}

/**
 * The subtype a discriminated union answers as: the one its first
 * discriminator value that names a subtype names, with that value; else the
 * first subtype, with the value left as sampled.
 */
function taggedSubtype(s: Schema, subtypes: string[], tags: string[]): { subtype: string; tag?: string } {
  const d = s.discriminator!;
  for (const tag of tags) {
    const chosen = chooseSubtype(d, subtypes, { [d.propertyName]: tag }, tags);
    if (chosen) return { subtype: chosen[0], tag };
  }
  return { subtype: subtypes[0] };
}

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}
