/**
 * Shared by the tests that work on every registered tool: registering all
 * tool modules the way src/index.ts does (registered-tools.test.ts,
 * spec-contract.test.ts, entry-point.test.ts and skills.test.ts);
 * schema-valid arguments derived from each tool's zod shape, for the two
 * that call every tool (registered-tools.test.ts and spec-contract.test.ts,
 * which registers through the policy layer); and a registrar that keeps
 * each tool's shape and handler as the module wrote them
 * (registered-tools.test.ts, and skills.test.ts, which reads the shapes).
 * Not a test file itself (the runner picks up tests/*.test.ts).
 */
import { z } from "zod";

import type { SatoriClient } from "../../src/satori-client.js";
import type { ToolRegistrar } from "../../src/tool-policy.js";
import { registerAuthTools } from "../../src/tools/auth.js";
import { registerAdminAuditTools } from "../../src/tools/admin-audit.js";
import { registerAdminAccessTools } from "../../src/tools/admin-access.js";
import { registerAdminPoliciesTools } from "../../src/tools/admin-policies.js";
import { registerAdminInventoryTools } from "../../src/tools/admin-inventory.js";
import { registerAdminDataTools } from "../../src/tools/admin-data.js";
import { registerAdminIdentityTools } from "../../src/tools/admin-identity.js";
import { registerAdminInfraTools } from "../../src/tools/admin-infra.js";
import { registerAdminAccountTools } from "../../src/tools/admin-account.js";
import { registerUserCatalogTools } from "../../src/tools/user-catalog.js";
import { registerUserQueryTools } from "../../src/tools/user-query.js";

export type Shape = Record<string, z.ZodType>;
export type RawHandler = (args: unknown, extra: { signal?: AbortSignal }) => Promise<unknown>;

export interface ModuleOptions {
  /** Passed to the identity tools as SATORI_SECRET_OUTPUT_DIR. */
  secretOutputDir?: string;
  readOnlySql?: boolean;
}

/** Register every tool module, as src/index.ts does for the "both" persona. */
export function registerEveryModule(registrar: ToolRegistrar, client: SatoriClient, options: ModuleOptions = {}): void {
  registerAuthTools(registrar, client);
  registerAdminAuditTools(registrar, client);
  registerAdminAccessTools(registrar, client);
  registerAdminPoliciesTools(registrar, client);
  registerAdminInventoryTools(registrar, client);
  registerAdminDataTools(registrar, client);
  registerAdminIdentityTools(registrar, client, { secretOutputDir: options.secretOutputDir });
  registerAdminInfraTools(registrar, client);
  registerAdminAccountTools(registrar, client);
  registerUserCatalogTools(registrar, client);
  registerUserQueryTools(registrar, client, { readOnlySql: options.readOnlySql ?? true });
}

/** A registrar with no policy: keeps each tool's shape and handler as the module wrote them. */
export function rawRegistrar(): { registrar: ToolRegistrar; tools: Map<string, { shape: Shape; handler: RawHandler }> } {
  const tools = new Map<string, { shape: Shape; handler: RawHandler }>();
  const tool = (name: string, _description: string, shape: Shape, handler: RawHandler) => {
    if (tools.has(name)) throw new Error(`duplicate ${name}`);
    tools.set(name, { shape, handler });
  };
  return { registrar: { tool } as unknown as ToolRegistrar, tools };
}

/** "required" fills only the required fields; "all" fills every field. */
export type ArgsVariant = "required" | "all";

/**
 * How numbers are filled: "default" is 1 (moved into the schema's range),
 * "lowest" and "highest" the lowest and highest value the schema accepts
 * (Number.MIN_SAFE_INTEGER and MAX_SAFE_INTEGER where it sets no bound), and
 * "fraction" the default plus or minus a half where the schema takes
 * fractions (whole-number schemas keep the default).
 */
export type NumberFill = "default" | "lowest" | "highest" | "fraction";

/** How rawArgs and alternatives fill values beyond the defaults. */
export interface FillOptions {
  numbers?: NumberFill;
  /**
   * The value of a string field, by field name at any depth, for a schema
   * that "fake-<name>" doesn't fit (a pattern such as HH:MM).
   */
  strings?: Record<string, string>;
}

interface Introspect {
  _zod: { def: Record<string, unknown> & { type: string } };
  minLength?: number | null;
  maxLength?: number | null;
  minValue?: number | null;
  maxValue?: number | null;
  isInt?: boolean;
  options?: unknown[];
}

/** A value that satisfies the schema; fails loudly on a zod type it doesn't know. */
function sample(schema: z.ZodType, key: string, options: FillOptions = {}): unknown {
  const s = schema as unknown as Introspect;
  const def = s._zod.def;
  switch (def.type) {
    case "optional":
    case "nullable":
    case "default":
      return sample(def.innerType as z.ZodType, key, options);
    case "string": {
      const given = options.strings?.[key];
      if (given !== undefined) return given;
      const v = `fake-${key}`;
      if (s.minLength && v.length < s.minLength) return v.padEnd(s.minLength, "x");
      return s.maxLength ? v.slice(0, s.maxLength) : v;
    }
    case "number":
      return sampleNumber(schema, options.numbers ?? "default");
    // false: the flags that need the user's confirmation (makePermanent and the like) stay off.
    case "boolean":
      return false;
    case "enum":
      return s.options![0];
    case "literal":
      return (def.values as unknown[])[0];
    case "array":
      return [sample(def.element as z.ZodType, key, options)];
    case "record":
      return { [`fake-${key}-key`]: sample(def.valueType as z.ZodType, key, options) };
    case "object":
      // Nested objects get every field, so refinements such as "id unless MANAGER" hold.
      return fill(def.shape as Shape, "all", options);
    case "union":
      return sample((def.options as z.ZodType[])[0], key, options);
    case "unknown":
    case "any":
      return `fake-${key}`;
    default:
      throw new Error(`No sample value for "${key}": zod type ${def.type}. Teach tests/support/tool-harness.ts about it.`);
  }
}

function sampleNumber(schema: z.ZodType, numbers: NumberFill): number {
  const s = schema as unknown as Introspect;
  const min = typeof s.minValue === "number" ? s.minValue : -Infinity;
  const max = typeof s.maxValue === "number" ? s.maxValue : Infinity;
  let v = 1;
  if (v < min) v = Math.ceil(min);
  if (v > max) v = Math.floor(max);
  // The first candidate the schema accepts (an exclusive bound such as
  // positive() rejects the bound itself), else the default.
  const first = (...candidates: number[]) => candidates.find((c) => schema.safeParse(c).success) ?? v;
  switch (numbers) {
    case "default":
      return v;
    case "lowest": {
      const low = Number.isFinite(min) ? Math.max(min, Number.MIN_SAFE_INTEGER) : Number.MIN_SAFE_INTEGER;
      return s.isInt ? first(Math.ceil(low), Math.ceil(low) + 1) : first(low, low + 0.5);
    }
    case "highest": {
      const high = Number.isFinite(max) ? Math.min(max, Number.MAX_SAFE_INTEGER) : Number.MAX_SAFE_INTEGER;
      return s.isInt ? first(Math.floor(high), Math.floor(high) - 1) : first(high, high - 0.5);
    }
    case "fraction":
      return s.isInt ? v : first(v + 0.5, v - 0.5);
  }
}

function fill(shape: Shape, variant: ArgsVariant, options: FillOptions = {}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, schema] of Object.entries(shape)) {
    if (variant === "required" && schema.safeParse(undefined).success) continue;
    out[key] = sample(schema, key, options);
  }
  return out;
}

/**
 * Arguments for a tool, parsed through its schema as the MCP SDK does before
 * calling the handler. Throws if the derived arguments don't validate.
 */
export function argsFor(shape: Shape, variant: ArgsVariant): Record<string, unknown> {
  return z.object(shape).parse(rawArgs(shape, variant)) as Record<string, unknown>;
}

/** The same arguments before parsing, for a caller that adds its own before it parses them. */
export function rawArgs(shape: Shape, variant: ArgsVariant, options: FillOptions = {}): Record<string, unknown> {
  return fill(shape, variant, options);
}

/** One alternative value of a top-level argument, named after what it changes. */
export interface Alternative {
  /** E.g. "makePermanent true", "type AUTO", "members[].type DB_ROLE", "parentNode null". */
  name: string;
  /** The top-level argument it sets. */
  key: string;
  /** Its value: the argument's "all" sample with that one thing changed. */
  value: unknown;
}

/** The suffix of an alternative's twin that fills every field of the objects around the change. */
export const ALL_FIELDS = " (all fields)";

/**
 * The values rawArgs(shape, "all") doesn't use, one per alternative, each
 * changing one thing in one argument: true for a boolean; null for a
 * nullable field; each value of an enum after the first; for an array of an
 * enum, all of its values at once; each option of a union after the first,
 * and anything inside an option that is an alternative itself. The same goes
 * at any depth, inside arrays (one item) and objects. Inside an object the
 * changed field comes with the object's required fields only, when the
 * object's schema accepts that ({ "type": "MANAGER" }), else with every
 * field; where both are accepted and differ, a twin named "... (all
 * fields)" sends it with every field too ({ "type": "MANAGER", "id": ... }),
 * so an optional field is also sent beside each value. A union option is
 * sampled whole, every field filled. Names give the path: "members[].type
 * DB_ROLE" is an option of the union in members' items,
 * "upgradeConfig(type AUTO).maintenanceWindow.frequency.type MONTHLY" an
 * option inside the AUTO option. A caller can run the tool once per
 * alternative: their number grows with the schema, not as a product.
 */
export function alternatives(shape: Shape, options: Pick<FillOptions, "strings"> = {}): Alternative[] {
  return Object.entries(shape).flatMap(([key, schema]) =>
    variants(schema, key, key, options).map((v) => ({ name: v.name, key, value: v.value }))
  );
}

/** One alternative inside an argument; `full` marks an "(all fields)" twin. */
interface Variant {
  name: string;
  value: unknown;
  full?: boolean;
}

function variants(schema: z.ZodType, path: string, key: string, options: Pick<FillOptions, "strings">): Variant[] {
  const nulls: Variant[] = isNullable(schema) ? [{ name: `${path} null`, value: null }] : [];
  return [...nulls, ...valueVariants(schema, path, key, options)];
}

/** Whether a schema has a nullable wrapper (unknown and any take null too, but get no null alternative). */
function isNullable(schema: z.ZodType): boolean {
  let s = schema as unknown as Introspect;
  while (["optional", "nullable", "default"].includes(s._zod.def.type)) {
    if (s._zod.def.type === "nullable") return true;
    s = s._zod.def.innerType as unknown as Introspect;
  }
  return false;
}

/** The alternatives inside a value of the schema, null aside. */
function valueVariants(schema: z.ZodType, path: string, key: string, options: Pick<FillOptions, "strings">): Variant[] {
  const s = unwrap(schema);
  const def = s._zod.def;
  switch (def.type) {
    case "boolean":
      return [{ name: `${path} true`, value: true }];
    case "enum":
      return s.options!.slice(1).map((value) => ({ name: `${path} ${String(value)}`, value }));
    case "array": {
      const element = unwrap(def.element as z.ZodType);
      if (element._zod.def.type === "enum") {
        const all = element.options!;
        return all.length > 1 ? [{ name: `${path} [${all.join(", ")}]`, value: [...all] }] : [];
      }
      const items = variants(def.element as z.ZodType, `${path}[]`, key, options);
      return items.map((v) => ({ ...v, value: [v.value] }));
    }
    case "record":
      return variants(def.valueType as z.ZodType, `${path}.*`, key, options).map((v) => ({
        ...v,
        value: { [`fake-${key}-key`]: v.value },
      }));
    case "object": {
      const shape = def.shape as Shape;
      const object = s as unknown as z.ZodType;
      const required = fill(shape, "required", options);
      const all = fill(shape, "all", options);
      return Object.entries(shape).flatMap(([field, fieldSchema]) => {
        const inside = variants(fieldSchema, `${path}.${field}`, field, options);
        return inside.flatMap((v): Variant[] => {
          const full = { ...all, [field]: v.value };
          if (v.full) return object.safeParse(full).success ? [{ ...v, value: full }] : [];
          const smallest = { ...required, [field]: v.value };
          if (!object.safeParse(smallest).success) return [{ name: v.name, value: full }];
          const twin =
            !inside.some((w) => w.name === `${v.name}${ALL_FIELDS}`) &&
            JSON.stringify(smallest) !== JSON.stringify(full) &&
            object.safeParse(full).success;
          return [
            { name: v.name, value: smallest },
            ...(twin ? [{ name: `${v.name}${ALL_FIELDS}`, value: full, full: true }] : []),
          ];
        });
      });
    }
    case "union": {
      const discriminator = def.discriminator as string | undefined;
      return (def.options as z.ZodType[]).flatMap((option, i) => {
        const optionShape = unwrap(option)._zod.def.shape as Shape | undefined;
        const tag =
          discriminator && optionShape?.[discriminator]
            ? `${discriminator} ${String(sample(optionShape[discriminator], discriminator))}`
            : `option ${i + 1}`;
        const inside = variants(option, i === 0 ? path : `${path}(${tag})`, key, options);
        if (i === 0) return inside;
        const name = discriminator ? `${path}.${tag}` : `${path} ${tag}`;
        return [{ name, value: sample(option, key, options) }, ...inside];
      });
    }
    default:
      return [];
  }
}

/**
 * Every enum and literal value a tool's arguments take, at any depth, with
 * the path it is at ("members[].type"; union options share their path).
 * Written apart from alternatives() so that it can check them.
 */
export function enumValues(shape: Shape): { path: string; value: string }[] {
  const out: { path: string; value: string }[] = [];
  const walk = (schema: z.ZodType, path: string): void => {
    const s = schema as unknown as Introspect;
    const def = s._zod.def;
    switch (def.type) {
      case "optional":
      case "nullable":
      case "default":
        return walk(def.innerType as z.ZodType, path);
      case "enum":
        for (const value of s.options!) out.push({ path, value: String(value) });
        return;
      case "literal":
        for (const value of def.values as unknown[]) out.push({ path, value: String(value) });
        return;
      case "array":
        return walk(def.element as z.ZodType, `${path}[]`);
      case "record":
        return walk(def.valueType as z.ZodType, `${path}.*`);
      case "object":
        for (const [field, fieldSchema] of Object.entries(def.shape as Shape)) walk(fieldSchema, `${path}.${field}`);
        return;
      case "union":
        for (const option of def.options as z.ZodType[]) walk(option, path);
        return;
    }
  };
  for (const [key, schema] of Object.entries(shape)) walk(schema, key);
  return out;
}

/**
 * The enum and literal values a set of arguments passes, at any depth, each
 * with its path as enumValues() names it ("members[].type"). A union's
 * value is read through the first option it fits; null and left-out fields
 * pass nothing.
 */
export function passedValues(shape: Shape, args: Record<string, unknown>): { path: string; value: string }[] {
  const out: { path: string; value: string }[] = [];
  const isRecord = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v);
  const walk = (schema: z.ZodType, value: unknown, path: string): void => {
    if (value === undefined || value === null) return;
    const s = unwrap(schema);
    const def = s._zod.def;
    switch (def.type) {
      case "enum":
        if (s.options!.includes(value)) out.push({ path, value: String(value) });
        return;
      case "literal":
        if ((def.values as unknown[]).includes(value)) out.push({ path, value: String(value) });
        return;
      case "array":
        if (Array.isArray(value)) for (const item of value) walk(def.element as z.ZodType, item, `${path}[]`);
        return;
      case "record":
        if (isRecord(value)) for (const v of Object.values(value)) walk(def.valueType as z.ZodType, v, `${path}.*`);
        return;
      case "object":
        if (!isRecord(value)) return;
        for (const [field, fieldSchema] of Object.entries(def.shape as Shape)) {
          walk(fieldSchema, value[field], `${path}.${field}`);
        }
        return;
      case "union": {
        const option = (def.options as z.ZodType[]).find((o) => o.safeParse(value).success);
        if (option) walk(option, value, path);
        return;
      }
    }
  };
  for (const [key, schema] of Object.entries(shape)) walk(schema, args[key], key);
  return out;
}

/** The schema inside optional, nullable and default wrappers. */
function unwrap(schema: z.ZodType): Introspect {
  let s = schema as unknown as Introspect;
  while (["optional", "nullable", "default"].includes(s._zod.def.type)) {
    s = s._zod.def.innerType as unknown as Introspect;
  }
  return s;
}
