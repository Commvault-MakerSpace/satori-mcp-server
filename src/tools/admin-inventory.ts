/**
 * Admin: asset inventory, classification, and taxonomy.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { z } from "zod";
import {
  SatoriClient,
  ASSET_TYPES,
  CLASSIFIER_TYPES,
  CLASSIFIER_FIELD_TYPES,
  type ClassifierConfig,
  type ClassifierScopeInput,
  type TaxonomyCategoryInput,
  type TaxonomyCustomClassifierInput,
} from "../satori-client.js";
import {
  safeCall,
  searchParam,
  fail,
  withoutNulls,
  locationArg,
  locationInput,
  quoteServerValue,
  CUT_PAGE_HELP,
  LOCATION_FORMAT_HELP,
} from "./shared.js";

/**
 * page and pageSize of GET /api/v1/asset/{accountId}/search and
 * .../direct-children: int32, defaulting to 0 and 5. Whole numbers only, so a
 * fractional or negative page is refused rather than sent.
 */
const INT32_MAX = 2_147_483_647;
const assetPageParams = {
  page: z.number().int().min(0).max(INT32_MAX).optional().describe("Page to return; 0 (the default) is the first page"),
  pageSize: z
    .number()
    .int()
    .min(1)
    .max(INT32_MAX)
    .optional()
    .describe("Records per page; Satori returns 5 when this is left out"),
};

// ── Custom classifier input (docs/satori_api_052026.yaml) ─────────────
//
// TaxonomyCustomClassifierInput.scope is a ClassifierScopeInput and .config a
// ClassifierConfig. They are typed here, enums included, so the model sees
// the fields Satori reads and a misspelt key is refused instead of dropped.

/**
 * ClassifierScopeInput. Its includeLocations are DataStoreLocationInput, the
 * type a dataset's locations have, so they are checked by the same rules
 * (locationArg in shared.ts): a location with only dataStoreId is the whole
 * data store, a null locationPath, part type or location counts as left out,
 * and the deprecated location is checked per subtype and sent only without a
 * path. A scope is sent as scopeInput converts it.
 */
const classifierScope = z
  .strictObject({
    datasetIds: z
      .array(z.string().min(1))
      .optional()
      .describe("Dataset IDs (from admin_list_datasets) the classifier is limited to"),
    includeLocations: z
      .array(locationArg)
      .optional()
      .describe(`Data store locations the classifier is limited to. ${LOCATION_FORMAT_HELP} A null locationPath, part type or location counts as left out.`),
  })
  .describe("Where the classifier applies: datasetIds and/or includeLocations");

type ClassifierScopeArg = z.infer<typeof classifierScope>;

/**
 * A scope (checked by classifierScope) as ClassifierScopeInput: each location
 * in the DataStoreLocationInput shape (locationInput), without null fields,
 * with the deprecated location only when there is no path.
 */
function scopeInput(scope: ClassifierScopeArg): ClassifierScopeInput {
  const out: ClassifierScopeInput = {};
  if (scope.datasetIds !== undefined) out.datasetIds = scope.datasetIds;
  if (scope.includeLocations !== undefined) {
    out.includeLocations = scope.includeLocations.map(
      (loc, i) =>
        locationInput(loc) ??
        fail(`scope.includeLocations location ${i + 1} is not a valid location. ${LOCATION_FORMAT_HELP}`)
    );
  }
  return out;
}

const classifierConfig = z
  .strictObject({
    type: z
      .enum(CLASSIFIER_TYPES)
      .describe(
        "SATORI_BASED (with satoriBaseClassifierId), CUSTOM (with fieldNamePattern, fieldType and/or values) " +
          "or NON_AUTOMATIC"
      ),
    fieldNamePattern: z.string().optional().describe("Regular expression for the column (field) names to match"),
    fieldType: z.enum(CLASSIFIER_FIELD_TYPES).optional().describe("Data type of the columns to match"),
    values: z
      .strictObject({
        values: z.array(z.string().min(1)).min(1).describe("The value list to match"),
        caseInsensitive: z.boolean().optional().describe("Match the values ignoring case"),
        regex: z.boolean().optional().describe("Each value is a regular expression"),
      })
      .optional(),
    satoriBaseClassifierId: z
      .string()
      .optional()
      .describe("For SATORI_BASED: the id of a built-in CLASSIFIER node from admin_get_satori_taxonomy, e.g. EMAIL"),
    additionalSatoriCategoriesToTag: z
      .array(z.string().min(1))
      .optional()
      .describe(
        "Built-in categories to also tag matching columns with: ids of CATEGORY nodes from " +
          "admin_get_satori_taxonomy, e.g. pii"
      ),
  })
  .describe("How the classifier detects data; type is required");

// ── Read-modify-write for custom taxonomy updates ─────────────────────
//
// PUT /api/v1/taxonomy/custom/category/{id} and .../classifier/{id} take the
// whole TaxonomyCategoryInput / TaxonomyCustomClassifierInput. The node is
// read first (GET /api/v1/taxonomy/custom/{id}, TaxonomyNodeOutput) so that
// name, description and parentNode left out of the call keep their values.
// TaxonomyNodeOutput documents no color, scope or config. A record that
// carries one is kept; when the record leaves one out, it can't be kept, so
// the update stops unless the caller passes a new value or has accepted that
// the current one may be cleared (allowClearing...).

type Rec = Record<string, unknown>;
type NodeKind = "CATEGORY" | "CLASSIFIER";

function asRecord(v: unknown): Rec | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Rec) : null;
}

/** The given value, else the node's current string value. */
function keepString(given: string | undefined, current: unknown): string | undefined {
  if (given !== undefined) return given;
  return typeof current === "string" ? current : undefined;
}

/**
 * Read a custom node before replacing it. The record must be the node asked
 * for (its id), so an empty answer, a wrapped one or a list stops the update
 * instead of being merged as if the node had no description or parent. A
 * node of the other kind is refused.
 */
async function readCustomNode(client: SatoriClient, id: string, kind: NodeKind): Promise<Rec> {
  const node = asRecord(await client.getCustomTaxonomyNode(id));
  if (!node || node.id !== id) {
    const got =
      node && typeof node.id === "string" ? `a record for node ${quoteServerValue(node.id)}` : "a record without the node's id";
    throw new Error(
      `Satori answered the read of custom taxonomy node ${id} with ${node ? got : "something that is not a record"}, ` +
        "so its current values are unknown. Nothing was changed."
    );
  }
  if (node.nodeType !== undefined && node.nodeType !== null && node.nodeType !== kind) {
    const other = kind === "CATEGORY" ? "admin_update_custom_classifier" : "admin_update_custom_category";
    // A type this tool doesn't know is Satori's text, so it is quoted (quoteServerValue).
    const shown =
      node.nodeType === "CATEGORY" || node.nodeType === "CLASSIFIER"
        ? `a ${node.nodeType}`
        : `of type ${quoteServerValue(node.nodeType)}`;
    throw new Error(
      `Custom taxonomy node ${id} is ${shown}, not a ${kind}. Nothing was changed. ` +
        `Use ${other} for it.`
    );
  }
  return node;
}

/** The name to send: the given one, else the current one; refuses when neither is known. */
function mergedName(id: string, given: string | undefined, node: Rec): string {
  const name = keepString(given, node.name);
  if (!name) {
    throw new Error(
      `The current name of custom taxonomy node ${id} could not be read, so it can't be kept. ` +
        "Nothing was changed. Pass name."
    );
  }
  return name;
}

/** The parent to send: null moves the node to the top level (no parentNode is sent). */
function mergedParent(given: string | null | undefined, node: Rec): string | undefined {
  if (given === null) return undefined;
  return keepString(given, node.parentNode);
}

/**
 * color, scope or config: replaced by the PUT, but not in TaxonomyNodeOutput.
 * The given value wins. Else the record's value is kept when it can be sent
 * back as it is (a string color; a scope or config the input schema accepts),
 * and null there means there is none to keep. A field the record leaves out,
 * or carries in another shape, can't be kept: the update stops unless the
 * caller has accepted that it may be cleared.
 */
function keepUndocumented<T>(o: {
  id: string;
  kind: NodeKind;
  node: Rec;
  field: "color" | "scope" | "config";
  given: T | undefined;
  read: (v: unknown) => T | undefined;
  allowClearing: boolean | undefined;
  flag: string;
}): T | undefined {
  if (o.given !== undefined) return o.given;
  if (o.field in o.node) {
    const v = o.node[o.field];
    if (v === null) return undefined;
    const kept = o.read(v);
    if (kept !== undefined) return kept;
  }
  if (o.allowClearing === true) return undefined;
  const label = o.kind === "CATEGORY" ? "category" : "classifier";
  throw new Error(
    `The current ${o.field} of custom ${label} ${o.id} could not be read (Satori's record of it has no ` +
      `${o.field}, or one in a shape this tool can't send back), so it can't be kept, and the update sends the ` +
      `whole ${label}. ` +
      "Nothing was changed. " +
      `Ask the user for the ${o.field} to set and pass ${o.field}, or, if the user has confirmed that the ` +
      `current ${o.field} may be cleared, call again with ${o.flag}: true.`
  );
}

const readString = (v: unknown) => (typeof v === "string" ? v : undefined);

/**
 * A scope or config from Satori's record, kept only when the input schema
 * accepts it: the record doesn't document either, so one in an output shape
 * (datasets as objects, a location instead of a locationPath, extra keys)
 * would be sent back as a body Satori may read as empty.
 */
const readScope = (v: unknown): ClassifierScopeInput | undefined => {
  const parsed = classifierScope.safeParse(withoutNulls(v));
  return parsed.success ? scopeInput(parsed.data) : undefined;
};
const readConfig = (v: unknown): ClassifierConfig | undefined => {
  const parsed = classifierConfig.safeParse(withoutNulls(v));
  return parsed.success ? parsed.data : undefined;
};

/**
 * The PUT's answer. When the node was to move to the top level and Satori's
 * answer still names a parent, the result says so rather than implying the
 * move happened.
 */
function afterUpdate(result: unknown, movedToTop: boolean, kind: NodeKind): unknown {
  const rec = asRecord(result);
  if (!movedToTop || !rec || typeof rec.parentNode !== "string" || rec.parentNode === "") return result;
  const label = kind === "CATEGORY" ? "category" : "classifier";
  return {
    ...rec,
    note:
      `The update was saved without a parent, but Satori's answer still names parent category ` +
      `${quoteServerValue(rec.parentNode)}, so the ${label} is not at the top level.`,
  };
}

export function registerAdminInventoryTools(server: ToolRegistrar, client: SatoriClient): void {
  // ── Inventory & Classification ──────────────────────────────────

  server.tool(
    "admin_search_assets",
    "Search the data inventory (databases, schemas, tables, columns and other assets) across all data stores. " +
      "Filter by dataStoreIds, datasetIds, tags (classifier IDs), categories (category IDs) and assetTypes. " +
      "Each result has its id, dataStoreId and tags; pass its dataStoreId, and its id as parentId, to " +
      "admin_get_asset_children to list what is below it. To build a dataset location from a result, use its " +
      "dataStoreId, and its locationParts with the matching locationPartTypes as locationPath. page starts at " +
      "0; pageSize defaults to 5. A response may carry nextPageToken: pass it back as nextPageToken, with the " +
      "same filters and pageSize, for the results after it. A page cut to fit this server's output limit has " +
      "no nextPageToken, even when more results follow; its note says how to read on. Otherwise, without a " +
      "nextPageToken, a page with as many records as pageSize may not be the last: ask for page + 1 until a " +
      "page comes back shorter and without such a note.",
    {
      ...searchParam,
      dataStoreIds: z
        .array(z.string().min(1))
        .optional()
        .describe("Data store IDs to search in (id from admin_list_data_stores)"),
      datasetIds: z
        .array(z.string().min(1))
        .optional()
        .describe("Dataset IDs to search in (id from admin_list_datasets)"),
      tags: z
        .array(z.string().min(1))
        .optional()
        .describe(
          "Classifier IDs to filter by: the id of a CLASSIFIER node from admin_get_satori_taxonomy (e.g. EMAIL) " +
            "or from admin_get_custom_taxonomy (a UUID)"
        ),
      categories: z
        .array(z.string().min(1))
        .optional()
        .describe(
          "Category IDs to filter by: the id of a CATEGORY node from admin_get_satori_taxonomy (e.g. pii) " +
            "or from admin_get_custom_taxonomy (a UUID)"
        ),
      assetTypes: z
        .array(z.enum(ASSET_TYPES))
        .optional()
        .describe("Asset types to return, e.g. ['COLUMN'] or ['TABLE', 'VIEW']"),
      ...assetPageParams,
      nextPageToken: z
        .string()
        .min(1)
        .optional()
        .describe("The nextPageToken of the previous response, to get the results after it"),
    },
    async (args) =>
      safeCall(() =>
        client.searchAssets({
          search: args.search,
          dataStoreId: args.dataStoreIds,
          datasetId: args.datasetIds,
          tag: args.tags,
          category: args.categories,
          assetType: args.assetTypes,
          page: args.page,
          pageSize: args.pageSize,
          nextPageToken: args.nextPageToken,
        })
      )
  );

  server.tool(
    "admin_get_asset",
    "Get details of a specific data asset including classification tags.",
    { id: z.string().describe("Asset ID") },
    async (args) => safeCall(() => client.getAsset(args.id))
  );

  server.tool(
    "admin_get_asset_children",
    "List the direct children of an asset in a data store's asset tree (e.g. database → schema → table → " +
      "column). dataStoreId is required: the id from admin_list_data_stores, the dataStoreId of an asset from " +
      "admin_search_assets or admin_get_asset, or a location's dataStoreId in admin_get_dataset " +
      "(includeLocations). parentId is the asset whose children to list; pass a returned record's id as " +
      "parentId to go one level further down. To find where to start, search the data store's top-level " +
      "assets with admin_search_assets (dataStoreIds [the data store's id] and assetTypes such as " +
      "['DATABASE'], ['CATALOG'] or ['BUCKET']) and use one's id as parentId. The API makes parentId " +
      "optional but doesn't document what it lists without one. Satori returns 5 children unless pageSize is " +
      "set (e.g. 100 for a table's columns), and page 0 (the default) is the first page. A page with as many " +
      `records as pageSize may not be the last: ask for page + 1 until a page comes back shorter. ${CUT_PAGE_HELP} ` +
      "Pass calculateTotalCount: true for count to be the total number of children; without it the API doesn't " +
      "say what count holds.",
    {
      dataStoreId: z.string().min(1).describe("ID of the data store to browse"),
      parentId: z
        .string()
        .min(1)
        .optional()
        .describe(
          "ID of the asset whose direct children to list: a record id from this tool, admin_search_assets " +
            "or admin_get_asset"
        ),
      ...assetPageParams,
      calculateTotalCount: z
        .boolean()
        .optional()
        .describe("true makes count the total number of children, not only those on this page"),
    },
    async (args) =>
      safeCall(() =>
        client.getAssetChildren({
          dataStoreId: args.dataStoreId,
          parentId: args.parentId,
          page: args.page,
          pageSize: args.pageSize,
          calculateTotalCount: args.calculateTotalCount,
        })
      )
  );

  server.tool(
    "admin_get_satori_taxonomy",
    "Get the built-in Satori classification taxonomy (PII, PHI, financial, etc.).",
    {},
    async () => safeCall(() => client.getSatoriTaxonomy())
  );

  server.tool(
    "admin_get_custom_taxonomy",
    "List the account's custom classification taxonomy: every custom category and classifier in one " +
      "response (the API has no paging). Each record has id, nodeType (CATEGORY or CLASSIFIER), name, tag, " +
      "description and parentNode (the id of its parent category). Use a CATEGORY's id as parentNode when " +
      "creating categories or classifiers, and as a categories filter in admin_search_assets; use a " +
      "CLASSIFIER's id as a tags filter there.",
    {},
    async () => safeCall(() => client.getCustomTaxonomy())
  );

  server.tool(
    "admin_create_custom_category",
    "Create a custom classification category. Categories group related custom classifiers. " +
      "parentNode: the id of an existing custom category (nodeType CATEGORY in admin_get_custom_taxonomy) " +
      "to nest it under; omit it for a top-level category. " +
      "This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).describe("Category name, e.g. 'PROJECT_X_CONFIDENTIAL'"),
      description: z.string().optional(),
      parentNode: z.string().min(1).optional().describe("ID of the parent category (omit for top-level)"),
      color: z.string().optional().describe("Display color hex code, e.g. '#FF5733'"),
    },
    async (args) =>
      safeCall(() =>
        client.createCustomCategory({
          name: args.name,
          description: args.description,
          parentNode: args.parentNode,
          color: args.color,
        })
      )
  );

  server.tool(
    "admin_update_custom_category",
    "Update a custom category (its id from admin_get_custom_taxonomy). The category is read first and " +
      "sent back whole: name, description and parentNode you leave out keep their current values. " +
      "Satori's documented record of a category has no color, so if you leave color out and the record " +
      "Satori returns doesn't include it either, nothing is changed: ask the user for the color and pass " +
      "it, or pass allowClearingColor: true once the user accepts that the current color may be cleared. " +
      "parentNode: null sends the update without a parent, to move the category to the top level; the " +
      "result has a note if Satori's answer still names a parent. " +
      "A classifier ID is refused (use admin_update_custom_classifier). " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("Category ID to update"),
      name: z.string().min(1).optional().describe("New name; omit to keep the current one"),
      description: z.string().optional().describe("New description; omit to keep the current one"),
      parentNode: z
        .string()
        .min(1)
        .nullable()
        .optional()
        .describe(
          "ID of the new parent category (nodeType CATEGORY in admin_get_custom_taxonomy); null to move it " +
            "to the top level; omit to keep the current one"
        ),
      color: z.string().optional().describe("Display color hex code, e.g. '#FF5733'"),
      allowClearingColor: z
        .boolean()
        .optional()
        .describe(
          "Only when color is left out and Satori's record of the category doesn't include its color: true " +
            "sends the update without a color, which may clear the current one. Pass true only after the " +
            "user confirms that."
        ),
    },
    async (args) =>
      safeCall(async () => {
        const node = await readCustomNode(client, args.id, "CATEGORY");
        const body: TaxonomyCategoryInput = {
          name: mergedName(args.id, args.name, node),
          description: keepString(args.description, node.description),
          parentNode: mergedParent(args.parentNode, node),
          color: keepUndocumented({
            id: args.id,
            kind: "CATEGORY",
            node,
            field: "color",
            given: args.color,
            read: readString,
            allowClearing: args.allowClearingColor,
            flag: "allowClearingColor",
          }),
        };
        const result = await client.updateCustomCategory(args.id, body);
        return afterUpdate(result, args.parentNode === null, "CATEGORY");
      })
  );

  server.tool(
    "admin_create_custom_classifier",
    "Create a custom classifier: a classification tag that Satori applies to matching columns. " +
      "parentNode: the id of the custom category to create it in (nodeType CATEGORY in " +
      "admin_get_custom_taxonomy). config.type: SATORI_BASED (set satoriBaseClassifierId to a built-in " +
      "classifier's id from admin_get_satori_taxonomy), CUSTOM (set fieldNamePattern, a regular expression " +
      "for column names, and/or fieldType and values) or NON_AUTOMATIC. scope limits it to datasetIds " +
      "and/or includeLocations. This is a write operation — confirm before executing.",
    {
      name: z.string().min(1).describe("Classifier name"),
      description: z.string().optional(),
      parentNode: z.string().min(1).optional().describe("ID of the custom category to create it in"),
      scope: classifierScope.optional(),
      config: classifierConfig.optional(),
    },
    async (args) =>
      safeCall(() =>
        client.createCustomClassifier({
          name: args.name,
          description: args.description,
          parentNode: args.parentNode,
          scope: args.scope && scopeInput(args.scope),
          config: args.config,
        })
      )
  );

  server.tool(
    "admin_update_custom_classifier",
    "Update a custom classifier (its id from admin_get_custom_taxonomy). The classifier is read first " +
      "and sent back whole: name, description and parentNode you leave out keep their current values. " +
      "A scope or config you pass replaces the current one whole. Satori's documented record of a " +
      "classifier has no scope or config. One you leave out is kept only when the record Satori returns " +
      "includes it in a shape this tool's scope or config input accepts (null fields aside); if it doesn't " +
      "include it, or includes it in another shape, nothing is changed: ask the user for the full scope or " +
      "config and pass it, or pass allowClearingScope: true or allowClearingConfig: true once the user " +
      "accepts that the current one may be cleared. parentNode: null sends the update without a parent, to " +
      "move the classifier to the top level; the result has a note if Satori's answer still names a parent. " +
      "A category ID is refused (use admin_update_custom_category). " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("Classifier ID to update"),
      name: z.string().min(1).optional().describe("New name; omit to keep the current one"),
      description: z.string().optional().describe("New description; omit to keep the current one"),
      parentNode: z
        .string()
        .min(1)
        .nullable()
        .optional()
        .describe(
          "ID of the custom category to move it to (nodeType CATEGORY in admin_get_custom_taxonomy); null " +
            "to move it to the top level; omit to keep the current one"
        ),
      scope: classifierScope.optional(),
      config: classifierConfig.optional(),
      allowClearingScope: z
        .boolean()
        .optional()
        .describe(
          "Only when scope is left out and Satori's record of the classifier doesn't include its scope in a " +
            "shape that can be sent back: true sends the update without a scope, which may clear the current " +
            "one. Pass true only after the user confirms that."
        ),
      allowClearingConfig: z
        .boolean()
        .optional()
        .describe(
          "Only when config is left out and Satori's record of the classifier doesn't include its config in " +
            "a shape that can be sent back: true sends the update without a config, which may clear how the " +
            "classifier detects data. Pass true only after the user confirms that."
        ),
    },
    async (args) =>
      safeCall(async () => {
        const node = await readCustomNode(client, args.id, "CLASSIFIER");
        const body: TaxonomyCustomClassifierInput = {
          name: mergedName(args.id, args.name, node),
          description: keepString(args.description, node.description),
          parentNode: mergedParent(args.parentNode, node),
          scope: keepUndocumented({
            id: args.id,
            kind: "CLASSIFIER",
            node,
            field: "scope",
            given: args.scope && scopeInput(args.scope),
            read: readScope,
            allowClearing: args.allowClearingScope,
            flag: "allowClearingScope",
          }),
          config: keepUndocumented({
            id: args.id,
            kind: "CLASSIFIER",
            node,
            field: "config",
            given: args.config,
            read: readConfig,
            allowClearing: args.allowClearingConfig,
            flag: "allowClearingConfig",
          }),
        };
        const result = await client.updateCustomClassifier(args.id, body);
        return afterUpdate(result, args.parentNode === null, "CLASSIFIER");
      })
  );

  server.tool(
    "admin_delete_custom_taxonomy_node",
    "Delete a custom taxonomy node (category or classifier). Removes any tags it produced from assets. " +
      "This is irreversible — confirm before executing.",
    { id: z.string().describe("Taxonomy node ID (category or classifier) to delete") },
    async (args) => safeCall(() => client.deleteCustomTaxonomyNode(args.id))
  );

  // ── Asset Classification Write Ops ──────────────────────────────

  server.tool(
    "admin_update_asset_classification",
    "Add or remove classifiers on a data asset (e.g. a column or table). The API tags assets with classifiers, " +
      "not categories: pass classifier IDs, the id of a CLASSIFIER node from admin_get_satori_taxonomy (e.g. " +
      "EMAIL) or admin_get_custom_taxonomy, the same IDs admin_search_assets filters by in tags. A category " +
      "such as pii groups classifiers; it is not a tag to add. " +
      "This is a write operation — confirm with the user before executing.",
    {
      assetId: z.string().describe("Asset ID to classify (from admin_search_assets or admin_get_asset)"),
      addTags: z
        .array(z.string().min(1))
        .optional()
        .describe("Classifier IDs to add, e.g. ['EMAIL']"),
      removeTags: z
        .array(z.string().min(1))
        .optional()
        .describe("Classifier IDs to remove, e.g. one of the asset's current tags (admin_get_asset)"),
      notes: z.string().optional().describe("Reason or note for this classification change (appears in audit log)"),
      forceDelete: z
        .boolean()
        .optional()
        .describe("Force-remove tags even if they were auto-detected (use with caution)"),
    },
    async (args) =>
      safeCall(() =>
        client.updateAssetClassification(args.assetId, {
          addTags: args.addTags,
          removeTags: args.removeTags,
          notes: args.notes,
          forceDelete: args.forceDelete,
        })
      )
  );

  // ── Asset Reset ─────────────────────────────────────────────────

  server.tool(
    "admin_reset_asset_classification",
    "Reset all classification tags on an asset back to defaults. " +
      "Clears manually applied tags and resets the asset to its auto-detected state. " +
      "Use admin_get_asset first to see current classification. " +
      "This is irreversible — confirm before executing.",
    { assetId: z.string().describe("Asset ID to reset") },
    async (args) => safeCall(() => client.resetAssetClassification(args.assetId))
  );

  // ── Taxonomy: Remove from Locations ─────────────────────────────

  server.tool(
    "admin_remove_custom_classifier_from_locations",
    "Remove a custom classifier from all locations it is associated with, " +
      "without deleting the classifier itself. " +
      "This un-tags all assets that were tagged by this classifier. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("Custom classifier ID") },
    async (args) => safeCall(() => client.removeCustomClassifierFromLocations(args.id))
  );

  server.tool(
    "admin_remove_satori_classifier_from_locations",
    "Remove a built-in Satori classifier from all locations it is associated with, " +
      "without deleting the classifier. " +
      "Use admin_get_satori_taxonomy to find classifier IDs. " +
      "This is a write operation — confirm before executing.",
    { id: z.string().describe("Satori built-in classifier ID") },
    async (args) => safeCall(() => client.removeSatoriClassifierFromLocations(args.id))
  );

  // ── Semi-Structured Assets ───────────────────────────────────────

  server.tool(
    "admin_update_semi_structured_asset",
    "Update the JSON path for a semi-structured asset location (e.g., a JSON or Avro column). " +
      "semiPart must be a valid JSONPath expression starting with '$' (e.g. '$.user.email'). " +
      "This is a write operation — confirm before executing.",
    {
      id: z.string().describe("Asset ID"),
      semiPart: z.string().describe("JSONPath expression for the semi-structured field (e.g. '$.user.email')"),
    },
    async (args) => safeCall(() => client.updateSemiStructuredAsset(args.id, args.semiPart))
  );
}
