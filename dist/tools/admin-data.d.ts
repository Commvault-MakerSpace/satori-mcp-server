/**
 * Admin: datasets and data stores (read + write + advanced ops).
 *
 * Dataset and data store updates are read-modify-write: the PUT takes the
 * whole DataSetInput or DataStoreInput, so the object is read first and every
 * input field the caller leaves out is sent back as Satori returned it, in the
 * input shape. Output-only fields are never sent. A current value that can't
 * be sent back as it is stops the update. Stored data store credentials can't
 * be read back, so an update of a data store that has them stops unless the
 * caller accepts the risk (see dataStoreUpdateBody and storedCredentials).
 *
 * Spec references are to docs/satori_api_052026.yaml.
 */
import type { ToolRegistrar } from "../tool-policy.js";
import { SatoriClient } from "../satori-client.js";
export declare function registerAdminDataTools(server: ToolRegistrar, client: SatoriClient): void;
