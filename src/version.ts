import { createRequire } from "node:module";

// Single source of truth for the version: package.json, one level above src/ and dist/.
export const VERSION: string = (createRequire(import.meta.url)("../package.json") as { version: string }).version;
