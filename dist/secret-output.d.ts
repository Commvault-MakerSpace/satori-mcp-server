export declare const SECRET_OUTPUT_DIR_ENV = "SATORI_SECRET_OUTPUT_DIR";
/** What a usable SATORI_SECRET_OUTPUT_DIR looks like, for messages that ask for one. */
export declare const SECRET_OUTPUT_DIR_REQUIREMENT: string;
/** The directory can't be used. The message says why. */
export declare class SecretOutputDirError extends Error {
}
/**
 * Check the configured directory and return its real path. Throws
 * SecretOutputDirError when it is unset or unsafe to write secrets into.
 */
export declare function resolveSecretOutputDir(dir: string | undefined): Promise<string>;
/**
 * The nearest directory at or above `dir` that holds a .git entry (a git
 * working tree, a linked worktree or a submodule), or undefined.
 */
export declare function enclosingGitWorkTree(dir: string): Promise<string | undefined>;
/**
 * The ACL entries on `target` that grant access, as `ls -le` prints them
 * (for example "0: group:everyone inherited allow read"). macOS checks ACL
 * entries before the mode bits, so a drwx------ directory with such an entry
 * can still let other users list it, and files created in it inherit the
 * entry despite mode 0600. Deny entries only take access away, so they are
 * left out. Other platforms return []: on Linux a POSIX ACL shows up in the
 * group bits of the mode, and a new file's mode masks inherited entries.
 */
export declare function aclGrants(target: string): Promise<string[]>;
/** A file-name-safe form of an identifier: letters, digits, "_" and "-" only. */
export declare function safeFileComponent(value: string): string;
/** UTC time as 20261208T120900123Z. */
export declare function fileTimestamp(date?: Date): string;
/**
 * Write a secret to a new file `<baseName>.key` in `dir` (mode 0600, never
 * overwriting) and return the file's path. If the name is taken, a numbered
 * suffix is added. If the new, still empty file picked up ACL entries that
 * give other users access, it is deleted and nothing is written. Error
 * messages carry the path, never the secret.
 */
export declare function writeSecretFile(dir: string, baseName: string, secret: string): Promise<string>;
