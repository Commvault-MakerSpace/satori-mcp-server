/**
 * Secrets that Satori shows only once (a new service account key) are written
 * to a private file instead of being returned to the conversation.
 *
 * The directory comes from SATORI_SECRET_OUTPUT_DIR. It must be an absolute
 * path to an existing directory that the user running this server owns, that
 * neither its group nor other users can write to, that is not inside a git
 * working tree (where a key file could be committed by mistake), and, on
 * macOS, that has no ACL entries giving anyone access (macOS checks ACL
 * entries before the mode bits, and new files inherit them). Each secret goes
 * into a new file, created exclusively with mode 0600, so an existing file is
 * never overwritten and a planted symlink is never followed.
 */
import { execFile } from "node:child_process";
import { constants } from "node:fs";
import { access, lstat, open, realpath, stat, unlink } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
const execFileAsync = promisify(execFile);
export const SECRET_OUTPUT_DIR_ENV = "SATORI_SECRET_OUTPUT_DIR";
/** What a usable SATORI_SECRET_OUTPUT_DIR looks like, for messages that ask for one. */
export const SECRET_OUTPUT_DIR_REQUIREMENT = "the absolute path of an existing directory owned by the user running this server, outside any git " +
    "repository, that no other user can write to and that has no ACL entries giving other users access " +
    "(for example a new directory created with mode 700)";
/** The directory can't be used. The message says why. */
export class SecretOutputDirError extends Error {
}
/**
 * Check the configured directory and return its real path. Throws
 * SecretOutputDirError when it is unset or unsafe to write secrets into.
 */
export async function resolveSecretOutputDir(dir) {
    const name = SECRET_OUTPUT_DIR_ENV;
    if (dir === undefined || dir.trim() === "")
        throw new SecretOutputDirError(`${name} is not set`);
    if (!path.isAbsolute(dir)) {
        throw new SecretOutputDirError(`${name} must be an absolute path, but "${dir}" is relative`);
    }
    if (typeof process.getuid !== "function") {
        throw new SecretOutputDirError(`the owner and permissions of ${name} can't be checked on this platform (${process.platform})`);
    }
    let real;
    try {
        real = await realpath(dir);
    }
    catch (err) {
        const code = err.code;
        throw new SecretOutputDirError(code === "ENOENT" || code === "ENOTDIR"
            ? `${name} "${dir}" does not exist`
            : `${name} "${dir}" can't be opened (${code ?? "unknown error"})`);
    }
    const st = await stat(real);
    if (!st.isDirectory())
        throw new SecretOutputDirError(`${name} "${dir}" is not a directory`);
    if (st.uid !== process.getuid()) {
        throw new SecretOutputDirError(`${name} "${dir}" is owned by another user`);
    }
    if ((st.mode & 0o022) !== 0) {
        throw new SecretOutputDirError(`${name} "${dir}" can be written by its group or by other users (mode ${(st.mode & 0o777).toString(8)})`);
    }
    try {
        await access(real, constants.W_OK | constants.X_OK);
    }
    catch {
        throw new SecretOutputDirError(`${name} "${dir}" is not writable by the user running this server`);
    }
    let repo;
    try {
        repo = await enclosingGitWorkTree(real);
    }
    catch (err) {
        throw new SecretOutputDirError(`${name} "${dir}" can't be checked for an enclosing git repository (${err.message})`);
    }
    if (repo !== undefined) {
        throw new SecretOutputDirError(`${name} "${dir}" is inside the git working tree ${repo}, where a key file could be committed by mistake`);
    }
    let grants;
    try {
        grants = await aclGrants(real);
    }
    catch (err) {
        throw new SecretOutputDirError(`the ACL of ${name} "${dir}" can't be checked (${err.message})`);
    }
    if (grants.length > 0) {
        throw new SecretOutputDirError(`${name} "${dir}" has ACL entries that give other users access ("${grants[0]}"), and files ` +
            "created in it would inherit them");
    }
    return real;
}
/**
 * The nearest directory at or above `dir` that holds a .git entry (a git
 * working tree, a linked worktree or a submodule), or undefined.
 */
export async function enclosingGitWorkTree(dir) {
    for (let current = dir;;) {
        try {
            await lstat(path.join(current, ".git"));
            return current;
        }
        catch (err) {
            const code = err.code;
            if (code !== "ENOENT" && code !== "ENOTDIR")
                throw err;
        }
        const parent = path.dirname(current);
        if (parent === current)
            return undefined;
        current = parent;
    }
}
/**
 * The ACL entries on `target` that grant access, as `ls -le` prints them
 * (for example "0: group:everyone inherited allow read"). macOS checks ACL
 * entries before the mode bits, so a drwx------ directory with such an entry
 * can still let other users list it, and files created in it inherit the
 * entry despite mode 0600. Deny entries only take access away, so they are
 * left out. Other platforms return []: on Linux a POSIX ACL shows up in the
 * group bits of the mode, and a new file's mode masks inherited entries.
 */
export async function aclGrants(target) {
    if (process.platform !== "darwin")
        return [];
    // -q prints unusual characters in the name as "?", so every line after the
    // first is an ACL entry.
    const { stdout } = await execFileAsync("/bin/ls", ["-ledq", target], { encoding: "utf8" });
    return stdout
        .split("\n")
        .slice(1)
        .map((line) => line.trim())
        .filter((line) => /^\d+: /.test(line) && / allow /.test(line));
}
/** A file-name-safe form of an identifier: letters, digits, "_" and "-" only. */
export function safeFileComponent(value) {
    return value.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 64) || "unknown";
}
/** UTC time as 20261208T120900123Z. */
export function fileTimestamp(date = new Date()) {
    return date.toISOString().replace(/[-:.]/g, "");
}
/**
 * Write a secret to a new file `<baseName>.key` in `dir` (mode 0600, never
 * overwriting) and return the file's path. If the name is taken, a numbered
 * suffix is added. If the new, still empty file picked up ACL entries that
 * give other users access, it is deleted and nothing is written. Error
 * messages carry the path, never the secret.
 */
export async function writeSecretFile(dir, baseName, secret) {
    for (let attempt = 1; attempt <= 5; attempt++) {
        const file = path.join(dir, attempt === 1 ? `${baseName}.key` : `${baseName}-${attempt}.key`);
        let handle;
        try {
            handle = await open(file, "wx", 0o600);
        }
        catch (err) {
            if (err.code === "EEXIST")
                continue;
            throw err;
        }
        try {
            const grants = await aclGrants(file);
            if (grants.length > 0) {
                throw new Error(`the new file ${file} inherited ACL entries that give other users access ("${grants[0]}"), ` +
                    "so nothing was written to it");
            }
            await handle.writeFile(secret, "utf8");
            await handle.sync();
        }
        catch (err) {
            await handle.close().catch(() => undefined);
            await unlink(file).catch(() => undefined);
            throw err;
        }
        await handle.close();
        return file;
    }
    throw new Error(`files named ${baseName}.key already exist in ${dir}`);
}
