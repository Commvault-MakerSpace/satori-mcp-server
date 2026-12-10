import { z } from "zod";
import { MAX_OAUTH_PASTE_LENGTH, OAUTH_FLOW_TTL_MS } from "../satori-client.js";
/** How to get credentials, for messages shown when nobody is signed in. */
const SIGN_IN_HINT = "Sign in with user_login (OAuth), or configure SATORI_USER_TOKEN (a Personal Access Token) or " +
    "SATORI_SERVICE_ACCOUNT_ID and SATORI_SERVICE_ACCOUNT_KEY in the server's environment and restart the server.";
const TTL_MINUTES = OAUTH_FLOW_TTL_MS / 60_000;
/** The signed-in user's id and email, best effort. Only these two values are
 * ever shown; the profile record itself never reaches the conversation. */
async function describeIdentity(client) {
    try {
        const id = await client.getCurrentUserId();
        const email = await client.getCurrentUserEmail();
        return email ? `${email} (user id ${id})` : `user id ${id}`;
    }
    catch {
        return "not resolved yet (tools that act as you will try again)";
    }
}
export function registerAuthTools(server, client) {
    // ═══════════════════════════════════════════════════════════════════════
    //  AUTH TOOLS  (always registered, regardless of persona)
    // ═══════════════════════════════════════════════════════════════════════
    server.tool("user_login", "Sign in to Satori with OAuth in the browser, as the user.\n" +
        "1. Call user_login with no arguments. It returns a sign-in URL.\n" +
        "2. The user opens the URL, signs in, and copies the full value the Satori page shows.\n" +
        "3. Call user_login again with code set to that value.\n" +
        `A sign-in attempt is valid for ${TTL_MINUTES} minutes and can be completed once; ` +
        "if it fails, start again with no arguments.\n" +
        "This tool never takes tokens, Personal Access Tokens or service-account keys. Those are " +
        "configured in the server's environment (SATORI_USER_TOKEN, or SATORI_SERVICE_ACCOUNT_ID and " +
        "SATORI_SERVICE_ACCOUNT_KEY); do not ask the user to paste them into the conversation.", {
        code: z
            .string()
            .min(1)
            .max(MAX_OAUTH_PASTE_LENGTH)
            .optional()
            .describe("The full value the Satori page shows after signing in (it includes the sign-in state). " +
            "Leave it out to start a new sign-in."),
    }, async (args) => {
        // Step 1: no code → start a sign-in and return the browser URL.
        if (args.code === undefined) {
            let url;
            try {
                url = client.startOAuthFlow();
            }
            catch (err) {
                return {
                    content: [{ type: "text", text: err.message }],
                    isError: true,
                };
            }
            return {
                content: [
                    {
                        type: "text",
                        text: "Sign-in started. Ask the user to:\n" +
                            `1. Open this URL in a browser: ${url}\n` +
                            "2. Sign in to Satori.\n" +
                            "3. Copy the full value the Satori page shows and paste it here.\n" +
                            "Then call user_login with code set to that value. " +
                            `This sign-in attempt expires in ${TTL_MINUTES} minutes and can be completed once.`,
                    },
                ],
            };
        }
        // Step 2: code → check it against the sign-in attempt and exchange it.
        try {
            await client.completeOAuthFlow(args.code);
        }
        catch (err) {
            return {
                content: [{ type: "text", text: `Sign-in failed. ${err.message}` }],
                isError: true,
            };
        }
        const status = client.getAuthStatus();
        return {
            content: [
                {
                    type: "text",
                    text: [
                        "Signed in with OAuth.",
                        `Mode:          ${status.mode}`,
                        `Token expires: ${status.tokenExpiresAt ?? "unknown"}`,
                        `User:          ${await describeIdentity(client)}`,
                    ].join("\n"),
                },
            ],
        };
    });
    server.tool("user_auth_status", "Check the current authentication status: mode (unauthenticated, user-token or service-account), " +
        "whether a token is active, and when it expires. " +
        "Call this after user_login to confirm your session is working.", {}, async () => {
        const status = client.getAuthStatus();
        const lines = [
            `Auth mode:    ${status.mode}`,
            `Token active: ${status.hasToken ? "yes" : status.expired ? "no, it has expired" : "no"}`,
            `Expires:      ${status.tokenExpiresAt ?? "n/a"}`,
        ];
        if (status.mode === "unauthenticated") {
            lines.push("", `Not authenticated. ${SIGN_IN_HINT}`);
        }
        else if (status.mode === "user-token" && status.expired) {
            lines.push("", "The sign-in has expired. Call user_login to sign in again.");
        }
        return {
            content: [{ type: "text", text: lines.join("\n") }],
        };
    });
}
