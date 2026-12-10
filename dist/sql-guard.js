/**
 * Read-only SQL check for user_execute_query.
 *
 * checkReadOnlySql(sql, dialect) accepts one read statement and rejects
 * everything else. It never rewrites SQL. It is one layer of several: on
 * PostgreSQL, Redshift and MySQL the statement also runs inside a read-only
 * transaction, and those databases refuse a second statement on their own
 * (see query-executors.ts). SQL Server has no read-only transaction and runs
 * batches without separators, so there this check is the main control.
 *
 * How it decides:
 * 1. Empty SQL and SQL over 64 KiB are rejected.
 * 2. A small lexer per dialect strips comments, strings and quoted
 *    identifiers. Anything it can't read the same way the database would is
 *    rejected rather than guessed at: non-ASCII or control characters outside
 *    quotes, MySQL executable comments and optimizer hints, nested or
 *    unterminated comments, a backslash right before a closing quote (its
 *    meaning depends on server settings), '$' in PostgreSQL, a number with a
 *    letter right after it (1e1DELETE is the number 1e1 and then DELETE), and
 *    so on.
 * 3. Exactly one statement: a leading or trailing ';' is fine.
 * 4. The first keyword, after any opening parentheses, must start a read
 *    statement for the dialect (SELECT, WITH, ...).
 * 5. Keywords that write, lock, change the session or control transactions
 *    are rejected anywhere in the statement, unquoted. That catches writes
 *    hidden inside an allowed statement (a data-modifying CTE, SELECT INTO)
 *    and T-SQL batches that need no ';' between statements.
 * 6. Functions with side effects outside the query are rejected when called,
 *    quoted or not, with or without a schema prefix. On PostgreSQL and
 *    Redshift a name after '.' counts as a call too: (x).f is f(x), and t.f
 *    is f(t) when t has no column f, where t is the value itself if t is a
 *    function in FROM (t.pg_sleep FROM generate_series(30, 30) t). TREAT(x AS
 *    f) is rejected there as well: PostgreSQL runs it as the call
 *    pg_catalog.f(x), whatever f is. A CTE or alias named treat with a column
 *    list, WITH treat(a) AS (...), is accepted. On MySQL a quoted function
 *    name with a non-ASCII or control character, or a trailing space, is
 *    rejected too: MySQL matches it to the plain name.
 *
 * What it can't see: side effects inside user-defined functions, views,
 * operators or casts reached from a plain SELECT, and extension functions
 * under names it doesn't know. The read-only transaction covers table writes
 * from those on PostgreSQL and MySQL, but not network calls or file writes.
 *
 * Cost: unquoted names that match a denied keyword (lock, copy, load, share,
 * analyze; on SQL Server also open, close, set, use, print, output, if, add,
 * save) are
 * rejected, and so are unquoted names that start with a digit (2023_sales).
 * Quoting the name gets past that, and the error message says so. Quoting
 * doesn't help these, which are rejected:
 * - on PostgreSQL and Redshift, a column or field named like a denied
 *   function with a name before the dot: o.pg_txn_id, (c).pg_x, t.http.
 *   Selecting a column without the name before the dot, or renaming it in a
 *   sub-select (SELECT x FROM (SELECT pg_txn_id AS x FROM payments) p), works;
 *   so does expanding a composite in a sub-select (SELECT pg_x FROM (SELECT
 *   (c).* FROM t) s). pg_catalog.pg_class, embedding and http_status-like
 *   names are accepted.
 * - on PostgreSQL and Redshift, a table named like a denied function with
 *   its schema in front, such as public.pg_stat_statements, except on
 *   PostgreSQL where the grammar expects a table: right after FROM, JOIN,
 *   TABLE, a comma in the FROM list or the '(' of a parenthesized join after
 *   FROM (ONLY may come in between). There it can only name a table. Inside
 *   JOIN (...) it is refused, because join can also name a function; a
 *   sub-select (SELECT * FROM s.t) works anywhere. On PostgreSQL such a table
 *   is also accepted in the middle of a column reference (public.pg_x.amount),
 *   where only the last part can be a call. Redshift also reads a.b in FROM
 *   as navigation into a SUPER value (FROM c.orders o), and a.b.c in an
 *   expression can be SUPER navigation too, so there the table has to be
 *   written without its schema. On PostgreSQL a label named rows right
 *   before FROM (, a bare distinct label before FROM, or a name distinct
 *   right before JOIN has to be quoted for the table after it to count as
 *   one, and UNION, INTERSECT or EXCEPT DISTINCT TABLE s.t is refused (leave
 *   out DISTINCT, the default). Names refused anywhere (lo_*, dblink*, the
 *   cloud extension schemas) stay refused in table and column positions.
 * - on PostgreSQL and Redshift, TREAT(x AS type), even for a real type. CAST
 *   does the same for real types.
 * - on MySQL and in the generic profile, a column named nextval with its
 *   table in front (t.nextval), which is a sequence call in MariaDB's Oracle
 *   mode and in Snowflake.
 * - on MySQL, a quoted function name with non-ASCII characters. CTE names and
 *   alias column lists such as WITH `año`(n) AS (...) are accepted.
 */
/** Longest SQL accepted, in UTF-8 bytes. */
export const MAX_SQL_BYTES = 64 * 1024;
/** Statements that may start the SQL, per dialect. */
export const READ_STATEMENTS = {
    postgres: ["SELECT", "WITH", "VALUES", "TABLE", "SHOW", "EXPLAIN"],
    redshift: ["SELECT", "WITH", "VALUES", "SHOW", "EXPLAIN"],
    mysql: ["SELECT", "WITH", "VALUES", "TABLE", "SHOW", "EXPLAIN", "DESCRIBE", "DESC"],
    mssql: ["SELECT", "WITH"],
    generic: ["SELECT", "WITH", "VALUES", "TABLE", "SHOW", "EXPLAIN", "DESCRIBE", "DESC"],
};
// Unquoted words rejected wherever they appear: statement verbs that can hide
// inside an allowed statement, transaction control, and session changes.
const DENY_ANYWHERE_COMMON = Object.freeze([
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "INTO",
    "CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME",
    "GRANT", "REVOKE", "COMMIT", "ROLLBACK", "SAVEPOINT", "BEGIN",
    "CALL", "EXEC", "EXECUTE", "PREPARE", "DEALLOCATE", "DECLARE",
    "LOCK", "UNLOCK", "ANALYZE", "ANALYSE", "VACUUM", "CLUSTER", "REINDEX",
    "CHECKPOINT", "COPY", "UNLOAD", "LOAD", "NOTIFY", "LISTEN", "UNLISTEN",
    "DISCARD", "RESET", "REFRESH", "IMPORT", "HANDLER", "KILL", "SHUTDOWN",
    "INSTALL", "UNINSTALL", "FLUSH", "PURGE", "XA", "OUTFILE", "DUMPFILE", "CANCEL",
]);
// T-SQL batches need no separator between statements, so every word that can
// start a statement is rejected anywhere, not just at the start. ADD (ADD
// SENSITIVITY CLASSIFICATION, ADD SIGNATURE) and SAVE (SAVE TRANSACTION) start
// statements too; both are reserved words, so no valid name collides. Table
// hints that take or hold locks are rejected as well: the query runs inside a
// transaction, so a shared table lock would block writers until it ends.
// NOLOCK and READUNCOMMITTED, which take no locks, are still accepted.
const DENY_ANYWHERE_MSSQL = Object.freeze([
    "SET", "IF", "WHILE", "GOTO", "RETURN", "WAITFOR", "RECEIVE", "SEND",
    "OPENQUERY", "OPENROWSET", "OPENDATASOURCE", "BULK", "BACKUP", "RESTORE",
    "DBCC", "RECONFIGURE", "SETUSER", "REVERT", "USE", "DENY", "OUTPUT",
    "UPDATETEXT", "WRITETEXT", "READTEXT", "ENABLE", "DISABLE", "THROW",
    "RAISERROR", "PRINT", "CONVERSATION", "DIALOG", "OPEN", "CLOSE",
    "UPDLOCK", "XLOCK", "TABLOCKX", "GO", "ADD", "SAVE",
    "TABLOCK", "HOLDLOCK", "PAGLOCK", "ROWLOCK", "SERIALIZABLE", "REPEATABLEREAD", "READCOMMITTEDLOCK",
]);
// Snowflake sequences advance through the NEXTVAL pseudo-column.
const DENY_ANYWHERE_GENERIC = Object.freeze(["NEXTVAL"]);
// The SQL Server list is not applied to "generic": Snowflake and Databricks run
// one statement per call and have no batches without separators, and words
// such as IF, OPEN and CLOSE are ordinary function and column names there.
// Snowflake's '->>', which chains statements, is rejected by the lexer instead.
const DENY_ANYWHERE = {
    postgres: new Set(DENY_ANYWHERE_COMMON),
    redshift: new Set(DENY_ANYWHERE_COMMON),
    mysql: new Set(DENY_ANYWHERE_COMMON),
    mssql: new Set([...DENY_ANYWHERE_COMMON, ...DENY_ANYWHERE_MSSQL]),
    generic: new Set([...DENY_ANYWHERE_COMMON, ...DENY_ANYWHERE_GENERIC]),
};
// pg_* functions that only read. Every other pg_* function is rejected:
// pg_terminate_backend, pg_cancel_backend, pg_sleep, pg_advisory_lock,
// pg_notify, pg_read_file, pg_reload_conf and the rest.
const PG_READ_FUNCTIONS = [
    "TYPEOF", "SIZE_PRETTY", "TABLE_SIZE", "RELATION_SIZE", "TOTAL_RELATION_SIZE",
    "INDEXES_SIZE", "DATABASE_SIZE", "COLUMN_SIZE", "GET_VIEWDEF", "GET_FUNCTIONDEF",
    "GET_CONSTRAINTDEF", "GET_INDEXDEF", "GET_EXPR", "GET_USERBYID", "BACKEND_PID",
    "TABLE_IS_VISIBLE", "ENCODING_TO_CHAR",
];
const REDSHIFT_PG_READ_FUNCTIONS = [
    "TYPEOF", "SIZE_PRETTY", "GET_VIEWDEF", "GET_COLS", "GET_LATE_BINDING_VIEW_COLS",
    "BACKEND_PID", "LAST_QUERY_ID", "LAST_COPY_ID", "TABLE_IS_VISIBLE",
];
const pgExcept = (allowed) => `PG_(?!(?:${allowed.join("|")})$).*`;
// Function names rejected when called (the next token is '(', or on PostgreSQL
// and Redshift any '.' before the name, as in (x).f or t.f). Alternatives of
// one anchored, case-insensitive pattern, matched against upper-case names.
const DENY_CALL = Object.freeze({
    postgres: Object.freeze([
        pgExcept(PG_READ_FUNCTIONS),
        "LO_.*", "DBLINK.*", "SET_CONFIG", "NEXTVAL", "SETVAL", "TXID_CURRENT",
        // These run SQL passed to them as text, where the checks here can't see it:
        // xml2's xpath_table builds a query from its arguments, and Citus runs the
        // text on other nodes, outside this read-only transaction
        "QUERY_TO_XML.*", "CURSOR_TO_XML.*", "TS_STAT", "TS_REWRITE", "CROSSTAB.*", "CONNECTBY",
        "XPATH_TABLE", "RUN_COMMAND_ON_.*", "MASTER_RUN_ON_WORKER",
        "AWS_S3", "AWS_LAMBDA", "AWS_COMMONS",
        // The aws_s3, aws_lambda, aws_ml and azure_storage functions, called without
        // their schema when it is on search_path: S3 export runs SQL given as text
        // and writes its result to S3, blob_put writes rows to Azure Blob Storage,
        // both outside the read-only transaction
        "QUERY_EXPORT_TO_S3", "TABLE_IMPORT_FROM_S3", "INVOKE", "INVOKE_ENDPOINT",
        "INVOKE_MODEL", "INVOKE_MODEL_GET_EMBEDDINGS", "BLOB_PUT", "BLOB_GET", "BLOB_LIST",
        // Model calls that send data out: azure_openai without its schema, and
        // AlloyDB's google_ml_integration, which installs these in public
        "CREATE_EMBEDDINGS", "ML_PREDICT_ROW", "EMBEDDING",
        // Network calls (the http extension) and index maintenance
        "HTTP", "HTTP_.*",
        "BRIN_SUMMARIZE_NEW_VALUES", "BRIN_SUMMARIZE_RANGE", "BRIN_DESUMMARIZE_RANGE", "GIN_CLEAN_PENDING_LIST",
        // pg_surgery changes heap pages directly; a rollback doesn't undo it
        "HEAP_FORCE_.*",
    ]),
    redshift: Object.freeze([
        pgExcept(REDSHIFT_PG_READ_FUNCTIONS), "SET_CONFIG",
        // CHANGE_QUERY_PRIORITY, CHANGE_SESSION_PRIORITY, CHANGE_USER_PRIORITY (WLM)
        "CHANGE_.*_PRIORITY",
    ]),
    mysql: Object.freeze([
        "SLEEP", "BENCHMARK", "GET_LOCK", "RELEASE_LOCK", "RELEASE_ALL_LOCKS", "LOAD_FILE",
        "SYS_EXEC", "SYS_EVAL", "MASTER_POS_WAIT", "SOURCE_POS_WAIT", "WAIT_FOR_EXECUTED_GTID_SET",
        "WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS", "MASTER_GTID_WAIT", "WSREP_SYNC_WAIT_UPTO_GTID",
        // MariaDB sequences: NEXTVAL advances one and SETVAL moves it (LASTVAL only
        // reads). NEXT VALUE FOR is checked separately.
        "NEXTVAL", "SETVAL",
        // Administrative functions callable from SELECT: replication topology,
        // the audit log, the keyring, version tokens, the locking service, the
        // firewall, query rewrite rules and masking dictionaries
        "GROUP_REPLICATION_.*", "ASYNCHRONOUS_CONNECTION_FAILOVER_.*", "AUDIT_LOG_.*", "KEYRING_.*",
        "VERSION_TOKENS_.*", "SERVICE_GET_READ_LOCKS", "SERVICE_GET_WRITE_LOCKS", "SERVICE_RELEASE_LOCKS",
        "SET_FIREWALL_.*", "FIREWALL_GROUP_.*", "MYSQL_FIREWALL_.*", "LOAD_REWRITE_RULES",
        "MASKING_DICTIONARY_.*", "MASKING_DICTIONARIES_FLUSH", "GEN_DICTIONARY_LOAD", "GEN_DICTIONARY_DROP",
        // Writes a message to the audit log
        "AUDIT_API_MESSAGE_EMIT_UDF",
        // MariaDB Spider: SPIDER_DIRECT_SQL runs SQL on remote servers
        "SPIDER_.*",
    ]),
    mssql: Object.freeze(["SP_.*", "XP_.*", "OPENQUERY", "OPENROWSET", "OPENDATASOURCE"]),
});
// Snowflake SYSTEM$ functions (cancel queries, abort sessions, send email),
// Databricks reflect/try_reflect/java_method (call Java methods) and
// http_request.
const DENY_CALL_GENERIC = Object.freeze(["SYSTEM\\$.*", "REFLECT", "TRY_REFLECT", "JAVA_METHOD", "HTTP_REQUEST"]);
// Names rejected anywhere, called or not: schemas and functions that reach
// outside the database. On PostgreSQL: dblink, large objects, and the AWS,
// Azure and Google extensions that move data to or from cloud services.
const DENY_NAME = Object.freeze({
    postgres: Object.freeze([
        "DBLINK.*", "LO_.*", "AWS_S3", "AWS_LAMBDA", "AWS_COMMONS", "AWS_ML", "AWS_SAGEMAKER", "AWS_COMPREHEND",
        "AWS_BEDROCK", "AZURE_STORAGE", "AZURE_AI", "AZURE_OPENAI", "AZURE_COGNITIVE", "AZURE_ML", "GOOGLE_ML",
    ]),
    redshift: Object.freeze([]),
    mysql: Object.freeze([]),
    mssql: Object.freeze(["SP_.*", "XP_.*"]),
    generic: Object.freeze([]),
});
/**
 * Every deny list, read-only, for tests: anywhere (unquoted words), call
 * (function names when called) and name (names rejected anywhere). Patterns
 * are regular-expression alternatives matched against upper-case names.
 */
export const DENY_LISTS = Object.freeze({
    anywhere: Object.freeze({ common: DENY_ANYWHERE_COMMON, mssql: DENY_ANYWHERE_MSSQL, generic: DENY_ANYWHERE_GENERIC }),
    call: Object.freeze({ ...DENY_CALL, generic: DENY_CALL_GENERIC }),
    name: DENY_NAME,
});
const anchored = (alternatives) => alternatives.length > 0 ? new RegExp(`^(?:${alternatives.join("|")})$`) : null;
const DENY_CALL_RE = {
    postgres: anchored(DENY_CALL.postgres),
    redshift: anchored(DENY_CALL.redshift),
    mysql: anchored(DENY_CALL.mysql),
    mssql: anchored(DENY_CALL.mssql),
    // Everything any dialect rejects, called or named, in call position
    generic: anchored([
        ...DENY_CALL.postgres,
        ...DENY_CALL.redshift,
        ...DENY_CALL.mysql,
        ...DENY_CALL.mssql,
        ...DENY_NAME.postgres,
        ...DENY_NAME.mssql,
        ...DENY_CALL_GENERIC,
    ]),
};
const DENY_NAME_RE = {
    postgres: anchored(DENY_NAME.postgres),
    redshift: anchored(DENY_NAME.redshift),
    mysql: anchored(DENY_NAME.mysql),
    mssql: anchored(DENY_NAME.mssql),
    generic: anchored(DENY_NAME.generic),
};
// PostgreSQL reads a name after '.' as a one-argument call when it isn't a
// field or column: (x).f is f(x), and t.f is f(t) when t has no column f. For
// a function in FROM that returns one value (unnest, generate_series), t is
// that value, so t.pg_sleep FROM generate_series(30, 30) t is pg_sleep(30).
// These denied names are common column names and their functions need two or
// more arguments, so x.f can't call them: pgvector's embedding column
// (AlloyDB's embedding(model, text)) and log columns such as http_status. The
// HTTP verbs of the http and pg_net extensions stay refused, because some of
// them, such as http_get, take a URL alone.
const PG_FIELD_NAMES = /^(?:EMBEDDING|HTTP_(?!(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$).+)$/;
const isLetter = (c) => (c >= "A" && c <= "Z") || (c >= "a" && c <= "z");
const isDigit = (c) => c >= "0" && c <= "9";
const isHexDigit = (c) => isDigit(c) || (c >= "A" && c <= "F") || (c >= "a" && c <= "f");
const isOctDigit = (c) => c >= "0" && c <= "7";
const isBinDigit = (c) => c === "0" || c === "1";
/** The whitespace every dialect agrees on. */
const isSpace = (c) => c === " " || c === "\t" || c === "\n" || c === "\r";
/**
 * Where a line comment starting at `start` ends. Databases disagree on that:
 * PostgreSQL also ends one at a lone carriage return, MySQL doesn't, and Spark
 * (Databricks) carries one on to the next line after a trailing backslash.
 * Text that one of them reads as code and another as comment can hide a quote
 * that changes everything after it, so those cases are rejected.
 */
function lineCommentEnd(sql, start) {
    const n = sql.length;
    let j = start;
    while (j < n && sql[j] !== "\n") {
        const code = sql.charCodeAt(j);
        if (sql[j] === "\r" && sql[j + 1] !== "\n") {
            return { error: "it has a comment that ends with a lone carriage return (databases disagree on where it ends)" };
        }
        if (sql[j] === "\\" && (sql[j + 1] === "\n" || sql[j + 1] === "\r")) {
            return { error: "it has a comment that ends with a backslash (some databases continue it on the next line)" };
        }
        // Control characters other than tab, and Unicode line separators
        if ((code < 0x20 && sql[j] !== "\t" && sql[j] !== "\r") || code === 0x7f || code === 0x85 || code === 0x2028 || code === 0x2029) {
            return { error: "it has a control character or line separator inside a comment" };
        }
        j++;
    }
    return { next: j };
}
/**
 * Where a numeric literal starting at `start` ends: digits (with '_'
 * separators), a fraction and an exponent, or a 0x / 0o / 0b prefix and
 * digits of that base. Databases read a number this way and then start a new
 * token, so 1e1DELETE is the number 1e1 and then the keyword DELETE.
 */
function numberEnd(sql, start) {
    let j = start;
    const digits = (ok) => {
        while (j < sql.length && (ok(sql[j]) || sql[j] === "_"))
            j++;
    };
    const prefix = sql[j] === "0" ? (sql[j + 1] ?? "").toLowerCase() : "";
    const base = prefix === "x" ? isHexDigit : prefix === "o" ? isOctDigit : prefix === "b" ? isBinDigit : null;
    if (base && j + 2 < sql.length && base(sql[j + 2])) {
        j += 2;
        digits(base);
        return j;
    }
    digits(isDigit);
    if (sql[j] === ".") {
        j++;
        digits(isDigit);
    }
    if (sql[j] === "e" || sql[j] === "E") {
        const k = sql[j + 1] === "+" || sql[j + 1] === "-" ? j + 2 : j + 1;
        if (k < sql.length && isDigit(sql[k])) {
            j = k;
            digits(isDigit);
        }
    }
    return j;
}
/** Spark (Databricks) type suffixes on numbers: 10L, 1.5D, 2BD, 3Y, 4S, 5F. */
function sparkSuffixEnd(sql, end) {
    if (sql.slice(end, end + 2).toUpperCase() === "BD")
        return end + 2;
    const c = sql[end];
    return c !== undefined && /^[LSYDF]$/i.test(c) ? end + 1 : end;
}
const NUMBER_THEN_NAME = "it has a number with a letter or name character right after it (put a space after the number, or quote the name)";
function lex(sql, dialect) {
    const tokens = [];
    const isMy = dialect === "mysql";
    const isMs = dialect === "mssql";
    const isPg = dialect === "postgres" || dialect === "redshift";
    const isGeneric = dialect === "generic";
    const identStart = (c) => isLetter(c) || c === "_" || (isMs && (c === "@" || c === "#"));
    const identPart = (c) => isLetter(c) || isDigit(c) || c === "_" ||
        (isMs && (c === "@" || c === "#" || c === "$")) ||
        ((isMy || isGeneric) && c === "$");
    // What may not follow a number directly ('#' starts a MySQL comment and is
    // an operator in PostgreSQL, so only SQL Server names count it)
    const nameAfterNumber = (c) => c !== undefined && (isLetter(c) || isDigit(c) || c === "_" || c === "$" || c === "@" || (isMs && c === "#"));
    const n = sql.length;
    let i = 0;
    while (i < n) {
        const c = sql[i];
        const c2 = sql[i + 1];
        const code = sql.charCodeAt(i);
        // Unicode spaces and lookalike letters could split or hide keywords
        if (code > 0x7e || (code < 0x20 && !isSpace(c))) {
            return { error: "it has a non-ASCII or control character outside quotes" };
        }
        if (isSpace(c)) {
            i++;
            continue;
        }
        // Line comments run to the next line feed
        const lineComment = (c === "-" && c2 === "-") || (isMy && c === "#");
        if (lineComment) {
            // MySQL reads '--' as a comment only when an ASCII space or control
            // character follows; '--1' is minus minus one, which could hide INTO OUTFILE
            if (isMy && c === "-" && i + 2 < n) {
                const after = sql.charCodeAt(i + 2);
                if (!(after <= 0x20))
                    return { error: "it has '--' without a space after it (in MySQL that is not a comment)" };
            }
            const end = lineCommentEnd(sql, i);
            if (end.error !== undefined)
                return end;
            i = end.next;
            continue;
        }
        // Block comments
        if (c === "/" && c2 === "*") {
            const c3 = sql[i + 2];
            if (c3 === "!" || c3 === "+" || (c3 === "M" && sql[i + 3] === "!")) {
                return { error: "it has an executable comment or optimizer hint (/*!, /*M! or /*+)" };
            }
            let j = i + 2;
            for (;;) {
                if (j >= n)
                    return { error: "it has an unterminated comment" };
                // PostgreSQL and SQL Server nest comments, MySQL doesn't
                if (sql[j] === "/" && sql[j + 1] === "*")
                    return { error: "it has a nested comment" };
                if (sql[j] === "*" && sql[j + 1] === "/")
                    break;
                j++;
            }
            i = j + 2;
            continue;
        }
        // '//' starts a comment in Snowflake
        if (isGeneric && c === "/" && c2 === "/") {
            return { error: "it has '//' outside quotes (a comment in Snowflake)" };
        }
        // '->>' chains statements in Snowflake, like a ';'
        if (isGeneric && c === "-" && c2 === ">" && sql[i + 2] === ">") {
            return { error: "it has '->>' (in Snowflake it chains another statement onto this one)" };
        }
        // Strings and quoted identifiers. Spark (Databricks) also has raw strings,
        // r'...' and R"...", which must stay one string token: as a word and then
        // a string they would hide a script transform's USING r'command'.
        const rawString = isGeneric && (c === "r" || c === "R") && (c2 === "'" || c2 === '"');
        const q = rawString ? c2 : c;
        const closer = q === "'" ? "'" :
            q === '"' ? '"' :
                (isMy || isGeneric) && q === "`" ? "`" :
                    isMs && q === "[" ? "]" :
                        null;
        if (closer) {
            let j = rawString ? i + 2 : i + 1;
            let text = "";
            for (;;) {
                if (j >= n)
                    return { error: "it has an unterminated string or quoted identifier" };
                const d = sql[j];
                if (d === "\\" && closer !== "]" && closer !== "`") {
                    // Whether a backslash escapes the quote depends on server settings
                    // (standard_conforming_strings, E'' strings, NO_BACKSLASH_ESCAPES)
                    if (sql[j + 1] === closer) {
                        return { error: "it has a backslash right before a closing quote (its meaning depends on server settings)" };
                    }
                    if (isMy) {
                        // MySQL reads a backslash and the next character as a pair
                        text += d + (sql[j + 1] ?? "");
                        j += 2;
                        continue;
                    }
                }
                if (d === closer) {
                    if (sql[j + 1] === closer) {
                        text += d;
                        j += 2;
                        continue;
                    }
                    break;
                }
                text += d;
                j++;
            }
            // Never keywords. A MySQL "..." is a string unless ANSI_QUOTES is on, when
            // it names things, so it is checked as a name like the other quoted forms.
            // Spark raw strings keep a backslash before the closing quote as text, but
            // that is still rejected above: other databases read it as an escape.
            tokens.push({ t: q === "'" || rawString ? "str" : "qid", v: text.toUpperCase(), raw: text });
            i = j + 1;
            continue;
        }
        if (c === "$") {
            // PostgreSQL: dollar quoting and identifiers such as a$b$ tokenise differently
            if (isPg)
                return { error: "it has '$' outside quotes (dollar quoting is not accepted)" };
            if (isGeneric) {
                // $1 column references and $name variables are fine; $$ strings and
                // ${...} substitution are not
                if (c2 !== undefined && isDigit(c2)) {
                    let j = i + 1;
                    while (j < n && isDigit(sql[j]))
                        j++;
                    if (nameAfterNumber(sql[j]))
                        return { error: NUMBER_THEN_NAME };
                    tokens.push({ t: "word", v: sql.slice(i, j) });
                    i = j;
                    continue;
                }
                if (c2 !== undefined && (isLetter(c2) || c2 === "_")) {
                    let j = i + 1;
                    while (j < n && identPart(sql[j]))
                        j++;
                    tokens.push({ t: "word", v: sql.slice(i, j).toUpperCase() });
                    i = j;
                    continue;
                }
                return { error: "it has '$$' or '${' outside quotes (dollar quoting and substitution are not accepted)" };
            }
        }
        if (identStart(c)) {
            let j = i + 1;
            while (j < n && identPart(sql[j]))
                j++;
            const word = sql.slice(i, j).toUpperCase();
            // U&"..." and U&'...' carry Unicode escapes that can spell any name
            if (isPg && word === "U" && sql[j] === "&" && (sql[j + 1] === '"' || sql[j + 1] === "'")) {
                return { error: "it has a Unicode escape (U&) outside quotes" };
            }
            tokens.push({ t: "word", v: word });
            i = j;
            continue;
        }
        // Numbers are read whole, so a keyword can't hide right behind one
        if (isDigit(c) || (c === "." && c2 !== undefined && isDigit(c2))) {
            let j = numberEnd(sql, i);
            const prefixed = c === "0" && j > i + 1 && /^[xob]$/i.test(c2 ?? "");
            if (isGeneric && !prefixed)
                j = sparkSuffixEnd(sql, j);
            if (nameAfterNumber(sql[j]))
                return { error: NUMBER_THEN_NAME };
            tokens.push({ t: "num", v: sql.slice(i, j).toUpperCase() });
            i = j;
            continue;
        }
        if (c === ";") {
            tokens.push({ t: "semi", v: ";" });
            i++;
            continue;
        }
        tokens.push({ t: "punct", v: c });
        i++;
    }
    return { tokens };
}
// ── Check ────────────────────────────────────────────────────────────
const reject = (reason) => ({ ok: false, reason });
const isPunct = (tk, v) => tk?.t === "punct" && tk.v === v;
const isName = (tk) => tk?.t === "word" || tk?.t === "qid";
const isWord = (tk, v) => tk?.t === "word" && tk.v === v;
const QUERY_START = new Set(["SELECT", "WITH", "VALUES", "TABLE"]);
function matchingParens(stmt) {
    const closeOf = new Map();
    const openOf = new Map();
    const open = [];
    for (let x = 0; x < stmt.length; x++) {
        if (isPunct(stmt[x], "("))
            open.push(x);
        else if (isPunct(stmt[x], ")") && open.length > 0) {
            const o = open.pop();
            closeOf.set(o, x);
            openOf.set(x, o);
        }
    }
    // Right to left, so a run of '(' takes the answer of the one after it
    const query = new Set();
    for (let x = stmt.length - 1; x >= 0; x--) {
        if (!isPunct(stmt[x], "("))
            continue;
        const next = stmt[x + 1];
        if (isPunct(next, "(") ? query.has(x + 1) : next?.t === "word" && QUERY_START.has(next.v))
            query.add(x);
    }
    return { closeOf, openOf, query };
}
/**
 * Whether the name at x, followed by '(', names columns rather than calling a
 * function (MySQL): an alias with a column list, AS `año`(n) or, with AS left
 * out, a derived table's (SELECT ...) `año`(n); or a CTE, whose column list is
 * always followed by AS (, as in WITH `año`(n) AS (...). In MySQL none of
 * these positions can hold a call.
 */
function namesColumns(stmt, x, parens) {
    if (isWord(stmt[x - 1], "AS"))
        return true;
    const open = parens?.openOf.get(x - 1);
    if (open !== undefined && parens?.query.has(open))
        return true;
    const close = parens?.closeOf.get(x + 1);
    return close !== undefined && isWord(stmt[close + 1], "AS") && isPunct(stmt[close + 2], "(");
}
/**
 * For each '(' (PostgreSQL), whether an unquoted AS sits directly inside it,
 * not in a nested '('. TREAT(x AS f) always has one; a CTE's or an alias's
 * column list, as in WITH treat(a, b) AS (...), never does.
 */
function pgParensWithAs(stmt) {
    const withAs = new Set();
    const open = [];
    for (let x = 0; x < stmt.length; x++) {
        if (isPunct(stmt[x], "("))
            open.push(x);
        else if (isPunct(stmt[x], ")"))
            open.pop();
        else if (isWord(stmt[x], "AS") && open.length > 0)
            withAs.add(open[open.length - 1]);
    }
    return withAs;
}
// Reserved words whose '(' holds a sub-select, a list of values, or column or
// window definitions, and never a function's arguments
const PG_QUERY_OPENERS = new Set(["LATERAL", "IN", "EXISTS", "ANY", "SOME", "ALL", "ARRAY", "AS"]);
// The clauses that can follow a FROM list, which end it; SELECT and VALUES
// can't follow one directly and end it too
const PG_AFTER_FROM = new Set([
    "WHERE", "GROUP", "HAVING", "WINDOW", "ORDER", "LIMIT", "OFFSET", "FETCH", "FOR",
    "UNION", "INTERSECT", "EXCEPT", "SELECT", "VALUES",
]);
/**
 * PostgreSQL: whether the FROM, JOIN or TABLE at x is something other than
 * the keyword a table follows. After '.' or AS it is a column name (t.from,
 * SELECT 1 AS from). IS [NOT] DISTINCT FROM compares values, but distinct
 * after AS or '.' is a column name too, so SELECT 1 AS distinct FROM s.t has
 * a FROM clause. ROWS FROM always takes '(' (ROWS FROM '(' rowsfrom_list ')'
 * in gram.y), so in count(*) AS rows FROM s.t and a AS rows JOIN s.t, rows is
 * a name. DISTINCT and ROWS before TABLE, and DISTINCT before JOIN, are still
 * left out.
 */
function pgNotTableKeyword(stmt, x) {
    const prev = stmt[x - 1];
    if (isPunct(prev, ".") || isWord(prev, "AS"))
        return true;
    const word = stmt[x].v;
    if (isWord(prev, "DISTINCT"))
        return !(word === "FROM" && (isWord(stmt[x - 2], "AS") || isPunct(stmt[x - 2], ".")));
    if (isWord(prev, "ROWS"))
        return word === "TABLE" || (word === "FROM" && isPunct(stmt[x + 1], "("));
    return false;
}
/**
 * PostgreSQL: the indexes of the names after a dot in a dotted name written
 * where the grammar expects a table, with no '(' after it, as in FROM
 * extensions.pg_stat_statements. There it names a table and is never a call.
 * A table goes right after FROM, JOIN, TABLE, a comma in a FROM list, or the
 * '(' of a parenthesized join after FROM or a comma, as in FROM (s.t JOIN
 * ...), with ONLY allowed in between.
 *
 * Only FROM at clause level starts a FROM clause: at the top of the
 * statement, or in a '(' that can't be a function's. Inside a function's '('
 * FROM can be part of the call: EXTRACT(x FROM t.f), and SUBSTRING, TRIM and
 * OVERLAY. A function's '(' always has a name or keyword right before it, so
 * these are at clause level: a '(' with SELECT or WITH right after it, which
 * always starts a query (even in JSON_ARRAY(SELECT ...)); a '(' with no name
 * or keyword before it, which holds an expression, a row, a sub-select or a
 * join; a '(' right after a FROM clause's FROM, which holds a sub-select or a
 * join; and a '(' after a word in PG_QUERY_OPENERS. Not one after JOIN: join
 * can also name a function, as in FROM join(t.f). At clause level FROM
 * outside a FROM clause appears only as t.from, IS [NOT] DISTINCT FROM, ROWS
 * FROM (...) and AS from, told apart by the tokens around it (see
 * pgNotTableKeyword). JOIN and TABLE are followed by a name only where a
 * table goes: elsewhere they are labels (SELECT 1 join), or join names a
 * function or type, and ',', '(' or nothing comes next.
 */
function pgTableNames(stmt) {
    const names = new Set();
    // One frame per open '(' or '[': whether FROM there starts a FROM clause,
    // and whether a FROM list is open. '[' holds subscripts and array items,
    // whose commas don't separate tables.
    const frames = [{ clause: true, fromList: false }];
    // The last FROM, FROM-list comma or '(' of a join: a '(' right after it
    // holds a sub-select or a join, whose first item is a table
    let joinAt = -1;
    for (let x = 0; x < stmt.length; x++) {
        const tk = stmt[x];
        if (isPunct(tk, "(") || isPunct(tk, "[")) {
            const prev = stmt[x - 1];
            const joined = isPunct(tk, "(") && joinAt === x - 1;
            const clause = joined ||
                (isPunct(tk, "(") &&
                    (isWord(stmt[x + 1], "SELECT") || isWord(stmt[x + 1], "WITH") || !isName(prev) ||
                        (prev?.t === "word" && PG_QUERY_OPENERS.has(prev.v))));
            frames.push({ clause, fromList: false });
            if (!joined)
                continue;
            joinAt = x;
        }
        else if (isPunct(tk, ")") || isPunct(tk, "]")) {
            frames.pop();
            // An extra ')': PostgreSQL rejects the SQL, so nothing more is exempted
            if (frames.length === 0)
                frames.push({ clause: false, fromList: false });
            continue;
        }
        else {
            const frame = frames[frames.length - 1];
            if (!frame.clause)
                continue;
            if (tk.t === "word" && PG_AFTER_FROM.has(tk.v)) {
                frame.fromList = false;
                continue;
            }
            if ((isWord(tk, "FROM") || isWord(tk, "JOIN") || isWord(tk, "TABLE")) && !pgNotTableKeyword(stmt, x)) {
                if (tk.v === "FROM") {
                    frame.fromList = true;
                    joinAt = x;
                }
            }
            else if (isPunct(tk, ",") && frame.fromList) {
                joinAt = x;
            }
            else {
                continue;
            }
        }
        let y = isWord(stmt[x + 1], "ONLY") ? x + 2 : x + 1;
        if (!isName(stmt[y]))
            continue;
        const after = [];
        while (isPunct(stmt[y + 1], ".") && isName(stmt[y + 2])) {
            y += 2;
            after.push(y);
        }
        if (!isPunct(stmt[y + 1], "("))
            for (const z of after)
                names.add(z);
    }
    return names;
}
/**
 * PostgreSQL: the indexes of the middle names of dotted column references,
 * such as t in s.t.col or s and t in db.s.t.col. transformColumnRef in
 * parse_expr.c reads A.B.C as schema A, table B and column C, and A.B.C.D
 * with catalog A in front; only the last part can become a call, f(t) for
 * t.f. That holds for a chain of names joined by dots whose first name has
 * no '.' before it. A name with '.' before it never starts a chain, so in
 * (x).f.g or x[1].f.g, f and g are field selections, each of which can be a
 * call, and stay checked. A chain with '(' after it names a function and is
 * left out. So is a chain right after ')' or ']', except the ')' of DISTINCT
 * ON (...), as in SELECT DISTINCT ON (a) s.t.col. Elsewhere PostgreSQL 16's
 * grammar allows no dotted name right after ')' or ']'.
 */
function pgColumnRefMiddles(stmt) {
    const middles = new Set();
    // The '(' still open, and the last ')' that closed DISTINCT ON (
    const open = [];
    let distinctOnEnd = -1;
    for (let x = 0; x < stmt.length; x++) {
        if (isPunct(stmt[x], "("))
            open.push(x);
        else if (isPunct(stmt[x], ")")) {
            const o = open.pop();
            if (o !== undefined && isWord(stmt[o - 1], "ON") && isWord(stmt[o - 2], "DISTINCT"))
                distinctOnEnd = x;
        }
        if (!isName(stmt[x]) || isPunct(stmt[x - 1], "."))
            continue;
        let end = x;
        while (isPunct(stmt[end + 1], ".") && isName(stmt[end + 2]))
            end += 2;
        // In s.t.*, t is a middle part too
        const star = isPunct(stmt[end + 1], ".") && isPunct(stmt[end + 2], "*");
        const afterValue = (isPunct(stmt[x - 1], ")") && distinctOnEnd !== x - 1) || isPunct(stmt[x - 1], "]");
        if (!afterValue && !isPunct(stmt[end + 1], "(")) {
            for (let y = x + 2; y < end || (star && y === end); y += 2)
                middles.add(y);
        }
        x = end;
    }
    return middles;
}
/**
 * What to write instead when a name after a dot is a column, a field or a
 * table, for the attribute-notation rejection. `table` is false for (x).f,
 * which can't name a table. On PostgreSQL a table is refused only where
 * pgTableNames can't tell it is one, such as inside JOIN (...), and a
 * sub-select that starts with SELECT is accepted anywhere.
 */
function attributeAdvice(dialect, table) {
    const advice = "; for a column, select it without the name before the dot or rename it in a sub-select " +
        "(SELECT x FROM (SELECT pg_txn_id AS x FROM payments) p); for a field, expand its value in a sub-select " +
        "(SELECT pg_x FROM (SELECT (c).* FROM t) s)";
    if (!table)
        return advice;
    return (advice +
        (dialect === "postgres" ? "; for a table, read it through a sub-select: (SELECT * FROM s.t)" : "; for a table, leave out the schema"));
}
/**
 * Accept one read statement; reject anything else. Pure; never throws.
 * The reason is a short clause ("it uses INTO, ...") for an error message.
 */
export function checkReadOnlySql(sql, dialect) {
    if (typeof sql !== "string" || sql.trim() === "")
        return reject("the SQL is empty");
    if (Buffer.byteLength(sql, "utf8") > MAX_SQL_BYTES)
        return reject("the SQL is longer than 64 KiB");
    // A NUL can cut the SQL short somewhere between here and the database
    if (sql.includes("\0"))
        return reject("it has a NUL character");
    const lexed = lex(sql, dialect);
    if (lexed.error !== undefined)
        return reject(lexed.error);
    // Exactly one non-empty statement; leading and trailing ';' are fine
    // (T-SQL often writes ';WITH').
    const statements = [[]];
    for (const tk of lexed.tokens) {
        if (tk.t === "semi")
            statements.push([]);
        else
            statements[statements.length - 1].push(tk);
    }
    const nonEmpty = statements.filter((s) => s.length > 0);
    if (nonEmpty.length === 0)
        return reject("it has no statement, only comments or semicolons");
    if (nonEmpty.length > 1)
        return reject("it has more than one statement");
    const stmt = nonEmpty[0];
    // The first keyword, after any opening parentheses, must start a read statement
    let k = 0;
    while (k < stmt.length && stmt[k].t === "punct" && stmt[k].v === "(")
        k++;
    const first = stmt[k];
    if (!first || first.t !== "word" || !READ_STATEMENTS[dialect].includes(first.v)) {
        const what = first ? (first.t === "word" ? first.v : `'${first.v}'`) : "nothing";
        return reject(`it starts with ${what}, which is not a read statement`);
    }
    const denyWords = DENY_ANYWHERE[dialect];
    const denyCall = DENY_CALL_RE[dialect];
    const denyName = DENY_NAME_RE[dialect];
    const isPg = dialect === "postgres" || dialect === "redshift";
    const parens = dialect === "generic" || dialect === "mysql" ? matchingParens(stmt) : null;
    // Not on Redshift, which also reads a.b in FROM as navigation into a SUPER
    // value, where it isn't known whether t.f can become a call. In an
    // expression a.b.c can be SUPER navigation there too, and how Redshift
    // resolves its middle names isn't known, so they stay checked as well.
    const tableNames = dialect === "postgres" ? pgTableNames(stmt) : null;
    const columnRefMiddles = dialect === "postgres" ? pgColumnRefMiddles(stmt) : null;
    const parensWithAs = isPg ? pgParensWithAs(stmt) : null;
    // pg_catalog.pg_class names a catalog table, not the call pg_class(t), unless
    // something in FROM is named pg_catalog. A FROM item's name is never right
    // before a '.' (AS pg_catalog, s.pg_catalog, pg_catalog(...), WITH pg_catalog
    // AS), so the exemption holds only when every pg_catalog is "pg_catalog.".
    const pgCatalogIsSchema = isPg && stmt.every((tk, x) => !(isName(tk) && tk.v === "PG_CATALOG") || isPunct(stmt[x + 1], "."));
    for (let x = 0; x < stmt.length; x++) {
        const tk = stmt[x];
        const next = stmt[x + 1];
        if (tk.t === "word") {
            if (denyWords.has(tk.v))
                return reject(`it uses ${tk.v}, which can change data, take locks or change the session`);
            // Locking reads: FOR SHARE, FOR KEY SHARE, LOCK IN SHARE MODE
            if (tk.v === "SHARE")
                return reject("it uses SHARE, which takes row locks");
            // Sequences: NEXT VALUE FOR in T-SQL, MariaDB and Snowflake. MariaDB's
            // PREVIOUS VALUE FOR, like LASTVAL, only reads and is accepted.
            if ((dialect === "mssql" || dialect === "mysql" || dialect === "generic") &&
                tk.v === "NEXT" && next?.t === "word" && next.v === "VALUE") {
                return reject("it uses NEXT VALUE FOR, which advances a sequence");
            }
            // TREAT(x AS f) is the call pg_catalog.f(x) in PostgreSQL, where f is
            // any name: the grammar turns the type name into a function name. A
            // CTE or alias named treat with a column list, and a call such as
            // s.treat(x), have no AS directly inside the '('.
            if (isPg && tk.v === "TREAT" && isPunct(next, "(") && parensWithAs?.has(x + 1)) {
                return reject("it uses TREAT(x AS f), which PostgreSQL runs as the call f(x) (use CAST(x AS type) to convert a value)");
            }
            // Spark/Hive script transforms: TRANSFORM/MAP/REDUCE ... USING 'command'
            if (dialect === "generic" && tk.v === "USING" && (next?.t === "str" || next?.t === "qid")) {
                return reject("it uses USING with a quoted command (a script transform)");
            }
            // Databricks and Snowflake IDENTIFIER('name') can name the function to
            // call, as in IDENTIFIER('reflect')(...), where the check can't see it.
            // As a table or column name it is fine.
            if (parens && tk.v === "IDENTIFIER" && isPunct(next, "(")) {
                const close = parens.closeOf.get(x + 1);
                if (close !== undefined && isPunct(stmt[close + 1], "(")) {
                    return reject("it calls a function named by IDENTIFIER(...), so the check can't see which function it is");
                }
            }
        }
        if (!isName(tk))
            continue;
        const afterDot = x >= 2 && isPunct(stmt[x - 1], ".");
        // seq.NEXTVAL advances a sequence in Snowflake, and in MariaDB in Oracle
        // mode, quoted or not
        if ((dialect === "mysql" || dialect === "generic") && afterDot && tk.v === "NEXTVAL") {
            return reject("it uses NEXTVAL, which advances a sequence");
        }
        const isCall = isPunct(next, "(");
        // MySQL looks up loadable functions, and MariaDB its built-ins, with a
        // collation that ignores accents and trailing spaces, so `sys_éxec` or
        // `sys_exec ` reaches sys_exec. PostgreSQL, Redshift, Snowflake and
        // Databricks don't ignore accents or trailing spaces in names. On SQL
        // Server sp_* and xp_* are procedures, which a query can't call as
        // functions, and OPENQUERY and the like are keywords, which quoting turns
        // into plain names. A CTE name or an alias with a column list isn't a call.
        if (dialect === "mysql" && isCall && tk.t === "qid" && tk.raw !== undefined && !namesColumns(stmt, x, parens)) {
            if (/[^\x20-\x7e]/.test(tk.raw)) {
                return reject("it calls a quoted name with a non-ASCII or control character (MySQL and MariaDB match function " +
                    "names ignoring accents, so it could be a refused function)");
            }
            if (tk.raw.endsWith(" ")) {
                return reject("it calls a quoted name that ends with a space (MySQL matches function names ignoring trailing spaces, " +
                    "so it could be a refused function)");
            }
        }
        if (isCall && denyCall?.test(tk.v)) {
            return reject(`it calls ${tk.v}, which can have effects outside the query`);
        }
        // PostgreSQL attribute notation: x.f with no '(' can be the call f(x),
        // except in a table name where a FROM clause expects one, and in the
        // middle of a column reference such as s.t.col
        if (isPg && afterDot && !isCall && denyCall?.test(tk.v) && !PG_FIELD_NAMES.test(tk.v) &&
            !tableNames?.has(x) && !columnRefMiddles?.has(x)) {
            const before = stmt[x - 2];
            if (!isName(before)) {
                return reject(`it calls ${tk.v} with attribute notation ((x).f is the call f(x) in PostgreSQL), ` +
                    `which can have effects outside the query${attributeAdvice(dialect, false)}`);
            }
            // In x.pg_catalog.f, pg_catalog is a table and f can be a call on its row,
            // but only when FROM names that table, which turns pgCatalogIsSchema off
            if (!(pgCatalogIsSchema && before.v === "PG_CATALOG")) {
                return reject(`it calls ${tk.v} with attribute notation (t.f is the call f(t) in PostgreSQL when t has no column f), ` +
                    `which can have effects outside the query${attributeAdvice(dialect, true)}`);
            }
        }
        if (denyName?.test(tk.v)) {
            return reject(`it uses ${tk.v}, which can reach outside the database`);
        }
    }
    return { ok: true };
}
const QUOTING = {
    postgres: 'double quotes, as in "lock"',
    redshift: 'double quotes, as in "lock"',
    mysql: "backticks, as in `lock`",
    mssql: 'square brackets or double quotes, as in [lock]',
    generic: 'double quotes in Snowflake, in upper case unless the name was created quoted ("LOCK"), or backticks in Databricks (`lock`)',
};
/**
 * The explanation for a rejection, for the model: the reason, what is
 * accepted, and how to quote names that collide with keywords.
 */
export function explainRejection(reason, dialect) {
    return (`${reason}. Only one read statement is accepted per call, starting with ` +
        `${READ_STATEMENTS[dialect].join(", ")}. Rewrite the SQL and try again. If a table or column ` +
        "name is also an SQL keyword (lock, copy, load, share, analyze and the like), quote it with " +
        `${QUOTING[dialect]}.`);
}
