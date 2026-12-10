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
/** The SQL flavour to read the statement as. "generic" is for SQL handed to
 * another product's own tools (Snowflake, Databricks): it applies the common
 * keyword list and every dialect's side-effect functions, without lexer
 * assumptions specific to one database. */
export type SqlDialect = "postgres" | "redshift" | "mysql" | "mssql" | "generic";
export type SqlCheck = {
    ok: true;
} | {
    ok: false;
    reason: string;
};
/** Longest SQL accepted, in UTF-8 bytes. */
export declare const MAX_SQL_BYTES: number;
/** Statements that may start the SQL, per dialect. */
export declare const READ_STATEMENTS: Record<SqlDialect, readonly string[]>;
/**
 * Every deny list, read-only, for tests: anywhere (unquoted words), call
 * (function names when called) and name (names rejected anywhere). Patterns
 * are regular-expression alternatives matched against upper-case names.
 */
export declare const DENY_LISTS: Readonly<{
    anywhere: Readonly<{
        common: readonly string[];
        mssql: readonly string[];
        generic: readonly string[];
    }>;
    call: Readonly<{
        generic: readonly string[];
        postgres: readonly string[];
        redshift: readonly string[];
        mysql: readonly string[];
        mssql: readonly string[];
    }>;
    name: Readonly<Record<SqlDialect, readonly string[]>>;
}>;
/**
 * Accept one read statement; reject anything else. Pure; never throws.
 * The reason is a short clause ("it uses INTO, ...") for an error message.
 */
export declare function checkReadOnlySql(sql: string, dialect: SqlDialect): SqlCheck;
/**
 * The explanation for a rejection, for the model: the reason, what is
 * accepted, and how to quote names that collide with keywords.
 */
export declare function explainRejection(reason: string, dialect: SqlDialect): string;
