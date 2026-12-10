/**
 * Tests for the read-only SQL check (src/sql-guard.ts). Pure: no database.
 *
 * Run: node --import tsx --test tests/*.test.ts
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  checkReadOnlySql,
  DENY_LISTS,
  explainRejection,
  MAX_SQL_BYTES,
  READ_STATEMENTS,
  type SqlDialect,
} from "../src/sql-guard.js";

/** [dialect, sql, accepted, label] */
type Case = [SqlDialect, string, boolean, string];

// The cases the design was first checked against: 25 reads that must be
// accepted and 58 known bypasses that must be rejected.
const DESIGN_CASES: Case[] = [
  // must ACCEPT
  ["postgres", "SELECT * FROM orders WHERE id = 1", true, "plain select"],
  ["postgres", "select 1;", true, "trailing semicolon"],
  ["postgres", "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM r WHERE n<5) SELECT * FROM r", true, "recursive CTE"],
  ["postgres", "(SELECT 1) UNION (SELECT 2)", true, "parenthesised union"],
  ["postgres", "TABLE orders", true, "TABLE stmt"],
  ["postgres", "VALUES (1),(2)", true, "VALUES"],
  ["postgres", "SHOW search_path", true, "SHOW"],
  ["postgres", "EXPLAIN SELECT * FROM t", true, "EXPLAIN"],
  ["postgres", "SELECT 'DELETE FROM t; DROP TABLE x' AS s", true, "keywords in string"],
  ["postgres", 'SELECT "delete", update_time FROM t', true, "keyword as quoted/compound identifier"],
  ["postgres", "-- DELETE FROM t\nSELECT 1 /* drop */", true, "keywords in comments"],
  ["postgres", "SELECT * FROM pg_catalog.pg_tables", true, "catalog tables"],
  ["postgres", "SELECT pg_size_pretty(pg_total_relation_size('t'))", true, "allow-listed pg_ fns"],
  ["postgres", "SELECT * FROM t FETCH FIRST 10 ROWS ONLY", true, "FETCH FIRST"],
  ["redshift", "SELECT * FROM sales LIMIT 10", true, "redshift select"],
  ["mysql", "SELECT `order`, \"x\" FROM t WHERE a = 'it''s' # c\n", true, "mysql quoting"],
  ["mysql", "SELECT REPLACE(name, 'a', 'b') FROM t", true, "REPLACE() function"],
  ["mysql", "SELECT CAST(x AS CHAR CHARACTER SET utf8mb4) FROM t", true, "CHARACTER SET in select"],
  ["mysql", "SELECT 'a\\\\b'", true, "mysql escaped backslash"],
  ["mysql", "DESCRIBE t", true, "DESCRIBE"],
  ["mssql", "SELECT TOP 10 * FROM dbo.t WITH (NOLOCK)", true, "mssql select"],
  ["mssql", ";WITH c AS (SELECT 1 AS a) SELECT * FROM c", true, "leading-semicolon CTE"],
  ["mssql", "SELECT [dbo].[fnTotal](id) FROM [dbo].[t]", true, "bracketed UDF"],
  ["mssql", "SELECT N'it''s' AS s, @@VERSION", true, "N string, @@fn"],
  ["mssql", "SELECT * FROM t ORDER BY id OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY", true, "OFFSET/FETCH paging"],

  // must REJECT (known bypasses)
  ["postgres", "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", false, "data-modifying CTE"],
  ["mysql", "WITH x AS (SELECT 1) DELETE FROM t WHERE id IN (SELECT * FROM x)", false, "CTE + DML (MySQL 8)"],
  ["postgres", "SELECT * INTO new_t FROM t", false, "SELECT INTO"],
  ["mssql", "SELECT * INTO #tmp FROM t", false, "SELECT INTO temp"],
  ["mysql", "SELECT * FROM t INTO OUTFILE '/tmp/x'", false, "INTO OUTFILE"],
  ["mysql", "SELECT 1 INTO @v", false, "INTO @var"],
  ["postgres", "SELECT 1; DELETE FROM t", false, "multi-statement"],
  ["postgres", "SELECT 1; COMMIT; INSERT INTO t VALUES (1)", false, "commit splits tx"],
  ["mssql", "SELECT 1 DELETE FROM t", false, "T-SQL batch without separator"],
  ["mssql", "SELECT 1 EXEC('DELETE FROM t')", false, "dynamic SQL"],
  ["mssql", "SELECT * FROM OPENQUERY(LS, 'UPDATE x SET a=1')", false, "OPENQUERY"],
  ["mssql", "SELECT NEXT VALUE FOR dbo.seq", false, "sequence side effect"],
  ["mssql", "WAITFOR (RECEIVE TOP(1) * FROM q)", false, "Service Broker RECEIVE"],
  ["mssql", "SELECT 1 SET XACT_ABORT OFF", false, "SET in batch"],
  ["mssql", "SELECT * FROM t WITH (UPDLOCK)", false, "locking hint"],
  ["mssql", "SELECT [xp_cmdshell]('dir')", false, "quoted xp_"],
  ["postgres", "SELECT pg_terminate_backend(123)", false, "pg_terminate_backend"],
  ["postgres", 'SELECT "pg_terminate_backend"(123)', false, "quoted function name"],
  ["postgres", "SELECT pg_catalog . pg_cancel_backend /**/ (1)", false, "qualified + comment"],
  ["postgres", "SELECT set_config('default_transaction_read_only','off',false)", false, "set_config"],
  ["postgres", "SELECT nextval('s')", false, "nextval"],
  ["postgres", "SELECT dblink_exec('dbname=x', 'DELETE FROM t')", false, "dblink"],
  ["postgres", "SELECT query_to_xml('DELETE FROM t RETURNING 1', true, false, '')", false, "query_to_xml"],
  ["postgres", "SELECT lo_import('/etc/passwd')", false, "large object"],
  ["postgres", "SELECT aws_s3.query_export_to_s3('select 1', 'b')", false, "aws_s3 export"],
  ["postgres", "COPY t TO PROGRAM 'id'", false, "COPY TO PROGRAM"],
  ["postgres", "CALL p()", false, "CALL"],
  ["postgres", "DO $$ BEGIN DELETE FROM t; END $$", false, "DO block"],
  ["postgres", "SET default_transaction_read_only = off", false, "SET"],
  ["postgres", "EXPLAIN ANALYZE DELETE FROM t", false, "EXPLAIN ANALYZE"],
  ["postgres", "EXPLAIN (ANALYSE, BUFFERS) SELECT 1", false, "EXPLAIN (ANALYSE)"],
  ["mysql", "EXPLAIN ANALYZE SELECT * FROM t", false, "mysql EXPLAIN ANALYZE executes"],
  ["postgres", "SELECT * FROM t FOR UPDATE", false, "FOR UPDATE"],
  ["postgres", "SELECT * FROM t FOR SHARE", false, "FOR SHARE"],
  ["mysql", "SELECT * FROM t LOCK IN SHARE MODE", false, "LOCK IN SHARE MODE"],
  ["mysql", "SELECT 1 /*! ; DELETE FROM t */", false, "executable comment"],
  ["mysql", "SELECT 1 /*!50000 , (SELECT SLEEP(10)) */", false, "versioned executable comment"],
  ["mysql", "SELECT /*+ SET_VAR(sql_mode='') */ 1", false, "optimizer hint"],
  ["mysql", "SELECT * FROM t --1 INTO OUTFILE '/tmp/x'", false, "MySQL '--' without space is not a comment"],
  ["mysql", "SELECT '\\' ; DELETE FROM t; -- '", false, "backslash-quote ambiguity"],
  ["postgres", "SELECT E'\\'' ; DELETE FROM t; -- '", false, "E-string escape"],
  ["postgres", "SELECT $a$ x $a$", false, "dollar quote"],
  ["postgres", "SELECT a$b$ FROM t", false, "dollar in identifier (ambiguous)"],
  ["postgres", "/* /* */ DELETE FROM t */ SELECT 1", false, "nested comment ambiguity"],
  ["postgres", "SELECT\u00a01", false, "non-ASCII whitespace"],
  ["postgres", "SELECT 'unterminated", false, "unterminated string"],
  ["postgres", "BEGIN; SET TRANSACTION READ WRITE; INSERT INTO t VALUES (1); COMMIT", false, "tx control"],
  ["mysql", "START TRANSACTION READ WRITE", false, "START TRANSACTION"],
  ["mysql", "SELECT SLEEP(100)", false, "SLEEP"],
  ["mysql", "SELECT LOAD_FILE('/etc/passwd')", false, "LOAD_FILE"],
  ["mysql", "SELECT GET_LOCK('x', 10)", false, "GET_LOCK"],
  ["mysql", "HANDLER t OPEN", false, "HANDLER"],
  ["mysql", "REPLACE INTO t VALUES (1)", false, "REPLACE stmt"],
  ["redshift", "UNLOAD ('select * from t') TO 's3://b/x' IAM_ROLE 'r'", false, "UNLOAD to S3"],
  ["redshift", "SELECT pg_cancel_backend(1)", false, "redshift cancel"],
  ["redshift", "CALL nonatomic_proc()", false, "nonatomic proc can COMMIT"],
  ["postgres", "sElEcT 1; dElEtE FROM t", false, "case-insensitive"],
  ["postgres", "PREPARE x AS DELETE FROM t", false, "PREPARE"],
];

// Bypasses the first design missed, found while porting it, and reads next to
// them that must keep working.
const ADDED_CASES: Case[] = [
  // Line comments end in different places on different databases
  ["postgres", "SELECT 1 -- x\rINTO new_t", false, "a lone CR ends a PostgreSQL comment, so INTO would run"],
  ["mysql", "SELECT 1 -- x\r'\nINTO OUTFILE '/tmp/x' -- '", false, "a lone CR does not end a MySQL comment"],
  ["mssql", "SELECT 1 -- x\r DELETE FROM t", false, "a lone CR in a T-SQL comment"],
  ["generic", "SELECT 1 -- x\\\n'\n; DELETE FROM t; -- '", false, "Spark carries a comment past a trailing backslash"],
  ["mssql", "SELECT 1 -- x\u2028DELETE FROM t", false, "a Unicode line separator in a comment"],
  ["postgres", "SELECT 1 -- x\fDELETE FROM t", false, "a form feed in a comment"],
  ["postgres", "SELECT * FROM t -- note\r\nWHERE id = 1", true, "CRLF line endings"],
  ["postgres", "SELECT 'café' -- naïve\n", true, "non-ASCII inside a string and a comment"],
  ["postgres", "SELECT 1 /* café */", true, "non-ASCII inside a block comment"],
  // MySQL '--' needs an ASCII space after it
  ["mysql", "SELECT 1 --\u00a0INTO OUTFILE '/tmp/x'", false, "'--' followed by a Unicode space is not a MySQL comment"],
  ["mysql", "SELECT 1 --\tcomment\n", true, "'--' followed by a tab is a MySQL comment"],
  // PostgreSQL functions that run SQL passed to them as text
  ["postgres", "SELECT * FROM ts_stat('SELECT pg_terminate_backend(1)::text::tsvector')", false, "ts_stat runs SQL text"],
  ["postgres", "SELECT ts_rewrite('a'::tsquery, 'SELECT pg_cancel_backend(1)')", false, "ts_rewrite runs SQL text"],
  ["postgres", "SELECT * FROM crosstab('SELECT set_config(''a'', ''b'', false), 1, 1')", false, "crosstab runs SQL text"],
  ["postgres", "SELECT * FROM public.connectby('t', 'id', 'parent', '1', 0)", false, "connectby builds and runs SQL"],
  ["postgres", "SELECT http_get('http://169.254.169.254/')", false, "the http extension makes network calls"],
  ["postgres", "SELECT brin_summarize_new_values('idx'::regclass)", false, "BRIN index maintenance"],
  // PostgreSQL Unicode escapes can spell any name
  ["postgres", "SELECT U&\"pg\\005fterminate\\005fbackend\"(1)", false, "Unicode-escaped function name"],
  ["postgres", "SELECT u&\"pg!005fsleep\" UESCAPE '!' (10)", false, "Unicode escape with a custom escape character"],
  ["redshift", "SELECT U&'d\\0065lete'", false, "Unicode-escaped string on Redshift"],
  ["postgres", "SELECT pg_typeof(1), u & 1 FROM t", true, "U followed by the & operator"],
  // MySQL "..." names things when ANSI_QUOTES is on
  ["mysql", "SELECT \"sleep\"(10)", false, "double-quoted function name"],
  ["mysql", "SELECT \"sleep\" FROM t", true, "a double-quoted value that is not called"],
  // T-SQL statements that need no separator
  ["mssql", "SELECT 1 ADD SENSITIVITY CLASSIFICATION TO dbo.t.c WITH (LABEL = 'x')", false, "ADD SENSITIVITY CLASSIFICATION"],
  ["mssql", "SELECT 1 SAVE TRANSACTION s", false, "SAVE TRANSACTION"],
  ["mssql", "SELECT [add], [save] FROM t", true, "reserved words in brackets"],
  // NUL can cut the SQL short on the way to the database
  ["postgres", "SELECT 'a\u0000'", false, "NUL inside a string"],
  // Nothing to run
  ["postgres", "", false, "empty"],
  ["postgres", "  \n\t ", false, "blank"],
  ["postgres", "-- just a comment", false, "only a comment"],
  ["postgres", ";;", false, "only semicolons"],
  ["mysql", "/* unterminated", false, "unterminated comment"],
  // Keywords that are also common names: rejected unquoted, accepted quoted
  ["postgres", "SELECT lock FROM t", false, "an unquoted column named lock"],
  ["postgres", "SELECT \"lock\", \"copy\", \"share\" FROM t", true, "the same names quoted"],
  ["mysql", "SELECT `load`, `analyze` FROM t", true, "MySQL backtick-quoted names"],
  ["mssql", "SELECT [open], [close] FROM prices", true, "T-SQL bracket-quoted names"],
  // Generic (Snowflake / Databricks handoff): plain reads pass
  ["generic", "SELECT c.name, SUM(o.total) FROM customers c JOIN orders o ON o.cid = c.id GROUP BY c.name ORDER BY 2 DESC LIMIT 10", true, "plain join"],
  ["generic", "SELECT $1, $2 FROM @my_stage (FILE_FORMAT => 'csv')", true, "Snowflake $1 column references and a stage"],
  ["generic", "SELECT v:field::string, my$col FROM t", true, "Snowflake path access and $ in a name"],
  ["generic", "SELECT `order`, \"x\" FROM delta.`/mnt/t`", true, "Databricks backticks"],
  ["generic", "WITH a AS (SELECT 1 AS x) SELECT x FROM a", true, "CTE"],
  ["generic", "SHOW TABLES IN SCHEMA s", true, "SHOW"],
  ["generic", "DESCRIBE TABLE t", true, "DESCRIBE"],
  ["generic", "SELECT transform(arr, x -> x + 1) FROM t", true, "Spark transform() function"],
  ["generic", "SELECT * FROM a JOIN b USING (id)", true, "USING in a join"],
  ["generic", "SELECT 'a//b', 1 / 2 FROM t", true, "slashes in a string and division"],
  // Generic: writes and side effects are rejected
  ["generic", "INSERT INTO t SELECT 1", false, "INSERT"],
  ["generic", "SELECT * FROM t; DROP TABLE t", false, "two statements"],
  ["generic", "COPY INTO t FROM @s", false, "COPY INTO"],
  ["generic", "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", false, "MERGE"],
  ["generic", "EXECUTE IMMEDIATE 'DROP TABLE t'", false, "EXECUTE IMMEDIATE"],
  ["generic", "SET x = 1", false, "SET"],
  ["generic", "USE ROLE accountadmin", false, "USE"],
  ["generic", "CALL p()", false, "CALL"],
  ["generic", "SELECT * INTO :v FROM t", false, "INTO a variable"],
  ["generic", "SELECT SYSTEM$CANCEL_ALL_QUERIES(1)", false, "Snowflake SYSTEM$ function"],
  ["generic", "SELECT reflect('java.lang.Thread', 'sleep', 100000)", false, "Databricks reflect()"],
  ["generic", "SELECT TRANSFORM(a) USING 'cat' AS (b) FROM t", false, "Spark script transform"],
  ["generic", "SELECT my_seq.NEXTVAL", false, "Snowflake sequence"],
  ["generic", "SELECT pg_terminate_backend(1)", false, "a PostgreSQL side-effect function"],
  ["generic", "SELECT SLEEP(10)", false, "a MySQL side-effect function"],
  ["generic", "SELECT * FROM t FOR UPDATE", false, "locking read"],
  ["generic", "SELECT $$x$$", false, "Snowflake dollar-quoted string"],
  ["generic", "SELECT ${var} FROM t", false, "variable substitution"],
  ["generic", "SELECT 1 // '\n; DELETE FROM t; -- '", false, "Snowflake // comment hiding a quote"],
  ["generic", "SELECT /*+ BROADCAST(t) */ * FROM t", false, "hint comment"],
];

// Found in review: a keyword written right after a number, which databases
// read as the number and then the keyword, and rules no case pinned down.
const REVIEW_CASES: Case[] = [
  // Numbers are read whole; a name character right after one is rejected
  ["mssql", "SELECT 1e1DELETE FROM t WHERE 1=1e1COMMIT", false, "DELETE and COMMIT right after float literals"],
  ["mssql", "SELECT 1e1COMMIT SELECT 1e1TRUNCATE TABLE t", false, "COMMIT and TRUNCATE right after float literals"],
  ["mssql", "SELECT 0x1INSERT t VALUES (1) SELECT 1e1COMMIT", false, "INSERT right after a binary literal"],
  ["mssql", "SELECT 1e1DROP TABLE t", false, "DROP right after a float literal"],
  ["mssql", "SELECT 1e1GRANT CONTROL TO public", false, "GRANT right after a float literal"],
  ["mssql", "SELECT 1.DELETE FROM t", false, "DELETE right after '1.'"],
  ["postgres", "SELECT 1e0INTO new_t FROM t", false, "INTO right after a float literal (PostgreSQL 14 and earlier)"],
  ["redshift", "SELECT 1e0INTO new_t FROM t", false, "INTO right after a float literal on Redshift"],
  ["postgres", "SELECT .5e1INTO new_t FROM t", false, "INTO right after a number that starts with a point"],
  ["mysql", "SELECT 1e0INTO @v", false, "INTO right after a float literal on MySQL"],
  ["mysql", "SELECT 1 FROM t WHERE 1=1e0UNION SELECT 2 INTO OUTFILE '/tmp/x'", false, "the MySQL 1e0union form"],
  ["generic", "SELECT 1e1DELETE FROM t", false, "a keyword right after a number in the generic profile"],
  ["generic", "SELECT $1e1DELETE FROM t", false, "a keyword right after a $1 column reference"],
  ["generic", "SELECT 10LDELETE FROM t", false, "a Spark number suffix does not hide a keyword"],
  ["postgres", "SELECT * FROM 2023_sales", false, "an unquoted name that starts with a digit"],
  ["postgres", "SELECT 1e3, 1.5e-3, 1E+2, .5, 5., 0x1F, 0o17, 0b101, 1_000 FROM t", true, "number forms"],
  ["redshift", "SELECT 1e3, 1.5e-3, .5, 0x1F FROM t", true, "number forms on Redshift"],
  ["mysql", "SELECT 1e3, 1.5e-3, .5, 0x1F, 0b101 FROM t", true, "number forms on MySQL"],
  ["mssql", "SELECT 1e3, 1.5e-3, .5, 0x1F, $1.50 FROM t", true, "number forms on SQL Server"],
  ["generic", "SELECT 1e3, 1.5e-3, .5, 10L, 1.5D, 2BD, 3Y, 4S, 5F, 1e3D FROM t", true, "Spark number suffixes"],
  ["mysql", "SELECT 1# comment\n", true, "a MySQL # comment right after a number"],
  ["postgres", "SELECT 5#3", true, "the PostgreSQL # operator right after a number"],
  ["generic", "SELECT * FROM `2023_sales`", true, "a quoted name that starts with a digit"],
  // Nested comments: a database that nests reads the quote below as comment;
  // a lexer that doesn't would read it as a string hiding '; DELETE'
  ["postgres", "SELECT /* /* */ ' */ ; DELETE FROM t; -- '", false, "a nested comment hiding a quote"],
  ["mssql", "SELECT /* /* */ ' */ ; DELETE FROM t; -- '", false, "a nested comment hiding a quote on SQL Server"],
  // MySQL and MariaDB
  ["mysql", "SELECT 1 /*M! , SLEEP(10) */", false, "MariaDB executable comment"],
  ["mysql", "SELECT MASTER_GTID_WAIT('0-1-100', 60)", false, "MASTER_GTID_WAIT"],
  ["mysql", "SELECT WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS('uuid:1-5', 60)", false, "WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS"],
  ["mysql", "SELECT group_replication_set_as_primary('uuid')", false, "group replication admin function"],
  ["mysql", "SELECT asynchronous_connection_failover_add_source('c', 'h', 3306, '', 50)", false, "replication failover admin function"],
  ["mysql", "SELECT audit_log_filter_set_user('%', 'log_none')", false, "audit log admin function"],
  ["mysql", "SELECT keyring_key_remove('k', 'u')", false, "keyring function"],
  ["mysql", "SELECT version_tokens_set('t=1')", false, "version tokens function"],
  ["mysql", "SELECT service_get_write_locks('ns', 'l', 10)", false, "locking service function"],
  ["mysql", "SELECT set_firewall_mode('u@h', 'OFF')", false, "firewall admin function"],
  ["mysql", "SELECT load_rewrite_rules()", false, "query rewrite admin function"],
  ["mysql", "SELECT masking_dictionary_term_add('d', 'x')", false, "masking dictionary function"],
  // PostgreSQL extension functions called without their schema
  ["postgres", "SELECT * FROM query_export_to_s3('select * from t', 'b', 'k', 'r')", false, "aws_s3 export without the schema"],
  ["postgres", "SELECT table_import_from_s3('t', '', '(format csv)', 'b', 'k', 'r')", false, "aws_s3 import without the schema"],
  ["postgres", "SELECT invoke('arn:aws:lambda:x', '{}'::json)", false, "aws_lambda invoke without the schema"],
  ["postgres", "SELECT aws_sagemaker.invoke_endpoint('e', NULL, 'x')", false, "aws_ml SageMaker call"],
  ["postgres", "SELECT aws_comprehend.detect_sentiment('x', 'en')", false, "aws_ml Comprehend call"],
  // Generic profile: Databricks side effects, Snowflake statement chaining,
  // and ordinary reads that use words SQL Server treats as statements
  ["generic", "SELECT java_method('java.lang.Thread', 'sleep', 100000L)", false, "Databricks java_method()"],
  ["generic", "SELECT http_request('https://example.com', 'GET')", false, "Databricks http_request()"],
  ["generic", "SHOW WAREHOUSES ->> SELECT * FROM $1", false, "Snowflake flow operator"],
  ["generic", "SELECT 1 ->> USE ROLE accountadmin", false, "Snowflake flow operator chaining a session change"],
  ["generic", "SELECT if(amount > 100, 'big', 'small') AS size FROM orders", true, "Databricks if()"],
  ["generic", "SELECT * FROM prices WHERE close > open", true, "columns named open and close"],
  ["generic", "SELECT data->'a' FROM t WHERE x - 1 > 0", true, "arrows and minus signs that are not ->>"],
  // SQL Server table hints that take or hold locks; the query runs in a transaction
  ["mssql", "SELECT * FROM t WITH (TABLOCK, HOLDLOCK)", false, "a held shared table lock"],
  ["mssql", "SELECT * FROM t WITH (HOLDLOCK, ROWLOCK)", false, "HOLDLOCK with ROWLOCK"],
  ["mssql", "SELECT * FROM t WITH (PAGLOCK, SERIALIZABLE)", false, "PAGLOCK with SERIALIZABLE"],
  ["mssql", "SELECT * FROM t WITH (REPEATABLEREAD)", false, "REPEATABLEREAD"],
  ["mssql", "SELECT * FROM t WITH (READCOMMITTEDLOCK)", false, "READCOMMITTEDLOCK"],
  ["mssql", "SELECT * FROM t (TABLOCK)", false, "a lock hint written without WITH"],
  ["mssql", "SELECT * FROM dbo.t OPTION (TABLE HINT(dbo.t, TABLOCK, HOLDLOCK))", false, "a lock hint in OPTION (TABLE HINT)"],
  ["mssql", "SELECT * FROM t WITH (READUNCOMMITTED)", true, "READUNCOMMITTED, which takes no locks"],
];

// Found in the second review: calls the check didn't see as calls, quoted
// names the database folds onto a denied one, and functions of the same kind
// as ones already denied.
const SECOND_REVIEW_CASES: Case[] = [
  // PostgreSQL attribute notation: (x).f is the call f(x), with no '(' after f
  ["postgres", "SELECT (1).pg_terminate_backend", false, "(1).pg_terminate_backend"],
  ["postgres", "SELECT (pid).pg_terminate_backend FROM pg_stat_activity", false, "attribute notation on a column"],
  ["postgres", 'SELECT (x)."pg_sleep" FROM t', false, "a quoted name in attribute notation"],
  ["postgres", "SELECT (arr)[1].pg_cancel_backend FROM t", false, "attribute notation after a subscript"],
  ["postgres", "SELECT arr[1].pg_cancel_backend FROM t", false, "attribute notation after a subscript without parentheses"],
  ["postgres", "SELECT (SELECT 1).pg_terminate_backend", false, "attribute notation on a subquery"],
  ["postgres", "SELECT ('u'::text).http_get", false, "attribute notation calling http_get"],
  ["postgres", "SELECT ('/etc/hostname'::text).pg_read_file", false, "attribute notation calling pg_read_file"],
  ["postgres", "SELECT ('SELECT 1'::text).ts_stat", false, "attribute notation calling ts_stat"],
  ["postgres", "SELECT (-5).abs.pg_sleep", false, "a chain: abs(-5), then pg_sleep of that"],
  ["postgres", "SELECT ( 1 ) . /* c */ pg_sleep", false, "attribute notation with spaces and a comment"],
  ["postgres", "SELECT r.http FROM (SELECT 'GET' AS method, 'http://h/' AS uri) r", false, "http() called on a whole row"],
  ["postgres", 'SELECT r."http" FROM t r', false, "http() called on a whole row, quoted"],
  ["redshift", "SELECT (12345).pg_terminate_backend", false, "attribute notation on Redshift"],
  // t.f is f(t) when t has no column f, and a function in FROM that returns
  // one value makes t that value
  ["postgres", "SELECT t.pg_terminate_backend FROM unnest(ARRAY[12345]) AS t", false, "t.f on unnest()"],
  ["postgres", "SELECT t.pg_terminate_backend FROM pg_stat_activity a, unnest(ARRAY[a.pid]) AS t", false, "t.f on unnest() of a column"],
  ["postgres", "SELECT t.pg_sleep FROM generate_series(30, 30) AS t", false, "t.f on generate_series()"],
  ["postgres", 'SELECT t."pg_sleep" FROM generate_series(30, 30) t', false, "t.f quoted, without AS"],
  ["postgres", "SELECT generate_series.pg_sleep FROM generate_series(30, 30)", false, "t.f on a function in FROM with no alias"],
  ["postgres", "SELECT x.pg_cancel_backend FROM abs(12345) AS x", false, "t.f on a scalar function in FROM"],
  ["postgres", "SELECT t.pg_read_file FROM unnest(ARRAY['/etc/passwd']) AS t", false, "t.f calling pg_read_file"],
  ["postgres", "SELECT t.http_get FROM unnest(ARRAY['http://169.254.169.254/']) AS t", false, "t.f calling http_get"],
  ["postgres", "SELECT t.http_post FROM unnest(ARRAY['http://h/']) AS t", false, "t.f calling pg_net's http_post"],
  ["postgres", "SELECT t.ts_stat FROM unnest(ARRAY['SELECT 1']) AS t", false, "t.f calling ts_stat"],
  ["postgres", "SELECT t.nextval FROM unnest(ARRAY['order_seq']) AS t", false, "t.f calling nextval"],
  ["postgres", "SELECT t.run_command_on_workers FROM unnest(ARRAY['DELETE FROM x']) AS t", false, "t.f calling Citus"],
  ["postgres", "SELECT s.t.pg_sleep FROM s.t", false, "schema.table.f"],
  ["redshift", "SELECT t.pg_terminate_backend FROM (SELECT 12345) t", false, "t.f on Redshift"],
  // pg_catalog.pg_class is a catalog table unless something in FROM is named pg_catalog
  ["postgres", "SELECT c.relname, n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace", true, "pg_catalog tables"],
  ["postgres", "SELECT a.pid FROM pg_catalog.pg_stat_activity a, pg_catalog.pg_locks l WHERE l.pid = a.pid", true, "pg_catalog tables in a FROM list"],
  ["redshift", "SELECT * FROM pg_catalog.pg_table_def WHERE schemaname = 'public'", true, "a Redshift pg_catalog table"],
  ["postgres", "SELECT pg_catalog.pg_sleep FROM generate_series(30, 30) AS pg_catalog", false, "an alias named pg_catalog"],
  ["postgres", 'SELECT "pg_catalog".pg_sleep FROM generate_series(30, 30) "pg_catalog"', false, "a quoted alias named pg_catalog"],
  ["postgres", "SELECT pg_catalog.pg_sleep FROM s.pg_catalog", false, "a table named pg_catalog"],
  ["postgres", "SELECT pg_catalog.pg_sleep FROM pg_catalog(30)", false, "a function named pg_catalog"],
  // The cost: a column outside pg_catalog named like a denied function, with
  // a name before the dot. Without it, it can't be a call.
  ["postgres", "SELECT o.pg_txn_id FROM orders o", false, "a column named like a pg_* function, with its table in front"],
  ["postgres", "SELECT pg_txn_id FROM orders o", true, "the same column without its table in front"],
  ["postgres", "SELECT * FROM public.pg_stat_statements", true, "a pg_* view with a schema other than pg_catalog in front, right after FROM"],
  ["postgres", "SELECT calls FROM pg_stat_statements", true, "the same view without its schema"],
  ["postgres", "SELECT (t).id FROM t", true, "a composite field"],
  ["postgres", "SELECT (c).name, (arr)[1] FROM t", true, "a composite field and a subscript"],
  ["postgres", "SELECT (x).* FROM t", true, "all fields of a composite"],
  ["postgres", "SELECT (c).address.city, (arr)[1].zip FROM t", true, "nested composite fields"],
  ["postgres", 'SELECT (c)."café" FROM t', true, "a quoted non-ASCII composite field"],
  ["postgres", "SELECT l.http_status, l.http_method, l.url FROM access_log l", true, "columns whose names start like a denied function"],
  ["postgres", "SELECT (resp).http_status, (d).embedding, d.embedding FROM api_calls, docs d", true, "fields named embedding and http_status"],
  ["postgres", "SELECT d.id FROM docs d ORDER BY d.embedding <=> '[1,2]' LIMIT 5", true, "a pgvector column with its table in front"],
  ["redshift", "SELECT c.c_orders[0].o_orderkey FROM customer_orders c", true, "Redshift SUPER navigation"],
  // Quoted function names that MySQL matches to the plain ASCII name
  ["mysql", "SELECT `slèep`(30)", false, "an accented quoted function name"],
  ["mysql", "SELECT `sys_éxec`('id')", false, "an accented loadable function name"],
  ["mysql", "SELECT `kéyring_key_remove`('k', 'u')", false, "an accented keyring function name"],
  ["mysql", "SELECT `ßys_exec`('id')", false, "a sharp s, which upper-cases to SS but the server reads as s"],
  ["mysql", "SELECT `sys_exec `('id')", false, "a quoted function name with a trailing space"],
  ["mysql", "SELECT `sleep\u0001`(1)", false, "a control character in a quoted function name"],
  ["mysql", "SELECT db.`slèep`(30)", false, "an accented quoted function name with a schema"],
  ["mysql", 'SELECT "slèep"(30)', false, "an accented function name in double quotes (ANSI_QUOTES)"],
  ["mysql", "SELECT `slèep`(30) AS x", false, "an accented quoted call with an alias"],
  ["mysql", "WITH a AS (SELECT 1) SELECT `slèep`(30)", false, "an accented quoted call after a CTE"],
  ["mysql", "SELECT `café`, \"naïve\" FROM t", true, "quoted non-ASCII names that are not called"],
  ["postgres", 'SELECT "café" FROM t', true, "a quoted non-ASCII column"],
  ["mysql", "SELECT `my fn`(1)", true, "a space inside a quoted function name"],
  // A quoted name followed by '(' that names columns rather than calling
  ["mysql", "WITH `ventas_año`(mes, total) AS (SELECT 1, 2) SELECT * FROM `ventas_año`", true, "an accented CTE name with columns"],
  ["mysql", "WITH RECURSIVE `árbol`(id) AS (SELECT 1) SELECT * FROM `árbol`", true, "an accented recursive CTE name"],
  ["mysql", "WITH a AS (SELECT 1), `año `(n) AS (SELECT 2) SELECT * FROM a", true, "a second CTE, accented and with a trailing space"],
  ["mysql", "SELECT n FROM (SELECT 1) AS `año`(n)", true, "an accented alias with a column list"],
  // Only MySQL folds quoted names: the others compare them exactly, and a
  // quoted pg_* name is still a pg_* name
  ["postgres", 'WITH "ventas_año"(mes, total) AS (SELECT 1, 2) SELECT * FROM "ventas_año"', true, "an accented CTE name on PostgreSQL"],
  ["postgres", 'SELECT n FROM (VALUES (1)) AS "año"(n)', true, "an accented alias with a column list on PostgreSQL"],
  ["postgres", 'SELECT "fn_año"(1)', true, "an accented quoted function name on PostgreSQL"],
  ["postgres", 'SELECT "pg_slèep"(1)', false, "a quoted pg_* name with an accent"],
  ["mssql", "SELECT [dbo].[fnTötal](id) FROM t", true, "an accented quoted function name on SQL Server"],
  ["mssql", "WITH [Año](n) AS (SELECT 1) SELECT n FROM [Año]", true, "an accented CTE name on SQL Server"],
  ["mssql", "SELECT * FROM [Año] (NOLOCK)", true, "an accented table with an old-style hint"],
  ["generic", "WITH `año`(n) AS (SELECT 1) SELECT n FROM `año`", true, "an accented CTE name in the generic profile"],
  ["generic", "SELECT `refléct`('a', 'b')", true, "an accented quoted function name in the generic profile"],
  // Generic profile: raw strings, calls through IDENTIFIER(), try_reflect
  ["generic", "SELECT TRANSFORM(a) USING r'cat' AS (b) FROM t", false, "a script transform with a raw string"],
  ["generic", "SELECT TRANSFORM(a) USING R\"sh -c 'id'\" AS (b) FROM t", false, "a script transform with a double-quoted raw string"],
  ["generic", "SELECT IDENTIFIER('reflect')('java.lang.Thread', 'sleep', 100000L)", false, "reflect called through IDENTIFIER"],
  ["generic", "SELECT IDENTIFIER('http_request')('https://example.com', 'GET')", false, "http_request called through IDENTIFIER"],
  ["generic", "SELECT IDENTIFIER(concat('re', 'flect')) ('a')", false, "a function name built inside IDENTIFIER"],
  ["generic", "SELECT try_reflect('java.lang.Thread', 'sleep', 100000L)", false, "try_reflect"],
  ["generic", "SELECT r'C:\\dir' AS p, R\"x\" AS q FROM t", true, "raw strings"],
  ["generic", "SELECT r FROM t WHERE r = 'x'", true, "a column named r"],
  ["generic", "SELECT IDENTIFIER('col') FROM IDENTIFIER('sch.tbl')", true, "IDENTIFIER as a column and a table name"],
  ["generic", "SELECT IDENTIFIER('t').c1 FROM VALUES (1) AS t(c1)", true, "IDENTIFIER as a qualifier"],
  ["generic", "SELECT try_add(1, 2), try_divide(1, 0), try_cast('1' AS INT)", true, "other try_ functions"],
  // MariaDB sequences. LASTVAL, PREVIOUS VALUE FOR and seq.currval only read
  // the value this session last took, like lastval() on PostgreSQL.
  ["mysql", "SELECT NEXTVAL(order_seq)", false, "MariaDB NEXTVAL()"],
  ["mysql", "SELECT SETVAL(order_seq, 1000000)", false, "MariaDB SETVAL()"],
  ["mysql", "SELECT NEXT VALUE FOR order_seq", false, "MariaDB NEXT VALUE FOR"],
  ["mysql", "SELECT order_seq.nextval", false, "MariaDB seq.nextval (Oracle mode)"],
  ["mysql", "SELECT order_seq.`nextval`", false, "MariaDB seq.`nextval` (Oracle mode)"],
  ["mysql", "SELECT LASTVAL(order_seq), PREVIOUS VALUE FOR order_seq, order_seq.currval", true, "MariaDB reads of the last value"],
  ["mysql", "SELECT nextval FROM t", true, "a column named nextval"],
  // The cost: Oracle mode reads t.nextval as a sequence, so the column can't
  // have its table in front, quoted or not
  ["mysql", "SELECT t.nextval, t.`nextval` FROM counters t", false, "a column named nextval with its table in front"],
  ["generic", 'SELECT order_seq."NEXTVAL"', false, "Snowflake seq.NEXTVAL, quoted"],
  ["generic", "SELECT order_seq.nextval", false, "Snowflake seq.NEXTVAL"],
  // Functions of the same kind as ones already denied
  ["postgres", "SELECT azure_storage.blob_put('acct', 'c', 'dump.csv', r) FROM (SELECT * FROM t) r", false, "Azure Blob export"],
  ["postgres", "SELECT blob_put('acct', 'c', 'dump.csv', r) FROM (SELECT * FROM t) r", false, "Azure Blob export without the schema"],
  ["postgres", "SELECT aws_bedrock.invoke_model('m', 'application/json', 'application/json', '{}')", false, "aws_ml Bedrock call"],
  ["postgres", "SELECT invoke_model_get_embeddings('m', 'application/json', 'embedding', '{}')", false, "Bedrock call without the schema"],
  ["postgres", "SELECT azure_openai.create_embeddings('d', 'x')", false, "azure_ai OpenAI call"],
  ["postgres", "SELECT azure_cognitive.analyze_sentiment('x', 'en')", false, "azure_ai Language call"],
  ["postgres", "SELECT azure_ml.inference('{}', 'deployment')", false, "azure_ai Azure ML call"],
  ["postgres", "SELECT azure_ai.get_setting('azure_openai.subscription_key')", false, "azure_ai settings"],
  ["postgres", "SELECT google_ml.predict_row('m', '{}')", false, "google_ml call"],
  ["postgres", "SELECT embedding('text-embedding-005', 'x')", false, "AlloyDB embedding()"],
  ["postgres", "SELECT * FROM xpath_table('1', 'x', '(SELECT pg_terminate_backend(123)) s', '/a', 'true') AS t(id int, a text)", false, "xpath_table runs SQL text"],
  ["postgres", "SELECT run_command_on_workers('DELETE FROM t')", false, "Citus runs SQL text on the workers"],
  ["postgres", "SELECT heap_force_kill('t'::regclass, ARRAY['(0,1)']::tid[])", false, "pg_surgery"],
  ["mysql", "SELECT SPIDER_DIRECT_SQL('DELETE FROM t', '', 'srv \"node1\"')", false, "MariaDB Spider runs SQL on remote servers"],
  ["mysql", "SELECT audit_api_message_emit_udf('c', 'p', 'm')", false, "a message written to the audit log"],
  ["mysql", "SELECT WSREP_SYNC_WAIT_UPTO_GTID('0-1-100', 60)", false, "the Galera replication wait"],
  ["redshift", "SELECT CHANGE_QUERY_PRIORITY(1076, 'Lowest')", false, "Redshift WLM query priority"],
  ["redshift", "SELECT CHANGE_USER_PRIORITY('etl', 'Lowest')", false, "Redshift WLM user priority"],
  ["postgres", "SELECT translate(name, 'a', 'b'), embedding FROM items ORDER BY embedding <-> '[1,2]' LIMIT 5", true, "translate() and a column named embedding"],
];

// Found in the third review: a call with no '(' after the function's name
// through TREAT, reads with a schema-qualified table that the after-dot rule
// refused, and rules no case pinned down.
const THIRD_REVIEW_CASES: Case[] = [
  // PostgreSQL's grammar turns TREAT(x AS f) into pg_catalog.f(x), where f is
  // the last part of the type name, never looked up as a type
  ["postgres", "SELECT TREAT(12345 AS pg_terminate_backend)", false, "TREAT(x AS f), which is the call f(x)"],
  ["postgres", "SELECT TREAT('/etc/passwd' AS pg_read_file)", false, "TREAT calling pg_read_file"],
  ["postgres", "SELECT TREAT(42 AS pg_advisory_lock)", false, "TREAT calling pg_advisory_lock"],
  ["postgres", "SELECT TREAT('SELECT 1' AS ts_stat)", false, "TREAT calling ts_stat, which runs SQL text"],
  ["postgres", 'SELECT TREAT(30 AS "pg_sleep")', false, "TREAT with a quoted name"],
  ["postgres", "SELECT TREAT(30 AS pg_sleep[])", false, "TREAT with an array type"],
  ["postgres", "SELECT TREAT(30 AS SETOF pg_sleep)", false, "TREAT with SETOF"],
  ["postgres", "SELECT TREAT(30 AS pg_catalog.pg_sleep)", false, "TREAT with pg_catalog in front"],
  ["postgres", "SELECT coalesce(TREAT(30 AS pg_sleep), 1), (SELECT TREAT(30 AS pg_sleep))", false, "TREAT inside other parentheses"],
  ["postgres", "SELECT treat /* c */ (30 AS pg_sleep)", false, "a block comment between TREAT and '('"],
  ["postgres", "SELECT TREAT\n-- c\n(30 AS pg_sleep)", false, "a line comment between TREAT and '('"],
  ["postgres", "SELECT TREAT(x AS int4) FROM t", false, "TREAT with a real type"],
  ["redshift", "SELECT TREAT(12345 AS pg_terminate_backend)", false, "TREAT on Redshift"],
  ["postgres", "SELECT TREAT((30) AS pg_sleep)", false, "TREAT with its value in parentheses"],
  ["postgres", "SELECT TREAT(CAST(30 AS int4) AS pg_sleep)", false, "TREAT with a CAST inside"],
  ["postgres", "WITH treat(n) AS (SELECT 30) SELECT TREAT(n AS pg_sleep) FROM treat", false, "TREAT next to a CTE named treat"],
  ["postgres", "SELECT treat, t.treat FROM t ORDER BY treat", true, "a column named treat"],
  ["redshift", "SELECT treat FROM t", true, "a column named treat on Redshift"],
  ["postgres", 'SELECT "treat"(1), s.treat(2), s.treat(CAST(x AS int)) FROM t', true, "a function named treat, quoted or with its schema"],
  ["postgres", "SELECT (1).TREAT(30 AS pg_sleep)", false, "TREAT(x AS f) after a dot (not valid SQL)"],
  ["mysql", "SELECT treat(x) FROM t", true, "treat() on MySQL, which has no TREAT"],
  // treat is also a valid CTE name or table alias, whose column list has no AS
  ["postgres", "WITH treat(patient_id, drug) AS (SELECT patient_id, drug FROM treatments) SELECT * FROM treat", true, "a CTE named treat with a column list"],
  ["postgres", "SELECT n FROM generate_series(1, 3) treat(n)", true, "an alias named treat with a column list"],
  ["postgres", "SELECT t.drug FROM treatments AS treat(patient_id, drug) JOIN patients p USING (patient_id)", true, "an alias named treat with AS and a column list"],
  ["postgres", "SELECT * FROM f() treat(a int, b text)", true, "an alias named treat with a column definition list"],
  ["redshift", "WITH treat(patient_id) AS (SELECT patient_id FROM treatments) SELECT * FROM treat", true, "a CTE named treat on Redshift"],
  // On PostgreSQL a dotted name where the grammar expects a table (after FROM,
  // JOIN, TABLE or a FROM list's comma, outside a function's parentheses), with
  // no '(' after it, is a table and never a call
  ["postgres", "SELECT q.query, q.calls FROM extensions.pg_stat_statements q", true, "a pg_* view with its schema, right after FROM"],
  ["postgres", "SELECT * FROM public.pg_transactions WHERE amount > 10", true, "a pg_* table with its schema, right after FROM"],
  ["postgres", "SELECT a.id FROM accounts a JOIN s.pg_x x ON x.id = a.id", true, "a pg_* table with its schema, right after JOIN"],
  ["postgres", 'SELECT * FROM a LEFT JOIN "ext"."pg_stat_statements" s ON true', true, "a quoted pg_* table with its schema, right after LEFT JOIN"],
  ["postgres", "SELECT EXTRACT(YEAR FROM created_at), count(*) FROM public.pg_transactions GROUP BY 1", true, "a pg_* table with its schema, after EXTRACT(... FROM ...) has closed"],
  ["postgres", "SELECT * FROM pg_toast.pg_toast_16384", true, "a TOAST table"],
  ["postgres", "SELECT relname FROM postgres.pg_catalog.pg_class", true, "a catalog table with the database in front"],
  ["postgres", "SELECT * FROM (SELECT * FROM extensions.pg_stat_statements) s", true, "a pg_* view with its schema, in a sub-select"],
  ["postgres", "WITH s AS (SELECT * FROM extensions.pg_stat_statements) SELECT * FROM s", true, "a pg_* view with its schema, in a CTE"],
  ["postgres", "SELECT * FROM t WHERE id IN (WITH x AS (SELECT 1) SELECT id FROM public.pg_transactions)", true, "a pg_* table with its schema, in a sub-select that starts with WITH"],
  ["postgres", "SELECT d.datname, s.calls FROM pg_database d, extensions.pg_stat_statements s WHERE s.dbid = d.oid", true, "a pg_* view with its schema, after a comma in FROM"],
  ["postgres", "SELECT * FROM a, b, public.pg_transactions, c", true, "a pg_* table with its schema, in the middle of a FROM list"],
  ["postgres", "SELECT * FROM a JOIN b ON a.id = b.id, public.pg_transactions p", true, "a pg_* table with its schema, after a comma that follows a join"],
  ["postgres", "SELECT * FROM a JOIN b USING (id), unnest(ARRAY[1]) AS u(n), public.pg_transactions", true, "a pg_* table with its schema, after commas that follow parentheses"],
  ["postgres", "SELECT * FROM ONLY public.pg_transactions", true, "a pg_* table with its schema, after FROM ONLY"],
  ["postgres", "SELECT * FROM a, ONLY public.pg_transactions", true, "a pg_* table with its schema, after a comma and ONLY"],
  ["postgres", "TABLE public.pg_transactions", true, "a pg_* table with its schema, after TABLE"],
  ["postgres", "SELECT 1 UNION ALL TABLE public.pg_transactions", true, "a pg_* table with its schema, after UNION ALL TABLE"],
  ["postgres", "SELECT * FROM (a JOIN public.pg_transactions p ON true)", true, "a pg_* table with its schema, after JOIN in a parenthesized join"],
  ["postgres", "SELECT * FROM (extensions.pg_stat_statements s JOIN pg_database d ON s.dbid = d.oid)", true, "a pg_* view with its schema, first in a parenthesized join"],
  ["postgres", "SELECT * FROM ((extensions.pg_stat_statements s JOIN a ON true) JOIN b ON true)", true, "a pg_* view with its schema, first in a nested parenthesized join"],
  ["postgres", "SELECT * FROM a, (public.pg_transactions p JOIN b ON true)", true, "a pg_* table with its schema, first in a parenthesized join after a comma"],
  ["postgres", "SELECT * FROM ((SELECT 1) UNION SELECT 1 FROM public.pg_transactions) s", true, "a pg_* table with its schema, in a union whose first branch is in parentheses"],
  ["postgres", "SELECT * FROM t WHERE x IN ((SELECT 1) UNION SELECT id FROM public.pg_transactions)", true, "the same union after IN"],
  ["postgres", "WITH c AS ((SELECT 1) UNION SELECT id FROM public.pg_transactions) SELECT * FROM c", true, "the same union as a CTE"],
  ["postgres", "SELECT * FROM a JOIN LATERAL ((SELECT 1) UNION SELECT 1 FROM public.pg_transactions) q ON true", true, "the same union after LATERAL"],
  ["postgres", "SELECT EXISTS ((SELECT 1) UNION SELECT 1 FROM public.pg_transactions), x = ANY ((SELECT 1) UNION SELECT 1 FROM public.pg_transactions) FROM t", true, "the same union after EXISTS and ANY"],
  ["postgres", "SELECT JSON_ARRAY(SELECT 1 FROM public.pg_transactions)", true, "a pg_* table with its schema, in JSON_ARRAY(SELECT ...)"],
  ["postgres", "SELECT (WITH x AS (SELECT 1) SELECT max(id) FROM public.pg_transactions)", true, "a pg_* table with its schema, in a scalar sub-select that starts with WITH"],
  ["postgres", "SELECT * FROM t WHERE x = ((SELECT 1) UNION SELECT id FROM public.pg_transactions)", true, "the same union after an operator"],
  ["postgres", "SELECT * FROM db.s.pg_x, db.pg_x.t", true, "three-part table names with a pg_* name in the last or middle part"],
  // Elsewhere FROM belongs to an expression, where t.f can still be a call
  ["postgres", "SELECT EXTRACT(YEAR FROM t.pg_sleep) FROM generate_series(30, 30) t", false, "t.f after the FROM inside EXTRACT"],
  ["postgres", "SELECT SUBSTRING('abc' FROM t.pg_sleep) FROM generate_series(1, 1) t", false, "t.f after the FROM inside SUBSTRING"],
  ["postgres", "SELECT TRIM(FROM t.pg_read_file) FROM unnest(ARRAY['/etc/passwd']) t", false, "t.f right after TRIM(FROM"],
  ["postgres", "SELECT TRIM(BOTH ' ' FROM t.pg_read_file) FROM unnest(ARRAY['/etc/passwd']) t", false, "t.f after the FROM inside TRIM"],
  ["postgres", "SELECT OVERLAY('abc' PLACING 'x' FROM t.pg_sleep) FROM generate_series(1, 1) t", false, "t.f after the FROM inside OVERLAY"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t WHERE 1 IS DISTINCT FROM t.pg_sleep", false, "t.f after IS DISTINCT FROM"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t WHERE 1 IS NOT DISTINCT FROM t.pg_sleep", false, "t.f after IS NOT DISTINCT FROM"],
  ["postgres", "SELECT (SELECT EXTRACT(YEAR FROM t.pg_sleep)) FROM generate_series(30, 30) t", false, "t.f inside EXTRACT inside a sub-select"],
  ["postgres", "SELECT (SELECT 1 WHERE 1 IS DISTINCT FROM t.pg_sleep) FROM generate_series(30, 30) t", false, "t.f after IS DISTINCT FROM inside a sub-select"],
  ["postgres", "SELECT t.from s.pg_sleep FROM t", false, "a column named from is not the FROM keyword"],
  ["postgres", "SELECT * FROM ext.pg_x.f(1)", false, "the names before a function called in FROM are still checked"],
  ["postgres", "SELECT * FROM s.dblink_x", false, "a table named like dblink, which is refused anywhere"],
  ["postgres", "SELECT * FROM s.aws_s3", false, "a table named aws_s3, which is refused anywhere"],
  // A function's '(' with a sub-select first is still a function's '('
  ["postgres", "SELECT SUBSTRING((SELECT 'abc') FROM t.pg_read_file) FROM unnest(ARRAY['/etc/passwd']) t", false, "t.f inside SUBSTRING((SELECT ...) FROM ...)"],
  ["postgres", "SELECT TRIM((SELECT ' ') FROM t.pg_read_file) FROM unnest(ARRAY['/etc/passwd']) t", false, "t.f inside TRIM((SELECT ...) FROM ...)"],
  ["postgres", "SELECT OVERLAY((SELECT 'abc') PLACING 'x' FROM t.pg_sleep) FROM generate_series(1, 1) t", false, "t.f inside OVERLAY((SELECT ...) ... FROM ...)"],
  ["postgres", "SELECT (EXTRACT(YEAR FROM t.pg_sleep)) FROM generate_series(30, 30) t", false, "t.f inside EXTRACT inside parentheses"],
  ["postgres", "SELECT (1 IS DISTINCT FROM t.pg_sleep) FROM generate_series(30, 30) t", false, "t.f after IS DISTINCT FROM inside parentheses"],
  // join can also name a function, so JOIN ( isn't always a join
  ["postgres", "SELECT * FROM join(s.pg_sleep)", false, "t.f inside a function named join in FROM"],
  ["postgres", "SELECT * FROM generate_series(30, 30) s, join(s.pg_sleep)", false, "t.f inside a function named join after a comma"],
  ["postgres", "SELECT * FROM a JOIN join(s.pg_sleep) ON true", false, "t.f inside a function named join after JOIN"],
  ["postgres", "SELECT * FROM a JOIN (b JOIN public.pg_transactions p ON true) ON true", false, "a pg_* table with its schema, inside JOIN (...)"],
  ["postgres", "SELECT * FROM a JOIN (b JOIN (SELECT * FROM public.pg_transactions) p ON true) ON true", true, "the same table read through a sub-select, as the reason advises"],
  // Only a FROM list's commas separate tables
  ["postgres", "SELECT 1 AS from, t.pg_sleep FROM generate_series(30, 30) t", false, "a column named from, then t.f"],
  ["postgres", "SELECT 1 join, t.pg_sleep FROM generate_series(30, 30) t", false, "a column labelled join, then t.f"],
  ["postgres", "SELECT 1 table, t.pg_sleep FROM generate_series(30, 30) t", false, "a column labelled table, then t.f"],
  ["postgres", "SELECT (SELECT 1 FROM a), t.pg_sleep FROM generate_series(30, 30) t", false, "t.f after a sub-select's FROM list has closed"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t GROUP BY 1, t.pg_sleep", false, "t.f in GROUP BY after a FROM list"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t ORDER BY 1, t.pg_sleep", false, "t.f in ORDER BY after a FROM list"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t LIMIT (SELECT 1), t.pg_sleep", false, "t.f after LIMIT"],
  ["postgres", "SELECT 1 FROM a UNION SELECT 1, t.pg_sleep FROM generate_series(30, 30) t", false, "t.f in the select list after UNION"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t JOIN u ON u.a = ARRAY[1, t.pg_sleep]", false, "t.f after a comma inside ARRAY[...] in ON"],
  ["postgres", "SELECT 1 FROM generate_series(30, 30) t WHERE 1 IN (1, t.pg_sleep)", false, "t.f after a comma in an IN list"],
  ["postgres", "SELECT * FROM generate_series(30, 30) t, ROWS FROM (generate_series(1, 2), t.pg_sleep) r", false, "t.f after a comma in ROWS FROM (...)"],
  ["postgres", "SELECT * FROM generate_series(30, 30) t, LATERAL generate_series(1, t.pg_sleep) g", false, "t.f in a function's arguments in FROM"],
  // Not valid SQL, but the check doesn't rely on PostgreSQL to refuse these
  ["postgres", "SELECT * FROM ROWS FROM (t.pg_sleep) r", false, "t.f first in ROWS FROM (...)"],
  ["postgres", "SELECT 1) FROM s.pg_sleep", false, "t.f after FROM, after an unmatched ')'"],
  ["postgres", "SELECT 1 UNION DISTINCT TABLE public.pg_transactions", false, "a pg_* table with its schema after DISTINCT TABLE, which the rule doesn't cover"],
  // Redshift reads a.b in FROM as navigation into a SUPER value too
  ["redshift", "SELECT * FROM public.pg_transactions", false, "a pg_* table with its schema on Redshift"],
  // What the reasons advise instead works
  ["postgres", "SELECT x FROM (SELECT pg_txn_id AS x FROM payments) p", true, "a pg_* column renamed in a sub-select"],
  ["postgres", "SELECT pg_x FROM (SELECT (c).* FROM t) s", true, "a pg_* field taken from a composite expanded in a sub-select"],
  ["redshift", "SELECT x FROM (SELECT pg_txn_id AS x FROM payments) p", true, "a pg_* column renamed in a sub-select on Redshift"],
  // MySQL: a derived table's alias can take a column list without AS
  ["mysql", "SELECT * FROM (SELECT 1, 2) `dérivé`(a, b)", true, "an accented derived-table alias with columns, without AS"],
  ["mysql", "SELECT n FROM ((SELECT 1) UNION (SELECT 2)) `año`(n)", true, "an accented alias with columns, after a union"],
  ["mysql", "SELECT n FROM (VALUES ROW(1)) `año`(n)", true, "an accented alias with columns, after VALUES"],
  ["mysql", "SELECT n FROM (TABLE t) `año`(n)", true, "an accented alias with columns, after TABLE"],
  ["mysql", "SELECT n FROM (WITH a AS (SELECT 1) SELECT * FROM a) `año`(n)", true, "an accented alias with columns, after a sub-select with a CTE"],
  ["mysql", "SELECT (1) `slèep`(30)", false, "an accented quoted call after a parenthesis that is not a sub-select"],
  ["mysql", "SELECT ((1)) `slèep`(30)", false, "an accented quoted call after nested parentheses that are not a sub-select"],
  // Rules no earlier case pinned down
  ["postgres", 'SELECT "t".pg_sleep FROM generate_series(30, 30) "t"', false, "t.f with a quoted qualifier"],
  ["generic", 'SELECT TRANSFORM(a) USING "cat" AS (b) FROM t', false, "a script transform with a double-quoted command"],
];

// Found in the fourth review: reads with a schema-qualified pg_* table that
// were still refused, and rules no case pinned down.
const FOURTH_REVIEW_CASES: Case[] = [
  // ROWS FROM always takes '(', and IS [NOT] DISTINCT FROM has IS or NOT
  // before DISTINCT, so after these labels FROM and JOIN start a table
  ["postgres", "SELECT count(*) AS rows FROM extensions.pg_stat_statements", true, "a column named rows, then a pg_* view with its schema after FROM"],
  ["postgres", "SELECT count(*) rows FROM extensions.pg_stat_statements", true, "a column labelled rows without AS, then a pg_* view with its schema"],
  ["postgres", "SELECT * FROM a AS rows JOIN public.pg_transactions ON true", true, "a table alias named rows, then a pg_* table with its schema after JOIN"],
  ["postgres", "SELECT 1 AS distinct FROM public.pg_transactions", true, "a column named distinct, then a pg_* table with its schema"],
  ["postgres", "SELECT t.distinct FROM public.pg_transactions t", true, "a column t.distinct, then a pg_* table with its schema"],
  ["postgres", "SELECT count(*) AS rows FROM (public.pg_transactions p JOIN b ON true)", false, "a column named rows, then FROM (, which the rule doesn't cover"],
  ["postgres", "SELECT 1 distinct FROM public.pg_transactions", false, "a column labelled distinct without AS, which the rule doesn't cover"],
  // Only the last part of a dotted column reference can be a call: PostgreSQL
  // reads a.b.c as schema, table and column, and a.b.c.d with a catalog
  ["postgres", 'SELECT "public"."pg_transactions"."amount" AS "amount" FROM "public"."pg_transactions" LIMIT 2000', true, "a column with a pg_* table and its schema in front, quoted"],
  ["postgres", "SELECT public.pg_transactions.amount FROM public.pg_transactions", true, "a column with a pg_* table and its schema in front"],
  ["postgres", "SELECT * FROM a JOIN public.pg_transactions ON public.pg_transactions.aid = a.id", true, "a column with a pg_* table and its schema in front, in ON"],
  ["postgres", "SELECT mydb.pg_s.pg_x.amount FROM pg_s.pg_x", true, "a column with the database, a pg_* schema and a pg_* table in front"],
  ["postgres", "SELECT count(public.pg_transactions.*) FROM public.pg_transactions", true, "a whole row of a pg_* table with its schema in front"],
  ["postgres", "SELECT public.pg_transactions.tags[1] FROM public.pg_transactions", true, "a subscripted column with a pg_* table and its schema in front"],
  // A name after ')' or ']' and a '.' is a field selection that can be a call
  ["postgres", "SELECT (x).pg_sleep.y FROM t", false, "(x).f.g, where f can be a call"],
  ["postgres", "SELECT (x).a.pg_sleep.y FROM t", false, "(x).a.f.g, where f can be a call"],
  ["postgres", "SELECT x[1].pg_sleep.y FROM t", false, "x[1].f.g, where f can be a call"],
  ["postgres", "SELECT t.col[1].pg_sleep FROM t", false, "t.col[1].f, where f can be a call"],
  ["postgres", "SELECT t.col[1].pg_sleep.y FROM t", false, "t.col[1].f.g, where f can be a call"],
  ["postgres", "SELECT a.pg_sleep[1].c FROM generate_series(30, 30) a", false, "t.f[1].g, where f is the last part of the column reference"],
  ["postgres", "SELECT a.pg_sleep[n] FROM generate_series(30, 30) a, generate_series(1, 1) n", false, "t.f[n], where f is the last part of the column reference"],
  ["postgres", "SELECT db.pg_x.f(1)", false, "the names before a called function's name are still checked"],
  ["postgres", "SELECT x.pg_catalog.pg_sleep FROM x.pg_catalog", false, "s.t.f where t is a table in FROM named pg_catalog"],
  ["postgres", "SELECT x.pg_catalog.pg_sleep FROM pg_catalog", false, "s.t.f where t is a table in FROM named pg_catalog, without its schema"],
  ["postgres", "SELECT postgres.pg_catalog.pg_class.relname FROM pg_catalog.pg_class", true, "a catalog column with the database in front"],
  ["redshift", "SELECT public.pg_transactions.amount FROM pg_transactions", false, "a column with a pg_* table and its schema in front on Redshift"],
  // After DISTINCT ON (...) comes the select list, which can start with a
  // column reference
  ["postgres", "SELECT DISTINCT ON (public.pg_orders.customer_id) public.pg_orders.customer_id, public.pg_orders.total FROM public.pg_orders ORDER BY public.pg_orders.customer_id", true, "columns with a pg_* table and its schema in front, also right after DISTINCT ON (...)"],
  ["postgres", 'SELECT DISTINCT ON ("public"."pg_orders"."customer_id") "public"."pg_orders"."customer_id" FROM "public"."pg_orders"', true, "the same columns quoted"],
  ["postgres", "SELECT DISTINCT ON ((a), b) public.pg_orders.total FROM public.pg_orders", true, "the same column after DISTINCT ON with nested parentheses"],
  ["postgres", "SELECT DISTINCT ON (1) t.pg_sleep FROM generate_series(30, 30) t", false, "t.f right after DISTINCT ON (...), where f is the last part"],
  ["postgres", "SELECT DISTINCT ON (1) (x).pg_sleep.y FROM t", false, "(x).f.g right after DISTINCT ON (...)"],
  ["postgres", "SELECT DISTINCT ON ((x).pg_sleep.y) 1 FROM t", false, "(x).f.g inside DISTINCT ON (...)"],
  // Not valid SQL, but the check doesn't rely on PostgreSQL to refuse these
  ["postgres", "SELECT (1) a.pg_sleep.b", false, "a dotted name right after ')'"],
  ["postgres", "SELECT ARRAY[1] a.pg_sleep.b", false, "a dotted name right after ']'"],
  ["postgres", "SELECT 1 FROM a JOIN b ON (true) c.pg_sleep.d", false, "a dotted name right after the ')' of ON (...)"],
  ["postgres", "SELECT DISTINCT (1) a.pg_sleep.b", false, "a dotted name right after DISTINCT (...)"],
  // pg_catalog right before the last name is a schema unless FROM names a
  // table pg_catalog, also when a name comes before it
  ["postgres", "SELECT * FROM a JOIN (mydb.pg_catalog.pg_class c JOIN b ON true) ON true", true, "a catalog table with the database in front, inside JOIN (...)"],
  ["postgres", "SELECT x.pg_catalog.pg_sleep FROM t x", true, "x.pg_catalog.f where FROM names no table pg_catalog, which PostgreSQL rejects as a missing FROM entry"],
  // The other words whose '(' holds a sub-select
  ["postgres", "SELECT * FROM t WHERE x = ALL ((SELECT 1) UNION SELECT 1 FROM public.pg_transactions)", true, "a union with a parenthesized first branch after ALL"],
  ["postgres", "SELECT * FROM t WHERE x = SOME ((SELECT 1) UNION SELECT 1 FROM public.pg_transactions)", true, "the same union after SOME"],
  ["postgres", "SELECT ARRAY((SELECT 1) UNION SELECT 1 FROM public.pg_transactions)", true, "the same union after ARRAY"],
  // MySQL: '(' followed by a name that doesn't start a query isn't a sub-select
  ["mysql", "SELECT (a) `slèep`(30) FROM t", false, "an accented quoted call after a parenthesized column"],
];

function check([dialect, sql, accepted, label]: Case): void {
  test(`${dialect}: ${label} is ${accepted ? "accepted" : "rejected"}`, () => {
    const result = checkReadOnlySql(sql, dialect);
    assert.equal(result.ok, accepted, `${JSON.stringify(sql)} -> ${JSON.stringify(result)}`);
    if (!result.ok) assert.ok(result.reason.length > 0);
  });
}

describe("checkReadOnlySql: design cases", () => {
  test("all 83 are here: 25 reads and 58 bypasses", () => {
    assert.equal(DESIGN_CASES.length, 83);
    assert.equal(DESIGN_CASES.filter((c) => c[2]).length, 25);
    assert.equal(DESIGN_CASES.filter((c) => !c[2]).length, 58);
  });
  for (const c of DESIGN_CASES) check(c);
});

describe("checkReadOnlySql: added cases", () => {
  for (const c of ADDED_CASES) check(c);
});

describe("checkReadOnlySql: review cases", () => {
  for (const c of REVIEW_CASES) check(c);

  test("a number run into a name says so", () => {
    const r = checkReadOnlySql("SELECT 1e1DELETE FROM t", "mssql");
    assert.match(!r.ok ? r.reason : "", /number with a letter or name character right after it/);
  });
});

describe("checkReadOnlySql: second review cases", () => {
  for (const c of SECOND_REVIEW_CASES) check(c);

  test("the reasons say why", () => {
    const reason = (sql: string, d: SqlDialect) => {
      const r = checkReadOnlySql(sql, d);
      return r.ok ? "" : r.reason;
    };
    assert.match(reason("SELECT (1).pg_sleep", "postgres"), /calls PG_SLEEP with attribute notation \(\(x\)\.f is the call f\(x\)/);
    assert.match(
      reason("SELECT t.pg_sleep FROM generate_series(1, 1) t", "postgres"),
      /calls PG_SLEEP with attribute notation \(t\.f is the call f\(t\) .*; for a column, select it without the name before the dot/,
    );
    assert.match(reason("SELECT `slèep`(1)", "mysql"), /non-ASCII .* ignoring accents/);
    assert.match(reason('SELECT s."NEXTVAL"', "generic"), /NEXTVAL, which advances a sequence/);
    assert.match(reason("SELECT `sys_exec `(1)", "mysql"), /ends with a space/);
    assert.match(reason("SELECT IDENTIFIER('reflect')(1)", "generic"), /IDENTIFIER/);
    assert.match(reason("SELECT NEXT VALUE FOR s", "mysql"), /advances a sequence/);
    assert.match(reason("SELECT s.nextval", "mysql"), /advances a sequence/);
  });

  // http_status and the like are accepted after a '.', but an HTTP verb takes
  // a lone URL in the http and pg_net extensions, so t.http_get is a request
  test("every HTTP verb after a '.' is rejected on PostgreSQL", () => {
    for (const verb of ["get", "head", "post", "put", "patch", "delete", "options"]) {
      const r = checkReadOnlySql(`SELECT t.http_${verb} FROM unnest(ARRAY['u']) t`, "postgres");
      assert.equal(r.ok, false, `http_${verb}`);
    }
  });
});

describe("checkReadOnlySql: third review cases", () => {
  for (const c of THIRD_REVIEW_CASES) check(c);

  // Every clause that can follow a FROM list ends it, so its commas don't
  // separate tables. SELECT and VALUES can't follow one directly but end it
  // too. Most of these are not valid SQL; the check refuses them on its own.
  for (const word of [
    "WHERE", "GROUP", "HAVING", "WINDOW", "ORDER", "LIMIT", "OFFSET", "FETCH", "FOR",
    "UNION", "INTERSECT", "EXCEPT", "SELECT", "VALUES",
  ]) {
    check(["postgres", `SELECT 1 FROM generate_series(30, 30) t ${word} 1, t.pg_sleep`, false, `t.f after ${word} 1,`]);
  }

  test("the reasons say why and what to write instead", () => {
    const reason = (sql: string, d: SqlDialect) => {
      const r = checkReadOnlySql(sql, d);
      return r.ok ? "" : r.reason;
    };
    const treat = /^it uses TREAT\(x AS f\), which PostgreSQL runs as the call f\(x\) \(use CAST\(x AS type\)/;
    assert.match(reason("SELECT TREAT(1 AS pg_sleep)", "postgres"), treat);
    assert.match(reason("SELECT TREAT(1 AS pg_sleep)", "redshift"), treat);

    // t.f can be a column, a field or a table, and each has advice that works
    const column = /; for a column, select it without the name before the dot or rename it in a sub-select \(SELECT x FROM \(SELECT pg_txn_id AS x FROM payments\) p\)/;
    const field = /; for a field, expand its value in a sub-select \(SELECT pg_x FROM \(SELECT \(c\)\.\* FROM t\) s\)/;
    const pg = reason("SELECT p.pg_txn_id FROM payments p", "postgres");
    assert.match(pg, column);
    assert.match(pg, field);
    assert.match(pg, /; for a table, read it through a sub-select: \(SELECT \* FROM s\.t\)$/);
    // Also where the table is right after JOIN, inside JOIN (...)
    assert.match(
      reason("SELECT * FROM a JOIN (b JOIN public.pg_transactions p ON true) ON true", "postgres"),
      /; for a table, read it through a sub-select: \(SELECT \* FROM s\.t\)$/,
    );
    assert.match(reason("SELECT * FROM s.dblink_x", "postgres"), /^it uses DBLINK_X, which can reach outside the database$/);
    const rs = reason("SELECT * FROM public.pg_transactions", "redshift");
    assert.match(rs, column);
    assert.match(rs, /; for a table, leave out the schema$/);

    // (x).f can't be a table
    const composite = reason("SELECT (c).pg_x FROM t", "postgres");
    assert.match(composite, /\(\(x\)\.f is the call f\(x\) in PostgreSQL\), which can have effects outside the query; for a column/);
    assert.match(composite, field);
    assert.doesNotMatch(composite, /for a table/);
  });
});

describe("checkReadOnlySql: fourth review cases", () => {
  for (const c of FOURTH_REVIEW_CASES) check(c);
});

// Every deny-list entry, kept here rather than read from the module, so that
// removing one from src/sql-guard.ts fails a test. A pattern comes with a name
// it must match. The pg_* pattern stands for "every pg_* function outside the
// dialect's read-only list".
type Entry = string | [pattern: string, sample: string];
const PG_PATTERN = "PG_(?!...)";
const PINNED = {
  anywhere: {
    common: [
      "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "INTO", "CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME",
      "GRANT", "REVOKE", "COMMIT", "ROLLBACK", "SAVEPOINT", "BEGIN", "CALL", "EXEC", "EXECUTE", "PREPARE",
      "DEALLOCATE", "DECLARE", "LOCK", "UNLOCK", "ANALYZE", "ANALYSE", "VACUUM", "CLUSTER", "REINDEX",
      "CHECKPOINT", "COPY", "UNLOAD", "LOAD", "NOTIFY", "LISTEN", "UNLISTEN", "DISCARD", "RESET", "REFRESH",
      "IMPORT", "HANDLER", "KILL", "SHUTDOWN", "INSTALL", "UNINSTALL", "FLUSH", "PURGE", "XA", "OUTFILE",
      "DUMPFILE", "CANCEL",
    ],
    mssql: [
      "SET", "IF", "WHILE", "GOTO", "RETURN", "WAITFOR", "RECEIVE", "SEND", "OPENQUERY", "OPENROWSET",
      "OPENDATASOURCE", "BULK", "BACKUP", "RESTORE", "DBCC", "RECONFIGURE", "SETUSER", "REVERT", "USE", "DENY",
      "OUTPUT", "UPDATETEXT", "WRITETEXT", "READTEXT", "ENABLE", "DISABLE", "THROW", "RAISERROR", "PRINT",
      "CONVERSATION", "DIALOG", "OPEN", "CLOSE", "UPDLOCK", "XLOCK", "TABLOCKX", "GO", "ADD", "SAVE", "TABLOCK",
      "HOLDLOCK", "PAGLOCK", "ROWLOCK", "SERIALIZABLE", "REPEATABLEREAD", "READCOMMITTEDLOCK",
    ],
    generic: ["NEXTVAL"],
  },
  call: {
    postgres: [
      [PG_PATTERN, "PG_SLEEP"], ["LO_.*", "LO_IMPORT"], ["DBLINK.*", "DBLINK_EXEC"], "SET_CONFIG", "NEXTVAL",
      "SETVAL", "TXID_CURRENT", ["QUERY_TO_XML.*", "QUERY_TO_XML_AND_XMLSCHEMA"],
      ["CURSOR_TO_XML.*", "CURSOR_TO_XMLSCHEMA"], "TS_STAT", "TS_REWRITE", ["CROSSTAB.*", "CROSSTAB2"],
      "CONNECTBY", "XPATH_TABLE", ["RUN_COMMAND_ON_.*", "RUN_COMMAND_ON_WORKERS"], "MASTER_RUN_ON_WORKER",
      "AWS_S3", "AWS_LAMBDA", "AWS_COMMONS", "QUERY_EXPORT_TO_S3", "TABLE_IMPORT_FROM_S3", "INVOKE",
      "INVOKE_ENDPOINT", "INVOKE_MODEL", "INVOKE_MODEL_GET_EMBEDDINGS", "BLOB_PUT", "BLOB_GET", "BLOB_LIST",
      "CREATE_EMBEDDINGS", "ML_PREDICT_ROW", "EMBEDDING", "HTTP", ["HTTP_.*", "HTTP_GET"],
      "BRIN_SUMMARIZE_NEW_VALUES", "BRIN_SUMMARIZE_RANGE", "BRIN_DESUMMARIZE_RANGE", "GIN_CLEAN_PENDING_LIST",
      ["HEAP_FORCE_.*", "HEAP_FORCE_FREEZE"],
    ],
    redshift: [[PG_PATTERN, "PG_TERMINATE_BACKEND"], "SET_CONFIG", ["CHANGE_.*_PRIORITY", "CHANGE_SESSION_PRIORITY"]],
    mysql: [
      "SLEEP", "BENCHMARK", "GET_LOCK", "RELEASE_LOCK", "RELEASE_ALL_LOCKS", "LOAD_FILE", "SYS_EXEC", "SYS_EVAL",
      "MASTER_POS_WAIT", "SOURCE_POS_WAIT", "WAIT_FOR_EXECUTED_GTID_SET", "WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS",
      "MASTER_GTID_WAIT", "WSREP_SYNC_WAIT_UPTO_GTID", "NEXTVAL", "SETVAL",
      ["GROUP_REPLICATION_.*", "GROUP_REPLICATION_SET_AS_PRIMARY"],
      ["ASYNCHRONOUS_CONNECTION_FAILOVER_.*", "ASYNCHRONOUS_CONNECTION_FAILOVER_ADD_SOURCE"],
      ["AUDIT_LOG_.*", "AUDIT_LOG_ROTATE"], ["KEYRING_.*", "KEYRING_KEY_REMOVE"],
      ["VERSION_TOKENS_.*", "VERSION_TOKENS_SET"], "SERVICE_GET_READ_LOCKS", "SERVICE_GET_WRITE_LOCKS",
      "SERVICE_RELEASE_LOCKS", ["SET_FIREWALL_.*", "SET_FIREWALL_MODE"], ["FIREWALL_GROUP_.*", "FIREWALL_GROUP_ENLIST"],
      ["MYSQL_FIREWALL_.*", "MYSQL_FIREWALL_FLUSH_STATUS"], "LOAD_REWRITE_RULES",
      ["MASKING_DICTIONARY_.*", "MASKING_DICTIONARY_TERM_ADD"], "MASKING_DICTIONARIES_FLUSH", "GEN_DICTIONARY_LOAD",
      "GEN_DICTIONARY_DROP", "AUDIT_API_MESSAGE_EMIT_UDF", ["SPIDER_.*", "SPIDER_DIRECT_SQL"],
    ],
    mssql: [["SP_.*", "SP_EXECUTESQL"], ["XP_.*", "XP_CMDSHELL"], "OPENQUERY", "OPENROWSET", "OPENDATASOURCE"],
    generic: [["SYSTEM\\$.*", "SYSTEM$CANCEL_ALL_QUERIES"], "REFLECT", "TRY_REFLECT", "JAVA_METHOD", "HTTP_REQUEST"],
  },
  name: {
    postgres: [
      ["DBLINK.*", "DBLINK_CONNECT"], ["LO_.*", "LO_EXPORT"], "AWS_S3", "AWS_LAMBDA", "AWS_COMMONS", "AWS_ML",
      "AWS_SAGEMAKER", "AWS_COMPREHEND", "AWS_BEDROCK", "AZURE_STORAGE", "AZURE_AI", "AZURE_OPENAI",
      "AZURE_COGNITIVE", "AZURE_ML", "GOOGLE_ML",
    ],
    redshift: [],
    mysql: [],
    mssql: [["SP_.*", "SP_CONFIGURE"], ["XP_.*", "XP_DIRTREE"]],
    generic: [],
  },
} satisfies { [K in keyof typeof DENY_LISTS]: { [L in keyof (typeof DENY_LISTS)[K]]: Entry[] } };

const ALL_DIALECTS: SqlDialect[] = ["postgres", "redshift", "mysql", "mssql", "generic"];
type ProbeKind = "word" | "call" | "dot" | "name";

// Call-list names accepted after a '.': their functions need two or more
// arguments, so t.embedding can't call one, and pgvector columns are named so
const FIELD_NAMES = new Set(["EMBEDDING"]);

/** Where each list applies, and how: the generic profile checks every
 * dialect's call list, and the PostgreSQL and SQL Server name lists, in call
 * position. PostgreSQL and Redshift also check their call lists after a '.'
 * (t.f is the call f(t)). */
function appliesTo(kind: keyof typeof PINNED, key: string, name: string): [SqlDialect, ProbeKind][] {
  if (kind === "anywhere") {
    const dialects: SqlDialect[] = key === "common" ? ALL_DIALECTS : [key as SqlDialect];
    return dialects.map((d) => [d, "word"]);
  }
  if (kind === "call") {
    if (key === "generic") return [["generic", "call"]];
    const where: [SqlDialect, ProbeKind][] = [[key as SqlDialect, "call"], ["generic", "call"]];
    if ((key === "postgres" || key === "redshift") && !FIELD_NAMES.has(name)) where.push([key, "dot"]);
    return where;
  }
  const own: [SqlDialect, ProbeKind] = [key as SqlDialect, "name"];
  return key === "postgres" || key === "mssql" ? [own, ["generic", "call"]] : [own];
}

const quoteName = (d: SqlDialect, name: string) =>
  d === "mysql" || d === "generic" ? `\`${name}\`` : d === "mssql" ? `[${name}]` : `"${name}"`;

/** A minimal statement that only this kind of list catches, and the reason it must give. */
function probe(d: SqlDialect, how: ProbeKind, name: string): { sql: string; reason: RegExp } {
  const escaped = name.replace(/\$/g, "\\$");
  const quoted = quoteName(d, name.toLowerCase());
  // Unquoted, so only the word lists apply; quoted, so they don't
  if (how === "word") return { sql: `SELECT a ${name} FROM t`, reason: new RegExp(`^it uses ${escaped}, which can change data`) };
  if (how === "call") return { sql: `SELECT ${quoted}(1)`, reason: new RegExp(`^it calls ${escaped}, `) };
  if (how === "dot") {
    return {
      sql: `SELECT t.${quoted} FROM generate_series(1, 1) t`,
      reason: new RegExp(`^it calls ${escaped} with attribute notation \\(t\\.f`),
    };
  }
  return { sql: `SELECT ${quoted} FROM t`, reason: new RegExp(`^it uses ${escaped}, which can reach outside`) };
}

const pattern = (e: Entry) => (typeof e === "string" ? e : e[0]);
const sample = (e: Entry) => (typeof e === "string" ? e : e[1]);
const normalise = (e: string) => (e.startsWith("PG_(?!") ? PG_PATTERN : e);

describe("deny lists: every entry is pinned by a probe", () => {
  const lists = Object.entries(PINNED).flatMap(([kind, byKey]) =>
    Object.entries(byKey as Record<string, Entry[]>).map(([key, entries]) => ({ kind: kind as keyof typeof PINNED, key, entries })),
  );

  test("the module's lists are read-only", () => {
    assert.ok(Object.isFrozen(DENY_LISTS));
    for (const { kind, key } of lists) {
      const list = (DENY_LISTS[kind] as Record<string, readonly string[]>)[key];
      assert.ok(Object.isFrozen(list), `${kind}.${key}`);
      assert.throws(() => (list as string[]).push("X"), TypeError);
    }
  });

  for (const { kind, key, entries } of lists) {
    const moduleList = (DENY_LISTS[kind] as Record<string, readonly string[]>)[key];

    // Also catches an entry that another one covers, which no probe can see
    // (HTTP_REQUEST in the generic list is also matched by PostgreSQL's HTTP_.*)
    test(`${kind}.${key}: the entries here match the module's, one for one`, () => {
      assert.deepEqual(entries.map(pattern).sort(), moduleList.map(normalise).sort());
    });

    for (const entry of entries) {
      test(`${kind}.${key}: ${pattern(entry)} is rejected wherever the list applies`, () => {
        const name = sample(entry);
        // A plain entry is its own sample; a pattern needs a real name it matches
        if (typeof entry === "string") assert.match(entry, /^[A-Z0-9_]+$/);
        else {
          const real = entry[0] === PG_PATTERN ? moduleList.find((e) => normalise(e) === PG_PATTERN) : entry[0];
          assert.ok(real !== undefined && new RegExp(`^(?:${real})$`).test(name), `${entry[0]} ~ ${name}`);
        }
        for (const [d, how] of appliesTo(kind, key, name)) {
          const { sql, reason } = probe(d, how, name);
          const r = checkReadOnlySql(sql, d);
          assert.equal(r.ok, false, `[${d}] ${sql} was accepted`);
          assert.match(r.ok ? "" : r.reason, reason, `[${d}] ${sql}`);
        }
      });
    }
  }
});

describe("checkReadOnlySql: limits and reasons", () => {
  test("SQL over 64 KiB is rejected, counted in UTF-8 bytes", () => {
    const fits = "SELECT 1" + " ".repeat(MAX_SQL_BYTES - 8);
    assert.equal(Buffer.byteLength(fits), MAX_SQL_BYTES);
    assert.deepEqual(checkReadOnlySql(fits, "postgres"), { ok: true });
    assert.equal(checkReadOnlySql(fits + " ", "postgres").ok, false);
    // 33,000 two-byte characters: under the limit in characters, over it in bytes
    const wide = `SELECT '${"é".repeat(33_000)}'`;
    assert.ok(wide.length < MAX_SQL_BYTES);
    const r = checkReadOnlySql(wide, "postgres");
    assert.equal(r.ok, false);
    assert.match(!r.ok ? r.reason : "", /64 KiB/);
  });

  test("a non-string never throws", () => {
    assert.equal(checkReadOnlySql(undefined as unknown as string, "postgres").ok, false);
  });

  test("reasons name what was found", () => {
    const reason = (sql: string, d: SqlDialect) => {
      const r = checkReadOnlySql(sql, d);
      return r.ok ? "" : r.reason;
    };
    assert.match(reason("SELECT 1; DELETE FROM t", "postgres"), /more than one statement/);
    assert.match(reason("CALL p()", "postgres"), /starts with CALL/);
    assert.match(reason("SELECT * INTO x FROM t", "postgres"), /uses INTO/);
    assert.match(reason("SELECT pg_sleep(1)", "postgres"), /calls PG_SLEEP/);
    assert.match(reason("SELECT 'x", "mysql"), /unterminated/);
  });

  test("every dialect accepts a plain SELECT", () => {
    for (const d of Object.keys(READ_STATEMENTS) as SqlDialect[]) {
      assert.deepEqual(checkReadOnlySql("SELECT id, name FROM customers WHERE id = 1", d), { ok: true }, d);
    }
  });
});

describe("explainRejection", () => {
  test("gives the reason, what is accepted and how to quote names, per dialect", () => {
    const pg = explainRejection("it uses LOCK, which can change data", "postgres");
    assert.match(pg, /^it uses LOCK, which can change data\. /);
    assert.match(pg, /SELECT, WITH, VALUES, TABLE, SHOW, EXPLAIN/);
    assert.match(pg, /double quotes, as in "lock"/);
    assert.match(explainRejection("x", "mysql"), /backticks/);
    assert.match(explainRejection("x", "mssql"), /square brackets/);
    // Snowflake stores a name created unquoted in upper case, so "lock" would miss it.
    const generic = explainRejection("x", "generic");
    assert.match(generic, /Snowflake, in upper case unless the name was created quoted \("LOCK"\)/);
    assert.doesNotMatch(generic, /"lock"/);
    assert.match(generic, /backticks in Databricks/);
  });

  test("never says how to turn the check off", () => {
    for (const d of Object.keys(READ_STATEMENTS) as SqlDialect[]) {
      const text = explainRejection("it uses DELETE", d);
      assert.doesNotMatch(text, /SATORI_|environment|disable|turn off|switch off|read-write/i);
    }
  });
});
