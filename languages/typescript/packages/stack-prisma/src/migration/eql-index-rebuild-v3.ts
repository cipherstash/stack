/**
 * SQL that keeps a customer's indexes through an EQL upgrade.
 *
 * ## Why an upgrade needs this
 *
 * The EQL install bundle drops the `eql_v3` and `eql_v3_internal` schemas
 * with `CASCADE` and creates them again. Encrypted data is safe, because
 * every column type is a `public.eql_v3_*` domain. But PostgreSQL also drops
 * each customer object that depends on a function in those schemas.
 *
 * The usual object is an index on an encrypted column, such as
 * `CREATE INDEX ... ON users (eql_v3.eq_term(email))`. Without the SQL here,
 * an upgrade removes that index. Prisma 8 then finds that the database does
 * not match the contract, and rolls the migration back.
 *
 * ## The two steps
 *
 * An upgrade migration runs three `execute` steps in this order:
 *
 *   1. {@link CAPTURE_EQL_DEPENDENT_INDEXES_SQL}
 *   2. the EQL install bundle
 *   3. {@link REBUILD_CAPTURED_EQL_INDEXES_SQL}
 *
 * Step 1 finds every object outside the two EQL schemas that depends on
 * them. It writes one row for each object to a temporary table. It then
 * stops the migration if any object is not an ordinary index. A view, a
 * policy, a constraint, a trigger, or a generated column cannot be rebuilt
 * from the catalog alone, so the upgrade must not drop one.
 *
 * Step 3 creates each recorded index again from its `pg_get_indexdef`
 * definition. It restores the index's comment, statistics targets,
 * `CLUSTER` mark, and replica identity. It runs `ANALYZE` on each table.
 * It then checks that every recorded index exists with the same definition,
 * and stops the migration if one does not.
 *
 * ## What the steps depend on
 *
 * Prisma's runner sends every step of a `prisma db migrate` on one
 * connection, inside one transaction. The temporary table is
 * `ON COMMIT DROP`, so it lasts exactly that long. If a step fails, the
 * transaction rolls back, and the database keeps the old EQL and the old
 * indexes.
 *
 * Both steps set `search_path` to `pg_catalog` while they read or run a
 * definition, and restore it afterwards. With only `pg_catalog` on the path,
 * `pg_get_indexdef` writes every other name with its schema. The definition
 * then means the same thing whatever path the connection has.
 *
 * `CREATE INDEX` inside a transaction blocks writes to the table until the
 * migration commits. A large table makes the migration slow.
 *
 * ## Where the dependency query comes from
 *
 * The query is the one `stash eql upgrade` uses. It is in
 * `languages/typescript/packages/cli/src/installer/derived-search-index-restoration.ts`.
 * The CLI runs the query from TypeScript and rebuilds from TypeScript. A
 * migration can only run SQL, so the steps here do the same work in
 * PL/pgSQL.
 *
 * The two copies do not need to stay equal. An emitted migration stores the
 * SQL in its `ops.json`, and a published `ops.json` never changes. A fix to
 * the query goes into the next upgrade migration.
 */

/** The temporary table that carries the recorded indexes from step 1 to step 3. */
export const EQL_INDEX_CAPTURE_TABLE = 'cipherstash_eql_index_capture'

/**
 * Every object outside `eql_v3` and `eql_v3_internal` that depends on those
 * schemas. `dependency_kind` is `index` for an ordinary index, which step 3
 * can rebuild, and `unsafe` for anything else.
 *
 * A partitioned index and an index attached to one are `unsafe`. Their
 * attachments are not in `pg_get_indexdef`.
 */
const EQL_DEPENDENCIES_SQL = `
WITH RECURSIVE
eql_roots(classid, objid, objsubid) AS (
  SELECT 'pg_catalog.pg_namespace'::regclass, n.oid, 0
  FROM pg_catalog.pg_namespace n
  WHERE n.nspname IN ('eql_v3', 'eql_v3_internal')
  UNION ALL
  SELECT 'pg_catalog.pg_proc'::regclass, p.oid, 0
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname IN ('eql_v3', 'eql_v3_internal')
  UNION ALL
  SELECT 'pg_catalog.pg_type'::regclass, t.oid, 0
  FROM pg_catalog.pg_type t
  JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
  WHERE n.nspname IN ('eql_v3', 'eql_v3_internal')
  UNION ALL
  SELECT 'pg_catalog.pg_operator'::regclass, o.oid, 0
  FROM pg_catalog.pg_operator o
  JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
  WHERE n.nspname IN ('eql_v3', 'eql_v3_internal')
  UNION ALL
  SELECT 'pg_catalog.pg_opclass'::regclass, o.oid, 0
  FROM pg_catalog.pg_opclass o
  JOIN pg_catalog.pg_namespace n ON n.oid = o.opcnamespace
  WHERE n.nspname IN ('eql_v3', 'eql_v3_internal')
  UNION ALL
  SELECT 'pg_catalog.pg_opfamily'::regclass, o.oid, 0
  FROM pg_catalog.pg_opfamily o
  JOIN pg_catalog.pg_namespace n ON n.oid = o.opfnamespace
  WHERE n.nspname IN ('eql_v3', 'eql_v3_internal')
),
-- A view depends on an EQL function through its rewrite rule, and pg_depend
-- has no edge from that rule to the view. The second branch adds the edge,
-- so the report names the view and every view built on it.
dependency_edges(refclassid, refobjid, refobjsubid, classid, objid, objsubid) AS (
  SELECT d.refclassid, d.refobjid, d.refobjsubid, d.classid, d.objid, d.objsubid
  FROM pg_catalog.pg_depend d
  UNION ALL
  SELECT 'pg_catalog.pg_rewrite'::regclass, rewrite_rule.oid, 0,
         'pg_catalog.pg_class'::regclass, view_class.oid, 0
  FROM pg_catalog.pg_rewrite rewrite_rule
  JOIN pg_catalog.pg_class view_class ON view_class.oid = rewrite_rule.ev_class
  WHERE view_class.relkind IN ('v', 'm')
),
dependants(classid, objid, objsubid) AS (
  SELECT classid, objid, objsubid FROM eql_roots
  UNION
  SELECT e.classid, e.objid, e.objsubid
  FROM dependency_edges e
  JOIN dependants parent
    ON e.refclassid = parent.classid
   AND e.refobjid = parent.objid
   AND (parent.objsubid = 0 OR e.refobjsubid = parent.objsubid)
),
external_dependants AS (
  SELECT d.classid, d.objid, d.objsubid
  FROM dependants d
  WHERE NOT EXISTS (
    SELECT 1 FROM eql_roots r
    WHERE r.classid = d.classid
      AND r.objid = d.objid
      AND r.objsubid = d.objsubid
  )
  -- An object in an EQL schema belongs to the bundle, however it was reached.
  AND COALESCE(
    (pg_catalog.pg_identify_object(d.classid, d.objid, d.objsubid)).schema,
    ''
  ) NOT IN ('eql_v3', 'eql_v3_internal')
  -- A relation brings its row type and that type's array type. Report the
  -- relation once.
  AND NOT (
    d.classid = 'pg_catalog.pg_type'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_type shadow
      LEFT JOIN pg_catalog.pg_type element ON element.oid = shadow.typelem
      WHERE shadow.oid = d.objid
        AND COALESCE(element.typrelid, shadow.typrelid) <> 0
    )
  )
  -- The view is reported, so its rewrite rule is not.
  AND NOT (
    d.classid = 'pg_catalog.pg_rewrite'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_rewrite rewrite_rule
      JOIN pg_catalog.pg_class view_class ON view_class.oid = rewrite_rule.ev_class
      WHERE rewrite_rule.oid = d.objid
        AND view_class.relkind IN ('v', 'm')
    )
  )
  -- The view is reported, so its columns are not.
  AND NOT (
    d.classid = 'pg_catalog.pg_class'::regclass
    AND d.objsubid <> 0
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_class view_class
      WHERE view_class.oid = d.objid
        AND view_class.relkind IN ('v', 'm')
    )
  )
  -- The bundle owns the constraints on its own domains.
  AND NOT (
    d.classid = 'pg_catalog.pg_constraint'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_constraint con
      JOIN pg_catalog.pg_type typ ON typ.oid = con.contypid
      JOIN pg_catalog.pg_namespace n ON n.oid = typ.typnamespace
      WHERE con.oid = d.objid
        AND (
          n.nspname IN ('eql_v3', 'eql_v3_internal')
          OR (
            con.conname = 'eql_ore_unavailable'
            AND n.nspname = 'public'
            AND typ.typname LIKE 'eql\\_v3\\_%' ESCAPE '\\'
          )
        )
    )
  )
  AND NOT (
    d.classid = 'pg_catalog.pg_proc'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_proc proc
      JOIN pg_catalog.pg_namespace n ON n.oid = proc.pronamespace
      WHERE proc.oid = d.objid
        AND n.nspname IN ('eql_v3', 'eql_v3_internal')
    )
  )
  AND NOT (
    d.classid = 'pg_catalog.pg_class'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_class class
      JOIN pg_catalog.pg_namespace n ON n.oid = class.relnamespace
      WHERE class.oid = d.objid
        AND n.nspname IN ('eql_v3', 'eql_v3_internal')
    )
  )
  -- EQL puts its operators in public and implements them with functions in
  -- an EQL schema. The bundle creates them again.
  AND NOT (
    d.classid = 'pg_catalog.pg_operator'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_operator operator
      JOIN pg_catalog.pg_namespace operator_namespace
        ON operator_namespace.oid = operator.oprnamespace
      JOIN pg_catalog.pg_proc implementation
        ON implementation.oid = operator.oprcode
      JOIN pg_catalog.pg_namespace implementation_namespace
        ON implementation_namespace.oid = implementation.pronamespace
      WHERE operator.oid = d.objid
        AND operator_namespace.nspname = 'public'
        AND implementation_namespace.nspname IN ('eql_v3', 'eql_v3_internal')
    )
  )
  -- The same holds for EQL's casts.
  AND NOT (
    d.classid = 'pg_catalog.pg_cast'::regclass
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_cast cast_row
      JOIN pg_catalog.pg_proc implementation
        ON implementation.oid = cast_row.castfunc
      JOIN pg_catalog.pg_namespace implementation_namespace
        ON implementation_namespace.oid = implementation.pronamespace
      WHERE cast_row.oid = d.objid
        AND implementation_namespace.nspname IN ('eql_v3', 'eql_v3_internal')
    )
  )
  -- pg_amop and pg_amproc rows have no schema. Their operator family has one.
  AND NOT (
    d.classid IN (
      'pg_catalog.pg_amop'::regclass,
      'pg_catalog.pg_amproc'::regclass
    )
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_opfamily family
      JOIN pg_catalog.pg_namespace n ON n.oid = family.opfnamespace
      WHERE family.oid = CASE
        WHEN d.classid = 'pg_catalog.pg_amop'::regclass
          THEN (SELECT amopfamily FROM pg_catalog.pg_amop WHERE oid = d.objid)
        ELSE (SELECT amprocfamily FROM pg_catalog.pg_amproc WHERE oid = d.objid)
      END
      AND n.nspname IN ('eql_v3', 'eql_v3_internal')
    )
  )
),
classified AS (
  SELECT
    e.classid,
    e.objid,
    e.objsubid,
    COALESCE(
      e.classid = 'pg_catalog.pg_class'::regclass
        AND index_class.relkind = 'i'
        AND index_partition.inhrelid IS NULL,
      false
    ) AS is_index,
    index_class.oid AS index_oid,
    index_class.relname AS index_name,
    index_namespace.nspname AS index_schema,
    index_meta.indisvalid,
    index_meta.indisready,
    index_meta.indisclustered,
    index_meta.indisreplident,
    table_class.relname AS table_name,
    table_namespace.nspname AS table_schema
  FROM external_dependants e
  LEFT JOIN pg_catalog.pg_class index_class
    ON e.classid = 'pg_catalog.pg_class'::regclass AND index_class.oid = e.objid
  LEFT JOIN pg_catalog.pg_inherits index_partition
    ON index_partition.inhrelid = index_class.oid
  LEFT JOIN pg_catalog.pg_namespace index_namespace
    ON index_namespace.oid = index_class.relnamespace
  LEFT JOIN pg_catalog.pg_index index_meta ON index_meta.indexrelid = index_class.oid
  LEFT JOIN pg_catalog.pg_class table_class ON table_class.oid = index_meta.indrelid
  LEFT JOIN pg_catalog.pg_namespace table_namespace
    ON table_namespace.oid = table_class.relnamespace
)
SELECT DISTINCT
  CASE WHEN c.is_index THEN 'index' ELSE 'unsafe' END AS dependency_kind,
  CASE
    WHEN c.is_index THEN pg_catalog.format('%I.%I', c.index_schema, c.index_name)
    ELSE COALESCE(
      (pg_catalog.pg_identify_object(c.classid, c.objid, c.objsubid)).type
        || ' '
        || (pg_catalog.pg_identify_object(c.classid, c.objid, c.objsubid)).identity,
      'unknown database object'
    )
  END AS identity,
  CASE WHEN c.is_index THEN pg_catalog.pg_get_indexdef(c.index_oid) END AS definition,
  CASE
    WHEN c.is_index THEN pg_catalog.format('%I.%I', c.table_schema, c.table_name)
  END AS table_identity,
  CASE WHEN c.is_index THEN c.indisvalid END AS valid,
  CASE WHEN c.is_index THEN c.indisready END AS ready,
  CASE WHEN c.is_index THEN c.indisclustered END AS clustered,
  CASE WHEN c.is_index THEN c.indisreplident END AS replica_identity,
  CASE
    WHEN c.is_index THEN pg_catalog.obj_description(c.index_oid, 'pg_class')
  END AS comment,
  CASE
    WHEN c.is_index AND c.indisclustered
      THEN pg_catalog.format(
        'ALTER TABLE %I.%I CLUSTER ON %I',
        c.table_schema, c.table_name, c.index_name
      )
  END AS cluster_sql,
  CASE
    WHEN c.is_index AND c.indisreplident
      THEN pg_catalog.format(
        'ALTER TABLE %I.%I REPLICA IDENTITY USING INDEX %I',
        c.table_schema, c.table_name, c.index_name
      )
  END AS replica_identity_sql,
  CASE
    WHEN c.is_index
     AND pg_catalog.obj_description(c.index_oid, 'pg_class') IS NOT NULL
      THEN pg_catalog.format(
        'COMMENT ON INDEX %I.%I IS %L',
        c.index_schema, c.index_name,
        pg_catalog.obj_description(c.index_oid, 'pg_class')
      )
  END AS comment_sql,
  CASE
    WHEN c.is_index THEN ARRAY(
      SELECT attribute.attstattarget::integer
      FROM pg_catalog.pg_attribute attribute
      WHERE attribute.attrelid = c.index_oid
        AND attribute.attnum > 0
        AND NOT attribute.attisdropped
      ORDER BY attribute.attnum
    )
  END AS statistics_targets,
  CASE
    WHEN c.is_index THEN ARRAY(
      SELECT pg_catalog.format(
        'ALTER INDEX %I.%I ALTER COLUMN %s SET STATISTICS %s',
        c.index_schema, c.index_name, attribute.attnum, attribute.attstattarget
      )
      FROM pg_catalog.pg_attribute attribute
      WHERE attribute.attrelid = c.index_oid
        AND attribute.attnum > 0
        AND NOT attribute.attisdropped
        AND attribute.attstattarget >= 0
      ORDER BY attribute.attnum
    )
  END AS statistics_sql
FROM classified c
`

/**
 * Step 1. Records every object that depends on the EQL schemas, and stops
 * the migration if one of them is not an ordinary index.
 *
 * The step changes nothing in the database except the temporary table, so a
 * refusal leaves the old EQL and every customer object in place.
 */
export const CAPTURE_EQL_DEPENDENT_INDEXES_SQL = `DO $cipherstash$
DECLARE
  saved_search_path text := pg_catalog.current_setting('search_path');
  unsafe_objects text;
BEGIN
  PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);

  DROP TABLE IF EXISTS pg_temp.${EQL_INDEX_CAPTURE_TABLE};
  CREATE TEMP TABLE ${EQL_INDEX_CAPTURE_TABLE} ON COMMIT DROP AS
${EQL_DEPENDENCIES_SQL};

  SELECT pg_catalog.string_agg(captured.identity, E'\\n  - ' ORDER BY captured.identity)
    INTO unsafe_objects
  FROM pg_temp.${EQL_INDEX_CAPTURE_TABLE} captured
  WHERE captured.dependency_kind <> 'index';

  PERFORM pg_catalog.set_config('search_path', saved_search_path, true);

  IF unsafe_objects IS NOT NULL THEN
    RAISE EXCEPTION USING
      MESSAGE = 'cipherstash: the EQL upgrade stopped before it changed the database. '
        || 'The upgrade drops the eql_v3 schema and creates it again. '
        || 'PostgreSQL would drop these objects with the schema, and the upgrade cannot rebuild them:'
        || E'\\n  - ' || unsafe_objects
        || E'\\nDrop each object, run the migration again, and then create the object again. '
        || 'The upgrade rebuilds ordinary indexes on encrypted columns itself';
  END IF;
END
$cipherstash$;
`

/**
 * Step 3. Creates each recorded index again, restores its settings, and
 * stops the migration if a recorded index is missing or different.
 */
export const REBUILD_CAPTURED_EQL_INDEXES_SQL = `DO $cipherstash$
DECLARE
  saved_search_path text := pg_catalog.current_setting('search_path');
  captured record;
  statistics_statement text;
  failed_indexes text;
BEGIN
  IF pg_catalog.to_regclass('pg_temp.${EQL_INDEX_CAPTURE_TABLE}') IS NULL THEN
    RAISE EXCEPTION USING
      MESSAGE = 'cipherstash: the record of the indexes to rebuild is missing, so the EQL upgrade stopped. '
        || 'Every step of this migration must run in one transaction on one connection. '
        || 'Run the migration with prisma db migrate';
  END IF;

  PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);

  FOR captured IN
    SELECT * FROM pg_temp.${EQL_INDEX_CAPTURE_TABLE}
    WHERE dependency_kind = 'index'
    ORDER BY identity
  LOOP
    BEGIN
      EXECUTE captured.definition;
    EXCEPTION WHEN OTHERS THEN
      RAISE EXCEPTION USING
        MESSAGE = pg_catalog.format(
          'cipherstash: the EQL upgrade could not rebuild index %s: %s. '
            || 'The migration rolls back, so the database keeps the old EQL version and this index. '
            || 'The index definition is: %s',
          captured.identity, SQLERRM, captured.definition
        );
    END;
    IF captured.cluster_sql IS NOT NULL THEN
      EXECUTE captured.cluster_sql;
    END IF;
    IF captured.replica_identity_sql IS NOT NULL THEN
      EXECUTE captured.replica_identity_sql;
    END IF;
    IF captured.comment_sql IS NOT NULL THEN
      EXECUTE captured.comment_sql;
    END IF;
    FOREACH statistics_statement IN ARRAY captured.statistics_sql LOOP
      EXECUTE statistics_statement;
    END LOOP;
  END LOOP;

  FOR captured IN
    SELECT DISTINCT table_identity FROM pg_temp.${EQL_INDEX_CAPTURE_TABLE}
    WHERE dependency_kind = 'index'
    ORDER BY table_identity
  LOOP
    EXECUTE 'ANALYZE ' || captured.table_identity;
  END LOOP;

  SELECT pg_catalog.string_agg(
           expected.identity || E'\\n    ' || expected.definition,
           E'\\n  - ' ORDER BY expected.identity
         )
    INTO failed_indexes
  FROM pg_temp.${EQL_INDEX_CAPTURE_TABLE} expected
  WHERE expected.dependency_kind = 'index'
    AND NOT EXISTS (
      SELECT 1
      FROM pg_catalog.pg_index rebuilt
      JOIN pg_catalog.pg_class rebuilt_class ON rebuilt_class.oid = rebuilt.indexrelid
      JOIN pg_catalog.pg_namespace rebuilt_namespace
        ON rebuilt_namespace.oid = rebuilt_class.relnamespace
      WHERE pg_catalog.format('%I.%I', rebuilt_namespace.nspname, rebuilt_class.relname)
              = expected.identity
        AND pg_catalog.pg_get_indexdef(rebuilt.indexrelid) = expected.definition
        -- An index that was already invalid may come back valid. A valid
        -- index must not come back invalid.
        AND (rebuilt.indisvalid OR NOT expected.valid)
        AND (rebuilt.indisready OR NOT expected.ready)
        AND rebuilt.indisclustered = expected.clustered
        AND rebuilt.indisreplident = expected.replica_identity
        AND pg_catalog.obj_description(rebuilt_class.oid, 'pg_class')
              IS NOT DISTINCT FROM expected.comment
        AND ARRAY(
              SELECT attribute.attstattarget::integer
              FROM pg_catalog.pg_attribute attribute
              WHERE attribute.attrelid = rebuilt_class.oid
                AND attribute.attnum > 0
                AND NOT attribute.attisdropped
              ORDER BY attribute.attnum
            ) IS NOT DISTINCT FROM expected.statistics_targets
    );

  PERFORM pg_catalog.set_config('search_path', saved_search_path, true);

  IF failed_indexes IS NOT NULL THEN
    RAISE EXCEPTION USING
      MESSAGE = 'cipherstash: after the EQL upgrade, these indexes are missing or different:'
        || E'\\n  - ' || failed_indexes
        || E'\\nThe migration rolls back, so the database keeps the old EQL version and its indexes';
  END IF;

  DROP TABLE pg_temp.${EQL_INDEX_CAPTURE_TABLE};
END
$cipherstash$;
`
