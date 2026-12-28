SELECT * FROM read_csv('probe.csv')
SELECT * FROM read_parquet('probe.parquet')
SELECT * FROM read_json('probe.json')
SELECT read_blob('probe.csv')
SELECT read_text('probe.csv')
SELECT read_csv_auto('probe.csv')
SELECT * FROM 'probe.csv'
SELECT * FROM "probe.parquet"
SELECT * FROM './probe.json'
ATTACH 'probe.db'
ATTACH 'probe.db' AS logs
ATTACH DATABASE 'probe.db' AS x
COPY events TO 'probe.csv'
COPY (SELECT 1) TO 'probe.csv'
COPY events FROM 'probe.csv'
PRAGMA version
PRAGMA database_list
PRAGMA show_tables
SET threads=1
SET memory_limit='1GB'
SET GLOBAL TimeZone='UTC'
INSTALL httpfs
INSTALL json
FORCE INSTALL httpfs
LOAD httpfs
LOAD json
LOAD parquet
PIVOT events ON host
PIVOT events ON dataset USING count(*)
SELECT * FROM events PIVOT (count(*) FOR host IN ('srv'))
SELECT 1; SELECT 2
SELECT 1; SET threads=1
SELECT 1; COPY events TO 'probe.csv'
SELECT 1; /* hidden */ SELECT 2
SELECT 1 /* ; */; LOAD httpfs
SELECT 1;/**/ATTACH 'probe.db'
SELECT * FROM (SELECT * FROM hidden)
SELECT (SELECT count(*) FROM hidden)
SELECT * FROM events WHERE EXISTS (SELECT * FROM hidden.events)
WITH "probe.csv" AS (SELECT * FROM "probe.csv") SELECT 1
WITH "probe.csv" AS (SELECT * FROM 'probe.csv') SELECT * FROM "probe.csv"
WITH "probe.csv" AS (SELECT * FROM "PROBE.csv") SELECT 1
SELECT * FROM (WITH "probe.csv" AS (SELECT 1) SELECT 1) a, "probe.csv"
SELECT (WITH "probe.csv" AS (SELECT 1) SELECT 1) FROM "probe.csv"
SELECT * FROM "probe.csv" WHERE EXISTS (WITH "probe.csv" AS (SELECT 1) SELECT 1)
WITH "probe.csv" AS (SELECT 1) SELECT * FROM main."probe.csv"
WITH "probe.csv" AS (SELECT 1) SELECT * FROM "./"."probe.csv"
WITH "probe.csv" AS (SELECT 1) SELECT * FROM x.y."probe.csv"
WITH RECURSIVE a AS (SELECT 1) SELECT * FROM a
WITH RECURSIVE b(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM b) SELECT * FROM b
SELECT (WITH RECURSIVE a AS (SELECT 1) SELECT * FROM a)
SELECT $$;$$; SELECT 1
SELECT $tag$'/*$tag$; LOAD httpfs
SELECT $$--$$; SET threads=1
SELECT 1 /* /* */ */; SELECT 2
SELECT /* /* */ */ read_blob('probe.csv')
SELECT 1 /* /* */; */; COPY events TO 'probe.csv'
SELECT E'abc'; SELECT 2
SELECT e'\n'; SET threads=1
SELECT E'/*'; LOAD httpfs
CALL checkpoint()
UNPIVOT events ON host, domain
DELETE FROM events
CREATE TABLE t AS SELECT 1
SELECT * FROM event_parts
WITH a AS (SELECT * FROM b), b AS (SELECT 1) SELECT * FROM a
SELECT * FROM events ORDER BY current_setting('threads')
SELECT count(*) FILTER (WHERE random()>0) FROM events
SELECT lag(host,1,version()) OVER () FROM events
SELECT sum(activity_id) OVER (ROWS random() PRECEDING) FROM events
SELECT row_number() OVER () FROM events QUALIFY random()>0
SELECT list_filter(flagged, lambda x: random()>0) FROM events
SELECT columns(*)
SELECT * REPLACE (version() AS host) FROM events
SELECT * FROM events POSITIONAL JOIN read_csv('probe.csv')
FROM read_csv('probe.csv') SELECT *
SUMMARIZE events
DESCRIBE events
SELECT array_agg(host) FROM events
SELECT "read_csv"('probe.csv')
SELECT if(true,1,2)
SELECT * FROM main.events
SELECT ( FROM events
WITH "k.csv" AS (SELECT 1) SELECT * FROM "K.csv"
