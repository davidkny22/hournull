SELECT src_ip, count(*) FROM events WHERE domain = 'imreallynotbatman.com' GROUP BY 1 ORDER BY 2 DESC
SELECT count(*) FROM events
SELECT DISTINCT dataset FROM events ORDER BY 1
SELECT host, count(*) AS hits FROM events GROUP BY host HAVING count(*) > 1 ORDER BY hits DESC
SELECT src_ip, min(time), max(time) FROM events GROUP BY src_ip ORDER BY 1
SELECT * FROM events ORDER BY src_ip LIMIT 3 OFFSET 1
SELECT src_ip FROM events WHERE dst_ip IS NULL ORDER BY src_ip
SELECT src_ip FROM events WHERE domain ILIKE '%BATMAN%' ORDER BY 1
SELECT count(*) FROM events WHERE host LIKE 'srv%'
SELECT count(*) FROM events WHERE activity_id IN (0, 1)
SELECT count(*) FROM events WHERE class_uid BETWEEN 1 AND 99999
SELECT CASE WHEN host IS NULL THEN 'missing' ELSE host END AS machine FROM events ORDER BY 1
SELECT cast(time AS DATE), count(*) FROM events GROUP BY 1
SELECT try_cast(src_ip AS INTEGER) FROM events
SELECT extract(hour FROM time) AS hour_seen FROM events ORDER BY 1
SELECT event -> 'class_uid' AS uid FROM events
SELECT event ->> 'activity_id' AS activity FROM events
SELECT src_ip FROM events WHERE EXISTS (SELECT 1 FROM context WHERE context.host=events.host) ORDER BY 1
SELECT e.src_ip,c.owner FROM events e LEFT JOIN context c ON e.host=c.host ORDER BY 1
SELECT host FROM events UNION SELECT host FROM context ORDER BY 1
SELECT host FROM events INTERSECT SELECT host FROM context ORDER BY 1
SELECT host FROM events EXCEPT SELECT host FROM context ORDER BY 1
WITH addresses AS (SELECT DISTINCT src_ip FROM events) SELECT count(*) FROM ADDRESSES
WITH e AS (SELECT host FROM events), h AS (SELECT DISTINCT host FROM e) SELECT * FROM h ORDER BY host
SELECT count(*) FROM (SELECT DISTINCT src_ip, domain FROM events) pairs
SELECT count(*) FILTER (WHERE domain IS NOT NULL) FROM events
SELECT src_ip,row_number() OVER (ORDER BY src_ip) AS n FROM events ORDER BY 2
SELECT src_ip FROM events QUALIFY rank() OVER (ORDER BY src_ip)=1
SELECT count(*) OVER (PARTITION BY host) FROM events ORDER BY 1
SELECT count(*) OVER (ORDER BY src_ip ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM events ORDER BY 1
SELECT sum(activity_id+1) FROM events
SELECT count(DISTINCT src_ip) FROM events
SELECT host || ':' || src_ip FROM events ORDER BY 1
SELECT src_ip FROM events WHERE NOT (host IS NULL OR domain IS NULL) ORDER BY 1
SELECT owner FROM context WHERE kind='asset'
SELECT * FROM context ORDER BY name
SELECT dataset FROM events WHERE dataset IN (SELECT dataset FROM events WHERE dataset='hidden')
SELECT "user", count(*) FROM events GROUP BY 1
WITH events AS (SELECT src_ip FROM events) SELECT * FROM events ORDER BY 1
SELECT host FROM events WHERE event->>'$.activity_id' = '0'
SELECT host FROM events WHERE event->>'$.class_uid' LIKE '%0%'
SELECT host FROM events WHERE event->>'$.activity_id' IN ('0')
SELECT count(*) FROM events WHERE event->>'$.class_uid' IS NOT NULL
SELECT event->>'$.activity_id' || '!' FROM events
SELECT strftime(to_timestamp(1470865507), '%H:%M') AS utc_time
