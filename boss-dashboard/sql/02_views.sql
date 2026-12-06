-- 02_views.sql · The views the boss dashboard reads (run after 01_tables.sql)
-- Safe to run again. "Today" uses the time zone in wa.settings (Asia/Kuala_Lumpur).

-- Cases waiting for a staff reply right now
CREATE OR REPLACE VIEW wa.v_overdue AS
SELECT c.id,
       c.customer,
       c.wa_id,
       s.name AS staff,
       floor(extract(epoch FROM now() - c.handed_at) / 60)::int AS waiting_min,
       (SELECT count(*) FROM wa.reminders r WHERE r.case_id = c.id)::int AS reminders_sent
FROM wa.cases c
LEFT JOIN wa.staff s ON s.id = c.staff_id
WHERE c.handed_at IS NOT NULL
  AND c.first_staff_reply_at IS NULL
  AND c.closed_at IS NULL
ORDER BY c.handed_at;

-- The 5 tiles at the top
CREATE OR REPLACE VIEW wa.v_kpi_today AS
WITH t AS (SELECT (now() AT TIME ZONE tz)::date AS today, tz, r1_min FROM wa.settings WHERE id = 1)
SELECT
  count(*) FILTER (WHERE (c.created_at AT TIME ZONE t.tz)::date = t.today)::int AS new_enquiries,
  count(*) FILTER (WHERE (c.created_at AT TIME ZONE t.tz)::date = t.today
                     AND c.handed_at IS NULL AND c.status <> 'new')::int     AS answered_by_ai,
  count(*) FILTER (WHERE (c.handed_at AT TIME ZONE t.tz)::date = t.today)::int AS handed_to_staff,
  round((avg(extract(epoch FROM c.first_staff_reply_at - c.handed_at) / 60)
         FILTER (WHERE (c.handed_at AT TIME ZONE t.tz)::date = t.today
                   AND c.first_staff_reply_at IS NOT NULL))::numeric, 2)     AS avg_staff_reply_min,
  (SELECT count(*) FROM wa.v_overdue o WHERE o.waiting_min >= t.r1_min)::int AS overdue_now
FROM t
LEFT JOIN wa.cases c ON c.created_at >= now() - interval '2 days'
                     OR c.handed_at  >= now() - interval '2 days'
GROUP BY t.today, t.tz, t.r1_min;

-- Staff response table (last 30 days)
CREATE OR REPLACE VIEW wa.v_staff_perf AS
SELECT s.name,
       count(c.id)::int AS cases_30d,
       round((avg(extract(epoch FROM c.first_staff_reply_at - c.handed_at) / 60)
              FILTER (WHERE c.first_staff_reply_at IS NOT NULL))::numeric, 2) AS avg_first_reply_min,
       coalesce(sum(rc.n), 0)::int AS reminders_30d
FROM wa.staff s
LEFT JOIN wa.cases c ON c.staff_id = s.id
                    AND c.handed_at >= now() - interval '30 days'
LEFT JOIN (SELECT case_id, count(*) AS n FROM wa.reminders GROUP BY case_id) rc ON rc.case_id = c.id
WHERE s.active
GROUP BY s.id, s.name;

-- Cases by status (open cases + everything from the last 30 days)
CREATE OR REPLACE VIEW wa.v_status_counts AS
SELECT l.status, l.label, l.label_zh,
       count(c.id)::int AS cases
FROM wa.status_labels l
LEFT JOIN wa.cases c ON c.status = l.status
                    AND (c.closed_at IS NULL OR c.created_at >= now() - interval '30 days')
GROUP BY l.status, l.label, l.label_zh, l.sort
ORDER BY l.sort;

-- Last 30 days bar chart: enquiries and hand-overs per day
CREATE OR REPLACE VIEW wa.v_daily_30d AS
WITH t AS (SELECT (now() AT TIME ZONE tz)::date AS today, tz FROM wa.settings WHERE id = 1),
     days AS (SELECT generate_series(t.today - 29, t.today, interval '1 day')::date AS day, t.tz FROM t)
SELECT to_char(d.day, 'YYYY-MM-DD') AS day,
       (SELECT count(*) FROM wa.cases c WHERE (c.created_at AT TIME ZONE d.tz)::date = d.day)::int AS enquiries,
       (SELECT count(*) FROM wa.cases c WHERE (c.handed_at  AT TIME ZONE d.tz)::date = d.day)::int AS handed_over
FROM days d
ORDER BY d.day;

-- Where enquiries come from (last 30 days)
CREATE OR REPLACE VIEW wa.v_sources_30d AS
SELECT src.source,
       count(c.id)::int AS cases
FROM (VALUES ('ad', 1), ('website', 2), ('organic', 3), ('other', 4)) AS src (source, sort)
LEFT JOIN wa.cases c ON c.source = src.source
                    AND c.created_at >= now() - interval '30 days'
GROUP BY src.source, src.sort
ORDER BY src.sort;

-- Reminder ladder: minutes from wa.settings + how many waiting cases sit at each step
CREATE OR REPLACE VIEW wa.v_ladder AS
SELECT st.r1_min   AS r1,
       st.r2_min   AS r2,
       st.boss_min AS boss,
       count(o.id) FILTER (WHERE o.waiting_min <  st.r1_min)::int                              AS waiting,
       count(o.id) FILTER (WHERE o.waiting_min >= st.r1_min AND o.waiting_min < st.r2_min)::int AS at_r1,
       count(o.id) FILTER (WHERE o.waiting_min >= st.r2_min AND o.waiting_min < st.boss_min)::int AS at_r2,
       count(o.id) FILTER (WHERE o.waiting_min >= st.boss_min)::int                            AS at_boss
FROM wa.settings st
LEFT JOIN wa.v_overdue o ON true
WHERE st.id = 1
GROUP BY st.r1_min, st.r2_min, st.boss_min;
