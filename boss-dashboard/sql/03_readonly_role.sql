-- 03_readonly_role.sql · OPTIONAL extra safety (run after 02_views.sql)
-- Creates a login that can ONLY read the 7 dashboard views, nothing else.
-- No password is written here on purpose. After running this file, set one yourself:
--   ALTER ROLE dashboard_ro PASSWORD 'letters-and-numbers-only';
-- Then in Railway change DATABASE_URL to:
--   postgresql://dashboard_ro.kkxdhkqatalgxbsogyly:THAT-PASSWORD@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dashboard_ro') THEN
    CREATE ROLE dashboard_ro LOGIN NOINHERIT;
  END IF;
END $$;

-- Views run with the owner's rights, so dashboard_ro needs no access to the tables themselves.
GRANT USAGE ON SCHEMA wa TO dashboard_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA wa FROM dashboard_ro;
GRANT SELECT ON
  wa.v_kpi_today, wa.v_staff_perf, wa.v_overdue, wa.v_status_counts,
  wa.v_daily_30d, wa.v_sources_30d, wa.v_ladder
TO dashboard_ro;
