-- 01_tables.sql · WhatsApp system tables (schema "wa")
-- Run once in Supabase › SQL Editor. Safe to run again: it only creates what is missing.
-- n8n writes into these tables; the boss dashboard only reads the views from 02_views.sql.

CREATE SCHEMA IF NOT EXISTS wa;

-- Staff who answer customers
CREATE TABLE IF NOT EXISTS wa.staff (
  id         serial PRIMARY KEY,
  name       text NOT NULL UNIQUE,
  wa_id      text,                          -- staff WhatsApp number, e.g. 60123456789
  active     boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- One row only: reminder ladder minutes and time zone
CREATE TABLE IF NOT EXISTS wa.settings (
  id       int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  r1_min   int  NOT NULL DEFAULT 10,        -- 1st nudge to staff
  r2_min   int  NOT NULL DEFAULT 20,        -- 2nd nudge + reassign option
  boss_min int  NOT NULL DEFAULT 30,        -- alert to boss
  tz       text NOT NULL DEFAULT 'Asia/Kuala_Lumpur'
);
INSERT INTO wa.settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- Case statuses with English / Chinese labels (dashboard "Cases by status")
CREATE TABLE IF NOT EXISTS wa.status_labels (
  status   text PRIMARY KEY,
  label    text NOT NULL,
  label_zh text,
  sort     int  NOT NULL DEFAULT 0
);
INSERT INTO wa.status_labels (status, label, label_zh, sort) VALUES
  ('new',           'New',                 '新咨询',     1),
  ('ai_answered',   'Answered by AI',      'AI 已回复',  2),
  ('waiting_staff', 'Waiting for staff',   '等待员工',   3),
  ('staff_replied', 'Staff replied',       '员工已回复', 4),
  ('complaint',     'Complaint',           '投诉',       5),
  ('closed',        'Closed',              '已结案',     6)
ON CONFLICT (status) DO NOTHING;

-- One row per customer enquiry
CREATE TABLE IF NOT EXISTS wa.cases (
  id                   bigserial PRIMARY KEY,
  wa_id                text NOT NULL,                 -- customer WhatsApp number
  customer             text,                          -- customer name if known
  source               text NOT NULL DEFAULT 'organic'
                       CHECK (source IN ('ad', 'website', 'organic', 'other')),
  status               text NOT NULL DEFAULT 'new' REFERENCES wa.status_labels (status),
  staff_id             int REFERENCES wa.staff (id),  -- assigned staff
  created_at           timestamptz NOT NULL DEFAULT now(),
  handed_at            timestamptz,                   -- customer asked for a human
  first_staff_reply_at timestamptz,                   -- first staff reply (message echo)
  closed_at            timestamptz
);
CREATE INDEX IF NOT EXISTS cases_created_idx ON wa.cases (created_at);
CREATE INDEX IF NOT EXISTS cases_waiting_idx ON wa.cases (handed_at)
  WHERE first_staff_reply_at IS NULL AND closed_at IS NULL;

-- Every reminder sent: step 1 = 1st nudge, 2 = 2nd nudge, 3 = boss alert
CREATE TABLE IF NOT EXISTS wa.reminders (
  id      bigserial PRIMARY KEY,
  case_id bigint NOT NULL REFERENCES wa.cases (id) ON DELETE CASCADE,
  step    smallint NOT NULL CHECK (step BETWEEN 1 AND 3),
  sent_at timestamptz NOT NULL DEFAULT now(),
  read_at timestamptz                                  -- read receipt, if any
);
CREATE INDEX IF NOT EXISTS reminders_case_idx ON wa.reminders (case_id);

-- Keep these tables off the public Supabase API (only n8n and the dashboard use them)
REVOKE ALL ON SCHEMA wa FROM anon, authenticated;
