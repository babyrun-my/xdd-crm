// Boss dashboard for Railway. Read-only: it only SELECTs from the wa.v_* views.
const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');

const { DATABASE_URL, DASH_USER = 'boss', DASH_PASS, PORT = 3000 } = process.env;
if (!DATABASE_URL || !DASH_PASS) { console.error('Set DATABASE_URL and DASH_PASS'); process.exit(1); }

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: /railway\.internal|localhost|127\.0\.0\.1|host=\//.test(DATABASE_URL) ? false : { rejectUnauthorized: false },
  max: 3,
});
const app = express();

// Hash both sides first so length differences never reach timingSafeEqual.
const sha256 = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest();
const same = (a, b) => crypto.timingSafeEqual(sha256(a), sha256(b));

app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'DENY');
  res.set('Referrer-Policy', 'no-referrer');
  if (req.path.startsWith('/api/')) res.set('Cache-Control', 'no-store');
  next();
});

app.get('/healthz', (req, res) => res.status(200).json({ ok: true }));

// Password gate (browser login box). Constant-time compare.
app.use((req, res, next) => {
  if (req.path === '/healthz' || req.path === '/health') return next();
  const decoded = Buffer.from((req.headers.authorization || '').replace(/^Basic /, ''), 'base64').toString();
  const colon = decoded.indexOf(':');
  const u = colon === -1 ? decoded : decoded.slice(0, colon);
  const p = colon === -1 ? '' : decoded.slice(colon + 1);
  if (u && p && same(u, DASH_USER) && same(p, DASH_PASS)) return next();
  res.set('WWW-Authenticate', 'Basic realm="Boss dashboard"').status(401).send('Login required');
});

const Q = `SELECT json_build_object(
  'kpi',      (SELECT row_to_json(k) FROM wa.v_kpi_today k),
  'staff',    (SELECT coalesce(json_agg(s ORDER BY s.name),'[]') FROM wa.v_staff_perf s),
  'overdue',  (SELECT coalesce(json_agg(o),'[]') FROM wa.v_overdue o),
  'statuses', (SELECT coalesce(json_agg(st),'[]') FROM wa.v_status_counts st),
  'daily',    (SELECT coalesce(json_agg(d ORDER BY d.day),'[]') FROM wa.v_daily_30d d),
  'sources',  (SELECT coalesce(json_agg(x),'[]') FROM wa.v_sources_30d x),
  'ladder',   (SELECT row_to_json(l) FROM wa.v_ladder l),
  'at', to_char(now() AT TIME ZONE 'Asia/Kuala_Lumpur','DD Mon YYYY HH24:MI')) AS d`;

app.get('/api/dashboard', async (req, res) => {
  try { const { rows } = await pool.query(Q); res.set('Cache-Control', 'no-store').json(rows[0].d); }
  catch (e) {
    console.error(e.code, e.message);
    const error = e.code === '28P01' ? 'Database password wrong: fix the password inside DATABASE_URL in Railway › Variables. 数据库密码错误。'
      : ['42P01', '3F000', '42883'].includes(e.code) ? 'Views missing: run sql/01_tables.sql and sql/02_views.sql in Supabase › SQL Editor. 缺少视图，请运行 SQL 文件。'
      : 'Database not reachable: check DATABASE_URL in Railway › Variables. 无法连接数据库。';
    res.status(500).json({ error });
  }
});
app.get('/health', (req, res) => res.send('ok'));
app.use(express.static(__dirname + '/public'));
app.listen(PORT, () => console.log('Boss dashboard on port ' + PORT));
