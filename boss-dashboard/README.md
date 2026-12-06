# Boss dashboard on Railway

A small web app that shows the boss dashboard. It reads the `wa.v_*` views in your Railway PostgreSQL and is **read-only**: it never writes or changes anything. It doesn't use n8n, so it costs no n8n executions and keeps working even if n8n stops.

## Deploy (about 10 minutes)
1. Put this folder in a GitHub repo, e.g. `boss-dashboard`. On GitHub.com: New repository › Add file › Upload files › drag everything in except `node_modules`.
2. In Railway, open **the same project as your PostgreSQL**, then **+ New › GitHub Repo › boss-dashboard**. Railway detects Node and runs `npm start` by itself.
3. Open the new service › **Variables** and add:

   | Name | Value |
   |---|---|
   | `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` (pick it from the dropdown; it uses Railway's private network) |
   | `DASH_USER` | `boss` |
   | `DASH_PASS` | a strong password for the boss |

4. Go to **Settings › Networking › Generate Domain**. You get something like `boss-dashboard-production.up.railway.app`.
5. Open that link, log in with DASH_USER / DASH_PASS, and the dashboard appears. On the boss's phone, use Share › **Add to Home Screen**.

**Safer database login (recommended):** the SQL files already created a read-only role called `dashboard_ro`. In Railway › Query, run `ALTER ROLE dashboard_ro PASSWORD 'choose-one';`. Then set `DATABASE_URL` to the same address as before, but with `dashboard_ro:choose-one@` in place of `postgres:…@`. The dashboard can then only read the 6 views, nothing else.

## Change it by vibe coding
Open this folder in Claude Code or Cursor, or paste `public/index.html` into Claude, and ask, for example:
- "Add a tile for complaints today, using kpi.complaints_today."
- "Add a filter by staff member."
- "Make the 30-day chart a line chart."

All the data comes from **`/api/dashboard`** as one JSON object with these keys (`ladder` = the reminder minutes plus how many cases sit at each step):
- `kpi`
- `staff`
- `overdue`
- `statuses`
- `daily`
- `sources`
- `ladder`
- `at`

Need new numbers? Add a view in Railway (`CREATE VIEW wa.v_… AS SELECT …`), add one line to the query in `server.js`, and push. Railway redeploys by itself.

Run it on your own computer: `npm install`, then `DATABASE_URL=… DASH_PASS=… npm start`, then open http://localhost:3000
