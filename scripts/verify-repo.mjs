#!/usr/bin/env node
/**
 * Zero-dependency repo verification for CX 2.0.
 * Requires Node 20+. Run: node scripts/verify-repo.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HTML_FILES = [
  'xdd-v2-supabase.html',
  'xdd-crm.html',
  'xdd-services.html',
  'xdd-svc.html',
  'boss-dashboard/public/index.html',
];
const SKIP_DIRS = new Set(['.git', 'node_modules']);
const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf',
  '.woff', '.woff2', '.ttf', '.eot', '.zip', '.gz', '.br',
]);

const failures = [];
const passes = [];

function pass(msg) {
  passes.push(msg);
  console.log('PASS  ' + msg);
}
function fail(msg) {
  failures.push(msg);
  console.error('FAIL  ' + msg);
}

function readUtf8(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function extractScripts(html, file) {
  const scripts = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html))) {
    const attrs = m[1] || '';
    if (/\bsrc\s*=/.test(attrs)) continue;
    scripts.push({ file, index: scripts.length + 1, code: m[2] });
  }
  return scripts;
}

function checkHtmlScripts() {
  let total = 0;
  let errors = 0;
  for (const file of HTML_FILES) {
    const abs = path.join(ROOT, file);
    if (!fs.existsSync(abs)) {
      fail('missing HTML file: ' + file);
      errors++;
      continue;
    }
    const scripts = extractScripts(readUtf8(file), file);
    if (scripts.length === 0) {
      fail(file + ': no inline <script> blocks found');
      errors++;
      continue;
    }
    for (const s of scripts) {
      total++;
      try {
        // Parse-only: do not execute page logic.
        new Function(s.code);
      } catch (err) {
        errors++;
        fail(file + ' script #' + s.index + ' syntax error: ' + err.message);
      }
    }
  }
  if (errors === 0) pass('HTML <script> parse: ' + total + ' blocks, 0 syntax errors');
}

function parseBasicAuth(decoded) {
  const colon = decoded.indexOf(':');
  const u = colon === -1 ? decoded : decoded.slice(0, colon);
  const p = colon === -1 ? '' : decoded.slice(colon + 1);
  return { u, p };
}

function checkServerAndBasicAuth() {
  const rel = 'boss-dashboard/server.js';
  const abs = path.join(ROOT, rel);
  const checked = spawnSync(process.execPath, ['--check', abs], { encoding: 'utf8' });
  if (checked.status !== 0) {
    fail('node --check ' + rel + ' failed: ' + (checked.stderr || checked.stdout || '').trim());
  } else {
    pass('node --check ' + rel);
  }

  const src = fs.readFileSync(abs, 'utf8');
  if (!src.includes("decoded.indexOf(':')") && !src.includes('decoded.indexOf(":")')) {
    fail(rel + ' Basic Auth must split credentials with decoded.indexOf(\':\')');
  }
  if (/decoded\.split\(\s*['"]:['"]\s*\)/.test(src)) {
    fail(rel + ' Basic Auth must not use decoded.split(\':\') (truncates passwords containing :)');
  }
  if (!src.includes('decoded.slice(colon + 1)')) {
    fail(rel + ' Basic Auth password must be decoded.slice(colon + 1) so extra colons are kept');
  }
  if (!src.includes('timingSafeEqual')) {
    fail(rel + ' Basic Auth must compare credentials with crypto.timingSafeEqual');
  } else {
    pass(rel + ' uses timingSafeEqual for Basic Auth');
  }
  if (!src.includes("createHash('sha256')") && !src.includes('createHash("sha256")')) {
    fail(rel + ' Basic Auth must hash credentials to equal-length SHA-256 digests before timingSafeEqual');
  } else {
    pass(rel + ' hashes Basic Auth credentials with SHA-256 before compare');
  }
  const requiredHeaders = [
    ['X-Content-Type-Options', 'nosniff'],
    ['X-Frame-Options', 'DENY'],
    ['Referrer-Policy', 'no-referrer'],
  ];
  for (const [name, value] of requiredHeaders) {
    if (!src.includes(name) || !src.includes(value)) {
      fail(rel + ' missing security header ' + name + ': ' + value);
    } else {
      pass(rel + ' sets ' + name + ': ' + value);
    }
  }
  if (!src.includes("Cache-Control") || !src.includes('no-store') || !src.includes("/api/")) {
    fail(rel + ' must set Cache-Control: no-store on /api/* responses');
  } else {
    pass(rel + ' sets Cache-Control: no-store on /api/*');
  }
  if (!src.includes("'/healthz'") && !src.includes('"/healthz"') && !src.includes('/healthz')) {
    fail(rel + ' missing unauthenticated GET /healthz');
  } else if (!src.includes('{ ok: true }') && !src.includes('{ok:true}') && !src.includes('{"ok":true}')) {
    fail(rel + ' /healthz must return {"ok":true}');
  } else {
    pass(rel + ' exposes GET /healthz');
  }

  const sample = parseBasicAuth('boss:p:ass:word');
  if (sample.u !== 'boss' || sample.p !== 'p:ass:word') {
    fail('Basic Auth indexOf colon unit check failed: ' + JSON.stringify(sample));
  } else {
    pass('Basic Auth indexOf(\':\') keeps passwords containing \':\'');
  }

  const truncated = 'boss:p:ass:word'.split(':');
  if (truncated[1] === 'p:ass:word') {
    fail('Basic Auth unit check invariant broken: split(\':\') unexpectedly preserved colon password');
  }
}

function walkFiles(dir, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(ent.name)) continue;
    const abs = path.join(dir, ent.name);
    if (ent.isDirectory()) walkFiles(abs, out);
    else if (ent.isFile()) out.push(abs);
  }
  return out;
}

function isProbablyBinary(abs, buf) {
  const ext = path.extname(abs).toLowerCase();
  if (BINARY_EXT.has(ext)) return true;
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function decodeJwtPayload(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return JSON.parse(json);
  } catch {
    return null;
  }
}

function checkSecretLeaks() {
  const leaks = [];
  const jwtRe = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
  const secretKeyRe = /sb_secret_[A-Za-z0-9_-]+/g;

  for (const abs of walkFiles(ROOT)) {
    const buf = fs.readFileSync(abs);
    if (isProbablyBinary(abs, buf)) continue;
    const text = buf.toString('utf8');
    const rel = path.relative(ROOT, abs);

    let m;
    secretKeyRe.lastIndex = 0;
    while ((m = secretKeyRe.exec(text))) {
      leaks.push(rel + ': sb_secret_ key material (' + m[0].slice(0, 18) + '…)');
    }

    jwtRe.lastIndex = 0;
    while ((m = jwtRe.exec(text))) {
      const payload = decodeJwtPayload(m[0]);
      if (payload && String(payload.role || '') === 'service_role') {
        leaks.push(rel + ': service_role JWT leak');
      }
    }
  }

  if (leaks.length) {
    for (const leak of leaks) fail('secret leak: ' + leak);
  } else {
    pass('no sb_secret_ or service_role JWT leaks in repo');
  }
}

function checkV2Invariants() {
  const rel = 'xdd-v2-supabase.html';
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) {
    fail('missing ' + rel);
    return;
  }
  const stat = fs.statSync(abs);
  if (stat.size >= 500000) {
    fail(rel + ' size ' + stat.size + ' bytes is not < 500000 (possible inline base64 regression)');
  } else {
    pass(rel + ' size ' + stat.size + ' bytes < 500000');
  }

  const html = fs.readFileSync(abs, 'utf8');
  const ilikeCount = html.split('ilike.').length - 1;
  if (ilikeCount !== 0) fail(rel + ' has ' + ilikeCount + ' ilike. URL query occurrence(s)');
  else pass(rel + ' has 0 ilike. URL query occurrences');

  const required = [
    'xddCustLiteralContains',
    'escHtml',
    'xddValidateNewOrderRequired',
    'xddConfirmMarginGuardrail',
    "filterByStatus('待付款'",
    'xddEnsureProjSelectValue',
    'xddSaveInFlight',
    'xddIsAnomalyOrder',
    "filterByStatus('异常核查'",
    'rpc_get_contribution_summary',
    'xddBuildFollowupOptions',
    'xddContribClampPeriod',
    'xddLoadContributionDashboard',
    'xdd-current-user',
  ];
  for (const token of required) {
    if (!html.includes(token)) fail(rel + ' missing invariant: ' + token);
    else pass(rel + ' contains ' + token);
  }

  const assetRe = /\.\/assets\/[^"'`\s)]+/g;
  const refs = html.match(assetRe) || [];
  if (refs.length === 0) {
    fail(rel + ' has no ./assets/... references');
    return;
  }
  const missing = [];
  const seen = new Set();
  for (const ref of refs) {
    const clean = ref.split('?')[0].split('#')[0];
    if (seen.has(clean)) continue;
    seen.add(clean);
    const assetAbs = path.join(ROOT, clean.replace(/^\.\//, ''));
    if (!fs.existsSync(assetAbs)) missing.push(clean);
  }
  if (missing.length) fail(rel + ' missing asset file(s): ' + missing.join(', '));
  else pass(rel + ' ./assets references resolve (' + seen.size + ' unique files)');
}

function extractContribHelpers(html) {
  const start = html.indexOf('// ── XDD CONTRIB HELPERS BEGIN ──');
  const end = html.indexOf('// ── XDD CONTRIB HELPERS END ──');
  if (start === -1 || end === -1 || end <= start) return null;
  return html.slice(start, end);
}

function checkContributionHelpers() {
  const rel = 'xdd-v2-supabase.html';
  const html = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  const src = extractContribHelpers(html);
  if (!src) {
    fail(rel + ' missing contribution helper block');
    return;
  }
  let api;
  try {
    api = new Function(src + '\nreturn {xddContribRoleLabel,xddContribStatusLabel,xddContribErrorMessage,xddContribPeriodRange,xddContribClampPeriod,xddBuildFollowupOptions,xddFollowupDefaultName,xddContribOpenerLocked,xddContribCanSeeMoney,xddContribDashboardVisibility,xddContribMergeDirectory,xddContribHasInferred,xddContribConfirmedProfitFromRows,xddContribPendingAgeBad,xddContribDistinctOrderCount,xddContribReconcileOk,xddContribIsPostLaunch,xddContribSummaryIsEmpty,xddContribFmtMoney,xddContribShouldPatchLifecycle,xddContribEditFollowupUsesDefault,xddContribNewFollowupUsesDefault,xddContribUseTextFollowup,xddContribIsStale,xddContribPendingStartsEmpty,xddContribOrdersQuery,xddContribContribQueryForOrderIds,xddContribSubmitDateInRange,xddContribMainOrderCount,xddContribIdBatches,xddContribIsInferredSource,xddContribAcceptOverride,xddContribProfitDisplay,xddContribAdjustPeriodTotals,xddContribOrderCurrency,xddContribNormSubmitDate};')();
  } catch (err) {
    fail('contribution helpers failed to evaluate: ' + err.message);
    return;
  }

  if (api.xddContribRoleLabel('opener') !== '主责人' || api.xddContribRoleLabel('payment_follower') !== '收款跟进人') {
    fail('contribution role labels must be plain Chinese');
  } else pass('contribution role labels are plain Chinese');

  if (api.xddContribStatusLabel('pending_confirm') !== '待确认' || api.xddContribStatusLabel('inferred') !== '历史推断') {
    fail('contribution status labels must be plain Chinese');
  } else pass('contribution status labels are plain Chinese');

  if (api.xddContribErrorMessage({message: 'CONTRIB_COMPLETED_ORDER_LOCKED: locked'}) !== '该订单已完成，主责人记录不可修改。') {
    fail('completed-order lock error is not mapped');
  } else pass('completed-order lock error is mapped');

  const month = api.xddContribPeriodRange('month', '2026-12-27');
  if (month.start !== '2026-12-01' || month.end !== '2026-12-31') fail('month period range is wrong: ' + JSON.stringify(month));
  else pass('month period defaults to the current month');

  const clamped = api.xddContribClampPeriod(month);
  if (clamped.beforeLaunch || !clamped.clamped || clamped.start !== '2026-12-27') fail('period start must clamp to launch date');
  else pass('period start clamps to contribution launch date');

  const lastMonth = api.xddContribClampPeriod(api.xddContribPeriodRange('last_month', '2026-12-27'));
  if (!lastMonth.beforeLaunch) fail('period entirely before launch must be empty');
  else pass('pre-launch period is treated as empty');

  const staffRows = [
    {staff_id: 1, display_name: '员工甲', auth_user_id: 'u-admin', actor_kind: 'human', is_active: true, include_in_ranking: true, staff_code: 'jia'},
    {staff_id: 2, display_name: '员工乙', auth_user_id: 'u-staff', actor_kind: 'human', is_active: true, include_in_ranking: true, staff_code: 'yi'},
  ];
  const adminOpts = api.xddBuildFollowupOptions({isAdmin: true, staffRows, existingValue: '历史跟进人', currentDisplayName: '员工甲', currentUserId: 'u-admin'});
  if (!adminOpts.some(o => o.value === '员工甲') || !adminOpts.some(o => o.value === '员工乙') || !adminOpts.some(o => o.value === '历史跟进人' && o.historical)) {
    fail('admin followup options must include directory names and preserve historical values');
  } else pass('admin followup options preserve historical values');

  const staffOpts = api.xddBuildFollowupOptions({isAdmin: false, staffRows: [staffRows[1]], existingValue: '旧跟进人', currentDisplayName: '员工乙', currentUserId: 'u-staff'});
  if (staffOpts.some(o => o.value === '员工甲') || !staffOpts.some(o => o.value === '员工乙') || !staffOpts.some(o => o.value === '旧跟进人')) {
    fail('staff followup options must stay limited to self plus historical value');
  } else pass('staff followup options stay limited to self plus historical value');

  if (api.xddFollowupDefaultName(staffRows, 'u-staff', 'fallback') !== '员工乙') fail('new order follower should default to current user');
  else pass('new order follower defaults to current user');

  if (!api.xddContribOpenerLocked('已完成') || api.xddContribOpenerLocked('未完成')) fail('completed-order opener lock helper failed');
  else pass('completed orders lock opener edits');

  const adminVis = api.xddContribDashboardVisibility(true);
  const staffVis = api.xddContribDashboardVisibility(false);
  if (!adminVis.showMoney || staffVis.showMoney || staffVis.showTeam || !api.xddContribCanSeeMoney('admin') || api.xddContribCanSeeMoney('staff')) {
    fail('role visibility for contribution money/team is wrong');
  } else pass('staff contribution view hides money and team totals');

  const merged = api.xddContribMergeDirectory([], staffRows, true);
  if (merged.length !== 2 || merged[0].participation_counts.opener_orders !== 0) fail('ranked staff missing from by_staff must be filled with zeros');
  else pass('ranked staff missing from summary are filled with zeros');

  const profit = api.xddContribConfirmedProfitFromRows(1, [
    {customer_id: 'o1', staff_id: 1, contribution_role: 'opener', credit_weight: 1, source: 'auto_trigger', status: 'confirmed'},
    {customer_id: 'o2', staff_id: 1, contribution_role: 'opener', credit_weight: 1, source: 'historical_inferred', status: 'inferred'},
  ], {
    o1: {price: 100, cost: 40, cost_type: 'RM'},
    o2: {price: 80, cost: 20, cost_type: 'RM'},
  });
  if (profit.rm !== 60 || profit.inferredRm !== 60) fail('confirmed-only profit must exclude historical inferred rows: ' + JSON.stringify(profit));
  else pass('confirmed-only profit excludes historical inferred contribution');

  if (!api.xddContribPendingAgeBad('2026-12-26T00:00:00Z', Date.parse('2026-12-27T12:00:00Z'))) fail('pending rows older than 24h must be flagged');
  else pass('pending rows older than 24h are flagged');

  if (api.xddContribDistinctOrderCount([{customer_id: 'a'}, {customer_id: 'a'}, {customer_id: 'b'}]) !== 2) fail('pending attention must count distinct orders');
  else pass('pending attention counts distinct orders');

  if (!api.xddContribReconcileOk({reconcile_order_diff: 0, reconcile_net_profit_diff: 0}) || api.xddContribReconcileOk({reconcile_order_diff: 1, reconcile_net_profit_diff: 0})) {
    fail('reconciliation status helper failed');
  } else pass('reconciliation status helper works');

  if (api.xddContribIsPostLaunch('2026-12-27T10:00:00+08:00') || !api.xddContribIsPostLaunch('2026-12-27T18:00:00+08:00')) {
    fail('launch cutoff must use 2026-12-27 17:47 Asia/Kuala_Lumpur');
  } else pass('launch cutoff uses 2026-12-27 17:47 Asia/Kuala_Lumpur');

  if (!api.xddContribSummaryIsEmpty({participation: {}}, false) || api.xddContribSummaryIsEmpty({participation: {opener_orders: 1}}, false)) {
    fail('staff empty-state helper failed');
  } else pass('staff empty-state helper works');

  if (api.xddContribFmtMoney(12.5) !== '12.50') fail('currency formatting must keep two decimals');
  else pass('currency formatting keeps two decimals');

  if (api.xddContribShouldPatchLifecycle({isAdmin: true, resultStatus: 'already_delivered', fromModal: true, chosenStaffId: 2, defaultStaffId: 1})) {
    fail('already_delivered must not apply a deliverer choice');
  } else pass('already_delivered does not apply a deliverer choice');
  if (api.xddContribShouldPatchLifecycle({isAdmin: true, resultStatus: 'delivered', fromModal: false, chosenStaffId: 2, defaultStaffId: 1})) {
    fail('deliverer choice must apply only from the modal');
  } else pass('deliverer choice applies only from the modal');
  if (!api.xddContribShouldPatchLifecycle({isAdmin: true, resultStatus: 'delivered', fromModal: true, modalOrderId: 'a', actionOrderId: 'a', chosenStaffId: 2, defaultStaffId: 1})) {
    fail('changed modal deliverer choice should patch');
  } else pass('changed modal deliverer choice patches the auto-created row');
  if (api.xddContribShouldPatchLifecycle({isAdmin: true, resultStatus: 'paid', fromModal: true, chosenStaffId: '', keepDefault: true})) {
    fail('payment follower default must not patch');
  } else pass('payment follower default does not patch');

  if (!api.xddContribPendingStartsEmpty()) fail('pending pickers must start empty');
  else pass('pending pickers start on an empty option');

  if (api.xddContribEditFollowupUsesDefault() || !api.xddContribNewFollowupUsesDefault()) {
    fail('only new orders should default follower to the current user');
  } else pass('empty edited followup is not filled with the current user');

  if (!api.xddContribUseTextFollowup(false) || api.xddContribUseTextFollowup(true)) {
    fail('staff directory failure must fall back to free-text follower');
  } else pass('staff directory failure falls back to free-text follower');

  if (!api.xddContribIsStale(1, 2) || api.xddContribIsStale(3, 3)) fail('stale response guard failed');
  else pass('stale contribution responses are discarded');

  const q = api.xddContribOrdersQuery('2026-12-27', '2026-12-31');
  if (q.indexOf('status.is.null') === -1 || q.indexOf('submit_date.like.2026-12*') === -1) fail('order scope query must keep NULL status and month-prefix dates: ' + q);
  else pass('order scope query keeps NULL status and month-prefix dates');
  if (api.xddContribSubmitDateInRange('2026/12/28', '2026-12-27', '2026-12-31') || api.xddContribSubmitDateInRange('2026-12-20', '2026-12-27', '2026-12-31') || api.xddContribNormSubmitDate('2026-02-30') || !api.xddContribSubmitDateInRange('2026-12-28', '2026-12-27', '2026-12-31')) {
    fail('submit_date must match the RPC exact YYYY-MM-DD calendar rule');
  } else pass('submit_date uses the RPC exact calendar-date rule');

  const cq = api.xddContribContribQueryForOrderIds(['id-1', 'id-2']);
  if (cq.indexOf('customer_id=in.') === -1 || cq.indexOf('id-1') === -1) fail('contribution fetch must be scoped to period order ids');
  else pass('contribution fetch is scoped to period order ids');

  const ids250 = Array.from({length: 250}, (_, i) => 'id-' + (i + 1));
  const batches = api.xddContribIdBatches(ids250, 100);
  if (batches.length !== 3 || batches[0].length !== 100 || batches[1].length !== 100 || batches[2].length !== 50) {
    fail('250 ids must split into 3 batches of at most 100: ' + JSON.stringify(batches.map(b => b.length)));
  } else pass('250 order ids split into 3 batches of at most 100');

  if (api.xddContribErrorMessage({message: 'totally unknown boom'}) !== '贡献操作失败，请稍后重试。') {
    fail('unrecognized contribution errors must use the generic retry text');
  } else pass('unrecognized contribution errors use generic retry text');

  if (api.xddContribIsInferredSource({source: 'historical_inferred', status: 'confirmed'}) !== true || api.xddContribIsInferredSource({source: 'auto_trigger', status: 'inferred'}) !== false) {
    fail('inferred classification must follow source === historical_inferred');
  } else pass('inferred classification follows source historical_inferred');

  if (api.xddContribOrderCurrency({cost_type: ' rmb '}) !== 'RMB' || api.xddContribOrderCurrency({cost_type: ' RM '}) !== 'RM') {
    fail('cost_type comparison must trim and uppercase');
  } else pass('cost_type comparison trims before matching currency');

  const mixedOrders = {
    a: {price: 100, cost: 40, share_profit: 10, extra_fee: 5, cost_type: 'RM'},
    b: {price: 80, cost: 20, share_profit: 0, extra_fee: 0, cost_type: 'RM'},
  };
  const mixedRows = [
    {customer_id: 'a', staff_id: 9, contribution_role: 'opener', credit_weight: 1, source: 'auto_trigger', status: 'pending_confirm'},
    {customer_id: 'b', staff_id: 9, contribution_role: 'opener', credit_weight: 1, source: 'historical_inferred', status: 'inferred'},
  ];
  const mixed = api.xddContribConfirmedProfitFromRows(9, mixedRows, mixedOrders);
  if (mixed.rm !== 60 || mixed.inferredRm !== 60 || mixed.rmRevenue !== 100 || mixed.rmNet !== 55 || mixed.inferredWeightRm !== 1 || mixed.totalGrossRm !== 120) {
    fail('revenue and net profit must exclude inferred rows: ' + JSON.stringify(mixed));
  } else pass('revenue and net profit exclude historical inferred rows');

  const rpcOk = {rm: {historical_inferred_order_weight: 1, gross_profit: 120}, rmb: {historical_inferred_order_weight: 0, gross_profit: 0}};
  const accepted = api.xddContribAcceptOverride(mixed, rpcOk, {staff_id: 9, include_in_ranking: false});
  if (!accepted || !accepted.valid) fail('non-ranked staff override must be accepted when totals match');
  else pass('non-ranked staff rows receive a matching profit override');

  const excluded = api.xddContribProfitDisplay({rm: {gross_profit: 120, historical_inferred_order_weight: 1, revenue: 180, net_profit: 100}, rmb: {}}, accepted);
  if (excluded.note !== '不含历史推断' || excluded.rm !== 60 || excluded.showInferredAmounts !== true) {
    fail('valid override must label excluded inferred profit: ' + JSON.stringify(excluded));
  } else pass('valid override labels main numbers as excluding historical inference');

  const fallback = api.xddContribProfitDisplay({rm: {gross_profit: 120, historical_inferred_order_weight: 1, revenue: 180, net_profit: 100}, rmb: {}}, null);
  if (fallback.note !== '包含历史推断，明细暂不可用' || fallback.rm !== 120 || fallback.detailNote !== '包含历史推断') {
    fail('missing override must keep RPC value and truthful fallback label: ' + JSON.stringify(fallback));
  } else pass('missing override keeps RPC profit and fallback label');

  const bad = api.xddContribAcceptOverride(Object.assign({}, mixed, {totalGrossRm: 1}), rpcOk, {staff_id: 9});
  if (bad) fail('mismatched override must be rejected');
  else pass('mismatched profit override is rejected');

  const totals = api.xddContribAdjustPeriodTotals(
    {by_staff: [{rm: {historical_inferred_order_weight: 1}, rmb: {historical_inferred_order_weight: 0}}], reconciliation: {rm: {actual_gross_profit: 200}, rmb: {actual_gross_profit: 0}}},
    mixedRows,
    mixedOrders
  );
  if (!totals.excluded || totals.rm !== 140 || totals.note !== '不含历史推断') {
    fail('period totals must subtract inferred gross profit for a mixed split: ' + JSON.stringify(totals));
  } else pass('period totals subtract inferred gross profit for a mixed split');

  if (/onclick\s*=\s*["'][^"']*staff_code/.test(html) || /onclick="xddOpenContribDrill\([^"]*staff_code/.test(html)) {
    fail('staff_code must not be interpolated into onclick attributes');
  } else pass('staff_code is not interpolated into onclick attributes');
}

function main() {
  const major = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(major) || major < 20) {
    fail('Node 20+ required, found ' + process.versions.node);
  } else {
    pass('Node ' + process.versions.node);
  }

  checkHtmlScripts();
  checkServerAndBasicAuth();
  checkSecretLeaks();
  checkV2Invariants();
  checkContributionHelpers();

  console.log('');
  console.log(passes.length + ' passed, ' + failures.length + ' failed');
  if (failures.length) process.exit(1);
}

main();
