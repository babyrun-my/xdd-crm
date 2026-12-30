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
    'xddIsDiscontinuedProject',
    'xddAnomalyReasons',
    'xddFindDuplicateOrder',
    '该项目已停止服务，无法下单。',
    '发现近7天相同客户相同项目的订单 #',
    'xddOrderGaps',
    'xddFilterGapRows',
    'page-gaps',
    '资料缺口',
    'xddCustCellValue',
    'xddLoadDuplicateCheckRows',
    '加载更多',
    'xddOpenDashPendingList',
    'xddDashPendingQuery',
    'dash-pending-sheet',
    '查看名单',
    '销售业绩报表',
    'xddOpenSalesReport',
    'sales-report-sheet',
    '进行中',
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
    api = new Function(src + '\nreturn {xddContribRoleLabel,xddContribStatusLabel,xddContribErrorMessage,xddContribPeriodRange,xddContribClampPeriod,xddBuildFollowupOptions,xddFollowupDefaultName,xddContribOpenerLocked,xddContribCanSeeMoney,xddContribDashboardVisibility,xddContribMergeDirectory,xddContribHasInferred,xddContribConfirmedProfitFromRows,xddContribPendingAgeBad,xddContribDistinctOrderCount,xddContribReconcileOk,xddContribIsPostLaunch,xddContribSummaryIsEmpty,xddContribFmtMoney,xddContribShouldPatchLifecycle,xddContribEditFollowupUsesDefault,xddContribNewFollowupUsesDefault,xddContribUseTextFollowup,xddContribIsStale,xddContribPendingStartsEmpty,xddContribOrdersQuery,xddContribContribQueryForOrderIds,xddContribSubmitDateInRange,xddContribMainOrderCount,xddContribIdBatches,xddContribIsInferredSource,xddContribAcceptOverride,xddContribProfitDisplay,xddContribAdjustPeriodTotals,xddContribOrderCurrency,xddContribNormSubmitDate,xddContribCleanReason,xddContribReasonOk,xddContribFormatNote,xddContribHasFetchedNote,xddContribHasFetchedSource,xddContribAppendNote,xddContribPendingQuery,xddContribPendingInferredLabel,xddContribConfirmReasonMessage,xddContribConfirmNotePrefix,xddContribReassignNotePrefix,xddContribPendingLabel,xddContribTopProfitNote,xddContribStaffHasPendingOpener,xddContribPeriodHasPendingOpener,xddContribDrillShouldIncludeInferred,xddContribOriginUpdate,xddContribSupersedePatch,xddContribDelivererEmptyLabel,xddContribDelivererKeepDefault,xddContribRecordedStaffText};')();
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

  if (/onclick\s*=\s*["'][^"']*xddOpenContribDrill/.test(html)) {
    fail('xddOpenContribDrill must not appear in any inline onclick attribute');
  } else pass('xddOpenContribDrill is not used in inline onclick attributes');

  const otherFn = extractNamedFunction(html, 'xddRenderContribOther');
  if (!otherFn || otherFn.indexOf('profitMap') === -1 || otherFn.indexOf('profitMap && staff ? profitMap[staff.staff_id]') === -1) {
    fail('xddRenderContribOther must receive and use profitMap');
  } else pass('xddRenderContribOther receives and uses profitMap');

  if (api.xddContribReasonOk('') || api.xddContribReasonOk('   ') || api.xddContribReasonOk('x'.repeat(201)) || !api.xddContribReasonOk('核对后确认')) {
    fail('reason validation must reject empty or overlong reasons');
  } else pass('reason validation requires a non-empty reason up to 200 characters');

  const zwOnly = '\u200B\u200C\u200D\u2060\uFEFF';
  if (api.xddContribReasonOk(zwOnly) || api.xddContribReasonOk(' \u200B ') || api.xddContribCleanReason('\u200B核对\uFEFF') !== '核对' || !api.xddContribReasonOk('\u200B核对\uFEFF')) {
    fail('reason validation must strip zero-width and invisible format characters before emptiness checks');
  } else pass('reason validation strips zero-width characters and stores the cleaned reason');

  if (api.xddContribFormatNote('改派', ' 人手调整 ') !== '改派：人手调整' || api.xddContribFormatNote('原历史推断，改派', '核对') !== '原历史推断，改派：核对' || api.xddContribFormatNote('确认', '') !== '') {
    fail('note formatting must prefix the action and keep the reason');
  } else pass('note formatting prefixes the action');

  const longOriginal = '原备注'.repeat(80);
  const appended = api.xddContribAppendNote(longOriginal, '确认', '核对后确认');
  if (api.xddContribAppendNote('旧备注', '确认', '核对') !== '旧备注\n确认：核对' || api.xddContribAppendNote('', '移除', '重复登记') !== '移除：重复登记' || appended.indexOf(longOriginal) !== 0 || appended.indexOf('确认：核对后确认') === -1) {
    fail('confirm/reassign/remove must preserve the original note and append the new entry');
  } else pass('action notes preserve the original note and append the new entry');

  if (api.xddContribHasFetchedNote({id: 1}) || !api.xddContribHasFetchedNote({id: 1, note: null}) || api.xddContribHasFetchedSource({id: 1}) || !api.xddContribHasFetchedSource({id: 1, source: 'manual'})) {
    fail('missing note or source must be treated as not fetched');
  } else pass('unfetched note and source are detected so they can be re-read');

  const pendingQ = api.xddContribPendingQuery();
  if (pendingQ.indexOf('source') === -1 || pendingQ.indexOf('note') === -1 || pendingQ.indexOf('status=eq.pending_confirm') === -1) {
    fail('pending-confirmation query must fetch source and note: ' + pendingQ);
  } else pass('pending-confirmation query fetches source and note');

  if (api.xddContribPendingInferredLabel({source: 'historical_inferred', status: 'pending_confirm'}) !== '历史推断' || api.xddContribPendingInferredLabel({source: 'auto_trigger', status: 'pending_confirm'}) !== '') {
    fail('pending historical_inferred rows must be labeled 历史推断');
  } else pass('pending historical_inferred rows are labeled 历史推断');

  const inferredConfirmMsg = api.xddContribConfirmReasonMessage({source: 'historical_inferred'}, false);
  const inferredPanelMsg = api.xddContribConfirmReasonMessage({source: 'historical_inferred'}, true);
  if (inferredConfirmMsg.indexOf('历史推断') === -1 || inferredConfirmMsg.indexOf('已确认') === -1 || inferredPanelMsg.indexOf('历史推断') === -1 || api.xddContribConfirmNotePrefix({source: 'historical_inferred'}) !== '原为历史推断，确认' || api.xddContribConfirmNotePrefix({source: 'manual'}) !== '确认') {
    fail('confirming a historical_inferred pending row must warn and keep 原为历史推断 in the note');
  } else pass('confirming historical_inferred pending rows warns and records 原为历史推断');

  if (api.xddContribReassignNotePrefix({source: 'historical_inferred'}) !== '原历史推断，改派' || api.xddContribAppendNote('旧备注', '原历史推断，改派', '核对').indexOf('原历史推断，改派：核对') === -1) {
    fail('reassigning inferred rows must keep the 原历史推断，改派 marker and the original note');
  } else pass('reassigning inferred rows keeps 原历史推断，改派 and the original note');

  if (api.xddContribPendingLabel(true, true) !== '含待确认' || api.xddContribPendingLabel(false, true) !== '' || api.xddContribPendingLabel(false, false) !== '可能含待确认') {
    fail('pending label helper returned unexpected text');
  } else pass('pending label helper covers confirmed and unavailable details');

  if (!api.xddContribStaffHasPendingOpener(3, [{staff_id: 3, contribution_role: 'opener', status: 'pending_confirm'}]) || api.xddContribStaffHasPendingOpener(2, [{staff_id: 3, contribution_role: 'opener', status: 'pending_confirm'}])) {
    fail('staff pending opener helper must match the current staff');
  } else pass('staff pending opener helper matches the current staff');

  const topNote = api.xddContribTopProfitNote({orders: 4, inferred: 'excluded', pending: '含待确认'});
  if (topNote.indexOf('利润不含历史推断') === -1 || topNote.indexOf('含待确认') === -1 || topNote.indexOf('不含历史推断') === topNote.indexOf('利润不含历史推断')) {
    fail('top profit note must use 利润不含历史推断 and 含待确认: ' + topNote);
  } else pass('top profit note uses 利润不含历史推断 and pending text');
  if (api.xddContribTopProfitNote({orders: 1, inferred: 'included', pending: '可能含待确认'}).indexOf('利润包含历史推断') === -1) {
    fail('top profit note must use 利润包含历史推断');
  } else pass('top profit note uses 利润包含历史推断');

  if (api.xddContribDrillShouldIncludeInferred('staff_orders', false) || !api.xddContribDrillShouldIncludeInferred('staff_profit', false) || api.xddContribDrillShouldIncludeInferred('staff_profit', true) || !api.xddContribDrillShouldIncludeInferred('period_profit', false)) {
    fail('drill-down inferred inclusion must follow the displayed profit basis');
  } else pass('drill-down inferred inclusion follows the displayed profit basis');

  const inferredPatch = api.xddContribOriginUpdate({source: 'historical_inferred'}, 'self_owned');
  const manualPatch = api.xddContribOriginUpdate({source: 'auto_trigger'}, 'company');
  if (inferredPatch.source || inferredPatch.client_origin !== 'self_owned' || manualPatch.source !== 'manual') {
    fail('inferred origin update must leave source unchanged: ' + JSON.stringify(inferredPatch));
  } else pass('inferred origin update leaves source unchanged');

  const inferredRemove = api.xddContribSupersedePatch({source: 'historical_inferred'}, '移除：重复登记');
  if (inferredRemove.source || inferredRemove.status !== 'superseded') {
    fail('removing an inferred participant must not drop historical_inferred');
  } else pass('removing an inferred participant keeps historical_inferred');

  if (api.xddContribDelivererEmptyLabel() !== '保持系统记录' || !api.xddContribDelivererKeepDefault('') || api.xddContribDelivererKeepDefault('1')) {
    fail('deliverer default must stay on 保持系统记录 until an explicit choice');
  } else pass('deliverer default stays on 保持系统记录');
  if (api.xddContribShouldPatchLifecycle({isAdmin: true, resultStatus: 'delivered', fromModal: true, modalOrderId: 'a', actionOrderId: 'a', chosenStaffId: 1, keepDefault: false})) {
    // explicit current admin choice should patch even without defaultStaffId
  } else fail('explicit deliverer choice of the current admin must still patch');
  if (api.xddContribShouldPatchLifecycle({isAdmin: true, resultStatus: 'delivered', fromModal: true, chosenStaffId: '', keepDefault: true})) {
    fail('empty deliverer default must not patch');
  } else pass('explicit deliverer choice patches and empty default does not');

  if (api.xddContribRecordedStaffText(null, []) !== '当前登记：未指定' || api.xddContribRecordedStaffText(2, [{staff_id: 2, display_name: '员工甲'}]) !== '当前登记：员工甲') {
    fail('recorded staff text must show the current name or 未指定');
  } else pass('recorded staff text shows the current name or 未指定');

  if (html.indexOf('预估利润不等于实收利润，不作为奖金或分佣依据。') === -1) {
    fail('admin contribution dashboard must show the fixed profit disclaimer');
  } else pass('admin contribution dashboard shows the fixed profit disclaimer');

  const pendingListFn = extractNamedFunction(html, 'xddRenderPendingList');
  const panelFn = extractNamedFunction(html, 'xddRenderOrderContribPanel');
  if (!pendingListFn || pendingListFn.indexOf('xddContribPendingInferredLabel') === -1 || pendingListFn.indexOf('历史推断') === -1 && pendingListFn.indexOf('inferredTag') === -1) {
    fail('pending list must visibly label historical_inferred rows');
  } else pass('pending list labels historical_inferred rows');
  if (!panelFn || panelFn.indexOf('xddContribPendingInferredLabel') === -1) {
    fail('order panel must visibly label historical_inferred pending rows');
  } else pass('order panel labels historical_inferred pending rows');

  const confirmPendingFn = extractNamedFunction(html, 'xddConfirmPendingRow');
  const confirmOrderFn = extractNamedFunction(html, 'xddConfirmOrderPending');
  const reassignFn = extractNamedFunction(html, 'xddReassignOpener');
  const removeFn = extractNamedFunction(html, 'xddRemoveOrderParticipant');
  const askFn = extractNamedFunction(html, 'xddContribAskReason');
  if (!confirmPendingFn || confirmPendingFn.indexOf('xddContribConfirmReasonMessage') === -1 || confirmPendingFn.indexOf('xddContribAppendNote') === -1 || confirmPendingFn.indexOf('xddContribEnsureRowForWrite') === -1) {
    fail('dashboard confirm path must warn on historical inference and append the existing note');
  } else pass('dashboard confirm path warns and appends the existing note');
  if (!confirmOrderFn || confirmOrderFn.indexOf('xddContribConfirmReasonMessage') === -1 || confirmOrderFn.indexOf('xddContribAppendNote') === -1 || confirmOrderFn.indexOf('xddContribEnsureRowForWrite') === -1) {
    fail('order-panel confirm path must warn on historical inference and append the existing note');
  } else pass('order-panel confirm path warns and appends the existing note');
  if (!reassignFn || reassignFn.indexOf('xddContribAppendNote') === -1 || reassignFn.indexOf('xddContribEnsureRowForWrite') === -1 || reassignFn.indexOf('xddContribReassignNotePrefix') === -1) {
    fail('reassign must append the existing note and keep the inferred marker');
  } else pass('reassign appends the existing note');
  if (!removeFn || removeFn.indexOf('xddContribAppendNote') === -1 || removeFn.indexOf('xddContribEnsureRowForWrite') === -1) {
    fail('remove must append the existing note');
  } else pass('remove appends the existing note');
  if (!askFn || askFn.indexOf('xddContribReasonOpen') === -1 || askFn.indexOf('xddContribCleanReason') === -1 || html.indexOf('var xddContribReasonOpen = false') === -1) {
    fail('reason dialog must lock while open and store a cleaned reason');
  } else pass('reason dialog locks while open and stores a cleaned reason');
  if (html.indexOf('escHtml(r.note)') === -1) {
    fail('displayed contribution notes must be escaped');
  } else pass('displayed contribution notes are escaped');
}

function extractNamedFunction(src, name) {
  const needle = 'function ' + name + '(';
  const start = src.indexOf(needle);
  if (start < 0) return null;
  const brace = src.indexOf('{', start);
  if (brace < 0) return null;
  let depth = 0;
  for (let i = brace; i < src.length; i++) {
    const ch = src[i];
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return src.slice(start, i + 1);
    }
  }
  return null;
}

function loadV2Helpers() {
  const html = readUtf8('xdd-v2-supabase.html');
  const names = [
    'xddTodayMYT',
    'xddMarginGuardNum',
    'xddIsCancelledOrder',
    'xddIsDiscontinuedProject',
    'xddAnomalyReasons',
    'xddIsAnomalyOrder',
    'xddNormOrderIdent',
    'xddOrderCreatedMs',
    'xddFindDuplicateOrder',
    'xddBlank',
    'xddOrderGaps',
    'xddIsGapOrder',
    'xddGapMonthNow',
    'xddFilterGapRows',
    'xddCustCellValue',
    'xddGapIsAdminOnly',
    'xddActionableOrderGaps',
  ];
  const parts = [];
  for (const name of names) {
    const fn = extractNamedFunction(html, name);
    if (!fn) {
      fail('could not extract function ' + name + ' from xdd-v2-supabase.html');
      return null;
    }
    parts.push(fn);
  }
  const sandbox = { _canSeeCost: true, _canSeePrice: true, _canSeePassTo: true, _isAdmin: true };
  const xddCanSeeCost = function() { return !!sandbox._canSeeCost; };
  const xddCanSeePrice = function() { return !!sandbox._canSeePrice; };
  const xddCanSeePassTo = function() { return !!sandbox._canSeePassTo; };
  const xddIsAdmin = function() { return !!sandbox._isAdmin; };
  const fn = new Function(
    'xddCanSeeCost',
    'xddCanSeePrice',
    'xddCanSeePassTo',
    'xddIsAdmin',
    parts.join('\n') +
      '\nreturn {' +
      '\n  xddTodayMYT: xddTodayMYT,' +
      '\n  xddIsDiscontinuedProject: xddIsDiscontinuedProject,' +
      '\n  xddAnomalyReasons: xddAnomalyReasons,' +
      '\n  xddIsAnomalyOrder: xddIsAnomalyOrder,' +
      '\n  xddFindDuplicateOrder: xddFindDuplicateOrder,' +
      '\n  xddIsCancelledOrder: xddIsCancelledOrder,' +
      '\n  xddOrderGaps: xddOrderGaps,' +
      '\n  xddIsGapOrder: xddIsGapOrder,' +
      '\n  xddFilterGapRows: xddFilterGapRows,' +
      '\n  xddGapMonthNow: xddGapMonthNow,' +
      '\n  xddCustCellValue: xddCustCellValue,' +
      '\n  xddGapIsAdminOnly: xddGapIsAdminOnly,' +
      '\n  xddActionableOrderGaps: xddActionableOrderGaps' +
      '\n};'
  );
  return Object.assign(sandbox, fn(xddCanSeeCost, xddCanSeePrice, xddCanSeePassTo, xddIsAdmin));
}

function checkWave11aHelpers() {
  const api = loadV2Helpers();
  if (!api) return;

  const discontinued = [
    '马来西亚六个月多次商务EVISA',
    '马来西亚六个月多次商务EVISA（包签）',
    '马来西亚六个月多次商务EVISA（自备资料）',
    '马来西亚 六个月 多次 商务 evisa',
    '马来西亚6个月多次商务EVISA',
  ];
  for (const name of discontinued) {
    if (!api.xddIsDiscontinuedProject(name)) fail('xddIsDiscontinuedProject should match: ' + name);
    else pass('xddIsDiscontinuedProject matches discontinued variant');
  }
  const allowed = [
    '东马半年续签（6个月）',
    '东马半年',
    '马来西亚电子签（EVISA）',
    '西马半年演绎证',
    '西马半年老人签',
    '',
  ];
  for (const name of allowed) {
    if (api.xddIsDiscontinuedProject(name)) fail('xddIsDiscontinuedProject must not match: ' + name);
    else pass('xddIsDiscontinuedProject does not block unrelated project');
  }

  api._canSeeCost = true;
  const zeroPrice = {price: 0, cost: 100, pass_to: 'A', status: '未完成', progress: '待递交'};
  const negMargin = {price: 50, cost: 80, pass_to: 'A', status: '未完成', progress: '待递交'};
  const missingPass = {price: 100, cost: 50, pass_to: '', status: '未完成', progress: '待递交'};
  const pendingPass = {price: 100, cost: 50, pass_to: '待静香报', status: '未完成', progress: '待递交'};
  const healthy = {price: 100, cost: 50, pass_to: 'A', status: '未完成', progress: '待递交'};
  const cancelled = {price: 0, cost: 100, pass_to: '', status: '已取消', progress: '已取消'};

  function sameReasons(row, expected) {
    const got = api.xddAnomalyReasons(row);
    return JSON.stringify(got) === JSON.stringify(expected);
  }
  if (!sameReasons(zeroPrice, ['卖价为0', '负毛利'])) fail('xddAnomalyReasons zero-price mismatch: ' + JSON.stringify(api.xddAnomalyReasons(zeroPrice)));
  else pass('xddAnomalyReasons labels 卖价为0 and 负毛利');
  if (!sameReasons(negMargin, ['负毛利'])) fail('xddAnomalyReasons negative-margin mismatch: ' + JSON.stringify(api.xddAnomalyReasons(negMargin)));
  else pass('xddAnomalyReasons labels 负毛利');
  if (!sameReasons(missingPass, ['缺Pass To'])) fail('xddAnomalyReasons missing Pass To mismatch: ' + JSON.stringify(api.xddAnomalyReasons(missingPass)));
  else pass('xddAnomalyReasons labels 缺Pass To');
  if (!sameReasons(pendingPass, ['待静香报'])) fail('xddAnomalyReasons 待静香报 mismatch: ' + JSON.stringify(api.xddAnomalyReasons(pendingPass)));
  else pass('xddAnomalyReasons labels 待静香报');
  if (api.xddAnomalyReasons(healthy).length !== 0) fail('xddAnomalyReasons healthy order should be empty');
  else pass('xddAnomalyReasons healthy order has no reasons');
  if (api.xddAnomalyReasons(cancelled).length !== 0) fail('xddAnomalyReasons cancelled order should be empty');
  else pass('xddAnomalyReasons skips cancelled orders');

  for (const row of [zeroPrice, negMargin, missingPass, pendingPass, healthy, cancelled]) {
    const anomaly = api.xddIsAnomalyOrder(row);
    const reasons = api.xddAnomalyReasons(row);
    if (anomaly !== (reasons.length > 0)) {
      fail('xddIsAnomalyOrder diverged from xddAnomalyReasons for ' + JSON.stringify(row));
    }
  }
  pass('xddIsAnomalyOrder reuses xddAnomalyReasons');

  api._canSeeCost = false;
  const hiddenCostReasons = api.xddAnomalyReasons(zeroPrice);
  if (hiddenCostReasons.indexOf('卖价为0') !== -1 || hiddenCostReasons.indexOf('负毛利') !== -1) {
    fail('price/cost anomaly reasons must stay hidden when cost is not visible: ' + JSON.stringify(hiddenCostReasons));
  } else {
    pass('price/cost anomaly reasons hidden without cost visibility');
  }
  if (!api.xddIsAnomalyOrder(missingPass)) fail('Pass To anomaly must still match without cost visibility');
  else pass('Pass To anomaly still matches without cost visibility');
  api._canSeeCost = true;

  const today = api.xddTodayMYT();
  const recent = {
    id: 'r1', customer_no: 5864, name: 'TAN AH KOW', passport: 'A1234567',
    project: '东马半年', submit_date: today, status: '未完成', progress: '待递交',
  };
  const rows = [
    recent,
    {id: 'r2', customer_no: 5001, name: 'TAN AH KOW', passport: 'A1234567', project: '东马半年', submit_date: '2020-01-01', status: '未完成', progress: '待递交'},
    {id: 'r3', customer_no: 5002, name: 'TAN AH KOW', passport: 'A1234567', project: '东马半年', submit_date: today, status: '已取消', progress: '已取消'},
    {id: 'r4', customer_no: 5003, name: 'OTHER', passport: 'B7654321', project: '东马半年', submit_date: today, status: '未完成', progress: '待递交'},
    {id: 'r5', customer_no: 5004, name: 'TAN AH KOW', passport: 'A1234567', project: '东马一年', submit_date: today, status: '未完成', progress: '待递交'},
    {id: 'r6', customer_no: 5005, name: 'TAN AH KOW', passport: 'A1234567', project: '东马半年', submit_date: today, status: '未完成', progress: '待递交', deleted_at: '2026-01-01'},
  ];
  const hit = api.xddFindDuplicateOrder({name: 'TAN AH KOW', passport: 'A1234567', project: '东马半年'}, rows);
  if (!hit || hit.customer_no !== 5864) fail('xddFindDuplicateOrder should find recent same-passport same-project order, got ' + JSON.stringify(hit));
  else pass('xddFindDuplicateOrder finds recent same customer and project');

  const missPassport = api.xddFindDuplicateOrder({name: 'TAN AH KOW', passport: 'ZZ999', project: '东马半年'}, rows);
  if (missPassport) fail('xddFindDuplicateOrder must prefer passport identity over name');
  else pass('xddFindDuplicateOrder prefers passport identity');

  const nameHit = api.xddFindDuplicateOrder({name: 'TAN AH KOW', passport: '', project: '东马半年'}, rows);
  if (!nameHit || nameHit.customer_no !== 5864) fail('xddFindDuplicateOrder should fall back to exact normalized name');
  else pass('xddFindDuplicateOrder falls back to exact normalized name');

  const nameMiss = api.xddFindDuplicateOrder({name: 'tan ah kow', passport: '', project: '东马半年'}, rows);
  if (nameMiss) fail('xddFindDuplicateOrder name match should be exact after normalize, not case-folded');
  else pass('xddFindDuplicateOrder name match stays exact');

  checkGapHelpers(api);
}

function checkGapHelpers(api) {
  api._canSeeCost = true;
  api._canSeePrice = true;
  api._canSeePassTo = true;
  const complete = {
    name: 'Sample A', passport: 'P0001', followup: 'F1', project: '东马半年', agent: '直客',
    pass_to: 'A', price: 100, cost: 0, status: '已完成', progress: '已完成', submit_date: api.xddTodayMYT(),
  };
  if (api.xddOrderGaps(complete).length !== 0) fail('complete order with cost 0 should have no gaps: ' + JSON.stringify(api.xddOrderGaps(complete)));
  else pass('xddOrderGaps allows explicit cost 0');

  const missing = {
    name: '', passport: '', followup: '', project: '', agent: '',
    pass_to: '待静香报', price: 0, cost: null, status: '未完成', progress: '待递交', submit_date: api.xddTodayMYT(),
  };
  const gaps = api.xddOrderGaps(missing);
  for (const label of ['缺姓名', '缺护照号', '缺跟进人', '缺项目', '缺代理', '待静香报', '卖价为0', '缺本钱']) {
    if (gaps.indexOf(label) === -1) fail('xddOrderGaps missing label ' + label + ': ' + JSON.stringify(gaps));
    else pass('xddOrderGaps labels ' + label);
  }
  if (gaps.indexOf('负毛利') !== -1) fail('xddOrderGaps should not include 负毛利');
  else pass('xddOrderGaps does not treat negative margin as a missing-data gap');

  const anomalyPass = {price: 100, cost: 50, pass_to: '', status: '未完成', progress: '待递交', name: 'A', passport: 'P', followup: 'F', project: '东马半年', agent: '直客'};
  if (api.xddAnomalyReasons(anomalyPass).indexOf('缺Pass To') === -1 || api.xddOrderGaps(anomalyPass).indexOf('缺Pass To') === -1) {
    fail('Pass To gap must stay consistent with xddAnomalyReasons');
  } else {
    pass('Pass To gap reuses anomaly logic');
  }

  const cancelledGap = Object.assign({}, missing, {status: '已取消', progress: '已取消'});
  if (api.xddOrderGaps(cancelledGap).length !== 0) fail('cancelled orders must be excluded from gaps');
  else pass('xddOrderGaps excludes cancelled orders');
  const deletedGap = Object.assign({}, missing, {deleted_at: '2026-01-01'});
  if (api.xddOrderGaps(deletedGap).length !== 0) fail('soft-deleted orders must be excluded from gaps');
  else pass('xddOrderGaps excludes soft-deleted orders');

  api._canSeeCost = false;
  const staffGaps = api.xddOrderGaps(missing);
  if (staffGaps.indexOf('缺本钱') !== -1) fail('cost gaps must stay hidden when cost is not visible');
  else pass('cost gaps hidden without cost visibility');
  if (staffGaps.indexOf('卖价为0') === -1) fail('zero selling price should still show for roles that can see price');
  else pass('zero selling price visible when price is visible');
  api._canSeePassTo = false;
  const noPass = api.xddOrderGaps(missing);
  if (noPass.indexOf('待静香报') !== -1 || noPass.indexOf('缺Pass To') !== -1) fail('Pass To gaps must stay hidden when Pass To is not visible');
  else pass('Pass To gaps hidden without Pass To visibility');
  api._canSeeCost = true;
  api._canSeePassTo = true;

  const month = api.xddGapMonthNow();
  const rows = [
    Object.assign({}, missing, {id: 'g1', customer_no: 11, followup: 'F1', submit_date: month + '-02'}),
    Object.assign({}, missing, {id: 'g2', customer_no: 12, followup: 'F2', submit_date: '2020-01-02'}),
    Object.assign({}, complete, {id: 'g3', customer_no: 13, submit_date: month + '-03'}),
  ];
  const monthHits = api.xddFilterGapRows(rows, {scope: 'month', month: month});
  if (monthHits.length !== 1 || monthHits[0].id !== 'g1') fail('month scope should keep current-month gaps only: ' + JSON.stringify(monthHits.map(r => r.id)));
  else pass('xddFilterGapRows defaults to current-month gaps');
  const allHits = api.xddFilterGapRows(rows, {scope: 'all'});
  if (allHits.length !== 2) fail('all-history scope should include older gaps');
  else pass('xddFilterGapRows can show all history');
  const followHits = api.xddFilterGapRows(rows, {scope: 'all', follower: 'F2'});
  if (followHits.length !== 1 || followHits[0].id !== 'g2') fail('follower filter mismatch');
  else pass('xddFilterGapRows filters by follower');

  function fakeCell(text, labels) {
    var labelNodes = (labels || []).map(function(label) { return { text: label }; });
    return {
      cloneNode: function() { return fakeCell(text, labelNodes.map(function(n) { return n.text; })); },
      querySelectorAll: function(sel) {
        if (sel !== '.xdd-anomaly-reasons') return [];
        return labelNodes.map(function(node) {
          return {
            parentNode: {
              removeChild: function() {
                labelNodes = labelNodes.filter(function(n) { return n !== node; });
              },
            },
          };
        });
      },
      get textContent() {
        return text + labelNodes.map(function(n) { return n.text; }).join('');
      },
    };
  }
  if (api.xddCustCellValue(fakeCell('Sample A', ['卖价为0', '缺Pass To'])) !== 'Sample A') {
    fail('xddCustCellValue must ignore anomaly labels and return only the customer name');
  } else {
    pass('xddCustCellValue ignores anomaly labels in the name cell');
  }
  if (api.xddCustCellValue(fakeCell('NEW', [])) !== 'NEW') {
    fail('xddCustCellValue must keep text that sits outside any wrapper span');
  } else {
    pass('xddCustCellValue keeps text outside a wrapper');
  }
  const html = readUtf8('xdd-v2-supabase.html');
  if (html.includes("escHtml(d.name||'') + anomalyHtml") || html.includes('xdd-cust-name')) {
    fail('name cell must stay plain text without a wrapper span or anomaly labels');
  } else {
    pass('name cell stays plain text without a wrapper span');
  }
  if (html.includes('_gapBadgeDirty')) fail('_gapBadgeDirty should be removed');
  else pass('_gapBadgeDirty removed');
  if (!html.includes('submit_date=gte.') || !html.includes('xddWithTimeout')) {
    fail('duplicate check must use a fresh 7-day read with a timeout');
  } else {
    pass('duplicate check uses a fresh 7-day read with a timeout');
  }

  const justCreated = {
    id: 'new1', customer_no: 6001, name: 'Sample New', passport: 'N111222',
    project: '东马半年', submit_date: api.xddTodayMYT(), status: '未完成', progress: '待递交',
  };
  const justHit = api.xddFindDuplicateOrder({name: 'Sample New', passport: 'N111222', project: '东马半年'}, [justCreated]);
  if (!justHit || justHit.customer_no !== 6001) fail('just-created order must be found by duplicate check');
  else pass('duplicate check finds a just-created order');

  api._isAdmin = false;
  api._canSeeCost = false;
  const priceOnly = {
    name: 'Sample P', passport: 'P9', followup: 'F1', project: '东马半年', agent: '直客',
    pass_to: 'A', price: 0, cost: 50, status: '未完成', progress: '待递交', submit_date: api.xddTodayMYT(),
  };
  if (api.xddActionableOrderGaps(priceOnly).length !== 0) {
    fail('staff should not treat price-only gaps as actionable: ' + JSON.stringify(api.xddActionableOrderGaps(priceOnly)));
  } else {
    pass('staff actionable gaps exclude admin-only price gaps');
  }
  const mixed = Object.assign({}, priceOnly, {followup: ''});
  const mixedAction = api.xddActionableOrderGaps(mixed);
  if (mixedAction.indexOf('缺跟进人') === -1 || mixedAction.indexOf('卖价为0') !== -1) {
    fail('staff actionable gaps should keep fillable fields only: ' + JSON.stringify(mixedAction));
  } else {
    pass('staff actionable gaps keep fillable fields');
  }
  api._isAdmin = true;
  api._canSeeCost = true;
}

function extractDashPendingHelpers(html) {
  const start = html.indexOf('// ── XDD DASH PENDING HELPERS BEGIN ──');
  const end = html.indexOf('// ── XDD DASH PENDING HELPERS END ──');
  if (start === -1 || end === -1 || end <= start) return null;
  return html.slice(start, end);
}

function checkDashPendingHelpers() {
  const rel = 'xdd-v2-supabase.html';
  const html = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  const src = extractDashPendingHelpers(html);
  if (!src) {
    fail(rel + ' missing dashboard pending helper block');
    return;
  }
  let api;
  try {
    api = new Function(src + '\nreturn {xddDashPendingMeta,xddDashPendingMatch,xddDashPendingNormDate,xddDashPendingSort,xddDashPendingFilter,xddDashPendingQuery,xddDashPendingShortNo,xddDashPendingStatusMark,xddDashPendingEmptyText,xddDashPendingCountFromSummary,xddDashPendingListMatchesCount};')();
  } catch (err) {
    fail('dashboard pending helpers failed to evaluate: ' + err.message);
    return;
  }

  if (!api.xddDashPendingMeta('待递交') || !api.xddDashPendingMeta('待补资料') || !api.xddDashPendingMeta('审批中') || api.xddDashPendingMeta('待付款')) {
    fail('pending tiles must map only 待递交 / 待补资料 / 审批中');
  } else pass('pending tiles map to the three homepage counts');

  const rows = [
    {id: 'a', customer_no: 6064, name: '合成客户甲', project: '东马半年', followup: '员工甲', submit_date: '2026-12-20', status: '未完成', progress: '审批中'},
    {id: 'b', customer_no: 6001, name: '合成客户乙', project: '东马一年', followup: '员工乙', submit_date: '2026-11-02', status: '已完成', progress: '审批中'},
    {id: 'c', customer_no: 6100, name: '合成客户丙', project: '西马半年', followup: '员工甲', submit_date: '2026-12-01', status: '未完成', progress: '待递交'},
    {id: 'd', customer_no: 6101, name: '合成客户丁', project: '西马半年', followup: '员工乙', submit_date: '2026-10-01', status: '已取消', progress: '审批中', deleted_at: '2026-12-01'},
    {id: 'e', customer_no: 6102, name: '合成客户戊', project: '东马半年', followup: '', submit_date: '', status: '未完成', progress: '审批中'},
  ];
  const review = api.xddDashPendingFilter(rows, '审批中');
  if (review.length !== 3 || review[0].id !== 'b' || review[1].id !== 'a' || review[2].id !== 'e') {
    fail('审批中 list must keep completed rows, drop deleted rows, and sort oldest submit date first: ' + JSON.stringify(review.map(r => r.id)));
  } else pass('pending list keeps non-未完成 rows and sorts oldest submit date first');

  if (api.xddDashPendingFilter(rows, '待补资料').length !== 0) fail('empty pending bucket must stay empty');
  else pass('empty pending bucket stays empty');

  if (api.xddDashPendingStatusMark(rows[0]) !== '' || api.xddDashPendingStatusMark(rows[1]) !== '已完成' || api.xddDashPendingStatusMark({status: '已取消'}) !== '已取消') {
    fail('rows whose status is not 未完成 must be marked');
  } else pass('rows whose status is not 未完成 are marked');

  if (api.xddDashPendingShortNo({customer_no: 6064}) !== '#6064') fail('short order number must look like #6064');
  else pass('short order number looks like #6064');

  if (api.xddDashPendingEmptyText('待补资料') !== '当前没有待补资料订单') fail('empty state text must be Simplified Chinese');
  else pass('empty state text is Simplified Chinese');

  const q = api.xddDashPendingQuery('审批中');
  if (q.indexOf('deleted_at=is.null') === -1 || q.indexOf('progress=eq.') === -1 || q.indexOf('status=eq.') !== -1) {
    fail('pending list query must match deleted_at IS NULL and progress, regardless of status: ' + q);
  } else pass('pending list query matches progress across all statuses');
  if (/[?&](name|passport)=/i.test(q) || /passport|cost|price|pass_to|profit/i.test(q.split('select=')[1] || '')) {
    fail('pending list query must not put names or passports in filters, and must not select cost, price, profit, Pass To, or passport: ' + q);
  } else pass('pending list query keeps names and passports out of filters and omits money columns');

  const summary = {pending_submit: 1, pending_docs: 0, pending_review: 3};
  if (!api.xddDashPendingListMatchesCount(rows, summary, '审批中') || api.xddDashPendingListMatchesCount(rows, {pending_review: 2}, '审批中')) {
    fail('list length must be comparable to the tile count');
  } else pass('list length is compared with the tile count');

  const tileCount = (html.match(/<button type="button" class="pending-item"/g) || []).length;
  if (tileCount !== 3) fail('the three pending tiles must be buttons, found ' + tileCount);
  else pass('the three pending tiles are buttons');
  if (html.indexOf('aria-label="查看待递交订单名单"') === -1 || html.indexOf('aria-label="查看待补资料订单名单"') === -1 || html.indexOf('aria-label="查看审批中订单名单"') === -1) {
    fail('pending tiles must expose keyboard-accessible labels');
  } else pass('pending tiles expose keyboard-accessible labels');

  const renderFn = extractNamedFunction(html, 'xddRenderDashPendingList');
  if (!renderFn || renderFn.indexOf('escHtml') === -1) fail('pending list renderer must escape user data');
  else pass('pending list renderer escapes user data');
  if (!renderFn || /cost|profit|pass_to|price|passport/i.test(renderFn)) {
    fail('pending list renderer must not show cost, profit, Pass To, price, or passport');
  } else pass('pending list renderer hides cost, profit, Pass To, price, and passport');
  if (!renderFn || renderFn.indexOf('xddDashPendingStatusMark') === -1 || renderFn.indexOf('xddDashPendingEmptyText') === -1) {
    fail('pending list renderer must mark non-未完成 rows and show an empty state');
  } else pass('pending list renderer marks non-未完成 rows and shows an empty state');

  const fetchFn = extractNamedFunction(html, 'xddFetchDashPendingRows');
  const openFn = extractNamedFunction(html, 'xddOpenDashPendingList');
  if (!fetchFn || fetchFn.indexOf('sbSelectAllStrict') === -1 || fetchFn.indexOf('xddDashPendingQuery') === -1) {
    fail('pending list must fetch matching orders on demand');
  } else pass('pending list fetches matching orders on demand');
  if (!openFn || openFn.indexOf('_dashPendingSource') === -1 && html.indexOf('_dashPendingSource') === -1) {
    fail('pending list must stay consistent with the dashboard count source');
  } else pass('pending list tracks the dashboard count source');
  if (html.indexOf("_dashPendingSource = 'rpc'") === -1 || html.indexOf("_dashPendingSource = 'fallback'") === -1) {
    fail('dashboard load must record whether counts came from RPC or fallback');
  } else pass('dashboard load records RPC and fallback count sources');
  if (!openFn || openFn.indexOf('xddRenderDashPendingList(progress, [], {loading: true})') === -1 || openFn.indexOf('{error: true}') === -1) {
    fail('pending list must handle loading and errors');
  } else pass('pending list handles loading and errors');

  const openOrderFn = extractNamedFunction(html, 'xddOpenDashPendingOrder');
  if (!openOrderFn || openOrderFn.indexOf('openEditModal') === -1 || openOrderFn.indexOf('buildAndInsertCustRow') === -1) {
    fail('tapping a pending row must open the existing order edit flow');
  } else pass('tapping a pending row opens the existing order edit flow');
  if (html.indexOf("sbSelect('v_customers', '?id=eq.' + encodeURIComponent(id)") === -1) {
    fail('opening an order must look up by id, not by customer name or passport');
  } else pass('opening an order looks up by id');
}

function extractSalesReportHelpers(html) {
  const start = html.indexOf('// ── XDD SALES REPORT HELPERS BEGIN ──');
  const end = html.indexOf('// ── XDD SALES REPORT HELPERS END ──');
  if (start === -1 || end === -1 || end <= start) return null;
  return html.slice(start, end);
}

function checkSalesReportHelpers() {
  const rel = 'xdd-v2-supabase.html';
  const html = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  const src = extractSalesReportHelpers(html);
  if (!src) {
    fail(rel + ' missing sales report helper block');
    return;
  }
  let api;
  try {
    api = new Function(src + '\nreturn {xddSalesReportCanSee,xddSalesReportYears,xddSalesReportDefaultYear,xddSalesReportEarliestYm,xddSalesReportVisibleMonths,xddSalesReportFromSummary,xddSalesReportAggregateRows,xddSalesReportOrders,xddSalesReportValue,xddSalesReportCompact,xddSalesReportTrend,xddSalesReportTrendColor,xddSalesReportDelta,xddSalesReportBuildView,xddSalesReportSegments,xddSalesReportNeededMonths,xddSalesReportRowsQuery,xddSalesReportPrevYm};')();
  } catch (err) {
    fail('sales report helpers failed to evaluate: ' + err.message);
    return;
  }

  if (html.indexOf('年度分析') !== -1) fail('homepage feature must be named 销售业绩报表, not 年度分析');
  else pass('sales report is named 销售业绩报表');

  const btn = html.match(/id="sales-report-btn"[^>]*>销售业绩报表</);
  if (!btn || html.indexOf('class="contrib-home-entry xdd-admin-only" id="sales-report-btn"') === -1) {
    fail('销售业绩报表 button must sit in the homepage actions and stay admin-only');
  } else pass('销售业绩报表 button is admin-only');
  if (html.indexOf('dash-home-actions') === -1 || html.indexOf('工作贡献</button>') === -1 || html.indexOf('销售业绩报表</button>') === -1) {
    fail('销售业绩报表 must sit next to 工作贡献');
  } else pass('销售业绩报表 sits next to 工作贡献');
  if (html.indexOf('id="sales-report-title">销售业绩报表<') === -1 || html.indexOf('sales-report-sheet xdd-admin-only') === -1) {
    fail('sales report panel title must be 销售业绩报表 and admin-only');
  } else pass('sales report panel title is 销售业绩报表 and admin-only');
  if (html.indexOf('flex-wrap: nowrap') === -1 || html.indexOf('@media (max-width: 390px)') === -1) {
    fail('homepage action buttons must stay on one row at 390px');
  } else pass('homepage action buttons stay on one row at 390px');

  if (api.xddSalesReportDefaultYear('2026-12', '2026-12') !== '2026' || api.xddSalesReportDefaultYear('', '2025-03') !== '2025') {
    fail('default year must follow the selected dashboard month');
  } else pass('default year follows the selected dashboard month');

  const years = api.xddSalesReportYears(['2026-12', '2025-01', '2026-02', 'bad'], '2024');
  if (years.join(',') !== '2026,2025,2024') fail('year picker must list years that have data: ' + years.join(','));
  else pass('year picker lists years that have data');

  const visible = api.xddSalesReportVisibleMonths('2026', '2026-03', ['2026-01']);
  if (visible.length !== 3 || visible[2].ym !== '2026-03' || !visible[2].inProgress || visible.some(m => m.ym > '2026-03')) {
    fail('future months must be omitted and the current month marked in progress: ' + JSON.stringify(visible));
  } else pass('future months are omitted and the current month is marked in progress');
  const midYear = api.xddSalesReportVisibleMonths('2026', '2026-12', ['2026-07', '2026-09', '2026-12']);
  if (midYear.length !== 6 || midYear[0].ym !== '2026-07' || midYear.some(m => m.ym < '2026-07') || !midYear.some(m => m.ym === '2026-08')) {
    fail('chart and table must start at the first month with data and keep later gap months: ' + JSON.stringify(midYear.map(m => m.ym)));
  } else pass('visible months start at the first month with data and keep later gaps');
  if (api.xddSalesReportVisibleMonths('2025', '2026-03', ['2025-04']).length !== 9) fail('a past year must start at its first month with data');
  else pass('a past year starts at its first month with data');
  if (api.xddSalesReportEarliestYm(['2026-09', '2026-07', 'bad']) !== '2026-07') fail('earliest month must come from available months');
  else pass('earliest month is derived from available months');

  if (api.xddSalesReportFromSummary({month: '2026-12', month_customers: 8, month_rev_rm: null, month_rev_rmb: null, month_profit_rm: null, month_profit_rmb: null})) {
    fail('null money fields must not be treated as visible sales figures');
  } else pass('null money fields are rejected');
  const fromRpc = api.xddSalesReportFromSummary({month: '2026-12', month_customers: 8, month_rev_rm: 100, month_rev_rmb: 20, month_profit_rm: 40, month_profit_rmb: 5});
  if (!fromRpc || fromRpc.revRm !== 100 || fromRpc.profitRm !== 40) fail('RPC month summary mapping failed');
  else pass('RPC month summary maps to homepage card money fields');

  const agg = api.xddSalesReportAggregateRows([
    {submit_date: '2026-12-02', status: '已完成', price: 100, cost: 40, extra_fee: 9, share_profit: 7, cost_type: 'RM'},
    {submit_date: '2026-12-03', status: '未完成', price: 50, cost: 10, cost_type: 'RMB'},
    {submit_date: '2026-12-04', status: '已取消', price: 80, cost: 10, cost_type: 'RM'},
    {submit_date: '2026-12-05', status: '已完成', price: 70, cost: 10, cost_type: 'RM', deleted_at: '2026-12-06'},
    {submit_date: '2026-11-01', status: '已完成', price: 30, cost: 5, cost_type: 'RM'},
  ]);
  if (!agg['2026-12'] || agg['2026-12'].ordersRm !== 1 || agg['2026-12'].ordersRmb !== 1 || agg['2026-12'].revRm !== 100 || agg['2026-12'].profitRm !== 60 || agg['2026-12'].revRmb !== 50 || agg['2026-12'].profitRmb !== 40) {
    fail('order counts and money must follow currency and homepage RPC rules: ' + JSON.stringify(agg['2026-12']));
  } else pass('order counts follow currency and exclude cancelled and deleted orders');
  if (api.xddSalesReportOrders(agg['2026-12'], 'RM') !== 1 || api.xddSalesReportOrders(agg['2026-12'], 'RMB') !== 1) {
    fail('单数 must switch with the selected currency');
  } else pass('单数 switches with the selected currency');

  if (api.xddSalesReportValue(agg['2026-12'], 'revenue', 'RM') !== 100 || api.xddSalesReportValue(agg['2026-12'], 'profit', 'RMB') !== 40) {
    fail('metric and currency switches must not mix RM and RMB');
  } else pass('metric and currency switches keep RM and RMB apart');
  if (api.xddSalesReportCompact(860000) !== '86万' || api.xddSalesReportCompact(12500) !== '1.3万') {
    fail('chart labels must use compact amounts: ' + api.xddSalesReportCompact(860000) + ' / ' + api.xddSalesReportCompact(12500));
  } else pass('chart labels use compact amounts');

  if (api.xddSalesReportTrend(12, 10) !== 'up' || api.xddSalesReportTrend(8, 10) !== 'down' || api.xddSalesReportTrend(10, 10) !== 'flat') {
    fail('trend helper must distinguish up, down, and flat');
  } else pass('trend helper distinguishes up, down, and flat');
  if (api.xddSalesReportTrendColor('up') !== '#06B6D4' || api.xddSalesReportTrendColor('down') !== '#EF4444' || api.xddSalesReportTrendColor('flat') !== '#94A3B8') {
    fail('rising segments must be cyan, falling segments red, and flat segments neutral');
  } else pass('wave colors are cyan, red, and neutral');

  const delta = api.xddSalesReportDelta(120, 100);
  if (delta.amount !== 20 || Math.abs(delta.pct - 20) > 0.001 || delta.dir !== 'up') fail('month delta amount and percent are wrong');
  else pass('month delta reports amount and percent');
  if (api.xddSalesReportDelta(10, 0).pct !== null) fail('percent change must stay empty when the previous month is 0');
  else pass('percent change stays empty when the previous month is 0');

  const view = api.xddSalesReportBuildView('2026', '2026-02', {
    '2025-12': {month: '2025-12', ordersRm: 1, ordersRmb: 0, revRm: 50, revRmb: 0, profitRm: 10, profitRmb: 0},
    '2026-01': {month: '2026-01', ordersRm: 2, ordersRmb: 0, revRm: 80, revRmb: 0, profitRm: 20, profitRmb: 0},
    '2026-02': {month: '2026-02', ordersRm: 3, ordersRmb: 1, revRm: 60, revRmb: 9, profitRm: 15, profitRmb: 4},
    '2026-03': {month: '2026-03', ordersRm: 9, ordersRmb: 0, revRm: 999, revRmb: 0, profitRm: 1, profitRmb: 0},
  }, 'revenue', 'RM', ['2025-12', '2026-01', '2026-02']);
  if (view.length !== 2 || view[1].inProgress !== true || view[0].delta.amount !== 30 || view[1].delta.dir !== 'down' || view[1].orders !== 3) {
    fail('monthly view must skip future months and compare with the previous month: ' + JSON.stringify(view));
  } else pass('monthly view skips future months and compares with the previous month');
  const firstView = api.xddSalesReportBuildView('2026', '2026-09', {
    '2026-07': {month: '2026-07', ordersRm: 4, ordersRmb: 2, revRm: 80, revRmb: 20, profitRm: 20, profitRmb: 5},
    '2026-09': {month: '2026-09', ordersRm: 3, ordersRmb: 0, revRm: 60, revRmb: 0, profitRm: 15, profitRmb: 0},
  }, 'revenue', 'RM', ['2026-07', '2026-09']);
  if (firstView.length !== 3 || firstView[0].ym !== '2026-07' || firstView[0].delta.amount !== null || firstView[1].ym !== '2026-08' || firstView[1].rev !== 0 || firstView[1].orders !== 0) {
    fail('first data month must show no comparison and a later gap month must stay zero: ' + JSON.stringify(firstView));
  } else pass('first data month shows no comparison and later gap months stay zero');
  const segs = api.xddSalesReportSegments(view);
  if (segs.length !== 1 || segs[0].color !== '#EF4444') fail('chart segments must color a drop red: ' + JSON.stringify(segs));
  else pass('chart segments color a drop red');

  const needed = api.xddSalesReportNeededMonths('2026', '2026-09', ['2026-07', '2026-09']);
  if (needed[0] !== '2026-07' || needed.indexOf('2026-08') === -1 || needed.indexOf('2026-10') !== -1) {
    fail('loader must start at the first data month and include later gaps: ' + needed.join(','));
  } else pass('loader starts at the first data month and includes later gaps');
  const q = api.xddSalesReportRowsQuery('2026-07', '2026-12');
  if (q.indexOf('deleted_at=is.null') === -1 || q.indexOf('cost_type') === -1 || q.indexOf('price') === -1 || q.indexOf('cost') === -1 || /passport|name/.test(q)) {
    fail('sales report query must read the homepage money columns without customer identity: ' + q);
  } else pass('sales report query reads money columns without customer identity');

  const openFn = extractNamedFunction(html, 'xddOpenSalesReport');
  const loadFn = extractNamedFunction(html, 'xddSalesReportLoadRows');
  const renderFn = extractNamedFunction(html, 'xddRenderSalesReport');
  const chartFn = extractNamedFunction(html, 'xddSalesReportChartSvg');
  if (!openFn || openFn.indexOf('xddSalesReportCanSee') === -1 || openFn.indexOf('loading: true') === -1 || openFn.indexOf('error: true') === -1) {
    fail('sales report must be admin-only and handle loading and errors');
  } else pass('sales report is admin-only and handles loading and errors');
  if (!loadFn || loadFn.indexOf('sbSelectAllStrict') === -1 || loadFn.indexOf('v_customers') === -1 || loadFn.indexOf('xddSalesReportAggregateRows') === -1 || loadFn.indexOf('_salesReportByMonth') === -1) {
    fail('sales report must aggregate v_customers on demand and cache the result');
  } else pass('sales report aggregates v_customers on demand and caches the result');
  if (!renderFn || renderFn.indexOf('进行中') === -1 || renderFn.indexOf('xddSalesReportChartSvg') === -1 || renderFn.indexOf('sales-report-mrow') === -1) {
    fail('sales report renderer must draw the wave chart, mark the current month, and use compact mobile rows');
  } else pass('sales report renderer draws the wave chart and compact mobile rows');
  if (!chartFn || chartFn.indexOf('xddSalesReportCompact') === -1 || chartFn.indexOf('sales-report-axis') === -1 || chartFn.indexOf('sales-report-amt') === -1) {
    fail('chart must show compact amount labels and a y-axis');
  } else pass('chart shows compact amount labels and a y-axis');
  if (html.indexOf('xddOpenDashPendingList') === -1 || html.indexOf('dash-pending-sheet') === -1) {
    fail('pending order list from main must stay in place');
  } else pass('pending order list from main stays in place');
}

function checkStaffSelfIntakeRole() {
  const rel = 'xdd-v2-supabase.html';
  const html = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  const required = [
    'staff_self_intake',
    'XDD_SELF_INTAKE_ALLOWED',
    'xddIsSelfIntake',
    'xddLandingPage',
    '录单员工',
    '我的订单',
    'xdd-self-intake-hide',
    'xdd-role-staff_self_intake',
    'xddFillSelfIntakeCustChrome',
    'xddSelfIntakeStatsFromRows',
    'xddSelfIntakeLoadedRows',
    '内部录单',
    '内部员工快速录入客户资料',
    "XDD_LOGIN_ROLES = ['admin', 'staff', 'assistant_service', 'staff_self_intake']",
  ];
  for (const token of required) {
    if (!html.includes(token)) fail(rel + ' missing staff_self_intake invariant: ' + token);
    else pass(rel + ' contains ' + token);
  }
  if (html.includes('frontend-contract') || /@[a-z0-9.-]+\.internal/i.test(html)) {
    fail(rel + ' must not contain the contract filename or internal account emails');
  } else pass(rel + ' does not embed the contract filename or internal account emails');

  const names = [
    'xddMakeError',
    'xddErrorText',
    'xddIsAdmin',
    'xddIsOwner',
    'xddIsSelfIntake',
    'xddCanSeeCost',
    'xddCanExport',
    'xddCanDelete',
    'xddCanFinance',
    'xddRoleLabel',
    'xddPageAllowed',
    'xddLandingPage',
    'xddFilterCustomerUpdate',
    'xddLifecycleUnpaid',
    'xddLifecycleCurrency',
    'xddLifecycleCompleteBlockReason',
  ];
  const parts = [];
  for (const name of names) {
    const fn = extractNamedFunction(html, name);
    if (!fn) {
      fail('could not extract function ' + name + ' from ' + rel);
      return;
    }
    parts.push(fn);
  }
  const constNeedles = [
    "const XDD_STAFF_LOCKED = ['price', 'extra_fee', 'deposit', 'cost_type', 'cost', 'share_profit'];",
    "const XDD_ASSIST_ALLOWED = ['progress', 'status', 'note'];",
    "const XDD_SELF_INTAKE_ALLOWED = ['progress', 'note', 'remark'];",
    "const XDD_SYSTEM_COLS = ['id', 'created_by', 'updated_by', 'updated_at', 'created_at', 'customer_no', 'deleted_at', 'deleted_by', 'delete_reason'];",
  ];
  for (const line of constNeedles) {
    if (!html.includes(line)) {
      fail(rel + ' missing role constant: ' + line);
      return;
    }
  }

  let api;
  try {
    api = new Function(
      constNeedles.join('\n') +
      '\nvar xddRole = null;\n' +
      'function calcPending(price, extra, deposit) { return (parseFloat(price) || 0) + (parseFloat(extra) || 0) - (parseFloat(deposit) || 0); }\n' +
      parts.join('\n') +
      '\nreturn {setRole: function(r) { xddRole = r; }, xddErrorText: xddErrorText, xddIsAdmin: xddIsAdmin, xddIsSelfIntake: xddIsSelfIntake, xddCanSeeCost: xddCanSeeCost, xddCanExport: xddCanExport, xddCanDelete: xddCanDelete, xddCanFinance: xddCanFinance, xddRoleLabel: xddRoleLabel, xddPageAllowed: xddPageAllowed, xddLandingPage: xddLandingPage, xddFilterCustomerUpdate: xddFilterCustomerUpdate, xddLifecycleCompleteBlockReason: xddLifecycleCompleteBlockReason};'
    )();
  } catch (err) {
    fail('staff_self_intake helpers failed to evaluate: ' + err.message);
    return;
  }

  const roles = {
    admin: {role: 'admin', display_name: '管理员', is_owner: false},
    owner: {role: 'admin', display_name: '老板', is_owner: true},
    staff: {role: 'staff', display_name: '员工甲', is_owner: false},
    assistant: {role: 'assistant_service', display_name: '助理', is_owner: false},
    intake: {role: 'staff_self_intake', display_name: '录单甲', is_owner: false},
  };

  api.setRole(roles.intake);
  if (!api.xddIsSelfIntake() || api.xddIsAdmin() || api.xddCanSeeCost() || api.xddCanExport() || api.xddCanDelete() || api.xddCanFinance()) {
    fail('staff_self_intake must hide cost, export, delete, and finance');
  } else pass('staff_self_intake hides cost, export, delete, and finance');
  if (api.xddRoleLabel() !== '录单员工') fail('staff_self_intake label must be 录单员工');
  else pass('staff_self_intake label is 录单员工');
  if (api.xddLandingPage() !== 'addcustomer') fail('staff_self_intake must land on addcustomer');
  else pass('staff_self_intake lands on 新增客户');
  const intakePages = ['dashboard', 'customers', 'addcustomer', 'gaps', 'projects', 'finance', 'contribution', 'workorder', 'archive', 'claim'];
  const intakeAllowed = intakePages.filter(function(id) { return api.xddPageAllowed(id); });
  if (JSON.stringify(intakeAllowed) !== JSON.stringify(['customers', 'addcustomer'])) {
    fail('staff_self_intake pages must be only customers and addcustomer, got ' + JSON.stringify(intakeAllowed));
  } else pass('staff_self_intake can open only 我的订单 and 新增客户');

  const intakeFilter = api.xddFilterCustomerUpdate({progress: '待补资料', remark: '跟进中', note: '电话已打', status: '已完成', pass_to: '上家', price: 100, followup: '别人'});
  if (JSON.stringify(intakeFilter.payload) !== JSON.stringify({progress: '待补资料', remark: '跟进中', note: '电话已打'})) {
    fail('staff_self_intake update whitelist mismatch: ' + JSON.stringify(intakeFilter));
  } else pass('staff_self_intake updates only progress, remark, and note');
  if (intakeFilter.payload.status) fail('staff_self_intake must not send status');
  else pass('staff_self_intake update payload omits status');

  const gateMsg = api.xddErrorText({status: 400, code: '23514', message: 'LIFECYCLE_PAYMENT_GATE: 订单尚未完成收款'});
  if (!/[\u4e00-\u9fff]/.test(gateMsg) || gateMsg.indexOf('LIFECYCLE_PAYMENT_GATE') !== -1) {
    fail('LIFECYCLE_PAYMENT_GATE must map to a clear Chinese message, got ' + gateMsg);
  } else pass('LIFECYCLE_PAYMENT_GATE maps to a clear Chinese message');

  const blocked = api.xddLifecycleCompleteBlockReason({lifecycle_enforced: true, status: '未完成', progress: '审批中', delivered_at: null, price: 100, extra_fee: 0, deposit: 0}, '未完成', '已完成', '1001');
  if (!blocked || blocked.indexOf('已完成') === -1 || blocked.indexOf('管理员') === -1) {
    fail('staff_self_intake lifecycle complete block must be Chinese and mention admin, got ' + blocked);
  } else pass('staff_self_intake sees a Chinese lifecycle block when completing an unpaid order');

  api.setRole(roles.staff);
  if (api.xddRoleLabel() !== '员工 / Staff' || api.xddLandingPage() !== 'dashboard' || !api.xddPageAllowed('dashboard') || !api.xddPageAllowed('gaps') || api.xddPageAllowed('finance') || api.xddCanSeeCost()) {
    fail('staff role behavior changed');
  } else pass('staff role navigation and cost visibility stay unchanged');
  const staffFilter = api.xddFilterCustomerUpdate({name: 'TAN', price: 10, progress: '待递交'});
  if (staffFilter.payload.name !== 'TAN' || staffFilter.payload.progress !== '待递交' || staffFilter.payload.price) {
    fail('staff update filter changed: ' + JSON.stringify(staffFilter));
  } else pass('staff update filter still locks price and allows name');

  api.setRole(roles.assistant);
  if (api.xddRoleLabel() !== '助理服务' || api.xddLandingPage() !== 'addcustomer' || !api.xddPageAllowed('dashboard') || api.xddPageAllowed('gaps') || api.xddPageAllowed('contribution')) {
    fail('assistant_service role behavior changed');
  } else pass('assistant_service landing and pages stay unchanged');
  const assistFilter = api.xddFilterCustomerUpdate({progress: '待处理', status: '未完成', note: 'n', remark: 'r', name: 'X'});
  if (JSON.stringify(assistFilter.payload) !== JSON.stringify({progress: '待处理', status: '未完成', note: 'n'})) {
    fail('assistant_service update whitelist changed: ' + JSON.stringify(assistFilter));
  } else pass('assistant_service still updates only progress, status, and note');

  api.setRole(roles.admin);
  if (api.xddRoleLabel() !== '管理员 / Admin' || !api.xddPageAllowed('finance') || !api.xddCanSeeCost() || !api.xddCanExport() || api.xddLandingPage() !== 'dashboard') {
    fail('admin role behavior changed');
  } else pass('admin role pages and cost visibility stay unchanged');
  const adminFilter = api.xddFilterCustomerUpdate({price: 10, cost: 3, status: '已完成'});
  if (adminFilter.payload.price !== 10 || adminFilter.payload.cost !== 3 || adminFilter.payload.status !== '已完成') {
    fail('admin update filter changed: ' + JSON.stringify(adminFilter));
  } else pass('admin update filter still allows finance fields');

  api.setRole(roles.owner);
  if (api.xddRoleLabel() !== '老板 / Owner') fail('owner label changed');
  else pass('owner label stays 老板 / Owner');

  api.setRole(null);
  if (api.xddPageAllowed('customers') || api.xddRoleLabel() !== '未登录') fail('logged-out role helpers changed');
  else pass('logged-out helpers stay unchanged');

  if (html.indexOf("if (XDD_LOGIN_ROLES.indexOf(u.role) === -1)") === -1) {
    fail('login must keep rejecting roles outside the allow-list, including readonly_analyst');
  } else pass('login still rejects roles outside the allow-list');
  if (html.indexOf("loadDashboardStatsFromSupabase") === -1 || html.indexOf("if (typeof xddIsSelfIntake === 'function' && xddIsSelfIntake()) return;") === -1) {
    fail('staff_self_intake must skip dashboard summary RPC');
  } else pass('staff_self_intake skips dashboard summary RPC');

  const fillFn = extractNamedFunction(html, 'xddFillSelfIntakeCustChrome');
  const statsFn = extractNamedFunction(html, 'xddSelfIntakeStatsFromRows');
  const monthFn = extractNamedFunction(html, 'xddSelfIntakeMonthKey');
  const pagedFn = extractNamedFunction(html, 'xddCustIdxLoadPaged');
  const loadFn = extractNamedFunction(html, 'xddCustIdxLoadFresh');
  if (!fillFn || fillFn.indexOf('xddSelfIntakeLoadedSetIsComplete') === -1 || fillFn.indexOf('_xddSelfIntakeChromeInflight') === -1 || fillFn.indexOf('xddWithTimeout') !== -1) {
    fail('staff_self_intake cards must share one fill, paint only a complete unfiltered set, and wait for the index');
  } else pass('staff_self_intake cards share one fill and wait for the unfiltered index');
  if (!pagedFn || pagedFn.indexOf('xddCustIdxSelectCols') === -1 || pagedFn.indexOf('count=exact') === -1 || pagedFn.indexOf('all.length !== total') === -1) {
    fail('staff_self_intake index must page v_customers and verify the exact count');
  } else pass('staff_self_intake index pages v_customers and verifies the exact count');
  if (!loadFn || loadFn.indexOf('xddIsSelfIntake') === -1 || loadFn.indexOf('xddCustIdxLoadPaged') === -1 || loadFn.indexOf('xddCustIdxSegments') === -1) {
    fail('staff_self_intake must use the paged index while other roles keep the segmented path');
  } else pass('staff_self_intake uses the paged index and other roles keep segments');
  if (html.indexOf('shareInflight && inflight.has(k)') === -1) {
    fail('staff_self_intake identical index loads must share one in-flight request');
  } else pass('staff_self_intake identical index loads share one in-flight request');
  if (!statsFn || !monthFn) {
    fail('could not extract staff_self_intake stats helpers');
  } else {
    try {
      const statsApi = new Function(monthFn + '\n' + statsFn + '\nreturn {xddSelfIntakeStatsFromRows: xddSelfIntakeStatsFromRows};')();
      const stats = statsApi.xddSelfIntakeStatsFromRows([
        {status: '未完成', submit_date: '2026-12-20'},
        {status: '已完成', submit_date: '2026/12/21'},
        {status: '已取消', submit_date: '2026-11-02'},
        {status: '未完成', submit_date: '2026-12-01', deleted_at: '2026-12-02'},
      ], '2026-12');
      if (stats.total !== 3 || stats.incomplete !== 1 || stats.complete !== 1 || stats.monthNew !== 2) {
        fail('staff_self_intake stats from loaded rows are wrong: ' + JSON.stringify(stats));
      } else pass('staff_self_intake stats count loaded rows and current-month orders');
      if (JSON.stringify(stats.months) !== JSON.stringify(['2026-12', '2026-11'])) {
        fail('staff_self_intake month filter keys are wrong: ' + JSON.stringify(stats.months));
      } else pass('staff_self_intake month filter accepts slash and dash dates');
    } catch (err) {
      fail('staff_self_intake stats helpers failed to evaluate: ' + err.message);
    }
  }
  if (html.indexOf('id="add-page-badge"') === -1 || html.indexOf('id="add-page-sub"') === -1) {
    fail('add-customer badge and subtitle need ids so staff_self_intake can relabel them');
  } else pass('add-customer badge and subtitle can be relabeled for staff_self_intake');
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
  checkWave11aHelpers();
  checkDashPendingHelpers();
  checkSalesReportHelpers();
  checkStaffSelfIntakeRole();

  console.log('');
  console.log(passes.length + ' passed, ' + failures.length + ' failed');
  if (failures.length) process.exit(1);
}

main();
