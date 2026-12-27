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
  checkWave11aHelpers();

  console.log('');
  console.log(passes.length + ' passed, ' + failures.length + ' failed');
  if (failures.length) process.exit(1);
}

main();
