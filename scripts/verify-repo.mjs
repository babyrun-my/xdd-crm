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

  console.log('');
  console.log(passes.length + ' passed, ' + failures.length + ' failed');
  if (failures.length) process.exit(1);
}

main();
