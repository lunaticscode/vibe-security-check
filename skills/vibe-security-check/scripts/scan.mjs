#!/usr/bin/env node
// 프로젝트를 읽기만 해서 검사하고 JSON으로 출력한다. 비밀값은 앞 4글자만 남기고 가린다.
//   node scan.mjs [프로젝트 폴더]
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve, sep } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { opengrepBin, rulesReady, RULES_DIR } from './install.mjs';

const ROOT = resolve(process.argv[2] ?? '.');
const SKIP_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', 'dist', 'build', '.next', '.nuxt', '.turbo', 'out',
  'coverage', '__pycache__', 'vendor', 'target', '.gradle', 'Pods']);
const LOCK = /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|Pipfile\.lock|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock)$/;
const ENV_FILE = /(^|\/)\.env(\.[^/]+)?$/;
const ENV_SAMPLE = /\.(example|sample|template|dist|defaults)$/i;
const isEnv = (p) => ENV_FILE.test(p) && !ENV_SAMPLE.test(p);
const MAX_BYTES = 1_000_000;
const HISTORY_MS = 180_000;
const MAX_LIST = 30;

// ── 비밀값 ────────────────────────────────────────────────
// public: 원래 공개되는 경우가 있어 사람이 확인해야 하는 키
const SECRETS = [
  ['Anthropic API 키', /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
  ['OpenAI API 키', /\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{48}\b/g],
  ['AWS 액세스 키', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['GitHub 토큰', /\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{60,}/g],
  ['GitLab 토큰', /\bglpat-[A-Za-z0-9_-]{20,}/g],
  ['Slack 토큰', /\bxox[abeoprs]-[A-Za-z0-9-]{20,}/g],
  ['Stripe 비밀 키', /\b[sr]k_live_[A-Za-z0-9]{20,}/g],
  ['Supabase 비밀 키', /\bsb_secret_[A-Za-z0-9_-]{20,}/g],
  ['SendGrid 키', /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}/g],
  ['Meta·Threads 토큰', /\b(?:THAA|THQV|EAA|IGAA)[A-Za-z0-9]{60,}/g],
  ['개인 키 파일', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g],
  ['DB 접속 주소(비밀번호 포함)', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s:@/'"`<>${}]*:[^\s@/'"`<>${}]{6,}@(?!localhost|127\.0\.0\.1|db[:/]|postgres[:/])[^\s'"`<>]+/g],
  ['Google API 키', /\bAIza[0-9A-Za-z_-]{35}/g, 'public'],
];
const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{20,}/g;
const PLACEHOLDER = /example|your[-_]?|placeholder|dummy|changeme|x{6,}|\*{3,}|1234567890|password@|:password|:postgres@/i;

const mask = (v) => (v.startsWith('-----') ? '(개인 키)' : v.includes('://') ? `${v.split('://')[0]}://(가림)` : `${v.slice(0, 4)}…(${v.length}자)`);

function secretsIn(line) {
  if (line.length > 20_000) line = line.slice(0, 20_000);
  const out = [];
  for (const [kind, re, pub] of SECRETS) {
    for (const m of line.matchAll(re)) {
      if (!PLACEHOLDER.test(m[0])) out.push({ kind, value: m[0], maybePublic: Boolean(pub) });
    }
  }
  for (const m of line.matchAll(JWT)) {
    try { // Supabase의 anon 키는 공개용이라 건너뛰고 service_role만 잡는다
      if (JSON.parse(Buffer.from(m[1], 'base64url')).role === 'service_role') {
        out.push({ kind: 'Supabase service_role 키', value: m[0], maybePublic: false });
      }
    } catch { /* JWT 모양일 뿐인 문자열 */ }
  }
  return out;
}
function redact(text) {
  for (const { value } of secretsIn(text)) text = text.replaceAll(value, mask(value));
  return text;
}
const fp = (v) => createHash('sha256').update(v).digest('hex');

// ── 파일 목록 ─────────────────────────────────────────────
// fsmonitor를 끄는 이유: 남의 저장소 설정에 적힌 명령이 실행되지 않게 한다
const GIT = ['-C', ROOT, '-c', 'core.fsmonitor=false', '-c', 'core.quotePath=false'];
const git = (...args) => spawnSync('git', [...GIT, ...args], { encoding: 'utf8', maxBuffer: 256e6 });
const isGit = git('rev-parse', '--is-inside-work-tree').stdout?.trim() === 'true';

function walk(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && !existsSync(join(p, 'pyvenv.cfg'))) walk(p, out);
    } else if (e.isFile()) out.push(relative(ROOT, p).split(sep).join('/'));
  }
  return out;
}
const onDisk = walk(ROOT);
const tracked = isGit ? new Set(git('ls-files', '-z').stdout.split('\0').filter(Boolean)) : new Set();
const files = isGit
  ? git('ls-files', '-z', '-co', '--exclude-standard').stdout.split('\0').filter((p) => p && !p.split('/').some((d) => SKIP_DIRS.has(d)))
  : onDisk;

function read(p) {
  try {
    const full = join(ROOT, p);
    if (statSync(full).size > MAX_BYTES) { skippedLarge.push(p); return null; }
    const buf = readFileSync(full);
    return buf.subarray(0, 8000).includes(0) ? null : buf.toString('utf8');
  } catch { return null; }
}
const skippedLarge = [];
const texts = new Map();
for (const p of files) {
  if (LOCK.test(p) || isEnv(p)) continue; // 로컬 .env는 키가 있어야 할 곳이다
  const t = read(p);
  if (t !== null) texts.set(p, t);
}
const lineOf = (text, index) => text.slice(0, index).split('\n').length;
const cap = (list, max = MAX_LIST) => (list.length > max ? [...list.slice(0, max), `외 ${list.length - max}개`] : list);

// ── 1. 코드 안의 비밀값 ────────────────────────────────────
const bySecret = new Map(); // 같은 값은 한 건으로 묶는다
for (const [p, text] of texts) {
  text.split('\n').forEach((line, i) => {
    for (const s of secretsIn(line)) {
      const key = fp(s.value);
      const f = bySecret.get(key) ?? { kind: s.kind, masked: mask(s.value), maybePublic: s.maybePublic, trackedByGit: false, at: [] };
      const at = `${p}:${i + 1}`;
      if (!f.at.includes(at)) f.at.push(at);
      f.trackedByGit ||= tracked.has(p);
      bySecret.set(key, f);
    }
  });
}
const secretLines = new Set([...bySecret.values()].flatMap((f) => f.at));

// ── 2. .env ──────────────────────────────────────────────
const PUBLIC_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)/;
const SECRET_NAME = /SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|ADMIN_KEY/;
const envOnDisk = onDisk.filter(isEnv);
const env = {
  trackedByGit: [...tracked].filter(isEnv),
  notIgnored: isGit ? envOnDisk.filter((p) => !tracked.has(p) && git('check-ignore', '-q', '--', p).status !== 0) : [],
  publicNameButSecret: [],
};
for (const p of envOnDisk) {
  for (const line of (read(p) ?? '').split('\n')) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m || !PUBLIC_PREFIX.test(m[1]) || !m[2].trim()) continue;
    if (SECRET_NAME.test(m[1]) || secretsIn(m[2]).some((s) => !s.maybePublic)) env.publicNameButSecret.push({ name: m[1], at: p });
  }
}
for (const [p, text] of texts) {
  for (const m of text.matchAll(/\b(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|ADMIN_KEY)[A-Z0-9_]*/g)) {
    env.publicNameButSecret.push({ name: m[0], at: `${p}:${lineOf(text, m.index)}` });
  }
}

// ── 3. git 기록 ───────────────────────────────────────────
async function history() {
  if (!isGit) return { checked: false, reason: 'git 저장소가 아님' };
  if (git('rev-parse', '--verify', '-q', 'HEAD').status !== 0) return { checked: false, reason: '커밋이 없음' };
  const child = spawn('git', [...GIT, 'log', '--all', '-p', '-U0', '--relative', '--no-color', '--no-ext-diff', '--no-textconv',
    '--diff-merges=off', '--format=%x01%h %cs', '--', '.'], { stdio: ['ignore', 'pipe', 'ignore'] });
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; child.kill(); }, HISTORY_MS);
  const closed = new Promise((r) => child.on('close', r));
  const found = new Map();
  const envFiles = new Map();
  let commit = '', file = '', commits = 0;
  for await (const line of createInterface({ input: child.stdout, crlfDelay: Infinity })) {
    if (line[0] === '\x01') { commit = line.slice(1); commits++; continue; }
    if (line.startsWith('+++ ')) {
      file = line.startsWith('+++ b/') ? line.slice(6).replace(/\t$/, '') : '';
      if (file && isEnv(file)) envFiles.set(file, commit); // 최신순이라 마지막에 남는 것이 처음 올라간 커밋
      continue;
    }
    if (line[0] !== '+' || !file || LOCK.test(file)) continue;
    for (const s of secretsIn(line.slice(1))) {
      found.set(fp(s.value), { kind: s.kind, at: file, masked: mask(s.value), maybePublic: s.maybePublic, firstCommit: commit, stillInCode: bySecret.has(fp(s.value)) });
    }
  }
  const code = await closed;
  clearTimeout(timer);
  return {
    checked: true, complete: !timedOut && code === 0, commits,
    shallow: git('rev-parse', '--is-shallow-repository').stdout.trim() === 'true',
    secrets: cap([...found.values()]),
    envFiles: [...envFiles].map(([path, firstCommit]) => ({ path, firstCommit })),
    remotes: git('remote').stdout.split('\n').filter(Boolean),
  };
}

// ── 4. opengrep ──────────────────────────────────────────
const RULE_DIRS = ['bash', 'c', 'csharp', 'dockerfile', 'generic', 'go', 'html', 'java', 'javascript', 'json', 'kotlin',
  'php', 'python', 'ruby', 'rust', 'scala', 'swift', 'terraform', 'typescript', 'yaml'];
function opengrep() {
  const args = ['scan', '--json', '--quiet', '--taint-intrafile', '--exclude', '.env', '--exclude', '.env.*', '--max-target-bytes', String(MAX_BYTES)];
  for (const d of RULE_DIRS) args.push('--config', join(RULES_DIR, d));
  const r = spawnSync(opengrepBin(), [...args, '.'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 512e6, timeout: 900_000 });
  let data;
  try { data = JSON.parse(r.stdout); } catch {
    return { ok: false, error: redact((r.error?.message || r.stderr || `종료 코드 ${r.status}`).slice(0, 500)) };
  }
  const groups = new Map();
  let nonSecurity = 0;
  for (const f of data.results) {
    const meta = f.extra.metadata ?? {};
    if (meta.category !== 'security') { nonSecurity++; continue; }
    const at = `${f.path.split(sep).join('/').replace(/^\.\//, '')}:${f.start.line}`;
    const rule = f.check_id.split('.').slice(-1)[0];
    const isSecret = /generic\.secrets/.test(f.check_id);
    if (isSecret && secretLines.has(at)) continue; // 위에서 이미 잡음
    const g = groups.get(f.check_id) ?? {
      rule, severity: f.extra.severity, confidence: meta.confidence ?? 'UNKNOWN',
      // 비밀값 규칙의 설명에는 값이 섞일 수 있어 싣지 않는다
      message: isSecret ? '비밀값으로 보이는 문자열. 값은 출력하지 않음' : redact(f.extra.message.replace(/\s+/g, ' ')).slice(0, 300),
      at: [],
    };
    if (!g.at.includes(at)) g.at.push(at);
    groups.set(f.check_id, g);
  }
  const rank = { HIGH: 0, MEDIUM: 1, LOW: 2, UNKNOWN: 2 };
  const all = [...groups.values()].sort((a, b) => rank[a.confidence] - rank[b.confidence] || (a.severity === 'ERROR' ? -1 : 1) - (b.severity === 'ERROR' ? -1 : 1));
  for (const g of all) { g.count = g.at.length; g.at = cap(g.at, rank[g.confidence] < 2 ? MAX_LIST : 5); }
  return {
    ok: true, scannedFiles: data.paths.scanned.length, errors: data.errors.length,
    errorSamples: data.errors.slice(0, 3).map((e) => redact(String(e.message)).slice(0, 200)),
    likely: all.filter((g) => rank[g.confidence] < 2), weak: all.filter((g) => rank[g.confidence] === 2),
    hiddenNonSecurity: nonSecurity,
  };
}

// ── 5. Claude가 직접 열어 볼 곳 ─────────────────────────────
function leads() {
  const bare = (n) => n.replaceAll('"', '').toLowerCase().replace(/^public\./, '');
  const noComment = (s) => s.replace(/--.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const tables = new Map(), rls = new Set(), openPolicies = [], openRules = [], routes = [], servers = [];
  const supabase = [...texts.keys()].some((p) => /(^|\/)supabase\//.test(p)) || [...texts].some(([p, t]) => basename(p) === 'package.json' && t.includes('@supabase/'));
  const AUTH = /auth|session|getUser|currentUser|verify|jwt|token|signature|middleware|Depends\(|login_required|permission|require[A-Z]\w*|CRON_SECRET/i;
  for (const [p, raw] of texts) {
    const ext = extname(p), name = basename(p);
    if (ext === '.sql') {
      const t = noComment(raw);
      for (const m of t.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w".]+)/gi)) {
        const n = bare(m[1]);
        if (!n.includes('.')) tables.set(n, p); // auth, storage 같은 다른 스키마는 API로 바로 열리지 않는다
      }
      for (const m of t.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w".]+)\s+enable\s+row\s+level\s+security/gi)) rls.add(bare(m[1]));
      for (const m of t.matchAll(/create\s+policy[^;]*?(?:using|with\s+check)\s*\(\s*true\s*\)[^;]*/gi)) openPolicies.push({ at: p, policy: m[0].replace(/\s+/g, ' ').slice(0, 160) });
    }
    if (ext === '.rules' || name === 'database.rules.json') {
      for (const m of raw.matchAll(/allow\s+[\w\s,]+(?::\s*if\s+true\s*)?;|"\.(?:read|write)"\s*:\s*(?:true|"true")/g)) openRules.push({ at: `${p}:${lineOf(raw, m.index)}`, rule: m[0].replace(/\s+/g, ' ') });
      for (const m of raw.matchAll(/request\.time\s*<\s*timestamp\.date/g)) openRules.push({ at: `${p}:${lineOf(raw, m.index)}`, rule: '날짜까지 전체 공개(테스트 모드)' });
    }
    if (!/^\.(?:[cm]?[jt]sx?|py|php|rb|go)$/.test(ext) || /\.(test|spec)\./.test(p) || /(^|\/)tests?\//.test(p)) continue;
    const isRoute = /(^|\/)app\/.*\/route\.[jt]sx?$/.test(p) || /(^|\/)pages\/api\//.test(p) || /(^|\/)supabase\/functions\/[^_].*index\.ts$/.test(p)
      || /(^|\/)(?:server\/api|api)\/[^/]+.*\.[jt]s$/.test(p) && /export\s+default|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)/.test(raw)
      || /^\s*['"]use server['"]/m.test(raw)
      || /\b(?:app|router|server|fastify)\.(?:get|post|put|patch|delete)\s*\(\s*['"`]\//.test(raw)
      || /@\w+\.(?:route|get|post|put|patch|delete)\(\s*['"]/.test(raw);
    if (isRoute) routes.push({ path: p, mentionsAuth: AUTH.test(raw), writes: /\b(?:POST|PUT|PATCH|DELETE)\b|\.(?:post|put|patch|delete)\(|use server/.test(raw) });
    for (const m of raw.matchAll(/\.listen\([^)]*\)|host\s*[=:]\s*['"]0\.0\.0\.0['"]/g)) servers.push(`${p}:${lineOf(raw, m.index)} ${redact(m[0]).slice(0, 80)}`);
  }
  return {
    supabaseUsed: supabase,
    tablesWithoutRls: cap([...tables].filter(([n]) => !rls.has(n)).map(([table, at]) => ({ table, at }))),
    openPolicies: cap(openPolicies), openFirebaseRules: cap(openRules),
    routesWithoutAuthWord: cap(routes.filter((r) => !r.mentionsAuth).sort((a, b) => b.writes - a.writes).map((r) => `${r.path}${r.writes ? ' (쓰기)' : ''}`)),
    routesMentioningAuth: cap(routes.filter((r) => r.mentionsAuth).map((r) => r.path)),
    middleware: [...texts.keys()].filter((p) => /(^|\/)(?:middleware|proxy)\.[jt]s$/.test(p)),
    servers: cap(servers),
  };
}

if (!existsSync(ROOT) || !statSync(ROOT).isDirectory()) { console.error(`폴더가 없습니다: ${ROOT}`); process.exit(2); }
if (!opengrepBin() || !rulesReady()) { console.error('opengrep이 설치되지 않았습니다. 먼저 install.mjs를 실행하세요.'); process.exit(2); }
const gitHistory = await history();
console.log(JSON.stringify({
  root: ROOT, git: isGit, files: texts.size, skippedLarge: cap(skippedLarge),
  secretsInCode: cap([...bySecret.values()].map((f) => ({ ...f, at: cap(f.at) }))), env, gitHistory, opengrep: opengrep(), leads: leads(),
}, null, 1));
