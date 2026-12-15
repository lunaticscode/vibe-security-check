// 취약점을 심은 가짜 앱을 임시 폴더에 만들고 scan.mjs가 찾는지 확인한다. 가짜 키는 실행할 때마다 새로 만든다.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPTS = new URL('../skills/vibe-security-check/scripts/', import.meta.url);
const SCAN = fileURLToPath(new URL('scan.mjs', SCRIPTS));
const root = mkdtempSync(join(tmpdir(), 'vsc-test-'));
const rand = (n) => randomBytes(n).toString('hex').slice(0, n);
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role, exp: 2000000000 })}.${rand(43)}`;
const write = (p, text) => { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), text); };
const git = (...a) => execFileSync('git', ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...a]);
const keys = { openai: `sk-proj-${rand(60)}`, github: `ghp_${rand(36)}`, service: jwt('service_role'), anon: jwt('anon') };

try {
  git('init', '-q');
  write('old.js', `const t = '${keys.github}'\n`);
  write('.env', 'A=1\n');
  git('add', '-A'); git('commit', '-qm', 'a');
  git('rm', '-q', 'old.js', '.env');
  write('lib/ai.ts', `export const key = '${keys.openai}'\n`);
  write('lib/supabase.ts', `export const anon = '${keys.anon}'\n`);
  write('app/api/delete/route.ts', 'export async function POST(req: Request) {\n  const { id } = await req.json();\n  await db.from("posts").delete().eq("id", id);\n}\n');
  write('supabase/migrations/1.sql', 'create table public.posts (id int);\ncreate table profiles (id int);\nalter table profiles enable row level security;\n');
  write('firestore.rules', 'match /{d=**} {\n  allow read, write: if true;\n}\n');
  write('api/app.py', 'import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route("/u")\ndef u():\n    n = request.args.get("n")\n    subprocess.call("echo " + n, shell=True)\n    return n\n');
  git('add', '-A'); git('commit', '-qm', 'b');
  write('.env.local', `NEXT_PUBLIC_KEY=${keys.service}\n`);

  const raw = execFileSync(process.execPath, [SCAN, root], { encoding: 'utf8', maxBuffer: 64e6 });
  const out = JSON.parse(raw);
  for (const [name, value] of Object.entries(keys)) assert(!raw.includes(value), `${name} 원문이 출력됨`);
  assert.deepEqual(out.secretsInCode.map((s) => [s.kind, s.at]), [['OpenAI API 키', ['lib/ai.ts:1']]]);
  assert(out.gitHistory.complete);
  assert(out.gitHistory.secrets.some((s) => s.kind === 'GitHub 토큰' && !s.stillInCode), '지운 커밋의 키');
  assert.deepEqual(out.gitHistory.envFiles.map((f) => f.path), ['.env']);
  assert.deepEqual(out.env.notIgnored, ['.env.local']);
  assert.deepEqual(out.env.publicNameButSecret, [{ name: 'NEXT_PUBLIC_KEY', at: '.env.local' }]);
  assert(out.opengrep.ok, out.opengrep.error);
  assert(out.opengrep.likely.some((g) => g.at.includes('api/app.py:7')), `opengrep이 명령 삽입을 못 찾음: ${JSON.stringify(out.opengrep)}`);
  const jwtRules = out.opengrep.weak.filter((g) => g.at.includes('lib/supabase.ts:1'));
  assert(jwtRules.length > 0 && jwtRules.every((g) => !g.message.includes('eyJ')));
  assert.deepEqual(out.leads.tablesWithoutRls, [{ table: 'posts', at: 'supabase/migrations/1.sql' }]);
  assert.equal(out.leads.openFirebaseRules.length, 1);
  assert(out.leads.routesWithoutAuthWord.includes('app/api/delete/route.ts (쓰기)'));

  // 보고서: 가짜 홈 폴더에 만들고 HTML 삽입과 키 노출을 막는지 본다
  const home = join(root, 'home');
  const withHome = { encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home } };
  const report = (data) => spawnSync(process.execPath, [fileURLToPath(new URL('report.mjs', SCRIPTS)), '--no-open'], { ...withHome, input: JSON.stringify(data) });
  const finding = { level: 'now', title: '<img src=x onerror=alert(1)>', where: ['a.ts:1'], impact: `키 ${keys.openai}`, fix: '`$&` 지우기', example: '<b>예시</b>', prompt: `</pre><script>1</script> ${keys.github}` };
  const good = report({ project: '../내 앱', headline: '{{ok}} 결론', findings: [finding, { ...finding, level: 'before' }, { ...finding, level: 'later', fixed: true }] });
  assert.equal(good.status, 0, good.stderr);
  const reports = join(home, '.vibe-security-check', 'reports');
  const [name, ...rest] = readdirSync(reports);
  assert(name.startsWith('내-앱-'.normalize()) && rest.length === 0, name);
  const html = readFileSync(join(reports, name), 'utf8');
  assert(!html.includes('<img') && html.includes('&lt;img src=x') && html.includes('<code>$&amp;</code>') && html.includes('{{ok}} 결론'));
  assert(!html.includes(keys.openai) && !html.includes(keys.github), '보고서에 키 원문이 들어감');
  assert(!html.includes('<b>예시') && html.match(/<script/g).length === 1, '보고서에 스크립트가 끼어듦');
  const nonces = new Set([...html.matchAll(/nonce[-=]"?([A-Za-z0-9+/=]{24})/g)].map((m) => m[1]));
  assert.equal(nonces.size, 1);
  assert(html.includes('id="p1"') && html.includes('id="all"') && !html.includes('id="p3"'), '고친 항목에는 조치 문구가 없어야 함');
  assert(/<a class="tab now" href="#now">.*<strong>1<span[^>]*>⚠️/.test(html) && /<a class="tab later clear" href="#later">.*<strong><span[^>]*>✅/.test(html), '고칠 것이 없는 시점의 표시');
  for (const k of ['now', 'before', 'later']) assert(html.includes(`id="${k}"`), `탭이 갈 곳: ${k}`);
  for (const bad of [{ ...finding, level: '높음' }, { ...finding, fix: '' }, { ...finding, prompt: undefined }]) assert.equal(report({ project: 'a', headline: 'b', findings: [bad] }).status, 2);

  // 옛 버전 삭제: 지금 버전과 설치 중인 폴더, 보고서는 남는다
  const base = join(home, '.vibe-security-check');
  const CLEAN = `import { cleanOld, RULES_DIR } from ${JSON.stringify(new URL('install.mjs', SCRIPTS).href)};
import { mkdirSync } from 'node:fs';
if (process.env.READY) mkdirSync(RULES_DIR, { recursive: true });
cleanOld();`;
  const clean = (READY) => execFileSync(process.execPath, ['--input-type=module', '-e', CLEAN], { ...withHome, env: { ...withHome.env, READY } });
  for (const d of ['old', 'old2.part-1', 'new.part-2']) mkdirSync(join(base, 'rules', d, 'sub'), { recursive: true });
  utimesSync(join(base, 'rules', 'old2.part-1'), new Date(0), new Date(0));
  clean('');
  assert(existsSync(join(base, 'rules', 'old')), '새 버전이 없는데 옛 버전을 지움');
  clean('1');
  const left = readdirSync(join(base, 'rules')).sort();
  assert(left.length === 2 && left.includes('new.part-2') && !left.includes('old'), left.join());
  assert.equal(readdirSync(reports).length, 1);

  // 설치 안내: 도구가 없을 때 3번까지만, 설치돼 있으면 보여 주지 않는다
  const fresh = join(root, 'fresh');
  mkdirSync(fresh);
  const hint = (h) => execFileSync(process.execPath, [fileURLToPath(new URL('hint.mjs', SCRIPTS))], { encoding: 'utf8', env: { ...process.env, HOME: h, USERPROFILE: h } });
  for (let i = 0; i < 3; i++) assert(JSON.parse(hint(fresh)).systemMessage.includes('/vsc 설치'));
  assert.equal(hint(fresh), '', '4번째에도 안내함');
  assert.equal(hint(process.env.HOME ?? process.env.USERPROFILE), '', '설치돼 있는데 안내함');
  console.log(`통과: ${process.platform}-${process.arch}`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
