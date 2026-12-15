// 취약점을 심은 가짜 앱을 임시 폴더에 만들고 scan.mjs가 찾는지 확인한다. 가짜 키는 실행할 때마다 새로 만든다.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCAN = fileURLToPath(new URL('../skills/vibe-security-check/scripts/scan.mjs', import.meta.url));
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
  console.log(`통과: ${process.platform}-${process.arch}`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
