#!/usr/bin/env node
// opengrep과 검사 규칙을 ~/.vibe-security-check 아래에만 설치한다. 관리자 권한과 PATH 수정은 필요 없다.
//   node install.mjs --check   설치 여부만 확인 (내려받지 않음)
//   node install.mjs           설치
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, mkdirSync, rmSync, renameSync, chmodSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { pathToFileURL } from 'node:url';

export const VERSION = 'v2.1.0';
// GitHub 릴리스가 공개한 SHA-256. 버전을 올릴 때 함께 바꾼다.
const ASSETS = {
  'darwin-arm64': ['opengrep_osx_arm64', '0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd', 176],
  'darwin-x64': ['opengrep_osx_x86', '4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da', 167],
  'linux-arm64': ['opengrep_linux_aarch64', '3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092', 166],
  'linux-x64': ['opengrep_linux_x86', 'd6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974', 162],
  'win32-x64': ['opengrep_windows_x86.zip', 'de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab', 44],
};
const RULES_REPO = 'https://github.com/opengrep/opengrep-rules.git';
const RULES_COMMIT = 'f1d2b562b414783763fd02a6ed2736eaed622efa';

export const HOME = join(homedir(), '.vibe-security-check');
const BIN_DIR = join(HOME, 'opengrep', VERSION);
export const RULES_DIR = join(HOME, 'rules', RULES_COMMIT.slice(0, 12));

function findBin(dir = BIN_DIR) {
  const name = process.platform === 'win32' ? 'opengrep.exe' : 'opengrep';
  if (!existsSync(dir)) return null;
  const hit = readdirSync(dir, { recursive: true }).map(String).find((p) => p.split(/[\\/]/).pop() === name);
  return hit ? join(dir, hit) : null;
}
export const opengrepBin = () => findBin();
export const rulesReady = () => existsSync(join(RULES_DIR, 'LICENSE'));

async function sha256(path) {
  const hash = createHash('sha256');
  await pipeline(createReadStream(path), hash);
  return hash.digest('hex');
}

function must(cmd, args) {
  const r = spawnSync(cmd, args, { encoding: 'utf8' });
  if (r.error?.code === 'ENOENT') throw new Error(`${cmd} 명령이 없습니다. 먼저 설치하세요.`);
  if (r.status !== 0) throw new Error(`${cmd} 실패: ${(r.stderr || '').trim().slice(0, 300)}`);
}

async function installBin() {
  const key = `${process.platform}-${process.arch}`;
  // 윈도우 ARM은 x64 실행 파일을 에뮬레이션으로 돌린다
  const asset = ASSETS[key] ?? (key === 'win32-arm64' ? ASSETS['win32-x64'] : null);
  if (!asset) throw new Error(`지원하지 않는 환경입니다: ${key}`);
  const [name, want, mb] = asset;
  const tmp = `${BIN_DIR}.part-${process.pid}`;
  mkdirSync(tmp, { recursive: true });
  try {
    console.log(`opengrep ${VERSION} 내려받는 중 (${name}, 약 ${mb}MB)`);
    const res = await fetch(`https://github.com/opengrep/opengrep/releases/download/${VERSION}/${name}`);
    if (!res.ok) throw new Error(`내려받기 실패: HTTP ${res.status}`);
    const file = join(tmp, name.endsWith('.zip') ? name : 'opengrep');
    await pipeline(Readable.fromWeb(res.body), createWriteStream(file));
    const got = await sha256(file);
    if (got !== want) throw new Error(`파일 해시가 다릅니다. 설치를 중단합니다.\n  기대 ${want}\n  실제 ${got}`);
    if (name.endsWith('.zip')) {
      must(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe'), ['-xf', file, '-C', tmp]);
      rmSync(file);
    } else chmodSync(file, 0o755);
    if (!findBin(tmp)) throw new Error('압축 안에서 opengrep 실행 파일을 찾지 못했습니다.');
    rmSync(BIN_DIR, { recursive: true, force: true });
    renameSync(tmp, BIN_DIR);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function installRules() {
  console.log('검사 규칙 내려받는 중 (opengrep-rules)');
  const tmp = `${RULES_DIR}.part-${process.pid}`;
  mkdirSync(tmp, { recursive: true });
  try {
    // 커밋 해시로 받으므로 내용이 바뀌면 git이 거부한다
    must('git', ['-C', tmp, 'init', '-q']);
    must('git', ['-C', tmp, 'fetch', '-q', '--depth', '1', RULES_REPO, RULES_COMMIT]);
    must('git', ['-C', tmp, '-c', 'advice.detachedHead=false', 'checkout', '-q', RULES_COMMIT]);
    rmSync(RULES_DIR, { recursive: true, force: true });
    renameSync(tmp, RULES_DIR);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

// 지금 쓰는 버전만 남기고 지운다. 다른 창에서 설치 중일 수 있는 .part 폴더는 하루가 지난 것만 지운다.
export function cleanOld() {
  for (const keep of [BIN_DIR, RULES_DIR]) {
    const parent = dirname(keep);
    if (!existsSync(keep)) continue;
    for (const name of readdirSync(parent)) {
      const path = join(parent, name);
      if (path === keep) continue;
      try {
        if (name.includes('.part-') && Date.now() - statSync(path).mtimeMs < 86_400_000) continue;
        rmSync(path, { recursive: true, force: true });
        console.log(`옛 버전 삭제: ${path}`);
      } catch (e) { // 윈도우에서는 실행 중인 파일을 지울 수 없다. 다음 설치 때 다시 시도한다
        console.log(`옛 버전을 지우지 못함: ${path} (${e.code ?? e.message})`);
      }
    }
  }
}

async function main() {
  if (process.argv.includes('--check')) {
    const ok = Boolean(opengrepBin() && rulesReady());
    console.log(ok ? `설치됨: ${opengrepBin()}` : `설치 필요 (설치 위치: ${HOME})`);
    process.exitCode = ok ? 0 : 1;
    return;
  }
  if (!opengrepBin()) await installBin();
  if (!rulesReady()) installRules();
  const r = spawnSync(opengrepBin(), ['--version'], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`opengrep 실행 실패: ${r.stderr || r.error?.message}`);
  cleanOld(); // 새 버전이 실제로 실행된 뒤에만 지운다
  console.log(`준비 완료: opengrep ${r.stdout.trim()}\n위치: ${HOME}`);
}

// 스킬 폴더가 심볼릭 링크여도 실행되도록 실제 경로로 비교한다
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().catch((e) => { console.error(`오류: ${e.message}`); process.exitCode = 1; });
}
