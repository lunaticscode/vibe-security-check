// 검사 도구가 없을 때만 설치 방법을 사용자에게 한 줄로 알린다 (SessionStart 훅). 내려받거나 Claude에게 말을 걸지 않는다.
// 설치하지 않기로 한 사람을 귀찮게 하지 않도록 버전마다 최대 3번만 보여 준다.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { HOME, RULES_DIR, VERSION, opengrepBin, rulesReady } from './install.mjs';

const MAX = 3;
try {
  if (!opengrepBin() || !rulesReady()) {
    const file = join(HOME, 'hint.json');
    const key = `${VERSION}+${RULES_DIR.slice(-12)}`;
    let seen = {};
    try { seen = JSON.parse(readFileSync(file, 'utf8')); } catch { /* 처음이거나 깨진 파일 */ }
    const count = seen.key === key ? Number(seen.count) || 0 : 0;
    if (count < MAX) {
      const updated = existsSync(join(HOME, 'opengrep')); // 옛 버전이 있으면 스킬이 업데이트된 것이다
      mkdirSync(HOME, { recursive: true });
      writeFileSync(file, JSON.stringify({ key, count: count + 1 }));
      console.log(JSON.stringify({ systemMessage: updated
        ? '🔒 vibe-security-check: 검사 도구의 새 버전이 필요해요. /vsc 설치 를 입력하세요.'
        : '🔒 vibe-security-check: /vsc 설치 를 입력하면 검사 도구(opengrep)가 준비돼요. 그다음 /vsc 로 검사하세요.' }));
    }
  }
} catch { /* 안내는 부가 기능이라 실패해도 세션 시작을 방해하지 않는다 */ }
