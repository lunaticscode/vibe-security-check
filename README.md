# vibe-security-check

바이브코딩으로 만든 앱을 배포하기 전에 **흔한 보안 실수**를 찾아 주는 Claude Code 스킬입니다.
결과를 쉬운 말로 설명하고 HTML 보고서로 보여 주며, **허락한 것만** 고칩니다.

## 찾는 것

- 코드와 git 기록(지운 커밋 포함)에 들어간 API 키, 깃에 올라간 `.env`
- `NEXT_PUBLIC_`, `VITE_` 같은 공개 변수에 넣은 비밀 키
- 누구나 읽을 수 있는 Supabase 테이블, Firebase 규칙
- 로그인이나 주인 확인이 빠진 API
- SQL 삽입, 명령 삽입, XSS 등 ([opengrep](https://github.com/opengrep/opengrep) 규칙)

## 설치

Claude Code에서 한 줄씩 입력합니다. Node.js 18.17 이상과 git이 필요합니다.

```
/plugin install vibe-security-check --marketplace lunaticscode/vibe-security-check
```
```
/vsc 설치
```

첫 줄은 플러그인을 설치합니다. 저장소를 추가할지 물으면 `y`, 설치 범위를 물으면 맨 위의 **Install for you**를 고르세요. 둘째 줄은 검사 도구(opengrep)를 설치합니다. 둘째 줄을 건너뛰어도 첫 검사 때 물어보고 설치합니다.

<details>
<summary>첫 줄이 안 될 때 (Claude Code 2.1.275 미만)</summary>

```
/plugin marketplace add lunaticscode/vibe-security-check
```
```
/plugin install vibe-security-check@vibe-security-check
```
```
/reload-plugins
```
</details>

## 사용

프로젝트 폴더에서 짧은 명령을 치거나, 평소처럼 말하면 됩니다.

| 방법 | 예 |
|---|---|
| 짧은 명령 | `/vsc` |
| 폴더나 요청 덧붙이기 | `/vsc ./my-app`, `/vsc 고치지 말고 보고만` |
| 말로 하기 | "보안 검사해줘", "이거 배포해도 안전해?", "API 키 노출됐는지 봐줘", "해킹당할 만한 데 있어?" |

같은 이름의 명령이 이미 있으면 `/vibe-security-check:vsc`로 실행하세요.

검사 도구는 opengrep(운영체제에 따라 44~176MB)과 검사 규칙입니다. 버전과 해시를 고정해 두어 파일이 바뀌면 설치를 멈춥니다. 모두 `~/.vibe-security-check`에만 들어가고, 이 폴더를 지우면 제거됩니다. 아직 설치하지 않았다면 Claude Code를 새로 켤 때 설치 방법을 한 줄로 알려 줍니다(최대 3번).

검사가 끝나면 보고서가 브라우저에 열립니다. 항목마다 그냥 두면 생길 수 있는 일의 예시와, Claude에게 그대로 붙여 넣을 수 있는 조치 문구가 있습니다. 취약점 위치가 적혀 있어 실수로 커밋되지 않도록 프로젝트가 아니라 `~/.vibe-security-check/reports`에 저장합니다.

## 업데이트

```
claude plugin marketplace update vibe-security-check
claude plugin update vibe-security-check@vibe-security-check
```

opengrep 버전은 스킬이 정합니다. 스킬을 업데이트한 뒤 새 버전이 필요하면 다음 검사 때 내려받고 옛 버전은 지웁니다.

| 환경 | 상태 |
|---|---|
| macOS (Apple Silicon, Intel) | 시험함 |
| Linux (x64, arm64, Alpine 포함) | 시험함 |
| Windows (x64) | 시험함 |
| Windows (ARM) | x64용으로 설치되며 아직 시험하지 못함 |

## 알아 둘 점

- **통과해도 안전하다는 뜻은 아닙니다.** 흔한 실수를 걸러 줄 뿐, 전문가 점검을 대신하지 않습니다.
- 스크립트는 검사 결과를 바깥으로 보내지 않고 비밀값을 가려서 출력합니다. 다만 Claude가 확인하려고 여는 코드는 평소처럼 Claude로 전송됩니다.
- 내 프로젝트나 허락받은 프로젝트에만 쓰세요.

## 라이선스

이 저장소는 MIT입니다. opengrep(LGPL-2.1)과 [opengrep-rules](https://github.com/opengrep/opengrep-rules)(LGPL-2.1 + Commons Clause, 판매 금지)는 저장소에 넣지 않고 설치할 때 원본에서 내려받습니다.
