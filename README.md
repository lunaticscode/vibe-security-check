# vibe-security-check

**AI로 만든 앱, 배포하기 전에 `/vsc` 한 번만 쳐 보세요.**

코드에서 털릴 만한 곳을 찾아 쉬운 말로 알려 주는 Claude Code 스킬입니다. 보안을 몰라도 됩니다.

![예시 보고서. 지금 당장 3건, 배포 전 4건, 나중에 1건을 탭으로 나눠 보여 준다](docs/report.png)

<sub>이해를 돕기 위해 만든 예시 화면입니다. 실제 서비스의 결과가 아닙니다.</sub>

## 시작하기

Claude Code를 켜고 아래 세 줄을 **한 줄씩** 입력하세요.

**1. 스킬 설치**
```
/plugin install vibe-security-check --marketplace lunaticscode/vibe-security-check
```
추가할지 물으면 `y`, 설치 범위를 물으면 맨 위의 **Install for you**를 고르면 됩니다.

**2. 검사 도구 설치** (처음 한 번만)
```
/vsc 설치
```

**3. 검사할 프로젝트 폴더에서 실행**
```
/vsc
```

끝나면 결과 보고서가 브라우저에 열립니다.

> 미리 필요한 것: [Claude Code](https://code.claude.com/docs), [Node.js](https://nodejs.org) 18.17 이상, [git](https://git-scm.com)

## 무엇을 찾아 주나요?

| 이런 실수 | 그냥 두면 |
|---|---|
| 코드에 비밀 키를 적어 둠 | 남이 내 요금으로 AI를 쓸 수 있어요 |
| 키를 지웠지만 예전 커밋에 남아 있음 | 저장소를 공개하는 순간 누구나 꺼낼 수 있어요 |
| 관리자 키를 화면 코드에 넣음 | 방문자가 키를 찾아 DB를 통째로 볼 수 있어요 |
| DB를 누구나 읽게 열어 둠 (Supabase, Firebase) | 회원 정보가 그대로 공개돼요 |
| 로그인 확인 없이 삭제되는 기능 | 모르는 사람이 남의 글을 지울 수 있어요 |
| 입력한 글자가 명령으로 실행됨 | 서버를 빼앗길 수 있어요 |

## 결과는 이렇게 나와요

찾은 문제를 급한 순서대로 나눕니다.

- **지금 당장**: 이미 샜거나, 누구나 바로 악용할 수 있는 것
- **배포 전**: 공개하기 전에 고쳐야 하는 것
- **나중에**: 조건이 맞아야 문제가 되는 것

문제마다 **그냥 두면 생길 수 있는 일**과, 복사해서 Claude에게 붙여 넣으면 되는 **조치 문구**가 있습니다. "1번, 3번 고쳐줘"라고 말해도 됩니다. **고르지 않은 것은 건드리지 않습니다.**

## 다르게 실행하기

| 하고 싶은 것 | 입력 |
|---|---|
| 다른 폴더 검사 | `/vsc ./my-app` |
| 고치지 않고 결과만 보기 | `/vsc 고치지 말고 보고만` |
| 말로 부탁하기 | "보안 검사해줘", "이거 배포해도 안전해?", "API 키 노출됐는지 봐줘" |

## 자주 묻는 질문

**통과하면 안전한 건가요?**<br>
아닙니다. 흔한 실수를 걸러 줄 뿐, 모든 해킹을 막아 주지는 않습니다. 결제나 개인정보를 다룬다면 전문가 점검도 받으세요.

**내 코드가 다른 곳으로 전송되나요?**<br>
검사 도구는 내 컴퓨터에서만 돌고 결과를 어디에도 보내지 않습니다. 다만 Claude가 문제를 확인하려고 여는 코드는 평소 Claude Code를 쓸 때처럼 Claude로 전송됩니다. 검사 도구가 찾은 키는 앞 4글자 정도만 남기고 가립니다.

**내 컴퓨터에 무엇이 설치되나요?**<br>
검사 프로그램 [opengrep](https://github.com/opengrep/opengrep)(44~176MB)과 검사 규칙입니다. 내려받은 파일이 원본과 다르면 설치를 멈춥니다.

**보고서는 어디에 저장되나요?**<br>
`~/.vibe-security-check/reports` 폴더입니다. 취약점 위치가 적혀 있으니 고치기 전에는 공유하지 마세요. 실수로 커밋되지 않도록 프로젝트 안에는 저장하지 않습니다.

**남의 사이트도 검사할 수 있나요?**<br>
내 프로젝트나 허락받은 프로젝트에만 쓰세요.

**`/vsc`가 안 나와요.**<br>
Claude Code를 껐다 켜 보세요. 같은 이름의 명령이 이미 있으면 `/vibe-security-check:vsc`를 입력하세요.

<details>
<summary><b>1번 설치 명령이 안 될 때</b></summary>

Claude Code가 2.1.275보다 오래된 버전이면 업데이트하거나, 아래를 한 줄씩 입력하세요.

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

## 업데이트와 삭제

**업데이트**: 터미널에서 한 줄씩 실행한 뒤 Claude Code를 다시 켭니다.
```
claude plugin marketplace update vibe-security-check
```
```
claude plugin update vibe-security-check@vibe-security-check
```

**삭제**: 아래 명령을 실행하고, 홈 폴더의 `.vibe-security-check` 폴더를 지웁니다. 보고서도 함께 지워집니다.
```
claude plugin uninstall vibe-security-check@vibe-security-check
```

## 시험한 환경

macOS(Apple Silicon, Intel), Linux(x64, arm64, Alpine 포함), Windows(x64)에서 설치와 검사 스크립트를 시험했습니다. Claude Code 안에서 전체 과정은 macOS에서만 확인했습니다. Windows ARM은 아직 시험하지 못했습니다.

## 라이선스

이 저장소는 MIT입니다. opengrep(LGPL-2.1)과 [opengrep-rules](https://github.com/opengrep/opengrep-rules)(LGPL-2.1 + Commons Clause, 판매 금지)는 저장소에 넣지 않고 설치할 때 원본에서 내려받습니다.
