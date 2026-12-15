---
name: vsc
description: 보안 점검 바로 실행 (vibe-security-check의 짧은 이름). "/vsc 설치"는 검사 도구만 설치
argument-hint: "[설치 | 검사할 폴더] [요청]"
disable-model-invocation: true
---

사용자가 덧붙인 말: $ARGUMENTS

**덧붙인 말이 "설치"나 "install"뿐이면** 검사 도구만 설치하고 끝낸다. 사용자가 직접 설치를 요청했으므로 다시 묻지 않는다. 아래 명령을 실행하기 전에, opengrep(44~176MB)과 검사 규칙을 GitHub에서 받아 `~/.vibe-security-check`에만 넣는다고 한 줄로 알린다.

```bash
node "${CLAUDE_PLUGIN_ROOT}/skills/vibe-security-check/scripts/install.mjs"
```

- 성공하면 설치된 버전과 위치를 알리고, 검사할 프로젝트에서 `/vsc`를 입력하라고 안내한다. 이어서 검사하지 않는다.
- 해시가 다르다는 오류가 나면 우회하지 말고 멈춘다. `node`나 `git`이 없다는 오류면 설치 방법을 안내한다.

**그 밖에는** Skill 도구로 `vibe-security-check:vibe-security-check` 스킬을 실행하고 그 지침을 따른다. 덧붙인 말이 비어 있으면 현재 프로젝트 폴더를 검사한다. 폴더 경로가 있으면 그 폴더를 검사하고, "보고만"처럼 요청이 있으면 그대로 지킨다.
