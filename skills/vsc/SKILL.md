---
name: vsc
description: 보안 점검 바로 실행 (vibe-security-check의 짧은 이름)
argument-hint: "[검사할 폴더] [요청]"
disable-model-invocation: true
---

Skill 도구로 `vibe-security-check:vibe-security-check` 스킬을 실행하고 그 지침을 따른다.

사용자가 덧붙인 말: $ARGUMENTS

덧붙인 말이 비어 있으면 현재 프로젝트 폴더를 검사한다. 폴더 경로가 있으면 그 폴더를 검사하고, "보고만"처럼 요청이 있으면 그대로 지킨다.
