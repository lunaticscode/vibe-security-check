#!/usr/bin/env node
// 확인이 끝난 점검 결과(JSON)를 HTML 보고서로 만든다. 표준 입력이나 파일로 받는다.
//   node report.mjs [결과.json] [--rm] [--no-open]     --rm: 보고서를 만든 뒤 입력 파일을 지운다
// 취약점 위치가 적힌 파일이라 프로젝트 안이 아니라 ~/.vibe-security-check/reports 에 저장한다.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { HOME } from './install.mjs';
import { redact } from './secrets.mjs';

const LEVELS = {
  now: ['지금 당장', '이미 샜거나, 배포돼 있다면 누구나 바로 악용할 수 있어요'],
  before: ['배포 전', '배포하면 문제가 돼요'],
  later: ['나중에', '조건이 맞아야 문제가 되거나 예방 차원이에요'],
};

const args = process.argv.slice(2);
const file = args.find((a) => !a.startsWith('--'));
function fail(msg) { console.error(`오류: ${msg}`); process.exit(2); }

let data;
try { data = JSON.parse(readFileSync(file ?? 0, 'utf8').replace(/^﻿/, '')); } catch (e) { fail(`JSON을 읽지 못했습니다: ${e.message}`); }
const text = (v, name) => (typeof v === 'string' && v.trim() ? v.trim() : fail(`${name} 값이 비어 있습니다.`));
const list = (v, name) => (v === undefined ? [] : Array.isArray(v) ? v.map((x) => text(x, name)) : fail(`${name}은(는) 배열이어야 합니다.`));

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
// 보고서 글에 키가 섞여 들어와도 가린 뒤 넣는다. `코드` 표시만 서식으로 바꾼다
const esc = (s) => redact(s).replace(/[&<>"']/g, (c) => ESC[c]);
const rich = (s) => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\n/g, '<br>');

const project = text(data.project, 'project');
const findings = (Array.isArray(data.findings) ? data.findings : fail('findings는 배열이어야 합니다.')).map((f, i) => {
  const n = `findings[${i}]`;
  if (!Object.hasOwn(LEVELS, f.level)) fail(`${n}.level은 now, before, later 중 하나여야 합니다.`);
  return { no: i + 1, level: f.level, title: text(f.title, `${n}.title`), where: list(f.where, `${n}.where`),
    impact: text(f.impact, `${n}.impact`), example: text(f.example, `${n}.example`),
    fix: text(f.fix, `${n}.fix`), prompt: text(f.prompt, `${n}.prompt`), fixed: f.fixed === true };
});
const open = findings.filter((f) => !f.fixed);

// 자바스크립트가 막혀 있어도 글자를 직접 골라 복사할 수 있다
const copyBox = (id, body, label) => `<div class="prompt"><pre id="${id}">${esc(body)}</pre><button type="button" data-copy="${id}">${label}</button></div>`;
const card = (f) => `<article class="finding${f.fixed ? ' fixed' : ''}">
<div class="no">${f.no}</div>
<div class="body">
<h3>${rich(f.title)}${f.fixed ? ' <span class="badge">고침</span>' : ''}</h3>
${f.where.length ? `<ul class="where">${f.where.map((w) => `<li>${esc(w)}</li>`).join('')}</ul>` : ''}
<p class="impact">${rich(f.impact)}</p>
<div class="example"><h4>그냥 두면 이런 일이 생길 수 있어요</h4><p>${rich(f.example)}</p></div>
<h4>고치는 법</h4><p>${rich(f.fix)}</p>
${f.fixed ? '' : `<h4>Claude에게 이렇게 말하세요</h4>${copyBox(`p${f.no}`, f.prompt, '복사')}`}
</div></article>`;
const bullets = (title, items, cls) => (items.length ? `<section class="${cls}"><h2>${title}</h2><ul>${items.map((x) => `<li>${rich(x)}</li>`).join('')}</ul></section>` : '');
const nonce = randomBytes(16).toString('base64');
const must = open.filter((f) => f.level !== 'later');
const [urgent, urgentLabel] = must.length ? [must, '배포 전에 고칠'] : [open, '남은'];
const allPrompt = `아래 보안 문제 ${urgent.length}건을 적힌 순서대로 하나씩 고쳐줘. 하나를 끝낼 때마다 무엇을 바꿨고 어떻게 확인했는지 알려주고, 적히지 않은 것은 바꾸지 마.

${urgent.map((f, i) => `${i + 1}. ${f.title}\n${f.prompt}`).join('\n\n')}`;
const left = (k) => open.filter((f) => f.level === k).length;
const now = new Date();
const pad = (n) => String(n).padStart(2, '0');
const day = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;

const slots = {
  project: esc(project),
  date: `${day} ${pad(now.getHours())}:${pad(now.getMinutes())}`,
  scope: data.scope ? ` · ${esc(text(data.scope, 'scope'))}` : '',
  headline: rich(text(data.headline, 'headline')),
  tabs: Object.entries(LEVELS).map(([k, [label]]) => {
    const n = left(k);
    return `<a class="tab ${k}${n ? '' : ' clear'}" href="#${k}"><span class="label">${label}<em>${n ? '고칠 것 있음' : '고칠 것 없음'}</em></span><strong>${n || ''}<span class="icon" aria-hidden="true">${n ? '⚠️' : '✅'}</span></strong></a>`;
  }).join(''),
  assumption: data.assumption ? `<p class="assumption">${rich(text(data.assumption, 'assumption'))}</p>` : '',
  findings: Object.entries(LEVELS).map(([k, [label, why]]) => {
    const items = findings.filter((f) => f.level === k);
    const nav = items.length > 1 ? `<div class="nav" hidden><button type="button" data-step="-1" aria-label="이전 항목">←</button><span aria-live="polite">1 / ${items.length}</span><button type="button" data-step="1" aria-label="다음 항목">→</button></div>` : '';
    return `<section class="level ${k}" id="${k}"><div class="head"><div><h2>${label}</h2><p class="why">${items.length ? why : '이번 검사에서는 찾지 못했어요 ✅'}</p></div>${nav}</div>
${items.length ? `<div class="track${items.length > 1 ? '' : ' single'}" tabindex="0" role="region" aria-label="${label} 항목. 옆으로 넘겨 보세요">${items.map(card).join('')}</div>` : ''}</section>`;
  }).join(''),
  nonce,
  all: urgent.length > 1 ? `<section class="all"><h2>${urgentLabel} ${urgent.length}건을 한 번에 고치려면</h2><p>아래 글을 복사해 Claude Code에 붙여 넣으세요. 하나씩만 고치려면 항목마다 있는 글을 쓰면 돼요.</p>${copyBox('all', allPrompt, '모두 복사')}</section>` : '',
  ok: bullets('확인했지만 괜찮았던 것', list(data.ok, 'ok'), 'ok'),
  unchecked: bullets('확인하지 못한 것', list(data.unchecked, 'unchecked'), 'unchecked'),
};
const template = readFileSync(new URL('../templates/report.html', import.meta.url), 'utf8');
const html = template.replace(/\{\{(\w+)\}\}/g, (_, k) => slots[k] ?? fail(`템플릿에 모르는 칸이 있습니다: ${k}`));

const dir = join(HOME, 'reports');
mkdirSync(dir, { recursive: true, mode: 0o700 });
const name = project.replace(/[^\p{L}\p{N}_-]+/gu, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'project';
const out = join(dir, `${name}-${day}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}.html`);
writeFileSync(out, html, { mode: 0o600 });
if (file && args.includes('--rm')) rmSync(file, { force: true });
console.log(`보고서: ${out}`);

if (!args.includes('--no-open')) {
  const [cmd, a] = process.platform === 'darwin' ? ['open', [out]]
    : process.platform === 'win32' ? ['explorer.exe', [out]] : ['xdg-open', [out]];
  const child = spawn(cmd, a, { stdio: 'ignore', detached: true });
  child.on('error', () => console.log('브라우저를 열지 못했습니다. 위 파일을 직접 여세요.'));
  child.unref();
}
