// 비밀값을 찾고 가리는 규칙. scan.mjs와 report.mjs가 함께 쓴다.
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

export const mask = (v) => (v.startsWith('-----') ? '(개인 키)' : v.includes('://') ? `${v.split('://')[0]}://(가림)` : `${v.slice(0, 4)}…(${v.length}자)`);

export function secretsIn(line) {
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
export function redact(text) {
  for (const { value } of secretsIn(text)) text = text.replaceAll(value, mask(value));
  return text;
}
