/**
 * Credential redaction for the guard-assurance evidence writer.
 *
 * GENERATED COPY of _redact-decodo-20261204/redact.mjs (v1.1.0) so the
 * published package stays self-contained. Keep the two files identical; the
 * test suite in _redact-decodo-20261204/test_redact.mjs is the parity check.
 */

export const REDACTION_VERSION = '1.1.0';
export const MASK = '***';

const URL_USERINFO = /(?<scheme>[A-Za-z][A-Za-z0-9+.-]{1,15}):\/\/(?<user>[^:@/\s"']{1,120}):(?<pw>[^@/\s"']{1,200})@/g;
const USERINFO_AT = /(?<![\w.@:%/\\-])(?<user>[A-Za-z0-9._-]{1,64}):(?<pw>[^\s:@/"'<>]{6,200})@(?=[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})/g;
const ENV = /(?<name>[A-Z][A-Z0-9_]*(?:PROXY|PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|AUTH))(?<eq>[ \t]*=[ \t]*)(?<q>["']?)(?<val>[^\s"']{3,300})/g;
const FLAG = /(?<lead>(?<![\w.-])--?)(?<name>[A-Za-z][A-Za-z0-9_-]{0,40})(?<sep>[ \t]+|[ \t]*=[ \t]*)(?<q>["']?)(?<val>[^\s"']{2,400})/g;
const AUTH_HEADER = /(?<head>authorization[ \t]*:[ \t]*)(?<scheme>basic|bearer|digest|token|apikey)[ \t]+(?<val>[A-Za-z0-9\-._~+/=]{6,})/gi;
const BARE_FLAG = /^--?[A-Za-z][A-Za-z0-9_-]*$/;

const ALWAYS_SECRET_FLAGS = new Set([
  'u', 'user', 'username', 'pass', 'passwd', 'password', 'pwd',
  'proxy-auth', 'proxy-user', 'proxy-password', 'proxyuser',
  'proxyuserpwd', 'proxypass', 'token', 'apikey', 'api-key', 'secret',
]);
const CONDITIONAL_SECRET_FLAGS = new Set(['proxy', 'proxy-server', 'proxyserver', 'x', 'all-proxy', 'socks5']);
const SECRET_SUFFIXES = ['password', 'passwd', 'secret', 'token', 'apikey'];
const SECRET_KEYS = new Set([
  'password', 'passwd', 'pass', 'pwd', 'secret', 'token', 'apikey', 'api_key',
  'api-key', 'access_key', 'accesskey', 'auth', 'proxy_password',
  'proxypassword', 'proxy-password', 'proxy_auth', 'proxyauth', 'proxy-auth',
  'proxypass',
]);

const norm = (name) => name.trim().toLowerCase().replace(/_/g, '-');
const squeeze = (name) => name.replace(/-/g, '');

function maskUser(user) {
  return user.length > 1 ? user[0] + MASK : MASK;
}

/**
 * Classify a flag/field name.
 * @param {string} name Flag or key name.
 * @returns {'always'|'conditional'|null} Masking mode.
 */
export function flagMode(name) {
  const low = norm(name);
  const squeezed = squeeze(low);
  const always = [...ALWAYS_SECRET_FLAGS].some((entry) => entry === low || squeeze(entry) === squeezed);
  if (always) return 'always';
  const conditional = [...CONDITIONAL_SECRET_FLAGS].some((entry) => entry === low || squeeze(entry) === squeezed);
  if (conditional) return 'conditional';
  if (SECRET_SUFFIXES.some((suffix) => low.endsWith(suffix) || squeezed.endsWith(suffix))) return 'always';
  return null;
}

/**
 * Whether an object key always holds a credential.
 * @param {string} key The key name.
 * @returns {boolean} True for secret keys.
 */
export function isSecretKey(key) {
  const low = norm(key);
  const squeezed = squeeze(low);
  if ([...SECRET_KEYS].some((entry) => entry === low || squeeze(entry) === squeezed)) return true;
  if (['password', 'passwd', 'secret', 'token', 'apikey'].some((suffix) => squeezed.endsWith(suffix))) return true;
  return low === 'http-proxy' || low === 'https-proxy' || low === 'all-proxy' || low.endsWith('-proxy');
}

/**
 * Redact one string.
 * @param {string} text Input text.
 * @returns {{ text: string, hits: Array<{ kind: string }> }}
 */
export function redactText(text) {
  if (typeof text !== 'string' || text === '') return { text, hits: [] };
  const hits = [];
  let out = text;

  out = out.replace(URL_USERINFO, (...args) => {
    const groups = args.at(-1);
    if (groups.pw.includes(MASK) || groups.user.includes(MASK)) return args[0];
    hits.push({ kind: 'url-userinfo' });
    return `${groups.scheme}://${maskUser(groups.user)}:${MASK}@`;
  });

  out = out.replace(AUTH_HEADER, (...args) => {
    const groups = args.at(-1);
    if (groups.val.includes(MASK)) return args[0];
    hits.push({ kind: 'auth-header' });
    return `${groups.head}${groups.scheme} ${MASK}`;
  });

  out = out.replace(ENV, (match, ...args) => {
    const groups = args.at(-1);
    if (groups.val.includes(MASK)) return match;
    hits.push({ kind: 'env-secret' });
    return `${groups.name}${groups.eq}${groups.q}${MASK}`;
  });

  out = out.replace(FLAG, (match, ...args) => {
    const groups = args.at(-1);
    const mode = flagMode(groups.name);
    if (mode === null) return match;
    if (groups.val.includes(MASK)) return match;
    if (mode === 'conditional' && !groups.val.includes('@')) return match;
    hits.push({ kind: 'flag-secret' });
    return `${groups.lead}${groups.name}${groups.sep}${groups.q}${MASK}`;
  });

  out = out.replace(USERINFO_AT, (...args) => {
    const groups = args.at(-1);
    if (groups.pw.includes(MASK)) return args[0];
    hits.push({ kind: 'userinfo-at' });
    return `${maskUser(groups.user)}:${MASK}@`;
  });

  return { text: out, hits };
}

function redactScalar(value, field, force) {
  if (typeof value !== 'string') return { value, hits: [] };
  if (force && value !== '' && value !== MASK) {
    return { value: MASK, hits: [{ kind: 'field-secret', field }] };
  }
  const { text, hits } = redactText(value);
  return { value: text, hits: hits.map((hit) => ({ ...hit, field })) };
}

/**
 * Redact every string inside a JSON-like value.
 * @param {unknown} value Any JSON value.
 * @param {string} [field] Field path used when recording hits.
 * @param {boolean} [force] Mask the value wholesale (secret-keyed field).
 * @returns {{ value: unknown, hits: Array<{ kind: string, field: string }> }}
 */
export function redactValue(value, field = '', force = false) {
  if (typeof value === 'string') return redactScalar(value, field, force);
  if (Array.isArray(value)) {
    const hits = [];
    let pending = false;
    const out = value.map((item, index) => {
      const thisForce = pending;
      pending = false;
      if (typeof item === 'string' && BARE_FLAG.test(item.trim()) && flagMode(item.trim().replace(/^-+/, '')) === 'always') {
        pending = true;
      }
      const sub = redactValue(item, `${field}[${index}]`, thisForce);
      hits.push(...sub.hits);
      return sub.value;
    });
    return { value: out, hits };
  }
  if (value && typeof value === 'object') {
    const hits = [];
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      const path = field ? `${field}.${key}` : key;
      const sub = redactValue(item, path, isSecretKey(key));
      hits.push(...sub.hits);
      out[key] = sub.value;
    }
    return { value: out, hits };
  }
  return { value, hits: [] };
}

/**
 * Redact a JSONL record object ahead of serialization.
 * @param {Record<string, unknown>} record The record about to be written.
 * @returns {{ record: Record<string, unknown>, hits: Array<{ kind: string, field: string }>, redacted: boolean }}
 */
export function redactRecord(record) {
  const { value, hits } = redactValue(record);
  return { record: value, hits, redacted: hits.length > 0 };
}

export default { REDACTION_VERSION, MASK, flagMode, isSecretKey, redactText, redactValue, redactRecord };
