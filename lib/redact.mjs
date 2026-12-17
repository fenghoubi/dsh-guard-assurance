export const REDACTION_VERSION = '1.4.0';
export const MASK = '***';

const URL_USERINFO = /(?<scheme>[A-Za-z][A-Za-z0-9+.-]{1,15}):\/\/(?<user>[^:@/\s"']*):(?<pw>[^@/\s"']*)@/g;
const USERINFO_AT = /(?<![\w.@:%/\\-])(?<user>[A-Za-z0-9._-]{1,64}):(?<pw>[^\s:@/"'<>]{6,200})@(?=[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})/g;
const ENV = /(?<![\w-])(?:\$env:)?[A-Z0-9_]*(?:PROXY|PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|AUTHORIZATION|AUTH)[ \t]*=[ \t]*/gi;
const FLAG = /(?<![\w.-])--?([A-Za-z][A-Za-z0-9_-]*)(?:[ \t]*=[ \t]*|[ \t]+)/g;
const AUTH_HEADER = /(?<head>authorization[ \t]*:[ \t]*)(?<scheme>basic|bearer|digest|token|apikey)[ \t]+(?:"(?<dq>(?:\\.|[^"\r\n])+)"?|'(?<sq>(?:''|[^'\r\n])+)'?|(?<val>[^\s"',;]+))/gi;
const BARE_FLAG = /^--?[A-Za-z][A-Za-z0-9_-]*$/;

const ALWAYS_SECRET_FLAGS = new Set([
  'user', 'username', 'pass', 'passwd', 'password', 'pwd', 'proxyauth', 'proxyuser',
  'proxypassword', 'proxyuserpwd', 'proxypass', 'token', 'apikey', 'secret',
]);
const CONDITIONAL_SECRET_FLAGS = new Set(['u', 'proxy', 'proxyserver', 'x', 'allproxy', 'socks5']);
const SECRET_SUFFIXES = ['password', 'passwd', 'secret', 'token', 'apikey'];
const SECRET_KEYS = new Set(['pass', 'pwd', 'accesskey', 'auth', 'proxyauth', 'proxypass']);

const norm = name => name.trim().toLowerCase().replace(/_/g, '-');
const squeeze = name => name.replace(/-/g, '');
const secretSuffix = key => SECRET_SUFFIXES.some(suffix => key.endsWith(suffix));

function maskUser(user) {
  if (/^.?\*{3}$/.test(user)) return user;
  return user.length > 1 ? user[0] + MASK : MASK;
}

export function normalizeKnownValues(values) {
  return [...new Set(values.map(value => value.trim()).filter(Boolean))].sort((a, b) => b.length - a.length);
}

/**
 * Classify a flag/field name.
 * @param {string} name Flag or key name.
 * @returns {'always'|'conditional'|null} Masking mode.
 */
export function flagMode(name) {
  const key = squeeze(norm(name));
  if (ALWAYS_SECRET_FLAGS.has(key) || secretSuffix(key)) return 'always';
  return CONDITIONAL_SECRET_FLAGS.has(key) ? 'conditional' : null;
}

function secretArgument(name, value) {
  const mode = flagMode(name);
  if (mode !== 'conditional') return mode === 'always';
  return name.toLowerCase() === 'u' ? /[:@]/.test(value) : value.includes('@');
}

/**
 * Whether an object key always holds a credential.
 * @param {string} key The key name.
 * @returns {boolean} True for secret keys.
 */
export function isSecretKey(key) {
  const low = norm(key);
  const squeezed = squeeze(low);
  return SECRET_KEYS.has(squeezed) || secretSuffix(squeezed) || low.endsWith('-proxy');
}

// Consume the full quoted token, including doubled quotes and PowerShell escapes.
// An unterminated quote masks the remainder instead of leaking the tail.
function maskArguments(text, pattern, hits) {
  let out = '', cursor = 0;
  for (const match of text.matchAll(pattern)) {
    if (match.index < cursor || (match[1] && !flagMode(match[1]))) continue;
    const start = match.index + match[0].length;
    const escaped = text[start] === '\\' && /["']/.test(text[start+1]);
    const q = text[start + Number(escaped)];
    let end = start;
    if (escaped) {
      const close = text.indexOf('\\' + q, start+2);
      end = close < 0 ? text.length : close+2;
    } else if (q === '"' || q === "'") {
      end++;
      while (end < text.length) {
        const c = text[end++];
        if (c === q) {
          if (text[end] !== q) break;
          end++;
        } else if (q === '"' && (c === '\x60' || c === '\\')) end++;
      }
    } else {
      while (end < text.length && !/\s/.test(text[end])) {
        if (text[end] === '\x60') end++;
        end++;
      }
    }
    const value = text.slice(start, end);
    if (!value || (match[1] && !secretArgument(match[1], value))) continue;
    const masked = q === '"' || q === "'" ? q + MASK + q : MASK;
    if (value === masked) continue;
    out += text.slice(cursor, start) + masked;
    cursor = end;
    hits.push({kind: match[1] ? 'flag-secret' : 'env-secret'});
  }
  return out + text.slice(cursor);
}

/**
 * Redact one string.
 * @param {string} text Input text.
 * @returns {{ text: string, hits: Array<{ kind: string }> }}
 */
export function redactText(text, knownValues = []) {
  if (typeof text !== 'string' || text === '') return { text, hits: [] };
  const hits = [];
  let out = text;

  out = out.replace(URL_USERINFO, (...args) => {
    const groups = args.at(-1);
    if (groups.pw === MASK && groups.user === maskUser(groups.user)) return args[0];
    hits.push({ kind: 'url-userinfo' });
    return `${groups.scheme}://${maskUser(groups.user)}:${MASK}@`;
  });

  out = out.replace(AUTH_HEADER, (...args) => {
    const groups = args.at(-1);
    const raw = groups.dq ?? groups.sq ?? groups.val;
    if (raw === MASK) return args[0];
    hits.push({ kind: 'auth-header' });
    const masked = groups.dq !== undefined ? `"${MASK}"` : groups.sq !== undefined ? `'${MASK}'` : MASK;
    return `${groups.head}${groups.scheme} ${masked}`;
  });

  out = maskArguments(out, ENV, hits);
  out = maskArguments(out, FLAG, hits);

  out = out.replace(USERINFO_AT, (...args) => {
    const groups = args.at(-1);
    if (groups.pw === MASK && groups.user === maskUser(groups.user)) return args[0];
    hits.push({ kind: 'userinfo-at' });
    return `${maskUser(groups.user)}:${MASK}@`;
  });

  for (const value of knownValues) {
    if (!out.includes(value)) continue;
    hits.push({ kind: 'known-secret' });
    out = out.split(value).join(MASK);
  }

  return { text: out, hits };
}

function redactScalar(value, field, force, knownValues) {
  if (typeof value !== 'string') return { value, hits: [] };
  if (force && value !== '' && value !== MASK) {
    return { value: MASK, hits: [{ kind: 'field-secret', field }] };
  }
  const { text, hits } = redactText(value, knownValues);
  return { value: text, hits: hits.map((hit) => ({ ...hit, field })) };
}

/**
 * Redact every string inside a JSON-like value.
 * @param {unknown} value Any JSON value.
 * @param {string} [field] Field path used when recording hits.
 * @param {boolean} [force] Mask the value wholesale (secret-keyed field).
 * @returns {{ value: unknown, hits: Array<{ kind: string, field: string }> }}
 */
export function redactValue(value, field = '', force = false, knownValues = []) {
  if (typeof value === 'string') return redactScalar(value, field, force, knownValues);
  if (Array.isArray(value)) {
    const hits = [];
    let pending;
    const out = value.map((item, index) => {
      const thisForce = force || Boolean(pending && secretArgument(pending, String(item)));
      pending = typeof item === 'string' && BARE_FLAG.test(item.trim()) ? item.trim().replace(/^-+/, '') : undefined;
      const sub = redactValue(item, `${field}[${index}]`, thisForce, knownValues);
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
      const sub = redactValue(item, path, force || isSecretKey(key), knownValues);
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
export function redactRecord(record, knownValues = []) {
  const { value, hits } = redactValue(record, '', false, knownValues);
  return { record: value, hits, redacted: hits.length > 0 };
}

export default { REDACTION_VERSION, MASK, flagMode, isSecretKey, redactRecord, redactText, redactValue, normalizeKnownValues };
