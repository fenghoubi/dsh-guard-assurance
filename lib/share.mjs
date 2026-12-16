// Independent of the redactor. Report categories only, never matched text or keys.
const checks = [
  ['authorization', /\bauthorization\s*:\s*(?:basic|bearer|digest|token|apikey)\s+["']?([^\s"',;]+)/gi],
  ['assignment', /(?:\$env:)?\b[\w-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|auth)\s*=\s*["']?([^\s"';]+)/gi],
  ['option', /(?:^|\s)--?[\w-]*(?:password|passwd|pwd|token|secret|api[_-]?key|pass)(?:\s*=\s*|\s+)["']?([^\s"';]+)/gi],
  ['credential-option', /(?:^|\s)--?(?:u|user|proxy-user)(?:\s*=\s*|\s+)["']?([^\s"';]*[:@][^\s"';]*)/gi],
];
const key = /(?:password|passwd|token|secret|api[_-]?key|authorization|access[_-]?key)$/i;
export function shareFindings(value) {
  const found = new Set();
  function inspect(text) {
    // A previous writer may have masked only the first word inside quotes.
    if (/(?:password|passwd|secret|token|api[_-]?key)\s*(?:=|\s)\s*["']\*{3}[^"']/i.test(text))
      found.add('partial-mask');
    for (const [kind,re] of checks) {
      for (const hit of text.matchAll(re)) if (hit[1] !== '***') found.add(kind);
    }
    for (const [,user,password] of text.matchAll(/\/\/([^:/@\s]*):([^/@\s]*)@/g)) {
      if (!/^.?\*{3}$/.test(user) || password !== '***') found.add('url-credentials');
    }
    if (/-----BEGIN (?:[\w ]+ )?PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{16,}/.test(text)) found.add('key-material');
    if (/(?:[A-Z]:[\\/]+Users[\\/]|\/(?:home|Users)\/)[^\\/\s]+/i.test(text)) found.add('home-path');
  }
  function visit(item) {
    if (typeof item === 'string') inspect(item);
    else if (item && typeof item === 'object') {
      for (const [name,child] of Object.entries(item)) {
        inspect(name);
        if (key.test(name) && child !== '***' && child !== null && child !== '') found.add('sensitive-field');
        visit(child);
      }
    }
  }
  visit(value);
  return [...found].sort();
}
