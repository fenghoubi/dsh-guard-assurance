import { createHash } from 'node:crypto';

export const GENESIS = '0'.repeat(64);

/** Stable JSON: object keys sorted recursively, no insignificant whitespace. */
export function canonical(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return '[' + Array.from(value, item => canonical(item) ?? 'null').join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter(key => value[key] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('non-finite number');
  return JSON.stringify(value);
}

export function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

export function hashCanonical(value) {
  return sha256Hex(canonical(value));
}

/** Event hash covers every field except the trailing `hash`. */
export function eventHash(event) {
  const copy = { ...event };
  delete copy.hash;
  return hashCanonical(copy);
}

export function receiptHash(receipt) {
  const copy = { ...receipt };
  delete copy.sha256;
  return hashCanonical(copy);
}
