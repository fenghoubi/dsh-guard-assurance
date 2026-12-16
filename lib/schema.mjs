import { readFileSync } from 'node:fs';

// Date.parse alone accepts bare numbers and rolls impossible dates into the next month.
export function validTime(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/i.test(value)) return false;
  const day = value.slice(0,10);
  return Number.isFinite(Date.parse(value)) && new Date(day).toISOString().startsWith(day);
}

export function readSchema(name) {
  return JSON.parse(readFileSync(new URL('../' + name + '.schema.json', import.meta.url), 'utf8'));
}

// The shared schemas close nested objects with additionalProperties: false.
export function checkFields(value, schema, path) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid ' + path);
  for (const key of Object.keys(value)) {
    if (!Object.hasOwn(schema.properties, key)) throw new Error('unknown field ' + path + '.' + key);
  }
  for (const key of schema.required) {
    if (!Object.hasOwn(value, key)) throw new Error('invalid ' + path + '.' + key);
  }
}
