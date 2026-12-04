import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

const dateTimePattern = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/;

function isDateTime(value) {
  const match = dateTimePattern.exec(value);
  if (!match || !Number.isFinite(Date.parse(value))) return false;
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number);
  const calendar = new Date(0);
  calendar.setUTCFullYear(year, month - 1, day);
  return month >= 1 && month <= 12 && day >= 1 &&
    calendar.getUTCMonth() === month - 1 && hour < 24 && minute < 60 && second < 60;
}

const types = {
  object: value => value !== null && typeof value === 'object' && !Array.isArray(value),
  array: Array.isArray,
  integer: Number.isInteger,
  string: value => typeof value === 'string',
  boolean: value => typeof value === 'boolean',
};

/** Validate the JSON Schema keywords used by the bundled policy and evidence schemas. */
export function schemaValidator(schemaUrl) {
  const root = JSON.parse(readFileSync(schemaUrl, 'utf8'));

  function check(rule, value, path, errors) {
    if (rule.$ref) return check(root.$defs[rule.$ref.slice('#/$defs/'.length)], value, path, errors);
    if (rule.oneOf) {
      const matched = rule.oneOf.filter(candidate => {
        const candidateErrors = [];
        check(candidate, value, path, candidateErrors);
        return candidateErrors.length === 0;
      });
      if (matched.length !== 1) errors.push(path + ' must match exactly one allowed shape');
      return;
    }
    if (rule.type && !types[rule.type](value)) {
      errors.push(path + ' must be ' + rule.type);
      return;
    }
    if (Object.hasOwn(rule, 'const') && !isDeepStrictEqual(rule.const, value)) {
      errors.push(path + ' must equal ' + JSON.stringify(rule.const));
    }
    if (rule.enum && !rule.enum.includes(value)) errors.push(path + ' must be one of ' + rule.enum.join(', '));
    if (rule.type === 'object') {
      for (const key of rule.required ?? []) {
        if (!Object.hasOwn(value, key)) errors.push(path + '.' + key + ' is required');
      }
      for (const [key, entry] of Object.entries(value)) {
        if (rule.properties && Object.hasOwn(rule.properties, key)) {
          check(rule.properties[key], entry, path + '.' + key, errors);
        } else if (rule.additionalProperties === false) {
          errors.push(path + ' has an unexpected property');
        }
      }
    } else if (rule.type === 'array') {
      if (value.length < (rule.minItems ?? 0)) errors.push(path + ' has too few items');
      if (rule.items) value.forEach((entry, index) => check(rule.items, entry, path + '[' + index + ']', errors));
    } else if (rule.type === 'string') {
      if (value.length < (rule.minLength ?? 0)) errors.push(path + ' is too short');
      if (rule.pattern && !new RegExp(rule.pattern).test(value)) errors.push(path + ' has an invalid format');
      if (rule.format === 'date-time' && !isDateTime(value)) errors.push(path + ' must be a valid date-time');
    } else if (rule.type === 'integer' && value < rule.minimum) {
      errors.push(path + ' must be at least ' + rule.minimum);
    }
  }

  return (value, label) => {
    const errors = [];
    check(root, value, label, errors);
    return errors;
  };
}
