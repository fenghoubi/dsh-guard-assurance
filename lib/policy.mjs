import fs from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

import { checkFields, readSchema, validTime } from './schema.mjs';

const schema = readSchema('policy');
const ruleSchema = schema.$defs.rule;
const DECISIONS = new Set(['allow', 'deny', 'ask', 'unknown']);
const compiledRegex = new WeakMap();

export function loadPolicy(file) {
  const text = fs.readFileSync(file, 'utf8');
  return validatePolicy(JSON.parse(text));
}

// Both schemas fix the same ordered tool lists for this policy version.
export function validateCoverage(scope, field) {
  if (!isDeepStrictEqual(scope?.tools, ['pwsh'])) throw new Error(`${field}.tools must be ["pwsh"]`);
  if (!isDeepStrictEqual(scope?.not_covered, ['file', 'ptc', 'outer'])) {
    throw new Error(`${field}.not_covered must be ["file","ptc","outer"]`);
  }
}

export function validatePolicy(policy) {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) throw new Error('policy must be an object');
  if (policy.schema_version !== 'g3-policy/v0') throw new Error('policy schema_version must be g3-policy/v0');
  if (typeof policy.id !== 'string' || !/^[A-Za-z0-9._-]+$/.test(policy.id)) throw new Error('invalid policy id');
  if (typeof policy.version !== 'string' || !/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(policy.version)) {
    throw new Error('invalid policy version');
  }
  const provenance = policy.provenance;
  checkFields(provenance, schema.properties.provenance, 'policy provenance');
  if (schema.properties.provenance.required.some(key => typeof provenance[key] !== 'string' || !provenance[key]) ||
      !validTime(provenance.generated_at)) {
    throw new Error('invalid policy provenance');
  }
  checkFields(policy, schema, 'policy');
  if (!Array.isArray(policy.rules)) throw new Error('policy rules must be an array');
  checkFields(policy.coverage, schema.properties.coverage, 'coverage');
  validateCoverage(policy.coverage, 'coverage');
  if (typeof policy.coverage.statement !== 'string' || !policy.coverage.statement) {
    throw new Error('invalid coverage.statement');
  }
  if (!schema.properties.default_decision.enum.includes(policy.default_decision)) throw new Error('invalid policy default_decision');
  if (policy.rules.length === 0) throw new Error('policy requires at least one rule');
  for (const [index, rule] of policy.rules.entries()) {
    const path = `rules[${index}]`;
    checkFields(rule, ruleSchema, path);
    if (Object.hasOwn(rule, 'severity') && !ruleSchema.properties.severity.enum.includes(rule.severity)) {
      throw new Error('invalid ' + path + '.severity');
    }
    const match = rule.match;
    const variant = ruleSchema.properties.match.oneOf.find(option => option.properties.type.const === match?.type);
    if (!variant) throw new Error('invalid ' + path + '.match.type');
    checkFields(match, variant, path + '.match');
    if (typeof rule.id !== 'string' || !/^[A-Za-z0-9._-]+$/.test(rule.id) || !ruleSchema.properties.decision.enum.includes(rule.decision)) throw new Error(`invalid policy rule ${index}`);
    if (typeof rule.reason !== 'string' || !rule.reason) throw new Error(`invalid rules[${index}].reason`);
    if (match?.type === 'regex' && typeof match.pattern === 'string' && match.pattern && (match.flags === undefined || (typeof match.flags === 'string' && /^[ims]*$/.test(match.flags)))) {
      compiledRegex.set(match, new RegExp(match.pattern, match.flags ?? 'i'));
    } else if (match?.type !== 'literal' || typeof match.value !== 'string' || !match.value) {
      throw new Error(`invalid policy rule match at ${index}`);
    }
  }
  return policy;
}

function matches(rule, command) {
  const m = rule.match;
  if (!m || typeof m !== 'object') return false;
  if (m.type === 'regex') return (compiledRegex.get(m) ?? new RegExp(m.pattern, m.flags ?? 'i')).test(command);
  if (m.type === 'literal') return command.includes(m.value);
  return false;
}

/** Evaluate only pwsh; everything else is explicitly unknown/not-covered. */
export function evaluate(policy, { tool, command }) {
  if (tool !== 'pwsh') {
    return { decision: 'unknown', reason: `not-covered: ${tool} (policy scope is pwsh only)`, rule_id: null };
  }
  for (const rule of policy.rules) {
    if (matches(rule, command)) {
      const decision = DECISIONS.has(rule.decision) ? rule.decision : 'unknown';
      return { decision, reason: rule.reason ?? `rule ${rule.id}`, rule_id: rule.id };
    }
  }
  const fallback = policy.default_decision ?? 'deny';
  return { decision: DECISIONS.has(fallback) ? fallback : 'unknown', reason: 'policy default', rule_id: null };
}
