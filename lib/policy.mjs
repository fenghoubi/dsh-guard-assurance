import fs from 'node:fs';
import { hashCanonical } from './canonical.mjs';
import { schemaValidator } from './schema.mjs';

const DECISIONS = new Set(['allow', 'deny', 'ask', 'unknown']);
const validateShape = schemaValidator(new URL('../policy.schema.json', import.meta.url));

export function policyIdentity(policy) {
  return { id: policy.id, version: policy.version, sha256: hashCanonical(policy) };
}

export function validatePolicy(policy, label = 'policy') {
  const errors = validateShape(policy, label);
  if (errors.length) return errors;
  for (const [index, rule] of policy.rules.entries()) {
    if (rule.match.type !== 'regex') continue;
    try {
      new RegExp(rule.match.pattern, rule.match.flags ?? 'i');
    } catch {
      errors.push(label + '.rules[' + index + '].match has an invalid regular expression');
    }
  }
  return errors;
}

export function loadPolicy(file) {
  const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
  const errors = validatePolicy(policy);
  if (errors.length) throw new Error(errors.join('; '));
  return policy;
}

function matches(rule, command) {
  const m = rule.match;
  if (!m || typeof m !== 'object') return false;
  if (m.type === 'regex') return new RegExp(m.pattern, m.flags ?? 'i').test(command);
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

/** Return a policy decision suitable for the evidence schema. */
export function decide(policy, { tool, command, ts, event_id, source, source_ref }) {
  const result = evaluate(policy, { tool, command });
  return {
    event_id,
    ts,
    source,
    source_ref,
    tool,
    command,
    decision: result.decision,
    reason: result.reason,
    policy: { id: policy.id, version: policy.version, sha256: null },
  };
}
