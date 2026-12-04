import fs from 'node:fs';

const DECISIONS = new Set(['allow', 'deny', 'ask', 'unknown']);

export function loadPolicy(file) {
  const text = fs.readFileSync(file, 'utf8');
  const policy = JSON.parse(text);
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) throw new Error('policy must be an object');
  if (policy.schema_version !== 'g3-policy/v0') throw new Error('policy schema_version must be g3-policy/v0');
  if (!Array.isArray(policy.rules)) throw new Error('policy rules must be an array');
  if (!policy.coverage || !Array.isArray(policy.coverage.tools) || policy.coverage.tools.length !== 1 || policy.coverage.tools[0] !== 'pwsh') {
    throw new Error('policy coverage.tools must be exactly ["pwsh"]');
  }
  for (const key of ['file', 'ptc', 'outer']) {
    if (!policy.coverage.not_covered?.includes(key)) throw new Error(`policy coverage.not_covered must include ${key}`);
  }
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
