#!/usr/bin/env node
// Convert observed JSONL into schema-valid evidence (offline, read-only input).
import fs from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { loadPolicy, evaluate, policyIdentity } from '../lib/policy.mjs';
import { buildEvidence } from '../lib/evidence.mjs';

export function convert({ observed, policy, receiptId = 'rcpt-observed' }) {
  const policyObj = loadPolicy(policy);
  const lines = fs.readFileSync(observed, 'utf8').split(/\r?\n/)
    .map((text, index) => ({ text, number: index + 1 })).filter(line => line.text.trim());
  if (!lines.length) throw new Error('observed log has no events');
  const identity = policyIdentity(policyObj);
  let unbound = false;
  const drafts = lines.map(({ text, number }) => {
    const label = 'observed line ' + number;
    let rec;
    try {
      rec = JSON.parse(text);
    } catch {
      throw new Error(label + ': invalid JSON');
    }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) throw new Error(label + ': expected a record object');
    const enforce = rec.mode === 'enforce';
    const runtimePolicy = enforce ? rec.runtime_policy : undefined;
    if (runtimePolicy != null && !isDeepStrictEqual(runtimePolicy, identity)) {
      throw new Error(label + ': runtime policy differs from --policy; export that policy segment separately');
    }
    if (enforce && !runtimePolicy) unbound = true;
    const result = enforce || rec.redacted === true
      ? undefined
      : evaluate(policyObj, { tool: rec.tool, command: rec.command });
    const policyDecision = rec.policy_decision ?? result?.decision ?? 'unknown';
    return {
      event_id: String(rec.event_id ?? rec.source_ref ?? ''),
      ts: rec.ts,
      source: rec.source ?? 'dsh-guard-assurance',
      source_ref: String(rec.source_ref ?? rec.event_id ?? ''),
      tool: String(rec.tool ?? 'unknown'),
      command: String(rec.command ?? ''),
      decision: enforce ? String(rec.decision ?? 'unknown') : 'unknown',
      reason: enforce
        ? `enforced pre-execute (${String(rec.decision ?? 'unknown')}; policy=${policyDecision}; no execution if deny)`
        : result
          ? `observed pre-execute; offline policy=${result.decision}: ${result.reason} (not the runtime decision)`
          : 'observed pre-execute; offline policy evaluation skipped because command text was redacted',
      mode: enforce ? 'enforce' : 'observe',
      enforced: enforce,
      runtime_policy: runtimePolicy ?? undefined,
      policy_decision: policyDecision,
      actual_outcome: enforce ? String(rec.actual_outcome ?? 'unknown') : 'unknown',
    };
  });
  return buildEvidence(policyObj, drafts, {
    id: receiptId,
    status: unbound ? 'conditional' : 'ok',
    issued_at: new Date().toISOString(),
  }, { engineVersion: '0.1.0-poc' });
}

if (process.argv[1] && process.argv[1].endsWith('observe-to-evidence.mjs')) {
  const args = Object.fromEntries(process.argv.slice(2).reduce((acc, cur, i, arr) => {
    if (cur.startsWith('--')) acc.push([cur.slice(2), arr[i + 1]]);
    return acc;
  }, []));
  if (!args.observed || !args.policy || !args.out) {
    console.error('usage: node tools/observe-to-evidence.mjs --observed <jsonl> --policy <json> --out <json> [--receipt <id>]');
    process.exit(2);
  }
  try {
    const evidence = convert({ observed: args.observed, policy: args.policy, receiptId: args.receipt ?? 'rcpt-observed' });
    fs.writeFileSync(args.out, JSON.stringify(evidence, null, 2) + '\n', 'utf8');
    console.log(JSON.stringify({ out: args.out, events: evidence.events.length, head: evidence.chain.head_hash }));
  } catch (error) {
    console.error('observe-to-evidence: ' + error.message);
    process.exitCode = 1;
  }
}
