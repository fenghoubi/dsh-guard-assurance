#!/usr/bin/env node
// Convert observe-only JSONL into schema-valid evidence (offline, read-only input).
import fs from 'node:fs';
import { loadPolicy, evaluate } from '../lib/policy.mjs';
import { buildEvidence } from '../lib/evidence.mjs';

export function convert({ observed, policy, receiptId = 'rcpt-observed' }) {
  const policyObj = loadPolicy(policy);
  const lines = fs.readFileSync(observed, 'utf8').split(/\r?\n/).filter((l) => l.trim() !== '');
  const drafts = lines.map((line) => {
    const rec = JSON.parse(line);
    const result = evaluate(policyObj, { tool: rec.tool, command: rec.command });
    return {
      event_id: String(rec.event_id ?? rec.source_ref ?? ''),
      ts: rec.ts,
      source: rec.source ?? 'dsh-guard-assurance',
      source_ref: String(rec.source_ref ?? rec.event_id ?? ''),
      tool: String(rec.tool ?? 'unknown'),
      command: String(rec.command ?? ''),
      decision: 'unknown',
      reason: `observed pre-execute; offline policy=${result.decision}: ${result.reason} (not the runtime decision)`,
      mode: 'observe',
      enforced: false,
      policy_decision: result.decision,
      actual_outcome: 'unknown',
    };
  });
  return buildEvidence(policyObj, drafts, {
    id: receiptId,
    status: 'ok',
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
  const evidence = convert({ observed: args.observed, policy: args.policy, receiptId: args.receipt ?? 'rcpt-observed' });
  fs.writeFileSync(args.out, JSON.stringify(evidence, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify({ out: args.out, events: evidence.events.length, head: evidence.chain.head_hash }));
}
