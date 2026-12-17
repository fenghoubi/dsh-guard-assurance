#!/usr/bin/env node
// Convert observed and enforced records into evidence (offline, read-only input).
import fs from 'node:fs';
import { shareFindings } from '../lib/share.mjs';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { parseJsonLines } from '../adapters/common.mjs';
import { loadPolicy, evaluate } from '../lib/policy.mjs';
import { hashCanonical } from '../lib/canonical.mjs';
import { buildEvidence } from '../lib/evidence.mjs';

export function convert({ observed, policy, receiptId = 'rcpt-observed' }) {
  const policyObj = loadPolicy(policy);
  const records = parseJsonLines(fs.readFileSync(observed, 'utf8'));
  if (records.length === 0) throw new Error('observed log contains no events');
  const digest = hashCanonical(policyObj);
  const drafts = records.map((rec, index) => {
    const enforce = rec.mode === 'enforce';
    if (rec.runtime_policy_sha256 !== undefined && (!enforce || rec.runtime_policy_sha256 !== digest)) {
      throw new Error(`record ${index + 1}: runtime policy mismatch; select the captured policy or split the log`);
    }
    const result = enforce || rec.redacted === true
      ? undefined
      : evaluate(policyObj, { tool: rec.tool, command: rec.command });
    const policyDecision = rec.policy_decision ?? result?.decision ?? 'unknown';
    let reason;
    if (enforce) {
      if (rec.failure === 'policy-error' && rec.decision === 'deny') reason = 'policy evaluation failed (fail-closed)';
      else if (rec.decision === 'deny' && policyDecision === 'allow' && typeof rec.reason === 'string' && rec.reason) reason = rec.reason;
      else reason = `enforced pre-execute (${String(rec.decision ?? 'unknown')}; policy=${policyDecision}; no execution if deny)`;
    } else {
      reason = result
        ? `observed pre-execute; offline policy=${result.decision}: ${result.reason} (not the runtime decision)`
        : 'observed pre-execute; offline policy evaluation skipped because command text was redacted';
    }
    return {
      runtime_policy_sha256: rec.runtime_policy_sha256 ?? null,
      event_id: String(rec.event_id ?? rec.source_ref ?? ''),
      ts: rec.ts,
      source: rec.source ?? 'dsh-guard-assurance',
      source_ref: String(rec.source_ref ?? rec.event_id ?? ''),
      tool: String(rec.tool ?? 'unknown'),
      command: String(rec.command ?? ''),
      decision: enforce ? String(rec.decision ?? 'unknown') : 'unknown',
      reason,
      mode: enforce ? 'enforce' : 'observe',
      enforced: enforce,
      policy_decision: policyDecision,
      actual_outcome: enforce ? String(rec.actual_outcome ?? 'unknown') : 'unknown',
    };
  });
  return buildEvidence(policyObj, drafts, {
    id: receiptId,
    status: 'unknown',
    issued_at: new Date().toISOString(),
  }, { engineVersion: '0.2.0-poc', schemaVersion: 'g3-evidence/v1' });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let args;
  try {
    const string = {type:'string'};
    args = parseArgs({options:{observed:string,policy:string,out:string,receipt:string,share:{type:"boolean"}}}).values;
  } catch (error) {
    console.error(process.argv.includes('--share') ? 'invalid share arguments' : error.message);
    process.exit(2);
  }
  if (!args.observed || !args.policy || !args.out || args.receipt === '') {
    console.error('usage: node tools/observe-to-evidence.mjs --observed <jsonl> --policy <json> --out <json> [--receipt <id>] [--share]');
    process.exit(2);
  }
  let evidence;
  try {
    evidence = convert({ observed: args.observed, policy: args.policy, receiptId: args.receipt ?? 'rcpt-observed' });
    if (args.share) {
      const findings = shareFindings(evidence);
      if (findings.length) {
        console.error('share check blocked: '+findings.join(', '));
        process.exit(1);
      }
    }
  } catch (error) {
    console.error(args.share ? 'cannot check input' : error.message);
    process.exit(2);
  }
  try {
    fs.writeFileSync(args.out, JSON.stringify(evidence, null, 2) + '\n', {encoding:'utf8',flag:args.share?'wx':'w'});
  } catch (error) {
    console.error('cannot write output: '+error.code);
    process.exit(2);
  }
  console.log(JSON.stringify({ out: args.share ? undefined : args.out, events: evidence.events.length, head: evidence.chain.head_hash }));
}
