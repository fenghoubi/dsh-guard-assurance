#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { eventHash, GENESIS, receiptHash } from '../lib/canonical.mjs';
import { policyIdentity, validatePolicy } from '../lib/policy.mjs';
import { schemaValidator } from '../lib/schema.mjs';

const validateEvidence = schemaValidator(new URL('../evidence.schema.json', import.meta.url));

function readJson(file, label) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    throw new Error(`${label} missing or unreadable: ${file} (${err.code ?? err.message})`);
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`${label} is not valid JSON: ${file} (${err.message})`);
  }
}

/** Pure verifier except for an optional, read-only receipt comparison. */
export function verifyEvidence(evidence, policy, options = {}) {
  const errors = [...validateEvidence(evidence, 'evidence'), ...validatePolicy(policy, 'policy')];
  const warnings = [];
  const summary = {
    events: Array.isArray(evidence?.events) ? evidence.events.length : 0,
    chain_head: evidence?.chain?.head_hash ?? null,
    policy: typeof evidence?.policy?.id === 'string' && typeof evidence?.policy?.version === 'string'
      ? evidence.policy.id + '@' + evidence.policy.version : null,
    engine: evidence?.engine ?? null,
  };
  if (errors.length) return { ok: false, errors, warnings, summary };

  if (options.expectedVersion && evidence.engine.version !== options.expectedVersion) {
    errors.push('engine.version mismatch: expected ' + options.expectedVersion + ', got ' + evidence.engine.version);
  }

  const identity = policyIdentity(policy);
  if (Object.keys(identity).some(key => evidence.policy[key] !== identity[key])) errors.push('policy identity does not match supplied policy');

  let previousHash = GENESIS;
  let previousTime = -Infinity;
  const seen = new Set();
  for (const [index, event] of evidence.events.entries()) {
    const label = 'event[' + index + ']';
    if (event.seq !== index + 1) errors.push(label + ' seq must be ' + (index + 1));
    if (seen.has(event.event_id)) errors.push('duplicate event_id: ' + event.event_id);
    seen.add(event.event_id);
    if (!isDeepStrictEqual(event.policy, identity)) errors.push(label + ' policy provenance mismatch');

    if (event.mode === 'enforce') {
      if (event.enforced !== true) errors.push(label + ' enforce mode must set enforced=true');
      if (!event.runtime_policy) warnings.push(label + ' runtime policy is unverified');
      else if (!isDeepStrictEqual(event.runtime_policy, identity)) errors.push(label + ' runtime policy mismatch');
    } else if (event.runtime_policy) {
      errors.push(label + ' runtime policy requires enforce mode');
    }
    if (event.mode === 'observe') {
      if (event.enforced === true) errors.push(label + ' observe mode cannot be enforced');
      if (event.actual_outcome === 'blocked') errors.push(label + ' observe mode cannot report blocked');
      if (event.decision !== 'unknown') warnings.push(label + ' observe decision should be unknown');
    }
    if (event.actual_outcome === 'blocked' && event.decision !== 'deny') {
      errors.push(label + ' blocked outcome requires decision=deny');
    }
    if (event.tool !== 'pwsh') warnings.push(label + ' tool is outside the pwsh policy');

    const eventTime = Date.parse(event.ts);
    if (eventTime < previousTime) errors.push('time reverse at ' + label);
    if (event.prev_hash !== previousHash) errors.push('chain break at ' + label);
    if (event.hash !== eventHash(event)) errors.push('tampered ' + label + ' hash mismatch');
    previousTime = eventTime;
    previousHash = event.hash;
  }
  if (evidence.chain.genesis !== GENESIS) errors.push('chain.genesis mismatch');
  if (evidence.chain.count !== evidence.events.length) errors.push('chain.count mismatch');
  if (evidence.chain.head_hash !== previousHash) errors.push('chain.head_hash mismatch');

  if (evidence.receipt.sha256 !== receiptHash(evidence.receipt)) errors.push('receipt hash mismatch');
  if (options.receiptFile) {
    try {
      const file = readJson(options.receiptFile, 'receipt file');
      const { sha256, ...payload } = evidence.receipt;
      if (!isDeepStrictEqual(file, evidence.receipt) && !isDeepStrictEqual(file, payload)) {
        errors.push('receipt file does not match the evidence receipt');
      }
    } catch (error) {
      errors.push(error.message);
    }
  }

  return { ok: errors.length === 0, errors, warnings, summary };
}

function parseArgs(argv) {
  const out = { evidence: '', policy: '', receipt: '', expectedVersion: '', json: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--json') { out.json = true; continue; }
    if (k === '--evidence' || k === '--policy' || k === '--receipt' || k === '--expected-version') {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${k} requires a value`);
      out[k.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = v;
      continue;
    }
    throw new Error(`unknown argument: ${k}`);
  }
  return out;
}

export function main(argv = process.argv.slice(2)) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`verifier: ${err.message}\n`);
    return 2;
  }
  if (!args.evidence || !args.policy) {
    process.stderr.write('usage: node verifier/verify.mjs --evidence <file> --policy <file> [--receipt <file>] [--expected-version <v>] [--json]\n');
    return 2;
  }
  let evidence;
  let policy;
  try {
    evidence = readJson(args.evidence, 'evidence');
    policy = readJson(args.policy, 'policy');
  } catch (err) {
    process.stderr.write(`verifier: ${err.message}\n`);
    return 2;
  }
  const report = verifyEvidence(evidence, policy, { receiptFile: args.receipt, expectedVersion: args.expectedVersion });
  if (args.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  else {
    process.stdout.write(`${report.ok ? 'VERIFY OK' : 'VERIFY FAIL'}\n`);
    for (const e of report.errors) process.stdout.write(`  error: ${e}\n`);
    for (const w of report.warnings) process.stdout.write(`  warning: ${w}\n`);
    process.stdout.write(`  events=${report.summary.events} policy=${report.summary.policy} engine=${JSON.stringify(report.summary.engine)}\n`);
  }
  return report.ok ? 0 : 1;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) process.exit(main());
