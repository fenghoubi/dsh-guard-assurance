#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { eventHash, hashCanonical, receiptHash } from '../lib/canonical.mjs';

const REQUIRED = ['seq', 'event_id', 'ts', 'source', 'source_ref', 'tool', 'command', 'decision', 'reason', 'policy', 'prev_hash', 'hash'];
const EVENT_KEYS = new Set([...REQUIRED, 'mode', 'enforced', 'policy_decision', 'actual_outcome']);
const SOURCES = new Set(['approval-log', 'perm-gate', 'hook-audit', 'manual', 'dsh-guard-assurance']);
const DECISIONS = new Set(['allow', 'deny', 'ask', 'unknown']);
const MODES = new Set(['observe', 'enforce', 'imported']);
const OUTCOMES = new Set(['executed', 'blocked', 'unknown', 'not-run']);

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

function isHex64(v) {
  return typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
}

/**
 * Pure verifier: no DSH runtime, no network, no writes.
 * @returns {{ok:boolean, errors:string[], warnings:string[], summary:object}}
 */
export function verifyEvidence(evidence, policy, options = {}) {
  const errors = [];
  const warnings = [];
  const policies = [];

  if (evidence === null || typeof evidence !== 'object' || Array.isArray(evidence)) errors.push('evidence must be an object');
  if (evidence?.schema_version !== 'g3-evidence/v0') errors.push('schema_version must be g3-evidence/v0');
  if (options.expectedVersion && evidence?.engine?.version !== options.expectedVersion) {
    errors.push(`engine.version mismatch: expected ${options.expectedVersion}, got ${evidence?.engine?.version}`);
  }

  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) {
    errors.push('policy must be an object');
  } else {
    const policyHash = hashCanonical(policy);
    if (evidence?.policy?.sha256 !== policyHash) errors.push('policy.sha256 does not match supplied policy bytes');
    if (evidence?.policy?.id !== policy.id) errors.push('policy.id mismatch');
    if (evidence?.policy?.version !== policy.version) errors.push('policy.version mismatch');
    if (!Array.isArray(policy.coverage?.tools) || policy.coverage.tools.length !== 1 || policy.coverage.tools[0] !== 'pwsh') {
      errors.push('policy coverage.tools must be exactly ["pwsh"]');
    }
    for (const key of ['file', 'ptc', 'outer']) {
      if (!policy.coverage?.not_covered?.includes(key)) errors.push(`policy coverage.not_covered missing ${key}`);
    }
  }

  const events = evidence?.events;
  if (!Array.isArray(events) || events.length === 0) {
    errors.push('events must be a non-empty array');
  } else {
    const seen = new Set();
    for (const [i, event] of events.entries()) {
      for (const key of REQUIRED) if (event?.[key] === undefined) errors.push(`event[${i}] missing ${key}`);
      if (event && typeof event === 'object' && !Array.isArray(event)) {
        for (const key of Object.keys(event)) if (!EVENT_KEYS.has(key)) errors.push(`event[${i}] unknown field ${key}`);
      }
      if (!SOURCES.has(event?.source)) errors.push(`event[${i}] source invalid: ${String(event?.source)}`);
      if (!DECISIONS.has(event?.decision)) errors.push(`event[${i}] decision invalid: ${String(event?.decision)}`);
      if (event?.mode !== undefined && !MODES.has(event.mode)) errors.push(`event[${i}] mode invalid: ${String(event.mode)}`);
      if (event?.enforced !== undefined && typeof event.enforced !== 'boolean') errors.push(`event[${i}] enforced must be boolean`);
      if (event?.policy_decision !== undefined && !DECISIONS.has(event.policy_decision)) errors.push(`event[${i}] policy_decision invalid: ${String(event.policy_decision)}`);
      if (event?.actual_outcome !== undefined && !OUTCOMES.has(event.actual_outcome)) errors.push(`event[${i}] actual_outcome invalid: ${String(event.actual_outcome)}`);
      if (event?.mode === 'observe' && event?.enforced === true) errors.push(`event[${i}] observe mode cannot be enforced`);
      if (event?.mode === 'observe' && event?.actual_outcome === 'blocked') errors.push(`event[${i}] observe mode cannot report blocked`);
      if (event?.mode === 'enforce' && event?.enforced !== true) errors.push(`event[${i}] enforce mode must set enforced=true`);
      if (event?.actual_outcome === 'blocked' && event?.decision !== 'deny') errors.push(`event[${i}] blocked outcome requires decision=deny`);
      if (event?.mode === 'observe' && event?.decision !== 'unknown') warnings.push(`event[${i}] observe mode should keep decision=unknown (got ${event?.decision})`);
      if (event?.seq !== i + 1) errors.push(`event[${i}] seq must be ${i + 1}`);
      if (seen.has(event?.event_id)) errors.push(`duplicate event_id: ${event?.event_id}`);
      seen.add(event?.event_id);
      if (!isHex64(event?.prev_hash)) errors.push(`event[${i}] prev_hash must be 64 lowercase hex`);
      if (!isHex64(event?.hash)) errors.push(`event[${i}] hash must be 64 lowercase hex`);
      if (event?.policy && evidence?.policy && (event.policy.id !== evidence.policy.id || event.policy.version !== evidence.policy.version || event.policy.sha256 !== evidence.policy.sha256)) {
        errors.push(`event[${i}] policy provenance mismatch`);
      }
      if (event?.tool !== 'pwsh') warnings.push(`event[${i}] tool=${event?.tool} is not covered by pwsh policy`);
      if (i > 0) {
        const prev = events[i - 1];
        if (Date.parse(event.ts) < Date.parse(prev.ts)) errors.push(`time reverse at event[${i}] (${prev.ts} -> ${event.ts})`);
        if (event.prev_hash !== prev.hash) errors.push(`chain break at event[${i}]`);
      } else if (event?.prev_hash !== evidence?.chain?.genesis) {
        errors.push('first event prev_hash must equal chain.genesis');
      }
      if (event?.hash !== undefined) {
        const recomputed = eventHash(event);
        if (recomputed !== event.hash) errors.push(`tampered event[${i}] hash mismatch`);
      }
    }
    if (evidence?.chain?.count !== events.length) errors.push('chain.count mismatch');
    if (evidence?.chain?.head_hash !== events.at(-1)?.hash) errors.push('chain.head_hash mismatch');
    if (evidence?.chain?.genesis !== events[0]?.prev_hash) errors.push('chain.genesis mismatch');
    if (evidence?.chain?.algorithm !== 'sha256') errors.push('chain.algorithm must be sha256');
  }

  if (!evidence?.receipt || typeof evidence.receipt !== 'object') {
    errors.push('receipt missing');
  } else {
    if (!isHex64(evidence.receipt.sha256)) errors.push('receipt.sha256 must be 64 lowercase hex');
    if (evidence.receipt.sha256 !== receiptHash(evidence.receipt)) errors.push('receipt hash mismatch');
    if (!['ok', 'conditional', 'failed', 'unknown'].includes(evidence.receipt.status)) errors.push('receipt.status invalid');
    if (options.receiptFile) {
      try {
        const raw = fs.readFileSync(options.receiptFile);
        const h = createHash('sha256').update(raw).digest('hex');
        if (h !== evidence.receipt.sha256) errors.push('receipt file hash does not match evidence.receipt.sha256');
      } catch (err) {
        errors.push(`receipt file missing/unreadable: ${err.code ?? err.message}`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    summary: {
      events: Array.isArray(events) ? events.length : 0,
      chain_head: evidence?.chain?.head_hash ?? null,
      policy: evidence?.policy ? `${evidence.policy.id}@${evidence.policy.version}` : null,
      engine: evidence?.engine ?? null,
    },
  };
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
