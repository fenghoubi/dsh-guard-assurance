#!/usr/bin/env node
import fs from 'node:fs';
import { shareFindings } from '../lib/share.mjs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { validateCoverage, validatePolicy } from '../lib/policy.mjs';
import { GENESIS, eventHash, hashCanonical, receiptHash } from '../lib/canonical.mjs';

import { checkFields, readSchema, validTime } from '../lib/schema.mjs';

const schema = readSchema('evidence');
const EVIDENCE_KEYS = new Set(schema.required);
const REQUIRED = schema.$defs.event.required;
const EVENT_KEYS = new Set(Object.keys(schema.$defs.event.properties));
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

  if (evidence === null || typeof evidence !== 'object' || Array.isArray(evidence)) {
    errors.push('evidence must be an object');
  } else {
    for (const key of EVIDENCE_KEYS) if (!Object.hasOwn(evidence, key)) errors.push(`evidence missing ${key}`);
    for (const key of Object.keys(evidence)) if (!EVIDENCE_KEYS.has(key)) errors.push(`evidence unknown field ${key}`);
  }
  const v1 = evidence?.schema_version === 'g3-evidence/v1';
  if (!v1 && evidence?.schema_version !== 'g3-evidence/v0') errors.push('unsupported schema_version');
  if (!validTime(evidence?.generated_at)) errors.push('invalid generated_at');
  if (v1 && evidence?.receipt?.status === 'unknown') warnings.push('capture completeness unknown');
  for (const key of ['engine', 'policy', 'receipt', 'chain']) {
    try { checkFields(evidence?.[key], schema.properties[key], key); }
    catch (error) { errors.push(error.message); }
  }
  for (const key of ['name', 'version']) {
    const value = evidence?.engine?.[key];
    if (value !== undefined && (typeof value !== 'string' || !value)) errors.push(`invalid engine.${key}`);
  }
  try { validateCoverage(evidence?.policy, 'policy'); } catch (error) { errors.push(error.message); }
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
    try { validatePolicy(policy); } catch (error) { errors.push(error.message); }
  }

  if (evidence?.chain?.genesis !== undefined && evidence.chain.genesis !== GENESIS) errors.push('chain.genesis must be zero');
  const events = evidence?.events;
  if (!Array.isArray(events) || events.length === 0) {
    errors.push('events must be a non-empty array');
  } else {
    const seen = new Set();
    for (const [i, event] of events.entries()) {
      if (!event || typeof event !== 'object' || Array.isArray(event)) {
        errors.push(`event[${i}] must be an object`);
        continue;
      }
      if (!validTime(event.ts)) errors.push(`event[${i}] invalid timestamp`);
      for (const key of REQUIRED) if (event?.[key] === undefined) errors.push(`event[${i}] missing ${key}`);
      if (typeof event.source_ref !== 'string' || !event.source_ref) errors.push(`event[${i}] invalid source_ref`);
      if (typeof event.tool !== 'string' || !event.tool) errors.push(`event[${i}] invalid tool`);
      if (typeof event.command !== 'string' || !event.command) errors.push(`event[${i}] invalid command`);
      if (typeof event.reason !== 'string') errors.push(`event[${i}] reason must be string`);
      if (!v1 && event.mode === 'enforce') warnings.push(`event[${i}] legacy runtime policy unconfirmed`);
      if (v1) {
        const digest = event.runtime_policy_sha256;
        if (digest === null) {
          if (event.mode === 'enforce') warnings.push(`event[${i}] runtime policy unconfirmed`);
        } else if (event.mode !== 'enforce' || !isHex64(digest) || digest !== evidence?.policy?.sha256) {
          errors.push(`event[${i}] invalid runtime policy binding`);
        }
      }
      for (const key of Object.keys(event)) if (!EVENT_KEYS.has(key) || (!v1 && key === 'runtime_policy_sha256')) errors.push(`event[${i}] unknown field ${key}`);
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
      if (typeof event.event_id !== 'string' || !/^[A-Za-z0-9._:-]+$/.test(event.event_id)) errors.push('invalid event_id at index ' + i);
      if (seen.has(event?.event_id)) errors.push(`duplicate event_id: ${event?.event_id}`);
      seen.add(event?.event_id);
      if (!isHex64(event?.prev_hash)) errors.push(`event[${i}] prev_hash must be 64 lowercase hex`);
      if (!isHex64(event?.hash)) errors.push(`event[${i}] hash must be 64 lowercase hex`);
      try { checkFields(event.policy, schema.$defs.event.properties.policy, `event[${i}].policy`); }
      catch (error) { errors.push(error.message); }
      if (!event.policy || !evidence?.policy || event.policy.id !== evidence.policy.id || event.policy.version !== evidence.policy.version || event.policy.sha256 !== evidence.policy.sha256) {
        errors.push(`event[${i}] policy provenance mismatch`);
      }
      if (event?.tool !== 'pwsh') warnings.push(`event[${i}] tool=${event?.tool} is not covered by pwsh policy`);
      if (i > 0) {
        const prev = events[i - 1];
        if (typeof event.ts === 'string' && typeof prev?.ts === 'string' && Date.parse(event.ts) < Date.parse(prev.ts)) errors.push(`time reverse at event[${i}] (${prev.ts} -> ${event.ts})`);
        if (event.prev_hash !== prev?.hash) errors.push(`chain break at event[${i}]`);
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
    if (typeof evidence.receipt.id !== 'string' || !evidence.receipt.id) errors.push('invalid receipt.id');
    if (!validTime(evidence.receipt.issued_at)) errors.push('invalid receipt.issued_at');
    if (!isHex64(evidence.receipt.sha256)) errors.push('receipt.sha256 must be 64 lowercase hex');
    if (evidence.receipt.sha256 !== receiptHash(evidence.receipt)) errors.push('receipt hash mismatch');
    if (!['ok', 'conditional', 'failed', 'unknown'].includes(evidence.receipt.status)) errors.push('receipt.status invalid');
    if (options.receiptFile) {
      try {
        const external = JSON.parse(fs.readFileSync(options.receiptFile, 'utf8'));
        if (!external || typeof external !== 'object' || Array.isArray(external) ||
            receiptHash(external) !== evidence.receipt.sha256 ||
            (Object.hasOwn(external, 'sha256') && external.sha256 !== evidence.receipt.sha256)) {
          errors.push('receipt file does not match the canonical receipt');
        }
      } catch (err) {
        errors.push(`receipt file missing, unreadable or invalid JSON: ${err.code ?? err.name}`);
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

export function main(argv = process.argv.slice(2)) {
  let args;
  try {
    const string = {type:'string'};
    args = parseArgs({args:argv, options:{
      evidence:string, policy:string, receipt:string, 'expected-version':string, json:{type:'boolean'}, share:{type:'boolean'},
    }}).values;
  } catch (err) {
    process.stderr.write(argv.includes('--share') ? 'verifier: cannot check input\n' : `verifier: ${err.message}\n`);
    return 2;
  }
  if (!args.evidence || !args.policy || args.receipt === '' || args['expected-version'] === '') {
    process.stderr.write('usage: node verifier/verify.mjs --evidence <file> --policy <file> [--receipt <file>] [--expected-version <v>] [--json] [--share]\n');
    return 2;
  }
  let evidence;
  let policy;
  try {
    evidence = readJson(args.evidence, 'evidence');
    policy = readJson(args.policy, 'policy');
    if (args.share) {
      const receipt = args.receipt ? readJson(args.receipt,'receipt') : null;
      const findings = shareFindings([evidence,policy,receipt]);
      if (findings.length) {
        const denied = {ok:false,errors:['share check blocked'],findings};
        process.stdout.write(JSON.stringify(denied)+'\n');
        return 1;
      }
    }
  } catch (err) {
    process.stderr.write(argv.includes('--share') ? 'verifier: cannot check input\n' : `verifier: ${err.message}\n`);
    return 2;
  }
  const report = verifyEvidence(evidence, policy, { receiptFile: args.receipt, expectedVersion: args['expected-version'] });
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
