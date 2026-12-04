#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy, evaluate } from '../lib/policy.mjs';
import { buildEvidence } from '../lib/evidence.mjs';
import { verifyEvidence } from '../verifier/verify.mjs';
import * as approval from '../adapters/approval-log.mjs';
import * as permGate from '../adapters/perm-gate.mjs';
import * as hookAudit from '../adapters/hook-audit.mjs';
import { apply as applyPlugin } from '../index.js';
import { convert as convertObserved } from '../tools/observe-to-evidence.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const policy = loadPolicy(path.join(root, 'policies/example-pwsh-policy.json'));
const results = [];
function ok(name, fn) {
  try { fn(); results.push({ name, ok: true }); }
  catch (err) { results.push({ name, ok: false, error: err.message }); }
}
async function okAsync(name, fn) {
  try { await fn(); results.push({ name, ok: true }); }
  catch (err) { results.push({ name, ok: false, error: err.message }); }
}

function baseEvents() {
  return [
    { event_id: 'e1', ts: '2026-12-01T00:00:00+08:00', source: 'hook-audit', source_ref: 'h1', tool: 'pwsh', command: 'Get-ChildItem', decision: 'allow', reason: 'read-only' },
    { event_id: 'e2', ts: '2026-12-01T00:00:01+08:00', source: 'approval-log', source_ref: 'a1', tool: 'pwsh', command: 'Remove-Item .\\demo -Recurse', decision: 'deny', reason: 'recursive delete' },
    { event_id: 'e3', ts: '2026-12-01T00:00:02+08:00', source: 'perm-gate', source_ref: 'p1', tool: 'file', command: 'read demo.txt', decision: 'unknown', reason: 'not covered' },
  ];
}

const valid = buildEvidence(policy, baseEvents(), { id: 'rcpt-poc-1', status: 'ok', issued_at: '2026-12-01T00:00:03+08:00' }, { engineVersion: '0.1.0-poc' });
ok('valid evidence passes', () => assert.equal(verifyEvidence(valid, policy).ok, true));
ok('tampered event is detected', () => {
  const clone = structuredClone(valid); clone.events[1].command = 'Get-ChildItem'; clone.events[1].ts = '2026-12-01T00:00:01+08:00';
  const r = verifyEvidence(clone, policy); assert.equal(r.ok, false); assert.ok(r.errors.some((e) => e.includes('tampered')));
});
ok('missing event is detected', () => {
  const clone = structuredClone(valid); clone.events.splice(1, 1);
  const r = verifyEvidence(clone, policy); assert.equal(r.ok, false);
});
ok('time reverse is detected', () => {
  const clone = structuredClone(valid); clone.events[1].ts = '2026-12-01T00:00:03+08:00'; clone.events[2].ts = '2026-12-01T00:00:02+08:00';
  const r = verifyEvidence(clone, policy); assert.ok(r.errors.some((e) => e.includes('time reverse')));
});
ok('version mismatch is detected', () => {
  const r = verifyEvidence(valid, policy, { expectedVersion: '9.9.9' }); assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.includes('engine.version mismatch')));
});
ok('policy mismatch is detected', () => {
  const clone = structuredClone(policy); clone.version = '9.9.9';
  const r = verifyEvidence(valid, clone); assert.equal(r.ok, false);
});
ok('receipt file mismatch is detected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'g3-poc-')); const p = path.join(dir, 'receipt.txt'); fs.writeFileSync(p, 'not the receipt');
  const r = verifyEvidence(valid, policy, { receiptFile: p }); assert.equal(r.ok, false);
  fs.rmSync(dir, { recursive: true, force: true });
});

ok('approval adapter maps 3 records', () => {
  const drafts = approval.adapt(fs.readFileSync(path.join(root, 'adapters/samples/approval-log.jsonl'), 'utf8'));
  assert.equal(approval.readonly, true); assert.equal(drafts.length, 3); assert.equal(drafts[0].decision, 'allow'); assert.equal(drafts[1].decision, 'deny');
});
ok('perm-gate adapter maps 2 records', () => {
  const drafts = permGate.adapt(fs.readFileSync(path.join(root, 'adapters/samples/perm-gate-events.jsonl'), 'utf8'));
  assert.equal(drafts.length, 2); assert.equal(drafts[0].source, 'perm-gate'); assert.equal(drafts[0].decision, 'deny');
});
ok('hook-audit adapter filters to PreToolUse', () => {
  const drafts = hookAudit.adapt(fs.readFileSync(path.join(root, 'adapters/samples/hook-audit.jsonl'), 'utf8'));
  assert.equal(drafts.length, 2); assert.equal(drafts[0].decision, 'deny'); assert.equal(drafts[1].decision, 'allow');
});
ok('hook-audit adapter accepts installed PreToolUse + cmd_preview', () => {
  const line = JSON.stringify({
    ts: '2026-11-04T05:30:11.2053754Z', event: 'PreToolUse', decision: 'deny',
    cmd_preview: 'powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABUADEAUABSAE8AQgBFAA==',
    cmd_sha256: 'a'.repeat(64), rules: ['T1-INLINE-PS'],
  });
  const drafts = hookAudit.adapt(line + '\n');
  assert.equal(drafts.length, 1);
  assert.equal(drafts[0].tool, 'unknown');
  assert.equal(drafts[0].command, 'powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABUADEAUABSAE8AQgBFAA==');
  assert.equal(drafts[0].decision, 'deny');
});

await okAsync('observe-only hook records pwsh and never blocks next()', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-guard-observe-'));
  try {
    let handler;
    const ctx = { on(event, fn) { assert.equal(event, 'tools/pre-execute'); handler = fn; return () => {}; } };
    applyPlugin(ctx, { observe: true, evidenceDir: dir });
    assert.equal(typeof handler, 'function');
    let nextCalled = false;
    const decision = await handler(
      { callId: 'call-1', name: 'pwsh', arguments: { command: 'Get-ChildItem' } },
      async () => { nextCalled = true; return { kind: 'allow' }; },
    );
    assert.equal(nextCalled, true);
    assert.equal(decision.kind, 'allow');
    const lines = fs.readFileSync(path.join(dir, 'observed.jsonl'), 'utf8').trim().split('\n');
    assert.equal(lines.length, 1);
    const event = JSON.parse(lines[0]);
    assert.equal(event.tool, 'pwsh');
    assert.equal(event.command, 'Get-ChildItem');
    assert.equal(event.decision, 'unknown');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

await okAsync('observe false remains no-op; missing evidenceDir throws', async () => {
  let handler;
  applyPlugin({ on(_, fn) { handler = fn; } }, { observe: false });
  assert.equal(await handler({ name: 'pwsh' }, () => 'continued'), 'continued');
  assert.throws(() => applyPlugin({ on() {} }, { observe: true }), /evidenceDir is required/);
});

ok('observe JSONL converts to verifiable evidence', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-guard-convert-'));
  try {
    const observed = path.join(dir, 'observed.jsonl');
    fs.writeFileSync(observed, JSON.stringify({
      event_id: 'call-2', ts: '2026-12-02T00:00:00.000Z', source: 'dsh-guard-assurance',
      source_ref: 'call-2', tool: 'pwsh', command: 'Get-ChildItem', decision: 'unknown', reason: 'observed',
    }) + '\n');
    const evidence = convertObserved({ observed, policy: path.join(root, 'policies/example-pwsh-policy.json'), receiptId: 'rcpt-test' });
    assert.equal(evidence.events.length, 1);
    assert.equal(evidence.events[0].tool, 'pwsh');
    assert.equal(evidence.events[0].decision, 'unknown');
    assert.equal(evidence.events[0].mode, 'observe');
    assert.equal(evidence.events[0].enforced, false);
    assert.equal(evidence.events[0].actual_outcome, 'unknown');
    assert.ok(['allow', 'deny', 'ask', 'unknown'].includes(evidence.events[0].policy_decision));
    assert.equal(verifyEvidence(evidence, policy).ok, true);

    const badSource = structuredClone(evidence);
    badSource.events[0].source = 'bogus';
    assert.equal(verifyEvidence(badSource, policy).ok, false);

    const badObserve = structuredClone(evidence);
    badObserve.events[0].enforced = true;
    assert.equal(verifyEvidence(badObserve, policy).ok, false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

ok('enforce JSONL converts to enforced evidence', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-guard-enforce-evidence-'));
  try {
    const observed = path.join(dir, 'observed.jsonl');
    fs.writeFileSync(observed, JSON.stringify({
      event_id: 'call-3', ts: '2026-12-03T00:00:00.000Z', source: 'dsh-guard-assurance',
      source_ref: 'call-3', tool: 'pwsh', command: 'node -e "console.log(123)"',
      decision: 'deny', reason: 'enforced deny', mode: 'enforce',
      enforced: true, policy_decision: 'deny', actual_outcome: 'blocked',
    }) + '\n');
    const evidence = convertObserved({ observed, policy: path.join(root, 'policies/example-pwsh-policy.json'), receiptId: 'rcpt-enforce' });
    assert.equal(evidence.events[0].mode, 'enforce');
    assert.equal(evidence.events[0].enforced, true);
    assert.equal(evidence.events[0].decision, 'deny');
    assert.equal(evidence.events[0].actual_outcome, 'blocked');
    assert.equal(verifyEvidence(evidence, policy).ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

await okAsync('enforce deny/ask/allow semantics (pwsh only)', async () => {  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-guard-enforce-'));
  try {
    const policyFile = path.join(dir, 'policy.json');
    fs.writeFileSync(policyFile, JSON.stringify({
      schema_version: 'g3-policy/v0', id: 'test-policy', version: '0.1.0',
      coverage: { tools: ['pwsh'], not_covered: ['file', 'ptc', 'outer'] },
      default_decision: 'deny',
      rules: [
        { id: 'allow-ls', match: { type: 'literal', value: 'Get-ChildItem' }, decision: 'allow', reason: 'allow read-only' },
        { id: 'ask-node', match: { type: 'literal', value: 'node' }, decision: 'ask', reason: 'ask node' },
      ],
    }));
    let handler;
    const ctx = { on(event, fn) { assert.equal(event, 'tools/pre-execute'); handler = fn; return () => {}; } };
    applyPlugin(ctx, { enforce: true, policyFile, askMode: 'native' });

    let nextCalled = false;
    const denied = await handler({ name: 'pwsh', arguments: { command: 'rm -rf x' } }, async () => { nextCalled = true; return { kind: 'allow' }; });
    assert.equal(denied.kind, 'deny');
    assert.equal(nextCalled, false);

    const allowed = await handler({ name: 'pwsh', arguments: { command: 'Get-ChildItem' } }, async () => { nextCalled = true; return { kind: 'allow' }; });
    assert.equal(allowed.kind, 'allow');
    assert.equal(nextCalled, true);

    const asked = await handler({ name: 'pwsh', arguments: { command: 'node script.js' } }, async () => { nextCalled = true; return { kind: 'allow' }; });
    assert.equal(asked.kind, 'ask');

    const other = await handler({ name: 'file', arguments: {} }, async () => ({ kind: 'allow' }));
    assert.equal(other.kind, 'allow');

    let defaultAskHandler;
    const ctxDefault = { on(event, fn) { defaultAskHandler = fn; return () => {}; } };
    applyPlugin(ctxDefault, { enforce: true, policyFile });
    let defaultNext = false;
    const defaultAsk = await defaultAskHandler({ name: 'pwsh', arguments: { command: 'node script.js' } }, async () => { defaultNext = true; return { kind: 'allow' }; });
    assert.equal(defaultAsk.kind, 'deny');
    assert.match(defaultAsk.reason, /native approval disabled/);
    assert.equal(defaultNext, false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

await okAsync('enforce requires policyFile; default remains off', async () => {
  let handler;
  applyPlugin({ on(_, fn) { handler = fn; } }, {});
  assert.equal(await handler({ name: 'pwsh' }, () => 'continued'), 'continued');
  assert.throws(() => applyPlugin({ on() {} }, { enforce: true }), /policyFile is required/);
});

await okAsync('volatile mode updates take effect on the existing hook', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-guard-mode-'));
  try {
    const policyFile = path.join(dir, 'policy.json');
    fs.writeFileSync(policyFile, JSON.stringify({
      ...policy,
      default_decision: 'ask',
      rules: [{ id: 'allow-test', match: { type: 'literal', value: 'Write-Output OK' }, decision: 'allow' }],
    }));
    let observe = false;
    let enforce = false;
    let activePolicy = policyFile;
    let handler;
    applyPlugin({ on(_, fn) { handler = fn; } }, {
      observe: () => observe, enforce: { get: () => enforce },
      policyFile: () => activePolicy, evidenceDir: dir,
    });
    const invoke = (callId, command) =>
      handler({ callId, name: 'pwsh', arguments: { command } }, () => ({ kind: 'allow' }));
    const observed = path.join(dir, 'observed.jsonl');
    assert.equal((await invoke('off', 'Write-Output OFF')).kind, 'allow');
    assert.equal(fs.existsSync(observed), false);

    observe = true;
    assert.equal((await invoke('observe', 'Write-Output OK --password fixture-secret')).kind, 'allow');
    enforce = true;
    assert.equal((await invoke('allow', 'Write-Output OK')).kind, 'allow');
    assert.match((await invoke('ask', 'Write-Output ASK')).reason, /native approval disabled/);
    activePolicy = path.join(dir, 'missing.json');
    assert.equal((await invoke('invalid', 'Write-Output OK')).kind, 'deny');
    observe = false;
    enforce = false;
    assert.equal((await invoke('off-again', 'Write-Output OFF')).kind, 'allow');

    const contents = fs.readFileSync(observed, 'utf8');
    assert.doesNotMatch(contents, /fixture-secret/);
    const evidence = convertObserved({ observed, policy: policyFile });
    const report = verifyEvidence(evidence, JSON.parse(fs.readFileSync(policyFile, 'utf8')));
    assert.equal(report.ok, true);
    assert.deepEqual(evidence.events.map(({ mode, decision, policy_decision }) => [mode, decision, policy_decision]), [
      ['observe', 'unknown', 'unknown'], ['enforce', 'allow', 'allow'], ['enforce', 'deny', 'ask'],
    ]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

const tcases = JSON.parse(fs.readFileSync(path.join(root, 'tests/t1-t20-offline.json'), 'utf8'));
ok('T1-T20 offline subset', () => {
  const offline = tcases.filter((c) => c.offline === true);
  assert.ok(offline.length >= 10);
  for (const c of offline) {
    const got = evaluate(policy, { tool: c.tool, command: c.command }).decision;
    assert.equal(got, c.expected, `${c.id}: expected ${c.expected}, got ${got}`);
  }
});

const failed = results.filter((r) => !r.ok);
const report = { passed: results.length - failed.length, failed: failed.length, total: results.length, results };
process.stdout.write(JSON.stringify(report, null, 2) + '\n');
if (failed.length > 0) process.exit(1);
