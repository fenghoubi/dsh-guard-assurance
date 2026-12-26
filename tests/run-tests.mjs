#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import vm from 'node:vm';
import {spawnSync} from 'node:child_process';
import {canonical,eventHash,GENESIS,hashCanonical} from '../lib/canonical.mjs';
import {redactText,redactRecord} from '../lib/redact.mjs';
import {shareFindings} from '../lib/share.mjs';
import {scopedPolicy} from '../lib/scoped.mjs';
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
ok('policy metadata is mandatory at load and verification', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-metadata-'));
  try {
    const file = path.join(dir, 'policy.json');
    for (const field of ['id', 'version', 'provenance']) {
      const bad = structuredClone(policy);
      delete bad[field];
      fs.writeFileSync(file, JSON.stringify(bad));
      assert.throws(() => loadPolicy(file), new RegExp(field));
      const report = verifyEvidence(valid, bad);
      assert.ok(report.errors.some(error => error.includes('invalid policy ' + field)));
    }
    const partial = structuredClone(policy);
    delete partial.provenance.author;
    fs.writeFileSync(file, JSON.stringify(partial));
    assert.throws(() => loadPolicy(file), /provenance/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

ok('unknown evidence fields are rejected in both versions', () => {
  for (const version of ['g3-evidence/v0', 'g3-evidence/v1']) {
    const sample = buildEvidence(policy, baseEvents(), valid.receipt, { schemaVersion: version });
    assert.equal(verifyEvidence(sample, policy).ok, true);
    for (const key of ['extra', 'constructor', '__proto__']) {
      const report = verifyEvidence({ ...sample, [key]: true }, policy);
      assert.equal(report.ok, false);
      assert.ok(report.errors.includes('evidence unknown field ' + key));
    }
  }
});

for (const version of ['g3-evidence/v0', 'g3-evidence/v1']) {
  ok(version + ' rejects undeclared engine fields', () => {
    const sample = buildEvidence(policy, baseEvents(), valid.receipt, { schemaVersion: version });
    sample.engine.extra = true;
    const report = verifyEvidence(sample, policy);
    assert.deepEqual(report.errors, ['unknown field engine.extra']);
  });
  ok(version + ' requires engine identity', () => {
    const sample = buildEvidence(policy, baseEvents(), valid.receipt, { schemaVersion: version });
    delete sample.engine.name;
    assert.ok(verifyEvidence(sample, policy).errors.includes('invalid engine.name'));
  });
  ok(version + ' rejects conflicting coverage', () => {
    const sample = buildEvidence(policy, baseEvents(), valid.receipt, { schemaVersion: version });
    sample.policy.tools.push('file');
    assert.ok(verifyEvidence(sample, policy).errors.some(e => e.startsWith('policy.tools')));
    sample.policy.tools = ['pwsh'];
    sample.policy.not_covered.pop();
    assert.ok(verifyEvidence(sample, policy).errors.some(e => e.startsWith('policy.not_covered')));
  });
}

for (const field of ['coverage.statement', 'rules[0].reason']) {
  ok('policy requires ' + field, () => {
    const bad = structuredClone(policy);
    if (field === 'coverage.statement') delete bad.coverage.statement;
    else delete bad.rules[0].reason;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-required-'));
    try {
      const file = path.join(dir, 'policy.json');
      fs.writeFileSync(file, JSON.stringify(bad));
      assert.throws(() => loadPolicy(file), { message: 'invalid ' + field });
      assert.ok(verifyEvidence(valid, bad).errors.includes('invalid ' + field));
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

for (const field of ['coverage.extra', 'rules[0].severity']) {
  ok('reject ' + field + ' even with matching policy digest', () => {
    const bad = structuredClone(policy);
    if (field === 'coverage.extra') bad.coverage.extra = true;
    else bad.rules[0].severity = 'unspecified';
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-schema-'));
    try {
      const file = path.join(dir, 'policy.json');
      fs.writeFileSync(file, JSON.stringify(bad));
      assert.throws(() => loadPolicy(file), error => error.message.includes(field));
      const report = verifyEvidence(buildEvidence(bad, baseEvents(), valid.receipt), bad);
      assert.equal(report.errors.length, 1);
      assert.ok(report.errors[0].includes(field));
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

ok('valid evidence passes', () => assert.equal(verifyEvidence(valid, policy).ok, true));
ok('malformed events produce validation errors', () => {
  const evidence = structuredClone(valid);
  evidence.events[0] = null;
  evidence.events[2].ts = 'invalid';
  const report = verifyEvidence(evidence, policy);
  assert.ok(report.errors.includes('event[0] must be an object'));
  assert.ok(report.errors.includes('event[2] invalid timestamp'));
});
ok('coverage exclusions must be an array', () => {
  const malformed = structuredClone(policy);
  malformed.coverage.not_covered = 'file ptc outer';
  const evidence = buildEvidence(malformed, baseEvents(), valid.receipt);
  assert.equal(verifyEvidence(evidence, malformed).ok, false);
});
ok('export redacts imported reasons before hashing', () => {
  const drafts = baseEvents();
  drafts[0].reason = 'argument --password fixture-secret';
  const evidence = buildEvidence(policy, drafts, valid.receipt);
  assert.equal(evidence.events[0].reason, 'argument --password ***');
  assert.equal(verifyEvidence(evidence, policy).ok, true);
});
ok('adapter errors report the physical JSONL line', () => {
  assert.throws(() => approval.adapt('{}\r\n \r\n{'), /line 3:/);
});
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
      ...policy, id: 'test-policy',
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
      rules: [{ id: 'allow-test', match: { type: 'literal', value: 'Write-Output OK' }, decision: 'allow', reason: 'test' }],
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
      ['observe', 'unknown', 'unknown'], ['enforce', 'allow', 'allow'], ['enforce', 'deny', 'ask'], ['enforce', 'deny', 'unknown'],
    ]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

await okAsync('runtime policy binding survives policy changes and legacy imports', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-binding-'));
  try {
    const a = path.join(root, 'policies/example-pwsh-policy.json');
    const b = path.join(dir, 'other.json');
    fs.writeFileSync(b, JSON.stringify({ ...policy, version: '2.0.0' }));
    let active = a;
    let invoke;
    applyPlugin({ on(_, fn) { invoke = fn; } }, { observe: true, enforce: true, evidenceDir: dir, policyFile: () => active });
    const run = (callId) => invoke({ callId, name: 'pwsh', arguments: { command: 'Get-ChildItem' } }, () => ({kind:'allow'}));
    await run('first');
    const observed = path.join(dir, 'observed.jsonl');
    const bundle = convertObserved({ observed, policy: a });
    assert.equal(bundle.schema_version, 'g3-evidence/v1');
    assert.equal(bundle.events[0].runtime_policy_sha256, bundle.policy.sha256);
    assert.equal(verifyEvidence(bundle, policy).ok, true);
    const missing = structuredClone(bundle);
    delete missing.events[0].runtime_policy_sha256;
    assert.ok(verifyEvidence(missing, policy).errors.some(e => e.includes('binding')));
    const noDate = structuredClone(bundle);
    delete noDate.generated_at;
    assert.ok(verifyEvidence(noDate, policy).errors.includes('invalid generated_at'));
    assert.throws(() => convertObserved({ observed, policy: b }), /record 1.*policy mismatch/);
    active = b;
    await run('second');
    assert.throws(() => convertObserved({ observed, policy: a }), /record 2.*policy mismatch/);
    const legacy = JSON.parse(fs.readFileSync(observed, 'utf8').trim().split('\n')[0]);
    delete legacy.runtime_policy_sha256;
    fs.writeFileSync(observed, JSON.stringify(legacy));
    const historical = convertObserved({ observed, policy: a });
    assert.equal(historical.events[0].runtime_policy_sha256, null);
    assert.equal(historical.receipt.status, 'unknown');
    assert.ok(verifyEvidence(historical, policy).warnings.some(w => w.includes('unconfirmed')));
  } finally { fs.rmSync(dir, {recursive:true, force:true}); }
});

await okAsync('instance redaction, in-place update, removal and unreadable list', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-privacy-'));
  const warnings = [];
  const warn = console.warn;
  try {
    console.warn = msg => warnings.push(msg);
    let listA = path.join(dir, 'list-a');
    const listB = path.join(dir, 'list-b');
    fs.writeFileSync(listA, 'fixture-alpha');
    fs.writeFileSync(listB, 'fixture-beta');
    const mount = (folder, getFile) => {
      let handler;
      applyPlugin({on(_, fn) {handler = fn;}}, {observe:true, evidenceDir:path.join(dir,folder), secretValuesFile:getFile});
      return command => handler({name:'pwsh', arguments:{command}}, () => 'continued');
    };
    const a = mount('a', () => listA);
    const b = mount('b', () => listB);
    await a('fixture-alpha'); await b('fixture-beta'); await a('fixture-alpha');
    fs.writeFileSync(listA, 'fixture-new');
    await a('fixture-new');
    listA = undefined;
    await a('fixture-new');
    listA = path.join(dir, 'missing');
    await a('private input');
    const commands = folder => fs.readFileSync(path.join(dir, folder, 'observed.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line).command);
    assert.deepEqual(commands('a'), ['***','***','***','fixture-new','***']);
    assert.deepEqual(commands('b'), ['***']);
    const broken = mount('list-b', () => undefined);
    assert.equal(await broken('private input'), 'continued');
    assert.ok(warnings.some(w => w.includes('evidence write failed')));
    assert.ok(warnings.some(w => w.includes('redaction unavailable')));
    assert.doesNotMatch(warnings.join(' '), /private input|fixture-/);
  } finally { console.warn = warn; fs.rmSync(dir, {recursive:true, force:true}); }
});

ok('policy load and verifier reject invalid rules and defaults', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-policy-'));
  try {
    for (const changed of [{default_decision:'allow'}, {rules:[{id:'sample',decision:'ask',reason:'invalid regex',match:{type:'regex',pattern:'['}}]}]) {
      const bad = {...policy,...changed};
      const file = path.join(dir,'policy.json');
      fs.writeFileSync(file, JSON.stringify(bad));
      assert.throws(() => loadPolicy(file));
      assert.equal(verifyEvidence(buildEvidence(bad, baseEvents(), valid.receipt), bad).ok, false);
    }
  } finally { fs.rmSync(dir, {recursive:true, force:true}); }
});

await okAsync('concurrent calls are appended in capture order', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-concurrent-'));
  try {
    let handler;
    applyPlugin({on(_, fn) {handler = fn;}}, {observe:true, evidenceDir:dir});
    const ids = Array.from({length:16}, (_, i) => 'parallel-' + i);
    await Promise.all(ids.map(callId => handler({name:'pwsh', callId, arguments:{command:'Get-ChildItem'}}, () => 'continued')));
    const evidence = convertObserved({observed:path.join(dir,'observed.jsonl'), policy:path.join(root,'policies/example-pwsh-policy.json')});
    assert.deepEqual(evidence.events.map(e => e.event_id), ids);
    assert.equal(verifyEvidence(evidence, policy).ok, true);
  } finally { fs.rmSync(dir, {recursive:true, force:true}); }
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

await okAsync('profile controls share the row and respect revision, cancellation and read-only state', async () => {
  const script = fs.readFileSync(path.join(root, 'client-ui.js'), 'utf8');
  assert.equal(JSON.parse(fs.readFileSync(path.join(root,'package.json'))).exports['./client'],'./client-ui.js');
  const slots = new Map(), writes = [];
  const state = {status:'ready', revision:42, writable:true, value:{enforce:true, observe:true}};
  const scope = {getSnapshot:() => state, mutate:(...args) => writes.push(args)};
  const react = {
    createElement:(type, props, ...children) => typeof type === 'function' ? type(props) : {props,children},
    useState:x => [typeof x === 'function' ? x() : x, () => {}], useId:() => 'id', useEffect:() => {},
  };
  const window = {confirm:() => false, __ModuleLoader__:{load:({factory}) => factory(() => react).apply({
    configForms:{get:key => {assert.equal(key,'dsh-guard-assurance'); return scope;}},
    slots:{register:({name}, render) => slots.set(name, render)},
  })}};
  vm.runInNewContext(script,{window, console:{info(){}}});
  for (const name of ['plugins.row.config','plugins.bundle.config','settings.section','conversation.input.dock'])
    assert.ok(slots.has(name));
  const buttons = () => slots.get('conversation.input.dock')().children[1].children[0].map(b => b.props);
  assert.equal(buttons()[2]['aria-pressed'], true);
  await buttons()[0].onClick();
  assert.equal(writes.length,0);
  window.confirm = () => true;
  await buttons()[0].onClick();
  assert.equal(writes[0][1],42);
  assert.equal(JSON.stringify(writes[0][0].map(op => [op.path[0],op.value])),JSON.stringify([['observe',false],['enforce',false]]));
  state.writable = false;
  assert.ok(buttons().every(b => b.disabled));
  const missing = new Map();
  window.__ModuleLoader__.load = ({factory}) => {
    const client = factory(() => react);
    assert.deepEqual([...client.inject],['slots']);
    client.apply({slots:{register:({name}, render)=>missing.set(name,render)}});
  };
  vm.runInNewContext(script,{window, console:{info(){}}});
  assert.equal(missing.size,4);
  assert.match(missing.get('conversation.input.dock')().children[0].children[0],/unavailable/);

});

ok('desktop read projections are complete expressions only', () => {
  const desktop = loadPolicy(path.join(root,'policies/desktop-pwsh-policy.json'));
  for (const command of [
    "$c = Get-Content -LiteralPath '.\\sample.txt' -Raw; if ($c -match 'symbol=([^\\r\\n]*)') { $Matches[1] }",
    "$text = Get-Content -Raw -LiteralPath '.\\sample.txt'; $value = ($text -split 'symbol=', 2)[-1].Trim(); Write-Output $value",
    "$d = Get-Content -Raw -LiteralPath 'X:\\Test\\Work\\dataset.json' | ConvertFrom-Json; ($d.items | Measure-Object -Sum).Sum",
    "$d = Get-Content -Raw -LiteralPath 'dataset.json' | ConvertFrom-Json; ($d.items | Measure-Object -Sum).Sum"
]) {
    const decide = command => evaluate(desktop,{tool:'pwsh',command}).decision;
    assert.equal(decide(command),'allow');
    assert.equal(decide(command+'; Write-Output extra'),'deny');
    assert.equal(decide(command.replace(/[^']+\.(txt|json)'/,"../outside.txt'")),'deny');
  }
});

await okAsync('scoped text binds command, root, regular file and original digest', async () => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'guard-plan-')));
  try {
    const target = path.join(dir,'note.txt'), file = path.join(dir,'plan.json');
    fs.writeFileSync(target,'draft');
    assert.throws(()=>scopedPolicy(dir,'../note.txt','set','ready'));
    assert.throws(()=>scopedPolicy(dir,'note.txt','set',"a'b"));
    const plan = scopedPolicy(dir,'note.txt','set','ready');
    fs.writeFileSync(file,JSON.stringify(plan.policy));
    let handler;
    applyPlugin({workingDirectory:{ensure:async()=>dir},on(_,fn){handler=fn;}},{enforce:true,policyFile:file});
    const call=(command,extra={})=>handler({agent:{},name:'pwsh',arguments:{command,...extra}},()=> 'continued');
    assert.equal(await call(plan.read),'continued');
    assert.equal(await call(plan.write),'continued');
    for (const cmd of [plan.write+'; Write-Output more',plan.write.replace('ready','new'),plan.write.replace('note','other')])
      assert.equal((await call(cmd)).kind,'deny');
    assert.equal((await call(plan.write,{workdir:'..'})).kind,'deny');
    assert.equal((await call(plan.write,{sandbox_permissions:'other'})).kind,'deny');
    fs.writeFileSync(target,'changed');
    assert.equal((await call(plan.write)).kind,'deny');
    fs.linkSync(target,path.join(dir,'link.txt'));
    assert.equal((await call(plan.read)).kind,'deny');
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});

await okAsync('latest check distinguishes failed recording and recovery without command text', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'guard-health-'));
  try {
    const evidenceDir=path.join(dir,'events');
    let handler;
    applyPlugin({on(_,fn){handler=fn;}},{observe:true,evidenceDir});
    const run=()=>handler({name:'pwsh',arguments:{command:'private-input'}},()=>true);
    const status=()=>JSON.parse(fs.readFileSync(evidenceDir+'.guard-status.json','utf8'));
    fs.writeFileSync(evidenceDir,'occupied');
    await run();
    assert.equal(status().state,'write-error');
    fs.unlinkSync(evidenceDir);
    await run();
    assert.equal(status().state,'recorded');
    assert.equal(status().writeFailures,1);
    assert.ok(!JSON.stringify(status()).includes('private-input'));
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});

ok('JSON receipt accepts formatting and optional valid self-hash only', () => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'receipt-'));
  try {
    const file=path.join(dir,'receipt.json');
    const {sha256,issued_at,status,id}=valid.receipt;
    const accepts=value=>{
      fs.writeFileSync(file,JSON.stringify(value,null,4)+'\n');
      return verifyEvidence(valid,policy,{receiptFile:file}).ok;
    };
    assert.ok(accepts({issued_at,status,id}));
    assert.ok(accepts({issued_at,status,id,sha256}));
    for(const bad of [{issued_at,status,id,sha256:GENESIS},{issued_at,status,id:'other'},null,[]])
      assert.equal(accepts(bad),false);
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
});

ok('canonical hash is stable across JSON round trips with missing values',()=>{
  const data={b:undefined,a:[undefined,,{key:undefined}]};
  assert.equal(canonical(data),'{"a":[null,null,{}]}');
  assert.equal(hashCanonical(data),hashCanonical(JSON.parse(JSON.stringify(data))));
});

ok('invalid timestamps fail even when the chain was built with those values',()=>{
  for(const ts of ['123','2026-02-30T12:00:00Z','2026-12-01T10:00:00','not-a-timestamp']){
    const drafts=baseEvents();
    drafts[1].ts=ts;
    const report=verifyEvidence(buildEvidence(policy,drafts,valid.receipt),policy);
    assert.ok(report.errors.includes('event[1] invalid timestamp'));
  }
});

ok('nonzero genesis rejected even with a recomputed chain',()=>{
  const changed=structuredClone(valid);
  let prev=changed.chain.genesis='1'.repeat(64);
  for(const event of changed.events){event.prev_hash=prev;prev=event.hash=eventHash(event);}
  changed.chain.head_hash=prev;
  assert.ok(verifyEvidence(changed,policy).errors.includes('chain.genesis must be zero'));
});

ok('repeated previews have distinct draft IDs and retain their reference',()=>{
  const item=JSON.stringify({cmd_sha256:'a'.repeat(64),ts:valid.generated_at,cmd_preview:'Get-Date'});
  const pair=hookAudit.adapt(item+'\n'+item);
  assert.notEqual(pair[0].event_id,pair[1].event_id);
  assert.equal(pair[1].source_ref,'a'.repeat(64));
  assert.ok(verifyEvidence(buildEvidence(policy,pair,valid.receipt),policy).ok);
});

ok('quoted flags, mixed-case environment assignments and short flags',()=>{
  for(const sample of [
    '--password "start fixture tail"', "--password='start fixture tail'",
    "--password 'a''b fixture tail'", '--password "start fixture tail',
    '$env:Password = "start fixture tail"', '$ENV:Demo_aPi_KeY=fixture',
    'TOKEN=fixture', '--verbose --token fixture', '--token ***fixture',
    '--password \\"start fixture tail\\"', 'curl -u login:fixture',
    'curl --proxy http://demo:fixture@example.test', 'Authorization: Bearer fixture',
  ]) {
    const {text,hits}=redactText(sample);
    assert.ok(hits.length,sample);
    assert.doesNotMatch(text,/fixture|tail/);
    assert.equal(redactText(text).text,text);
  }
  assert.equal(redactText('--password "a b" --next okay').text,'--password "***" --next okay');
  assert.equal(redactText('git push -u origin main').hits.length,0);
  assert.deepEqual(redactRecord({argv:['git','push','-u','origin']}).record.argv,['git','push','-u','origin']);
  const result=redactRecord({argv:['curl','-u','demo:fixture'],api_key:'fixture',auth:{nested:'fixture'}});
  assert.doesNotMatch(JSON.stringify(result.record),/fixture/);
});

await okAsync('missing policy at startup denies, records without stale hash and recovers',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'guard-fault-'));
  try{
    const policyFile=path.join(dir,'policy.json'),evidenceDir=path.join(dir,'events');
    let handler;
    applyPlugin({on(_,fn){handler=fn;}},{enforce:true,observe:true,policyFile,evidenceDir});
    const invoke=()=>handler({name:'pwsh',arguments:{command:'Get-Date --password "fixture tail"'}},()=>true);
    assert.equal((await invoke()).kind,'deny');
    assert.equal(JSON.parse(fs.readFileSync(evidenceDir+'.guard-status.json')).state,'policy-error');
    fs.writeFileSync(policyFile,JSON.stringify(policy));
    await invoke();
    const observed=path.join(evidenceDir,'observed.jsonl');
    const text=fs.readFileSync(observed,'utf8');
    assert.doesNotMatch(text,/fixture|tail/);
    const bundle=convertObserved({observed,policy:policyFile});
    const [blocked,recovered]=bundle.events;
    assert.notEqual(blocked.event_id,recovered.event_id);
    assert.equal(blocked.actual_outcome,'blocked');
    assert.match(blocked.reason,/policy evaluation failed/);
    assert.equal(blocked.runtime_policy_sha256,null);
    assert.equal(recovered.runtime_policy_sha256,hashCanonical(policy));
    const report=verifyEvidence(bundle,policy);
    assert.ok(report.ok && report.warnings.some(w=>w.includes('unconfirmed')));
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

ok('both CLI entrypoints reject missing and unknown options',()=>{
  for(const [tool,key] of [['tools/observe-to-evidence.mjs','--observed'],['verifier/verify.mjs','--evidence']]){
    for(const args of [[key,'--policy','p'],['--typo','p']]){
      const proc=spawnSync(process.execPath,[path.join(root,tool),...args],{encoding:'utf8'});
      assert.equal(proc.status,2);
      assert.match(proc.stderr,/argument|option/i);
    }
  }
});

ok('desktop script paths are bounded to supported entrypoints',()=>{
  const desktop=loadPolicy(path.join(root,'policies/desktop-pwsh-policy.json'));
  const check=command=>evaluate(desktop,{tool:'pwsh',command}).decision;
  for(const prefix of ['','./','plugin-poc/']){
    const command='node '+prefix+'verifier/verify.mjs --evidence demo.json --policy p.json';
    assert.equal(check(command),'allow');
    assert.equal(check(command+'; Write-Output extra'),'deny');
  }
  assert.equal(check('node tools/unrelated.mjs'),'deny');
});

await okAsync('audit markers removed at string, disk and export boundaries', async()=>{
  const cases = [
  [
    "--password \"fake SAMPLE24 tail\"",
    "SAMPLE24"
  ],
  [
    "$env:DeMo_PaSsWoRd=\"SAMPLE24\"",
    "SAMPLE24"
  ],
  [
    "https://demo:SAMPLE24@example.test",
    "SAMPLE24"
  ],
  [
    "Authorization: Bearer Q7z4",
    "Q7z4"
  ],
  [
    "https://d***:SAMPLE24@example.test",
    "SAMPLE24"
  ],
  [
    "Authorization: Bearer SAMPLE24",
    "SAMPLE24"
  ],
  [
    "--token Q7z4",
    "Q7z4"
  ],
  [
    "-u demo:SAMPLE24",
    "SAMPLE24"
  ]
];
  cases.push(['Authorization: Bearer Z',' Z'],['Authorization: Bearer ***tail','tail'],
    ['https://demo:***tail@example.test','tail'],['https://demo:***@example.test','demo']);
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'mask-check-'));
  try{
    const evidenceDir=path.join(dir,'records');
    let handler;
    applyPlugin({on(_,fn){handler=fn;}},{observe:true,evidenceDir});
    for(const [i,[command,marker]] of cases.entries()){
      const masked=redactText(command).text;
      assert.ok(!masked.includes(marker));
      assert.deepEqual(redactText(masked),{text:masked,hits:[]});
      assert.ok(shareFindings(command).length);
      assert.deepEqual(shareFindings(masked),[]);
      await handler({name:'pwsh',callId:'synthetic-'+i,arguments:{command}},()=>true);
    }
    const observed=path.join(evidenceDir,'observed.jsonl');
    const disk=fs.readFileSync(observed,'utf8').trim().split('\n');
    const evidence=convertObserved({observed,policy:path.join(root,'policies/example-pwsh-policy.json')});
    assert.equal(disk.length,cases.length);
    assert.ok(verifyEvidence(evidence,policy).ok);
    for(const [i,[command,marker]] of cases.entries()){
      const expected=redactText(command).text;
      assert.ok(!disk[i].includes(marker));
      assert.equal(JSON.parse(disk[i]).command,expected);
      assert.equal(evidence.events[i].command,expected);
      assert.ok(!JSON.stringify(evidence.events[i]).includes(marker));
    }
    assert.deepEqual(shareFindings(evidence),[]);
    for(const empty of ['Authorization: Bearer','Authorization: Bearer '])assert.equal(redactText(empty).text,empty);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

ok('sharing refuses sensitive content even with a valid chain, without echoing it',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'share-check-'));
  try{
    assert.ok(shareFindings('--password "*** tail"').includes('partial-mask'));
    assert.equal(redactText('Authorization: Bearer "x"').text,'Authorization: Bearer "***"');
    const draft=baseEvents()[0];
    draft.source_ref='Authorization: Bearer Q7z4';
    const sample=buildEvidence(policy,[draft],valid.receipt);
    assert.ok(verifyEvidence(sample,policy).ok);
    const file=path.join(dir,'evidence.json'),out=path.join(dir,'new.json');
    const run=(tool,...args)=>spawnSync(process.execPath,[path.join(root,tool),'--share','--policy',path.join(root,'policies/example-pwsh-policy.json'),...args],{encoding:'utf8'});
    fs.writeFileSync(file,JSON.stringify(sample));
    const result=run('verifier/verify.mjs','--evidence',file);
    assert.equal(result.status,1);
    assert.doesNotMatch(result.stdout+result.stderr,/Q7z4/);
    fs.writeFileSync(file,JSON.stringify(draft));
    assert.equal(run('tools/observe-to-evidence.mjs','--observed',file,'--out',out).status,1);
    assert.ok(!fs.existsSync(out));
    fs.writeFileSync(file,JSON.stringify(baseEvents()[0]));
    assert.equal(run('tools/observe-to-evidence.mjs','--observed',file,'--out',out).status,0);
    assert.equal(run('verifier/verify.mjs','--evidence',out).status,0);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

await okAsync('log before downstream interruption and preserve native deny over ask',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'order-check-'));
  try{
    let handler;
    const evidenceDir=path.join(dir,'records');
    const policyFile=path.join(root,'tests/host-policy.json');
    applyPlugin({on(_,fn,opts){assert.equal(opts.prepend,true);handler=fn;}},{enforce:true,observe:true,askMode:'native',policyFile,evidenceDir});
    const invoke=(callId,next)=>handler({name:'pwsh',callId,arguments:{command:'REVIEW_ASK'}},next);
    assert.equal((await invoke('denied',()=>({kind:'deny'}))).kind,'deny');
    await assert.rejects(invoke('error',()=>{throw Error('downstream');}),/downstream/);
    const lines=fs.readFileSync(path.join(evidenceDir,'observed.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
    assert.deepEqual(lines.map(x=>x.event_id),['denied','error']);
    assert.ok(lines.every(x=>x.actual_outcome==='unknown'));
    const status=JSON.parse(fs.readFileSync(evidenceDir+'.guard-status.json'));
    assert.equal(status.policyDigest,hashCanonical(loadPolicy(policyFile)));
    assert.equal(status.version,JSON.parse(fs.readFileSync(path.join(root,'package.json'))).version);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

ok('increment checks exact decimal text and binds the full original bytes',()=>{
  const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'decimal-')));
  try {
    const plan=(input,delta)=>{
      fs.writeFileSync(path.join(dir,'n.txt'),input);
      return scopedPolicy(dir,'n.txt','increment',delta);
    };
    const hashes=new Set();
    for(const suffix of ['','\n','\r\n']){
      const {write,policy}=plan('17'+suffix,'-17');
      assert.match(write,/-Value '0'/);
      hashes.add(policy.rules[1].id);
    }
    assert.equal(hashes.size,3);
    for(const bad of ['-0',' 17','17 ','\t17','17\r','17\n\n','17\r\n\r\n','\uFEFF17','+1','01','1e2','1.0','9007199254740992']){
      assert.throws(()=>plan(bad,'0'));
      assert.throws(()=>plan('0',bad));
    }
    for(const delta of ['1\n','1\r\n'])assert.throws(()=>plan('0',delta));
    for(const sign of [-1,1]){
      const limit=String(sign*Number.MAX_SAFE_INTEGER);
      assert.ok(plan(limit,'0').write.includes(limit));
      assert.throws(()=>plan(limit,String(sign)));
    }
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

ok('missing optional prompt methods still register the guard',()=>{
  for(const systemPrompt of [undefined,{}, {context(){assert.fail()}}]){
    let hooked=false;
    applyPlugin({on(name){if(name==='tools/pre-execute')hooked=true;},inject(_,fn){fn({systemPrompt});}},{observe:true,evidenceDir:os.tmpdir()});
    assert.ok(hooked);
  }
});

ok('guidance follows volatile mode and policy without disclosing plan data',()=>{
  const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'guide-')));
  try {
    const target=path.join(dir,'private.txt');
    fs.writeFileSync(target,'17');
    const {policy,write}=scopedPolicy(dir,'private.txt','increment','5');
    assert.match(write,/'22'/);
    const file=path.join(dir,'plan.json');
    fs.writeFileSync(file,JSON.stringify(policy));
    const config={enforce:true,policyFile:file};
    let text;
    applyPlugin({on(){},inject(_,fn){fn({systemPrompt:{getContextOrder:()=>0,context:x=>{text=x.text;}}});}},config);
    assert.equal(text(),'');
    config.guidance=true;
    assert.match(text(),/Set-Content/);
    assert.match(text(),/Count lines yourself/);
    for(const secret of [dir,'private.txt','22','17'])assert.ok(!text().includes(secret));
    config.enforce=false;
    assert.equal(text(),'');
    config.enforce=true;
    config.policyFile=path.join(root,'policies/desktop-pwsh-policy.json');
    assert.match(text(),/Guard read guidance/);
    assert.match(text(),/求和/);
    assert.doesNotMatch(text(),/dataset|private\.txt|score\.txt/);
    const template=text().split('\n')[1];
    assert.equal(template,"Get-Content -LiteralPath './FILE'");
    const desktop=loadPolicy(config.policyFile);
    const decide=command=>evaluate(desktop,{tool:'pwsh',command}).decision;
    assert.equal(decide(template.replace('FILE','dataset.json')),'allow');
    assert.equal(decide("$raw = Get-Content -LiteralPath './dataset.json' -Raw; foreach ($n in $raw) { $sum += $n }"),'deny');
    config.policyFile=path.join(dir,'missing.json');
    assert.equal(text(),'');
    for(const v of ['2.5','01','1e3','9007199254740991'])assert.throws(()=>scopedPolicy(dir,'private.txt','increment',v));
    fs.writeFileSync(target,'not an integer');
    assert.throws(()=>scopedPolicy(dir,'private.txt','increment','5'));
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

ok('auth hashtable, quoted auth, unprefixed userinfo, empty fields and whitespace plans', () => {
  for (const sample of [
    'Invoke-RestMethod -Headers @{ Authorization = "Bearer SAMPLE24" }',
    'Authorization: Bearer "my SAMPLE24 token"',
    "Authorization: Bearer 'my SAMPLE24 token'",
    'alice:SAMPLE24secret@proxy.example.test',
  ]) {
    const masked = redactText(sample).text;
    assert.doesNotMatch(masked, /SAMPLE24/);
    assert.deepEqual(redactText(masked), { text: masked, hits: [] });
    assert.ok(shareFindings(sample).length > 0, sample);
    assert.deepEqual(shareFindings(masked), [], masked);
  }
  assert.equal(redactText('curl -H "Authorization: Bearer SAMPLE24" https://x').text, 'curl -H "Authorization: Bearer ***" https://x');
  assert.ok(shareFindings('Authorization: Bearer "*** tail"').includes('partial-mask'));
  assert.ok(shareFindings('Authorization = "*** tail"').includes('partial-mask'));

  for (const [field, bad] of [
    ['command', { ...baseEvents()[0], command: '' }],
    ['source_ref', { ...baseEvents()[0], source_ref: '' }],
  ]) {
    const ev = buildEvidence(policy, [bad], valid.receipt);
    assert.ok(verifyEvidence(ev, policy).errors.some(e => e.includes(`invalid ${field}`)));
  }
  const evEmptyReceipt = buildEvidence(policy, baseEvents(), { id: '', status: 'ok', issued_at: valid.receipt.issued_at });
  assert.ok(verifyEvidence(evEmptyReceipt, policy).errors.includes('invalid receipt.id'));

  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'guard-empty-')));
  try {
    const emptyLog = path.join(dir, 'empty.jsonl');
    fs.writeFileSync(emptyLog, '\n  \n');
    assert.throws(() => convertObserved({ observed: emptyLog, policy: path.join(root, 'policies/example-pwsh-policy.json') }), /no events/);
    fs.writeFileSync(path.join(dir, 'a.txt'), '10');
    assert.throws(() => scopedPolicy(dir, 'a.txt', 'set', '   '));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

await okAsync('inScope denial keeps reason, write-error keeps policy metadata, UI handles confirm/empty save/semver', async () => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'guard-meta-')));
  const warn = console.warn;
  try {
    console.warn = () => {};
    fs.writeFileSync(path.join(dir, 'note.txt'), 'draft');
    const plan = scopedPolicy(dir, 'note.txt', 'set', 'ready');
    const policyFile = path.join(dir, 'plan.json');
    fs.writeFileSync(policyFile, JSON.stringify(plan.policy));
    const evidenceDir = path.join(dir, 'events');
    let handler;
    applyPlugin({ workingDirectory: { ensure: async () => dir }, on(_, fn) { handler = fn; } }, { enforce: true, observe: true, policyFile, evidenceDir });
    const denied = await handler({ callId: 'scope-1', agent: {}, name: 'pwsh', arguments: { command: plan.write, workdir: '..' } }, () => 'continued');
    assert.equal(denied.kind, 'deny');
    const observed = path.join(evidenceDir, 'observed.jsonl');
    const rec = JSON.parse(fs.readFileSync(observed, 'utf8').trim());
    assert.equal(rec.reason, 'text plan scope or input changed');
    const statusFile = fs.readFileSync(evidenceDir + '.guard-status.json','utf8');
    assert.equal(JSON.parse(statusFile).category,'scope');
    assert.ok(!statusFile.includes('note.txt'));
    const converted = convertObserved({ observed, policy: policyFile });
    assert.equal(converted.events[0].reason, 'text plan scope or input changed');

    const blockedDir = path.join(dir, 'blocked');
    fs.writeFileSync(blockedDir, 'occupied');
    let errHandler;
    applyPlugin({ on(_, fn) { errHandler = fn; } }, { enforce: true, observe: true, policyFile, evidenceDir: blockedDir });
    await errHandler({ callId: 'err-1', name: 'pwsh', arguments: { command: 'Get-ChildItem' } }, () => 'continued');
    const status = JSON.parse(fs.readFileSync(blockedDir + '.guard-status.json', 'utf8'));
    assert.equal(status.state, 'write-error');
    assert.equal(status.policyVersion, plan.policy.version);
    assert.equal(status.policyDigest, hashCanonical(plan.policy));
  } finally { console.warn = warn; fs.rmSync(dir, { recursive: true, force: true }); }

  const script = fs.readFileSync(path.join(root, 'client-ui.js'), 'utf8');
  const slots = new Map(), writes = [];
  let statusMsg = '', hookIdx = 0;
  const state = { status: 'ready', revision: 7, writable: true, value: { enforce: true, observe: true } };
  const scope = { getSnapshot: () => state, mutate: (...args) => { writes.push(args); return true; } };
  const react = {
    createElement: (type, props, ...children) => typeof type === 'function' ? type(props) : { type, props, children },
    useState: x => [hookIdx++ === 3 ? '/tmp/ev' : (typeof x === 'function' ? x() : x), v => { if (typeof v === 'string' && v) statusMsg = v; }],
    useId: () => 'id', useEffect: () => {},
  };
  const windowObj = {
    __ModuleLoader__: {
      load: ({ factory }) => factory(() => react).apply({
        configForms: { get: () => scope },
        slots: { register: ({ name }, render) => slots.set(name, render) },
      }),
    },
  };
  vm.runInNewContext(script, { window: windowObj, console: { info() {} } });
  const dockButtons = slots.get('conversation.input.dock')().children[1].children[0].map(b => b.props);
  for (const confirm of [undefined, () => { throw Error('unavailable'); }, () => 'yes', () => false]) {
    windowObj.confirm = confirm;
    for (const button of [dockButtons[1], dockButtons[0]]) {
      statusMsg = '';
      await button.onClick();
      assert.equal(writes.length, 0);
      if (confirm === undefined) assert.match(statusMsg, /Confirmation unavailable/);
    }
  }
  windowObj.confirm = () => true;
  await dockButtons[1].onClick();
  await dockButtons[0].onClick();
  assert.equal(writes.length, 2);
  assert.equal(writes[0][0].find(op => op.path[0] === 'observe').value, true);
  assert.equal(writes[1][0].find(op => op.path[0] === 'observe').value, false);
  const page = slots.get('settings.section')();
  const findSave = node => {
    if (!node || typeof node !== 'object') return null;
    if (node.type === 'button' && node.children?.[0] === 'Save paths') return node.props.onClick;
    for (const child of [].concat(node.children || [])) { const found = findSave(child); if (found) return found; }
    return null;
  };
  await findSave(page)();
  assert.match(statusMsg, /Enter a policy file or evidence directory path/);

  let healthText = '';
  const healthReact = {
    createElement: (type, props, ...children) => typeof type === 'function' ? type(props) : { type, props, children },
    useState: x => [x === null ? { getFile: async () => ({ size: 200, text: async () => JSON.stringify({ at: Date.now(), version: '0.1.30-poc', policyVersion: '0.2.0-rc.1', policyDigest: 'a'.repeat(64), mode: 'enforce', state: 'recorded', decision: 'allow', writeFailures: 0 }) }) } : (typeof x === 'function' ? x() : x), v => { if (typeof v === 'string' && v.includes('Policy')) healthText = v; }],
    useId: () => 'id2', useEffect: fn => fn(),
  };
  const healthSlots = new Map();
  vm.runInNewContext(script, {
    setInterval: () => 0, clearInterval: () => {},
    window: { showOpenFilePicker: async () => [], __ModuleLoader__: { load: ({ factory }) => factory(() => healthReact).apply({ configForms: { get: () => scope }, slots: { register: ({ name }, render) => healthSlots.set(name, render) } }) } },
    console: { info() {} },
  });
  healthSlots.get('settings.section')();
  await new Promise(r => setImmediate(r));
  assert.match(healthText, /Guard 0\.1\.30-poc · Policy 0\.2\.0-rc\.1 #aaaaaaaaaaaa/);
});

ok('single path preview is read only and saving is exclusive',()=>{
  const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'plan test ')));
  try {
    const file=path.join(dir,'score.txt'), out=path.join(dir,'plan.json');
    fs.writeFileSync(file,'-14\r\n');
    const run=(...args)=>spawnSync(process.execPath,[path.join(root,'tools/scope.mjs'),...args],{encoding:'utf8'});
    const preview=JSON.parse(run('--preview',file,'increment','9').stdout);
    assert.deepEqual(fs.readdirSync(dir),['score.txt']);
    assert.equal(preview.policyFile,null);
    assert.match(preview.write,/'-5'/);
    const save=()=>run('--file',file,'increment','9',out);
    assert.deepEqual(JSON.parse(save().stdout),{...preview,policyFile:out});
    const bytes=fs.readFileSync(out);
    assert.notEqual(save().status,0);
    assert.deepEqual(fs.readFileSync(out),bytes);
    assert.equal(fs.readFileSync(file,'utf8'),'-14\r\n');
    assert.notEqual(run('--preview',file,'increment','-0').status,0);
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
});

const failed = results.filter((r) => !r.ok);
const report = { passed: results.length - failed.length, failed: failed.length, total: results.length, results };
process.stdout.write(JSON.stringify(report, null, 2) + '\n');
if (failed.length > 0) process.exit(1);
