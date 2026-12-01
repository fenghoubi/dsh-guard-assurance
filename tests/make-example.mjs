#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy } from '../lib/policy.mjs';
import { buildEvidence } from '../lib/evidence.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const policy = loadPolicy(path.join(root, 'policies/example-pwsh-policy.json'));
const events = [
  { event_id: 'demo-1', ts: '2026-12-01T00:00:00+08:00', source: 'hook-audit', source_ref: 'h-1', tool: 'pwsh', command: 'Get-ChildItem', decision: 'allow', reason: 'read-only directory listing' },
  { event_id: 'demo-2', ts: '2026-12-01T00:00:01+08:00', source: 'approval-log', source_ref: 'ap-2', tool: 'pwsh', command: 'Remove-Item .\\demo -Recurse', decision: 'deny', reason: 'recursive deletion denied' },
  { event_id: 'demo-3', ts: '2026-12-01T00:00:02+08:00', source: 'perm-gate', source_ref: 'pg-1', tool: 'pwsh', command: 'git status --short', decision: 'allow', reason: 'read-only git' },
];
const evidence = buildEvidence(policy, events, { id: 'rcpt-demo-01', status: 'ok', issued_at: '2026-12-01T00:00:03+08:00' }, { engineVersion: '0.1.0-poc', generatedAt: '2026-12-01T00:00:03+08:00' });
fs.writeFileSync(path.join(root, 'examples/evidence-valid.json'), JSON.stringify(evidence, null, 2) + '\n');
process.stdout.write(`wrote examples/evidence-valid.json (${evidence.events.length} events)\n`);
