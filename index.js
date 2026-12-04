// P0/P1-C/P1-D Host plugin skeleton.
// P0: no runtime behavior. P1-C: observe-only recording. P1-D: optional
// `pwsh` deny/ask enforcement. Both are off by default.
import { randomUUID } from 'node:crypto';
import { appendFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import z from '@deepseek-ai/schemastery';
import { loadPolicy, evaluate, policyIdentity } from './lib/policy.mjs';
import { REDACTION_VERSION, redactRecord } from './lib/redact.mjs';

export const name = 'dsh-guard-assurance';

export const Config = z.object({
  policyFile: z.string().volatile().description('Path to the policy JSON file.'),
  evidenceDir: z.string().volatile().description('Directory for observed.jsonl evidence.'),
  observe: z.boolean().default(false).volatile().description('Record pwsh calls without blocking.'),
  enforce: z.boolean().default(false).volatile().description('Apply the policy to pwsh calls.'),
  askMode: z.string().default('deny').volatile().description('askMode: deny or native.'),
});

/** Unwrap Loader Volatile refs into plain configuration values. */
function plainConfig(value) {
  let current = value;
  while (typeof current === 'function') current = current();
  if (current !== null && typeof current === 'object' && typeof current.get === 'function') {
    return plainConfig(current.get());
  }
  if (current === null || typeof current !== 'object') return current;
  if (Array.isArray(current)) return current.map(plainConfig);
  return Object.fromEntries(Object.entries(current).map(([key, entry]) => [key, plainConfig(entry)]));
}

function validateConfig(config) {
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('dsh-guard-assurance: config must be an object');
  }
  if (config.policyFile !== undefined && (typeof config.policyFile !== 'string' || config.policyFile.trim() === '')) {
    throw new Error('dsh-guard-assurance: policyFile must be a non-empty string when set');
  }
  if (config.evidenceDir !== undefined && (typeof config.evidenceDir !== 'string' || config.evidenceDir.trim() === '')) {
    throw new Error('dsh-guard-assurance: evidenceDir must be a non-empty string when set');
  }
  if (config.observe !== undefined && typeof config.observe !== 'boolean') {
    throw new Error('dsh-guard-assurance: observe must be a boolean when set');
  }
  if (config.enforce !== undefined && typeof config.enforce !== 'boolean') {
    throw new Error('dsh-guard-assurance: enforce must be a boolean when set');
  }
  if (config.askMode !== undefined && config.askMode !== 'deny' && config.askMode !== 'native') {
    throw new Error('dsh-guard-assurance: askMode must be "deny" or "native"');
  }
  if (config.observe && !config.evidenceDir) {
    throw new Error('dsh-guard-assurance: evidenceDir is required when observe is true');
  }
  if (config.enforce && !config.policyFile) {
    throw new Error('dsh-guard-assurance: policyFile is required when enforce is true');
  }
}

function readPolicy(file) {
  try {
    return loadPolicy(file);
  } catch (error) {
    throw new Error(`dsh-guard-assurance: cannot load policyFile: ${error.message}`);
  }
}

export function apply(ctx, rawConfig = {}) {
  const initial = plainConfig(rawConfig);
  validateConfig(initial);
  if (typeof ctx?.on !== 'function') {
    if (!initial.observe && !initial.enforce) return;
    throw new Error('dsh-guard-assurance: ctx.on is required when observe/enforce is enabled');
  }
  let lastEnforce = initial.enforce === true;
  let evidenceError;
  let pendingWrite = Promise.resolve();

  async function writeEvidence(exec, config, meta) {
    if (config?.observe !== true || typeof config.evidenceDir !== 'string' || !config.evidenceDir.trim()) return;
    try {
      await record(exec, config.evidenceDir, meta);
      if (evidenceError) console.info('[dsh-guard-assurance] evidence writes resumed');
      evidenceError = undefined;
    } catch (error) {
      // Preserve the tool decision and avoid logging paths, command text or credentials.
      const code = error?.code ?? 'unknown';
      if (evidenceError !== code) console.warn('[dsh-guard-assurance] evidence write failed (' + code + ')');
      evidenceError = code;
    }
  }

  // Register once so the first call after an Off → Observe or Enforce change sees it.
  ctx.on('tools/pre-execute', async (exec, next) => {
    if (exec?.name !== 'pwsh') return next();

    let config;
    let policy;
    let result;
    let response;
    try {
      config = plainConfig(rawConfig);
      validateConfig(config);
    } catch {
      if (config?.enforce !== true && !lastEnforce) return next();
      response = { kind: 'deny', reason: 'invalid guard configuration (fail-closed)' };
    }

    if (!response) {
      lastEnforce = config.enforce === true;
      if (lastEnforce) {
        try {
          // A replacement at the same path must apply on the next call.
          policy = readPolicy(config.policyFile);
          result = evaluate(policy, { tool: 'pwsh', command: commandOf(exec) });
          switch (result.decision) {
            case 'allow':
              break;
            case 'deny':
              response = { kind: 'deny', reason: result.reason ?? 'policy deny' };
              break;
            case 'ask':
              response = config.askMode === 'native'
                ? { kind: 'ask', reason: result.reason ?? 'policy ask' }
                : { kind: 'deny', reason: 'policy ask; native approval disabled (fail-closed)' };
              break;
            default:
              response = { kind: 'deny', reason: 'unknown policy decision (fail-closed)' };
          }
        } catch {
          response = { kind: 'deny', reason: 'policy evaluation failed (fail-closed)' };
        }
      }
    }

    const enforced = config?.enforce === true || !!response;
    if (config?.observe !== true) return response ?? next();
    const write = pendingWrite.then(() => writeEvidence(exec, config, {
      mode: enforced ? 'enforce' : 'observe',
      enforced,
      policy_decision: result?.decision,
      runtime_policy: policy && policyIdentity(policy),
      actual_outcome: response?.kind === 'deny' ? 'blocked' : 'unknown',
      decision: enforced ? response?.kind ?? 'allow' : 'unknown',
    }));
    pendingWrite = write;
    await write;
    return response ?? next();
  });
}

function commandOf(exec) {
  const args = exec?.arguments;
  if (args && typeof args === 'object') {
    if (typeof args.command === 'string') return args.command;
    if (typeof args.script === 'string') return args.script;
    try { return JSON.stringify(args); } catch { return String(args); }
  }
  return args === undefined ? '' : String(args);
}

async function record(exec, dir, meta = {}) {
  const sourceRef = String(exec.callId ?? '');
  const eventId = /^[A-Za-z0-9._:-]+$/.test(sourceRef) ? sourceRef : randomUUID();
  const draft = {
    event_id: eventId,
    ts: new Date().toISOString(),
    source: 'dsh-guard-assurance',
    source_ref: sourceRef || eventId,
    tool: 'pwsh',
    command: commandOf(exec) || '[unavailable]',
    decision: meta.decision ?? 'unknown',
    reason: meta.mode === 'enforce'
      ? `enforced pre-execute (${meta.decision ?? 'unknown'}; no execution if deny)`
      : 'observed pre-execute (no enforcement)',
  };
  for (const key of ['mode', 'enforced', 'policy_decision', 'actual_outcome', 'runtime_policy']) {
    if (meta[key] !== undefined) draft[key] = meta[key];
  }
  // Redact credential material before the record reaches disk: proxy URLs with
  // userinfo, secret-bearing flags (e.g. -DecodoPassword) and env assignments.
  // A redaction failure must never drop the observation, so fall back to a
  // command-less record rather than a raw one.
  let event = draft;
  try {
    const result = redactRecord(draft);
    event = result.record;
    if (result.redacted) {
      event.redacted = true;
      event.redaction = {
        version: REDACTION_VERSION,
        kinds: [...new Set(result.hits.map((hit) => hit.kind))].sort(),
        fields: [...new Set(result.hits.map((hit) => hit.field))].sort(),
      };
    }
  } catch {
    event = { ...draft, command: '***', redacted: true, redaction: { version: REDACTION_VERSION, error: true } };
  }
  await mkdir(dir, { recursive: true });
  await appendFile(join(dir, 'observed.jsonl'), JSON.stringify(event) + '\n', 'utf8');
}
