// P0/P1-C/P1-D Host plugin skeleton.
// P0: no runtime behavior. P1-C: observe-only recording. P1-D: optional
// `pwsh` deny/ask enforcement. Both are off by default.
import { appendFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { loadPolicy, evaluate } from './lib/policy.mjs';

export const name = 'dsh-guard-assurance';

/**
 * Validate the row config and optionally register an observe-only recorder.
 *
 * @param {object} ctx Cordis context.
 * @param {{ policyFile?: string, evidenceDir?: string, observe?: boolean, enforce?: boolean, askMode?: 'deny'|'native' }} [config]
 */
export function apply(ctx, config = {}) {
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
  const observe = config.observe === true;
  const enforce = config.enforce === true;
  const askMode = config.askMode ?? 'deny';
  if (!observe && !enforce) return; // default: no hooks, no writes.

  if (observe && !config.evidenceDir) {
    throw new Error('dsh-guard-assurance: evidenceDir is required when observe is true');
  }
  if (enforce && !config.policyFile) {
    throw new Error('dsh-guard-assurance: policyFile is required when enforce is true');
  }
  if (typeof ctx?.on !== 'function') {
    throw new Error('dsh-guard-assurance: ctx.on is required when observe/enforce is enabled');
  }

  let policy;
  if (enforce) {
    try {
      policy = loadPolicy(config.policyFile);
    } catch (err) {
      throw new Error(`dsh-guard-assurance: cannot load policyFile: ${err.message}`);
    }
  }

  ctx.on('tools/pre-execute', async (exec, next) => {
    let decision;
    try {
      if (enforce && exec?.name === 'pwsh') {
        decision = evaluate(policy, { tool: 'pwsh', command: commandOf(exec) });
      }
    } catch {
      // A policy evaluation failure must not silently allow a tracked call.
      if (enforce && exec?.name === 'pwsh') return { kind: 'deny', reason: 'policy evaluation failed (fail-closed)' };
    }
    if (observe) {
      const effectiveDecision = enforce && decision?.decision === 'ask' && askMode !== 'native'
        ? 'deny'
        : decision?.decision;
      try {
        if (exec?.name === 'pwsh') {
          await record(exec, config.evidenceDir, {
            mode: enforce ? 'enforce' : 'observe',
            enforced: enforce,
            policy_decision: decision?.decision,
            actual_outcome: enforce && effectiveDecision === 'deny' ? 'blocked' : 'unknown',
            decision: enforce ? effectiveDecision : 'unknown',
          });
        }
      } catch {
        // Observation must never change tool behavior.
      }
    }
    if (enforce && exec?.name === 'pwsh') {
      if (decision?.decision === 'deny') return { kind: 'deny', reason: decision.reason ?? 'policy deny' };
      if (decision?.decision === 'ask') {
        if (askMode === 'native') return { kind: 'ask', reason: decision.reason ?? 'policy ask' };
        return { kind: 'deny', reason: 'policy ask; native approval disabled (fail-closed)' };
      }
      if (decision?.decision === 'unknown') return { kind: 'deny', reason: 'unknown policy decision (fail-closed)' };
    }
    return next();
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
  const event = {
    event_id: String(exec.callId ?? ''),
    ts: new Date().toISOString(),
    source: 'dsh-guard-assurance',
    source_ref: String(exec.callId ?? ''),
    tool: 'pwsh',
    command: commandOf(exec),
    decision: meta.decision ?? 'unknown',
    reason: meta.mode === 'enforce'
      ? `enforced pre-execute (${meta.decision ?? 'unknown'}; no execution if deny)`
      : 'observed pre-execute (no enforcement)',
  };
  for (const key of ['mode', 'enforced', 'policy_decision', 'actual_outcome']) {
    if (meta[key] !== undefined) event[key] = meta[key];
  }
  await mkdir(dir, { recursive: true });
  await appendFile(join(dir, 'observed.jsonl'), JSON.stringify(event) + '\n', 'utf8');
}
