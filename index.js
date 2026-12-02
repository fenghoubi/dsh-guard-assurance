// P0/P1-C Host plugin skeleton.
// P0: no runtime behavior. P1-C: optional observe-only recording of `pwsh`
// pre-execute calls. It never denies, asks, cancels, or rewrites a tool call.
import { appendFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';

export const name = 'dsh-guard-assurance';

/**
 * Validate the row config and optionally register an observe-only recorder.
 *
 * @param {object} ctx Cordis context.
 * @param {{ policyFile?: string, evidenceDir?: string, observe?: boolean }} [config]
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
  if (config.observe !== true) return; // P0 default: no hooks, no writes.

  if (!config.evidenceDir) {
    throw new Error('dsh-guard-assurance: evidenceDir is required when observe is true');
  }
  if (typeof ctx?.on !== 'function') {
    throw new Error('dsh-guard-assurance: ctx.on is required when observe is true');
  }

  ctx.on('tools/pre-execute', async (exec, next) => {
    try {
      if (exec?.name === 'pwsh') {
        await record(exec, config.evidenceDir);
      }
    } catch {
      // Observation must never change tool behavior.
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

async function record(exec, dir) {
  const event = {
    event_id: String(exec.callId ?? ''),
    ts: new Date().toISOString(),
    source: 'dsh-guard-assurance',
    source_ref: String(exec.callId ?? ''),
    tool: 'pwsh',
    command: commandOf(exec),
    decision: 'unknown',
    reason: 'observed pre-execute (no enforcement)',
  };
  await mkdir(dir, { recursive: true });
  await appendFile(join(dir, 'observed.jsonl'), JSON.stringify(event) + '\n', 'utf8');
}
