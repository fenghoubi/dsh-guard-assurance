import { commandOf, makeDraft, parseJsonLines, pick } from './common.mjs';

export const source = 'hook-audit';
export const readonly = true;

/**
 * Map hook-audit JSONL to evidence event drafts (read-only).
 * Records are expected to be PreToolUse-style decisions; non-decision records
 * are ignored only when `event` is present and does not start with `pre_tool`.
 */
export function adapt(text, { idPrefix = 'hook-audit' } = {}) {
  return parseJsonLines(text)
    .filter((rec) => {
      const event = pick(rec, 'event', 'type');
      if (event === undefined) return true;
      const e = String(event).toLowerCase();
      // Installed DSH emits `PreToolUse`; older fixtures may use `pre_tool`.
      return e.startsWith('pre_tool') || e.startsWith('pretool');
    })
    .map((rec, i) => makeDraft({
      event_id: pick(rec, 'call_id', 'callId', 'event_id', 'id', 'cmd_sha256') ?? `${idPrefix}-${i + 1}`,
      ts: pick(rec, 'ts', 'timestamp', 'time'),
      source,
      source_ref: pick(rec, 'session', 'sessionId', 'session_id', 'call_id', 'cmd_sha256') ?? `${idPrefix}-${i + 1}`,
      tool: pick(rec, 'tool', 'toolName') ?? 'unknown',
      // Installed hook-audit records carry only the truncated `cmd_preview`.
      command: commandOf(rec) ?? pick(rec, 'cmd_preview', 'command_preview'),
      decision: pick(rec, 'decision', 'effect', 'allowed'),
      reason: pick(rec, 'reason', 'rule', 'message') ?? `hook-audit:${pick(rec, 'rules') ?? ''}`,
    }));
}
