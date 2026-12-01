import { commandOf, makeDraft, parseJsonLines, pick } from './common.mjs';

export const source = 'perm-gate';
export const readonly = true;

/** Map perm-gate events.jsonl records to evidence event drafts (read-only). */
export function adapt(text, { idPrefix = 'perm-gate' } = {}) {
  return parseJsonLines(text).map((rec, i) => makeDraft({
    event_id: pick(rec, 'event_id', 'request_id', 'id') ?? `${idPrefix}-${i + 1}`,
    ts: pick(rec, 'ts', 'timestamp', 'time', 'created_at'),
    source,
    source_ref: pick(rec, 'rule_id', 'rule', 'session_id') ?? `${idPrefix}-${i + 1}`,
    tool: pick(rec, 'tool', 'toolName'),
    command: commandOf(rec),
    decision: pick(rec, 'decision', 'effect', 'allowed'),
    reason: pick(rec, 'reason', 'rule', 'message') ?? 'perm-gate event',
  }));
}
