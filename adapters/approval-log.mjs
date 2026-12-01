import { commandOf, makeDraft, parseJsonLines, pick } from './common.mjs';

export const source = 'approval-log';
export const readonly = true;

/**
 * Map an official-style approval log (JSONL) to evidence event drafts.
 * The fixture shape is synthetic; adapt field names after confirming the
 * installed DSH version's log schema. This adapter never writes the log.
 */
export function adapt(text, { idPrefix = 'approval' } = {}) {
  return parseJsonLines(text).map((rec, i) => makeDraft({
    event_id: pick(rec, 'requestId', 'request_id', 'id') ?? `${idPrefix}-${i + 1}`,
    ts: pick(rec, 'ts', 'timestamp', 'time', 'createdAt'),
    source,
    source_ref: pick(rec, 'session', 'sessionId', 'session_id') ?? `${idPrefix}-${i + 1}`,
    tool: pick(rec, 'tool', 'toolName', 'tool_name'),
    command: commandOf(rec),
    decision: pick(rec, 'decision', 'answer', 'effect', 'allowed'),
    reason: pick(rec, 'reason', 'why', 'message') ?? 'approval log',
  }));
}
