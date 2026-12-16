export function parseJsonLines(text) {
  const records = [];
  for (const [i, line] of text.split(/\r?\n/).entries()) {
    if (!line.trim()) continue;
    try { records.push(JSON.parse(line)); } catch (err) { throw new Error(`line ${i + 1}: ${err.message}`); }
  }
  return records;
}

export function pick(obj, ...keys) {
  for (const key of keys) {
    const value = key.split('.').reduce((cur, part) => (cur == null ? undefined : cur[part]), obj);
    if (value !== undefined && value !== null && value !== '') return value;
  }
  return undefined;
}

export function normalizeDecision(value) {
  if (value === true) return 'allow';
  if (value === false) return 'deny';
  const v = String(value ?? '').toLowerCase();
  if (v === 'allow' || v === 'allowed' || v === 'approved' || v === 'accept' || v === 'accepted') return 'allow';
  if (v === 'deny' || v === 'denied' || v === 'reject' || v === 'rejected' || v === 'blocked') return 'deny';
  if (v === 'ask' || v === 'asked' || v === 'approval-required' || v === 'require-approval') return 'ask';
  return 'unknown';
}

export function commandOf(record) {
  const cmd = pick(record, 'command', 'input.command', 'payload.command', 'args.command', 'argv');
  if (Array.isArray(cmd)) return cmd.join(' ');
  return cmd === undefined ? undefined : String(cmd);
}

export function makeDraft({ event_id, ts, source, source_ref, tool, command, decision, reason }) {
  if (!event_id || !ts || !tool || !command) throw new Error('event draft missing event_id/ts/tool/command');
  return { event_id: String(event_id), ts, source, source_ref: String(source_ref ?? event_id), tool: String(tool), command, decision: normalizeDecision(decision), reason: String(reason ?? '') };
}
