import { GENESIS, eventHash, hashCanonical, receiptHash } from './canonical.mjs';
import { redactText } from './redact.mjs';

/**
 * Build a canonical evidence object.
 * @param {object} policy parsed policy
 * @param {Array<object>} events event drafts without seq/prev_hash/hash
 * @param {{id:string,status:string,issued_at:string}} receipt receipt metadata
 * @param {{engineVersion?:string, generatedAt?:string}} [options]
 */
export function buildEvidence(policy, events, receipt, options = {}) {
  const policy_sha256 = hashCanonical(policy);
  let prev = GENESIS;
  const built = [];
  for (const [i, draft] of events.entries()) {
    const event = {
      seq: i + 1,
      event_id: draft.event_id,
      ts: draft.ts,
      source: draft.source,
      source_ref: draft.source_ref,
      tool: draft.tool,
      // The evidence export is a sharing artifact: redact again here so a draft
      // produced by an older writer (or hand-built fixture) cannot carry a
      // credential into a package that leaves the machine.
      command: redactText(draft.command ?? '').text,
      decision: draft.decision,
      reason: redactText(draft.reason ?? '').text,
      policy: { id: policy.id, version: policy.version, sha256: policy_sha256 },
      prev_hash: prev,
    };
    for (const key of ['mode', 'enforced', 'policy_decision', 'actual_outcome']) {
      if (draft[key] !== undefined) event[key] = draft[key];
    }
    if (options.schemaVersion === 'g3-evidence/v1') event.runtime_policy_sha256 = draft.runtime_policy_sha256 ?? null;
    event.hash = eventHash(event);
    prev = event.hash;
    built.push(event);
  }
  const receiptWithHash = { ...receipt, sha256: receipt.sha256 ?? receiptHash(receipt) };
  return {
    schema_version: options.schemaVersion ?? 'g3-evidence/v0',
    engine: { name: 'dsh-guard-assurance', version: options.engineVersion ?? '0.1.0-poc' },
    generated_at: options.generatedAt ?? new Date().toISOString(),
    policy: {
      id: policy.id,
      version: policy.version,
      sha256: policy_sha256,
      tools: ['pwsh'],
      not_covered: ['file', 'ptc', 'outer'],
    },
    receipt: receiptWithHash,
    events: built,
    chain: { algorithm: 'sha256', genesis: GENESIS, head_hash: prev, count: built.length },
  };
}
