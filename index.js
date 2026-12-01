// P0 Host plugin skeleton. It intentionally performs no runtime enforcement.
// The policy/evidence/verifier path is offline and read-only; see POC-README.md.
export const name = 'dsh-guard-assurance';

/**
 * Validate the row config and leave runtime behavior unchanged.
 *
 * P0 non-goals: no approval answerer, no file/PTC/outer interception, no Auto,
 * no Full access, no network. Evidence is produced/checked by the offline CLI.
 *
 * @param {object} _ctx Cordis context (unused in P0).
 * @param {{ policyFile?: string, evidenceDir?: string }} [config]
 */
export function apply(_ctx, config = {}) {
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('dsh-guard-assurance: config must be an object');
  }
  if (config.policyFile !== undefined && (typeof config.policyFile !== 'string' || config.policyFile.trim() === '')) {
    throw new Error('dsh-guard-assurance: policyFile must be a non-empty string when set');
  }
  if (config.evidenceDir !== undefined && (typeof config.evidenceDir !== 'string' || config.evidenceDir.trim() === '')) {
    throw new Error('dsh-guard-assurance: evidenceDir must be a non-empty string when set');
  }
  // P0 skeleton: no hooks, tools, services, timers, network, or filesystem writes.
}
