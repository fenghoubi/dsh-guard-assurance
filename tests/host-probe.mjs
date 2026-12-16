import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';

export const inject = ['tools'];

// This one-shot probe owns the disposable test profile.
export function apply(ctx) {
  const mode = process.env.REVIEW_MODE;
  const output = process.env.REVIEW_RESULTS;
  assert.ok(['off', 'observe', 'enforce'].includes(mode) && output);
  const dispatches = new Map();
  ctx.on('tools/execute', (exec, next) => {
    dispatches.set(exec.callId, (dispatches.get(exec.callId) ?? 0) + 1);
    return next();
  });
  setImmediate(async () => {
    try {
      const rows = [];
      for (const label of ['ALLOW', 'DENY', 'ASK']) {
        const id = mode + '-' + label;
        const command = "Write-Output ('CALC_' + (17 * 19) + '_REVIEW_" + label + "')";
        const expected = 'CALC_323_REVIEW_' + label;
        assert.ok(!command.includes(expected));
        const call = {
          type: 'tool-call', id, name: 'pwsh',
          arguments: JSON.stringify({ command, description: 'local calculation' }),
        };
        const { results } = await ctx.tools.execute({ calls: [call], signal: AbortSignal.timeout(20000) });
        assert.equal(results[0].callId, id);
        const result = results[0].result;
        const denied = mode === 'enforce' && label !== 'ALLOW';
        const dispatchCount = dispatches.get(id) ?? 0;
        assert.equal(dispatchCount, denied ? 0 : 1, id);
        if (denied) {
          assert.equal(result.isError, true);
          assert.equal(result.error.message, label === 'DENY' ? 'Review fixture deny' : 'policy ask; native approval disabled (fail-closed)');
        } else {
          assert.ok(!result.isError, result.error?.message);
          assert.ok(result.content.some(item => item.type === 'text' && item.text.includes(expected)));
        }
        rows.push({
          id, dispatchCount, dispatchObserved: dispatchCount === 1,
          confirmedOutput: denied ? null : expected,
          denialReason: denied ? result.error.message : null,
        });
      }
      writeFileSync(output, JSON.stringify(rows, null, 2), { flag: 'wx' });
      process.exit(0);
    } catch (error) {
      console.error(error.message);
      process.exit(1);
    }
  });
}
