import {lstatSync, realpathSync, readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {join, resolve} from 'node:path';

function readTarget(root, name) {
  const file = join(root, name);
  const stat = lstatSync(file);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size > 65536 || realpathSync.native(file) !== file)
    throw Error('Expected one small ordinary file under the canonical root');
  const bytes = readFileSync(file);
  return {bytes,hash:createHash('sha256').update(bytes).digest('hex')};
}

// Only for a trusted, single-writer workspace. DSH retains final permission checks.
export function scopedPolicy(directory, name, operation, value) {
  const root = resolve(directory);
  if (typeof name !== 'string' || typeof value !== 'string' || !value.trim() || !/^[A-Za-z0-9_-]{1,48}\.txt$/.test(name) || !/^[A-Za-z0-9 _.-]{1,80}$/.test(value)
      || !['set','append','increment'].includes(operation)
      || realpathSync.native(root) !== root) throw Error('Invalid scope or text');
  const {hash,bytes} = readTarget(root,name);
  if (operation === 'increment') {
    const current = bytes.toString('utf8').replace(/\r?\n$/, '');
    const integer = s => /^(?:0|-?[1-9]\d*)$/.test(s) && Number.isSafeInteger(Number(s));
    if (!integer(current) || !integer(value) || !Number.isSafeInteger(Number(current)+Number(value)))
      throw Error('Expected safe decimal integers for input, delta and result');
    value = String(Number(current)+Number(value));
    operation = 'set';
  }
  const read = "Get-Content -LiteralPath './" + name + "'";
  const write = (operation === 'set' ? 'Set' : 'Add') + "-Content -LiteralPath './" + name + "' -Value '" + value + "'; " + read;
  const exact = command => ({type:'regex',pattern:'^'+command.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'$',flags:''});
  const policy = {
    schema_version:'g3-policy/v0',id:'guard-scoped-text-v1',version:'1.0.0',
    provenance:{author:'Guard scoped text',generated_at:new Date().toISOString(),source:root,baseline:'Guard >=0.1.23, workspace-write, ask, exclusive test directory'},
    coverage:{tools:['pwsh'],not_covered:['file','ptc','outer'],statement:'One pre-reviewed text change and readback only.'},
    rules:[
      {id:'read',match:exact(read),decision:'allow',reason:'Read target'},
      {id:'write.'+hash,match:exact(write),decision:'allow',reason:'Pinned text change'},
    ],default_decision:'deny',
  };
  return {policy,read,write};
}

export async function inScope(ctx, exec, policy, rule) {
  try {
    const args = exec.arguments;
    if (!exec.agent || !args || typeof args.command !== 'string' ||
        Object.keys(args).some(k=>!['command','description','workdir','timeout_ms'].includes(k))) return false;
    const cwd = await ctx.workingDirectory.ensure(exec.agent, exec.signal);
    const root = policy.provenance.source;
    if (resolve(cwd) !== root || resolve(cwd,args.workdir ?? '.') !== root) return false;
    const name = args.command.match(/-LiteralPath '\.\/([A-Za-z0-9_-]+\.txt)'/)?.[1];
    if (!name) return false;
    const {hash} = readTarget(root,name);
    return rule === 'read' || rule === 'write.'+hash;
  } catch { return false; }
}
