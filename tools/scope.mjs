import {writeFileSync} from 'node:fs';
import {scopedPolicy} from '../lib/scoped.mjs';
const [root,name,op,value,output] = process.argv.slice(2);
if (process.argv.length !== 7) throw Error('Usage: node tools/scope.mjs ROOT NAME.txt set|append|increment TEXT_OR_DELTA POLICY.json');
const {policy,read,write} = scopedPolicy(root,name,op,value);
writeFileSync(output,JSON.stringify(policy,null,2),{flag:'wx',mode:0o600});
console.log(JSON.stringify({read,write}));
