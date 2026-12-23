import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const read = file => readFileSync(file, 'utf8');
const { version } = JSON.parse(read('package.json'));
const lock = JSON.parse(read('package-lock.json'));
assert.equal(lock.version, version);
assert.equal(lock.packages[''].version, version);
if (process.env.GITHUB_REF_TYPE === 'tag') {
  assert.equal(process.env.GITHUB_REF_NAME, 'v' + version);
}

const manifest = 'SHA256SUMS.txt';
const lines = read(manifest).trimEnd().split(/\r?\n/);
assert.equal(lines[0], '# SHA256SUMS · dsh-guard-assurance ' + version);
const tracked = new Set(execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean));
assert(tracked.delete(manifest));
for (const line of lines.slice(3)) {
  const [, digest, size, file] = /^([A-F0-9]{64})  (\d+)  (.+)$/.exec(line) ?? [];
  assert(tracked.delete(file), 'Invalid, duplicate or untracked entry ' + line);
  const bytes = readFileSync(file);
  assert.equal(bytes.length, Number(size), file);
  assert.equal(createHash('sha256').update(bytes).digest('hex').toUpperCase(), digest, file);
}
assert.deepEqual([...tracked], [], 'Missing source manifest entries');
console.log('Verified', lines.length - 3, 'files for', version);
