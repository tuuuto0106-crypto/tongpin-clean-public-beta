import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

// Run on the owner's trusted machine, never as a build or startup step.
const target = process.argv[2];
const root = fileURLToPath(new URL('../../../', import.meta.url));
const rel = target ? relative(root, resolve(target)) : '';
if (!target || !isAbsolute(target) || (!isAbsolute(rel) && !rel.startsWith('..' + sep))) {
  throw new Error('Choose a new absolute path outside the source tree');
}
mkdirSync(target, { mode: 0o700 });
const key = () => randomBytes(32).toString('base64url');
const owner = key();
for (const [name, value] of Object.entries({
  'owner-key.local': owner,
  'owner-sha256': createHash('sha256').update(owner).digest('hex'),
  'client-secret': key()
})) {
  writeFileSync(resolve(target, name), value, { flag: 'wx', mode: 0o600 });
}
console.log('Three local files created. Keep owner-key.local offline and private.');
