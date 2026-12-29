import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { siteBase } from '../check-doc-links.mjs';

const SCRIPT = fileURLToPath(new URL('../check-doc-links.mjs', import.meta.url));
const run = (dist) => spawnSync(process.execPath, [SCRIPT, ...(dist ? [dist] : [])], { encoding: 'utf8' });

test('the base comes from the site config, not a second copy of the value', () => {
  const config = ['export default defineConfig({', "  title: 'x',", "  base: '/hdf-libs/',", '})'].join('\n');
  assert.equal(siteBase(config), 'hdf-libs');
  assert.throws(() => siteBase("export default defineConfig({\n  title: 'x',\n})"), /no base found/);
});

test('the built site resolves, and the pass is not vacuous', () => {
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  const checked = Number(/ok — (\d+) link/.exec(result.stdout)?.[1]);
  assert.ok(checked > 5000, `only ${checked} links examined`);
});

test('a doubled base is reported — the bug this gate exists for', () => {
  const dist = mkdtempSync(join(tmpdir(), 'doc-links-test-'));
  try {
    mkdirSync(join(dist, 'openapi'));
    writeFileSync(join(dist, 'openapi', 'spec.json'), '{}');
    writeFileSync(join(dist, 'openapi', 'index.html'),
      '<html><body><a href="/hdf-libs/hdf-libs/openapi/spec.json">s</a></body></html>');
    const result = run(dist);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /hdf-libs\/openapi\/spec\.json/);
    assert.match(result.stderr, /unresolvable link/);
  } finally {
    rmSync(dist, { recursive: true, force: true });
  }
});

test('an empty build cannot pass as a clean one', () => {
  const dist = mkdtempSync(join(tmpdir(), 'doc-links-empty-'));
  try {
    const result = run(dist);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /floor is/);
  } finally {
    rmSync(dist, { recursive: true, force: true });
  }
});

test('a missing build is reported rather than passing silently', () => {
  const result = run(join(tmpdir(), 'doc-links-absent-does-not-exist'));
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /build the site first/);
});
