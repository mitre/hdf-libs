import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import { createHash } from 'crypto';
import { fileURLToPath } from 'url';
import { runAsScriptUnderSpacedPath } from './run-as-script.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const DIST = path.join(REPO_ROOT, 'hdf-schema', 'dist', 'schemas');
const SCRIPT = 'generate-schema-docs.mjs';
const PROBE = 'hdf-results';

const bundled = (() => {
  const file = path.join(DIST, `${PROBE}.schema.json`);
  assert.ok(fs.existsSync(file), `${file} is missing — run 'cd hdf-schema && pnpm build:schemas'`);
  return fs.readFileSync(file, 'utf-8');
})();

const VERSION = JSON.parse(bundled).$id.match(/\/(v\d+\.\d+\.\d+)$/)[1];
const ENTRY = path.join('site', 'public', 'schemas', PROBE, VERSION, 'index.json');

// What the release published under this version's $id. Byte-different from the current
// bundle, which is the drift the generator must not carry into the archive.
const PUBLISHED = `${JSON.stringify(
  { ...JSON.parse(bundled), description: 'As published at release.' },
  null,
  2,
)}\n`;

// The bundle as the generator writes it: the archive carries a trailing newline.
const IDENTICAL = bundled.endsWith('\n') ? bundled : `${bundled}\n`;

const inputs = [
  path.join('site', 'schema-render.mjs'),
  path.join('site', 'archive-entry.mjs'),
  ...fs.readdirSync(DIST)
    .filter((f) => f.endsWith('.schema.json'))
    .map((f) => path.join('hdf-schema', 'dist', 'schemas', f)),
];

const changelog = (released) =>
  `# Changelog\n\n## [Unreleased]\n\n### Changed\n\n- Something in flight.\n${
    released ? `\n## [${released.replace(/^v/, '')}] - 2026-12-06\n\n- Released.\n` : ''
  }`;

function run(plant, check) {
  runAsScriptUnderSpacedPath(SCRIPT, inputs, check, { plant });
}

// Digests, not the documents: a 250 KB schema printed twice buries the failure.
const digest = (text) => createHash('sha256').update(text).digest('hex');
const entryDigest = (root) => digest(fs.readFileSync(path.join(root, ENTRY), 'utf-8'));

test('a released version keeps the archive entry the release published', () => {
  run({ 'CHANGELOG.md': changelog(VERSION), [ENTRY]: PUBLISHED }, (site, { root }) => {
    assert.equal(entryDigest(root), digest(PUBLISHED), `${ENTRY} was rewritten`);
    assert.ok(fs.existsSync(path.join(site, 'schemas', `${PROBE}.md`)), 'no page rendered');
  });
});

test('an unreadable CHANGELOG treats every existing entry as published', () => {
  // Fails safe: clobbering a released archive is the unrecoverable direction, so a
  // missing or unreadable release list must freeze rather than fall through to a write.
  run({ [ENTRY]: PUBLISHED }, (_site, { root, stderr }) => {
    assert.equal(entryDigest(root), digest(PUBLISHED), `${ENTRY} was rewritten with no release list`);
    assert.match(stderr, new RegExp(`${PROBE}/${VERSION}/index\\.json`));
  });
});

test('a released entry that differs from the current bundle is reported', () => {
  run({ 'CHANGELOG.md': changelog(VERSION), [ENTRY]: PUBLISHED }, (_site, { stderr }) => {
    assert.match(stderr, new RegExp(`${PROBE}/${VERSION}/index\\.json`));
    assert.match(stderr, /released/);
  });
});

test('a released entry matching the current bundle is not reported', () => {
  run({ 'CHANGELOG.md': changelog(VERSION), [ENTRY]: IDENTICAL }, (_site, { stderr }) => {
    assert.doesNotMatch(stderr, new RegExp(`${PROBE}/${VERSION}/index\\.json`));
  });
});

test('an unreleased version takes the current bundle, so schema work in flight shows', () => {
  run({ 'CHANGELOG.md': changelog(null), [ENTRY]: PUBLISHED }, (_site, { root }) => {
    assert.equal(entryDigest(root), digest(IDENTICAL), `${ENTRY} did not take the bundle`);
  });
});

test('a released version with no archive entry yet still gets one written', () => {
  run({ 'CHANGELOG.md': changelog(VERSION) }, (_site, { root }) => {
    assert.equal(entryDigest(root), digest(IDENTICAL), `${ENTRY} was not written`);
  });
});
