import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import { createHash } from 'crypto';
import { fileURLToPath } from 'url';
import { DOCUMENTS, COMPONENTS_DOCUMENT } from '../generate-openapi-docs.mjs';
import { runAsScriptUnderSpacedPath } from './run-as-script.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const SCRIPT = 'generate-openapi-docs.mjs';
const NAME = 'hdf-components';

const built = (() => {
  const file = path.join(REPO_ROOT, COMPONENTS_DOCUMENT);
  assert.ok(fs.existsSync(file), `${file} is missing — run 'cd hdf-openapi && pnpm build'`);
  return fs.readFileSync(file, 'utf-8');
})();

const VERSION = `v${JSON.parse(built).info.version}`;
const ENTRY = path.join('site', 'public', 'openapi', NAME, VERSION, 'index.json');

// What the release published for this version. Byte-different from the current
// document, which is the drift the generator must not carry into the archive.
const PUBLISHED = `${JSON.stringify(
  { ...JSON.parse(built), info: { ...JSON.parse(built).info, description: 'As published.' } },
  null,
  2,
)}\n`;

const inputs = [
  path.join('site', 'archive-entry.mjs'),
  'hdf-openapi/test/baseline/keywords.json',
  ...DOCUMENTS.flatMap((d) => [d.json, d.yaml]),
];

const changelog = (released) =>
  `# Changelog\n\n## [Unreleased]\n\n### Changed\n\n- Something in flight.\n${
    released ? `\n## [${released.replace(/^v/, '')}] - 2026-12-06\n\n- Released.\n` : ''
  }`;

function run(plant, check) {
  runAsScriptUnderSpacedPath(SCRIPT, inputs, check, { plant });
}

// Digests, not the documents: a large document printed twice buries the failure.
const digest = (text) => createHash('sha256').update(text).digest('hex');
const entryDigest = (root) => digest(fs.readFileSync(path.join(root, ENTRY), 'utf-8'));
const ENTRY_URL = new RegExp(`public/openapi/${NAME}/${VERSION.replace(/\./g, '\\.')}/index\\.json`);

test('a released version keeps the OpenAPI archive entry the release published', () => {
  run({ 'CHANGELOG.md': changelog(VERSION), [ENTRY]: PUBLISHED }, (site, { root }) => {
    assert.equal(entryDigest(root), digest(PUBLISHED), `${ENTRY} was rewritten`);
    assert.ok(fs.existsSync(path.join(site, 'openapi', 'index.md')), 'no page rendered');
  });
});

test('a released OpenAPI entry that differs from the current document is reported', () => {
  run({ 'CHANGELOG.md': changelog(VERSION), [ENTRY]: PUBLISHED }, (_site, { stderr }) => {
    assert.match(stderr, ENTRY_URL);
    assert.match(
      stderr,
      new RegExp(`is the published ${VERSION.replace(/\./g, '\\.')} archive and differs from `
        + 'the current components document; left as released'),
    );
  });
});

test('a released OpenAPI entry matching the current document is not reported', () => {
  run({ 'CHANGELOG.md': changelog(VERSION), [ENTRY]: built }, (_site, { root, stderr }) => {
    assert.doesNotMatch(stderr, ENTRY_URL);
    assert.equal(entryDigest(root), digest(built));
  });
});

test('an unreadable CHANGELOG treats every existing OpenAPI entry as published', () => {
  run({ [ENTRY]: PUBLISHED }, (_site, { root, stderr }) => {
    assert.equal(entryDigest(root), digest(PUBLISHED), `${ENTRY} was rewritten with no release list`);
    assert.match(stderr, ENTRY_URL);
  });
});

test('an unreleased version takes the current document, so work in flight shows', () => {
  run({ 'CHANGELOG.md': changelog(null), [ENTRY]: PUBLISHED }, (_site, { root, stderr }) => {
    assert.equal(entryDigest(root), digest(built), `${ENTRY} did not take the document`);
    assert.doesNotMatch(stderr, ENTRY_URL);
  });
});

test('a released version with no OpenAPI archive entry yet still gets one written', () => {
  run({ 'CHANGELOG.md': changelog(VERSION) }, (_site, { root }) => {
    assert.equal(entryDigest(root), digest(built), `${ENTRY} was not written`);
  });
});
