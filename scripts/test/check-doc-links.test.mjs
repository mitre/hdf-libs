import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

import { siteBase, extractLinks, linkProblem, scanMarkdown } from '../check-doc-links.mjs';

const SITE_DIR = join(fileURLToPath(new URL('../../', import.meta.url)), 'site');
const BASE = '/hdf-libs';
// Every link in these cases points at a page the resolver reports as present, so a
// failure is the base rule talking and never a missing file.
const present = () => true;
const absent = () => false;
const why = (link, resolveAbsolute = present) =>
  linkProblem(link, { base: BASE, pageDir: '/docs/guides', resolveAbsolute });

test('the base comes from the site config, not from the checker', () => {
  assert.equal(siteBase("  base: '/hdf-libs/',"), '/hdf-libs');
  assert.equal(siteBase('base: "/other/"'), '/other');
  assert.throws(() => siteBase('title: no base here'), /no base found/);
});

test('a link is classified by who resolves its base', () => {
  const links = extractLinks([
    '[md](/schemas/x.json)',
    '<a href="/hdf-libs/openapi/v.html">raw</a>',
    '<SchemaViewer src="/schemas/x.json" />',
    '<iframe src="/hdf-libs/openapi/v.html"></iframe>',
  ].join('\n'));
  assert.deepEqual(links, [
    { target: '/schemas/x.json', kind: 'markdown' },
    { target: '/hdf-libs/openapi/v.html', kind: 'html' },
    { target: '/schemas/x.json', kind: 'component' },
    { target: '/hdf-libs/openapi/v.html', kind: 'html' },
  ]);
});

test('code is prose about links, not links — fenced and inline alike', () => {
  assert.deepEqual(extractLinks('```\n[x](/nope/missing)\n```\n'), []);
  assert.deepEqual(extractLinks('~~~\n[x](/nope/missing)\n~~~\n'), []);
  // A guide that shows the wrong form on purpose must not fail the check.
  assert.deepEqual(extractLinks('Writing `[x](/hdf-libs/openapi/x.json)` doubles the base.'), []);
  assert.deepEqual(extractLinks('Use `<a href="/openapi/v.html">` only inside public/.'), []);
});

// The defect this check exists for: the OpenAPI page shipped three markdown links
// carrying the base, which VitePress doubled into a 404.
test('a markdown link carrying the base is rejected — it would double', () => {
  assert.match(why({ target: '/hdf-libs/openapi/hdf-components.oas.json', kind: 'markdown' }), /would double/);
  assert.equal(why({ target: '/openapi/hdf-components.oas.json', kind: 'markdown' }), null);
});

test('a component prop follows the markdown rule — withBase adds the base', () => {
  assert.match(why({ target: '/hdf-libs/schemas/x.json', kind: 'component' }), /would double/);
  assert.equal(why({ target: '/schemas/x.json', kind: 'component' }), null);
});

test('a literal HTML element must carry the base itself — nothing adds it', () => {
  assert.match(why({ target: '/openapi/viewer.html', kind: 'html' }), /must carry/);
  assert.equal(why({ target: '/hdf-libs/openapi/viewer.html', kind: 'html' }), null);
});

test('an external link, an anchor and a bare fragment are not ours to resolve', () => {
  for (const target of ['https://example.com/x', 'mailto:a@b.c', '#section', '//cdn.example.com/x']) {
    assert.equal(why({ target, kind: 'markdown' }, absent), null, target);
  }
});

test('a target that does not exist is reported, absolute or relative', () => {
  assert.match(why({ target: '/openapi/gone.json', kind: 'markdown' }, absent), /does not exist/);
  assert.match(why({ target: './gone', kind: 'markdown' }, absent), /relative target does not exist/);
});

test('an anchor or query does not change whether the page resolves', () => {
  assert.equal(why({ target: '/openapi/x.json#frag', kind: 'markdown' }), null);
  assert.equal(why({ target: '/openapi/x.json?v=1', kind: 'markdown' }), null);
});

test('the real site scan is not vacuous — it examines the generated pages too', () => {
  const { problems, checked } = scanMarkdown(SITE_DIR, BASE);
  assert.ok(checked > 500, `only ${checked} links examined; run the site generate first`);
  assert.deepEqual(problems, [], problems.map((p) => `${p.file}: ${p.target} — ${p.why}`).join('\n'));
});
