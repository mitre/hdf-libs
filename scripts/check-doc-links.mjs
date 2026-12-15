#!/usr/bin/env node
/**
 * Fail the build on a docs-site link that will not resolve once rendered.
 *
 * VitePress rejects a dead markdown-to-markdown link but checks neither public
 * assets nor raw HTML, and it prepends `base` to an absolute MARKDOWN link while
 * leaving raw HTML alone. So the base written into a markdown link doubles —
 * `/hdf-libs/hdf-libs/...`, a 404 that shipped on the OpenAPI page — and the base
 * omitted from raw HTML is never added. Neither fails a build. The base comes
 * from the site config, so the value has one source.
 */
import { readdirSync, readFileSync, existsSync, statSync } from 'node:fs';
import { join, dirname, relative, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const SITE_DIR = join(REPO_ROOT, 'site');
const SKIP_DIRS = new Set(['node_modules', 'dist', 'cache']);

/** The base VitePress is configured with, trailing slash stripped: '/hdf-libs'. */
export function siteBase(configText) {
  const match = /^\s*base:\s*['"]([^'"]+)['"]/m.exec(configText);
  if (!match) throw new Error('check-doc-links: no base found in the VitePress config');
  return match[1].replace(/\/+$/, '');
}

/**
 * Links in one markdown file, each tagged with who resolves the base for it.
 * `html` is a literal element, which nothing rewrites; `component` is a Vue prop,
 * which the component passes through withBase, as markdown links are rewritten.
 */
export function extractLinks(markdown) {
  const links = [];
  // Code is prose ABOUT links, not links — a guide showing the wrong form on purpose
  // must not fail the check. Fenced blocks first, then inline spans.
  const body = markdown
    .replace(/```[\s\S]*?```/g, '')
    .replace(/~~~[\s\S]*?~~~/g, '')
    .replace(/`[^`\n]*`/g, '');
  for (const m of body.matchAll(/\[[^\]]*\]\(\s*([^)\s]+)/g)) {
    links.push({ target: m[1], kind: 'markdown' });
  }
  for (const tag of body.matchAll(/<([A-Za-z][\w-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g)) {
    const kind = /^[A-Z]/.test(tag[1]) ? 'component' : 'html';
    for (const attr of tag[2].matchAll(/\b(?:href|src)=["']([^"']+)["']/g)) {
      links.push({ target: attr[1], kind });
    }
  }
  return links;
}

const EXTERNAL = /^(https?:|mailto:|tel:|data:|javascript:|\/\/)/i;

/**
 * Why `target` cannot resolve, or null when it can. The kind selects the base
 * rule: only a literal HTML element must carry the base itself.
 */
export function linkProblem({ target, kind }, { base, pageDir, resolveAbsolute }) {
  const raw = kind === 'html';
  if (EXTERNAL.test(target) || target.startsWith('#')) return null;
  const path = target.split('#')[0].split('?')[0];
  if (!path) return null;
  if (!path.startsWith('/')) {
    return resolveAbsolute(posix.normalize(posix.join(pageDir, path))) ? null
      : `relative target does not exist: ${path}`;
  }
  const prefixed = path === base || path.startsWith(`${base}/`);
  if (raw && !prefixed) return `a literal HTML element must carry the ${base} base; nothing adds it`;
  if (!raw && prefixed) return `${kind} must omit the ${base} base, which is added later (it would double)`;
  const site = raw ? path.slice(base.length) : path;
  return resolveAbsolute(site) ? null : `target does not exist: ${site}`;
}

function walk(dir, test, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(join(dir, entry.name), test, out);
    } else if (test(entry.name)) out.push(join(dir, entry.name));
  }
  return out;
}

/** True when a site-root-absolute path names a renderable page or a public asset. */
function makeAbsoluteResolver(siteDir) {
  return (sitePath) => {
    const clean = sitePath.replace(/^\/+/, '');
    const candidates = [
      join(siteDir, clean),
      join(siteDir, `${clean}.md`),
      join(siteDir, clean, 'index.md'),
      join(siteDir, 'public', clean),
      join(siteDir, 'public', clean, 'index.json'),
    ];
    return candidates.some((c) => existsSync(c) && !statSync(c).isDirectory());
  };
}

/** Every unresolvable link in the site's markdown, generated pages included. */
export function scanMarkdown(siteDir, base) {
  const resolveAbsolute = makeAbsoluteResolver(siteDir);
  const problems = [];
  let checked = 0;
  for (const file of walk(siteDir, (n) => n.endsWith('.md'))) {
    const pageDir = `/${posix.dirname(relative(siteDir, file).split(/[\\/]/).join('/'))}`;
    for (const link of extractLinks(readFileSync(file, 'utf8'))) {
      checked++;
      const why = linkProblem(link, { base, pageDir, resolveAbsolute });
      if (why) problems.push({ file: relative(REPO_ROOT, file), target: link.target, why });
    }
  }
  return { problems, checked };
}

/** Every unresolvable internal link in built HTML — exhaustive, needs a build. */
export function scanDist(distDir, base) {
  const problems = [];
  let checked = 0;
  for (const file of walk(distDir, (n) => n.endsWith('.html'))) {
    const rel = `/${relative(distDir, file).split(/[\\/]/).join('/')}`;
    for (const { target } of extractLinks(readFileSync(file, 'utf8'))) {
      if (EXTERNAL.test(target) || target.startsWith('#')) continue;
      const path = target.split('#')[0].split('?')[0];
      if (!path) continue;
      checked++;
      const inDist = path.startsWith(`${base}/`) ? path.slice(base.length)
        : path.startsWith('/') ? path
          : posix.normalize(posix.join(posix.dirname(rel), path));
      const clean = inDist.replace(/^\/+/, '');
      const ok = [clean, `${clean}.html`, posix.join(clean, 'index.html')]
        .some((c) => existsSync(join(distDir, c)) && !statSync(join(distDir, c)).isDirectory());
      if (!ok) problems.push({ file: rel, target, why: `built output has no ${inDist}` });
    }
  }
  return { problems, checked };
}

function main(argv) {
  const base = siteBase(readFileSync(join(SITE_DIR, '.vitepress', 'config.mjs'), 'utf8'));
  const distFlag = argv.indexOf('--dist');
  const { problems, checked } = distFlag === -1
    ? scanMarkdown(SITE_DIR, base)
    : scanDist(join(REPO_ROOT, argv[distFlag + 1]), base);
  const mode = distFlag === -1 ? 'markdown sources' : 'built output';
  if (problems.length === 0) {
    console.log(`check-doc-links: ok — ${checked} internal link(s) in the ${mode} resolve (base ${base})`);
    return 0;
  }
  for (const p of problems) console.error(`check-doc-links: ${p.file}: ${p.target} — ${p.why}`);
  console.error(`check-doc-links: ${problems.length} unresolvable link(s) in the ${mode}`);
  return 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
