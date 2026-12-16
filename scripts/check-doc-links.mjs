#!/usr/bin/env node
/**
 * Fail the build on a docs-site link that will not resolve once rendered.
 *
 * VitePress checks markdown-to-markdown links and nothing else: not public
 * assets, not raw HTML, and not the base it prepends to an absolute markdown
 * link while leaving raw HTML alone. lychee reads the BUILT site, where every
 * link carries its final form. Its --root-dir prepends rather than strips, so
 * the build is staged under its deployed base first, read from the site config
 * so the base still has one source.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, symlinkSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const SITE_CONFIG = join(REPO_ROOT, 'site', '.vitepress', 'config.mjs');
const LYCHEE_CONFIG = join(REPO_ROOT, 'lychee.toml');
const DEFAULT_DIST = join(REPO_ROOT, 'site', '.vitepress', 'dist');

/** A floor on links examined, so a glob that matches nothing cannot pass. */
const MIN_LINKS = 5000;

/** The base VitePress is configured with, stripped to a bare path segment. */
export function siteBase(configText) {
  const match = /^\s*base:\s*['"]([^'"]+)['"]/m.exec(configText);
  if (!match) throw new Error('check-doc-links: no base found in the VitePress config');
  return match[1].replace(/^\/+|\/+$/g, '');
}

// Laying the build out under its deployed base is what makes a root-relative
// link resolve: --root-dir prepends the whole link path to the directory given.
function stage(distDir, base) {
  const root = mkdtempSync(join(tmpdir(), 'hdf-doc-links-'));
  const target = join(root, base);
  mkdirSync(dirname(target), { recursive: true });
  symlinkSync(distDir, target);
  return root;
}

export function checkBuiltSite(distDir, base) {
  const stagingRoot = stage(distDir, base);
  try {
    const run = spawnSync('lychee', [
      '--config', LYCHEE_CONFIG,
      '--root-dir', stagingRoot,
      '--format', 'json',
      join(distDir, '**', '*.html'),
    ], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
    if (run.error?.code === 'ENOENT') {
      throw new Error('check-doc-links: lychee not on PATH — run it through mise');
    }
    if (!run.stdout) throw new Error(`check-doc-links: lychee wrote no report: ${run.stderr}`);
    const report = JSON.parse(run.stdout);
    const problems = Object.entries(report.error_map ?? {}).flatMap(([file, errors]) =>
      errors.map((error) => ({
        file: file.startsWith(distDir) ? file.slice(distDir.length) : file,
        line: error.span?.line ?? '?',
        target: error.url.replace(`file://${stagingRoot}`, ''),
        why: error.status?.text ?? 'did not resolve',
      })));
    return { problems, checked: report.total ?? 0 };
  } finally {
    rmSync(stagingRoot, { recursive: true, force: true });
  }
}

function main(argv) {
  const distDir = resolve(REPO_ROOT, argv[0] ?? DEFAULT_DIST);
  if (!existsSync(distDir)) {
    console.error(`check-doc-links: no build at ${distDir} — build the site first`);
    return 1;
  }
  const base = siteBase(readFileSync(SITE_CONFIG, 'utf8'));
  const { problems, checked } = checkBuiltSite(distDir, base);
  for (const p of problems) {
    console.error(`check-doc-links: ${p.file}:${p.line}: ${p.target} — ${p.why}`);
  }
  if (problems.length > 0) {
    console.error(`check-doc-links: ${problems.length} unresolvable link(s) in the built site`);
    return 1;
  }
  if (checked < MIN_LINKS) {
    console.error(`check-doc-links: only ${checked} link(s) examined, floor is ${MIN_LINKS}`);
    return 1;
  }
  console.log(`check-doc-links: ok — ${checked} link(s) in the built site resolve (base /${base})`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
