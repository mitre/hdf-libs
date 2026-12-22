#!/usr/bin/env node
// Reports which of a package's own test files its `type-check` script never
// loads. A test file outside the compiler's program is unchecked: vitest strips
// types, so nothing else looks at it either.
//
// The compiler enumerates its own program through --listFilesOnly, so this
// asserts what tsc loads rather than how a config's globs read.
import { readFile, readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { join, relative, resolve } from 'node:path';

const SKIP_DIRS = new Set(['node_modules', 'dist', 'coverage', '.git']);

/** Every project the script names, or the default when it names none. */
export function configsFromScript(script) {
  const found = [...script.matchAll(/-p\s+(\S+)/g)].map((m) => m[1]);
  return found.length > 0 ? found : ['tsconfig.json'];
}

/** The package's own test files, repo-relative to its directory. */
export async function testFilesOnDisk(dir) {
  const out = [];
  async function walk(d) {
    for (const entry of await readdir(d, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(join(d, entry.name));
      } else if (/\.(test|spec)\.ts$/.test(entry.name)) {
        out.push(relative(dir, join(d, entry.name)));
      }
    }
  }
  await walk(dir);
  // Explicit code-unit order: deterministic across machines, where
  // localeCompare is not, and the baseline's messages quote this order.
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** Ask the compiler which files a project loads. */
export function listProgramFiles(dir, config) {
  // Resolve the compiler from the package itself and run it under this
  // interpreter: the guard needs tsc, not a package manager, and resolving it
  // this way never consults PATH.
  const tsc = createRequire(join(dir, 'package.json')).resolve('typescript/bin/tsc');
  const res = spawnSync(process.execPath, [tsc, '-p', config, '--listFilesOnly'], {
    cwd: dir,
    encoding: 'utf-8',
    maxBuffer: 64 * 1024 * 1024,
  });
  // A compiler that never ran lists no files, which reads as every test being
  // uncovered — indistinguishable from the truth for a package already fully
  // uncovered, so the guard would pass on a broken config. Refuse on anything
  // short of a clean exit: a bad config still prints pnpm's own banner to
  // stdout, so a non-empty stdout is not evidence that tsc ran.
  if (res.error) throw new Error(`${dir}: tsc could not run for ${config}: ${res.error.message}`);
  if (res.status !== 0) {
    throw new Error(`${dir}: tsc exited ${res.status} listing files for ${config}`);
  }
  const files = (res.stdout || '').split('\n').filter((l) => l.trim().length > 0);
  if (files.length === 0) throw new Error(`${dir}: tsc listed no files for ${config}`);
  return files;
}

export async function coverageForPackage(dir, { runTsc = listProgramFiles } = {}) {
  const manifest = JSON.parse(await readFile(join(dir, 'package.json'), 'utf-8'));
  const script = manifest.scripts?.['type-check'] ?? '';
  if (!script) throw new Error(`${dir}: no type-check script, so nothing claims to check its tests`);
  const configs = configsFromScript(script);
  const loaded = new Set();
  for (const config of configs) {
    for (const f of runTsc(dir, config)) loaded.add(resolve(dir, f.trim()));
  }
  const tests = await testFilesOnDisk(dir);
  const covered = tests.filter((t) => loaded.has(resolve(dir, t)));
  const uncovered = tests.filter((t) => !loaded.has(resolve(dir, t)));
  return { script, configs, tests, covered, uncovered };
}

/** Compare every package against the baseline; a mismatch either way fails. */
export async function auditWorkspace(baseline, { packages, runTsc } = {}) {
  const failures = [];
  const rows = [];
  for (const { name, dir } of packages) {
    const cov = await coverageForPackage(dir, { runTsc });
    const allowed = baseline.packages?.[name]?.uncoveredTestFiles;
    rows.push({ name, uncovered: cov.uncovered.length, allowed, tests: cov.tests.length });
    if (allowed === undefined) {
      failures.push(`${name}: not in the baseline; record its ${cov.uncovered.length} uncovered test file(s)`);
      continue;
    }
    if (cov.uncovered.length > allowed) {
      failures.push(
        `${name}: ${cov.uncovered.length} test file(s) uncovered, baseline allows ${allowed}` +
          ` — first: ${cov.uncovered.slice(0, 3).join(', ')}`,
      );
    } else if (cov.uncovered.length < allowed) {
      failures.push(
        `${name}: ${cov.uncovered.length} uncovered, better than the baseline's ${allowed};` +
          ' lower the baseline so the gain cannot be lost again',
      );
    }
  }
  return { ok: failures.length === 0, failures, rows };
}

/**
 * The `packages:` list from pnpm-workspace.yaml, and only that key — the file
 * carries other sequences (pinned cooldown exclusions, ignored advisories)
 * whose entries would otherwise read as package globs.
 */
export function workspaceGlobs(yaml) {
  const lines = yaml.split('\n');
  const start = lines.findIndex((l) => /^packages:\s*$/.test(l));
  if (start < 0) throw new Error('pnpm-workspace.yaml declares no packages key');
  const globs = [];
  for (const line of lines.slice(start + 1)) {
    if (!/^\s/.test(line) && line.trim().length > 0) break;
    const item = line.trim();
    if (!item.startsWith('- ')) continue;
    const glob = item.slice(2).trim().replace(/^['"]|['"]$/g, '');
    if (glob.startsWith('!')) continue;
    // A nested glob needs a directory walk this guard does not do. Refuse
    // rather than skip it, so a reorganized workspace cannot read as empty.
    if (glob.includes('/')) throw new Error(`nested workspace glob unsupported: ${glob}`);
    globs.push(glob);
  }
  if (globs.length === 0) throw new Error('pnpm-workspace.yaml lists no package globs');
  return globs;
}

/** The workspace packages that declare a type-check, in directory order. */
export async function workspacePackages(root) {
  const out = [];
  const globs = workspaceGlobs(await readFile(join(root, 'pnpm-workspace.yaml'), 'utf-8'));
  const matches = (name) =>
    globs.some((g) => (g.endsWith('*') ? name.startsWith(g.slice(0, -1)) : g === name));
  for (const entry of await readdir(root, { withFileTypes: true })) {
    if (!entry.isDirectory() || !matches(entry.name)) continue;
    const dir = join(root, entry.name);
    try {
      const m = JSON.parse(await readFile(join(dir, 'package.json'), 'utf-8'));
      if (m.scripts?.['type-check']) out.push({ name: entry.name, dir });
    } catch {
      // no manifest: not a workspace package
    }
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const root = resolve(import.meta.dirname, '..');
  const only = process.argv.includes('--only')
    ? process.argv[process.argv.indexOf('--only') + 1]
    : null;
  const baselinePath = process.argv.includes('--baseline')
    ? process.argv[process.argv.indexOf('--baseline') + 1]
    : join(root, 'scripts', 'type-check-coverage.baseline.json');
  const baseline = JSON.parse(await readFile(baselinePath, 'utf-8'));
  let packages = await workspacePackages(root);
  if (only) packages = packages.filter((p) => p.name === only);
  const { ok, failures, rows } = await auditWorkspace(baseline, { packages });
  for (const r of rows) {
    const mark = r.uncovered === r.allowed ? 'ok ' : '!! ';
    console.log(
      `${mark}${r.name.padEnd(22)} ${String(r.uncovered).padStart(4)} uncovered of ${String(r.tests).padStart(4)} test file(s)` +
        (r.allowed === undefined ? '  (no baseline)' : `  baseline ${r.allowed}`),
    );
  }
  if (!ok) {
    console.error('\ntype-check coverage:');
    for (const f of failures) console.error(`  ${f}`);
    process.exit(1);
  }
  console.log('\ntype-check coverage: every package matches its baseline');
}
