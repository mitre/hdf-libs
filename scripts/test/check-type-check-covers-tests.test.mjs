import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  configsFromScript,
  testFilesOnDisk,
  coverageForPackage,
  auditWorkspace,
  workspaceGlobs,
  listProgramFiles,
} from '../check-type-check-covers-tests.mjs';

/** A throwaway package holding a manifest and the given test files. */
async function makePackage({ script, tests }) {
  const root = await mkdtemp(join(tmpdir(), 'tc-cov-'));
  await writeFile(
    join(root, 'package.json'),
    JSON.stringify({ name: 'pkg', scripts: { 'type-check': script } }),
  );
  await mkdir(join(root, 'test'), { recursive: true });
  for (const t of tests) await writeFile(join(root, t), 'export const x = 1;\n');
  return root;
}

test('configsFromScript reads every project the script names', () => {
  assert.deepEqual(configsFromScript('tsc -p tsconfig.lib.json --noEmit'), ['tsconfig.lib.json']);
  assert.deepEqual(
    configsFromScript('tsc -p tsconfig.lib.json --noEmit && tsc -p tsconfig.test.json'),
    ['tsconfig.lib.json', 'tsconfig.test.json'],
  );
  assert.deepEqual(configsFromScript('tsc --noEmit'), ['tsconfig.json']);
});

test('testFilesOnDisk finds tests and ignores build output', async () => {
  const root = await makePackage({ script: 'tsc --noEmit', tests: ['test/a.test.ts'] });
  await mkdir(join(root, 'dist'), { recursive: true });
  await writeFile(join(root, 'dist', 'b.test.ts'), 'export const y = 1;\n');
  const found = await testFilesOnDisk(root);
  assert.deepEqual(found, ['test/a.test.ts']);
  await rm(root, { recursive: true, force: true });
});

test('a test file the compiler never loads is reported uncovered', async () => {
  const root = await makePackage({
    script: 'tsc -p tsconfig.lib.json --noEmit',
    tests: ['test/a.test.ts', 'test/b.test.ts'],
  });
  // The fake compiler reports a program that loaded only the first test.
  const runTsc = () => [join(root, 'test/a.test.ts')];
  const got = await coverageForPackage(root, { runTsc });
  assert.deepEqual(got.uncovered, ['test/b.test.ts'], 'the unloaded test must be named');
  assert.deepEqual(got.covered, ['test/a.test.ts']);
  await rm(root, { recursive: true, force: true });
});

test('a package whose program loads every test is fully covered', async () => {
  const root = await makePackage({ script: 'tsc --noEmit', tests: ['test/a.test.ts'] });
  const runTsc = () => [join(root, 'test/a.test.ts')];
  const got = await coverageForPackage(root, { runTsc });
  assert.deepEqual(got.uncovered, []);
  await rm(root, { recursive: true, force: true });
});

test('the audit fails when a package covers fewer tests than the baseline allows', async () => {
  const root = await makePackage({
    script: 'tsc --noEmit',
    tests: ['test/a.test.ts', 'test/b.test.ts'],
  });
  const runTsc = () => []; // regression: the program loads no test at all
  const res = await auditWorkspace(
    { packages: { pkg: { uncoveredTestFiles: 0 } } },
    { packages: [{ name: 'pkg', dir: root }], runTsc },
  );
  assert.equal(res.ok, false, 'a rise above the baseline must fail');
  assert.match(res.failures.join(' '), /pkg/);
  assert.match(res.failures.join(' '), /2/, 'the message names the actual count');
  assert.match(
    res.failures.join(' '),
    /baseline allows 0/,
    'a regression must say what the baseline allowed, not that it improved',
  );
  assert.doesNotMatch(res.failures.join(' '), /better than/, 'wrong direction reported');
  await rm(root, { recursive: true, force: true });
});

test('the audit fails when a package improves, so the baseline cannot go stale', async () => {
  const root = await makePackage({ script: 'tsc --noEmit', tests: ['test/a.test.ts'] });
  const runTsc = () => [join(root, 'test/a.test.ts')];
  const res = await auditWorkspace(
    { packages: { pkg: { uncoveredTestFiles: 1 } } },
    { packages: [{ name: 'pkg', dir: root }], runTsc },
  );
  assert.equal(res.ok, false, 'an improvement must fail until the baseline records it');
  assert.match(res.failures.join(' '), /better than/, 'an improvement must say so');
  assert.doesNotMatch(
    res.failures.join(' '),
    /baseline allows/,
    'an improvement must not be reported as a regression',
  );
  await rm(root, { recursive: true, force: true });
});

test('the audit passes when every package matches its baseline', async () => {
  const root = await makePackage({
    script: 'tsc --noEmit',
    tests: ['test/a.test.ts', 'test/b.test.ts'],
  });
  const runTsc = () => [join(root, 'test/a.test.ts')];
  const res = await auditWorkspace(
    { packages: { pkg: { uncoveredTestFiles: 1 } } },
    { packages: [{ name: 'pkg', dir: root }], runTsc },
  );
  assert.equal(res.ok, true, res.failures.join('; '));
  await rm(root, { recursive: true, force: true });
});

test('a package absent from the baseline fails, so a new package cannot slip in', async () => {
  const root = await makePackage({ script: 'tsc --noEmit', tests: ['test/a.test.ts'] });
  const runTsc = () => []; // its one test is uncovered and nothing records that
  const res = await auditWorkspace(
    { packages: {} },
    { packages: [{ name: 'newpkg', dir: root }], runTsc },
  );
  assert.equal(res.ok, false);
  assert.match(res.failures.join(' '), /newpkg/);
  assert.match(res.failures.join(' '), /not in the baseline/);
  await rm(root, { recursive: true, force: true });
});

test('workspaceGlobs reads the packages key and nothing else in the file', () => {
  const yaml = [
    "packages:",
    "  - 'hdf-*'",
    "  - 'site'",
    "minimumReleaseAgeExclude:",
    "  - cross-spawn@7.1.2",
    "auditConfig:",
    "  ignoreGhsas:",
    '    - "GHSA-aaaa-bbbb-cccc"',
  ].join('\n');
  assert.deepEqual(workspaceGlobs(yaml), ['hdf-*', 'site']);
});

test('workspaceGlobs refuses a nested glob rather than discovering nothing', () => {
  assert.throws(() => workspaceGlobs("packages:\n  - 'packages/*'\n"), /nested workspace glob/);
  assert.throws(() => workspaceGlobs('allowBuilds:\n  esbuild: true\n'), /no packages key/);
});

test('listProgramFiles refuses a config the compiler rejects, rather than reporting none', async () => {
  // Under the repo, like the solution-config case below: the compiler is
  // resolved from the package being measured, and the OS temp dir has no
  // node_modules to resolve it from.
  const scratch = join(process.cwd(), '.scratch');
  await mkdir(scratch, { recursive: true });
  const root = await mkdtemp(join(scratch, 'tc-bad-'));
  await writeFile(
    join(root, 'package.json'),
    JSON.stringify({ name: 'pkg', scripts: { 'type-check': 'tsc -p absent.json' } }),
  );
  await mkdir(join(root, 'test'), { recursive: true });
  await writeFile(join(root, 'test/a.test.ts'), 'export const x = 1;\n');
  // A missing project makes tsc exit non-zero while pnpm still prints its own
  // banner, so stdout is not empty and only the exit code reveals the failure.
  assert.throws(() => listProgramFiles(root, 'absent.json'), /exited/);
  await rm(root, { recursive: true, force: true });
});

test('coverageForPackage refuses a package whose manifest claims no type-check', async () => {
  const root = await mkdtemp(join(tmpdir(), 'tc-cov-'));
  await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'pkg', scripts: {} }));
  await assert.rejects(() => coverageForPackage(root), /no type-check script/);
  await rm(root, { recursive: true, force: true });
});

test('workspaceGlobs skips a negated glob rather than reading it as a package', () => {
  const yaml = ["packages:", "  - 'hdf-*'", "  - '!hdf-ignored'", "  - 'site'"].join('\n');
  assert.deepEqual(workspaceGlobs(yaml), ['hdf-*', 'site']);
});

test('workspaceGlobs refuses a packages key that lists nothing', () => {
  assert.throws(
    () => workspaceGlobs('packages:\nallowBuilds:\n  esbuild: true\n'),
    /lists no package globs/,
  );
});

test('listProgramFiles refuses a solution config that compiles an empty program', async () => {
  // A solution file (`files: []` plus references) makes tsc exit 0 having loaded
  // nothing — the no-op this guard exists to catch. Reporting that as "every test
  // uncovered" would let the guard pass on a package whose checking does nothing.
  // Built under the repo, not the OS temp dir: `pnpm exec` resolves tsc from the
  // workspace, and outside it the spawn fails before reaching this branch.
  // .scratch is gitignored, so a fresh checkout does not have it — create it
  // rather than assume it, or this passes locally and fails in CI on ENOENT.
  const scratch = join(process.cwd(), '.scratch');
  await mkdir(scratch, { recursive: true });
  const root = await mkdtemp(join(scratch, 'tc-sol-'));
  await mkdir(join(root, 'src'), { recursive: true });
  await writeFile(join(root, 'src/a.ts'), 'export const a = 1;\n');
  await writeFile(
    join(root, 'tsconfig.lib.json'),
    JSON.stringify({ compilerOptions: { composite: true }, include: ['src/**/*'] }),
  );
  await writeFile(
    join(root, 'tsconfig.json'),
    JSON.stringify({ files: [], references: [{ path: './tsconfig.lib.json' }] }),
  );
  // Asserted on this message alone: a looser match would also accept the
  // non-zero-exit refusal, and then pass with this branch deleted.
  assert.throws(() => listProgramFiles(root, 'tsconfig.json'), /listed no files/);
  await rm(root, { recursive: true, force: true });
});
