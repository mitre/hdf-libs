import {readFileSync, readdirSync, existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {describe, it, expect} from 'vitest';
import * as publicApi from '../src/index.js';

// Structural invariant: a converter's own public surface must reach the package
// root. Nothing enforced this, so the barrel grew holes silently -- two entry
// points (downgradeToLegacyHdf, convertOscalToHdf) were implemented, tested and
// documented while being unreachable from every published path, because
// package.json exports only ".", "./detect", "./registry" and "./package.json".
//
// Reachability is decided by IMPORTING the barrel and reading its runtime keys,
// not by matching its source text: a source match would count a name that merely
// appears in a comment, and could not tell a correct re-export from one pointing
// at the wrong module.
const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(here, '..');
const convertersDir = path.join(pkgRoot, 'converters');
const reachable = new Set(Object.keys(publicApi));

/** Value names (not types) a module's export statements expose. */
function exportedValueNames(src: string): string[] {
  const names = new Set<string>();
  // Capture groups are string|undefined under noUncheckedIndexedAccess; bound
  // before use rather than asserted away, so a regex change cannot start silently
  // skipping names.
  for (const block of src.matchAll(/export\s*\{([^}]*)\}/g)) {
    const inner = block[1];
    if (inner === undefined) continue;
    for (const raw of inner.split(',')) {
      const part = raw.trim();
      if (!part || /^type\s+/.test(part)) continue;
      const name = part.split(/\s+as\s+/).pop()?.trim();
      if (name) names.add(name);
    }
  }
  for (const m of src.matchAll(/export\s+(?:async\s+)?(?:function|const|class)\s+([A-Za-z0-9_$]+)/g)) {
    const name = m[1];
    if (name !== undefined) names.add(name);
  }
  return [...names];
}

// hdf-passthrough is detection-only: native HDF needs no conversion, so it ships a
// fingerprint and deliberately no converter or index. Naming it here rather than
// absorbing it into a loose count means adding an index to it FAILS this test and
// forces a conscious decision, instead of passing unnoticed.
const DETECTION_ONLY = ['hdf-passthrough'];

/** Every directory under converters/, whether or not it has a TypeScript index. */
function converterDirs(): string[] {
  return readdirSync(convertersDir, {withFileTypes: true})
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
}

/** Every converter directory that publishes a typescript/index.ts. */
function converterIndexes(): {converter: string; file: string}[] {
  return converterDirs()
    .map((converter) => ({converter, file: path.join(convertersDir, converter, 'typescript', 'index.ts')}))
    .filter(({file}) => existsSync(file));
}

/** Every (converter, exported value name) pair across the whole converter tree. */
function allConverterExports(): {converter: string; name: string}[] {
  return converterIndexes().flatMap(({converter, file}) =>
    exportedValueNames(readFileSync(file, 'utf8')).map((name) => ({converter, name})),
  );
}

describe('barrel completeness', () => {
  // Enumerated from the filesystem, so a converter added later is covered
  // without editing this test.
  // Derived from the filesystem rather than hard-coded, so it never goes stale on a
  // legitimate addition -- but it is EXACT, so a converter silently losing its index
  // fails here. A floor (">60") would have tolerated four such losses.
  it('every converter directory has a typescript/index.ts, except the detection-only one', () => {
    const dirs = converterDirs();
    const lacking = dirs.filter(
      (c) => !existsSync(path.join(convertersDir, c, 'typescript', 'index.ts')),
    );
    expect(lacking).toEqual(DETECTION_ONLY);
    expect(converterIndexes()).toHaveLength(dirs.length - DETECTION_ONLY.length);
  });

  // Without this, the reachability assertion below is vacuously true whenever the
  // parser stops extracting names -- a regex change, a rename of the export form,
  // or a refactor would turn the guard green while guarding nothing. The
  // discovery test above would NOT catch that: it counts directories, not names.
  it('actually parses export names, so the reachability check cannot pass vacuously', () => {
    const pairs = allConverterExports();
    // Derived, not a magic floor: every converter with an index exports at least one
    // value, so the parsed total can never legitimately fall below the index count.
    expect(pairs.length).toBeGreaterThanOrEqual(converterIndexes().length);
    // Per-converter, not just in aggregate: one converter contributing hundreds of
    // names would otherwise mask every other converter yielding none.
    const perConverter = new Map<string, number>();
    for (const {converter} of pairs) perConverter.set(converter, (perConverter.get(converter) ?? 0) + 1);
    const empty = converterIndexes()
      .map(({converter}) => converter)
      .filter((c) => (perConverter.get(c) ?? 0) === 0);
    expect(empty).toEqual([]);
  });

  it("every converter's own exported values are reachable from the package root", () => {
    // Asserted as an empty ARRAY, not a count, so a failure names the offenders
    // instead of reporting a number someone has to go and look up.
    const unreachable = allConverterExports()
      .filter(({name}) => !reachable.has(name))
      .map(({converter, name}) => `${converter}: ${name}`);
    expect(unreachable).toEqual([]);
  });

  // The specific asymmetry that produced this guard: the upgrade direction kept
  // working while the downgrade silently disappeared from the published package.
  it('keeps both legacy HDF conversion directions reachable', () => {
    for (const name of ['convertLegacyHdf', 'downgradeToLegacyHdf']) {
      expect([...reachable]).toContain(name);
    }
  });

  // The OSCAL dispatcher is distinct from the seven per-type converters: it is
  // the auto-detect entry point over them, and only it was missing.
  it('keeps the OSCAL auto-detect dispatcher reachable', () => {
    expect([...reachable]).toContain('convertOscalToHdf');
  });
});
