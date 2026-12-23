import {existsSync, globSync, readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {describe, it, expect} from 'vitest';

// A package script that names a file or glob which no longer exists is a gate that
// reports failure for a reason unrelated to the code under test -- or worse, reads
// as a live check while matching nothing. `test:differential` globbed
// converters/**/differential.test.ts for months after those files were replaced by
// the snapshot harness, and nothing noticed because the script sits outside
// `pnpm check`.
const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(here, '..');
const scripts: Record<string, string> = JSON.parse(
  readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'),
).scripts;

/**
 * Path-shaped tokens a script names. Conservative on purpose: a flag, a package
 * specifier, or Go's ./... would otherwise read as a path. Anything with a glob
 * character, or ending in a source/config extension, is treated as a reference.
 */
function referencedPaths(command: string): string[] {
  return command
    .split(/\s+/)
    .filter((token) => !token.startsWith('-') && !token.startsWith('@') && token !== './...')
    .filter((token) => /[*?]/.test(token) || /\.(mjs|cjs|js|ts|json)$/.test(token));
}

function allReferences(): {script: string; ref: string}[] {
  return Object.entries(scripts).flatMap(([script, command]) =>
    referencedPaths(command).map((ref) => ({script, ref})),
  );
}

describe('package script references', () => {
  // Without this, the assertion below is vacuously true the moment the extractor
  // stops matching anything -- a regex change, a script rewrite, a refactor.
  it('extracts references, so the existence check cannot pass vacuously', () => {
    expect(allReferences().length).toBeGreaterThan(0);
  });

  it('every file or glob a package script names exists', () => {
    const dangling: string[] = [];
    for (const {script, ref} of allReferences()) {
      const isGlob = /[*?]/.test(ref);
      const found = isGlob
        ? globSync(ref, {cwd: pkgRoot}).length > 0
        : existsSync(path.join(pkgRoot, ref));
      if (!found) dangling.push(`${script}: ${ref}`);
    }
    // An empty ARRAY, not a count, so a failure names the offending script.
    expect(dangling).toEqual([]);
  });
});
