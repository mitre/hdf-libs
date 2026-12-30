// The released-version rule shared by the site generators that keep a version archive.

import fs from 'fs';
import path from 'path';

/**
 * The versions a CHANGELOG records as released, as `vX.Y.Z`. Null when it cannot be
 * read: with the signal gone, every existing entry is treated as published rather
 * than none, because overwriting a released one is the unrecoverable direction.
 */
export function releasedVersions(changelogPath) {
  try {
    const changelog = fs.readFileSync(changelogPath, 'utf-8');
    const headings = changelog.matchAll(/^## \[v?(\d+\.\d+\.\d+)\]/gm);
    return new Set(Array.from(headings, (m) => `v${m[1]}`));
  } catch {
    return null;
  }
}

/** Whether an existing entry for `version` is frozen under `releasedVersions()`. */
export function isReleased(released, version) {
  return released === null || released.has(version);
}

/**
 * Write one archive entry, unless its version is released: consumers resolve those
 * bytes as the published contract. A released entry differing from `contents` is
 * reported and left alone — the release decides which bytes are right, not this run.
 * `source` names what `contents` is, for the report.
 */
export function writeArchiveEntry(archivePath, contents, options) {
  const { version, released, siteDir, source } = options;
  if (isReleased(released, version) && fs.existsSync(archivePath)) {
    if (fs.readFileSync(archivePath, 'utf-8') !== contents) {
      // Posix separators: this names a published archive consumers resolve as a
      // URL path, and a Windows-separated form would not be the same identifier.
      const rel = path.relative(siteDir, archivePath).split(path.sep).join('/');
      console.warn(
        `Warning: ${rel} is the published ${version} archive and differs from the `
          + `current ${source}; left as released. Reconcile it in the release.`,
      );
    }
    return;
  }
  fs.mkdirSync(path.dirname(archivePath), { recursive: true });
  fs.writeFileSync(archivePath, contents);
}
