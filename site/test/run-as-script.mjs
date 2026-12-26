import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';

const SITE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(SITE_DIR, '..');

/**
 * Runs a site generator as `pnpm generate` does, `node <script>`, from a copy of the repo
 * layout under a path with a space, which URL-encodes and so exposes a main-module guard
 * that compares import.meta.url to argv[1]. `inputs` are repo-relative files copied into
 * the copy; `plant` writes repo-relative files from literal content, for cases the
 * tracked tree cannot hold. Hands the site dir and the run's output to `check`.
 */
export function runAsScriptUnderSpacedPath(script, inputs, check, { plant = {} } = {}) {
  // Real path: macOS's tmpdir is behind a symlink, which would mask the case under test.
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'hdf-site-')));
  try {
    const root = path.join(tmp, 'dir with space');
    const site = path.join(root, 'site');
    fs.mkdirSync(site, { recursive: true });
    fs.copyFileSync(path.join(SITE_DIR, script), path.join(site, script));
    for (const rel of inputs) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.copyFileSync(path.join(REPO_ROOT, rel), path.join(root, rel));
    }
    for (const [rel, contents] of Object.entries(plant)) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.writeFileSync(path.join(root, rel), contents);
    }
    const run = spawnSync(process.execPath, [path.join(site, script)], { encoding: 'utf-8' });
    if (run.error) throw run.error;
    if (run.status !== 0) {
      throw new Error(`${script} exited ${run.status}\n${run.stderr}`);
    }
    check(site, { root, stdout: run.stdout, stderr: run.stderr });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
