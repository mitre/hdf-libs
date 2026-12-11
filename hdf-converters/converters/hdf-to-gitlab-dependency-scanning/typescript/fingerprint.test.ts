import { beforeEach, describe, expect, it } from 'vitest';
import { _resetRegistry, getFingerprint } from '../../../shared/typescript/registry.js';
import { hdfToGitLabDependencyScanningFingerprint, register } from './fingerprint.js';

// Mirrors go/fingerprint_test.go.
describe('hdf-to-gitlab-dependency-scanning fingerprint', () => {
  beforeEach(() => {
    _resetRegistry();
    register();
    register();
  });

  it('is registered once, with its metadata and no convert function', () => {
    const fp = getFingerprint('hdf-to-gitlab-dependency-scanning');
    expect(fp).toMatchObject({ label: 'HDF to GitLab Dependency Scanning', direction: 'export', inputFamily: 'json', outputType: 'raw' });
    expect(hdfToGitLabDependencyScanningFingerprint).not.toHaveProperty('convert');
  });

  it('matches HDF results, not its own output', () => {
    expect(hdfToGitLabDependencyScanningFingerprint.fingerprint({ baselines: [] })).toBe(0.5);
    expect(hdfToGitLabDependencyScanningFingerprint.fingerprint({ version: '15.0.7', vulnerabilities: [] })).toBe(0);
    expect(hdfToGitLabDependencyScanningFingerprint.fingerprint([])).toBe(0);
  });
});
