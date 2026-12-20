import { beforeEach, describe, expect, it } from 'vitest';
import { _resetRegistry, getFingerprint } from '../../../shared/typescript/registry.js';
import { hdfToGitLabContainerScanningFingerprint, register } from './fingerprint.js';

// Mirrors go/fingerprint_test.go.
describe('hdf-to-gitlab-container-scanning fingerprint', () => {
  beforeEach(() => {
    _resetRegistry();
    register();
    register();
  });

  it('is registered once, with its metadata and no convert function', () => {
    const fp = getFingerprint('hdf-to-gitlab-container-scanning');
    expect(fp).toMatchObject({ label: 'HDF to GitLab Container Scanning', direction: 'export', inputFamily: 'json', outputType: 'raw' });
    expect(hdfToGitLabContainerScanningFingerprint).not.toHaveProperty('convert');
  });

  it('matches HDF results, not its own output', () => {
    expect(hdfToGitLabContainerScanningFingerprint.fingerprint({ baselines: [] })).toBe(0.5);
    expect(hdfToGitLabContainerScanningFingerprint.fingerprint({ version: '15.0.7', vulnerabilities: [] })).toBe(0);
    expect(hdfToGitLabContainerScanningFingerprint.fingerprint([])).toBe(0);
  });
});
