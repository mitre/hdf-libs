import { beforeEach, describe, expect, it } from 'vitest';
import { _resetRegistry, getFingerprint } from '../../../shared/typescript/registry.js';
import { hdfToGitLabSastFingerprint, register } from './fingerprint.js';

// Mirrors go/fingerprint_test.go.
describe('hdf-to-gitlab-sast fingerprint', () => {
  beforeEach(() => {
    _resetRegistry();
    register();
    register();
  });

  it('is registered once, with its metadata and no convert function', () => {
    const fp = getFingerprint('hdf-to-gitlab-sast');
    expect(fp).toMatchObject({ label: 'HDF to GitLab SAST', direction: 'export', inputFamily: 'json', outputType: 'raw' });
    expect(hdfToGitLabSastFingerprint).not.toHaveProperty('convert');
  });

  it('matches HDF results, not its own output', () => {
    expect(hdfToGitLabSastFingerprint.fingerprint({ baselines: [] })).toBe(0.5);
    expect(hdfToGitLabSastFingerprint.fingerprint({ version: '15.0.7', vulnerabilities: [] })).toBe(0);
    expect(hdfToGitLabSastFingerprint.fingerprint([])).toBe(0);
  });
});
