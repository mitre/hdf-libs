import { beforeEach, describe, expect, it } from 'vitest';
import { _resetRegistry, getFingerprint } from '../../../shared/typescript/registry.js';
import { hdfToGitLabCodeQualityFingerprint, register } from './fingerprint.js';

// Mirrors go/fingerprint_test.go.
describe('hdf-to-gitlab-codequality fingerprint', () => {
  beforeEach(() => {
    _resetRegistry();
    register();
    register();
  });

  it('is registered once, with its metadata and no convert function', () => {
    const fp = getFingerprint('hdf-to-gitlab-codequality');
    expect(fp).toMatchObject({ label: 'HDF to GitLab Code Quality', direction: 'export', inputFamily: 'json', outputType: 'raw' });
    expect(hdfToGitLabCodeQualityFingerprint).not.toHaveProperty('convert');
  });

  it('matches HDF results, not its own output', () => {
    expect(hdfToGitLabCodeQualityFingerprint.fingerprint({ baselines: [] })).toBe(0.5);
    expect(hdfToGitLabCodeQualityFingerprint.fingerprint([{ check_name: 'c', fingerprint: 'f' }])).toBe(0);
    expect(hdfToGitLabCodeQualityFingerprint.fingerprint([])).toBe(0);
  });
});
