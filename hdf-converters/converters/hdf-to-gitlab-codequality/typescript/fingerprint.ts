/**
 * HDF-to-GitLab-Code-Quality export fingerprint.
 *
 * Exports a ConverterFingerprint object (data only, no converter import).
 * direction: 'export' — not a detection target, low confidence (0.5).
 */

import {
  type ConverterFingerprint,
  getFingerprint,
  hdfResultsInput,
  registerFingerprint,
} from '../../../shared/typescript/registry.js';

export const hdfToGitLabCodeQualityFingerprint: ConverterFingerprint = {
  id: 'hdf-to-gitlab-codequality',
  label: 'HDF to GitLab Code Quality',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-gitlab-codequality')) return;
  registerFingerprint(hdfToGitLabCodeQualityFingerprint);
}
