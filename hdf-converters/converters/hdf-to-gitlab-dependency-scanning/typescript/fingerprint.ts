/**
 * HDF-to-GitLab-Dependency Scanning export fingerprint.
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

export const hdfToGitLabDependencyScanningFingerprint: ConverterFingerprint = {
  id: 'hdf-to-gitlab-dependency-scanning',
  label: 'HDF to GitLab Dependency Scanning',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-gitlab-dependency-scanning')) return;
  registerFingerprint(hdfToGitLabDependencyScanningFingerprint);
}
