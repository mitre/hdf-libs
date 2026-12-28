/**
 * HDF-to-GitLab-Container Scanning export fingerprint.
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

export const hdfToGitLabContainerScanningFingerprint: ConverterFingerprint = {
  id: 'hdf-to-gitlab-container-scanning',
  label: 'HDF to GitLab Container Scanning',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-gitlab-container-scanning')) return;
  registerFingerprint(hdfToGitLabContainerScanningFingerprint);
}
