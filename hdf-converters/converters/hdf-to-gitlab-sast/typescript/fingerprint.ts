/**
 * HDF-to-GitLab-SAST export fingerprint.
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

export const hdfToGitLabSastFingerprint: ConverterFingerprint = {
  id: 'hdf-to-gitlab-sast',
  label: 'HDF to GitLab SAST',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-gitlab-sast')) return;
  registerFingerprint(hdfToGitLabSastFingerprint);
}
