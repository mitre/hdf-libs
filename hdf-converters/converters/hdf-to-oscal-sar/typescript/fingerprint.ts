/**
 * HDF-to-OSCAL-SAR export fingerprint.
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

export const hdfToOscalSarFingerprint: ConverterFingerprint = {
  id: 'hdf-to-oscal-sar',
  label: 'HDF to OSCAL SAR',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-oscal-sar')) return;
  registerFingerprint(hdfToOscalSarFingerprint);
}
