/**
 * HDF-to-CSV export fingerprint.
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

export const hdfToCsvFingerprint: ConverterFingerprint = {
  id: 'hdf-to-csv',
  label: 'HDF to CSV',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-csv')) return;
  registerFingerprint(hdfToCsvFingerprint);
}
