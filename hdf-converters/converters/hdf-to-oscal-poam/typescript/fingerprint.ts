/**
 * HDF-to-OSCAL-POA&M export fingerprint.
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

export const hdfToOscalPoamFingerprint: ConverterFingerprint = {
  id: 'hdf-to-oscal-poam',
  label: 'HDF to OSCAL POA&M',
  direction: 'export',
  inputFamily: 'json',
  outputType: 'raw',
  fingerprint: hdfResultsInput,
};

export function register(): void {
  if (getFingerprint('hdf-to-oscal-poam')) return;
  registerFingerprint(hdfToOscalPoamFingerprint);
}
