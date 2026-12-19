/**
 * XCCDF/ARF format fingerprint.
 *
 * Detects XCCDF and ARF XML files by checking for:
 * - <Benchmark> root element (XCCDF)
 * - <asset-report-collection> root element (ARF)
 * Handles namespace prefixes (e.g., <xccdf:Benchmark>).
 */

import { registerFingerprint, getFingerprint, type ConverterFingerprint } from '../../../shared/typescript/registry.js';
import { isXccdfRoot } from './identify.js';

export const xccdfFingerprint: ConverterFingerprint = {
  id: 'xccdf-results-to-hdf',
  label: 'XCCDF/ARF',
  direction: 'ingest',
  inputFamily: 'xml',
  outputType: 'results',
  source: 'xccdf',
  fingerprint: (input: unknown): number => {
    // The identifier's own root rule: an XCCDF Benchmark or an ARF
    // asset-report-collection, each in its namespace.
    return typeof input === 'string' && isXccdfRoot(input) ? 1.0 : 0;
  },
};

export function register(): void {
  if (getFingerprint('xccdf-results-to-hdf')) return;
  registerFingerprint(xccdfFingerprint);
}
