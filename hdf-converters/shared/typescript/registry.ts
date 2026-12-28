/**
 * Converter fingerprint registry.
 *
 * Lightweight fingerprint metadata — NO converter function imports.
 * Safe for client bundles. Converters are loaded lazily by consumers.
 */

/** Mirrors the Go InputFamily constants in registry/registry.go; the two must match. */
export type InputFamily = 'json' | 'xml' | 'text';
export type ConverterDirection = 'ingest' | 'export';
export type OutputType = 'results' | 'baseline' | 'plan' | 'amendments'
                       | 'system' | 'evidence-package' | 'raw';

export interface ConverterFingerprint {
  /** Unique ID matching directory name: e.g. 'sarif-to-hdf' */
  id: string;
  /** Human-readable label: e.g. 'SARIF' */
  label: string;
  /** Direction of conversion */
  direction: ConverterDirection;
  /** Input format family */
  inputFamily: InputFamily;
  /** What the converter produces */
  outputType: OutputType;
  /**
   * Convert-registry source this fingerprint resolves to when the id's
   * "-to-" prefix would pick the wrong converter. The XCCDF/ARF fingerprint
   * matches benchmarks, results and ARF alike; only the "xccdf" converter reads
   * the whole document to tell them apart. Mirrors the Go field.
   */
  source?: string;
  /** Structural fingerprint. Returns confidence 0.0-1.0. */
  fingerprint: (input: unknown) => number;
  /**
   * Optional version detector. Returns a version string from the parsed input.
   * For example, SARIF returns obj.version ("2.1.0"), CycloneDX returns
   * obj.specVersion ("1.5"). Undefined means version detection is not supported.
   */
  detectVersion?: (input: unknown) => string;
}

const registry: ConverterFingerprint[] = [];

export function registerFingerprint(fp: ConverterFingerprint): void {
  if (registry.some(d => d.id === fp.id)) {
    throw new Error(`Duplicate fingerprint: ${fp.id}`);
  }
  registry.push(fp);
}

export function getFingerprints(): readonly ConverterFingerprint[] {
  return [...registry];
}

export function getIngestFingerprints(): readonly ConverterFingerprint[] {
  return registry.filter(d => d.direction === 'ingest');
}

export function getFingerprint(id: string): ConverterFingerprint | undefined {
  const found = registry.find(d => d.id === id);
  return found ? { ...found } : undefined;
}

export function _resetRegistry(): void {
  registry.length = 0;
}

/**
 * The fingerprint every HDF Results exporter shares: an object with a baselines
 * array. Exporters are not detection targets, so the confidence is low (0.5).
 * Mirrors Go's registry.HDFResultsInput.
 */
export function hdfResultsInput(input: unknown): number {
  if (typeof input !== 'object' || input === null) return 0;
  return Array.isArray((input as Record<string, unknown>).baselines) ? 0.5 : 0;
}
