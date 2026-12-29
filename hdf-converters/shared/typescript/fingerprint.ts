/**
 * Converter auto-detection dispatcher.
 *
 * Walks registered fingerprints and returns the highest-confidence match.
 * Lightweight — no converter imports, safe for any bundle.
 */

// The ./size subpath, not the package root: the root barrel pulls the XML and CSV
// helpers, whose transitive deps declare only `main` and so fail to resolve under
// a bundler at platform "neutral" — the platform this package's own config sets.
import { resolveMaxInputSize } from '@mitre/hdf-utilities/size';
import { getIngestFingerprints, type ConverterFingerprint, type InputFamily } from './registry.js';

export interface DetectionResult {
  fingerprint: ConverterFingerprint;
  confidence: number;
  /** Detected format version (e.g. "2.1.0" for SARIF). Empty when not available. */
  version: string;
}

/** Minimum confidence to accept an auto-detection result. */
const MIN_CONFIDENCE = 0.8;

export function detectConverter(input: string): DetectionResult | undefined {
  const results = detectConverterAll(input);
  if (results.length === 0) return undefined;
  const best = results[0]!;
  // Refuse to guess if confidence is too low
  if (best.confidence < MIN_CONFIDENCE) return undefined;
  // Refuse to guess if there's an ambiguous tie at the top
  if (results.length > 1 && results[1]!.confidence === best.confidence) return undefined;
  return best;
}

/**
 * How much of a non-JSON input the walk hands a fingerprint: enough for the
 * declarations, DOCTYPE and root tag a structural match needs. It bounds what a
 * fingerprint has to see, so it is a correctness bound and not a memory one —
 * unrelated to --max-size, and it must not move when that does.
 */
const DETECTION_WINDOW = 8 * 1024;

/**
 * Oversized input is refused rather than truncated, at the host's configured
 * maximum — a reader of that configuration, never a writer of it. Detection
 * declares no ceiling of its own so a file the host will read and convert is
 * never a file it cannot auto-detect.
 */
export function detectConverterAll(input: string): DetectionResult[] {
  if (!input || input.length > resolveMaxInputSize()) return [];

  // Strip a leading UTF-8 BOM so direct library callers (e.g. heimdall passing
  // raw input) detect BOM-prefixed JSON/XML; the CLI strips it earlier too.
  input = input.replace(/^\uFEFF/, '');

  const family = detectFamily(input);
  if (!family) return [];

  // For XML/text, only pass the preamble to fingerprints
  const effectiveInput = (family !== 'json' && input.length > DETECTION_WINDOW)
    ? input.slice(0, DETECTION_WINDOW)
    : input;

  let parsed: unknown;
  if (family === 'json') {
    parsed = tryParseJSON(input);
    // Tools like `trufflehog --json` emit NDJSON (one object per line), which
    // fails a whole-input parse. Fingerprint the first line instead.
    if (parsed === undefined) parsed = tryParseFirstJSONLine(input);
  } else {
    parsed = effectiveInput;
  }
  if (parsed === undefined) return [];

  const results: DetectionResult[] = [];
  for (const fp of getIngestFingerprints()) {
    if (fp.inputFamily !== family) continue;
    const confidence = fp.fingerprint(parsed);
    if (confidence > 0) {
      let version = '';
      if (fp.detectVersion) {
        try {
          version = fp.detectVersion(parsed);
        } catch {
          version = '';
        }
      }
      results.push({ fingerprint: fp, confidence, version });
    }
  }

  // Stable sort: by confidence desc, then by ID asc for deterministic tiebreaking
  results.sort((a, b) => b.confidence - a.confidence || a.fingerprint.id.localeCompare(b.fingerprint.id));
  return results;
}

export function detectFamily(input: string): InputFamily | undefined {
  if (!input) return undefined;
  // Strip UTF-8 BOM (U+FEFF) — common on Windows-generated files
  const stripped = input.replace(/^\uFEFF/, '');
  const trimmed = stripped.trim();
  if (!trimmed) return undefined;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
  if (trimmed.startsWith('<')) return 'xml';
  // No CSV family: deciding that arbitrary delimited text is CSV misfires too
  // often, so delimited input lands in text. Recognizing one tool's header row
  // is a different, narrower check — unclaimed here, not ruled out.
  return 'text';
}

function tryParseJSON(input: string): unknown | undefined {
  try {
    return JSON.parse(input);
  } catch {
    return undefined;
  }
}

/**
 * Parses the first non-blank line of NDJSON input as a single JSON value.
 * Only the first line is scanned — detection needs one representative object,
 * not the whole stream. Returns undefined if that line is not valid JSON.
 */
function tryParseFirstJSONLine(input: string): unknown | undefined {
  let start = 0;
  while (start < input.length) {
    let end = input.indexOf('\n', start);
    if (end === -1) end = input.length;
    const line = input.slice(start, end).trim();
    if (line) return tryParseJSON(line);
    start = end + 1;
  }
  return undefined;
}
