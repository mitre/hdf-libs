/**
 * @mitre/hdf-utilities
 * Utility functions for HDF libraries
 */

// JSON utilities
export { parseJSON, stringifyJSON, isValidJSON, findJsonValues, canonicalJson, canonicalChecksum, formatJsonNumber, type StringifyOptions } from './json/index.js';

// Hash utilities
export {
  generateHash,
  sha256,
  sha512,
  hashObject,
  verifyHash,
  type HashAlgorithm,
  type HashEncoding,
  type HashInput,
  type HashOptions,
} from './hash/index.js';

// XML utilities
export {
  parseXml,
  buildXml,
  isValidXml,
  isXmlChar,
  xmlSafeText,
  parseXmlWithArrays,
  extractTextFromXml,
  findXmlValues,
  containsXmlDoctype,
  containsXmlEntityDeclarations,
  inspectXmlPrologue,
} from './xml/index.js';
export type { XmlPrologueDeclarations } from './xml/index.js';

// CSV utilities
export {
  parseCsv,
  parseCsvArray,
  buildCsv,
  buildCsvArray,
  isValidCsv,
  sanitizeCsvValue,
  sanitizeCsvArray,
  sanitizeCsvObject,
  extractCsvColumn,
  findCsvRows,
  type CsvParseOptions,
  type CsvBuildOptions,
} from './csv/index.js';

// Object utilities (generic traversal)
export { findValuesByKey, extractColumn, findRows } from './object/index.js';

// String utilities
export { asciiLower, stripHtml, stripHtmlTags, replaceHtmlTags, parseTimestamp, formatTimestamp, formatTimestampSeconds, trimUtcFraction, normalizeHdfTimestamps, encodeBase64Utf8, isGoZeroTime, absentIfGoZeroTime } from './string/index.js';

// Severity/impact mapping
export { severityToImpact, severityToImpactWithAliases, impactToSeverity, cvssScoreToSeverity, cvssSeverityForVersion, isUnratedSeverity, roundImpact, UNKNOWN_SEVERITY_IMPACT } from './severity/index.js';

// Canonical status ordering + effective-status computation
export {
  STATUS_SEVERITY_ORDER,
  type StatusSeverity,
  statusRank,
  worstStatus,
  governingOverrideIndex,
  governingStatusOverride,
  governingStatusOverrideIndex,
  governingImpactOverrideIndex,
  overrideExpired,
  computeEffectiveStatus,
  computeEffectiveImpact,
  type StatusOverrideInput,
  type EffectiveStatusInput,
} from './status/index.js';

// CVSS vector parsing + validation + score compute
export {
  parseCvssVector,
  validateCvssVector,
  computeCvssScore,
  normalizeCvssMetrics,
  computeCvss40Score,
  cvss40MacroVector,
  type ParsedCvssVector,
  type CvssValidationResult,
  type CvssScore,
  type CvssMetrics,
} from './cvss/index.js';

// CWE identifier extraction (twin of go/cwe.go)
export { extractCWEIDs, CWE_PATTERN } from './cwe/index.js';

// CPE 2.3 URI parser
export { parseCpe, type ParsedCpe, type CpePart } from './cpe/index.js';

// PURL (Package URL) parser
export { parsePurl, type ParsedPurl } from './purl/index.js';

// Input-size guard (schema-free; used by the engine loader)
export { validateInputSize, resolveMaxInputSize, setDefaultMaxInputSize, DEFAULT_MAX_INPUT_SIZE } from './size/index.js';

// Code-point string order (Go's byte order over UTF-8)
export { compareCodePoint } from './string/index.js';

// Deterministic component identity (RFC 9562 UUIDv5)
export {
  NAMESPACE_DNS,
  NAMESPACE_URL,
  DEFAULT_IDENTITY_NAMESPACE,
  parseUuid,
  deriveUuidV5,
  canonicalIssuer,
  issuerNamespace,
  componentUuid,
  componentIdentityKey,
} from './identity/index.js';
