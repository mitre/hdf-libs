/**
 * String manipulation utilities for HDF converters.
 *
 * These handle common operations on security tool output strings:
 * HTML stripping for STIG descriptions and SonarQube messages,
 * and multi-format timestamp parsing for tool output dates.
 */

/**
 * Remove HTML tags from a string and normalize whitespace.
 *
 * Strips all HTML/XML tags, collapses multiple whitespace characters
 * into single spaces, and trims leading/trailing whitespace.
 *
 * For XML documents, use {@link extractTextFromXml} from the xml module instead.
 * This function is for inline HTML in non-XML strings (STIG descriptions,
 * SonarQube messages, etc.).
 *
 * @param html - String potentially containing HTML tags
 * @returns Plain text with tags removed and whitespace normalized
 *
 * @example
 * ```typescript
 * stripHtml('<p>hello</p> <b>world</b>'); // 'hello world'
 * stripHtml('no tags here'); // 'no tags here'
 * ```
 */
export function stripHtml(html: string): string {
  return replaceHtmlTags(html, ' ').replace(/\s+/g, ' ').trim();
}

/**
 * Remove HTML tags from a string and keep every other character.
 *
 * Unlike {@link stripHtml}, all whitespace is kept. A tag becomes nothing, except
 * a `<br>` with no source line break beside it (across spaces or tabs), which
 * becomes one. Parity: hdfutil.StripHTMLTags.
 *
 * @param html - String potentially containing HTML tags
 * @returns The element's text content
 */
export function stripHtmlTags(html: string): string {
  return mapHtmlTags(html, (tag, end) => {
    if (!BR_TAG.test(tag) || lineEndsBefore(html, end - tag.length)) return '';
    LINE_ENDS.lastIndex = end;
    return LINE_ENDS.test(html) ? '' : '\n';
  });
}

/** Whether `html` breaks the line just before `start`, across spaces or tabs only. */
function lineEndsBefore(html: string, start: number): boolean {
  let i = start - 1;
  while (i >= 0 && (html[i] === ' ' || html[i] === '\t')) i--;
  return i >= 0 && (html[i] === '\n' || html[i] === '\r');
}

const BR_TAG = /^<(?:[A-Za-z][\w.-]*:)?[Bb][Rr]\b/;
const LINE_ENDS = /[ \t]*(?:\r?\n|\r)/y;

/**
 * Lowercase A-Z and nothing else. `toLowerCase` applies Unicode lowercase
 * mapping (U+0130 becomes two code points) and Go's `strings.ToLower` and
 * `strings.EqualFold` apply their own Unicode tables, so this is the one
 * lowering both languages agree on. Parity: hdfutil.ASCIILower.
 */
export function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, c => String.fromCharCode(c.charCodeAt(0) + 32));
}

/**
 * Replace every `<...>` tag span with `replacement`, in a single linear scan.
 *
 * Matches the historical `replace(/<[^>]*>/g, replacement)` span semantics: a
 * span runs from `<` to the first following `>`; a trailing `<` with no
 * closing `>` stays literal. The manual scan avoids that regex's quadratic
 * backtracking on pathological inputs (e.g. long runs of `<`).
 *
 * `replacement` is inserted literally (no `$`-pattern expansion, unlike
 * `String.replace`) and is expected to be a plain separator such as `' '` or
 * `''`. For such replacements — anything containing no `<` or `>` — the output
 * can never contain a `<...>` pair, so tags cannot be reassembled from
 * fragments.
 *
 * @param html - String potentially containing HTML tags
 * @param replacement - What each tag span becomes (`' '` or `''`)
 */
export function replaceHtmlTags(html: string, replacement: string): string {
  return mapHtmlTags(html, () => replacement);
}

/**
 * The linear scan behind {@link replaceHtmlTags}: each `<...>` span becomes
 * what `f` returns for it, given the span and the index just past it.
 */
function mapHtmlTags(html: string, f: (tag: string, end: number) => string): string {
  let out = '';
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      out += html.slice(i);
      break;
    }
    const gt = html.indexOf('>', lt + 1);
    if (gt === -1) {
      out += html.slice(i);
      break;
    }
    out += html.slice(i, lt) + f(html.slice(lt, gt + 1), gt + 1);
    i = gt + 1;
  }
  return out;
}

// A bare ISO-8601 datetime with a time component but no timezone designator.
// JavaScript's Date constructor interprets such a value as host-LOCAL time,
// whereas Go's time.Parse (and HDF's canonical model) treats it as UTC. We
// append 'Z' to force UTC so output is host-timezone-independent.
const ISO_DATETIME_NO_ZONE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?$/;

// C ctime layout ("Tue Mar 22 14:54:47 2022", or "Mon Jan  2 ..." for a
// single-digit day). Go's hdfutil.ParseTimestamp parses this layout as UTC;
// V8's Date treats it as host-local, so we append a 'GMT' designator to match.
const CTIME_NO_ZONE = /^[A-Za-z]{3} [A-Za-z]{3} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}$/;

const GO_ZERO_TIME_MS = new Date('0001-01-01T00:00:00Z').getTime();

/**
 * Reports whether a Date is Go's zero time, 0001-01-01T00:00:00Z. A Go
 * StatusOverride's timestamps are non-pointer time.Time, so an unset one
 * serializes as exactly that instant and decodes back to IsZero — "never set",
 * which every Go reader honours. Parity: time.Time.IsZero.
 */
export function isGoZeroTime(d: Date): boolean {
  return d.getTime() === GO_ZERO_TIME_MS;
}

/**
 * Normalizes Go's zero time to absent for a timestamp string a document
 * carries. The one rule every TypeScript consumer of such a timestamp shares:
 * carried through raw, the zero time reads as a real instant in year 1 — before
 * every reference time — and an override that never expires is judged expired.
 * Anything that is not the zero time passes through untouched for the caller's
 * own parser to read.
 */
export function absentIfGoZeroTime(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const parsed = parseTimestamp(value);
  return parsed !== null && isGoZeroTime(parsed) ? undefined : value;
}

/**
 * Parse a timestamp string in various common formats into a Date.
 *
 * A zone-less ISO datetime (e.g. `2024-01-15T10:30:00`) is interpreted as
 * UTC — matching Go's `hdfutil.ParseTimestamp` — rather than host-local time,
 * so converter output does not depend on the machine's timezone.
 *
 * Returns `null` if the input is empty or cannot be parsed.
 *
 * @param s - Timestamp string to parse
 * @returns Parsed Date or null if unparseable
 *
 * @example
 * ```typescript
 * parseTimestamp('2024-01-15T10:30:00Z'); // Date object
 * parseTimestamp('2024-01-15T10:30:00');  // Date object (interpreted as UTC)
 * parseTimestamp('not a date'); // null
 * parseTimestamp(''); // null
 * ```
 */
export function parseTimestamp(s: string): Date | null {
  if (!s || s.trim().length === 0) {
    return null;
  }

  const trimmed = s.trim();
  let normalized = trimmed;
  if (ISO_DATETIME_NO_ZONE.test(trimmed)) {
    normalized = `${trimmed.replace(' ', 'T')}Z`;
  } else if (CTIME_NO_ZONE.test(trimmed)) {
    normalized = `${trimmed} GMT`;
  }

  // parseTimestamp IS the sanctioned helper the guard routes callers to: it
  // normalizes zone-less input to UTC above before constructing the Date, so
  // this is not the host-local footgun the guard prevents.
  // eslint-disable-next-line no-restricted-syntax -- sanctioned parse-helper implementation
  const parsed = new Date(normalized);
  if (isNaN(parsed.getTime())) {
    return null;
  }

  return parsed;
}

/**
 * Trim trailing fractional-second zeros from an RFC3339 UTC timestamp string,
 * matching Go's RFC3339Nano marshaling (which drops trailing zeros and the
 * decimal point when the fraction is all zeros).
 *
 * @example
 *   trimUtcFraction('2024-11-15T10:30:00.000Z'); // '2024-11-15T10:30:00Z'
 *   trimUtcFraction('2024-01-01T00:00:00.120Z'); // '2024-01-01T00:00:00.12Z'
 */
export function trimUtcFraction(s: string): string {
  // The digits are located with an unambiguous (linear) pattern; the
  // trailing-zero trim happens on the bounded capture with plain string ops.
  const m = /\.(\d*)Z$/.exec(s);
  if (!m) return s;
  const digits = m[1] as string;
  let end = digits.length;
  while (end > 0 && digits[end - 1] === '0') end--;
  if (end === digits.length) return s; // no trailing zeros (or no digits at all)
  const kept = digits.slice(0, end);
  return s.slice(0, m.index) + (kept ? `.${kept}Z` : 'Z');
}

/**
 * Format a Date as HDF's canonical timestamp: RFC3339 in UTC with trailing
 * fractional-second zeros trimmed. Byte-identical to what the Go converters
 * emit for the same instant (a UTC `time.Time` marshaled as RFC3339Nano).
 *
 * @example
 *   formatTimestamp(new Date('2024-11-15T10:30:00Z')); // '2024-11-15T10:30:00Z'
 */
export function formatTimestamp(d: Date): string {
  return trimUtcFraction(d.toISOString());
}

/**
 * Format a Date as RFC3339 in UTC truncated to whole seconds (no fractional
 * part). For exporters whose target format conventionally uses whole-second
 * timestamps (CSAF, OpenVEX, CycloneDX). Use {@link formatTimestamp} for
 * canonical HDF output instead — it preserves sub-second precision.
 *
 * @example
 *   formatTimestampSeconds(new Date('2024-11-15T10:30:00.123Z')); // '2024-11-15T10:30:00Z'
 */
export function formatTimestampSeconds(d: Date): string {
  return d.toISOString().replace(/\.\d+Z$/, 'Z');
}

// btoa takes a "binary string" (one char per byte); building it in bounded
// chunks keeps String.fromCharCode's argument list small on multi-MB input.
const BASE64_CHUNK_BYTES = 0x8000;

/**
 * Base64-encode the UTF-8 bytes of a string. Runtime-agnostic (TextEncoder +
 * btoa) so library code stays usable from browser bundles, where Node's
 * `Buffer` does not exist. Equivalent to `Buffer.from(text, 'utf-8').toString('base64')`.
 */
export function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_BYTES) {
    binary += String.fromCharCode(...bytes.subarray(i, i + BASE64_CHUNK_BYTES));
  }
  return btoa(binary);
}

/** A JSON string whose entire value has the shape of an RFC 3339 date-time. */
const RFC3339_DATETIME_IN_JSON = /"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))?"/g;

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1: case 3: case 5: case 7: case 8: case 10: case 12: return 31;
    case 4: case 6: case 9: case 11: return 30;
    case 2: return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28;
    default: return 0;
  }
}

// Range-checked here rather than handed to Date, which rolls an impossible date
// over instead of refusing it; this must refuse what the Go twin refuses.
function realRfc3339(year: number, month: number, day: number, hour: number, minute: number, second: number, offsetHour?: string, offsetMinute?: string): boolean {
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  return offsetHour === undefined || (Number(offsetHour) <= 23 && Number(offsetMinute) <= 59);
}

// Uppercases the t and z designators RFC 3339 permits in lowercase, which Go's
// typed decode rejects. Mirrors canonicalizeDesignatorCase in
// hdf-utilities/go/timestamp.go, which carries the rationale.
function canonicalizeDesignatorCase(json: string): string {
  return json.replace(RFC3339_DATETIME_IN_JSON, (match, y: string, mo: string, d: string, h: string, mi: string, sec: string, offH?: string, offM?: string) =>
    realRfc3339(Number(y), Number(mo), Number(d), Number(h), Number(mi), Number(sec), offH, offM)
      ? match.replace(/t/g, 'T').replace(/z/g, 'Z')
      : match,
  );
}

/** A JSON string whose entire value is an ISO-8601 date-time with no zone designator. */
const BARE_ISO_IN_JSON = /"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)"/g;

/**
 * Rewrite zone-less timestamps in a raw HDF document to HDF's canonical
 * trimmed-UTC RFC3339 form, before the document is parsed.
 *
 * Real HDF carries them — InSpec emits startTime with no offset. Go's schema
 * types decode date-time fields into time.Time, whose decoder demands an offset
 * and hard-fails, so Go rejected documents TypeScript read happily; and where
 * TypeScript did read them, it passed the zone-less value straight through to
 * its output, which is not canonical HDF. Normalizing on ingest in both
 * languages means they accept the same real-world files and emit the same bytes,
 * reading a zone-less value as UTC exactly as parseTimestamp already does.
 *
 * Mirrored by NormalizeHDFTimestamps in hdf-utilities/go/timestamp.go.
 */
export function normalizeHdfTimestamps(json: string): string {
  return canonicalizeDesignatorCase(json).replace(BARE_ISO_IN_JSON, (match, raw: string) => {
    const parsed = parseTimestamp(raw);
    if (!parsed) return match;
    return `"${trimUtcFraction(parsed.toISOString())}"`;
  });
}

/**
 * Sort comparator ordering strings by Unicode code point, which is Go's byte
 * order over UTF-8 (`<`, sort.Strings). Use it wherever a TypeScript twin must
 * emit the same order as Go: localeCompare folds case and punctuation and varies
 * with the host's ICU, and the default sort compares UTF-16 units, which puts
 * U+10000 before U+E000.
 */
export function compareCodePoint(a: string, b: string): number {
  let i = 0;
  while (i < a.length && i < b.length) {
    const ca = a.codePointAt(i) ?? 0;
    const cb = b.codePointAt(i) ?? 0;
    if (ca !== cb) return ca - cb;
    i += ca > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}
