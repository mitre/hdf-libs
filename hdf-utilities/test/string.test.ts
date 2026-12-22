import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { asciiLower, stripHtml, stripHtmlTags, replaceHtmlTags, parseTimestamp, formatTimestamp, formatTimestampSeconds, trimUtcFraction, normalizeHdfTimestamps, encodeBase64Utf8, isGoZeroTime, absentIfGoZeroTime } from '../src/string/index.js';

describe('stripHtml', () => {
  it('should strip simple tags', () => {
    expect(stripHtml('<p>hello</p> <b>world</b>')).toBe('hello world');
  });

  it('should strip nested tags', () => {
    expect(stripHtml('<div><span>text</span></div>')).toBe('text');
  });

  it('should normalize whitespace', () => {
    expect(stripHtml('  a   b   c  ')).toBe('a b c');
  });

  it('should handle self-closing tags', () => {
    expect(stripHtml('before<br/>after')).toBe('before after');
  });

  it('should return empty string for empty input', () => {
    expect(stripHtml('')).toBe('');
  });

  it('should return plain text unchanged', () => {
    expect(stripHtml('no tags here')).toBe('no tags here');
  });

  it('should handle tags with attributes', () => {
    expect(stripHtml('<a href="http://example.com">link text</a>')).toBe(
      'link text',
    );
  });

  it('keeps an unclosed trailing tag literal', () => {
    expect(stripHtml('text <unclosed tag at end')).toBe('text <unclosed tag at end');
    expect(stripHtml('a<b>c<def')).toBe('a c<def');
  });

  it('treats a bare angle-bracket span as a tag (matches the historical regex)', () => {
    expect(stripHtml('a < b and c > d')).toBe('a d');
    expect(stripHtml('<scr<b>ipt>')).toBe('ipt>');
  });

  it('runs in linear time on pathological angle-bracket input', { timeout: 120_000 }, () => {
    const pathological = '<'.repeat(100_000);
    const t0 = performance.now();
    const out = stripHtml(pathological);
    const elapsed = performance.now() - t0;
    expect(out).toBe(pathological);
    expect(elapsed).toBeLessThan(1000);
  });
});

describe('replaceHtmlTags', () => {
  it('removes tag spans with an empty replacement', () => {
    expect(replaceHtmlTags('<p>hello</p> <b>world</b>', '')).toBe('hello world');
    expect(replaceHtmlTags('before<br/>after', '')).toBe('beforeafter');
  });

  it('never leaves a reassembled tag in the output', () => {
    expect(replaceHtmlTags('<scr<b>ipt>alert(1)', '')).toBe('ipt>alert(1)');
    expect(replaceHtmlTags('<<a>script>', '')).toBe('script>');
  });

  it('keeps an unclosed trailing tag literal', () => {
    expect(replaceHtmlTags('a<b>c<def', '')).toBe('ac<def');
  });
});

describe('parseTimestamp', () => {
  it('should parse ISO 8601 / RFC 3339', () => {
    const result = parseTimestamp('2024-01-15T10:30:00Z');
    expect(result).not.toBeNull();
    expect(result!.getUTCFullYear()).toBe(2024);
    expect(result!.getUTCMonth()).toBe(0); // January
    expect(result!.getUTCDate()).toBe(15);
  });

  it('should parse RFC 3339 with nanoseconds', () => {
    const result = parseTimestamp('2024-01-15T10:30:00.123456789Z');
    expect(result).not.toBeNull();
    expect(result!.getUTCFullYear()).toBe(2024);
  });

  it('should parse RFC 3339 with timezone offset', () => {
    const result = parseTimestamp('2024-01-15T10:30:00+05:00');
    expect(result).not.toBeNull();
    expect(result!.getFullYear()).toBe(2024);
  });

  it('should parse RFC 2822 format', () => {
    const result = parseTimestamp('Mon, 15 Jan 2024 10:30:00 UTC');
    expect(result).not.toBeNull();
    expect(result!.getUTCFullYear()).toBe(2024);
  });

  it('should return null for empty string', () => {
    expect(parseTimestamp('')).toBeNull();
  });

  it('should return null for whitespace-only string', () => {
    expect(parseTimestamp('   ')).toBeNull();
  });

  it('should return null for unparseable string', () => {
    expect(parseTimestamp('not a timestamp')).toBeNull();
  });

  it('should parse ISO 8601 date-only', () => {
    const result = parseTimestamp('2024-01-15');
    expect(result).not.toBeNull();
    expect(result!.getFullYear()).toBe(2024);
  });

  // A zone-less ISO datetime must be interpreted as UTC (matching Go's
  // time.Parse with a zone-less layout), NOT host-local. Otherwise output
  // shifts by the host's UTC offset and diverges from the Go converter.
  it('treats a zone-less datetime as UTC, not host-local', () => {
    const result = parseTimestamp('2012-12-10T13:47:29');
    expect(result).not.toBeNull();
    // The instant must be 13:47:29 UTC regardless of the host timezone.
    expect(result!.toISOString()).toBe('2012-12-10T13:47:29.000Z');
  });

  it('treats a zone-less space-separated datetime as UTC', () => {
    const result = parseTimestamp('2012-12-10 13:47:29');
    expect(result).not.toBeNull();
    expect(result!.toISOString()).toBe('2012-12-10T13:47:29.000Z');
  });

  it('respects an explicit timezone offset (converts to the same instant)', () => {
    const result = parseTimestamp('2026-02-22T15:57:06-05:00');
    expect(result).not.toBeNull();
    expect(result!.toISOString()).toBe('2026-02-22T20:57:06.000Z');
  });

  it('respects an explicit Z designator', () => {
    const result = parseTimestamp('2024-11-15T10:30:00Z');
    expect(result!.toISOString()).toBe('2024-11-15T10:30:00.000Z');
  });

  // C ctime layout (e.g. Nessus HOST_START) — Go's hdfutil.ParseTimestamp treats
  // "Mon Jan 02 15:04:05 2006" as UTC; we must too, not host-local.
  it('treats a C ctime datetime as UTC (matches Go)', () => {
    const result = parseTimestamp('Tue Mar 22 14:54:47 2022');
    expect(result).not.toBeNull();
    expect(result!.toISOString()).toBe('2022-03-22T14:54:47.000Z');
  });

  it('treats a single-digit-day ctime as UTC', () => {
    const result = parseTimestamp('Mon Jan  2 15:04:05 2006');
    expect(result).not.toBeNull();
    expect(result!.toISOString()).toBe('2006-01-02T15:04:05.000Z');
  });
});

// Proves the zone-less formats are coerced to UTC regardless of the host
// timezone — under UTC CI a host-local parse bug would pass silently, so this
// runs under a non-UTC TZ where the bug would shift the instant.
describe('parseTimestamp host-timezone independence (TZ=America/New_York)', () => {
  const original = process.env.TZ;
  beforeAll(() => { process.env.TZ = 'America/New_York'; });
  afterAll(() => { process.env.TZ = original; });

  it('ISO zone-less -> UTC', () => {
    expect(parseTimestamp('2012-12-10T13:47:29')!.toISOString()).toBe('2012-12-10T13:47:29.000Z');
  });
  it('InSpec space zone-less -> UTC', () => {
    expect(parseTimestamp('2012-12-10 13:47:29')!.toISOString()).toBe('2012-12-10T13:47:29.000Z');
  });
  it('C ctime (Nessus HOST_START) -> UTC', () => {
    expect(parseTimestamp('Tue Mar 22 14:54:47 2022')!.toISOString()).toBe('2022-03-22T14:54:47.000Z');
  });
});

describe('trimUtcFraction', () => {
  it('drops an all-zero fraction', () => {
    expect(trimUtcFraction('2024-11-15T10:30:00.000Z')).toBe('2024-11-15T10:30:00Z');
  });

  it('trims only trailing zeros from a fraction', () => {
    expect(trimUtcFraction('2024-01-01T00:00:00.120Z')).toBe('2024-01-01T00:00:00.12Z');
    expect(trimUtcFraction('2024-01-01T00:00:00.100Z')).toBe('2024-01-01T00:00:00.1Z');
  });

  it('leaves a fraction with no trailing zeros unchanged', () => {
    expect(trimUtcFraction('2024-01-01T00:00:00.123Z')).toBe('2024-01-01T00:00:00.123Z');
  });

  it('leaves a fraction-free timestamp unchanged', () => {
    expect(trimUtcFraction('2024-11-15T10:30:00Z')).toBe('2024-11-15T10:30:00Z');
  });

  it('leaves an empty or non-digit fraction unchanged', () => {
    expect(trimUtcFraction('2024-11-15T10:30:00.Z')).toBe('2024-11-15T10:30:00.Z');
    expect(trimUtcFraction('2024-01-01T00:00:00.00xZ')).toBe('2024-01-01T00:00:00.00xZ');
  });

  it('drops a long all-zero fraction', () => {
    expect(trimUtcFraction('2024-01-01T00:00:00.000000000Z')).toBe('2024-01-01T00:00:00Z');
  });

  it('runs in linear time on pathological zero-run input', { timeout: 120_000 }, () => {
    const pathological = '.' + '0'.repeat(100_000) + 'x';
    const t0 = performance.now();
    const out = trimUtcFraction(pathological);
    const elapsed = performance.now() - t0;
    expect(out).toBe(pathological);
    expect(elapsed).toBeLessThan(1000);
  });
});

describe('formatTimestamp', () => {
  it('formats a Date as trimmed-UTC RFC3339 (whole second)', () => {
    expect(formatTimestamp(new Date('2024-11-15T10:30:00Z'))).toBe('2024-11-15T10:30:00Z');
  });

  it('formats a Date with milliseconds, trimming trailing zeros', () => {
    expect(formatTimestamp(new Date('2024-01-01T00:00:00.120Z'))).toBe('2024-01-01T00:00:00.12Z');
  });

  it('normalizes an offset-bearing instant to UTC', () => {
    expect(formatTimestamp(new Date('2026-02-22T15:57:06-05:00'))).toBe('2026-02-22T20:57:06Z');
  });
});

describe('formatTimestampSeconds', () => {
  it('drops all fractional seconds (whole-second UTC)', () => {
    expect(formatTimestampSeconds(new Date('2024-11-15T10:30:00.123Z'))).toBe('2024-11-15T10:30:00Z');
  });

  it('leaves a whole-second timestamp unchanged', () => {
    expect(formatTimestampSeconds(new Date('2024-11-15T10:30:00Z'))).toBe('2024-11-15T10:30:00Z');
  });

  it('normalizes an offset-bearing instant to whole-second UTC', () => {
    expect(formatTimestampSeconds(new Date('2026-02-22T15:57:06.5-05:00'))).toBe('2026-02-22T20:57:06Z');
  });
});

describe('encodeBase64Utf8', () => {
  it('encodes ASCII', () => {
    expect(encodeBase64Utf8('hello')).toBe('aGVsbG8=');
    expect(encodeBase64Utf8('')).toBe('');
  });

  it('encodes the UTF-8 bytes of non-ASCII text, not UTF-16 code units', () => {
    // 'é' is 0xC3 0xA9 in UTF-8; btoa over the raw string would throw on it.
    expect(encodeBase64Utf8('é')).toBe('w6k=');
    expect(encodeBase64Utf8('control ‘SV-1’ € \u{1F600}')).toBe(
      Buffer.from('control ‘SV-1’ € \u{1F600}', 'utf-8').toString('base64'),
    );
  });

  it('round-trips input larger than one encoding chunk', () => {
    const text = 'ünïcödé line\n'.repeat(20_000);
    const encoded = encodeBase64Utf8(text);
    expect(encoded).toBe(Buffer.from(text, 'utf-8').toString('base64'));
    expect(Buffer.from(encoded, 'base64').toString('utf-8')).toBe(text);
  });
});

// Go's zero time is what a Go-serialized override carries for an unset
// timestamp: StatusOverride's fields are non-pointer time.Time, so an unset
// one round-trips as 0001-01-01T00:00:00Z and decodes back to IsZero, which
// every Go reader treats as "never set". TypeScript has no such notion, so
// every consumer must apply the same rule; this is its one home.
describe('Go zero time', () => {
  it('isGoZeroTime recognizes the zero instant and nothing else', () => {
    expect(isGoZeroTime(new Date('0001-01-01T00:00:00Z'))).toBe(true);
    expect(isGoZeroTime(new Date('0001-01-01T00:00:00.000Z'))).toBe(true);
    expect(isGoZeroTime(new Date('1970-01-01T00:00:00Z'))).toBe(false);
    expect(isGoZeroTime(new Date('2099-12-31T00:00:00Z'))).toBe(false);
  });

  it('absentIfGoZeroTime reads the zero time as absent and passes everything else through untouched', () => {
    expect(absentIfGoZeroTime('0001-01-01T00:00:00Z')).toBeUndefined();
    expect(absentIfGoZeroTime('2099-12-31T00:00:00Z')).toBe('2099-12-31T00:00:00Z');
    expect(absentIfGoZeroTime('2099-12-31')).toBe('2099-12-31');
    expect(absentIfGoZeroTime(undefined)).toBeUndefined();
    expect(absentIfGoZeroTime('')).toBeUndefined();
    expect(absentIfGoZeroTime('not a time')).toBe('not a time');
  });
});

// The Go peer (hdfutil.ASCIILower) asserts against this same table.
describe('asciiLower matches the shared cross-language table', () => {
  const table = JSON.parse(
    readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'ascii-lower-cases.json'), 'utf-8'),
  ) as { cases: Array<{ input: string; lowered: string; why: string }> };

  it('has a populated table', () => {
    expect(table.cases.length, 'an empty table would pass vacuously').toBeGreaterThan(0);
  });

  it.each(table.cases.map((c) => [c.input, c] as const))('lowers %j', (_v, c) => {
    expect(asciiLower(c.input), c.why).toBe(c.lowered);
  });
});

describe('stripHtmlTags matches the shared cross-language table', () => {
  const table = JSON.parse(
    readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'strip-html-tags-cases.json'), 'utf-8'),
  ) as { cases: Array<{ input: string; stripped: string; why: string }> };

  it('has a populated table', () => {
    expect(table.cases.length, 'an empty table would pass vacuously').toBeGreaterThan(0);
  });

  it.each(table.cases.map((c) => [c.input, c] as const))('strips %j', (_v, c) => {
    expect(stripHtmlTags(c.input), c.why).toBe(c.stripped);
  });
});

// RFC 3339 §5.6 admits a lowercase t and z, and the schema's date-time format
// accepts them. Go's typed decode does not, so the two languages disagreed on
// documents hdf validate called valid. Mirrors
// TestNormalizeHDFTimestampsCanonicalizesDesignatorCase in the Go package.
describe('normalizeHdfTimestamps canonicalizes designator case', () => {
  const cases: Array<[string, string, string]> = [
    ['lowercase t and z are uppercased', '{"startTime":"2024-03-01t10:00:00z"}', '{"startTime":"2024-03-01T10:00:00Z"}'],
    ['lowercase z alone is uppercased', '{"startTime":"2024-03-01T10:00:00z"}', '{"startTime":"2024-03-01T10:00:00Z"}'],
    ['lowercase t alone is uppercased', '{"startTime":"2024-03-01t10:00:00Z"}', '{"startTime":"2024-03-01T10:00:00Z"}'],
    ['a numeric offset is preserved, not converted to UTC', '{"startTime":"2024-03-01t10:00:00+05:00"}', '{"startTime":"2024-03-01T10:00:00+05:00"}'],
    ['sub-millisecond precision is preserved', '{"startTime":"2024-03-01t10:00:00.123456789z"}', '{"startTime":"2024-03-01T10:00:00.123456789Z"}'],
    ['an impossible date is left alone, not rolled over', '{"startTime":"2023-02-29t00:00:00z"}', '{"startTime":"2023-02-29t00:00:00z"}'],
    ['a leap day in a leap year is canonicalized', '{"startTime":"2024-02-29t00:00:00z"}', '{"startTime":"2024-02-29T00:00:00Z"}'],
    ['an out-of-range hour is left alone', '{"startTime":"2024-03-01t25:00:00z"}', '{"startTime":"2024-03-01t25:00:00z"}'],
    ['a month of 13 is left alone', '{"startTime":"2024-13-01t00:00:00z"}', '{"startTime":"2024-13-01t00:00:00z"}'],
    ['a day its month does not have is left alone', '{"startTime":"2024-04-31t00:00:00z"}', '{"startTime":"2024-04-31t00:00:00z"}'],
    ['an out-of-range offset hour is left alone', '{"startTime":"2024-03-01t10:00:00+24:00"}', '{"startTime":"2024-03-01t10:00:00+24:00"}'],
    ['a century that is not a leap year has no February 29', '{"startTime":"0100-02-29t00:00:00z"}', '{"startTime":"0100-02-29t00:00:00z"}'],
    ['a colon-less +0000 offset is not an RFC 3339 zone and is left alone', '{"startTime":"2024-03-01t10:00:00+0000"}', '{"startTime":"2024-03-01t10:00:00+0000"}'],
    ['an already canonical value is untouched', '{"startTime":"2024-03-01T10:00:00Z"}', '{"startTime":"2024-03-01T10:00:00Z"}'],
    ['an already canonical offset is untouched', '{"startTime":"2026-02-22T15:57:06-05:00"}', '{"startTime":"2026-02-22T15:57:06-05:00"}'],
    ['a zone-less value is still normalized to UTC', '{"startTime":"2012-12-10T13:47:29"}', '{"startTime":"2012-12-10T13:47:29Z"}'],
    ['prose carrying a date-time is not rewritten', '{"desc":"the scan ran at 2024-03-01t10:00:00z"}', '{"desc":"the scan ran at 2024-03-01t10:00:00z"}'],
    ['a trailing letter means the value is not a date-time', '{"startTime":"2024-03-01T10:00:00zz"}', '{"startTime":"2024-03-01T10:00:00zz"}'],
  ];
  it.each(cases)('%s', (_name, input, want) => {
    expect(normalizeHdfTimestamps(input)).toBe(want);
  });
});
