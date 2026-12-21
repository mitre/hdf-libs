/**
 * The RFC 3986 Appendix A grammar, assembled rule by rule so each piece can be
 * read against the ABNF. go/uri.go builds the same expressions; both are pinned by
 * ../testdata/shipped-format-cases.json. ajv-formats is not used for these two
 * formats because it is not RFC-exact: it accepts a '"' and a non-numeric port.
 */
const UNRESERVED = String.raw`A-Za-z0-9\-._~`;
const SUB_DELIMS = `!$&'()*+,;=`;
const PCT_ENCODED = '%[0-9A-Fa-f]{2}';
const HEXDIG = '[0-9A-Fa-f]';

/** RFC 3986 §3.2.2 IPv6address: nine alternatives around the "::". */
function ipv6Address(): string {
  const h16 = `${HEXDIG}{1,4}`;
  const decOctet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])';
  const ipv4 = String.raw`${decOctet}(?:\.${decOctet}){3}`;
  const ls32 = `(?:${h16}:${h16}|${ipv4})`;
  const groups = (n: number): string => `${h16}:`.repeat(n);
  const upTo = (n: number): string => `(?:(?:${h16}:){0,${n}}${h16})?`;
  const alternatives = [
    groups(6) + ls32,
    `::${groups(5)}${ls32}`,
    `${upTo(0)}::${groups(4)}${ls32}`,
    `${upTo(1)}::${groups(3)}${ls32}`,
    `${upTo(2)}::${groups(2)}${ls32}`,
    `${upTo(3)}::${h16}:${ls32}`,
    `${upTo(4)}::${ls32}`,
    `${upTo(5)}::${h16}`,
    `${upTo(6)}::`,
  ];
  return `(?:${alternatives.join('|')})`;
}

function buildRFC3986(): { uri: RegExp; reference: RegExp } {
  const pchar = `(?:[${UNRESERVED}${SUB_DELIMS}:@]|${PCT_ENCODED})`;
  const segment = `${pchar}*`;
  const segmentNZ = `${pchar}+`;
  const segmentNZNC = `(?:[${UNRESERVED}${SUB_DELIMS}@]|${PCT_ENCODED})+`;
  const queryOrFragment = `(?:[${UNRESERVED}${SUB_DELIMS}:@/?]|${PCT_ENCODED})*`;

  const scheme = String.raw`[A-Za-z][A-Za-z0-9+\-.]*`;
  const userinfo = `(?:[${UNRESERVED}${SUB_DELIMS}:]|${PCT_ENCODED})*`;
  const regName = `(?:[${UNRESERVED}${SUB_DELIMS}]|${PCT_ENCODED})*`;
  const ipLiteral = String.raw`\[(?:${ipv6Address()}|[vV]${HEXDIG}+\.[${UNRESERVED}${SUB_DELIMS}:]+)\]`;
  // An IPv4address is also a reg-name, so host needs no separate IPv4 branch.
  const authority = `(?:${userinfo}@)?(?:${ipLiteral}|${regName})(?::[0-9]*)?`;

  const pathAbempty = `(?:/${segment})*`;
  const pathAbsolute = `/(?:${segmentNZ}(?:/${segment})*)?`;
  const pathNoscheme = `${segmentNZNC}(?:/${segment})*`;
  const pathRootless = `${segmentNZ}(?:/${segment})*`;
  const tail = String.raw`(?:\?${queryOrFragment})?(?:#${queryOrFragment})?`;

  const hierPart = `(?://${authority}${pathAbempty}|${pathAbsolute}|${pathRootless}|)`;
  const relativePart = `(?://${authority}${pathAbempty}|${pathAbsolute}|${pathNoscheme}|)`;

  const absolute = `${scheme}:${hierPart}${tail}`;
  const relative = relativePart + tail;
  return {
    uri: new RegExp(`^${absolute}$`),
    reference: new RegExp(`^(?:${absolute}|${relative})$`),
  };
}

const RFC3986 = buildRFC3986();

/** Whether s is an RFC 3986 URI (§3), the schemas' `format: uri`. */
export function isUri(s: string): boolean {
  return RFC3986.uri.test(s);
}

/** Whether s is an RFC 3986 URI-reference (§4.1): the schemas' `uri-reference`. */
export function isUriReference(s: string): boolean {
  return RFC3986.reference.test(s);
}

/**
 * Percent-encodes any colon in a relative reference's first path segment, which
 * RFC 3986 §4.2 bars: path-noscheme's segment-nz-nc excludes ':', so a bare colon
 * there reads as a malformed scheme and isUriReference refuses the whole value.
 * Later segments are pchar, which admits it, and a leading '/' or './' lifts it.
 *
 * Mirrors EscapeFirstSegmentColon in ../go/uri.go; both are pinned by
 * ../testdata/first-segment-colon-cases.json.
 */
export function escapeFirstSegmentColon(reference: string): string {
  const slash = reference.indexOf('/');
  const head = slash >= 0 ? reference.slice(0, slash) : reference;
  const tail = slash >= 0 ? reference.slice(slash) : '';
  return head.split(':').join('%3A') + tail;
}
