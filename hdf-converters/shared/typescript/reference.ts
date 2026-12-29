import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import type { Reference } from '@mitre/hdf-schema';

const ajv = new Ajv();
addFormats(ajv, ['uri']);
const ajvAcceptsUri = ajv.compile<string>({ type: 'string', format: 'uri' });

/**
 * Carries one source-tool reference string as a Reference: in url when
 * isAbsoluteUri accepts it, otherwise verbatim in ref. The value is never
 * trimmed, prefixed or dropped; callers keep their own empty and duplicate checks.
 * The Go twin is shared.ReferenceFor; both read ../reference-url-cases.json.
 */
export function referenceFor(value: string): Reference {
  return isAbsoluteUri(value) ? { url: value } : { ref: value };
}

/**
 * Whether value passes format "uri" in both shipped validators: ajv-formats
 * (TypeScript) and santhosh-tekuri/jsonschema, which applies Go's net/url (Go).
 * It errs towards false, which only routes the value to ref.
 */
export function isAbsoluteUri(value: string): boolean {
  return ajvAcceptsUri(value) && netUrlAcceptsHost(value);
}

function cutAt(value: string, sep: string): string {
  const i = value.indexOf(sep);
  return i < 0 ? value : value.slice(0, i);
}

// The host rules net/url and santhosh-tekuri add on top of the RFC 3986 grammar
// ajv-formats has already checked.
function netUrlAcceptsHost(value: string): boolean {
  const rest = cutAt(cutAt(value.slice(value.indexOf(':') + 1), '#'), '?');
  if (!rest.startsWith('//')) return true;
  const authority = cutAt(rest.slice(2), '/');
  let host = authority.slice(authority.lastIndexOf('@') + 1);
  if (host.includes('%')) return false;
  if (host.startsWith('[')) return bracketedHostOk(host);
  const colon = host.lastIndexOf(':');
  if (colon >= 0) {
    if (!portOk(host.slice(colon))) return false;
    host = host.slice(0, colon);
  }
  return !host.includes(':');
}

// An IP literal, which net/url parses with net/netip: that rejects every
// IPvFuture literal and any IPv4 octet with a leading zero.
function bracketedHostOk(host: string): boolean {
  const end = host.lastIndexOf(']');
  if (end < 0 || !portOk(host.slice(end + 1))) return false;
  const literal = host.slice(1, end);
  if (literal.startsWith('v') || literal.startsWith('V')) return false;
  const ipv4 = literal.slice(literal.lastIndexOf(':') + 1);
  if (!ipv4.includes('.')) return true;
  return ipv4.split('.').every((octet) => octet.length < 2 || !octet.startsWith('0'));
}

function portOk(colonPort: string): boolean {
  return /^(?::\d*)?$/.test(colonPort);
}
