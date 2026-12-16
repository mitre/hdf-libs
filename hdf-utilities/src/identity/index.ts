/**
 * Deterministic component identity (RFC 9562 UUIDv5). A component's id is
 * v5(seed, its identity key), where the seed is a system UUID issued elsewhere, an
 * issuer's namespace, or DEFAULT_IDENTITY_NAMESPACE. go/identity.go is the Go peer;
 * both are pinned by ../testdata/identity-cases.json.
 */
import { canonicalIp, canonicalPrefix } from './ip.js';

/** The RFC 9562 §6.6 namespaces names are hashed under. */
export const NAMESPACE_DNS = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';
export const NAMESPACE_URL = '6ba7b811-9dad-11d1-80b4-00c04fd430c8';

/**
 * Seeds component ids when no system UUID or issuer is given:
 * v5(NAMESPACE_URL, "https://mitre.github.io/hdf-libs/hdf-cli"). Changing it
 * re-identifies every component derived without a seed.
 */
export const DEFAULT_IDENTITY_NAMESPACE = 'd2bc4859-08fe-56ed-8e64-ab29ead9f28f';

const UUID_SHAPE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;

/**
 * Accepts an RFC 9562 UUID of any version 1–8 with the RFC variant, with or without
 * a urn:uuid: prefix and in either case, and returns it lowercased with its version.
 * Throws on anything else, including the Nil and Max UUIDs, which identify nothing.
 */
export function parseUuid(s: string): { uuid: string; version: number } {
  const v = s.length > 9 && s.slice(0, 9).toLowerCase() === 'urn:uuid:' ? s.slice(9) : s;
  if (!UUID_SHAPE.test(v)) {
    throw new Error(`${JSON.stringify(s)} is not a UUID (8-4-4-4-12 hexadecimal digits)`);
  }
  const uuid = v.toLowerCase();
  if (uuid === '00000000-0000-0000-0000-000000000000') {
    throw new Error(`${JSON.stringify(s)} is the Nil UUID, which identifies nothing`);
  }
  if (uuid === 'ffffffff-ffff-ffff-ffff-ffffffffffff') {
    throw new Error(`${JSON.stringify(s)} is the Max UUID, which identifies nothing`);
  }
  const variant = variantName(Number.parseInt(uuid.charAt(19), 16));
  if (variant !== undefined) {
    throw new Error(`${JSON.stringify(s)} carries the ${variant}, not the RFC 9562 variant (10xx)`);
  }
  const version = Number.parseInt(uuid[14]!, 16);
  if (version < 1 || version > 8) {
    throw new Error(`${JSON.stringify(s)} has version ${version}, which RFC 9562 does not define`);
  }
  return { uuid, version };
}

/** Names the variant whose leading bits d carries, or undefined for RFC 9562's 10xx. */
function variantName(d: number): string | undefined {
  if ((d & 0x8) === 0) return 'NCS variant (0xxx)';
  if ((d & 0xc) === 0x8) return undefined;
  if ((d & 0xe) === 0xc) return 'Microsoft variant (110x)';
  return 'reserved variant (111x)';
}

/** RFC 9562 §5.5: v5 of name (its UTF-8 bytes) under namespace. */
export async function deriveUuidV5(namespace: string, name: string): Promise<string> {
  let ns: string;
  try {
    ns = parseUuid(namespace).uuid;
  } catch (err) {
    throw new Error(`namespace: ${err instanceof Error ? err.message : String(err)}`);
  }
  const hex = ns.replace(/-/g, '');
  const nsBytes = Uint8Array.from({ length: 16 }, (_, i) => Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16));
  const nameBytes = new TextEncoder().encode(name);
  const input = new Uint8Array(nsBytes.length + nameBytes.length);
  input.set(nsBytes);
  input.set(nameBytes, nsBytes.length);
  const b = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-1', input)).slice(0, 16);
  b[6] = (b[6]! & 0x0f) | 0x50;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const x = Array.from(b, (n) => n.toString(16).padStart(2, '0')).join('');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

const HOST_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const LEADING_WEB_SCHEME = /^https?:\/\//i;

/**
 * Reduces an issuer to a bare lowercase host: a leading http:// or https:// and a
 * trailing "/" or "." are dropped; anything else that is not a host is refused.
 */
export function canonicalIssuer(s: string): string {
  let h = s;
  h = h.replace(LEADING_WEB_SCHEME, '');
  if (h.endsWith('/')) h = h.slice(0, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  h = h.toLowerCase();
  if (h === '' || h.length > 253 || !h.split('.').every((label) => HOST_LABEL.test(label))) {
    throw new Error(
      `issuer ${JSON.stringify(s)} is not a bare host; give it as emass.usaf.gov, without a path, port or query`,
    );
  }
  return h;
}

/** v5(NAMESPACE_DNS, the canonical issuer host): the namespace targets hash under. */
export async function issuerNamespace(issuer: string): Promise<string> {
  return deriveUuidV5(NAMESPACE_DNS, canonicalIssuer(issuer));
}

/**
 * A component's id as v5(seed, its identity key), or undefined when it carries none
 * of its type's identity fields; a name alone never derives an id.
 */
export async function componentUuid(
  seed: string,
  component: Record<string, unknown>,
): Promise<string | undefined> {
  try {
    parseUuid(seed);
  } catch (err) {
    throw new Error(`seed: ${err instanceof Error ? err.message : String(err)}`);
  }
  const key = componentIdentityKey(component);
  return key === undefined ? undefined : deriveUuidV5(seed, key);
}

type Pair = [field: string, value: string];
type Rule = (c: Record<string, unknown>) => Pair[] | undefined;
type FieldRule = (c: Record<string, unknown>) => Pair | undefined;

const same = (s: string): string => s;
const lower = (s: string): string => s.toLowerCase();
const hostName = (s: string): string => (s.endsWith('.') ? s.slice(0, -1) : s).toLowerCase();

/** Reads a non-empty string field; a normalizer giving '' or undefined rejects it. */
function norm(field: string, normalize: (s: string) => string | undefined): FieldRule {
  return (c) => {
    const s = c[field];
    if (typeof s !== 'string' || s === '') return undefined;
    const v = normalize(s);
    return v ? [field, v] : undefined;
  };
}

function fields(...rules: FieldRule[]): Rule {
  return (c) => {
    const pairs: Pair[] = [];
    for (const r of rules) {
      const p = r(c);
      if (!p) return undefined;
      pairs.push(p);
    }
    return pairs;
  };
}

const port: FieldRule = (c) => {
  const v = c['port'];
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 ? ['port', String(v)] : undefined;
};

const imageReference: Rule = (c) => {
  let repo = typeof c['repository'] === 'string' ? c['repository'] : '';
  if (repo === '') return undefined;
  let registry = typeof c['registry'] === 'string' ? c['registry'].toLowerCase() : '';
  if (registry === '') registry = 'docker.io';
  if (registry === 'docker.io' && !repo.includes('/')) repo = `library/${repo}`;
  const tag = typeof c['tag'] === 'string' && c['tag'] !== '' ? c['tag'] : 'latest';
  return [['registry', registry], ['repository', repo], ['tag', tag]];
};

/** An SBOM names an image by its purl when it records no image id or repository. */
const externalPurl: Rule = (c) => {
  const ext = c['externalIds'];
  const purl = ext && typeof ext === 'object' ? (ext as Record<string, unknown>)['purl'] : undefined;
  return typeof purl === 'string' && purl !== '' ? [['purl', purl]] : undefined;
};

const URL_PARTS = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)(.*)$/;
const DEFAULT_PORTS: Record<string, string> = { http: '80', https: '443', ssh: '22', git: '9418' };

/**
 * Lowercases a URL's scheme and host, drops a default port and a trailing slash, and
 * for a repository a trailing .git. A value that is not scheme://… is kept as given.
 */
function canonicalUrl(s: string, repository: boolean): string {
  const m = URL_PARTS.exec(s);
  if (!m) return s;
  const scheme = m[1]!.toLowerCase();
  const authority = m[2]!;
  let rest = m[3]!;
  const hostport = authority.slice(authority.lastIndexOf('@') + 1);
  let host = hostport;
  let p = '';
  if (hostport.startsWith('[')) {
    const close = hostport.indexOf(']');
    if (close >= 0) {
      host = hostport.slice(0, close + 1);
      p = hostport.slice(close + 1).replace(/^:/, '');
    }
  } else {
    const colon = hostport.lastIndexOf(':');
    if (colon >= 0) [host, p] = [hostport.slice(0, colon), hostport.slice(colon + 1)];
  }
  host = host.toLowerCase();
  if (p !== '' && p !== DEFAULT_PORTS[scheme]) host += `:${p}`;
  if (!/[?#]/.test(rest)) {
    if (rest.endsWith('/')) rest = rest.slice(0, -1);
    if (repository && rest.endsWith('.git')) rest = rest.slice(0, -4);
  }
  return `${scheme}://${host}${rest}`;
}

/** Per component type, the ways to identify it, most specific first. */
const IDENTITY_RULES: Record<string, Rule[]> = {
  host: [fields(norm('fqdn', hostName)), fields(norm('hostname', hostName)), fields(norm('ipAddress', canonicalIp))],
  containerImage: [fields(norm('imageId', lower)), imageReference, externalPurl],
  containerInstance: [fields(norm('containerId', lower))],
  cloudAccount: [fields(norm('provider', lower), norm('accountId', same))],
  cloudResource: [fields(norm('arn', same)), fields(norm('provider', lower), norm('resourceId', same))],
  repository: [fields(norm('url', (s) => canonicalUrl(s, true)))],
  application: [fields(norm('url', (s) => canonicalUrl(s, false)))],
  artifact: [fields(norm('packageManager', lower), norm('packageName', same), norm('version', same))],
  database: [fields(norm('host', hostName), port, norm('engine', lower))],
  network: [fields(norm('cidr', canonicalPrefix))],
  aiModel: [fields(norm('modelId', same), norm('version', same))],
  dataset: [fields(norm('datasetId', same), norm('version', same))],
  containerPlatform: [fields(norm('clusterName', same), norm('namespace', same))],
};

const escapeValue = (s: string): string =>
  s.replace(/%/g, '%25').replace(/&/g, '%26').replace(/=/g, '%3D');

/**
 * The name a component's id is derived from: <type>:<field>=<value>, fields joined
 * by "&", values with %, & and = escaped. Undefined when the component carries none
 * of its type's identity fields.
 */
export function componentIdentityKey(component: Record<string, unknown>): string | undefined {
  const kind = typeof component['type'] === 'string' ? component['type'] : '';
  for (const rule of Object.prototype.hasOwnProperty.call(IDENTITY_RULES, kind) ? IDENTITY_RULES[kind]! : []) {
    const pairs = rule(component);
    if (pairs) return `${kind}:${pairs.map(([f, v]) => `${f}=${escapeValue(v)}`).join('&')}`;
  }
  return undefined;
}
