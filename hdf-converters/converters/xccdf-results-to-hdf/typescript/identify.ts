/**
 * XCCDF identification: the three facts that decide how a document is read.
 * Peer of go/identify.go; both follow ADR-0024 decision 6 and read the cases
 * in shared/xccdf-identify-cases.json.
 */
import { parseXmlWithArrays, xmlRootOffset } from '@mitre/hdf-utilities';
import { validateXmlInput } from '../../../shared/typescript/converterutil.js';

export type XccdfShape = 'benchmark' | 'results' | 'arf';
export type XccdfFamily = 'disa-stig' | 'cis' | 'ssg' | 'unknown';

/** What decides how an XCCDF document is read. */
export interface XccdfIdentity {
  shape: XccdfShape;
  version: string;
  family: XccdfFamily;
}

const XCCDF_11_NS = 'http://checklists.nist.gov/xccdf/1.1';
const XCCDF_12_NS = 'http://checklists.nist.gov/xccdf/1.2';
const ARF_NS = 'http://scap.nist.gov/schema/asset-reporting-format/1.1';
// The XCCDF 1.1.4 schema imports this CIS-hosted namespace for its own
// platform-definitions element, so any publisher's 1.1 document may use it.
const XCCDF_11_PLATFORM_NS = 'http://www.cisecurity.org/xccdf/platform/0.2.3';

/** Thrown when the root is neither an XCCDF Benchmark nor an ARF collection. */
export class NotXccdfError extends Error {
  constructor() {
    super('Input is not an XCCDF or ARF document');
    this.name = 'NotXccdfError';
  }
}

/**
 * The document's extensions.passthrough: `ext` with the identity added under
 * its three keys, in sorted key order as Go's map serialisation writes them.
 */
export function passthroughWithIdentity(ext: Record<string, unknown>, id: XccdfIdentity): Record<string, unknown> {
  const merged: Record<string, unknown> = {
    ...ext,
    benchmarkFamily: id.family,
    documentShape: id.shape,
    xccdfVersion: id.version,
  };
  return Object.fromEntries(Object.entries(merged).sort(([a], [b]) => byCodeUnit(a, b)));
}

/** Orders keys as Go's encoding/json does: by code unit, not by locale. */
function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

const NAMED_ENTITIES: Record<string, string> = {
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  amp: '&',
};

// The shared XML parser runs with processEntities off as XXE defense-in-depth,
// so character references arrive undecoded; Go's encoding/xml decodes them for
// free. STIG fix texts rely on this (an entity-encoded "<partition>" must
// become a real tag before stripHTMLTags can drop it). Only predefined and numeric
// references are decoded; document-defined entities stay untouched. A
// reference to no valid code point becomes U+FFFD, as it does in Go.
export function decodeXmlEntities(s: string): string {
  return s.replace(
    /&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|(lt|gt|quot|apos|amp));/g,
    (match, dec: string | undefined, hex: string | undefined, name: string | undefined) => {
      if (dec !== undefined) return codePointText(Number.parseInt(dec, 10));
      if (hex !== undefined) return codePointText(Number.parseInt(hex, 16));
      return name !== undefined ? NAMED_ENTITIES[name] ?? match : match;
    },
  );
}

function codePointText(n: number): string {
  return n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) ? '\uFFFD' : String.fromCodePoint(n);
}

function xccdfVersionOf(ns: string): string {
  if (ns === XCCDF_11_NS) return '1.1';
  if (ns === XCCDF_12_NS) return '1.2';
  return '';
}

function isXccdfNs(ns: string): boolean {
  return xccdfVersionOf(ns) !== '';
}

/** A namespace CIS defines for its own benchmarks. */
function isCisNamespace(ns: string): boolean {
  if (ns === '' || ns === XCCDF_11_PLATFORM_NS) return false;
  let host: string;
  try {
    host = new URL(ns).hostname.toLowerCase();
  } catch {
    return false;
  }
  return host === 'cisecurity.org' || host.endsWith('.cisecurity.org');
}

/** A github.com URL under ComplianceAsCode, as SSG writes in version/@update. */
function isComplianceAsCodeUrl(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.hostname.toLowerCase() !== 'github.com') return false;
  return url.pathname === '/ComplianceAsCode' || url.pathname.startsWith('/ComplianceAsCode/');
}

interface QName {
  ns: string;
  local: string;
}

type Scope = ReadonlyMap<string, string>;

function splitName(name: string): [prefix: string, local: string] {
  const colon = name.indexOf(':');
  return colon === -1 ? ['', name] : [name.slice(0, colon), name.slice(colon + 1)];
}

function elementName(name: string, scope: Scope): QName {
  const [prefix, local] = splitName(name);
  return { ns: scope.get(prefix) ?? '', local };
}

/** The scope an element opens: its parent's, plus its own declarations. */
function scopeWith(scope: Scope, attrs: Record<string, string>): Scope {
  let next: Map<string, string> | undefined;
  for (const [name, value] of Object.entries(attrs)) {
    if (name !== 'xmlns' && !name.startsWith('xmlns:')) continue;
    next ??= new Map(scope);
    next.set(name === 'xmlns' ? '' : name.slice('xmlns:'.length), value);
  }
  return next ?? scope;
}

/** An element or attribute in a CIS namespace; a declaration alone is not a use. */
function usesCisNamespace(name: QName, attrs: Record<string, string>, scope: Scope): boolean {
  if (isCisNamespace(name.ns)) return true;
  return Object.keys(attrs).some((attr) => {
    const [prefix] = splitName(attr);
    return prefix !== '' && prefix !== 'xmlns' && isCisNamespace(scope.get(prefix) ?? '');
  });
}

// An XML name as Go's encoding/xml accepts it: the characters of its first and second
// tables (XML 1.0 Fourth Edition, Appendix B), generated from that source, so both
// languages refuse the same names. The current XML edition allows more.
const NAME_START =
  String.raw`:A-Z_a-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u0131\u0134-\u013E` +
  String.raw`\u0141-\u0148\u014A-\u017E\u0180-\u01C3\u01CD-\u01F0\u01F4\u01F5` +
  String.raw`\u01FA-\u0217\u0250-\u02A8\u02BB-\u02C1\u0386\u0388-\u038A\u038C` +
  String.raw`\u038E-\u03A1\u03A3-\u03CE\u03D0-\u03D6\u03DA\u03DC\u03DE\u03E0` +
  String.raw`\u03E2-\u03F3\u0401-\u040C\u040E-\u044F\u0451-\u045C\u045E-\u0481` +
  String.raw`\u0490-\u04C4\u04C7\u04C8\u04CB\u04CC\u04D0-\u04EB\u04EE-\u04F5\u04F8` +
  String.raw`\u04F9\u0531-\u0556\u0559\u0561-\u0586\u05D0-\u05EA\u05F0-\u05F2` +
  String.raw`\u0621-\u063A\u0641-\u064A\u0671-\u06B7\u06BA-\u06BE\u06C0-\u06CE` +
  String.raw`\u06D0-\u06D3\u06D5\u06E5\u06E6\u0905-\u0939\u093D\u0958-\u0961` +
  String.raw`\u0985-\u098C\u098F\u0990\u0993-\u09A8\u09AA-\u09B0\u09B2\u09B6-\u09B9` +
  String.raw`\u09DC\u09DD\u09DF-\u09E1\u09F0\u09F1\u0A05-\u0A0A\u0A0F\u0A10` +
  String.raw`\u0A13-\u0A28\u0A2A-\u0A30\u0A32\u0A33\u0A35\u0A36\u0A38\u0A39` +
  String.raw`\u0A59-\u0A5C\u0A5E\u0A72-\u0A74\u0A85-\u0A8B\u0A8D\u0A8F-\u0A91` +
  String.raw`\u0A93-\u0AA8\u0AAA-\u0AB0\u0AB2\u0AB3\u0AB5-\u0AB9\u0ABD\u0AE0` +
  String.raw`\u0B05-\u0B0C\u0B0F\u0B10\u0B13-\u0B28\u0B2A-\u0B30\u0B32\u0B33` +
  String.raw`\u0B36-\u0B39\u0B3D\u0B5C\u0B5D\u0B5F-\u0B61\u0B85-\u0B8A\u0B8E-\u0B90` +
  String.raw`\u0B92-\u0B95\u0B99\u0B9A\u0B9C\u0B9E\u0B9F\u0BA3\u0BA4\u0BA8-\u0BAA` +
  String.raw`\u0BAE-\u0BB5\u0BB7-\u0BB9\u0C05-\u0C0C\u0C0E-\u0C10\u0C12-\u0C28` +
  String.raw`\u0C2A-\u0C33\u0C35-\u0C39\u0C60\u0C61\u0C85-\u0C8C\u0C8E-\u0C90` +
  String.raw`\u0C92-\u0CA8\u0CAA-\u0CB3\u0CB5-\u0CB9\u0CDE\u0CE0\u0CE1\u0D05-\u0D0C` +
  String.raw`\u0D0E-\u0D10\u0D12-\u0D28\u0D2A-\u0D39\u0D60\u0D61\u0E01-\u0E2E\u0E30` +
  String.raw`\u0E32\u0E33\u0E40-\u0E45\u0E81\u0E82\u0E84\u0E87\u0E88\u0E8A\u0E8D` +
  String.raw`\u0E94-\u0E97\u0E99-\u0E9F\u0EA1-\u0EA3\u0EA5\u0EA7\u0EAA\u0EAB\u0EAD` +
  String.raw`\u0EAE\u0EB0\u0EB2\u0EB3\u0EBD\u0EC0-\u0EC4\u0F40-\u0F47\u0F49-\u0F69` +
  String.raw`\u10A0-\u10C5\u10D0-\u10F6\u1100\u1102\u1103\u1105-\u1107\u1109\u110B` +
  String.raw`\u110C\u110E-\u1112\u113C\u113E\u1140\u114C\u114E\u1150\u1154\u1155` +
  String.raw`\u1159\u115F-\u1161\u1163\u1165\u1167\u1169\u116D\u116E\u1172\u1173` +
  String.raw`\u1175\u119E\u11A8\u11AB\u11AE\u11AF\u11B7\u11B8\u11BA\u11BC-\u11C2` +
  String.raw`\u11EB\u11F0\u11F9\u1E00-\u1E9B\u1EA0-\u1EF9\u1F00-\u1F15\u1F18-\u1F1D` +
  String.raw`\u1F20-\u1F45\u1F48-\u1F4D\u1F50-\u1F57\u1F59\u1F5B\u1F5D\u1F5F-\u1F7D` +
  String.raw`\u1F80-\u1FB4\u1FB6-\u1FBC\u1FBE\u1FC2-\u1FC4\u1FC6-\u1FCC\u1FD0-\u1FD3` +
  String.raw`\u1FD6-\u1FDB\u1FE0-\u1FEC\u1FF2-\u1FF4\u1FF6-\u1FFC\u2126\u212A\u212B` +
  String.raw`\u212E\u2180-\u2182\u3007\u3021-\u3029\u3041-\u3094\u30A1-\u30FA` +
  String.raw`\u3105-\u312C\u4E00-\u9FA5\uAC00-\uD7A3`;
const NAME_MORE =
  String.raw`\u002D\u002E0-9\u00B7\u02D0\u02D1\u0300-\u0345\u0360\u0361\u0387` +
  String.raw`\u0483-\u0486\u0591-\u05A1\u05A3-\u05B9\u05BB-\u05BD\u05BF\u05C1\u05C2` +
  String.raw`\u05C4\u0640\u064B-\u0652\u0660-\u0669\u0670\u06D6-\u06E4\u06E7\u06E8` +
  String.raw`\u06EA-\u06ED\u06F0-\u06F9\u0901-\u0903\u093C\u093E-\u094D\u0951-\u0954` +
  String.raw`\u0962\u0963\u0966-\u096F\u0981-\u0983\u09BC\u09BE-\u09C4\u09C7\u09C8` +
  String.raw`\u09CB-\u09CD\u09D7\u09E2\u09E3\u09E6-\u09EF\u0A02\u0A3C\u0A3E-\u0A42` +
  String.raw`\u0A47\u0A48\u0A4B-\u0A4D\u0A66-\u0A71\u0A81-\u0A83\u0ABC\u0ABE-\u0AC5` +
  String.raw`\u0AC7-\u0AC9\u0ACB-\u0ACD\u0AE6-\u0AEF\u0B01-\u0B03\u0B3C\u0B3E-\u0B43` +
  String.raw`\u0B47\u0B48\u0B4B-\u0B4D\u0B56\u0B57\u0B66-\u0B6F\u0B82\u0B83` +
  String.raw`\u0BBE-\u0BC2\u0BC6-\u0BC8\u0BCA-\u0BCD\u0BD7\u0BE7-\u0BEF\u0C01-\u0C03` +
  String.raw`\u0C3E-\u0C44\u0C46-\u0C48\u0C4A-\u0C4D\u0C55\u0C56\u0C66-\u0C6F\u0C82` +
  String.raw`\u0C83\u0CBE-\u0CC4\u0CC6-\u0CC8\u0CCA-\u0CCD\u0CD5\u0CD6\u0CE6-\u0CEF` +
  String.raw`\u0D02\u0D03\u0D3E-\u0D43\u0D46-\u0D48\u0D4A-\u0D4D\u0D57\u0D66-\u0D6F` +
  String.raw`\u0E31\u0E34-\u0E3A\u0E46-\u0E4E\u0E50-\u0E59\u0EB1\u0EB4-\u0EB9\u0EBB` +
  String.raw`\u0EBC\u0EC6\u0EC8-\u0ECD\u0ED0-\u0ED9\u0F18\u0F19\u0F20-\u0F29\u0F35` +
  String.raw`\u0F37\u0F39\u0F3E\u0F3F\u0F71-\u0F84\u0F86-\u0F8B\u0F90-\u0F95\u0F97` +
  String.raw`\u0F99-\u0FAD\u0FB1-\u0FB7\u0FB9\u20D0-\u20DC\u20E1\u3005\u302A-\u302F` +
  String.raw`\u3031-\u3035\u3099\u309A\u309D\u309E\u30FC-\u30FE`;
const NAME = String.raw`[${NAME_START}][${NAME_START}${NAME_MORE}]*`;
const TAG_NAME = new RegExp(String.raw`^<(${NAME})(?=[\s/>])`);
const TAG_ATTR = new RegExp(String.raw`^\s+(${NAME})\s*=\s*(?:"([^"<]*)"|'([^'<]*)')`);
const TAG_CLOSE = /^\s*\/?>/;

/**
 * The root element's namespace and local name. Null when the input has no
 * root element or its start tag is not well-formed.
 */
function rootName(input: string): QName | null {
  const at = xmlRootOffset(input);
  const name = at === -1 ? null : TAG_NAME.exec(input.slice(at, at + 1024));
  if (name === null) return null;
  const attrs: Record<string, string> = {};
  let rest = input.slice(at + name[0].length);
  for (let m = TAG_ATTR.exec(rest); m !== null; m = TAG_ATTR.exec(rest)) {
    attrs[m[1]!] = decodeXmlEntities(m[2] ?? m[3] ?? '');
    rest = rest.slice(m[0].length);
  }
  if (!TAG_CLOSE.test(rest)) return null;
  return elementName(name[1]!, scopeWith(new Map(), attrs));
}

function isXccdfRootName(root: QName | null): root is QName {
  if (root === null) return false;
  return (root.local === 'Benchmark' && isXccdfNs(root.ns)) || (root.local === 'asset-report-collection' && root.ns === ARF_NS);
}

/**
 * Whether the input's root names a document this converter reads: an XCCDF
 * Benchmark or an ARF asset-report-collection, each in its namespace.
 */
export function isXccdfRoot(input: string): boolean {
  return isXccdfRootName(rootName(input));
}

/** The facts the family rules read, gathered in one pass. */
interface Signals {
  benchmarkId: string;
  releaseInfo: boolean;
  vulnInRule: boolean;
  cisNamespace: boolean;
  ssgUpdate: boolean;
}

/** The rules in their signed-off order; two matches are an error, never a guess. */
function familyOf(s: Signals): XccdfFamily {
  const matched: XccdfFamily[] = [];
  if (s.releaseInfo && s.vulnInRule) matched.push('disa-stig');
  if (s.benchmarkId.startsWith('xccdf_org.cisecurity.benchmarks_') || s.benchmarkId.startsWith('cis_') || s.cisNamespace) {
    matched.push('cis');
  }
  if (s.benchmarkId.startsWith('xccdf_org.ssgproject.content_') || s.ssgUpdate) matched.push('ssg');
  if (matched.length > 1) {
    throw new Error(`XCCDF document matches more than one benchmark family: ${matched.join(', ')}`);
  }
  return matched[0] ?? 'unknown';
}

type OrderedNode = Record<string, unknown>;

const CDATA = '#cdata';

/** A node's element name; undefined for text or a processing instruction. */
function tagOf(node: OrderedNode): string | undefined {
  return Object.keys(node).find((key) => key !== ':@' && key !== '#text' && !key.startsWith('?'));
}

/** A text node's characters: references decoded, CDATA kept literal. */
function textOf(node: OrderedNode): string | undefined {
  if (node['#text'] !== undefined) return decodeXmlEntities(String(node['#text']));
  const cdata = node[CDATA] as OrderedNode[] | undefined;
  return cdata?.map((part) => String(part['#text'] ?? '')).join('');
}

/** The state of the single pass over the document. */
class IdentifyScan {
  readonly signals: Signals = { benchmarkId: '', releaseInfo: false, vulnInRule: false, cisNamespace: false, ssgUpdate: false };
  benchmarkNs = '';
  testResultNs = '';
  childResult = false;
  private inBenchmark = false;
  private description: string[] | null = null;

  walk(nodes: OrderedNode[], scope: Scope, parent: 'benchmark' | 'rule' | 'other'): void {
    for (const node of nodes) {
      const text = textOf(node);
      const tag = text === undefined ? tagOf(node) : undefined;
      if (tag === undefined) {
        if (this.description !== null && text !== undefined) this.description.push(text);
        continue;
      }
      this.element(tag, node, scope, parent);
    }
  }

  private element(tag: string, node: OrderedNode, outer: Scope, parent: 'benchmark' | 'rule' | 'other'): void {
    const attrs = (node[':@'] ?? {}) as Record<string, string>;
    const scope = scopeWith(outer, attrs);
    const name = elementName(tag, scope);
    const children = node[tag] as OrderedNode[];

    if (isXccdfNs(name.ns) && name.local === 'TestResult' && this.testResultNs === '') this.testResultNs = name.ns;

    if (!this.inBenchmark) {
      if (name.local === 'Benchmark' && isXccdfNs(name.ns) && this.benchmarkNs === '') {
        this.benchmarkNs = name.ns;
        this.signals.benchmarkId = attrs['id'] ?? '';
        this.inBenchmark = true;
        this.walk(children, scope, 'benchmark');
        this.inBenchmark = false;
        return;
      }
      this.walk(children, scope, 'other');
      return;
    }

    if (usesCisNamespace(name, attrs, scope)) this.signals.cisNamespace = true;
    if (this.description !== null && name.local === 'VulnDiscussion') this.signals.vulnInRule = true;
    const opensDescription = this.opensDescription(name, parent);
    if (opensDescription) this.description = [];
    this.walk(children, scope, this.enter(name, attrs, parent));
    if (opensDescription) this.endDescription();
  }

  /** A Rule's own description, in the Benchmark's namespace. */
  private opensDescription(name: QName, parent: 'benchmark' | 'rule' | 'other'): boolean {
    return name.ns === this.benchmarkNs && name.local === 'description' && parent === 'rule' && this.description === null;
  }

  /** Records an element's signals and returns what its children are under. */
  private enter(name: QName, attrs: Record<string, string>, parent: 'benchmark' | 'rule' | 'other'): 'rule' | 'other' {
    if (name.ns !== this.benchmarkNs) return 'other';
    if (parent === 'benchmark') {
      if (name.local === 'TestResult') this.childResult = true;
      if (name.local === 'plain-text' && attrs['id'] === 'release-info') this.signals.releaseInfo = true;
      if (name.local === 'version' && isComplianceAsCodeUrl(attrs['update'] ?? '')) this.signals.ssgUpdate = true;
    }
    return name.local === 'Rule' ? 'rule' : 'other';
  }

  private endDescription(): void {
    const text = (this.description ?? []).join('');
    if (text.includes('<VulnDiscussion>')) this.signals.vulnInRule = true;
    this.description = null;
  }
}

/**
 * Read a document's shape, XCCDF version and benchmark family in one pass,
 * without converting it. Every entry point decides those three here.
 */
export function identifyXccdf(input: string): XccdfIdentity {
  if (!input || !input.trim()) {
    throw new Error('Empty input');
  }
  validateXmlInput(input, 'xccdf');
  const root = rootName(input);
  if (!isXccdfRootName(root)) {
    throw new NotXccdfError();
  }

  const nodes = parseXmlWithArrays(input, [], {
    preserveOrder: true,
    removeNSPrefix: false,
    trimValues: false,
    cdataPropName: CDATA,
    attributeValueProcessor: (_name: string, value: string): string => decodeXmlEntities(value),
  }) as unknown as OrderedNode[];
  const scan = new IdentifyScan();
  scan.walk(nodes, new Map(), 'other');

  const family = familyOf(scan.signals);
  const version = xccdfVersionOf(scan.benchmarkNs);
  if (root.local !== 'Benchmark') {
    return { shape: 'arf', version: version || xccdfVersionOf(scan.testResultNs), family };
  }
  return { shape: scan.childResult ? 'results' : 'benchmark', version, family };
}
