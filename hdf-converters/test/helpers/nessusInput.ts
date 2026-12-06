/**
 * Builds a snippet of Nessus' own format for a converter's unit tests, so a
 * case states the element under test rather than a copy of the scaffolding
 * around it. Values render verbatim: a test may pass text no number or date
 * parser accepts, and the builder does not judge it.
 *
 * A root CLI command is not a caller. It runs on a real file and, where it
 * emits an HDF document, validates that output through the shipped validators.
 * See dev-docs/adr-0025-converter-test-input-builders.md.
 */

/** One child element of a report item, rendered in the order given. */
export interface NessusElement {
  name: string;
  value: string;
}

/** One report item and the elements it carries. */
export interface NessusItem {
  pluginId: string;
  pluginName: string;
  pluginFamily: string;
  elements: NessusElement[];
}

export interface NessusScanOptions {
  /** Raw HOST_START text; null reports no scan start at all. */
  hostStart?: string | null;
  items: NessusItem[];
}

// A real scan has a start time, so a case that does not care gets one.
const DEFAULT_HOST_START = 'Mon Jan 29 10:00:00 2024';

export function el(name: string, value: string): NessusElement {
  return { name, value };
}

export function item(pluginId: string, ...elements: NessusElement[]): NessusItem {
  return namedItem(pluginId, `Synthetic Finding ${pluginId}`, 'General', ...elements);
}

// Both attributes reach the converter: the family selects a NIST mapping and
// appears in the default description, so a case that cares must say what it
// carries rather than inherit a builder default.
export function namedItem(
  pluginId: string,
  pluginName: string,
  pluginFamily: string,
  ...elements: NessusElement[]
): NessusItem {
  return { pluginId, pluginName, pluginFamily, elements };
}

export function nessusScan(options: NessusScanOptions): string {
  const hostStart =
    options.hostStart === undefined ? DEFAULT_HOST_START : options.hostStart;
  const tag =
    hostStart === null
      ? ''
      : `        <tag name="HOST_START">${hostStart}</tag>\n`;
  const items = options.items
    .map((it) => {
      const elements = it.elements
        .map((e) => `        <${e.name}>${e.value}</${e.name}>\n`)
        .join('');
      return (
        `      <ReportItem port="443" svc_name="www" protocol="tcp" severity="3"` +
        ` pluginID="${it.pluginId}" pluginName="${it.pluginName}"` +
        ` pluginFamily="${it.pluginFamily}">\n${elements}      </ReportItem>\n`
      );
    })
    .join('');
  return `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy>
    <policyName>Synthetic</policyName>
    <Preferences><ServerPreferences/></Preferences>
  </Policy>
  <Report name="Synthetic">
    <ReportHost name="10.0.0.1">
      <HostProperties>
${tag}      </HostProperties>
${items}    </ReportHost>
  </Report>
</NessusClientData_v2>`;
}
