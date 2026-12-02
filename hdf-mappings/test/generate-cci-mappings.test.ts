import { describe, it, expect } from 'vitest';
// Exported by the generator so parsing is testable without DISA's CCI list.
import { parseCciList } from '../scripts/generate-cci-mappings.mjs';

const ref = (version: string, index: string): string =>
  `<reference creator="NIST" title="NIST SP 800-53" version="${version}" location="https://csrc.nist.gov" index="${index}" />`;

const list = (items: Record<string, string[]>): string =>
  `<?xml version="1.0" encoding="utf-8"?>
<cci_list><metadata><version>2025-01-23</version></metadata><cci_items>
${Object.entries(items)
  .map(
    ([id, refs]) =>
      `<cci_item id="${id}"><status>draft</status><definition>def</definition><references>${refs.join('')}</references></cci_item>`
  )
  .join('\n')}
</cci_items></cci_list>`;

describe('parseCciList Rev 3 fallback', () => {
  it.each([
    ['a well-formed reference as published', 'AC-2 a', ['AC-2 a']],
    ['a lead followed by a space keeps its enhancement', 'MA-2 (1) A', ['MA-2 (1)']],
    ['a lead with no enhancement', 'AC-2 A', ['AC-2']],
    ['an enhancement followed directly by a statement part', 'SC-7 (5)(a)', ['SC-7 (5)']],
  ])('%s: %s', (_, index, want) => {
    const { table, rejected } = parseCciList(list({ 'CCI-000001': [ref('3', index)] }));
    expect(table['CCI-000001']?.nist).toEqual({ '3': want });
    expect(rejected).toEqual([]);
  });

  it('rejects a Rev 3 reference with no control lead', () => {
    const { table, rejected } = parseCciList(list({ 'CCI-000001': [ref('3', 'SC-7(5) a')] }));
    expect(table['CCI-000001']?.nist).toEqual({});
    expect(rejected).toEqual(['CCI-000001 Rev 3: "SC-7(5) a"']);
  });

  it('records a reduced Rev 3 reference', () => {
    const { reduced } = parseCciList(list({ 'CCI-000001': [ref('3', 'MA-2 (1) A')] }));
    expect(reduced).toEqual(['CCI-000001 Rev 3: "MA-2 (1) A" kept as "MA-2 (1)"']);
  });

  it('drops Rev 3 for an item with a later reference, without reporting it', () => {
    const { table, rejected, reduced } = parseCciList(
      list({ 'CCI-000001': [ref('3', 'MA-2 (1) A'), ref('3', 'bogus'), ref('4', 'MA-2 (1)')] })
    );
    expect(table['CCI-000001']?.nist).toEqual({ '4': ['MA-2 (1)'] });
    expect(rejected).toEqual([]);
    expect(reduced).toEqual([]);
  });

  it('keeps Rev 3 when the only later reference is rejected', () => {
    const { table, rejected } = parseCciList(list({ 'CCI-000001': [ref('4', 'bogus'), ref('3', 'AC-2 a')] }));
    expect(table['CCI-000001']?.nist).toEqual({ '3': ['AC-2 a'] });
    expect(rejected).toEqual(['CCI-000001 Rev 4: "bogus"']);
  });
});
