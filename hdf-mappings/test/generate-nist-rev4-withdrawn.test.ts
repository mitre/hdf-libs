import { describe, it, expect } from 'vitest';
// Exported by the generator so parsing is testable without NIST's Rev 4 catalog.
import { parseWithdrawn } from '../scripts/generate-nist-rev4-withdrawn.mjs';

const catalog = (...controls: string[]): string =>
  `<?xml version="1.0" encoding="UTF-8"?>
<controls:controls xmlns:controls="http://scap.nist.gov/schema/sp800-53/feed/2.0">
${controls.join('\n')}
</controls:controls>`;

const control = (number: string, body = '', enhancements: string[] = []): string =>
  `<controls:control><family>ACCESS CONTROL</family><number>${number}</number><title>T</title>${body}` +
  (enhancements.length ? `<control-enhancements>${enhancements.join('')}</control-enhancements>` : '') +
  '</controls:control>';

const enhancement = (number: string, body = ''): string =>
  `<control-enhancement><number>${number}</number><title>T</title>${body}</control-enhancement>`;

const withdrawn = (...targets: string[]): string =>
  `<withdrawn>${targets.map((t) => `<incorporated-into>${t}</incorporated-into>`).join('')}</withdrawn>`;

describe('parseWithdrawn', () => {
  it('reads a withdrawn control with its successors', () => {
    const { withdrawn: w, skipped } = parseWithdrawn(
      catalog(control('AC-2'), control('AC-13', withdrawn('AC-2', 'AU-6')))
    );
    expect(w).toEqual({ 'AC-13': ['AC-2', 'AU-6'] });
    expect(skipped).toEqual([]);
  });

  it('reads a withdrawn enhancement in compact spelling, not its parent', () => {
    const { withdrawn: w } = parseWithdrawn(
      catalog(control('AC-17', '', [enhancement('AC-17 (1)'), enhancement('AC-17 (8)', withdrawn('CM-7'))]))
    );
    expect(w).toEqual({ 'AC-17(8)': ['CM-7'] });
  });

  it('collapses a repeated successor', () => {
    const { withdrawn: w } = parseWithdrawn(catalog(control('AC-15', withdrawn('MP-3', 'MP-3'))));
    expect(w).toEqual({ 'AC-15': ['MP-3'] });
  });

  it('leaves out and reports a target that is not a control', () => {
    const { withdrawn: w, skipped } = parseWithdrawn(
      catalog(control('CP-10', '', [enhancement('CP-10 (3)', withdrawn('Addressed through tailoring procedures.'))]))
    );
    expect(w).toEqual({ 'CP-10(3)': [] });
    expect(skipped).toEqual(['CP-10 (3): "Addressed through tailoring procedures."']);
  });

  it('fails on a target that is itself withdrawn', () => {
    expect(() =>
      parseWithdrawn(catalog(control('AC-13', withdrawn('AC-15')), control('AC-15', withdrawn('MP-3'))))
    ).toThrow('AC-13: incorporated into withdrawn AC-15');
  });

  it('fails on a withdrawn element it could not attribute', () => {
    expect(() => parseWithdrawn(catalog(`<controls:control>${withdrawn('AC-2')}</controls:control>`))).toThrow(
      'parsed 0 withdrawn items of 1'
    );
  });

  it('fails on a withdrawn item that is not a control identifier', () => {
    expect(() => parseWithdrawn(catalog(control('AC-13a', withdrawn('AC-2'))))).toThrow(
      'withdrawn item is not a control identifier: AC-13a'
    );
  });

  it('fails on an item withdrawn twice', () => {
    expect(() =>
      parseWithdrawn(catalog(control('AC-13', withdrawn('AC-2')), control('AC-13', withdrawn('AU-6'))))
    ).toThrow('AC-13: withdrawn twice');
  });
});
