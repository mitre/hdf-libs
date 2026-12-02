import { describe, it, expect } from 'vitest';
import { nessusScan, item, namedItem, el } from './nessusInput.js';

describe('the Nessus input builder', () => {
  it('renders the envelope once', () => {
    const got = nessusScan({ items: [item('999999', el('cvss_base_score', '5.0'))] });
    expect(got.match(/<NessusClientData_v2>/g)).toHaveLength(1);
    expect(got.match(/<\/NessusClientData_v2>/g)).toHaveLength(1);
    expect(got).toContain('pluginID="999999"');
    expect(got).toContain('<cvss_base_score>5.0</cvss_base_score>');
  });

  it.each(['NaN', 'Inf', '', 'not a date', '  6.1  '])(
    'renders %j verbatim',
    (raw) => {
      const got = nessusScan({
        items: [item('999999', el('cvss_temporal_score', raw))],
      });
      expect(got).toContain(`<cvss_temporal_score>${raw}</cvss_temporal_score>`);
    },
  );

  it('keeps element order', () => {
    const got = nessusScan({
      items: [
        item(
          '999999',
          el('cvss_base_score', '5.0'),
          el('epss_score', '0.004'),
          el('epss_percentile', '0.42'),
        ),
      ],
    });
    expect(got.indexOf('cvss_base_score')).toBeLessThan(got.indexOf('epss_score'));
    expect(got.indexOf('epss_score')).toBeLessThan(got.indexOf('epss_percentile'));
  });

  it('has a scan start unless told otherwise', () => {
    expect(nessusScan({ items: [item('1')] })).toContain('HOST_START');
    expect(nessusScan({ hostStart: null, items: [item('1')] })).not.toContain('HOST_START');
    expect(nessusScan({ hostStart: 'not a date', items: [item('1')] })).toContain(
      '<tag name="HOST_START">not a date</tag>',
    );
  });

  it('is deterministic', () => {
    const build = () =>
      nessusScan({ hostStart: 'Mon Jan 29 10:00:00 2024', items: [item('1', el('a', 'b'))] });
    expect(build()).toBe(build());
  });

  it('carries several items under one host', () => {
    const got = nessusScan({ items: [item('111'), item('222')] });
    expect(got.match(/<ReportHost/g)).toHaveLength(1);
    expect(got.match(/<ReportItem/g)).toHaveLength(2);
  });

  // namedItem is what a case uses when the plugin name or family matters to
  // the converter, so both must reach the rendered scan verbatim.
  it('namedItem carries both attributes, item defaults them', () => {
    const got = nessusScan({
      items: [
        namedItem('999999', 'Synthetic Computed Severity Finding', 'Misc.', el('cvss_base_score', '5.0')),
      ],
    });
    expect(got).toContain('pluginID="999999"');
    expect(got).toContain('pluginName="Synthetic Computed Severity Finding"');
    expect(got).toContain('pluginFamily="Misc."');

    const dflt = nessusScan({ items: [item('999999')] });
    expect(dflt).toContain('pluginName="Synthetic Finding 999999"');
    expect(dflt).toContain('pluginFamily="General"');
  });
});
