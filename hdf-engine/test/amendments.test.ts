import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import { computeEffectiveStatus } from '@mitre/hdf-utilities';
import {
  countAmendmentGroups,
  countAmendments,
  countBaselineAmendments,
  DEFAULT_EXPIRING_WITHIN_DAYS,
  filter,
  governingAmendmentType,
  overrideInputs,
  statusAmendmentType,
  type AmendmentCounts,
} from '../src/index.js';
import { DISPOSITION_VALUES } from '../src/query.js';

// The same table go/amendments_test.go reads, so the two counters are held to one
// contract. 'now' and 'expiringDays' are injected, so no expectation here moves
// with the wall clock.
interface AmendmentCountsCases {
  now: string;
  expiringDays: number;
  fixture: HDFResults;
  want: { document: AmendmentCounts; baselines: Record<string, AmendmentCounts> };
  edgeCases: { name: string; now: string; expiringDays: number; fixture: HDFResults; want: AmendmentCounts }[];
}

const table = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'amendment-counts-cases.json'), 'utf-8')
) as AmendmentCountsCases;

// Effective status as of the injected instant. Mirrors statusAt in
// go/amendments_test.go.
function statusAt(now: string): (req: EvaluatedRequirement) => string {
  return (req) =>
    computeEffectiveStatus(
      {
        impact: req.impact,
        overrides: overrideInputs(req),
        resultStatuses: (req.results ?? []).map((r) => String(r.status)),
      },
      now
    );
}

describe('countAmendments (parity with go/amendments.go)', () => {
  it('counts the document by type, raw vs effective and lifecycle', () => {
    const got = countAmendments(table.fixture, statusAt(table.now), table.now, table.expiringDays);
    expect(got).toEqual(table.want.document);
  });

  it('serializes with the same key order as the Go wire shape', () => {
    const got = countAmendments(table.fixture, statusAt(table.now), table.now, table.expiringDays);
    expect(Object.keys(got)).toEqual(['applied', 'byType', 'byEffectiveStatus', 'expired', 'expiringWithin', 'rawCompliance']);
  });

  it.each(table.fixture.baselines.map((b) => [b.name, b] as const))('counts baseline %s on its own', (name, baseline) => {
    const got = countBaselineAmendments(baseline, statusAt(table.now), table.now, table.expiringDays);
    expect(got).toEqual(table.want.baselines[name]);
  });

  it.each(table.edgeCases.map((c) => [c.name, c] as const))('counts edge case %s', (_name, c) => {
    const got = countAmendments(c.fixture, statusAt(c.now), c.now, c.expiringDays);
    expect(got).toEqual(c.want);
  });

  it('matches what the disposition filter selects, type by type', () => {
    const got = countAmendments(table.fixture, statusAt(table.now), table.now, table.expiringDays);
    expect(Object.keys(got.byType).length).toBeGreaterThan(0);
    for (const kind of DISPOSITION_VALUES) {
      const matches = filter(table.fixture, { disposition: [kind], now: table.now });
      expect(got.byType[kind] ?? 0, `disposition ${kind}`).toBe(matches.length);
    }
  });

  it('gives an empty document empty maps', () => {
    const got = countAmendments({ ...table.fixture, baselines: [] }, statusAt(table.now), table.now, 30);
    expect(got).toEqual({
      applied: 0,
      byType: {},
      byEffectiveStatus: {},
      expired: 0,
      expiringWithin: { days: 30, count: 0 },
      rawCompliance: 0,
    });
  });

  it('counts nothing expiring for a negative window', () => {
    const got = countAmendments(table.fixture, statusAt(table.now), table.now, -5);
    expect(got.expiringWithin).toEqual({ days: 0, count: 0 });
  });

  it('counts every requirement under an empty status when no resolver is given', () => {
    const got = countAmendments(table.fixture, undefined, table.now, table.expiringDays);
    expect(got.applied).toBe(10);
    expect(got.byEffectiveStatus['']?.total).toBe(13);
  });
});

describe('countAmendments without a reference', () => {
  // The window edges and the never-expiring entry are dropped so the expectation is
  // a handful of clock-proof facts: one 2020 lapse and two POA&Ms in force until 2099.
  it('judges against now', () => {
    const clockProof = new Set(['B-WAIVER-LAPSED', 'B-POAMS-ARRAY']);
    const [a, b] = table.fixture.baselines;
    if (!a || !b) throw new Error('the case table must carry two baselines');
    const doc = {
      ...table.fixture,
      baselines: [a, { ...b, requirements: b.requirements.filter((r) => clockProof.has(r.id)) }],
    };
    const got = countAmendments(doc, undefined, undefined, 0);
    expect(got.expired).toBe(1);
    expect(got.byType['poam']).toBe(2);
    expect(got.applied).toBe(4);
  });
});

// Mirrors TestCountAmendments_WindowIsTwentyFourHourDaysAcrossDST: the window is
// days of 24 hours, so 30 days from 2099-03-01T00:00-05:00 (New York, daylight time
// starting 2099-03-08) end at 05:00Z on 2099-03-31 and a 04:30Z deadline is inside.
describe('countAmendments expiring window across a DST change', () => {
  it('counts days of 24 hours', () => {
    const [a] = table.fixture.baselines;
    if (!a) throw new Error('the case table must carry a baseline');
    const base = a.requirements[0];
    if (!base) throw new Error('baseline-a must carry a requirement');
    const req = {
      ...base,
      statusOverrides: [
        {
          type: 'waiver' as const,
          status: 'passed' as const,
          reason: 'test',
          appliedBy: { type: 'simple' as const, identifier: 'test' },
          appliedAt: '2099-01-01T00:00:00Z',
          expiresAt: '2099-03-31T04:30:00Z',
        },
      ],
    };
    const doc = { ...table.fixture, baselines: [{ ...a, requirements: [req] }] };
    const got = countAmendments(doc, undefined, '2099-03-01T00:00:00-05:00', 30);
    expect(got.expiringWithin.count).toBe(1);
  });
});

// Go cannot decode either document below, since its POA&M dates are typed time.Time,
// so these have no row in the shared table. TypeScript reads POA&M dates the way it
// reads override dates: zone-less as UTC, unparseable as absent.
describe('countAmendments POA&M dates Go would refuse to decode', () => {
  const [a] = table.fixture.baselines;
  const base = a?.requirements[0];
  if (!a || !base) throw new Error('the case table must carry a requirement');
  const plan = (appliedAt: string, expiresAt: string) => ({
    type: 'remediation' as const,
    explanation: 'remediation scheduled',
    appliedBy: { type: 'simple' as const, identifier: 'test' },
    appliedAt,
    expiresAt,
  });
  const docWith = (req: EvaluatedRequirement) => ({ ...table.fixture, baselines: [{ ...a, requirements: [req] }] });

  it('reads a zone-less appliedAt as UTC, not host-local', () => {
    const saved = process.env['TZ'];
    process.env['TZ'] = 'Asia/Tokyo';
    try {
      // Host-local, 03:00 in Tokyo is 18:00Z the day before, older than the waiver.
      expect(new Date('2099-06-01T03:00:00').toISOString()).toBe('2099-05-31T18:00:00.000Z');
      const req = {
        ...base,
        statusOverrides: [{ ...base.statusOverrides![0]!, appliedAt: '2099-06-01T02:00:00Z' }],
        poams: [plan('2099-06-01T03:00:00', '2099-12-31T00:00:00Z')],
      };
      const got = countAmendments(docWith(req), undefined, table.now, table.expiringDays);
      expect(got.byType).toEqual({ poam: 1 });
    } finally {
      if (saved === undefined) delete process.env['TZ'];
      else process.env['TZ'] = saved;
    }
  });

  it('reads unparseable dates as absent instead of throwing', () => {
    const req = { ...base, statusOverrides: [], poams: [plan('not a date', 'not a date either')] };
    const got = countAmendments(docWith(req), undefined, table.now, table.expiringDays);
    expect(got).toMatchObject({ applied: 1, byType: { poam: 1 }, expired: 0, expiringWithin: { count: 0 } });
  });
});

// Mirrors TestGoverningAmendmentType_* in go/amendments_test.go.
describe('governingAmendmentType', () => {
  it('is what the disposition filter selects each requirement under', () => {
    const want = new Map<string, string>();
    for (const kind of DISPOSITION_VALUES) {
      for (const m of filter(table.fixture, { disposition: [kind], now: table.now })) want.set(`${m.baseline}/${m.id}`, kind);
    }
    expect(want.size).toBeGreaterThan(0);
    let governed = 0;
    for (const b of table.fixture.baselines) {
      for (const req of b.requirements) {
        const got = governingAmendmentType(req, table.now);
        expect(got, req.id).toBe(want.get(`${b.name}/${req.id}`) ?? '');
        if (got !== '') governed++;
      }
    }
    expect(governed).toBe(10);
  });

  it('judges against now without a reference', () => {
    const byId = new Map(table.fixture.baselines[1]?.requirements.map((r) => [r.id, r]));
    const lapsed = byId.get('B-WAIVER-LAPSED');
    const poams = byId.get('B-POAMS-ARRAY');
    if (!lapsed || !poams) throw new Error('the case table must carry both requirements');
    expect(governingAmendmentType(lapsed)).toBe('');
    expect(governingAmendmentType(poams)).toBe('poam');
  });
});

// Mirrors TestStatusAmendmentType_* in go/amendments_test.go.
describe('statusAmendmentType', () => {
  const byId = new Map(table.fixture.baselines.flatMap((b) => b.requirements.map((r) => [r.id, r] as const)));
  const req = (id: string): EvaluatedRequirement => {
    const found = byId.get(id);
    if (!found) throw new Error(`the case table must carry ${id}`);
    return found;
  };

  it('is what the status breakdown counts', () => {
    const got: Record<string, Record<string, number>> = {};
    for (const r of byId.values()) {
      const kind = statusAmendmentType(r, table.now);
      if (kind === '') continue;
      const bucket = (got[statusAt(table.now)(r)] ??= {});
      bucket[kind] = (bucket[kind] ?? 0) + 1;
    }
    for (const [status, bucket] of Object.entries(table.want.document.byEffectiveStatus)) {
      if (Object.keys(bucket.byType).length > 0) expect(got[status], status).toEqual(bucket.byType);
    }
  });

  it('credits the override that set the status, not a newer entry that sets none', () => {
    const adjusted = req('B-WAIVED-THEN-ADJUSTED');
    expect(governingAmendmentType(adjusted, table.now)).toBe('riskAdjustment');
    expect(statusAmendmentType(adjusted, table.now)).toBe('waiver');

    const fp = req('A-FALSE-POSITIVE');
    const applied = String(fp.statusOverrides?.[0]?.appliedAt);
    const planned: EvaluatedRequirement = {
      ...fp,
      poams: [
        {
          type: 'remediation',
          explanation: 'remediation scheduled',
          appliedBy: { type: 'simple', identifier: 'test' },
          appliedAt: new Date(Date.parse(applied) + 24 * 60 * 60 * 1000).toISOString(),
          expiresAt: '2099-12-31T00:00:00Z',
        },
      ],
    };
    expect(governingAmendmentType(planned, table.now)).toBe('poam');
    expect(statusAmendmentType(planned, table.now)).toBe('falsePositive');

    // Nothing set the status, so the governing amendment keeps the credit.
    expect(statusAmendmentType(req('B-POAMS-ARRAY'), table.now)).toBe('poam');
    expect(statusAmendmentType(req('B-WAIVER-LAPSED'), table.now)).toBe('');
    expect(statusAmendmentType(req('A-NOT-APPLICABLE'), table.now)).toBe('');
  });

  it('judges against now without a reference', () => {
    expect(statusAmendmentType(req('B-WAIVER-LAPSED'))).toBe('');
    expect(statusAmendmentType(req('B-WAIVED-THEN-ADJUSTED'))).toBe('waiver');
  });
});

// Mirrors TestCountAmendmentGroups_* in go/amendments_test.go.
describe('countAmendmentGroups', () => {
  it('is the document counted whole when every group shares one instant', () => {
    const groups = table.fixture.baselines.map((b) => ({ baselines: [b], statusOf: statusAt(table.now), now: table.now }));
    expect(countAmendmentGroups(groups, table.expiringDays)).toEqual(
      countAmendments(table.fixture, statusAt(table.now), table.now, table.expiringDays)
    );
  });

  it('counts each group as of its own instant, and raw compliance over all of them', () => {
    const later = new Date(Date.parse(table.now) + 45 * 24 * 60 * 60 * 1000).toISOString();
    const [a, b] = table.fixture.baselines;
    if (!a || !b) throw new Error('the case table must carry two baselines');
    const got = countAmendmentGroups(
      [
        { baselines: [a], statusOf: statusAt(table.now), now: table.now },
        { baselines: [b], statusOf: statusAt(later), now: later },
      ],
      table.expiringDays
    );
    const ga = countBaselineAmendments(a, statusAt(table.now), table.now, table.expiringDays);
    const gb = countBaselineAmendments(b, statusAt(later), later, table.expiringDays);
    expect(got.applied).toBe(ga.applied + gb.applied);
    expect(got.expired).toBe(ga.expired + gb.expired);
    expect(got.expiringWithin.count).toBe(ga.expiringWithin.count + gb.expiringWithin.count);
    for (const kind of Object.keys(got.byType)) {
      expect(got.byType[kind], kind).toBe((ga.byType[kind] ?? 0) + (gb.byType[kind] ?? 0));
    }
    expect(gb.expired).toBeGreaterThan(countBaselineAmendments(b, statusAt(table.now), table.now, table.expiringDays).expired);
    expect(got.rawCompliance).toBeCloseTo(countAmendments(table.fixture, undefined, table.now, 0).rawCompliance, 9);
  });
});

describe('DEFAULT_EXPIRING_WITHIN_DAYS', () => {
  it('is 30, as in Go', () => {
    expect(DEFAULT_EXPIRING_WITHIN_DAYS).toBe(30);
  });
});
