import { describe, it, expect, vi, afterEach } from 'vitest';
import rawCCIData from '../go/datasets/mappings/cci-mappings.json';
import { setCurrentNistRevision, resetNistRevision } from '../src/nist/index.js';
import {
  getCCIDescription,
  getCCINistMappings,
  getAllCCIIds,
  cciExists,
  getNistCCIMappings,
  nistToCci,
} from '../src/cci/index.js';

describe('CCI Mapping Functions', () => {
  describe('getCCIDescription', () => {
    it('should return description for valid CCI ID', () => {
      const desc = getCCIDescription('CCI-000001');
      expect(desc).toBeDefined();
      expect(desc).toContain('access control policy');
    });

    it('should return undefined for invalid CCI ID', () => {
      const desc = getCCIDescription('CCI-999999');
      expect(desc).toBeUndefined();
    });

    it('should handle empty string', () => {
      const desc = getCCIDescription('');
      expect(desc).toBeUndefined();
    });

    it('should be case-sensitive', () => {
      const desc = getCCIDescription('cci-000001');
      expect(desc).toBeUndefined();
    });
  });

  describe('getCCINistMappings', () => {
    it('should return NIST mappings for valid CCI ID', () => {
      const mappings = getCCINistMappings('CCI-000001');
      expect(mappings).toBeDefined();
      expect(Array.isArray(mappings)).toBe(true);
      expect(mappings!.length).toBeGreaterThan(0);
      expect(mappings).toEqual(['AC-1 a 1']);
    });

    it('should return undefined for invalid CCI ID', () => {
      const mappings = getCCINistMappings('CCI-999999');
      expect(mappings).toBeUndefined();
    });

    it('should return all NIST mappings for CCI with multiple mappings', () => {
      const mappings = getCCINistMappings('CCI-000001');
      expect(mappings).toBeDefined();
      expect(mappings!.length).toBeGreaterThanOrEqual(1);
    });

    it('should handle empty string', () => {
      const mappings = getCCINistMappings('');
      expect(mappings).toBeUndefined();
    });
  });

  describe('getAllCCIIds', () => {
    it('should return array of all CCI IDs', () => {
      const ids = getAllCCIIds();
      expect(Array.isArray(ids)).toBe(true);
      expect(ids.length).toBeGreaterThan(3000); // We know there are 3551 CCIs
    });

    it('should return CCI IDs in expected format', () => {
      const ids = getAllCCIIds();
      const sampleId = ids[0];
      expect(sampleId).toMatch(/^CCI-\d{6}$/);
    });

    it('should return unique CCI IDs', () => {
      const ids = getAllCCIIds();
      const uniqueIds = new Set(ids);
      expect(uniqueIds.size).toBe(ids.length);
    });
  });

  describe('cciExists', () => {
    it('should return true for valid CCI ID', () => {
      expect(cciExists('CCI-000001')).toBe(true);
    });

    it('should return false for invalid CCI ID', () => {
      expect(cciExists('CCI-999999')).toBe(false);
    });

    it('should return false for empty string', () => {
      expect(cciExists('')).toBe(false);
    });

    it('should be case-sensitive', () => {
      expect(cciExists('cci-000001')).toBe(false);
    });
  });

  describe('type guard: non-string inputs', () => {
    it('getCCIDescription returns undefined for null', () => {
      expect(getCCIDescription(null as unknown as string)).toBeUndefined();
    });

    it('getCCIDescription returns undefined for undefined', () => {
      expect(getCCIDescription(undefined as unknown as string)).toBeUndefined();
    });

    it('getCCIDescription returns undefined for number', () => {
      expect(getCCIDescription(123 as unknown as string)).toBeUndefined();
    });

    it('getCCIDescription returns undefined for false', () => {
      expect(getCCIDescription(false as unknown as string)).toBeUndefined();
    });

    it('getCCINistMappings returns undefined for null', () => {
      expect(getCCINistMappings(null as unknown as string)).toBeUndefined();
    });

    it('getCCINistMappings returns undefined for 0', () => {
      expect(getCCINistMappings(0 as unknown as string)).toBeUndefined();
    });

    it('cciExists returns false for null', () => {
      expect(cciExists(null as unknown as string)).toBe(false);
    });

    it('cciExists returns false for 42', () => {
      expect(cciExists(42 as unknown as string)).toBe(false);
    });
  });

  describe('lazy initialization (cold start)', () => {
    it('loads data on first call after module reset', async () => {
      vi.resetModules();
      const { getCCIDescription: getCCIDescFresh } = await import('../src/cci/index.js');
      expect(getCCIDescFresh('CCI-000001')).toBeDefined();
    });
  });

  describe('getNistCCIMappings', () => {
    it('should return CCI IDs for a known NIST control', () => {
      const ccis = getNistCCIMappings('AC-3');
      expect(ccis).toBeDefined();
      expect(Array.isArray(ccis)).toBe(true);
      expect(ccis!.length).toBeGreaterThan(0);
      expect(ccis![0]).toMatch(/^CCI-\d{6}$/);
    });

    it('should normalize qualified controls to base control', () => {
      // 'AC-6 (2)' should be looked up as 'AC-6'
      const fromQualified = getNistCCIMappings('AC-6 (2)');
      const fromBase = getNistCCIMappings('AC-6');
      expect(fromQualified).toEqual(fromBase);
    });

    it('should normalize space-delimited enhancements to base control', () => {
      // 'AC-4 a 1' should be looked up as 'AC-4'
      const fromEnhancement = getNistCCIMappings('AC-4 a 1');
      const fromBase = getNistCCIMappings('AC-4');
      expect(fromEnhancement).toEqual(fromBase);
    });

    it('should return undefined for unknown NIST control', () => {
      expect(getNistCCIMappings('ZZ-999')).toBeUndefined();
    });

    it('should return undefined for empty string', () => {
      expect(getNistCCIMappings('')).toBeUndefined();
    });

    it('should return undefined for null', () => {
      expect(getNistCCIMappings(null as unknown as string)).toBeUndefined();
    });

    it('should return undefined for non-string input', () => {
      expect(getNistCCIMappings(42 as unknown as string)).toBeUndefined();
    });
  });

  describe('nistToCci', () => {
    it('should return CCI IDs for an array of NIST controls', () => {
      const ccis = nistToCci(['AC-3', 'AU-12']);
      expect(Array.isArray(ccis)).toBe(true);
      expect(ccis.length).toBeGreaterThan(0);
      expect(ccis[0]).toMatch(/^CCI-\d{6}$/);
    });

    it('should return sorted results', () => {
      const ccis = nistToCci(['AC-3', 'AU-12']);
      const sorted = [...ccis].sort();
      expect(ccis).toEqual(sorted);
    });

    it('should deduplicate CCI IDs', () => {
      // Same control twice should not produce duplicates
      const ccis = nistToCci(['AC-3', 'AC-3']);
      const unique = new Set(ccis);
      expect(unique.size).toBe(ccis.length);
    });

    it('should return empty array for unknown controls', () => {
      const ccis = nistToCci(['ZZ-999', 'ZZ-888']);
      expect(ccis).toEqual([]);
    });

    it('should return empty array for empty input', () => {
      const ccis = nistToCci([]);
      expect(ccis).toEqual([]);
    });

    it('should skip controls with no mappings', () => {
      const ccisWithUnknown = nistToCci(['AC-3', 'ZZ-999']);
      const ccisWithoutUnknown = nistToCci(['AC-3']);
      expect(ccisWithUnknown).toEqual(ccisWithoutUnknown);
    });
  });

  describe('Edge cases and error handling', () => {
    it('should handle CCI IDs with different number formats', () => {
      // Test some known CCI IDs
      expect(cciExists('CCI-000001')).toBe(true);
      expect(cciExists('CCI-001545')).toBe(true);
      expect(cciExists('CCI-001546')).toBe(true);
    });

    it('should return consistent results for same CCI ID', () => {
      const desc1 = getCCIDescription('CCI-000001');
      const desc2 = getCCIDescription('CCI-000001');
      expect(desc1).toBe(desc2);

      const mappings1 = getCCINistMappings('CCI-000001');
      const mappings2 = getCCINistMappings('CCI-000001');
      expect(mappings1).toEqual(mappings2);
    });
  });
});

// An 800-53 control identifier as DISA's CCI list writes it. The Go twin
// (TestCCIToNISTReturnsControlIdentifiersOnly) and the generator carry the same
// pattern.
const CONTROL_IDENTIFIER = /^[A-Z]{2}-\d+(?: \(\d+\))?(?: (?:[a-z]{1,2}|\d+|\([a-z0-9]+\)))*$/;

describe('CCI dataset', () => {
  const table = rawCCIData as Record<string, { def: string; nist: Record<string, string[]> }>;

  it('carries DISA\'s full list', () => {
    expect(Object.keys(table).length).toBeGreaterThan(5000);
  });

  it('holds only 800-53 control identifiers, keyed by revision, without duplicates', () => {
    for (const [id, item] of Object.entries(table)) {
      expect(Object.keys(item).sort(), id).toEqual(['def', 'nist']);
      for (const [rev, refs] of Object.entries(item.nist)) {
        expect(['3', '4', '5'], `${id} revision key`).toContain(rev);
        if (rev === '3') expect(Object.keys(item.nist), `${id}: Rev 3 only when DISA gives no later reference`).toEqual(['3']);
        expect(refs.length, `${id} Rev ${rev}`).toBeGreaterThan(0);
        expect(new Set(refs).size, `${id} Rev ${rev} duplicates`).toBe(refs.length);
        for (const ref of refs) expect(ref, `${id} Rev ${rev}`).toMatch(CONTROL_IDENTIFIER);
      }
    }
  });
});

// Same exceptions as the Go TestEveryRev3OnlyCCIMapsToAControl: CP-10 (3) was
// withdrawn with no successor, and SI-7 (4) went into SA-12, which Rev 5 moved
// to the SR family.
describe('a CCI DISA references only at Revision 3', () => {
  const table = rawCCIData as Record<string, { nist: Record<string, string[]> }>;
  const noSuccessor = new Set([
    'CCI-000554@4',
    'CCI-000554@5',
    'CCI-000555@4',
    'CCI-000555@5',
    'CCI-001302@5',
    'CCI-001303@5',
    'CCI-001304@5',
  ]);

  it('maps to a control at Rev 4 and Rev 5', () => {
    const unmapped = new Set<string>();
    const rev3Only = Object.values(table).filter((item) => item.nist['3']).length;
    expect(rev3Only, "DISA's 2025-01-23 list has 551 items with only a Rev 3 reference").toBe(551);
    expect(table['CCI-000863']?.nist['3'], 'malformed statement parts keep the enhancement').toEqual(['MA-2 (1)']);
    for (const [id, item] of Object.entries(table)) {
      if (!item.nist['3']) continue;
      for (const rev of [4, 5]) if (!getCCINistMappings(id, rev)?.length) unmapped.add(`${id}@${rev}`);
    }
    expect(unmapped).toEqual(noSuccessor);
  });
});

// Expected values are DISA's U_CCI_List.xml (version 2025-01-23) entries, or
// NIST's crosswalk successor where DISA gives no reference. Same cases as the Go
// TestGetCCINistMappingsForRevision_FromDISA.
describe('getCCINistMappings at a revision', () => {
  afterEach(() => resetNistRevision());

  it.each([
    ['CCI-000054', 5, ['AC-10']],
    ['CCI-000054', 4, ['AC-10']],
    ['CCI-001133', 5, ['SC-10']],
    ['CCI-004192', 5, ['MA-4 (4) (b) (2)']],
    ['CCI-004192', 4, ['MA-4 (4) (b) (2)']],
    ['CCI-002153', 5, ['AC-3 (3)', 'AC-3 (15) (a)']],
    ['CCI-000262', 5, ['SC-7 (25)']],
    ['CCI-000127', 5, ['AU-2']],
    ['CCI-000262', 4, ['CA-3 (1)']],
    ['CCI-003658', 5, ['AC-3 (15) (a)']],
    ['CCI-000504', 4, ['CP-4 (4)']],
    ['CCI-000007', 5, ['AC-2']],
    ['CCI-000007', 4, ['AC-2']],
    ['CCI-001435', 5, ['CM-7']],
    ['CCI-001435', 4, ['CM-7']],
    ['CCI-000160', 4, ['AU-8 (1)']],
    ['CCI-000160', 5, ['SC-45 (1)']],
    ['CCI-000554', 5, []],
    ['CCI-001435', 3, []],
    ['CCI-000054', 3, []],
    ['CCI-000262', 3, []],
    ['CCI-000054', 6, []],
  ] as const)('%s at Rev %d', (cci, rev, want) => {
    expect(getCCINistMappings(cci, rev)).toEqual(want);
  });

  it('defaults to the module-global revision', () => {
    expect(getCCINistMappings('CCI-000262')).toEqual(['SC-7 (25)']);
    setCurrentNistRevision(4);
    expect(getCCINistMappings('CCI-000262')).toEqual(['CA-3 (1)']);
  });
});
