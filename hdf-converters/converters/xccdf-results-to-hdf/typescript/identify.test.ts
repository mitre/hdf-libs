import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { identifyXccdf } from './identify.js';
import { convertXccdfToHdf, convertXccdfBenchmarkToHdf } from './converter.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const INPUTS = join(HERE, '..', 'fixtures', 'input');

interface FixtureCase {
  file: string;
  shape: string;
  version: string;
  family: string;
}
interface InlineCase {
  name: string;
  xml: string;
  shape?: string;
  version?: string;
  family?: string;
  error?: string;
  why: string;
}

// The identifier is implemented twice, so its expectations live in one file
// both languages read: every fixture, and an inline document per rule.
const table = JSON.parse(
  readFileSync(join(HERE, '..', '..', '..', 'shared', 'xccdf-identify-cases.json'), 'utf-8'),
) as { fixtures: FixtureCase[]; cases: InlineCase[] };

const fixture = (file: string): string => readFileSync(join(INPUTS, file), 'utf-8');

describe('XCCDF identification', () => {
  it('reads a non-empty shared table', () => {
    expect(table.fixtures.length).toBeGreaterThan(0);
    expect(table.cases.length).toBeGreaterThan(0);
  });

  // Peer of Go TestIdentify_SharedCases.
  describe('identifies shape, version and family for every shared case', () => {
    it.each(table.fixtures)('$file', (c) => {
      expect(identifyXccdf(fixture(c.file))).toEqual({ shape: c.shape, version: c.version, family: c.family });
    });

    it.each(table.cases)('$name', (c) => {
      if (c.error !== undefined) {
        const message = (() => {
          try {
            identifyXccdf(c.xml);
            return '';
          } catch (err) {
            return err instanceof Error ? err.message : String(err);
          }
        })();
        expect(message.toLowerCase(), c.why).toContain(c.error.toLowerCase());
        return;
      }
      expect(identifyXccdf(c.xml), c.why).toEqual({ shape: c.shape, version: c.version, family: c.family });
    });
  });

  // A fixture added without a case would never have its family checked.
  it('has a case for every fixture', () => {
    expect(table.fixtures.map((c) => c.file).sort()).toEqual(readdirSync(INPUTS).sort());
  });

  // Whatever the entry point, the document the converter writes states the
  // three facts it was read by.
  it.each(table.fixtures)('records the three facts on the document converted from $file', async (c) => {
    const { json } = await convertXccdfToHdf(fixture(c.file));
    const passthrough = (JSON.parse(json) as { extensions?: { passthrough?: Record<string, unknown> } }).extensions
      ?.passthrough;
    expect(passthrough?.['documentShape']).toBe(c.shape);
    expect(passthrough?.['xccdfVersion']).toBe(c.version);
    expect(passthrough?.['benchmarkFamily']).toBe(c.family);
  });

  // A document that matches two families is refused by every entry point; it
  // is never converted under a guessed family.
  it('refuses to convert a document that matches two families', async () => {
    const twoFamilies = table.cases.find((c) => c.name === 'two families');
    expect(twoFamilies, 'the shared file must keep its two-families case').toBeDefined();
    await expect(convertXccdfBenchmarkToHdf(twoFamilies!.xml)).rejects.toThrow(/more than one benchmark family/);
    await expect(convertXccdfToHdf(twoFamilies!.xml)).rejects.toThrow(/more than one benchmark family/);
  });
});
