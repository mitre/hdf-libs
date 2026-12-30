import { describe, it, expect } from 'vitest';
import { createAjvWithPrimitives, createMinimalResultsDoc, loadSchema } from './setup';

const ajv = createAjvWithPrimitives();
const validateResults = ajv.compile(loadSchema('hdf-results.schema.json'));
const validateSystem = ajv.compile(loadSchema('hdf-system.schema.json'));

const minimalSystem = {
  name: 'Enterprise Portal Production',
  components: [
    { name: 'AppTier', type: 'application', componentId: 'f47ac10b-58cc-4372-a567-0e02b2c3d479' },
  ],
};

describe('root labels and externalIds', () => {
  it('accepts root labels and externalIds on a results document', () => {
    const doc = createMinimalResultsDoc({
      labels: { system: 'Portal-Prod', environment: 'production' },
      externalIds: { emass: '1234', cmdb: 'SYS-00142' },
    });
    expect(validateResults(doc), JSON.stringify(validateResults.errors)).toBe(true);
  });

  it('accepts root externalIds on a system document', () => {
    const doc = { ...minimalSystem, externalIds: { emass: '1234' } };
    expect(validateSystem(doc), JSON.stringify(validateSystem.errors)).toBe(true);
  });

  it('accepts empty maps', () => {
    expect(validateResults(createMinimalResultsDoc({ labels: {}, externalIds: {} }))).toBe(true);
    expect(validateSystem({ ...minimalSystem, externalIds: {} })).toBe(true);
  });

  it('keeps a numeric-looking value as the string it was given', () => {
    const doc = createMinimalResultsDoc({ externalIds: { emass: '012345670123' } });
    expect(validateResults(doc)).toBe(true);
  });

  const nonStrings: [string, unknown][] = [
    ['a number', 42],
    ['null', null],
    ['an array', ['a']],
    ['an object', { nested: 'x' }],
    ['a boolean', true],
  ];

  describe.each([
    ['results', 'labels', validateResults, (v: unknown) => createMinimalResultsDoc({ labels: { k: v } })],
    ['results', 'externalIds', validateResults, (v: unknown) => createMinimalResultsDoc({ externalIds: { k: v } })],
    ['system', 'externalIds', validateSystem, (v: unknown) => ({ ...minimalSystem, externalIds: { k: v } })],
  ] as const)('%s root %s', (_doc, field, validate, build) => {
    it.each(nonStrings)('rejects %s as a value', (_what, value) => {
      expect(validate(build(value))).toBe(false);
      const paths = (validate.errors ?? []).map((e) => e.instancePath);
      expect(paths).toContain(`/${field}/k`);
    });

    it('rejects a map that is not an object', () => {
      const doc = build('x') as Record<string, unknown>;
      expect(validate({ ...doc, [field]: 'not-an-object' })).toBe(false);
      const typeErrors = (validate.errors ?? []).filter((e) => e.keyword === 'type');
      expect(typeErrors.map((e) => e.instancePath)).toContain(`/${field}`);
    });
  });
});
