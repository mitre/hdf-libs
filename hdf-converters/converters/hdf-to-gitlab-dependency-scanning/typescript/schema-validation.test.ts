// Mirrors go/schema_validation_test.go.
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { assertSchemaValid, loadSchemaValidator } from '../../../shared/typescript/schema-validation.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const EXPECTED = join(HERE, '..', 'fixtures', 'expected');

describe('hdf-to-gitlab-dependency-scanning goldens against GitLab\'s schema', () => {
  const validate = loadSchemaValidator(join(HERE, '..', 'schemas', 'dependency-scanning-report-format-15.0.7.json'));
  const goldens = readdirSync(EXPECTED).filter((f) => f.endsWith('.gl-dependency-scanning-report.json'));

  it('has goldens to check', () => {
    expect(goldens.length).toBeGreaterThan(0);
  });

  it.each(goldens)('%s is valid', (name) => {
    expect(() => assertSchemaValid(validate, name, JSON.parse(readFileSync(join(EXPECTED, name), 'utf-8')))).not.toThrow();
  });
});
