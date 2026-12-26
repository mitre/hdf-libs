/**
 * Shared JSON Schema validation for converter output tests.
 *
 * Converters that emit a format with a published schema MUST validate their
 * output against it in tests: golden fixtures alone silently encode whatever the
 * converter emits, so schema-invalid output ships unnoticed — as an oscal-sar
 * regression once did, declaring OSCAL 1.1.2 conformance while failing that
 * schema.
 *
 * Picks the ajv dialect from the schema's `$schema` so both draft-07 (OSCAL) and
 * 2020-12 (CSAF, OpenVEX) validate through one helper, matching the Go harness.
 */
import { readFileSync } from 'node:fs';
import type { ValidateFunction } from 'ajv';
import { compileSchema } from './schema-compile.js';

export { ANNOTATION_ONLY_FORMATS, assertSchemaValid, compileSchema, schemaErrors } from './schema-compile.js';

/**
 * Compile a self-contained JSON Schema from a file path. For schemas that $ref
 * external schemas by URL, use loadSchemaValidatorWithResources.
 */
export function loadSchemaValidator(schemaPath: string): ValidateFunction {
  return loadSchemaValidatorWithResources(schemaPath, {});
}

/**
 * compileSchema for a vendored file, with each companion $ref URL mapped to the
 * vendored file that satisfies it.
 */
export function loadSchemaValidatorWithResources(
  schemaPath: string,
  companions: Record<string, string>,
): ValidateFunction {
  const read = (path: string): { $schema?: string } => JSON.parse(readFileSync(path, 'utf-8')) as { $schema?: string };
  const loaded = Object.fromEntries(Object.entries(companions).map(([url, path]) => [url, read(path)]));
  return compileSchema(read(schemaPath), loaded);
}
