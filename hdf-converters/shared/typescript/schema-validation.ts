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
import Ajv, { type ValidateFunction } from 'ajv';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { isUri, isUriReference } from '@mitre/hdf-validators';

/**
 * Formats the vendored schemas assert that ajv-formats does not implement. ajv
 * treats them as annotation-only, so a TypeScript schema test cannot see a
 * violation of them; the Go peer can. Recorded, with both sides' verdicts, as
 * tsAnnotationOnly[] in ../testdata/format-assertion-cases.json.
 *
 * Registering a name here overrides any real check ajv-formats might gain for
 * it later, so if a release starts implementing one of these, drop it from the
 * list rather than leaving the override in place.
 */
export const ANNOTATION_ONLY_FORMATS: readonly string[] = ['iri', 'iri-reference', 'idn-email'];

/**
 * Compile a self-contained JSON Schema from a file path. For schemas that $ref
 * external schemas by URL, use loadSchemaValidatorWithResources.
 */
export function loadSchemaValidator(schemaPath: string): ValidateFunction {
  return loadSchemaValidatorWithResources(schemaPath, {});
}

/**
 * Compile a JSON Schema, pre-registering companion schemas so a main schema that
 * $refs external schemas by URL (e.g. CycloneDX → SPDX/JSF) compiles offline.
 * `companions` maps each $ref URL exactly as it appears in the main schema to
 * the vendored file that satisfies it. strict:false — validate data against the
 * schema, not lint the external schema — except that a format ajv cannot check
 * fails compilation instead of being ignored, so it has to be acknowledged in
 * ANNOTATION_ONLY_FORMATS and recorded in the shared table rather than quietly
 * weakening every test that loads the schema.
 */
export function loadSchemaValidatorWithResources(
  schemaPath: string,
  companions: Record<string, string>,
): ValidateFunction {
  const schema = JSON.parse(readFileSync(schemaPath, 'utf-8')) as { $schema?: string };
  const dialect = typeof schema.$schema === 'string' ? schema.$schema : '';
  const modern = dialect.includes('2019-09') || dialect.includes('2020-12');
  // strictSchema:'log' makes an unknown format throw instead of being ignored;
  // its other findings only lint the vendored schema, so the logger is off.
  const options = { allErrors: true, strict: false, strictSchema: 'log', logger: false } as const;
  const ajv = modern ? new Ajv2020(options) : new Ajv(options);
  addFormats(ajv);
  for (const name of ANNOTATION_ONLY_FORMATS) ajv.addFormat(name, true);
  // ajv-formats follows the RFC 3339 note allowing a space where the T belongs;
  // HDF's canonical timestamp does not, and the Go peer rejects it. Requiring
  // the separator keeps the two validators on one answer — the vocabularies they
  // share, and the place they still differ, are pinned by
  // ../testdata/format-assertion-cases.json.
  const registered = ajv.formats['date-time'] as { validate: (v: string) => boolean };
  ajv.addFormat('date-time', {
    type: 'string',
    validate: (v: string) => /^\d{4}-\d{2}-\d{2}[Tt]/.test(v) && registered.validate(v),
  });
  // ajv-formats is not RFC 3986-exact (it takes a '"' and a non-numeric port), so
  // uri and uri-reference use the shipped validator's grammar, as the Go harness does.
  ajv.addFormat('uri', { type: 'string', validate: isUri });
  ajv.addFormat('uri-reference', { type: 'string', validate: isUriReference });
  for (const [url, path] of Object.entries(companions)) {
    // A companion may predate the main schema's dialect (CSAF $refs the
    // FIRST.org CVSS schemas, two of which are draft-04): the registration URL
    // supersedes draft-04's `id`, and its meta-schema is not one ajv carries, so
    // skip the meta-schema lint of the companion itself.
    const companion = JSON.parse(readFileSync(path, 'utf-8')) as { id?: string };
    delete companion.id;
    ajv.addSchema(companion, url, false, false);
  }
  return ajv.compile(schema);
}

/**
 * Report a document's schema violations, or null when it is valid.
 *
 * Callers that need to assert a document is *invalid* — the corpus tier-B
 * contract — cannot use assertSchemaValid, which throws on exactly the outcome
 * they are asserting.
 */
export function schemaErrors(validate: ValidateFunction, doc: unknown): string | null {
  if (validate(doc)) return null;
  return (validate.errors ?? [])
    .map((e) => `  ${e.instancePath || '/'} ${e.message ?? ''}`)
    .join('\n');
}

/**
 * Assert that a document satisfies the schema, reporting every violation on
 * failure so a red run pinpoints exactly what is wrong.
 */
export function assertSchemaValid(validate: ValidateFunction, label: string, doc: unknown): void {
  const errors = schemaErrors(validate, doc);
  if (errors === null) return;
  throw new Error(`${label}: document does not satisfy the schema:\n${errors}`);
}
