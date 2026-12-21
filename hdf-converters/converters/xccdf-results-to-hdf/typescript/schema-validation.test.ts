import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadXsdValidator, assertXsdValid } from '../../../shared/typescript/xsd-validation.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const INPUTS = join(HERE, '..', 'fixtures', 'input');
const XCCDF_114 = join(HERE, '..', '..', 'hdf-to-xccdf', 'schemas', 'xccdf-1.1.4');

// Every other member of NIST's bundle: the schemas xccdf-1.1.4.xsd imports by
// relative schemaLocation, and the two DTDs its xml.xsd names.
const validateXccdf114 = loadXsdValidator(join(XCCDF_114, 'xccdf-1.1.4.xsd'), [
  'xml.xsd',
  'XMLSchema.dtd',
  'datatypes.dtd',
  'simpledc20021212.xsd',
  'platform-0.2.3.xsd',
  'xccdfp-1.1.xsd',
  'cpe-1.0.xsd',
  'cpe-language_2.0.xsd',
]);

describe('XCCDF 1.1.4 schema bundle', () => {
  // Peer of Go TestXccdf114SchemaCompilesOffline.
  it('compiles with no network and admits a real DISA benchmark of that version', async () => {
    const name = 'U_RHEL_9_STIG_V2R9_Manual-xccdf.xml';
    await assertXsdValid(validateXccdf114, name, readFileSync(join(INPUTS, name), 'utf-8'));
  });

  // A schema that loaded without its companions would admit anything: the
  // benchmark DISA published with one Rule id twice must be refused.
  it('refuses a benchmark with a duplicated Rule id', async () => {
    const name = 'U_Multifunction_Device_and_Network_Printers_STIG_V2R15_Manual-xccdf.xml';
    const errors = await validateXccdf114(readFileSync(join(INPUTS, name), 'utf-8'));
    expect(errors).toContain('SV-7031r1_rule');
  });
});
