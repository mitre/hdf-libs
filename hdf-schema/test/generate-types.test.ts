import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { bundleSchemas } from '../src/bundle-schemas';
import { appendGoDeprecatedAliases, canonicalTypeDescriptions, generateTypes, hostIdentityStringFields, insertComponentFields, normKey, normalizeSharedTypeDocs } from '../src/generate-types';
import { createIndex } from '../src/create-index';

const DIST_DIR = join(__dirname, '..', 'dist');
const SCHEMAS_DIR = join(DIST_DIR, 'schemas');

describe('generate-types', () => {
  beforeAll(async () => {
    // Regenerate types from bundled schemas (overwrites existing files)
    // NOTE: Do NOT delete dist/{ts,go,python} here — other CI steps and parallel
    // test runs (e.g. hdf-cli Go tests) depend on dist/go/ existing. If pnpm aborts
    // this test mid-flight, deleted directories won't be restored.
    await bundleSchemas();
    await generateTypes();
  });

  afterAll(() => {
    // Create index files and compile TypeScript after all tests complete
    // This ensures other packages can import from @mitre/hdf-schema during parallel test runs
    createIndex();
  });

  it.each([['go', 'hdf.go'], ['ts', 'hdf.ts']])(
    'emits %s types without trailing horizontal whitespace',
    (directory, filename) => {
      const content = readFileSync(join(DIST_DIR, directory, filename), 'utf-8');
      expect(content.length).toBeGreaterThan(0);
      expect(content).not.toMatch(/[\t ]+$/m);
    },
  );

  describe('TypeScript output (combined hdf.ts)', () => {
    it('should create dist/ts directory', () => {
      expect(existsSync(join(DIST_DIR, 'ts'))).toBe(true);
    });

    it('should create combined hdf.ts', () => {
      expect(existsSync(join(DIST_DIR, 'ts', 'hdf.ts'))).toBe(true);
    });

    it('should NOT create per-file outputs (eliminated to prevent nominal type conflicts)', () => {
      expect(existsSync(join(DIST_DIR, 'ts', 'hdf-results.ts'))).toBe(false);
      expect(existsSync(join(DIST_DIR, 'ts', 'hdf-baseline.ts'))).toBe(false);
      expect(existsSync(join(DIST_DIR, 'ts', 'hdf-comparison.ts'))).toBe(false);
    });

    it('should export interfaces in combined hdf.ts', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(content).toContain('export interface');
    });

    it('should contain HDFResults type in combined output', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(content).toContain('export interface HDFResults');
    });

    it('should contain HDFComparison type in combined output', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(content).toContain('export interface HDFComparison');
    });

    it('should contain RequirementDiff type', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(content).toMatch(/RequirementDiff|Requirement_Diff/);
    });

    it('should contain ComparisonSummary type', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(content).toMatch(/ComparisonSummary|Comparison_Summary|Summary/);
    });

    it('should contain Source type', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(content).toMatch(/Source/);
    });

    it('types the extensions members and declares no index signature', () => {
      const tsFile = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      const iface = tsFile.match(/export interface Extensions \{[\s\S]*?\n\}/)?.[0];
      expect(iface).toBeDefined();
      expect(iface).toMatch(/passthrough\?:/);
      expect(iface).toMatch(/rawSourceArtifacts\?: ExternalReference\[\]/);
      expect(iface).not.toMatch(/\[property: string\]: any/);
    });

    it('exposes Host_Component identity fields on Component (quicktype TS drops them)', () => {
      const content = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      const iface = content.slice(content.indexOf('export interface Component {'));
      const body = iface.slice(0, iface.indexOf('\n}'));
      expect(body).toMatch(/\n\s*hostname\?:/);
      expect(body).toMatch(/\n\s*domain\?:/);
      expect(body).toMatch(/\n\s*fqdn\?:/);
    });
  });

  describe('Go output', () => {
    // quicktype prefixed TargetType's containerImage once Package_Location_Context
    // shared the value; the old name stays as a deprecated alias.
    it('keeps ContainerImage as a deprecated alias of TargetTypeContainerImage', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      expect(content).toContain(
        '// ContainerImage is TargetType containerImage.\n//\n// Deprecated: use TargetTypeContainerImage.\n' +
          'const ContainerImage = TargetTypeContainerImage\n',
      );
    });

    it('emits generated Go without trailing horizontal whitespace', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      expect(content).not.toMatch(/[\t ]+$/m);
    });

    it('should create dist/go directory', () => {
      expect(existsSync(join(DIST_DIR, 'go'))).toBe(true);
    });

    it('should create combined hdf.go file', () => {
      // Go types are combined into a single file to avoid duplicate type declarations
      expect(existsSync(join(DIST_DIR, 'go', 'hdf.go'))).toBe(true);
    });

    it('should create go.mod file', () => {
      expect(existsSync(join(DIST_DIR, 'go', 'go.mod'))).toBe(true);
    });

    it('should contain package declaration', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      expect(content).toContain('package hdf');
    });

    it('should contain struct definitions for all schemas', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      expect(content).toContain('type');
      expect(content).toContain('struct');
      // Should contain types from all three schemas
      expect(content).toMatch(/HDFResults|HDFResults/);
      expect(content).toMatch(/HDFBaseline|HDFBaseline/);
      expect(content).toMatch(/HDFComparison|HDFComparison/);
    });

    it('should add omitempty tags to optional pointer fields', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');

      // Target struct should have omitempty on optional fields
      // Example: FQDN *string `json:"fqdn,omitempty"`
      const fqdnMatch = content.match(/FQDN\s+\*string\s+`json:"fqdn,omitempty"`/);
      expect(fqdnMatch).toBeTruthy();

      // IPAddress should have omitempty
      const ipMatch = content.match(/IPAddress.*\*string\s+`json:"ipAddress,omitempty"`/);
      expect(ipMatch).toBeTruthy();

      // Check other optional fields have omitempty
      const osNameMatch = content.match(/OSName.*\*string\s+`json:"osName,omitempty"`/);
      expect(osNameMatch).toBeTruthy();
    });

    it('should NOT add omitempty to required fields', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');

      // Name is a required field in BaselineMetadata - should not have omitempty
      const nameMatch = content.match(/Name\s+string\s+`json:"name"`[^,]/);
      expect(nameMatch).toBeTruthy();

      // Type is a required field in various structs - should not have omitempty
      // Check for any Type field without omitempty
      const typeMatch = content.match(/Type\s+\w+\s+`json:"type"`[^,]/);
      expect(typeMatch).toBeTruthy();
    });

    // `extensions` is a closed, defined object, so the typed struct is correct:
    // the only free-form surface is `passthrough`, which stays an open map.
    it('renders extensions as a typed struct, never a bare map', () => {
      const goFile = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      expect(goFile).toMatch(/^type Extensions struct/m);
      const struct = goFile.slice(goFile.indexOf('type Extensions struct'));
      const body = struct.slice(0, struct.indexOf('\n}'));
      expect(body).toMatch(/Passthrough\s+map\[string\]interface\{\}/);
      expect(body).toMatch(/RawSourceArtifacts\s+\[\]ExternalReference/);
      const extensionFields = goFile.split('\n').filter((l) => /^\s*Extensions\s/.test(l));
      expect(extensionFields.length).toBeGreaterThan(5);
      for (const line of extensionFields) {
        expect(line).not.toContain('map[string]interface{}');
      }
    });

    // Raw_Source_Artifact is External_Reference plus two conditionals, so
    // quicktype unifies the two and names the result after whichever carries a
    // `title`. Giving the refinement one renames the published `ExternalReference`
    // type in both languages and breaks every consumer of it — it deliberately has
    // none, and this pins that.
    it('keeps ExternalReference as the published name of the reference type', () => {
      const goFile = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      const tsFile = readFileSync(join(DIST_DIR, 'ts', 'hdf.ts'), 'utf-8');
      expect(goFile).toMatch(/^type ExternalReference struct/m);
      expect(goFile).not.toMatch(/^type RawSourceArtifact struct/m);
      expect(tsFile).toMatch(/^export interface ExternalReference \{/m);
      expect(tsFile).not.toMatch(/^export interface RawSourceArtifact \{/m);
    });

    it('keeps genuinely extensible records as structs', () => {
      const goFile = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
      expect(goFile).toMatch(/^type Component struct/m);
      expect(goFile).toMatch(/^type SBOMPackage struct/m);
    });

    it('should have omitempty on all optional EvaluatedBaseline fields', () => {
      const content = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');

      // Optional fields like Title, Version, Status should have omitempty
      const titleMatch = content.match(/Title.*\*string\s+`json:"title,omitempty"`/);
      expect(titleMatch).toBeTruthy();

      const versionMatch = content.match(/Version.*\*string\s+`json:"version,omitempty"`/);
      expect(versionMatch).toBeTruthy();
    });
  });

  describe('output directory creation', () => {
    it('should create output directories when they do not exist', async () => {
      // Delete output dirs to exercise the `!existsSync(outputDir)` true branch
      // at line 232 (mkdirSync). The beforeAll ensures schemas are bundled.
      const tsDir = join(DIST_DIR, 'ts');
      const goDir = join(DIST_DIR, 'go');

      if (existsSync(tsDir)) rmSync(tsDir, { recursive: true });
      if (existsSync(goDir)) rmSync(goDir, { recursive: true });

      expect(existsSync(tsDir)).toBe(false);
      expect(existsSync(goDir)).toBe(false);

      await generateTypes();

      // Dirs should now exist with generated content
      expect(existsSync(tsDir)).toBe(true);
      expect(existsSync(goDir)).toBe(true);
      expect(existsSync(join(tsDir, 'hdf.ts'))).toBe(true);
      expect(existsSync(join(goDir, 'hdf.go'))).toBe(true);
    });
  });

  describe('Error handling', () => {
    it('should throw error when bundled schemas directory does not exist', async () => {
      // Temporarily rename schemas directory
      const tempDir = join(DIST_DIR, 'schemas-temp');
      if (existsSync(SCHEMAS_DIR)) {
        renameSync(SCHEMAS_DIR, tempDir);
      }

      try {
        await expect(generateTypes()).rejects.toThrow(
          'Bundled schemas not found'
        );
      } finally {
        // Restore schemas directory
        if (existsSync(tempDir)) {
          renameSync(tempDir, SCHEMAS_DIR);
        }
      }
    });

    it.each([
      { label: 'a single expected bundled schema is', omitted: ['hdf-results.schema.json'] },
      { label: 'multiple expected bundled schemas are', omitted: ['hdf-results.schema.json', 'hdf-plan.schema.json'] },
    ])('should throw when $label missing without generating output files', async ({ omitted }) => {
      const rootDir = mkdtempSync(join(tmpdir(), 'hdf-schema-missing-schema-'));
      const isolatedSchemasDir = join(rootDir, 'dist', 'schemas');
      mkdirSync(isolatedSchemasDir, { recursive: true });
      try {
        const missingSet = new Set(omitted);
        for (const file of readdirSync(SCHEMAS_DIR)) {
          if (!missingSet.has(file)) {
            copyFileSync(join(SCHEMAS_DIR, file), join(isolatedSchemasDir, file));
          }
        }
        const err = await generateTypes({ rootDir }).catch((e: unknown) => e);
        expect(err).toBeInstanceOf(Error);
        const message = (err as Error).message;
        expect(message).toContain(isolatedSchemasDir);
        expect(message).toContain('pnpm build:schemas');
        for (const file of omitted) {
          expect(message).toContain(file);
        }
        expect(existsSync(join(rootDir, 'dist', 'ts', 'hdf.ts'))).toBe(false);
        expect(existsSync(join(rootDir, 'dist', 'go', 'hdf.go'))).toBe(false);
      } finally {
        rmSync(rootDir, { recursive: true, force: true });
      }
    });

    it('should throw when a schema causes quicktype to error (fail fast)', { timeout: 30_000 }, async () => {
      const schemaFile = join(SCHEMAS_DIR, 'hdf-comparison.schema.json');
      const original = readFileSync(schemaFile, 'utf-8');

      try {
        writeFileSync(schemaFile, JSON.stringify({
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          $id: 'https://mitre.github.io/hdf-libs/schemas/hdf-comparison/v1.0.0',
          type: 'INVALID_TYPE',
        }));

        await expect(generateTypes()).rejects.toThrow();
      } finally {
        writeFileSync(schemaFile, original);
        await generateTypes();
      }
    });
  });
});

describe('Component identity-field reconciler', () => {
  describe('hostIdentityStringFields', () => {
    it('lifts plain-string Host_Component properties with trimmed descriptions', () => {
      const schema = {
        $defs: {
          Host_Component: {
            allOf: [
              { $ref: '#/$defs/Base_Component' },
              {
                properties: {
                  type: { const: 'host' },
                  hostname: { type: 'string', description: 'short\n  name' },
                  ipAddress: { anyOf: [{ type: 'string' }] }, // not a plain string -> skipped
                },
              },
            ],
          },
        },
      };
      expect(hostIdentityStringFields(schema)).toEqual([
        { name: 'hostname', description: 'short name' },
      ]);
    });

    it.each([
      ['object', { text: 'short name' }],
      ['number', 42],
      ['null', null],
      ['boolean', false],
      ['array', ['short name']],
    ])('rejects non-string %s descriptions with the property name', (_kind, description) => {
      const schema = {
        $defs: {
          Host_Component: {
            allOf: [{ properties: { hostname: { type: 'string', description } } }],
          },
        },
      };
      expect(() => hostIdentityStringFields(schema))
        .toThrow('Host_Component.hostname description must be a string');
    });

    it('uses an empty description when none is declared', () => {
      const schema = {
        $defs: {
          Host_Component: {
            allOf: [{ properties: { hostname: { type: 'string' } } }],
          },
        },
      };
      expect(hostIdentityStringFields(schema)).toEqual([
        { name: 'hostname', description: '' },
      ]);
    });

    it('returns [] when the schema has no Host_Component / properties branch', () => {
      expect(hostIdentityStringFields(undefined)).toEqual([]);
      expect(hostIdentityStringFields({ $defs: {} })).toEqual([]);
      expect(hostIdentityStringFields({ $defs: { Host_Component: { allOf: [{ $ref: 'x' }] } } })).toEqual([]);
    });
  });

  describe('insertComponentFields', () => {
    const iface = 'export interface Component {\n    name: string;\n    fqdn?: string;\n}\n';

    it('inserts a missing field (with and without a doc comment)', () => {
      const out = insertComponentFields(iface, [
        { name: 'hostname', description: 'Short name.' },
        { name: 'domain', description: '' },
      ]);
      expect(out).toMatch(/\n\s*hostname\?: string;/);
      expect(out).toMatch(/\/\*\*\n\s+\* Short name\.\n\s+\*\/\n\s+hostname\?: string;/);
      expect(out).toMatch(/\n\s*domain\?: string;/);
    });

    it('is idempotent — a present field is not re-added', () => {
      const out = insertComponentFields(iface, [{ name: 'fqdn', description: 'x' }]);
      expect(out).toBe(iface);
    });

    it('returns the source unchanged when there is no Component interface', () => {
      expect(insertComponentFields('export interface Other {}', [{ name: 'hostname', description: '' }]))
        .toBe('export interface Other {}');
    });

    it('returns the source unchanged when the interface has no closing brace', () => {
      const noClose = 'export interface Component {    name: string;';
      expect(insertComponentFields(noClose, [{ name: 'hostname', description: '' }])).toBe(noClose);
    });
  });
});

describe('shared-type doc normalization (nxxy)', () => {
  it('replaces an aggregated Go type doc with its canonical $def description', () => {
    const src = [
      '// Per-use A description.',
      '//',
      '// Cryptographic checksum for baseline integrity verification.',
      '//',
      '// Per-use B description.',
      'type Checksum struct {',
      '\tValue *string `json:"value"`',
      '}',
    ].join('\n');
    const out = normalizeSharedTypeDocs(src, 'go');
    expect(out).toContain(
      '// Cryptographic checksum for baseline integrity verification.\ntype Checksum struct'
    );
    expect(out).not.toContain('Per-use A');
    expect(out).not.toContain('Per-use B');
  });

  it('leaves a quicktype-invented type with no matching $def unchanged', () => {
    const src = '// Some invented doc.\ntype SomeInventedUnionType struct {\n}';
    expect(normalizeSharedTypeDocs(src, 'go')).toBe(src);
  });

  // Every generated type, not a list. A titled $def's doc must be its own description;
  // any other type's doc must be exactly one source description, since quicktype's
  // set-union of several never equals any single one of them.
  it('every generated Go type doc is one source description, never an aggregation', () => {
    const go = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
    const collapse = (text: string): string => text.replace(/\s+/g, ' ').trim();
    const canonical = canonicalTypeDescriptions();
    const sourceDescriptions = new Set<string>();
    const collect = (node: unknown): void => {
      if (Array.isArray(node)) node.forEach(collect);
      else if (node && typeof node === 'object') {
        for (const [key, value] of Object.entries(node)) {
          if (key === 'description' && typeof value === 'string') sourceDescriptions.add(collapse(value));
          else collect(value);
        }
      }
    };
    const srcSchemas = join(__dirname, '..', 'src', 'schemas');
    for (const file of readdirSync(srcSchemas, { recursive: true }) as string[]) {
      if (file.endsWith('.schema.json')) collect(JSON.parse(readFileSync(join(srcSchemas, file), 'utf-8')));
    }
    let checked = 0;
    for (const [, doc, name] of go.matchAll(/((?:^\/\/[^\n]*\n)+)type (\w+) /gm)) {
      checked++;
      const text = collapse(doc.replace(/^\/\/ ?/gm, ''));
      const own = canonical.get(normKey(name));
      if (own !== undefined) {
        expect(text, `${name} must carry its own $def description`).toBe(collapse(own));
      } else {
        expect(sourceDescriptions.has(text), `${name} aggregates several descriptions: ${text}`).toBe(true);
      }
    }
    expect(checked).toBeGreaterThan(100);
  });

  it('Checksum doc is its canonical description, not the amendment/evidence grab-bag', () => {
    const go = readFileSync(join(DIST_DIR, 'go', 'hdf.go'), 'utf-8');
    const block = go.match(/((?:^\/\/[^\n]*\n)+)type Checksum /m)![1];
    expect(block).toContain('baseline integrity verification');
    expect(block).not.toMatch(/amendment|referenced artifact|referenced document/);
  });
});

describe('appendGoDeprecatedAliases', () => {
  const alias = { name: 'Old', target: 'NewOld', type: 'Kind', value: 'old' };
  const prefixed = 'const (\n\tNewOld Kind = "old"\n)\n';

  it('appends the alias when quicktype renamed the constant', () => {
    expect(appendGoDeprecatedAliases(prefixed, [alias])).toBe(
      `${prefixed}\n// Old is Kind old.\n//\n// Deprecated: use NewOld.\nconst Old = NewOld\n`,
    );
  });

  it('leaves the source alone while the old name is still generated', () => {
    const unprefixed = 'const (\n\tOld Kind = "old"\n)\n';
    expect(appendGoDeprecatedAliases(unprefixed, [alias])).toBe(unprefixed);
  });

  it('fails when neither name is generated, so a vanished alias is noticed', () => {
    expect(() => appendGoDeprecatedAliases('package hdf\n', [alias])).toThrow(/neither Old nor NewOld/);
  });
});
