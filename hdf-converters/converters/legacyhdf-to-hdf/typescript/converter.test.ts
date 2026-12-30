import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import Ajv from 'ajv';
import { describe, it, expect } from 'vitest';
import { inspec, results } from '@mitre/hdf-fixtures';
import { expectValidResults } from '../../../test/helpers/expectValidHdf.js';
import { validateLegacyV2 } from '@mitre/hdf-validators';
import { InputType } from '@mitre/hdf-schema';
import { assertRequirementCount } from '../../../shared/typescript/anchor.js';
import { convertLegacyHdf, downgradeToLegacyHdf, isLegacyHdf, LegacyHDFResults, HDFV2Results } from './converter.js';
import { createMinimalBaseline, createRequirement, createResult, createDescription } from '@mitre/hdf-schema/helpers';

// Count control OBJECTS under every profiles[].controls[] array in raw v1 HDF,
// independent of the converter's typed model. Skips groups[].controls[] (those
// hold bare control-ID strings, which would double-count), so on a single-
// profile document this equals the emission unit: one requirement per source
// control. Overlay documents flatten/dedupe on conversion, so this raw count
// only anchors single-profile fixtures.
function countProfileControls(raw: string): number {
  const doc = JSON.parse(raw) as { profiles?: Array<{ controls?: unknown[] }> };
  return (doc.profiles ?? []).reduce(
    (sum, p) => sum + (Array.isArray(p.controls) ? p.controls.length : 0),
    0,
  );
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = join(__dirname, '..', 'fixtures');

// Migrated to @mitre/hdf-fixtures/inspec/ — see bead hdf-libs-e95o. Other
// input fixtures (e.g. minimal.json) remain local to this converter as its
// single-package tested contract.
const SHARED_INPUTS: Record<string, string> = {
  'ubi9-scan.json': inspec.ubi9Scan.path,
  'container-scan.json': inspec.containerScan.path,
  'three-layer-overlay.json': inspec.threeLayerOverlay.path,
  'wrapper.json': inspec.wrapper.path,
};

function inputFixturePath(name: string): string {
  return SHARED_INPUTS[name] ?? join(FIXTURES_DIR, 'input', name);
}

describe('HDF v1.0 to v2.0 Converter', () => {
  describe('convertLegacyHdf', () => {
    it('should convert minimal v1.0 to v2.0', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'ubuntu', release: '20.04' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.baselines).toEqual([]);
      expect(v2.statistics).toEqual({});
      expect(v2.components).toHaveLength(1);
      // release present → osName/osVersion populated even without target_id
      // (mirrors Go).
      expect(v2.components![0]).toEqual({
        type: 'host',
        name: 'ubuntu',
        osName: 'ubuntu',
        osVersion: '20.04',
      });
      expect(v2.tool?.name).toBe('Heimdall Data Format v1');
      expect(v2.tool?.version).toBeUndefined();
      expect(v2.tool?.format).toBeUndefined();
    });

    it('should rename profiles to baselines', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{ name: 'profile1' }, { name: 'profile2' }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.baselines).toHaveLength(2);
      expect(v2.baselines[0]).toEqual({ name: 'profile1' });
      expect(v2.baselines[1]).toEqual({ name: 'profile2' });
    });

    it('should transform platform to targets array', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: {
          name: 'redhat',
          release: '8.5',
          target_id: 'server-123',
        },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.components).toHaveLength(1);
      // Mirrors the Go converter: {type, name} plus osName/osVersion when the
      // platform carries a target_id. No id/release/labels.
      expect(v2.components![0]).toEqual({
        type: 'host',
        name: 'redhat',
        osName: 'redhat',
        osVersion: '8.5',
      });
    });

    it('should emit only {type,name} when target_id is absent', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'debian' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.components![0]).toEqual({ type: 'host', name: 'debian' });
    });

    it('should preserve generator information', () => {
      const generator = { name: 'inspec', version: '4.18.0' };
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
        generator,
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.generator).toEqual(generator);
    });

    it('should preserve timestamp', () => {
      const timestamp = '2024-01-03T12:00:00Z';
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
        timestamp,
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.timestamp).toBe(timestamp);
    });

    it('stamps the converter generator and no timestamp when the source carries neither', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1, '3.4.5');

      // generator identifies the converter that produced the file.
      expect(v2.generator).toEqual({ name: 'legacyhdf-to-hdf', version: '3.4.5' });
      // no result times and no explicit timestamp → undefined (never wall clock).
      expect(v2.timestamp).toBeUndefined();
    });

    it('derives the document timestamp from the latest result start_time', () => {
      const v1: LegacyHDFResults = {
        version: '5.22.3',
        platform: { name: 'redhat' },
        profiles: [
          {
            name: 'p',
            controls: [
              {
                id: 'c-1',
                impact: 0.5,
                results: [
                  { status: 'passed', start_time: '2024-03-01T10:00:00Z' },
                  { status: 'passed', start_time: '2024-03-01T10:05:30-05:00' }, // latest → 15:05:30Z
                  { status: 'passed', start_time: '2024-03-01T09:58:00Z' },
                ],
              },
            ],
          },
        ],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.timestamp).toBe('2024-03-01T15:05:30Z');
    });

    it('ignores results without start_time when deriving the timestamp', () => {
      const v1: LegacyHDFResults = {
        version: '5.22.3',
        platform: { name: 'redhat' },
        profiles: [
          {
            name: 'p',
            controls: [
              { id: 'c-1', impact: 0.5, results: [{ status: 'passed' }] },
              { id: 'c-2', impact: 0.5, results: [{ status: 'passed', start_time: '2024-06-01T00:00:00Z' }] },
            ],
          },
        ],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      // A result without start_time is not an observation; the latest real
      // time wins and no sentinel value can leak into the document.
      expect(v2.timestamp).toBe('2024-06-01T00:00:00Z');
    });

    it('normalizes an offset-bearing explicit timestamp to canonical UTC', () => {
      const v1: LegacyHDFResults = {
        version: '5.22.3',
        platform: { name: 'redhat' },
        timestamp: '2023-11-05T00:00:00-05:00',
        profiles: [
          { name: 'p', controls: [{ id: 'c-1', impact: 0.5, results: [{ status: 'passed', start_time: '2024-03-01T10:00:00Z' }] }] },
        ],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      // Explicit-timestamp precedence must still produce the repo's
      // canonical trimmed-UTC form, never the source's offset rendering.
      expect(v2.timestamp).toBe('2023-11-05T05:00:00Z');
    });

    it('sets InSpec tool identity from a real InSpec version', () => {
      const v1: LegacyHDFResults = {
        version: '5.22.3',
        platform: { name: 'redhat' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.tool).toEqual({ name: 'InSpec', version: '5.22.3', format: 'exec-json' });
    });

    it('keeps the legacy tool label for a non-InSpec (major<2) version', () => {
      const v1: LegacyHDFResults = {
        version: '1.37.6',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.tool).toEqual({ name: 'Heimdall Data Format v1' });
    });

    it('should move unknown fields to extensions.passthrough', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
        customField: 'custom value',
        anotherField: { nested: 'data' },
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.extensions).toBeDefined();
      expect(v2.extensions!.passthrough!.customField).toBe('custom value');
      expect(v2.extensions!.passthrough!.anotherField).toEqual({ nested: 'data' });
      expect(v2.extensions!.passthrough!.v1_version).toBe('1.0.0');
    });

    it('should not create extensions if no unknown fields', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.extensions).toBeUndefined();
    });

    it('should handle platform without release', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test-system' },
        profiles: [],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);

      expect(v2.components![0]).toEqual({
        type: 'host',
        name: 'test-system',
      });
      expect(v2.components![0]).not.toHaveProperty('release');
    });

    // HDF's Statistics is a closed type (unevaluatedProperties: false) holding
    // duration and a requirements hash, and Go carries only duration through
    // LegacyStatistics. So extra legacy keys are projected away rather than
    // copied: copying them emits properties the schema forbids, which today's
    // validator lets pass only because it does not enforce that keyword yet.
    it('projects statistics to duration rather than copying it wholesale', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: { duration: 10.5, total: 100, passed: 80, failed: 15, skipped: 5 },
      };

      expect(convertLegacyHdf(v1).statistics).toEqual({ duration: 10.5 });
    });

    it('should handle undefined profiles with fallback', () => {
      const v1 = {
        version: '1.0.0',
        platform: { name: 'test' },
        statistics: {},
      } as LegacyHDFResults;

      const v2 = convertLegacyHdf(v1);

      expect(v2.baselines).toEqual([]);
    });

    it('should handle undefined statistics with fallback', () => {
      const v1 = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
      } as LegacyHDFResults;

      const v2 = convertLegacyHdf(v1);

      expect(v2.statistics).toEqual({});
    });
  });

  describe('Optional Field Coverage', () => {
    it('should convert all result optional fields', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test-profile',
          controls: [{
            id: 'control-1',
            impact: 0.7,
            results: [{
              status: 'failed',
              code_desc: 'Test code description',
              run_time: 1.5,
              start_time: '2024-01-01T00:00:00Z',
              message: 'Test message',
              exception: 'TestException',
              backtrace: ['line1', 'line2'],
              resource_class: 'File',
              resource_params: { path: '/test' },
              resource_id: '/etc/test',
              skip_message: 'Test skip',
            }],
          }],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      const result = v2.baselines[0].requirements![0].results[0];

      expect(result.codeDesc).toBe('Test code description');
      expect(result.runTime).toBe(1.5);
      expect(result.startTime).toBe('2024-01-01T00:00:00Z');
      expect(result.message).toBe('Test message');
      expect(result.exception).toBe('TestException');
      expect(result.backtrace).toEqual(['line1', 'line2']);
      // v1 resource_class maps to the v2 `resource` field (mirrors Go).
      expect(result.resource).toBe('File');
      expect(result.resourceId).toBe('/etc/test');
      // resourceClass/resourceParams/skipMessage are not Requirement_Result
      // fields and are intentionally dropped.
      expect(result.resourceClass).toBeUndefined();
      expect(result.resourceParams).toBeUndefined();
      expect(result.skipMessage).toBeUndefined();
    });

    it('emits Go zero-value time for an unparseable start_time (schema-valid, not passthrough)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'p',
          controls: [{ id: 'c', impact: 0.5, results: [{ status: 'passed', start_time: 'not-a-date' }] }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      // Matches the Go converter: an unparseable value becomes time.Time{}'s
      // zero rendering rather than an invalid passthrough string.
      expect(v2.baselines[0].requirements![0].results[0].startTime).toBe('0001-01-01T00:00:00Z');
    });

    it('emits Go zero-value time when start_time is absent (startTime stays present)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'p',
          controls: [{ id: 'c', impact: 0.5, results: [{ status: 'passed' }] }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].results[0].startTime).toBe('0001-01-01T00:00:00Z');
    });

    it('normalizes an offset-bearing start_time to UTC', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'p',
          controls: [{ id: 'c', impact: 0.5, results: [{ status: 'passed', start_time: '2026-02-22T15:57:06-05:00' }] }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].results[0].startTime).toBe('2026-02-22T20:57:06Z');
    });

    it('should convert all control/requirement optional fields', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test-profile',
          controls: [{
            id: 'control-1',
            impact: 0.7,
            title: 'Test Title',
            desc: 'Test Description',
            descriptions: [{ label: 'default', data: 'Test' }],
            refs: [{ url: 'https://example.com' }],
            tags: { nist: ['AC-1'] },
            code: 'describe "test" do\nend',
            source_location: { ref: 'test.rb', line: 10 },
            waiver_data: { expiration: '2025-01-01' },
            status: 'not_applicable',
            results: [{ status: 'passed' }],
          }],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      const req = v2.baselines[0].requirements![0];

      expect(req.title).toBe('Test Title');
      expect(req.descriptions).toEqual([{ label: 'default', data: 'Test' }]);
      expect(req.tags).toEqual({ nist: ['AC-1'] });
      expect(req.code).toBe('describe "test" do\nend');
      expect(req.sourceLocation).toEqual({ ref: 'test.rb', line: 10 });
      // The stale v1 control-level not_applicable claim (impact 0.7, passing
      // results) is recomputed away by the ladder — write-path guarantee.
      expect(req.effectiveStatus).toBe('passed');
      // desc and waiver_data are not valid v2 Requirement fields (desc →
      // descriptions; waivers are amendments in v2) and are dropped, matching Go.
      expect(req.desc).toBeUndefined();
      expect(req.waiverData).toBeUndefined();
    });

    it('should convert all status values correctly', () => {
      const statuses = [
        { v1: 'passed', v2: 'passed' },
        { v1: 'failed', v2: 'failed' },
        { v1: 'error', v2: 'error' },
        { v1: 'not_applicable', v2: 'notApplicable' },
        { v1: 'not_reviewed', v2: 'notReviewed' },
        { v1: 'skipped', v2: 'notReviewed' },
      ];

      statuses.forEach(({ v1: v1Status, v2: v2Status }) => {
        const v1: LegacyHDFResults = {
          version: '1.0.0',
          platform: { name: 'test' },
          profiles: [{
            name: 'test',
            controls: [{
              id: 'test',
              impact: 0.5,
              status: v1Status,
              results: [{ status: v1Status }],
            }],
          }],
          statistics: {},
        };

        const v2 = convertLegacyHdf(v1);
        expect(v2.baselines[0].requirements![0].effectiveStatus).toBe(v2Status);
        expect(v2.baselines[0].requirements![0].results[0].status).toBe(v2Status);
      });
    });

    it('should default unknown status values to notReviewed', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'test',
            impact: 0.5,
            status: 'custom_status',
            results: [{ status: 'custom_result_status' }],
          }],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('notReviewed');
      expect(v2.baselines[0].requirements![0].results![0].status).toBe('notReviewed');
    });

    it('should convert group with all optional fields', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test-profile',
          groups: [{
            id: 'group-1',
            title: 'Group Title',
            controls: ['control-1', 'control-2'],
          }],
          controls: [],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      const group = v2.baselines[0].groups![0];

      expect(group.id).toBe('group-1');
      expect(group.title).toBe('Group Title');
      expect(group.requirements).toEqual(['control-1', 'control-2']);
    });

    // Requirement_Group is closed (unevaluatedProperties: false), so an
    // undeclared key fails the 2020-12 validator this release enforces. Go
    // builds a typed RequirementGroup and drops such keys; emit the same three
    // fields here rather than copying whatever the legacy group carried.
    it('emits only the group fields HDF declares', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test-profile',
          groups: [{
            id: 'controls/example.rb',
            title: 'Group Title',
            controls: ['control-1'],
            note: 'extra',
            sort_order: 3,
          }],
          controls: [],
        }],
        statistics: {},
      };

      const group = convertLegacyHdf(v1).baselines[0].groups![0];

      expect(Object.keys(group).sort()).toEqual(['id', 'requirements', 'title']);
    });

    it('should convert dependency with all optional fields', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test-profile',
          depends: [{
            name: 'dep-profile',
            url: 'https://example.com/profile',
            path: '/path/to/profile',
            git: 'https://github.com/test/profile.git',
            branch: 'main',
            tag: 'v1.0.0',
            commit: 'abc123',
            version: '1.0.0',
            supermarket: 'test/profile',
            compliance: { name: 'compliance' },
            status: 'loaded',
            skip_message: 'Skipped',
          }],
          controls: [],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      const dep = v2.baselines[0].depends![0];

      expect(dep.name).toBe('dep-profile');
      expect(dep.url).toBe('https://example.com/profile');
      expect(dep.path).toBe('/path/to/profile');
      expect(dep.git).toBe('https://github.com/test/profile.git');
      expect(dep.branch).toBe('main');
      expect(dep.supermarket).toBe('test/profile');
      expect(dep.compliance).toEqual({ name: 'compliance' });
      expect(dep.status).toBe('loaded');
      // tag, commit and version are not part of the legacy format and HDF's
      // Dependency is closed, so they are dropped rather than emitted; the
      // overlapping skip_message folds into the declared statusMessage.
      expect(dep).not.toHaveProperty('tag');
      expect(dep).not.toHaveProperty('commit');
      expect(dep).not.toHaveProperty('version');
      expect(dep).not.toHaveProperty('skipMessage');
      expect(dep.statusMessage).toBe('Skipped');
    });

    it('should convert profile/baseline with all optional fields', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test-profile',
          version: '1.0.0',
          title: 'Test Profile',
          maintainer: 'Test Maintainer',
          summary: 'Test Summary',
          license: 'Apache-2.0',
          copyright: 'Copyright 2024',
          copyright_email: 'test@example.com',
          supports: [{ platform: 'ubuntu' }],
          attributes: [{ name: 'attr1', options: { type: 'String', value: 'v1' } }],
          status: 'loaded',
          sha256: 'abc123',
          parent_profile: 'parent-profile',
          status_message: 'Status message',
          skip_message: 'Skip message',
          groups: [],
          controls: [],
          depends: [],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      const baseline = v2.baselines[0];

      expect(baseline.version).toBe('1.0.0');
      expect(baseline.title).toBe('Test Profile');
      expect(baseline.maintainer).toBe('Test Maintainer');
      expect(baseline.summary).toBe('Test Summary');
      expect(baseline.license).toBe('Apache-2.0');
      expect(baseline.copyright).toBe('Copyright 2024');
      expect(baseline.copyrightEmail).toBe('test@example.com');
      expect(baseline.supports).toEqual([{ platform: 'ubuntu' }]);
      expect(baseline.inputs).toEqual([{ name: 'attr1', type: 'String', value: 'v1' }]);
      expect(baseline.status).toBe('loaded');
      expect(baseline.integrity).toEqual({ algorithm: 'sha256', checksum: 'abc123' });
      expect(baseline.parentBaseline).toBe('parent-profile');
      // status_message carries text, so it holds the one declared slot and the
      // overlapping skip_message folds away; the closed baseline forbids the
      // skipMessage key this used to assert.
      expect(baseline.statusMessage).toBe('Status message');
      expect(baseline).not.toHaveProperty('skipMessage');
    });

    it('should drop unknown fields in results (closed v2 shape)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'test',
            impact: 0.5,
            results: [{
              status: 'passed',
              custom_field: 'custom_value',
            }],
          }],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      // Requirement_Result is a closed schema shape; unknown v1 fields are not
      // carried (matches the Go converter).
      expect(v2.baselines[0].requirements![0].results[0]).not.toHaveProperty('custom_field');
    });

    it('should drop unknown fields in controls (closed v2 shape)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'test',
            impact: 0.5,
            custom_control_field: 'custom',
            results: [],
          }],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0]).not.toHaveProperty('custom_control_field');
    });

    it('should drop unknown fields in groups (closed v2 shape)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          groups: [{
            id: 'group1',
            controls: [],
            custom_group_field: 'custom',
          }],
          controls: [],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].groups![0]).not.toHaveProperty('custom_group_field');
    });

    it('should drop unknown fields in dependencies (closed v2 shape)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          depends: [{
            name: 'dep',
            custom_dep_field: 'custom',
          }],
          controls: [],
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      // Dependency is as closed as the baseline below it. This used to copy any
      // unrecognized key straight through, which could only ever produce a
      // document the validator rejects.
      expect(v2.baselines[0].depends![0]).not.toHaveProperty('custom_dep_field');
      expect(v2.baselines[0].depends![0]).toEqual({ name: 'dep' });
    });

    it('should drop unknown fields in profiles/baselines (closed v2 shape)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [],
          custom_profile_field: 'custom',
        }],
        statistics: {},
      };

      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0]).not.toHaveProperty('custom_profile_field');
    });
  });

  // --- Real InSpec fixture (ubi9 STIG scan, 452 controls) ---

  describe('ubi9-scan fixture (real InSpec exec-json)', () => {
    const raw = readFileSync(
      inputFixturePath('ubi9-scan.json'),
      'utf-8'
    );
    const v1 = JSON.parse(raw) as LegacyHDFResults;

    it('should be detected as valid HDF v1.0', () => {
      expect(isLegacyHdf(v1)).toBe(true);
    });

    it('should convert without throwing', () => {
      expect(() => convertLegacyHdf(v1)).not.toThrow();
    });

    it('should produce one baseline from one profile', () => {
      const v2 = convertLegacyHdf(v1);
      expectValidResults(v2);
      expect(v2.baselines).toHaveLength(1);
      expect(v2.baselines[0].name).toBe(
        'redhat-enterprise-linux-9-stig-baseline'
      );
    });

    it('should convert all 452 controls to requirements', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements).toHaveLength(452);
    });

    it('should map platform to target', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.components).toHaveLength(1);
      // target_id present → osName/osVersion populated (mirrors Go).
      expect(v2.components![0]).toEqual({
        type: 'host',
        name: 'redhat',
        osName: 'redhat',
        osVersion: '9.7',
      });
    });

    it('should preserve statistics', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.statistics).toMatchObject({ duration: 47.904315 });
    });

    it('should normalize status values', () => {
      const v2 = convertLegacyHdf(v1);
      const reqs = v2.baselines[0].requirements!;
      const statuses = reqs.map((r) => r.effectiveStatus);
      expect(statuses).toContain('passed');
      expect(statuses).toContain('failed');
      expect(statuses).toContain('notApplicable');
      expect(statuses).toContain('notReviewed');
      // skipped in v1 → notReviewed in v2 (no raw 'skipped' should remain)
      expect(statuses).not.toContain('skipped');
      expect(statuses).not.toContain('not_applicable');
    });

    it('should preserve NIST tags on controls', () => {
      const v2 = convertLegacyHdf(v1);
      const withNist = v2.baselines[0].requirements!.filter(
        (r) => r.tags?.['nist']
      );
      expect(withNist.length).toBeGreaterThan(0);
    });

    it('should preserve sha256 as integrity', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].integrity).toEqual({
        algorithm: 'sha256',
        checksum: expect.stringMatching(/^[a-f0-9]{64}$/),
      });
    });

    it('maps profile supports onto the baseline (real data)', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].supports).toEqual([{ platformFamily: 'redhat', release: '9.*' }]);
    });

    it('maps control refs onto requirements (real DPMS ref)', () => {
      const v2 = convertLegacyHdf(v1);
      const sawDpms = v2.baselines[0].requirements!.some(
        (r) =>
          Array.isArray(r.refs) &&
          r.refs.some((ref) => (ref as { ref?: unknown }).ref === 'DPMS Target Red Hat Enterprise Linux 9'),
      );
      expect(sawDpms).toBe(true);
    });

    // Ground-truth anchor: golden parity proves Go and TS AGREE but not that
    // either is CORRECT. This ties the emitted requirement count to a count
    // derived independently from the source. ubi9-scan is single-profile, so no
    // overlay flattening occurs and the converter must emit exactly one
    // requirement per profiles[0].controls[] entry.
    it('emits one requirement per source control (input-derived anchor)', () => {
      expect(v1.profiles).toHaveLength(1);
      const v2 = convertLegacyHdf(v1);
      assertRequirementCount(
        v2,
        countProfileControls(raw),
        'ubi9-scan.json: one requirement per profiles[0].controls[] (single profile, no overlay flatten)',
      );
    });
  });

  describe('overlay flattening — deep nesting (3-layer overlay)', () => {
    const raw = readFileSync(
      inputFixturePath('three-layer-overlay.json'),
      'utf-8'
    );
    const v1 = JSON.parse(raw) as LegacyHDFResults;

    it('should flatten 3 profiles into 1 baseline', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines).toHaveLength(1);
    });

    it('should produce exactly 247 deduplicated requirements', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements).toHaveLength(247);
    });

    it('should have results on every requirement (from base profile)', () => {
      const v2 = convertLegacyHdf(v1);
      const withResults = v2.baselines[0].requirements!.filter(
        (r) => r.results && r.results.length > 0
      );
      expect(withResults).toHaveLength(247);
    });

    it('should clear parentBaseline on flattened output', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].parentBaseline).toBeUndefined();
    });

    it('should use top overlay name as baseline name', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].name).toContain('second-layer');
    });
  });

  describe('overlay flattening — wide nesting (wrapper)', () => {
    const raw = readFileSync(
      inputFixturePath('wrapper.json'),
      'utf-8'
    );
    const v1 = JSON.parse(raw) as LegacyHDFResults;

    it('should flatten 4 profiles into 1 baseline', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines).toHaveLength(1);
    });

    it('should produce 534 aggregated requirements', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements).toHaveLength(534);
    });

    it('should use wrapper name as baseline name', () => {
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].name).toBe('wrapper');
    });
  });

  describe('overlay flattening — passthrough (no overlays)', () => {
    it('should pass through single-profile input unchanged', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'simple-profile',
          controls: [
            { id: 'V-1', impact: 0.5, results: [{ status: 'passed', code_desc: 'test' }] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines).toHaveLength(1);
      expect(v2.baselines[0].name).toBe('simple-profile');
      expect(v2.baselines[0].requirements).toHaveLength(1);
    });
  });

  // InSpec scores a control it considers inapplicable 0 and reports no pass or
  // fail for it. That is a verdict, not missing data, and the canonical ladder
  // no longer reads impact — so this importer states it as an explicit
  // notApplicable result, where the claim survives.
  // Parity: TestConvertV1ToV2_TranslatesInSpecImpactZeroToNotApplicableResult.
  describe('impact=0 → a synthesized notApplicable result', () => {
    const oneControl = (control: Record<string, unknown>): LegacyHDFResults => ({
      version: '1.0.0',
      platform: { name: 'test' },
      profiles: [{ name: 'test', controls: [control as never] }],
      statistics: {},
    });

    it('appends an explicit notApplicable result to a skipped impact-0 control', () => {
      const v1 = oneControl({
        id: 'V-1',
        impact: 0,
        results: [{ status: 'skipped', start_time: '2026-01-01T00:00:00Z' }],
      });
      const req = convertLegacyHdf(v1).baselines[0].requirements![0];

      expect(req.results).toHaveLength(2);
      expect(req.results![1].status).toBe('notApplicable');
      expect(req.results![1].codeDesc).toBeTruthy();
      expect(req.results![1].startTime).toBe(req.results![0].startTime);
      expect(req.effectiveStatus).toBe('notApplicable');
      expect(req.impact).toBe(0);
    });

    it('appends one to an impact-0 control with no results at all', () => {
      const req = convertLegacyHdf(oneControl({ id: 'V-1', impact: 0 })).baselines[0]
        .requirements![0];

      expect(req.results).toHaveLength(1);
      expect(req.results![0].status).toBe('notApplicable');
      expect(req.effectiveStatus).toBe('notApplicable');
    });

    it('does not translate above impact 0', () => {
      const req = convertLegacyHdf(
        oneControl({ id: 'V-1', impact: 0.7, results: [{ status: 'skipped' }] })
      ).baselines[0].requirements![0];

      expect(req.results).toHaveLength(1);
      expect(req.effectiveStatus).toBe('notReviewed');
    });

    it('does not translate when the results establish something', () => {
      // failed, passed and error all outrank notApplicable in worst-wins, so
      // appending would be inert; not appending keeps results[] honest about
      // what the tool actually reported.
      for (const [result, want] of [
        ['failed', 'failed'],
        ['passed', 'passed'],
        ['error', 'error'],
        ['not_applicable', 'notApplicable'],
      ]) {
        const req = convertLegacyHdf(
          oneControl({ id: 'V-1', impact: 0, results: [{ status: result }] })
        ).baselines[0].requirements![0];

        expect(req.results, `result ${result}`).toHaveLength(1);
        expect(req.effectiveStatus, `result ${result}`).toBe(want);
      }
    });

    it('leaves a scored control alone', () => {
      const req = convertLegacyHdf(
        oneControl({ id: 'V-2', impact: 0.7, results: [{ status: 'passed' }] })
      ).baselines[0].requirements![0];

      expect(req.effectiveStatus).toBe('passed');
    });

    it('a passing result at impact 0 reports passed, not notApplicable', () => {
      // A passing result outranks the synthesized notApplicable in worst-wins,
      // so the scope translation cannot bury evidence that the check ran. No
      // InSpec source in hdf-fixtures/inspec/ carries this shape — every
      // impact-0 control there reports no pass or fail at all.
      const req = convertLegacyHdf(
        oneControl({ id: 'V-1', impact: 0, status: 'passed', results: [{ status: 'passed' }] })
      ).baselines[0].requirements![0];

      expect(req.effectiveStatus).toBe('passed');
    });

    it('the error synthesis still wins at impact 0', () => {
      const req = convertLegacyHdf(
        oneControl({ id: 'V-1', impact: 0, status: 'error', results: [{ status: 'skipped' }] })
      ).baselines[0].requirements![0];

      expect(req.effectiveStatus).toBe('error');
    });

    it('recomputes effectiveStatus from results when the control-level status is stale', () => {
      const cases: Array<{ impact: number; status: string; results: string[]; expected: string }> = [
        { impact: 0, status: 'not_applicable', results: ['error'], expected: 'error' },
        { impact: 0.5, status: 'passed', results: ['failed'], expected: 'failed' },
      ];
      for (const c of cases) {
        const v1: LegacyHDFResults = {
          version: '1.0.0',
          platform: { name: 'test' },
          profiles: [{
            name: 'test',
            controls: [{
              id: 'V-1', impact: c.impact, status: c.status,
              results: c.results.map((s) => ({ status: s, start_time: '2026-01-01T00:00:00Z' })),
            }],
          }],
          statistics: {},
        };
        const v2 = convertLegacyHdf(v1);
        expect(v2.baselines[0].requirements![0].effectiveStatus).toBe(c.expected);
      }
    });

    it('synthesizes an errored result from a control-level error the results lack', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'V-1', impact: 0.5, status: 'error',
            results: [
              { status: 'passed', start_time: '2026-01-01T00:00:00Z' },
              { status: 'passed', start_time: '2026-01-02T00:00:00Z' },
            ],
          }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      const req = v2.baselines[0].requirements![0];
      expect(req.results).toHaveLength(3);
      const synth = req.results![2];
      expect(synth.status).toBe('error');
      expect(synth.codeDesc).toBeTruthy();
      expect(synth.startTime).toBe('2026-01-01T00:00:00Z');
      expect(req.effectiveStatus).toBe('error');

      // No synthesis when the results already carry the error.
      const v1b: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'V-1', impact: 0.5, status: 'error',
            results: [{ status: 'error', start_time: '2026-01-01T00:00:00Z' }],
          }],
        }],
        statistics: {},
      };
      expect(convertLegacyHdf(v1b).baselines[0].requirements![0].results).toHaveLength(1);
    });

    it('should classify 27 impact=0 controls as notApplicable in Three_Layer fixture', () => {
      const raw = readFileSync(
        inputFixturePath('three-layer-overlay.json'),
        'utf-8'
      );
      const v1 = JSON.parse(raw) as LegacyHDFResults;
      const v2 = convertLegacyHdf(v1);
      const reqs = v2.baselines[0].requirements!;
      const notApplicable = reqs.filter(r => r.effectiveStatus === 'notApplicable');
      expect(notApplicable).toHaveLength(27);

      // All 27 should have impact=0
      for (const r of notApplicable) {
        expect(r.impact).toBe(0);
      }
    });
  });

  describe('effectiveStatus always computed from results', () => {
    it('should set effectiveStatus=passed when all results passed', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [
            { id: 'V-1', impact: 0.7, results: [{ status: 'passed' }] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('passed');
    });

    it('should set effectiveStatus=failed when any result failed', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [
            { id: 'V-1', impact: 0.7, results: [{ status: 'passed' }, { status: 'failed' }] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('failed');
    });

    it('should set effectiveStatus=passed when mixed passed+skipped (not all passed)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [
            { id: 'V-1', impact: 0.7, results: [{ status: 'skipped' }, { status: 'passed' }] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('passed');
    });

    it('should set effectiveStatus=notReviewed when all results skipped', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [
            { id: 'V-1', impact: 0.5, results: [{ status: 'skipped' }] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('notReviewed');
    });

    it('should set effectiveStatus=notReviewed when no results', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [
            { id: 'V-1', impact: 0.5, results: [] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('notReviewed');
    });

    it('should set effectiveStatus=error when any result errored', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [
            { id: 'V-1', impact: 0.7, results: [{ status: 'passed' }, { status: 'error' }] },
          ],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].effectiveStatus).toBe('error');
    });

    it('Three_Layer fixture: every control has effectiveStatus set', () => {
      const raw = readFileSync(
        inputFixturePath('three-layer-overlay.json'),
        'utf-8'
      );
      const v1 = JSON.parse(raw) as LegacyHDFResults;
      const v2 = convertLegacyHdf(v1);
      const reqs = v2.baselines[0].requirements!;
      const withoutES = reqs.filter(r => r.effectiveStatus === undefined);
      expect(withoutES).toHaveLength(0);
    });

    it('Three_Layer fixture: counts match expected (73 passed, 138 failed, 27 NA, 9 NR)', () => {
      const raw = readFileSync(
        inputFixturePath('three-layer-overlay.json'),
        'utf-8'
      );
      const v1 = JSON.parse(raw) as LegacyHDFResults;
      const v2 = convertLegacyHdf(v1);
      const reqs = v2.baselines[0].requirements!;
      const counts = { passed: 0, failed: 0, notApplicable: 0, notReviewed: 0, error: 0 };
      for (const r of reqs) {
        const es = r.effectiveStatus as string;
        if (es in counts) counts[es as keyof typeof counts]++;
      }
      expect(counts.passed).toBe(73);
      expect(counts.failed).toBe(138);
      expect(counts.notApplicable).toBe(27);
      expect(counts.notReviewed).toBe(9);
      expect(counts.error).toBe(0);
    });
  });

  describe('severity from tags.severity', () => {
    it('should populate severity from tags.severity for NA controls (impact=0)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'V-1',
            impact: 0,
            tags: { severity: 'medium', nist: ['AC-1'] },
            results: [{ status: 'skipped' }],
          }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      const req = v2.baselines[0].requirements![0];
      expect(req.severity).toBe('medium');
      expect(req.effectiveStatus).toBe('notApplicable');
    });

    it('should populate severity from tags.severity for non-NA controls', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'V-1',
            impact: 0.7,
            tags: { severity: 'high' },
            results: [{ status: 'passed' }],
          }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].severity).toBe('high');
    });

    it('should fall back to impact-derived severity when tags.severity missing', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'V-1',
            impact: 0.7,
            results: [{ status: 'passed' }],
          }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].severity).toBe('high');
    });

    it('should map impact values to correct severity levels', () => {
      const cases = [
        { impact: 0.9, expected: 'critical' },
        { impact: 0.7, expected: 'high' },
        { impact: 0.5, expected: 'medium' },
        { impact: 0.3, expected: 'low' },
        { impact: 0, expected: 'informational' }, // canonical bands: 0 → informational (never 'none')
      ];
      for (const { impact, expected } of cases) {
        const v1: LegacyHDFResults = {
          version: '1.0.0',
          platform: { name: 'test' },
          profiles: [{
            name: 'test',
            controls: [{ id: 'V-1', impact, results: [] }],
          }],
          statistics: {},
        };
        const v2 = convertLegacyHdf(v1);
        expect(v2.baselines[0].requirements![0].severity).toBe(expected);
      }
    });

    it('should ignore invalid tags.severity values and fall back to impact', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'test',
          controls: [{
            id: 'V-1',
            impact: 0.7,
            tags: { severity: 'bogus' },
            results: [{ status: 'passed' }],
          }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].requirements![0].severity).toBe('high');
    });

    it('ubi9 fixture: NA controls should have severity from tags, not "none"', () => {
      const raw = readFileSync(inputFixturePath('ubi9-scan.json'), 'utf-8');
      const v1 = JSON.parse(raw) as LegacyHDFResults;
      const v2 = convertLegacyHdf(v1);
      const reqs = v2.baselines[0].requirements!;

      // SV-257779 has impact=0 (NA) but tags.severity=medium
      const sv257779 = reqs.find(r => r.id === 'SV-257779');
      expect(sv257779).toBeDefined();
      expect(sv257779!.effectiveStatus).toBe('notApplicable');
      expect(sv257779!.severity).toBe('medium');

      // No NA control should have severity "none" when tags.severity exists
      const naWithNone = reqs.filter(
        r => r.effectiveStatus === 'notApplicable' && r.severity === 'none'
      );
      expect(naWithNone).toHaveLength(0);
    });
  });

  // ── v1 field fidelity (bead hdf-libs-9q8o) ──────────────────
  describe('v1 field fidelity', () => {
    function singleControl(control: Record<string, unknown>): LegacyHDFResults {
      return {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{ name: 'p', controls: [control as never] }],
        statistics: {},
      };
    }

    it('maps a string-valued control ref to requirement refs', () => {
      const v2 = convertLegacyHdf(
        singleControl({ id: 'V-1', impact: 0.5, refs: [{ ref: 'DPMS Target Red Hat Enterprise Linux 9' }] }),
      );
      expect(v2.baselines[0].requirements![0].refs).toEqual([
        { ref: 'DPMS Target Red Hat Enterprise Linux 9' },
      ]);
    });

    it('maps a bare-string ref element', () => {
      const v2 = convertLegacyHdf(singleControl({ id: 'V-1', impact: 0.5, refs: ['NIST SP 800-53'] }));
      expect(v2.baselines[0].requirements![0].refs).toEqual([{ ref: 'NIST SP 800-53' }]);
    });

    it('preserves url and uri on a ref', () => {
      const v2 = convertLegacyHdf(
        singleControl({ id: 'V-1', impact: 0.5, refs: [{ ref: 'doc', url: 'https://example.com', uri: 'urn:x' }] }),
      );
      expect(v2.baselines[0].requirements![0].refs).toEqual([
        { ref: 'doc', url: 'https://example.com', uri: 'urn:x' },
      ]);
    });

    it('maps an array-of-objects ref through unchanged', () => {
      const v2 = convertLegacyHdf(
        singleControl({ id: 'V-1', impact: 0.5, refs: [{ ref: [{ url: 'https://example.com/doc' }] }] }),
      );
      expect(v2.baselines[0].requirements![0].refs).toEqual([
        { ref: [{ url: 'https://example.com/doc' }] },
      ]);
    });

    it('drops an empty ref array (no content)', () => {
      const v2 = convertLegacyHdf(singleControl({ id: 'V-1', impact: 0.5, refs: [{ ref: [] }] }));
      expect(v2.baselines[0].requirements![0].refs).toBeUndefined();
    });

    it('maps result skip_message to result.message when message is absent', () => {
      const v2 = convertLegacyHdf(
        singleControl({
          id: 'V-1',
          impact: 0.5,
          results: [{ status: 'skipped', skip_message: 'Skipped control due to only_if condition' }],
        }),
      );
      expect(v2.baselines[0].requirements![0].results![0].message).toBe(
        'Skipped control due to only_if condition',
      );
    });

    it('does not override an explicit result message with skip_message', () => {
      const v2 = convertLegacyHdf(
        singleControl({
          id: 'V-1',
          impact: 0.5,
          results: [{ status: 'failed', message: 'real message', skip_message: 'skip message' }],
        }),
      );
      expect(v2.baselines[0].requirements![0].results![0].message).toBe('real message');
    });

    it('maps profile supports (hyphenated keys) to baseline supports (camelCase)', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{
          name: 'p',
          supports: [
            { 'platform-family': 'redhat', release: '9.*' },
            { 'platform-name': 'centos', release: '7.*' },
            { platform: 'os' },
          ],
          controls: [{ id: 'V-1', impact: 0.5, results: [{ status: 'passed' }] }],
        }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].supports).toEqual([
        { platformFamily: 'redhat', release: '9.*' },
        { platformName: 'centos', release: '7.*' },
        { platform: 'os' },
      ]);
    });

    it('drops supports entries with no recognized keys', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [{ name: 'p', supports: [{ 'unknown-key': 'x' }, {}], controls: [] }],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.baselines[0].supports).toBeUndefined();
    });

    it('populates osName/osVersion from release even without target_id', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'centos', release: '7.9.2009' },
        profiles: [],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.components![0]).toEqual({ type: 'host', name: 'centos', osName: 'centos', osVersion: '7.9.2009' });
    });

    it('leaves OS fields unset when neither release nor target_id present', () => {
      const v1: LegacyHDFResults = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };
      const v2 = convertLegacyHdf(v1);
      expect(v2.components![0]).toEqual({ type: 'host', name: 'test' });
    });
  });

  describe('isLegacyHdf', () => {
    it('should return true for valid v1.0 structure', () => {
      const data = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(true);
    });

    it('should return false for v2.0 structure (baselines instead of profiles)', () => {
      const data = {
        baselines: [],
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });

    it('should return false for null', () => {
      expect(isLegacyHdf(null)).toBe(false);
    });

    it('should return false for undefined', () => {
      expect(isLegacyHdf(undefined)).toBe(false);
    });

    it('should return false for non-object types', () => {
      expect(isLegacyHdf('string')).toBe(false);
      expect(isLegacyHdf(123)).toBe(false);
      expect(isLegacyHdf(true)).toBe(false);
      expect(isLegacyHdf([])).toBe(false);
    });

    it('should return false if missing version', () => {
      const data = {
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });

    it('should return false if missing profiles', () => {
      const data = {
        version: '1.0.0',
        platform: { name: 'test' },
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });

    it('should return false if missing platform', () => {
      const data = {
        version: '1.0.0',
        profiles: [],
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });

    it('should return false if platform is null', () => {
      const data = {
        version: '1.0.0',
        platform: null,
        profiles: [],
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });

    it('should return false if profiles is not an array', () => {
      const data = {
        version: '1.0.0',
        platform: { name: 'test' },
        profiles: {},
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });

    it('should return false if version is not a string', () => {
      const data = {
        version: 1.0,
        platform: { name: 'test' },
        profiles: [],
        statistics: {},
      };

      expect(isLegacyHdf(data)).toBe(false);
    });
  });
});

// Go↔TS byte-for-byte parity on the overlay-flattening output is now owned by
// snapshot.test.ts (the shared harness). This test retains the orthogonal
// schema-validation coverage the harness does not provide: the flattened
// overlay result must validate against hdf-results.
describe('three-layer-overlay overlay output', () => {
  it('is schema-valid after overlay flattening', () => {
    const v1 = JSON.parse(readFileSync(inputFixturePath('three-layer-overlay.json'), 'utf-8')) as LegacyHDFResults;
    expectValidResults(convertLegacyHdf(v1));
  });
});

// Parity peer of the Go TestDowngradeV3ToV2_FlattensAmendments
// (hdf-converters/shared/go/hdfversion/hdf_version_test.go). Reads the SAME fixture
// and asserts the same flatten, so the amendment-flattening logic cannot drift
// between the two languages even though the CLI transform is Go-only.
describe('object-valued resource_id (Go parity)', () => {
  // Canonical form of { minimum_password_length: 12, require_symbols: true } —
  // identical to the Go peer's canonicalObjectResourceID.
  const canonicalObjectResourceId = '{"minimum_password_length":12,"require_symbols":true}';

  it('normalizes an object resource_id to canonical JSON while keeping strings as-is', () => {
    const v1 = {
      version: '7.0.107',
      platform: {name: 'aws', release: '1.0.0'},
      profiles: [{
        name: 'mixed',
        controls: [
          {id: 'C-string', impact: 0.5, results: [{status: 'passed', code_desc: 'ok', start_time: '2026-09-11T00:00:00Z', resource_id: '/etc/passwd'}]},
          {id: 'C-object', impact: 0.5, results: [{status: 'passed', code_desc: 'ok', start_time: '2026-09-11T00:00:00Z', resource_id: {minimum_password_length: 12, require_symbols: true}}]},
        ],
        groups: [], supports: [], attributes: [],
      }],
      statistics: {},
    } as unknown as LegacyHDFResults;

    const v2 = convertLegacyHdf(v1);
    const byId = Object.fromEntries(v2.baselines[0].requirements!.map((r) => [r.id, r]));
    expect(v2.baselines[0].requirements).toHaveLength(2); // zero results dropped
    expect(byId['C-string']!.results[0]!.resourceId).toBe('/etc/passwd');
    expect(byId['C-object']!.results[0]!.resourceId).toBe(canonicalObjectResourceId);
  });
});

describe('descriptions default synthesis (Go parity)', () => {
  it('synthesizes the required default description from desc when the source has none', () => {
    const v1 = {
      version: '1.0.0',
      platform: {name: 'x'},
      profiles: [{
        name: 'p',
        controls: [{id: 'C-1', impact: 0.5, desc: 'control discussion text', tags: {}, results: [{status: 'passed', code_desc: 'ok', start_time: '2026-09-11T00:00:00Z'}]}],
        groups: [], supports: [], attributes: [],
      }],
      statistics: {},
    } as unknown as LegacyHDFResults;

    const v2 = convertLegacyHdf(v1);
    const descs = v2.baselines[0].requirements![0].descriptions!;
    const def = descs.find((d) => d.label === 'default');
    expect(def).toBeDefined();
    expect(def!.data).toBe('control discussion text');
    // A SAF-style control (no descriptions[]) up-pins to schema-valid v3.
    expectValidResults(v2);
  });
});

describe('downgradeToLegacyHdf downgrade (Go parity)', () => {
  const fixture = join(__dirname, '..', '..', '..', 'shared', 'go', 'hdfversion', 'testdata', 'modern_with_amendments.json');

  it('flattens amendments into the legacy shape, matching the Go transform', () => {
    const v2 = JSON.parse(readFileSync(fixture, 'utf-8')) as HDFV2Results;
    const { hdf, warnings } = downgradeToLegacyHdf(v2);

    expect(hdf.version).toBe('5.22.65'); // gap C: version reconstructed from the source tool

    // The downgraded document must satisfy the InSpec exec-json schema Heimdall loads:
    // every required key on every element, and result statuses within InSpec's enum.
    expect(hdf.platform).toHaveProperty('release');
    const profile = hdf.profiles[0]!;
    for (const k of ['attributes', 'controls', 'groups', 'name', 'sha256', 'supports']) {
      expect(profile).toHaveProperty(k);
    }
    const validStatus = new Set(['passed', 'failed', 'error', 'skipped']);
    for (const c of profile.controls ?? []) {
      for (const k of ['id', 'impact', 'refs', 'results', 'source_location', 'tags']) {
        expect(c).toHaveProperty(k);
      }
      for (const r of c.results ?? []) {
        expect(r).toHaveProperty('code_desc');
        expect(r).toHaveProperty('start_time');
        expect(validStatus.has(r.status)).toBe(true);
      }
    }

    const controls = hdf.profiles[0]!.controls ?? [];
    const byId = Object.fromEntries(controls.map((c) => [c.id, c]));

    // Waiver: control status flattened to effective (passed); raw result preserved (failed); breadcrumb present.
    const waiver = byId['V-001-waiver']!;
    expect(waiver.status).toBe('passed');
    expect(waiver.waiver_data?.override_type).toBe('waiver');
    expect(waiver.waiver_data?.skipped_due_to_waiver).toBe(true);
    expect(waiver.results?.[0]!.status).toBe('failed');

    // False positive: flattened, breadcrumb records the disposition type.
    expect(byId['V-002-fp']!.status).toBe('passed');
    expect(byId['V-002-fp']!.waiver_data?.override_type).toBe('falsePositive');

    // POA&M: not representable — control stays failed, breadcrumb + warning.
    const poam = byId['V-003-poam']!;
    expect(poam.status).toBe('failed');
    expect(poam.waiver_data).toHaveProperty('not_representable_in_v2');

    // riskAdjustment: effective (re-scored) impact + carried resource fields.
    const risk = byId['V-004-risk']!;
    expect(risk.impact).toBeCloseTo(0.3, 9);
    expect(risk.results?.[0]!.resource_class).toBe('file');
    expect(risk.results?.[0]!.resource_id).toBe('/etc/audit/auditd.conf');
    // refs carried into the v2 refs slot; cwe/severity mirrored into tags for Heimdall.
    expect(risk.refs).toBeDefined();
    expect(risk.tags?.cweid).toEqual(['CWE-79']);
    expect(risk.tags?.severity).toBe('medium');

    // Part B: the non-representable POA&M is surfaced as a warning, not dropped silently.
    const joined = warnings.join('\n');
    expect(joined).toContain('V-003-poam');
    expect(joined).toContain('POA&M');
  });

  it('round-trips the profile sha256 fingerprint through v1→v2→v1 (GH #163)', () => {
    const v1 = {
      version: '1.0.0',
      platform: {name: 'rhel', release: '9'},
      profiles: [{name: 'p', sha256: '570c6a9e8a19093085ead8b98d88ba9dc', controls: [], groups: [], supports: [], attributes: []}],
      statistics: {},
    } as unknown as LegacyHDFResults;
    const v2 = convertLegacyHdf(v1);
    const {hdf} = downgradeToLegacyHdf(v2);
    // The fingerprint survives inspec(v1)→modern(v2/integrity)→legacy(v1/sha256).
    expect(hdf.profiles[0]!.sha256).toBe('570c6a9e8a19093085ead8b98d88ba9dc');
  });

  // Asserted v3->v2 only, NOT as a v2->v3->v2 round trip: overlay flattening merges
  // a legacy parent/child chain into one baseline with no parentBaseline at all, so
  // a round trip has no parent left to carry. Measured on the real three-layer
  // fixture -- 3 profiles upgrade to 1 baseline. The parent matters for v3
  // documents that carry it, which is what Heimdall's inspecjs reads.
  it('maps parentBaseline to parent_profile on downgrade', () => {
    const v2 = {
      baselines: [
        {name: 'wrapper', requirements: []},
        {name: 'child', parentBaseline: 'wrapper', requirements: []},
      ],
      statistics: {},
    } as unknown as HDFV2Results;
    const {hdf} = downgradeToLegacyHdf(v2);
    expect(hdf.profiles[1]!.parent_profile).toBe('wrapper');
  });

  it('carries every parentBaseline from the real multilayered fixture', () => {
    const v2 = JSON.parse(results.inspecMultilayered.read()) as HDFV2Results;
    const {hdf} = downgradeToLegacyHdf(v2);
    // The fixture's own parents, in order; the first baseline has none.
    expect(hdf.profiles.map((p) => p.parent_profile)).toEqual([
      undefined,
      'metawrapper',
      'wrapper',
      'wrapper',
      'metawrapper',
    ]);
  });

  it('omits parent_profile entirely when the baseline declares no parent', () => {
    const v2 = {
      baselines: [
        {name: 'no-parent', requirements: []},
        {name: 'null-parent', parentBaseline: null, requirements: []},
      ],
      statistics: {},
    } as unknown as HDFV2Results;
    const {hdf} = downgradeToLegacyHdf(v2);
    // Absent and explicitly-empty are different claims in the legacy schema, so a
    // missing parent leaves the key off rather than emitting null or ''.
    for (const profile of hdf.profiles) {
      expect(profile).not.toHaveProperty('parent_profile');
    }
  });

  it('does not name an expired override in the waiver_data breadcrumb', () => {
    const v2 = {
      baselines: [{name: 'B', requirements: [{
        id: 'V-EXP', title: 'Expired waiver', impact: 0.5,
        effectiveStatus: 'failed',
        statusOverrides: [{
          type: 'waiver', status: 'passed', reason: 'old waiver',
          appliedBy: {type: 'username', identifier: 'jdoe'},
          appliedAt: '2019-01-01T00:00:00Z', expiresAt: '2020-01-01T00:00:00Z',
        }],
        results: [{status: 'failed', codeDesc: 'x', startTime: '2020-01-01T00:00:00Z'}],
      }]}],
      statistics: {},
      components: [{name: 'h'}],
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;
    const {hdf} = downgradeToLegacyHdf(v2);
    expect(hdf.profiles[0]!.controls![0]!.waiver_data?.override_type).toBeUndefined();
  });

  it('round-trips the full components[] through v3→v2→v3 via passthrough', () => {
    const v2 = {
      baselines: [{name: 'b1', requirements: [{
        id: 'C-1', impact: 0.5,
        results: [{status: 'passed', codeDesc: 'ok', startTime: '2026-09-11T00:00:00Z'}],
      }]}],
      statistics: {},
      components: [
        {type: 'host', name: 'web01', osName: 'ubuntu', osVersion: '22.04'},
        {type: 'containerImage', name: 'nginx', imageId: 'sha256:abc123', labels: {team: 'sec'}, integrity: [{algorithm: 'sha256', value: 'deadbeef'}]},
      ],
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;

    const {hdf, warnings} = downgradeToLegacyHdf(v2);
    expect(hdf.passthrough?.hdf_components).toHaveLength(2);
    expect(warnings.join('\n')).toContain('components[]');

    const restored = convertLegacyHdf(hdf);
    expect(restored.components).toEqual(v2.components);
    // The passthrough carrier is consumed, not leaked into extensions — otherwise
    // the round trip would diverge from the Go peer, which drops the carrier.
    expect((restored as {extensions?: {passthrough?: unknown}}).extensions?.passthrough).toBeUndefined();
  });

  it('round-trips extensions.passthrough provenance through v3→v2→v3 alongside components', () => {
    const v2 = {
      baselines: [{name: 'b1', requirements: [{
        id: 'C-1', impact: 0.5,
        results: [{status: 'passed', codeDesc: 'ok', startTime: '2026-09-11T00:00:00Z'}],
      }]}],
      statistics: {},
      components: [{type: 'cloudAccount', name: 'prod-account', accountId: 'prod-account', labels: {boundary: 'sparc'}}],
      extensions: {passthrough: {audit: {runId: 'r-123'}}},
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;

    const {hdf} = downgradeToLegacyHdf(v2);
    // Both the provenance and the components carrier ride the single v2 passthrough.
    expect((hdf.passthrough as {audit?: {runId?: string}}).audit?.runId).toBe('r-123');
    expect(hdf.passthrough?.hdf_components).toHaveLength(1);

    const restored = convertLegacyHdf(hdf);
    expect(restored.components).toEqual(v2.components);
    expect((restored as {extensions?: {passthrough?: unknown}}).extensions?.passthrough)
      .toEqual({audit: {runId: 'r-123'}});
  });

  it('preserves extensions.passthrough provenance on downgrade even with no components', () => {
    const v2 = {
      baselines: [{name: 'b1', requirements: [{
        id: 'C-1', impact: 0.5,
        results: [{status: 'passed', codeDesc: 'ok', startTime: '2026-09-11T00:00:00Z'}],
      }]}],
      statistics: {},
      extensions: {passthrough: {audit: {runId: 'r-123'}}},
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;

    const {hdf} = downgradeToLegacyHdf(v2);
    expect((hdf.passthrough as {audit?: {runId?: string}}).audit?.runId).toBe('r-123');
    expect(hdf.passthrough?.hdf_components).toEqual([]);
  });

  it('warns and lets the carrier win when provenance collides with the reserved hdf_components key', () => {
    const v2 = {
      baselines: [{name: 'b1', requirements: [{
        id: 'C-1', impact: 0.5,
        results: [{status: 'passed', codeDesc: 'ok', startTime: '2026-09-11T00:00:00Z'}],
      }]}],
      statistics: {},
      components: [{type: 'cloudAccount', name: 'prod-account', accountId: 'prod-account'}],
      extensions: {passthrough: {hdf_components: 'USER_DATA_COLLIDES', audit: {runId: 'r-123'}}},
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;

    const {hdf, warnings} = downgradeToLegacyHdf(v2);
    expect(warnings.join('\n')).toContain('reserved for the components round-trip carrier');
    // The real carrier wins over the colliding value.
    expect(hdf.passthrough?.hdf_components).toHaveLength(1);

    const restored = convertLegacyHdf(hdf);
    expect(restored.components).toEqual(v2.components);
    // Non-colliding provenance still round-trips; the colliding string is gone.
    expect((restored as {extensions?: {passthrough?: Record<string, unknown>}}).extensions?.passthrough)
      .toEqual({audit: {runId: 'r-123'}});
  });

  it('strips and warns the reserved hdf_components key even with no components', () => {
    const v2 = {
      baselines: [{name: 'b1', requirements: [{
        id: 'C-1', impact: 0.5,
        results: [{status: 'passed', codeDesc: 'ok', startTime: '2026-09-11T00:00:00Z'}],
      }]}],
      statistics: {},
      extensions: {passthrough: {hdf_components: 'USER_DATA_COLLIDES', audit: {runId: 'r-123'}}},
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;

    const {hdf, warnings} = downgradeToLegacyHdf(v2);
    expect(warnings.join('\n')).toContain('reserved for the components round-trip carrier');
    // The input's own value is stripped; the empty carrier takes its place.
    expect(hdf.passthrough?.hdf_components).toEqual([]);
    expect((hdf.passthrough as {audit?: {runId?: string}}).audit?.runId).toBe('r-123');

    // Re-upgrading must not read the stripped string as the components carrier.
    const restored = convertLegacyHdf(hdf);
    expect((restored as {extensions?: {passthrough?: Record<string, unknown>}}).extensions?.passthrough)
      .toEqual({audit: {runId: 'r-123'}});
  });

  it('does not let a __proto__ provenance key pollute the object prototype', () => {
    const v2 = {
      baselines: [{name: 'b1', requirements: [{
        id: 'C-1', impact: 0.5,
        results: [{status: 'passed', codeDesc: 'ok', startTime: '2026-09-11T00:00:00Z'}],
      }]}],
      statistics: {},
      components: [{type: 'host', name: 'h'}],
      // JSON.parse sets an own "__proto__" key (it does not itself pollute); the
      // converter must not propagate it into a prototype mutation.
      extensions: {passthrough: JSON.parse('{"__proto__": {"polluted": true}, "audit": {"runId": "r-123"}}') as unknown},
      generator: {name: 'g', version: '1.0.0'},
    } as unknown as HDFV2Results;

    const {hdf} = downgradeToLegacyHdf(v2);
    convertLegacyHdf(hdf);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect((Object.prototype as Record<string, unknown>).polluted).toBeUndefined();
    // Legitimate provenance still carried.
    expect((hdf.passthrough as {audit?: {runId?: string}}).audit?.runId).toBe('r-123');
  });

  it('produces a document that validates against the InSpec exec-json schema', () => {
    // Authoritative guard: validate the whole downgrade output against the InSpec
    // exec-json schema Heimdall's parser enforces (vendored in Go testdata), rather
    // than trusting per-field presence assertions that can drift from the contract.
    const v2 = JSON.parse(readFileSync(fixture, 'utf-8')) as HDFV2Results;
    const { hdf } = downgradeToLegacyHdf(v2);

    const schemaPath = join(__dirname, '..', '..', '..', 'shared', 'go', 'hdfversion', 'testdata', 'exec-json.schema.json');
    const schema = JSON.parse(readFileSync(schemaPath, 'utf-8'));
    const validate = new Ajv({ strict: false, allErrors: true }).compile(schema);

    const ok = validate(hdf);
    expect(validate.errors ?? []).toEqual([]);
    expect(ok).toBe(true);
  });

  it('falls back to the rollup status + generator version and reconstructs optional profile fields', () => {
    // No effectiveStatus/overrides → control status is the worst-wins rollup; the
    // create* helpers supply the standard skeleton (only `code` isn't modeled).
    const rollup = {
      ...createRequirement(
        'V-100',
        'Rollup control',
        [createDescription('default', 'default text'), createDescription('check', 'check text')],
        0.5,
        [
          createResult('passed', undefined, { codeDesc: 'ok', startTime: '2026-01-01T00:00:00Z' }),
          createResult('failed', undefined, { codeDesc: 'bad', startTime: '2026-01-01T00:00:00Z' }),
        ],
        { tags: { nist: ['AC-1'] }, sourceLocation: { ref: 'controls/test.rb', line: 5 } },
      ),
      code: 'describe file(...) do ... end',
    };
    // operationalRequirement (no v2 equivalent) + no title — built inline since the
    // helpers require a title and don't model amendment fields.
    const opreqReq = {
      id: 'V-101-opreq',
      impact: 0.9,
      effectiveStatus: 'failed',
      statusOverrides: [
        {
          type: 'operationalRequirement',
          reason: 'Accepted operational risk documented in the ATO',
          appliedBy: { type: 'username', identifier: 'ao' },
          appliedAt: '2026-01-05T00:00:00Z',
          expiresAt: '2099-12-31T00:00:00Z',
        },
      ],
      results: [createResult('failed', undefined, { codeDesc: 'x', startTime: '2026-01-01T00:00:00Z' })],
    };
    const baseline = {
      ...createMinimalBaseline('B', [rollup, opreqReq], {
        version: '1.0',
        title: 'T',
        summary: 'S',
        groups: [{ id: 'g1', title: 'G', requirements: ['V-100'] }],
      }),
      maintainer: 'M',
      license: 'L',
      copyright: 'C',
      copyrightEmail: 'e@x.com',
      depends: [{ name: 'dep' }],
    };
    const v2 = {
      baselines: [baseline],
      statistics: {},
      components: [{ name: 'host', osVersion: '9.3' }],
      generator: { name: 'gen', version: '2.2.2' }, // no tool → generator version used
    } as unknown as HDFV2Results;
    const { hdf, warnings } = downgradeToLegacyHdf(v2);
    expect(hdf.version).toBe('2.2.2');
    expect(hdf.platform.name).toBe('host');
    expect(hdf.platform.release).toBe('9.3');
    const p = hdf.profiles[0]!;
    expect(p.version).toBe('1.0');
    expect(p.maintainer).toBe('M');
    expect(p.groups?.[0]!.controls).toEqual(['V-100']);
    const ctrl = p.controls![0]!;
    expect(ctrl.status).toBe('failed'); // rollup: failed wins over passed
    expect(ctrl.waiver_data).toBeUndefined();
    expect(ctrl.code).toBe('describe file(...) do ... end');
    expect(ctrl.desc).toBe('default text'); // default description extracted
    expect(ctrl.descriptions).toHaveLength(2);
    expect(ctrl.tags?.nist).toEqual(['AC-1']);
    expect(ctrl.source_location?.line).toBe(5);

    // operationalRequirement is non-representable: warned + breadcrumb, control kept.
    const opreq = p.controls![1]!;
    expect(opreq.title).toBeUndefined();
    expect(opreq.waiver_data).toHaveProperty('not_representable_in_v2');
    expect(warnings.join('\n')).toContain('operationalRequirement');
  });

  it('uses the sentinel version when neither tool nor generator version is present', () => {
    const { hdf } = downgradeToLegacyHdf({ baselines: [], statistics: {} } as unknown as HDFV2Results);
    expect(hdf.version).toBe('0.0.0');
    expect(hdf.platform.name).toBe('');
  });
});

// Upgrade edge cases: a notApplicable-only control (effectiveStatus rollup) and
// non-string / contentless control refs (dropped rather than passed through).
describe('convertLegacyHdf upgrade edge cases', () => {
  it('rolls up a notApplicable-only control and drops non-string / empty refs', () => {
    const v1: LegacyHDFResults = {
      version: '1.0',
      platform: { name: 'x' },
      statistics: {},
      profiles: [
        {
          name: 'p',
          controls: [
            {
              id: 'V-NA',
              impact: 0.5,
              refs: [42, { url: '' }], // number ref → null; contentless object → null
              results: [{ status: 'not_applicable', code_desc: 'na', start_time: '2026-01-01T00:00:00Z' }],
            },
          ],
        },
      ],
    };
    const v2 = convertLegacyHdf(v1);
    const req = v2.baselines[0]!.requirements![0]!;
    expect(req.effectiveStatus).toBe('notApplicable');
    expect(req.refs ?? []).toHaveLength(0);
  });
});

// AUTHORED inputs, not captured: no published InSpec exec JSON omits `impact` or
// `tags`, so neither shape can be sourced; see fixtures/provenance.txt. Twins of
// the Go TestConvertLegacyHDF_* tests for the same three cases.
describe('absence in the source is not a value', () => {
  const base = (control: Record<string, unknown>): LegacyHDFResults =>
    ({
      platform: {name: 'centos', release: '7'},
      version: '4.16.0',
      statistics: {},
      profiles: [{name: 'p', sha256: 'abc', controls: [control]}],
    }) as unknown as LegacyHDFResults;

  // tags is in Evaluated_Requirement.required, so omitting it is as invalid as
  // emitting null. This side used to omit it.
  it('gives a tagless control an empty tags object', () => {
    const out = convertLegacyHdf(base({
      id: 'V-1', title: 'tagless', impact: 0.5,
      results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
    })) as unknown as HDFV2Results;

    const req = out.baselines[0]!.requirements[0]! as unknown as Record<string, unknown>;
    expect(Object.hasOwn(req, 'tags')).toBe(true);
    expect(req.tags).toEqual({});
    expectValidResults(out);
  });

  // results is required with minItems:1, so a source that recorded none cannot
  // pass through: this side emitted results: null and the converter rejected its
  // own output. The fill runs after overlay flattening, which decides which
  // layer's results win by checking which side is non-empty.
  it('synthesizes a result for a control with no results', () => {
    const out = convertLegacyHdf(base({
      id: 'V-1', title: 'no results key', impact: 0.5, tags: {},
    })) as unknown as HDFV2Results;

    const req = out.baselines[0]!.requirements[0]!;
    expect(req.results).toHaveLength(1);
    expect(req.results[0]!.status).toBe('notReviewed');
    expect(req.results[0]!.codeDesc).toContain('no results for this control');
    expect(JSON.stringify(out)).not.toContain('"results":null');
    expectValidResults(out);
  });

  // This converter's results carry startTime as a STRING. The fill loop is cast
  // through the v3 schema type, where it is a Date, so a Date compiles here and
  // stringifies with fractional seconds -- diverging from Go for any consumer
  // that JSON.stringifies the returned object rather than using serializeHdf.
  it('synthesizes a startTime string matching its siblings, not a Date', () => {
    const out = convertLegacyHdf(base({
      id: 'V-1', title: 'no results key', impact: 0.7, tags: {},
    })) as unknown as HDFV2Results;

    const st = out.baselines[0]!.requirements[0]!.results[0]!.startTime;
    expect(typeof st).toBe('string');
    expect(JSON.stringify(st)).toBe('"0001-01-01T00:00:00Z"');
  });

  // An absent impact is unknown severity, not zero, and must not take the
  // score-0 translation — nothing declared the control inapplicable.
  it('treats an absent impact as unknown severity and does not translate', () => {
    const out = convertLegacyHdf(base({
      id: 'V-1', title: 'no impact key', tags: {},
      results: [{status: 'skipped', code_desc: 'c', skip_message: 's', start_time: '2026-01-02T03:04:05Z'}],
    })) as unknown as HDFV2Results;

    const req = out.baselines[0]!.requirements[0]!;
    expect(req.impact).toBeCloseTo(0.5, 5);
    expect((req.results ?? []).map((r) => r.status)).not.toContain('notApplicable');
    expectValidResults(out);
  });

  // The score-0 translation reads the SOURCE field, not the resolved impact, so
  // it can never fire for an absent one. Those two formulations agree today only
  // because the unknown default is non-zero; pin that, so setting it to 0 fails
  // here loudly instead of silently re-coupling absence to the translation.
  it('keeps the unknown default distinct from an explicit 0', () => {
    const absent = convertLegacyHdf(base({
      id: 'V-1', tags: {},
      results: [{status: 'skipped', code_desc: 'c', skip_message: 's', start_time: '2026-01-02T03:04:05Z'}],
    })) as unknown as HDFV2Results;
    expect(absent.baselines[0]!.requirements[0]!.impact).not.toBe(0);
  });

  // The counterpart: an explicit 0 is the author's declaration and still
  // translates. This is what the absent case must stay distinct from.
  it('still translates an explicit impact of 0', () => {
    const out = convertLegacyHdf(base({
      id: 'V-1', title: 'declared inapplicable', impact: 0, tags: {},
      results: [{status: 'skipped', code_desc: 'c', skip_message: 's', start_time: '2026-01-02T03:04:05Z'}],
    })) as unknown as HDFV2Results;

    const req = out.baselines[0]!.requirements[0]!;
    expect(req.impact).toBe(0);
    expect((req.results ?? []).map((r) => r.status)).toContain('notApplicable');
  });
});

// Twin of the Go TestConvertLegacyHDF_AbsentImpactMarksUnrated. A defaulted impact
// carries the unrated marker unless the source's tags.severity rated it; an
// explicit impact, 0 included, is never marked.
describe('absent impact marks the requirement unrated', () => {
  const cases: Array<[string, Record<string, unknown>, number, boolean]> = [
    ['absent impact, empty tags', {tags: {}}, 0.5, true],
    ['absent impact, no tags key', {title: 't'}, 0.5, true],
    ['absent impact, unrated token', {tags: {severity: 'unknown'}}, 0.5, true],
    ['absent impact, non-string severity', {tags: {severity: 3}}, 0.5, true],
    ['absent impact, rated severity', {tags: {severity: 'high'}}, 0.5, false],
    ['explicit 0', {impact: 0, tags: {}}, 0, false],
    ['explicit 0.5', {impact: 0.5, tags: {}}, 0.5, false],
    ['explicit 0.5, unrated token', {impact: 0.5, tags: {severity: 'unknown'}}, 0.5, false],
  ];
  it.each(cases)('%s', (_name, fields, impact, unrated) => {
    const out = convertLegacyHdf({
      platform: {name: 'centos', release: '7'},
      version: '4.16.0',
      statistics: {},
      profiles: [{name: 'p', sha256: 'abc', controls: [{
        id: 'V-1',
        ...fields,
        results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
      }]}],
    } as unknown as LegacyHDFResults) as unknown as HDFV2Results;

    const req = out.baselines[0]!.requirements[0]!;
    expect(req.impact).toBeCloseTo(impact, 5);
    if (unrated) expect(req.tags?.severity_rating).toBe('unrated');
    else expect(req.tags).not.toHaveProperty('severity_rating');
    expectValidResults(out);
  });
});

// ── A legacy null is absence, not a value (Go parity) ──────────────────────
// The legacy exec-json schema permits null for each of these fields; the results
// schema types every one of them as non-nullable. Go omits them by construction
// (*string / *float64 + omitempty), so these cases pin TypeScript to the same
// output rather than letting a null travel into a field that cannot hold one.
describe('a legacy null is omitted, not copied through', () => {
  function docWith(profileFields: Record<string, unknown>, statistics: unknown, groupTitle: unknown) {
    return {
      version: '1.0.0',
      platform: {name: 'centos', release: '7'},
      statistics,
      profiles: [{
        name: 'p',
        sha256: 'abc',
        supports: [],
        attributes: [],
        ...profileFields,
        groups: [{id: 'g-1', title: groupTitle, controls: ['V-1']}],
        controls: [{
          id: 'V-1',
          title: 't',
          impact: 0.5,
          tags: {},
          refs: [],
          source_location: {ref: 'controls/V-1.rb', line: 1},
          results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
        }],
      }],
    };
  }

  // Every profile field the legacy exec-json schema types as ["string","null"]
  // (or ["array","null"]), not just the four a consumer reported — each one lands
  // in a results-schema field that cannot hold null.
  const NULLABLE_PROFILE_FIELDS = [
    'version', 'title', 'maintainer', 'summary', 'license', 'copyright',
    'copyright_email', 'status', 'status_message', 'skip_message',
    'parent_profile', 'depends',
  ];
  const BASELINE_KEYS: Record<string, string> = {
    copyright_email: 'copyrightEmail',
    status_message: 'statusMessage',
    skip_message: 'skipMessage',
    parent_profile: 'parentBaseline',
  };

  const ALL_NULL = docWith(
    Object.fromEntries(NULLABLE_PROFILE_FIELDS.map((f) => [f, null])),
    {duration: null},
    null,
  );

  it('is a document the legacy schema accepts', () => {
    const v = validateLegacyV2(ALL_NULL);
    expect(v.valid, v.getErrorMessage()).toBe(true);
  });

  it('converts to valid results with every null field absent', () => {
    const out = convertLegacyHdf(ALL_NULL as unknown as LegacyHDFResults) as unknown as HDFV2Results;
    const baseline = out.baselines[0] as unknown as Record<string, unknown>;
    for (const field of NULLABLE_PROFILE_FIELDS) {
      const key = BASELINE_KEYS[field] ?? field;
      expect(baseline, key).not.toHaveProperty(key);
    }
    const group = (baseline.groups as Array<Record<string, unknown>>)[0]!;
    expect(group).not.toHaveProperty('title');
    expect(out.statistics as Record<string, unknown>).not.toHaveProperty('duration');
    expectValidResults(out);
  });

  it('carries present values through, falsy-but-legitimate ones included', () => {
    const doc = docWith(
      {
        maintainer: 'm', license: 'Apache-2.0', copyright: 'c', copyright_email: 'e@example.com',
        version: '1.0.0', title: 't', summary: 's', status: 'loaded',
        status_message: 'sm', skip_message: 'skm', parent_profile: 'pp',
      },
      {duration: 0},
      '',
    );
    const out = convertLegacyHdf(doc as unknown as LegacyHDFResults) as unknown as HDFV2Results;
    const baseline = out.baselines[0] as unknown as Record<string, unknown>;
    expect(baseline.maintainer).toBe('m');
    expect(baseline.license).toBe('Apache-2.0');
    expect(baseline.copyright).toBe('c');
    expect(baseline.copyrightEmail).toBe('e@example.com');
    expect(baseline.version).toBe('1.0.0');
    expect(baseline.title).toBe('t');
    expect(baseline.summary).toBe('s');
    expect(baseline.status).toBe('loaded');
    // skip_message folds into the one declared slot, which status_message holds
    // here; the closed baseline has no skipMessage key for it to land in.
    expect(baseline.statusMessage).toBe('sm');
    expect(baseline).not.toHaveProperty('skipMessage');
    expect(baseline.parentBaseline).toBe('pp');
    expect((baseline.groups as Array<Record<string, unknown>>)[0]!.title).toBe('');
    expect((out.statistics as Record<string, unknown>).duration).toBe(0);
    expectValidResults(out);
  });

  it('omits an absent field exactly as before', () => {
    const doc = docWith({}, {}, undefined);
    const out = convertLegacyHdf(doc as unknown as LegacyHDFResults) as unknown as HDFV2Results;
    const baseline = out.baselines[0] as unknown as Record<string, unknown>;
    for (const field of NULLABLE_PROFILE_FIELDS) {
      const key = BASELINE_KEYS[field] ?? field;
      expect(baseline, key).not.toHaveProperty(key);
    }
    expect((baseline.groups as Array<Record<string, unknown>>)[0]!).not.toHaveProperty('title');
    expectValidResults(out);
  });
});

// ── InSpec input types and options.default ────────────────────────────────
// The type mapping is implemented twice, so its expectations live in one shared
// file both languages read; two inline copies could drift without failing.
interface InputTypeCase {
  name: string;
  type: string;
  want: string | null;
}
interface InputValueCase {
  name: string;
  options: Record<string, unknown>;
  present: boolean;
  value?: unknown;
}
const INPUT_TABLE = JSON.parse(
  readFileSync(join(__dirname, '..', '..', '..', 'shared', 'inspec-input-type-cases.json'), 'utf-8'),
) as {cases: InputTypeCase[]; valueCases: InputValueCase[]};
const INPUT_TYPE_CASES = INPUT_TABLE.cases;
const INPUT_VALUE_CASES = INPUT_TABLE.valueCases;

function docWithAttribute(options: Record<string, unknown>) {
  return {
    version: '1.0.0',
    platform: {name: 'centos', release: '7'},
    statistics: {duration: 0.1},
    profiles: [{
      name: 'p',
      sha256: 'abc',
      supports: [],
      groups: [],
      attributes: [{name: 'max_age', options}],
      controls: [{
        id: 'V-1',
        title: 't',
        impact: 0.5,
        tags: {},
        refs: [],
        source_location: {ref: 'controls/V-1.rb', line: 1},
        results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
      }],
    }],
  };
}

function firstInput(doc: unknown): Record<string, unknown> {
  const out = convertLegacyHdf(doc as LegacyHDFResults) as unknown as HDFV2Results;
  expectValidResults(out);
  const baseline = out.baselines[0] as unknown as Record<string, unknown>;
  return (baseline.inputs as Array<Record<string, unknown>>)[0]!;
}

describe('InSpec input type normalization matches the shared table', () => {
  it('has a populated shared table', () => {
    expect(INPUT_TYPE_CASES.length).toBeGreaterThan(0);
  });

  for (const tc of INPUT_TYPE_CASES) {
    it(tc.name, () => {
      const input = firstInput(docWithAttribute({type: tc.type, value: 'v'}));
      if (tc.want === null) expect(input).not.toHaveProperty('type');
      else expect(input.type).toBe(tc.want);
    });
  }
});

describe('how the input value is sourced matches the shared table', () => {
  it('has a populated shared table', () => {
    expect(INPUT_VALUE_CASES.length).toBeGreaterThan(0);
  });

  for (const tc of INPUT_VALUE_CASES) {
    it(tc.name, () => {
      const input = firstInput(docWithAttribute({type: 'String', ...tc.options}));
      if (!tc.present) expect(input).not.toHaveProperty('value');
      else expect(input.value).toStrictEqual(tc.value);
    });
  }

  it('accepts a document carrying lowercase types and options.default end to end', () => {
    const doc = docWithAttribute({type: 'numeric', default: 90});
    const legacy = validateLegacyV2(doc);
    expect(legacy.valid, legacy.getErrorMessage()).toBe(true);
    expect(firstInput(doc)).toEqual({name: 'max_age', type: 'Numeric', value: 90});
  });
});

// ── Every nullable field the legacy schema declares, exercised at once ─────
// Derived from the legacy schema, so a nullable field added upstream fails here
// rather than reaching a consumer as invalid output. Fixing only the four fields
// a consumer reported left this class live on fifteen more sites.
describe('a null is absence everywhere the legacy schema permits one', () => {
  const LEGACY_SCHEMA_PATH = join(
    __dirname, '..', '..', '..', '..', 'hdf-validators', 'go', 'legacy', 'exec-json.schema.json',
  );

  // Unreachable, not untested: waiver_data is dropped by design (v3 uses
  // amendments), and Statistic_Hash sits under statistics.controls, which
  // neither language maps — a mapping gap, not a null-handling one.
  const UNREACHED_DEFINITIONS = new Set(['Waiver_Data', 'Statistic_Hash']);

  // Where each legacy definition actually lives in a document, so coverage is
  // checked per definition rather than by bare property name — `title` appears
  // on three definitions and a null in one must not vouch for the others.
  function nodesByDefinition(d: unknown): Record<string, unknown[]> {
    const doc = d as Record<string, any>;
    const profiles: any[] = doc.profiles ?? [];
    const controls: any[] = profiles.flatMap((pr) => pr.controls ?? []);
    const results: any[] = controls.flatMap((c) => c.results ?? []);
    const obj = (v: unknown) => (v && typeof v === 'object' ? [v] : []);
    return {
      Exec_JSON_Profile: profiles,
      Exec_JSON_Control: controls,
      Control_Result: results,
      Control_Group: profiles.flatMap((pr) => pr.groups ?? []),
      Dependency: profiles.flatMap((pr) => (Array.isArray(pr.depends) ? pr.depends : [])),
      Supported_Platform: profiles.flatMap((pr) => pr.supports ?? []),
      Source_Location: controls.flatMap((c) => obj(c.source_location)),
      Platform: obj(doc.platform),
      Statistics: obj(doc.statistics),
    };
  }

  function nullableProperties(): Array<[string, string]> {
    const schema = JSON.parse(readFileSync(LEGACY_SCHEMA_PATH, 'utf-8')) as {
      definitions: Record<string, {properties?: Record<string, Record<string, unknown>>}>;
    };
    const out: Array<[string, string]> = [];
    for (const [defName, def] of Object.entries(schema.definitions ?? {})) {
      if (UNREACHED_DEFINITIONS.has(defName)) continue;
      for (const [prop, spec] of Object.entries(def.properties ?? {})) {
        const type = spec.type;
        const anyOf = spec.anyOf as Array<{type?: string}> | undefined;
        const nullableType = Array.isArray(type) && type.includes('null');
        const nullableAnyOf = Array.isArray(anyOf) && anyOf.some((b) => b.type === 'null');
        if (nullableType || nullableAnyOf) out.push([defName, prop]);
      }
    }
    return out;
  }

  function control(extra: Record<string, unknown> = {}, result: Record<string, unknown> = {}) {
    return {
      id: 'V-1', impact: 0.5, tags: {}, refs: [],
      source_location: {ref: 'c.rb', line: 1},
      ...extra,
      results: [{
        status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z', ...result,
      }],
    };
  }

  function doc(profile: Record<string, unknown>, platform: Record<string, unknown> = {}, statistics: unknown = {duration: 0.1}) {
    return {
      version: '4.16.0',
      platform: {name: 'centos', release: '7', ...platform},
      statistics,
      profiles: [{name: 'p', sha256: 'abc', supports: [], attributes: [], groups: [], ...profile}],
    };
  }

  // Each document sets a different slice of the nullable surface to null; the
  // coverage check below asserts their union is the whole surface.
  const NULL_DOCUMENTS: Array<[string, unknown]> = [
    ['every nullable scalar on the profile, plus a null group title and duration', doc({
      title: null, maintainer: null, copyright: null, copyright_email: null,
      parent_profile: null, license: null, summary: null, description: null,
      inspec_version: null, status: null, status_message: null, skip_message: null,
      version: null, depends: null,
      groups: [{id: 'g-1', title: null, controls: ['V-1']}],
      controls: [control()],
    }, {target_id: null}, {duration: null, controls: null})],

    ['nullable members inside depends, the control and its result', doc({
      depends: [{
        name: null, url: null, branch: null, path: null,
        status_message: null, status: null, git: null, supermarket: null, compliance: null,
      }],
      controls: [control(
        {title: null, desc: null, descriptions: null, code: null,
         waiver_data: null, attestation_data: null},
        {run_time: null, resource: null, message: null, skip_message: null,
         exception: null, resource_id: null, backtrace: null,
         // Not in the legacy schema (which names `resource`), but it is the key
         // both converters read, so the schema-derived check cannot reach it.
         resource_class: null},
      )],
    })],

    ['a null source_location ref and line, and nullable supports keys', doc({
      supports: [{
        platform: null, 'platform-family': null, 'platform-name': null,
        release: null, 'os-family': null, 'os-name': null,
      }],
      controls: [{...control(), source_location: {ref: null, line: null}}],
    })],

    ['a null result status', doc({controls: [control({}, {status: null})]})],
  ];

  it('exercises every nullable field the legacy schema declares', () => {
    const exercised = new Set<string>();
    for (const [, d] of NULL_DOCUMENTS) {
      for (const [defName, nodes] of Object.entries(nodesByDefinition(d))) {
        for (const node of nodes) {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            if (v === null) exercised.add(`${defName}.${k}`);
          }
        }
      }
    }

    const missing = nullableProperties()
      .map(([defName, prop]) => `${defName}.${prop}`)
      .filter((key) => !exercised.has(key));
    expect(missing, 'the legacy schema declares nullable fields no document here exercises').toEqual([]);
  });

  // The enum is generated from the schema, so a new Input_Type member changes it
  // and fails here, pointing at the shared table — which Go asserts against in
  // turn, so neither language can silently leave a new member unmapped.
  it('the generated Input_Type enum still matches the shared table', () => {
    const declared = (JSON.parse(
      readFileSync(join(__dirname, '..', '..', '..', 'shared', 'inspec-input-type-cases.json'), 'utf-8'),
    ) as {hdfInputTypes: string[]}).hdfInputTypes;
    expect([...Object.values(InputType)].sort()).toEqual([...declared].sort());
  });

  it.each(NULL_DOCUMENTS)('%s — the legacy schema accepts it', (_name, d) => {
    const v = validateLegacyV2(d);
    expect(v.valid, v.getErrorMessage()).toBe(true);
  });

  it.each(NULL_DOCUMENTS)('%s — converts with no null in a non-nullable field', (_name, d) => {
    const out = convertLegacyHdf(d as LegacyHDFResults) as unknown as HDFV2Results;
    expect(JSON.stringify(out)).not.toContain(':null');
    expectValidResults(out);
  });
});

// ── Profile status explanation, pinned by a shared table ──────────────────
// Legacy carries status_message and skip_message, which overlap, while the
// closed baseline declares only statusMessage. TypeScript emitted skip_message
// under a skipMessage key the schema forbids and Go dropped it outright, so one
// table decides the precedence for both languages.
describe('the legacy profile status explanation folds into one declared slot', () => {
  const STATUS_CASES = (JSON.parse(
    readFileSync(join(__dirname, '..', '..', '..', 'shared', 'legacy-profile-status-cases.json'), 'utf-8'),
  ) as {cases: {name: string; profile: Record<string, unknown>; want: string | null}[]}).cases;

  function baselineFrom(profileFields: Record<string, unknown>): Record<string, unknown> {
    const doc = {
      version: '1.0.0',
      platform: {name: 'centos', release: '7'},
      statistics: {duration: 0.1},
      profiles: [{
        name: 'p',
        sha256: 'abc',
        supports: [],
        attributes: [],
        groups: [],
        ...profileFields,
        controls: [{
          id: 'V-1',
          title: 't',
          impact: 0.5,
          tags: {},
          refs: [],
          source_location: {ref: 'controls/V-1.rb', line: 1},
          results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
        }],
      }],
    };
    const legacy = validateLegacyV2(doc);
    expect(legacy.valid, legacy.valid ? '' : legacy.getErrorMessage()).toBe(true);
    const out = convertLegacyHdf(doc as unknown as LegacyHDFResults) as unknown as HDFV2Results;
    expectValidResults(out);
    return out.baselines[0] as unknown as Record<string, unknown>;
  }

  it('has a populated table', () => {
    expect(STATUS_CASES.length).toBeGreaterThan(0);
  });

  for (const tc of STATUS_CASES) {
    it(tc.name, () => {
      const baseline = baselineFrom(tc.profile);
      if (tc.want === null) {
        expect(baseline).not.toHaveProperty('statusMessage');
      } else {
        expect(baseline.statusMessage).toBe(tc.want);
      }
      expect(baseline).not.toHaveProperty('skipMessage');
    });
  }
});

// ── Dependency conversion, pinned by the same shared table ───────────────
// HDF's Dependency is a closed 1:1 mirror of the nine fields legacy declares,
// while legacy sets additionalProperties: true. TypeScript emitted
// tag/commit/version and skip_message and copied every unrecognized key into
// the closed shape; both languages dropped the statusMessage HDF declares.
describe('a legacy dependency converts to the declared closed shape', () => {
  const DEP_CASES = (JSON.parse(
    readFileSync(join(__dirname, '..', '..', '..', 'shared', 'legacy-profile-status-cases.json'), 'utf-8'),
  ) as {dependencyCases: {cases: {name: string; dependency: Record<string, unknown>; want: Record<string, unknown>}[]}})
    .dependencyCases.cases;

  function dependencyFrom(dep: Record<string, unknown>): Record<string, unknown> {
    const doc = {
      version: '1.0.0',
      platform: {name: 'centos', release: '7'},
      statistics: {duration: 0.1},
      profiles: [{
        name: 'p',
        sha256: 'abc',
        supports: [],
        attributes: [],
        groups: [],
        depends: [dep],
        controls: [{
          id: 'V-1',
          title: 't',
          impact: 0.5,
          tags: {},
          refs: [],
          source_location: {ref: 'controls/V-1.rb', line: 1},
          results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
        }],
      }],
    };
    const legacy = validateLegacyV2(doc);
    expect(legacy.valid, legacy.valid ? '' : legacy.getErrorMessage()).toBe(true);
    const out = convertLegacyHdf(doc as unknown as LegacyHDFResults) as unknown as HDFV2Results;
    expectValidResults(out);
    const baseline = out.baselines[0] as unknown as Record<string, unknown>;
    const depends = baseline.depends as Record<string, unknown>[];
    expect(depends).toHaveLength(1);
    return depends[0]!;
  }

  it('has a populated table', () => {
    expect(DEP_CASES.length).toBeGreaterThan(0);
  });

  for (const tc of DEP_CASES) {
    it(tc.name, () => {
      expect(dependencyFrom(tc.dependency)).toEqual(tc.want);
    });
  }
});

// ── Dependency location normalization, pinned by a shared table ──────────
// HDF declares git and url as uri-reference; legacy declares plain strings and
// InSpec accepts a local path. A Windows path is not expressible as a URI
// reference at all, so it is rewritten by the smallest change that makes it
// one, and anything already expressible is carried byte-identical.
describe('a legacy dependency location becomes a usable uri-reference', () => {
  const LOCATION_CASES = (JSON.parse(
    readFileSync(join(__dirname, '..', '..', '..', 'shared', 'legacy-dependency-location-cases.json'), 'utf-8'),
  ) as {cases: {name: string; field: string; in: string; want: string}[]}).cases;

  function locationFrom(field: string, value: string): unknown {
    const doc = {
      version: '1.0.0',
      platform: {name: 'centos', release: '7'},
      statistics: {duration: 0.1},
      profiles: [{
        name: 'p', sha256: 'abc', supports: [], attributes: [], groups: [],
        depends: [{name: 'dep', [field]: value}],
        controls: [{
          id: 'V-1', title: 't', impact: 0.5, tags: {}, refs: [],
          source_location: {ref: 'controls/V-1.rb', line: 1},
          results: [{status: 'passed', code_desc: 'c', start_time: '2026-01-02T03:04:05Z'}],
        }],
      }],
    };
    const legacy = validateLegacyV2(doc);
    expect(legacy.valid, legacy.valid ? '' : legacy.getErrorMessage()).toBe(true);
    const out = convertLegacyHdf(doc as unknown as LegacyHDFResults) as unknown as HDFV2Results;
    expectValidResults(out);
    const baseline = out.baselines[0] as unknown as Record<string, unknown>;
    return (baseline.depends as Record<string, unknown>[])[0]![field];
  }

  it('has a populated table', () => {
    expect(LOCATION_CASES.length).toBeGreaterThan(0);
  });

  for (const tc of LOCATION_CASES) {
    it(tc.name, () => {
      expect(locationFrom(tc.field, tc.in)).toBe(tc.want);
    });
  }
});

// ── Root carrier, pinned by a shared table ────────────────────────────────
// Twin of the Go hdfversion TestDowngrade_RootLabelsExternalIDsAndSystemRefRoundTrip
// and TestUpgrade_MalformedHDFRootIsAnError; both read the same case file.
describe('the v2 down-pin carries root values in passthrough.hdf_root', () => {
  type Json = Record<string, unknown>;
  const ROOT_CASES = JSON.parse(
    readFileSync(join(__dirname, '..', '..', '..', 'shared', 'hdf-root-roundtrip-cases.json'), 'utf-8'),
  ) as {
    base: string;
    roundTrip: {
      name: string;
      root: Json;
      components?: Json[];
      withoutComponents?: boolean;
      passthrough?: Json;
      wantHdfRoot: Json | null;
    }[];
    downPinErrors: {name: string; root: Json; passthrough?: Json; wantError: string}[];
    upPinNulls: {name: string; hdfRoot: unknown}[];
    upPinErrors: {name: string; hdfRoot: unknown; wantError: string}[];
  };
  const BASE_TEXT = readFileSync(join(__dirname, '..', '..', '..', ...ROOT_CASES.base.split('/')), 'utf-8');
  const CARRIED_ROOT_FIELDS = ['labels', 'externalIds', 'systemRef'];

  function caseDocument(c: {root: Json; components?: Json[]; withoutComponents?: boolean; passthrough?: Json}): Json {
    const doc = JSON.parse(BASE_TEXT) as Json;
    Object.assign(doc, c.root);
    const components = doc.components as Json[];
    (c.components ?? []).forEach((overlay, i) => Object.assign(components[i]!, overlay));
    if (c.withoutComponents === true) delete doc.components;
    if (c.passthrough !== undefined) doc.extensions = {passthrough: c.passthrough};
    return doc;
  }

  it('has cases to run', () => {
    expect(ROOT_CASES.roundTrip.length).toBeGreaterThan(0);
    expect(ROOT_CASES.downPinErrors.length).toBeGreaterThan(0);
    expect(ROOT_CASES.upPinNulls.length).toBeGreaterThan(0);
    expect(ROOT_CASES.upPinErrors.length).toBeGreaterThan(0);
  });

  function legacyWithHdfRoot(hdfRoot: unknown): LegacyHDFResults {
    const legacy = JSON.parse(readFileSync(join(FIXTURES_DIR, 'input', 'minimal.json'), 'utf-8')) as LegacyHDFResults;
    legacy.passthrough = {hdf_root: hdfRoot};
    return legacy;
  }

  // Unlike hdf_components, an input's own hdf_root is an error: stripping it
  // would lose data the user put there.
  for (const c of ROOT_CASES.downPinErrors) {
    it(`rejects on the down-pin: ${c.name}`, () => {
      const doc = caseDocument(c) as unknown as HDFV2Results;
      expect(() => downgradeToLegacyHdf(doc)).toThrow(new Error(c.wantError));
    });
  }

  for (const c of ROOT_CASES.upPinNulls) {
    it(`restores nothing on the up-pin: ${c.name}`, () => {
      const restored = JSON.parse(JSON.stringify(convertLegacyHdf(legacyWithHdfRoot(c.hdfRoot)))) as Json;
      for (const field of CARRIED_ROOT_FIELDS) {
        expect(Object.keys(restored)).not.toContain(field);
      }
      expect(Object.keys(restored)).not.toContain('extensions');
    });
  }

  for (const c of ROOT_CASES.roundTrip) {
    it(`round-trips: ${c.name}`, () => {
      const doc = caseDocument(c);
      const {hdf} = downgradeToLegacyHdf(JSON.parse(JSON.stringify(doc)) as HDFV2Results);
      const v2 = JSON.parse(JSON.stringify(hdf)) as LegacyHDFResults;
      expect(validateLegacyV2(v2).errors).toEqual([]);
      const pt = v2.passthrough as Json;
      const wantComponents = (doc.components as Json[] | undefined) ?? [];
      expect(pt.hdf_components).toEqual(wantComponents);

      const wantKeys = ['hdf_components', ...Object.keys(c.passthrough ?? {})];
      for (const [key, value] of Object.entries(c.passthrough ?? {})) {
        expect(pt[key]).toEqual(value);
      }
      if (c.wantHdfRoot === null) {
        expect(Object.keys(pt)).not.toContain('hdf_root');
      } else {
        expect(pt.hdf_root).toEqual(c.wantHdfRoot);
        wantKeys.push('hdf_root');
      }
      expect(Object.keys(pt).sort()).toEqual(wantKeys.sort());

      const restored = JSON.parse(JSON.stringify(convertLegacyHdf(v2))) as Json;
      for (const field of CARRIED_ROOT_FIELDS) {
        expect(Object.keys(restored).includes(field)).toBe(c.wantHdfRoot !== null && field in c.wantHdfRoot);
        expect(restored[field]).toEqual(c.wantHdfRoot?.[field]);
      }
      if (wantComponents.length === 0) {
        expect(Object.keys(restored)).not.toContain('components');
      } else {
        expect(restored.components).toEqual(wantComponents);
      }
      if (c.passthrough === undefined) {
        expect(Object.keys(restored)).not.toContain('extensions');
      } else {
        expect(restored.extensions).toEqual({passthrough: c.passthrough});
      }
    });
  }

  for (const c of ROOT_CASES.upPinErrors) {
    it(`rejects on the up-pin: ${c.name}`, () => {
      expect(() => convertLegacyHdf(legacyWithHdfRoot(c.hdfRoot))).toThrow(new Error(c.wantError));
    });
  }
});
