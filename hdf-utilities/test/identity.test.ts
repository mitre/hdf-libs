/**
 * Deterministic component identity. The Go peer reads ../testdata/identity-cases.json
 * too, and its expected UUIDs come from CPython's uuid module, so the two languages
 * derive byte-identical ids and neither is checked against itself.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_IDENTITY_NAMESPACE,
  NAMESPACE_URL,
  canonicalIssuer,
  componentIdentityKey,
  componentUuid,
  deriveUuidV5,
  issuerNamespace,
  parseUuid,
} from '../src/index.js';

interface IdentityCases {
  defaultNamespace: { namespace: string; input: string; uuid: string };
  derive: { name: string; namespace: string; input: string; uuid: string }[];
  supplied: { name: string; input: string; uuid?: string; version?: number; valid?: false; error?: string }[];
  issuer: { name: string; input: string; host?: string; namespace?: string; valid?: false; error?: string }[];
  identityKey: { name: string; component: Record<string, unknown>; key: string | null }[];
  componentId: { name: string; seed: string; component: Record<string, unknown>; componentId: string }[];
}

const cases = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'identity-cases.json'),
    'utf-8',
  ),
) as IdentityCases;

const V5 = /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('DEFAULT_IDENTITY_NAMESPACE', () => {
  it('is the URL-namespace hash of the hdf-cli URL, and never changes', async () => {
    expect(DEFAULT_IDENTITY_NAMESPACE).toBe(cases.defaultNamespace.uuid);
    expect(await deriveUuidV5(NAMESPACE_URL, cases.defaultNamespace.input)).toBe(
      DEFAULT_IDENTITY_NAMESPACE,
    );
  });
});

describe('deriveUuidV5', () => {
  it.each(cases.derive.map((c) => [c.name, c] as const))('%s', async (_n, tc) => {
    const got = await deriveUuidV5(tc.namespace, tc.input);
    expect(got).toBe(tc.uuid);
    expect(got).toMatch(V5);
  });

  it('refuses a namespace that is not a UUID', async () => {
    await expect(deriveUuidV5('hdf-cli', 'x')).rejects.toThrow('"hdf-cli"');
  });
});

describe('parseUuid', () => {
  it('covers every version and every refusal in the table', () => {
    expect(cases.supplied).toHaveLength(23);
  });

  it.each(cases.supplied.map((c) => [c.name, c] as const))('%s', (_n, tc) => {
    if (tc.valid === false) {
      expect(tc.error).toBeTruthy();
      expect(() => parseUuid(tc.input)).toThrow(tc.error);
      return;
    }
    expect(parseUuid(tc.input)).toEqual({ uuid: tc.uuid, version: tc.version });
  });
});

describe('canonicalIssuer and issuerNamespace', () => {
  it('covers every issuer in the table', () => {
    expect(cases.issuer).toHaveLength(21);
  });

  it.each(cases.issuer.map((c) => [c.name, c] as const))('%s', async (_n, tc) => {
    if (tc.valid === false) {
      expect(tc.error).toBeTruthy();
      expect(() => canonicalIssuer(tc.input)).toThrow(tc.error);
      await expect(issuerNamespace(tc.input)).rejects.toThrow(tc.error);
      return;
    }
    expect(canonicalIssuer(tc.input)).toBe(tc.host);
    expect(await issuerNamespace(tc.input)).toBe(tc.namespace);
  });
});

describe('componentIdentityKey', () => {
  it('covers every key in the table', () => {
    expect(cases.identityKey).toHaveLength(82);
  });

  it.each(cases.identityKey.map((c) => [c.name, c] as const))('%s', (_n, tc) => {
    expect(componentIdentityKey(tc.component)).toBe(tc.key ?? undefined);
  });
});

describe('componentUuid', () => {
  it('covers every componentId in the table', () => {
    expect(cases.componentId).toHaveLength(14);
  });

  it.each(cases.componentId.map((c) => [c.name, c] as const))('%s', async (_n, tc) => {
    expect(await componentUuid(tc.seed, tc.component)).toBe(tc.componentId);
  });

  it('derives nothing from a name alone', async () => {
    expect(await componentUuid(DEFAULT_IDENTITY_NAMESPACE, { type: 'host', name: 'web01' })).toBeUndefined();
  });

  it('refuses a seed that is not a UUID', async () => {
    await expect(
      componentUuid('not-a-uuid', { type: 'host', name: 'h', fqdn: 'h.example.gov' }),
    ).rejects.toThrow('seed');
  });
});
