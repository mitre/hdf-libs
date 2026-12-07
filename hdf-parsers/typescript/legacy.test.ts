import { describe, it, expect } from 'vitest';
import { legacyRefValue, legacyReference, legacyStatusMessage, legacySupportedPlatform } from './legacy.js';

describe('legacyRefValue', () => {
  it('takes a non-empty string as the string arm', () => {
    expect(legacyRefValue('NIST SP 800-53')).toBe('NIST SP 800-53');
  });

  it('takes an array of objects as the array arm', () => {
    expect(legacyRefValue([{ url: 'https://example.test' }])).toEqual([{ url: 'https://example.test' }]);
  });

  it('treats nothing carried as absence, not a value', () => {
    expect(legacyRefValue('')).toBeUndefined();
    expect(legacyRefValue([])).toBeUndefined();
    expect(legacyRefValue(['not an object'])).toBeUndefined();
    expect(legacyRefValue(undefined)).toBeUndefined();
    expect(legacyRefValue(42)).toBeUndefined();
  });
});

describe('legacyReference', () => {
  it('takes a bare string as the ref', () => {
    expect(legacyReference('AC-2')).toEqual({ ref: 'AC-2' });
  });

  it('carries ref, url and uri together, in the Go struct order', () => {
    const ref = legacyReference({ uri: 'urn:example:1', url: 'https://example.test/u', ref: 'AC-2' });
    expect(Object.keys(ref!)).toEqual(['ref', 'url', 'uri']);
    expect(ref).toEqual({ ref: 'AC-2', url: 'https://example.test/u', uri: 'urn:example:1' });
  });

  it('accepts url alone', () => {
    expect(legacyReference({ url: 'https://example.test/u' })).toEqual({ url: 'https://example.test/u' });
  });

  it('drops an element carrying nothing', () => {
    expect(legacyReference('')).toBeUndefined();
    expect(legacyReference({})).toBeUndefined();
    expect(legacyReference({ ref: '', url: '', uri: '' })).toBeUndefined();
    expect(legacyReference({ unknown: 'x' })).toBeUndefined();
    expect(legacyReference(undefined)).toBeUndefined();
    expect(legacyReference(['array'])).toBeUndefined();
  });

  it('keeps an empty ref array out while still taking the url beside it', () => {
    // Real InSpec emits {"ref": []}, which carries nothing.
    expect(legacyReference({ ref: [], url: 'https://example.test/u' })).toEqual({
      url: 'https://example.test/u',
    });
  });
});

describe('legacySupportedPlatform', () => {
  it("maps InSpec's hyphenated keys onto the declared camelCase ones", () => {
    expect(
      legacySupportedPlatform({
        platform: 'linux',
        'platform-family': 'redhat',
        'platform-name': 'rhel',
        release: '9.4',
      }),
    ).toEqual({ platform: 'linux', platformFamily: 'redhat', platformName: 'rhel', release: '9.4' });
  });

  it('does not read camelCase, which is not what InSpec writes', () => {
    expect(legacySupportedPlatform({ platformFamily: 'redhat' })).toBeUndefined();
  });

  it('accepts one key, and treats empty values as nothing', () => {
    expect(legacySupportedPlatform({ release: '9.4' })).toEqual({ release: '9.4' });
    expect(legacySupportedPlatform({ platform: '', release: '' })).toBeUndefined();
    expect(legacySupportedPlatform({})).toBeUndefined();
    expect(legacySupportedPlatform(undefined)).toBeUndefined();
  });
});

describe('legacyStatusMessage', () => {
  it('lets status_message win when it carries text', () => {
    expect(legacyStatusMessage('skipped: not applicable', 'older')).toBe('skipped: not applicable');
  });

  it('folds skip_message into the slot when status_message is absent', () => {
    expect(legacyStatusMessage(undefined, 'older')).toBe('older');
  });

  it('folds skip_message into the slot when status_message is empty', () => {
    expect(legacyStatusMessage('', 'older')).toBe('older');
  });

  it('keeps an empty status_message when there is no skip_message', () => {
    expect(legacyStatusMessage('', undefined)).toBe('');
  });

  it('leaves the slot unset when neither is present', () => {
    expect(legacyStatusMessage(undefined, undefined)).toBeUndefined();
  });
});
