import { describe, expect, it } from 'vitest';

import { legacyDependencyLocation, legacyGitLocation } from './legacy-location.js';

describe('legacyDependencyLocation', () => {
  it.each([
    ['a remote URL is returned unchanged', 'https://github.com/org/x.git', 'https://github.com/org/x.git'],
    ['a POSIX path is already a uri-reference', '/opt/profiles/x', '/opt/profiles/x'],
    ['a relative path is already a uri-reference', '../sibling', '../sibling'],
    ['a drive-letter path takes the RFC 8089 file form', 'C:\\profiles\\x', 'file:///C:/profiles/x'],
    ['a UNC path takes the file form without the triple slash', '\\\\share\\profiles', 'file://share/profiles'],
    ['a space is percent-encoded', '/opt/my profiles/x', '/opt/my%20profiles/x'],
    ['an existing escape survives', '/opt/a%20b', '/opt/a%20b'],
    ['a bare percent is itself illegal and is encoded', '/opt/100%', '/opt/100%25'],
  ])('%s', (_name, input, want) => {
    expect(legacyDependencyLocation(input)).toBe(want);
  });
});

describe('legacyGitLocation', () => {
  it.each([
    ['an scp-style remote becomes its ssh form', 'git@github.com:org/x.git', 'ssh://git@github.com/org/x.git'],
    ['an scp remote without a user still converts', 'github.com:org/x.git', 'ssh://github.com/org/x.git'],
    ['a drive letter is not a host', 'C:\\profiles\\x', 'file:///C:/profiles/x'],
    ['an https remote is untouched', 'https://github.com/org/x.git', 'https://github.com/org/x.git'],
    ['an ssh url is already valid', 'ssh://git@github.com/org/x.git', 'ssh://git@github.com/org/x.git'],
  ])('%s', (_name, input, want) => {
    expect(legacyGitLocation(input)).toBe(want);
  });
});
