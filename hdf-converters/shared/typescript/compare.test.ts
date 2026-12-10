import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { compareJSON } from './compare.js';

const dir = mkdtempSync(join(tmpdir(), 'compare-test-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function write(name: string, value: unknown): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

describe('compareJSON ignoreArrayOrder', () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);

  it('treats arrays of objects in different orders as equal', () => {
    const left = write('objects-left.json', [{ id: 'a', n: 1 }, { id: 'b', n: 2 }]);
    const right = write('objects-right.json', [{ n: 2, id: 'b' }, { id: 'a', n: 1 }]);
    expect(compareJSON(left, right, { ignoreArrayOrder: true })).toBe(true);
  });

  it('still reports arrays of objects that differ in content', () => {
    const left = write('differ-left.json', [{ id: 'a' }, { id: 'b' }]);
    const right = write('differ-right.json', [{ id: 'b' }, { id: 'c' }]);
    expect(compareJSON(left, right, { ignoreArrayOrder: true })).toBe(false);
  });

  it('keeps array order significant without the option', () => {
    const left = write('order-left.json', [1, 2]);
    const right = write('order-right.json', [2, 1]);
    expect(compareJSON(left, right)).toBe(false);
  });
});
