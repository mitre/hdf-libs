import { describe, it, expect } from 'vitest';
import { computeEffectiveStatus, classifyChangeReasons } from '../src/status.js';
import { computeEffectiveImpact, computeDisposition } from '../src/effective-checksum.js';

// Parity: go/revoked_test.go.
const REF = '2025-06-01T00:00:00Z';

function revokedRequirement(expiresAt = '2099-12-31T00:00:00Z'): Record<string, unknown> {
  return {
    id: 'V-1',
    impact: 0.7,
    results: [{ status: 'failed', codeDesc: 'test', startTime: '2025-01-01T00:00:00Z' }],
    statusOverrides: [
      {
        type: 'waiver',
        status: 'passed',
        reason: 'revoked',
        appliedAt: '2025-01-01T00:00:00Z',
        expiresAt,
        revokedAt: '2025-03-01T00:00:00Z',
        impact: { value: 0.1 },
      },
    ],
  };
}

describe('a revoked override governs nothing', () => {
  it('leaves effective status to the results after the revocation', () => {
    expect(computeEffectiveStatus(revokedRequirement(), REF)).toBe('failed');
    expect(computeEffectiveStatus(revokedRequirement(), '2025-02-01T00:00:00Z')).toBe('passed');
  });

  it('is skipped for impact and disposition', () => {
    const req = revokedRequirement();
    expect(computeEffectiveImpact(req as never, REF)).toBe(0.7);
    expect(computeDisposition(req as never, REF)).toBeNull();
  });

  it('is not reported as overrideExpired when revoked before its deadline', () => {
    const req = revokedRequirement('2025-04-01T00:00:00Z');
    expect(classifyChangeReasons(req, req, '2025-02-01T00:00:00Z', REF)).not.toContain('overrideExpired');
    const unrevoked = revokedRequirement('2025-04-01T00:00:00Z');
    delete (unrevoked['statusOverrides'] as Record<string, unknown>[])[0]!['revokedAt'];
    expect(classifyChangeReasons(unrevoked, unrevoked, '2025-02-01T00:00:00Z', REF)).toContain('overrideExpired');
  });
});
