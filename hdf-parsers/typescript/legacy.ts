/**
 * Legacy exec-json reaches HDF v3 by two routes — the legacyhdf-to-hdf converter
 * and hdf-diff's normalizer — which must agree on the shape, so the element
 * mappings they share live here. Collection policy stays with each caller:
 * whether an empty result is an empty array or absent is its output contract.
 */

function plainObject(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Maps a legacy ref value onto the schema's string-or-objects union. An empty
 * string and an empty array both carry nothing, so they are absence rather than
 * a value.
 */
export function legacyRefValue(raw: unknown): string | Record<string, unknown>[] | undefined {
  if (typeof raw === 'string') return raw === '' ? undefined : raw;
  if (!Array.isArray(raw)) return undefined;
  const maps = raw.map(plainObject).filter((m): m is Record<string, unknown> => m !== undefined);
  return maps.length > 0 ? maps : undefined;
}

/**
 * Maps one legacy refs[] element onto a v3 Reference. An element is either a
 * bare string or an object carrying ref, url or uri; one that carries none of
 * them is undefined, so a caller drops it rather than emitting an empty object.
 * Key order (ref, url, uri) matches the Go Reference struct.
 */
export function legacyReference(raw: unknown): Record<string, unknown> | undefined {
  if (typeof raw === 'string') return raw === '' ? undefined : { ref: raw };
  const m = plainObject(raw);
  if (!m) return undefined;

  const out: Record<string, unknown> = {};
  const value = legacyRefValue(m.ref);
  if (value !== undefined) out.ref = value;
  if (typeof m.url === 'string' && m.url !== '') out.url = m.url;
  if (typeof m.uri === 'string' && m.uri !== '') out.uri = m.uri;
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Maps one legacy supports[] element onto the declared camelCase keys. InSpec
 * writes these keys hyphenated; reading them camelCase silently drops every key
 * but platform. An element carrying nothing is undefined.
 */
export function legacySupportedPlatform(raw: unknown): Record<string, string> | undefined {
  const s = plainObject(raw);
  if (!s) return undefined;

  const out: Record<string, string> = {};
  for (const [legacyKey, declaredKey] of [
    ['platform', 'platform'],
    ['platform-family', 'platformFamily'],
    ['platform-name', 'platformName'],
    ['release', 'release'],
  ] as Array<[string, string]>) {
    const value = s[legacyKey];
    if (typeof value === 'string' && value !== '') out[declaredKey] = value;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Resolves legacy's two overlapping explanations into the one slot HDF declares.
 * status_message wins when it carries text; skip_message folds into the slot
 * rather than being dropped, because the declared slot means the same thing.
 */
export function legacyStatusMessage(
  statusMessage?: string | null,
  skipMessage?: string | null,
): string | undefined {
  if (statusMessage !== undefined && statusMessage !== null && statusMessage !== '') {
    return statusMessage;
  }
  if (skipMessage !== undefined && skipMessage !== null) return skipMessage;
  return statusMessage ?? undefined;
}
