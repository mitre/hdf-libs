/**
 * IP addresses and prefixes in the form Go's net/netip prints them, so a component
 * keyed by its address derives the same id in both languages: RFC 5952 for IPv6,
 * with ::ffff:a.b.c.d for an IPv4-mapped address. A zone, or anything net/netip
 * refuses (an IPv4 octet with a leading zero, an IPv6 group of five digits), gives
 * undefined.
 */

function parseIPv4(s: string): number[] | undefined {
  const parts = s.split('.');
  if (parts.length !== 4) return undefined;
  const bytes: number[] = [];
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return undefined;
    const n = Number(p);
    if (n > 255) return undefined;
    bytes.push(n);
  }
  return bytes;
}

function parseIPv6(s: string): number[] | undefined {
  const halves = s.split('::');
  if (halves.length > 2) return undefined;
  const groupsOf = (part: string): number[] | undefined => {
    if (part === '') return [];
    const out: number[] = [];
    const pieces = part.split(':');
    for (const [i, piece] of pieces.entries()) {
      if (i === pieces.length - 1 && piece.includes('.')) {
        const v4 = parseIPv4(piece);
        if (!v4) return undefined;
        out.push(v4[0]! * 256 + v4[1]!, v4[2]! * 256 + v4[3]!);
      } else if (/^[0-9A-Fa-f]{1,4}$/.test(piece)) {
        out.push(Number.parseInt(piece, 16));
      } else {
        return undefined;
      }
    }
    return out;
  };
  const head = groupsOf(halves[0]!);
  if (!head) return undefined;
  if (halves.length === 1) return head.length === 8 ? toBytes(head) : undefined;
  if (halves[0]!.includes('.')) return undefined;
  const tail = groupsOf(halves[1]!);
  // The "::" must stand for at least one group of zeros.
  if (!tail || head.length + tail.length > 7) return undefined;
  return toBytes([...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail]);
}

function toBytes(groups: number[]): number[] {
  return groups.flatMap((g) => [g >> 8, g & 0xff]);
}

function parseAddr(s: string): number[] | undefined {
  if (s.includes('%')) return undefined;
  return s.includes(':') ? parseIPv6(s) : parseIPv4(s);
}

function formatAddr(bytes: number[]): string {
  if (bytes.length === 4) return bytes.join('.');
  const isMapped = bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (isMapped) return `::ffff:${bytes.slice(12).join('.')}`;
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(bytes[i]! * 256 + bytes[i + 1]!);
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) [bestStart, bestLen] = [i, j - i];
    i = j;
  }
  const hex = (gs: number[]): string => gs.map((g) => g.toString(16)).join(':');
  if (bestLen < 2) return hex(groups);
  return `${hex(groups.slice(0, bestStart))}::${hex(groups.slice(bestStart + bestLen))}`;
}

/** The canonical form of an address, or undefined if net/netip would refuse it. */
export function canonicalIp(s: string): string | undefined {
  const bytes = parseAddr(s);
  return bytes && formatAddr(bytes);
}

/** A CIDR prefix with its host bits masked, or undefined if net/netip would refuse it. */
export function canonicalPrefix(s: string): string | undefined {
  const slash = s.lastIndexOf('/');
  if (slash < 0) return undefined;
  const bitsText = s.slice(slash + 1);
  const bytes = parseAddr(s.slice(0, slash));
  if (!bytes || !/^(0|[1-9]\d{0,2})$/.test(bitsText)) return undefined;
  const bits = Number(bitsText);
  if (bits > bytes.length * 8) return undefined;
  const masked = bytes.map((b, i) => {
    const keep = Math.min(8, Math.max(0, bits - i * 8));
    return b & ((0xff << (8 - keep)) & 0xff);
  });
  return `${formatAddr(masked)}/${bits}`;
}
