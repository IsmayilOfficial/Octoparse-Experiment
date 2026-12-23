import { toHex } from './binaryAnalysis';

export type BytePatchMap = Record<number, number>;

export interface PatchEntry {
  offset: number;
  originalByte: number;
  newByte: number;
  xorDelta: number;
}

export function applyBytePatches(original: Uint8Array, patches: BytePatchMap): Uint8Array {
  const keys = Object.keys(patches);
  if (keys.length === 0) return original;
  const patched = new Uint8Array(original);
  for (const key of keys) {
    const offset = Number(key);
    if (offset >= 0 && offset < patched.length) {
      patched[offset] = patches[offset] & 0xff;
    }
  }
  return patched;
}

export function getSortedPatchEntries(
  original: Uint8Array,
  patches: BytePatchMap
): PatchEntry[] {
  const entries: PatchEntry[] = [];
  for (const [k, newVal] of Object.entries(patches)) {
    const offset = Number(k);
    if (offset < 0 || offset >= original.length) continue;
    const origVal = original[offset];
    const cleanNew = newVal & 0xff;
    if (origVal === cleanNew) continue;
    entries.push({
      offset,
      originalByte: origVal,
      newByte: cleanNew,
      xorDelta: origVal ^ cleanNew,
    });
  }
  entries.sort((a, b) => a.offset - b.offset);
  return entries;
}

export function parseHexByteInput(raw: string): number | null {
  const cleaned = raw.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{1,2}$/.test(cleaned)) return null;
  const value = parseInt(cleaned, 16);
  if (Number.isNaN(value) || value < 0 || value > 255) return null;
  return value;
}

export function exportPatchesAsJson(
  fileName: string,
  original: Uint8Array,
  patches: BytePatchMap
): string {
  const entries = getSortedPatchEntries(original, patches);
  return JSON.stringify(
    {
      file: fileName,
      fileSizeBytes: original.length,
      patchCount: entries.length,
      exportedAt: new Date().toISOString(),
      patches: entries.map((e) => ({
        offsetDec: e.offset,
        offsetHex: `0x${toHex(e.offset, 4)}`,
        originalHex: `0x${toHex(e.originalByte)}`,
        newHex: `0x${toHex(e.newByte)}`,
        xorDeltaHex: `0x${toHex(e.xorDelta)}`,
      })),
    },
    null,
    2
  );
}

export function exportPatchesAsTextDiff(
  fileName: string,
  original: Uint8Array,
  patches: BytePatchMap
): string {
  const entries = getSortedPatchEntries(original, patches);
  const lines = [
    `# Binary Patch Diff — ${fileName}`,
    `# Modified bytes: ${entries.length}`,
    '',
    ...entries.map(
      (e) =>
        `0x${toHex(e.offset, 4)}: ${toHex(e.originalByte)} -> ${toHex(e.newByte)} (XOR 0x${toHex(e.xorDelta)})`
    ),
  ];
  return lines.join('\n');
}

/**
 * Encodes contiguous byte changes into the standard binary IPS patch format
 * (`PATCH` header + 3-byte BE offset + 2-byte BE length + payload + `EOF`).
 */
export function exportPatchesAsIps(original: Uint8Array, patches: BytePatchMap): Uint8Array {
  const entries = getSortedPatchEntries(original, patches);
  const hunks: { offset: number; data: number[] }[] = [];

  for (const e of entries) {
    // IPS addresses are 24-bit (max 0xFFFFFF) and must not collide with ASCII "EOF" (0x454F46)
    if (e.offset > 0xffffff) continue;
    const prev = hunks[hunks.length - 1];
    if (prev && prev.offset + prev.data.length === e.offset && prev.data.length < 0xffff) {
      prev.data.push(e.newByte);
    } else {
      hunks.push({ offset: e.offset, data: [e.newByte] });
    }
  }

  let totalBytes = 5 + 3; // "PATCH" + "EOF"
  for (const h of hunks) totalBytes += 5 + h.data.length;

  const out = new Uint8Array(totalBytes);
  // "PATCH"
  out[0] = 0x50;
  out[1] = 0x41;
  out[2] = 0x54;
  out[3] = 0x43;
  out[4] = 0x48;

  let cursor = 5;
  for (const h of hunks) {
    out[cursor++] = (h.offset >>> 16) & 0xff;
    out[cursor++] = (h.offset >>> 8) & 0xff;
    out[cursor++] = h.offset & 0xff;
    out[cursor++] = (h.data.length >>> 8) & 0xff;
    out[cursor++] = h.data.length & 0xff;
    for (const b of h.data) {
      out[cursor++] = b & 0xff;
    }
  }

  // "EOF"
  out[cursor++] = 0x45;
  out[cursor++] = 0x4f;
  out[cursor++] = 0x46;
  return out;
}
