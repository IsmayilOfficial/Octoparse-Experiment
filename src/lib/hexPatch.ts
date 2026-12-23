import type { AnalyzedFile, PatchReportRow } from '../types';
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

export interface ParsedIpsResult {
  patches: BytePatchMap;
  appliedCount: number;
  hunkCount: number;
  skippedCount: number;
  error?: string;
}

/**
 * Parses a standard binary IPS patch (`PATCH` header, 24-bit BE offset, 16-bit BE length,
 * regular or RLE hunk payload, terminated by `EOF`). Out-of-bounds bytes are safely skipped.
 */
export function parseIpsPatch(
  ipsBytes: Uint8Array,
  targetSize: number,
  originalBytes?: Uint8Array
): ParsedIpsResult {
  if (ipsBytes.length < 8) {
    return { patches: {}, appliedCount: 0, hunkCount: 0, skippedCount: 0, error: 'File is too small to be a valid IPS patch.' };
  }
  const magic = String.fromCharCode(
    ipsBytes[0],
    ipsBytes[1],
    ipsBytes[2],
    ipsBytes[3],
    ipsBytes[4]
  );
  if (magic !== 'PATCH') {
    return {
      patches: {},
      appliedCount: 0,
      hunkCount: 0,
      skippedCount: 0,
      error: 'Missing "PATCH" header signature (expected standard IPS format).',
    };
  }

  const patches: BytePatchMap = {};
  let cursor = 5;
  let hunkCount = 0;
  let appliedCount = 0;
  let skippedCount = 0;
  let sawEof = false;

  while (cursor + 3 <= ipsBytes.length) {
    // Check "EOF" marker (0x45 0x4F 0x46)
    if (
      ipsBytes[cursor] === 0x45 &&
      ipsBytes[cursor + 1] === 0x4f &&
      ipsBytes[cursor + 2] === 0x46
    ) {
      sawEof = true;
      break;
    }
    if (cursor + 5 > ipsBytes.length) {
      return {
        patches,
        appliedCount,
        hunkCount,
        skippedCount,
        error: 'Unexpected end of file inside IPS hunk header.',
      };
    }

    const offset =
      (ipsBytes[cursor] << 16) | (ipsBytes[cursor + 1] << 8) | ipsBytes[cursor + 2];
    const length = (ipsBytes[cursor + 3] << 8) | ipsBytes[cursor + 4];
    cursor += 5;

    if (length === 0) {
      // RLE record: 2-byte BE repeat count + 1 fill byte
      if (cursor + 3 > ipsBytes.length) {
        return {
          patches,
          appliedCount,
          hunkCount,
          skippedCount,
          error: 'Unexpected end of file inside IPS RLE hunk.',
        };
      }
      const rleLen = (ipsBytes[cursor] << 8) | ipsBytes[cursor + 1];
      const fillByte = ipsBytes[cursor + 2] & 0xff;
      cursor += 3;
      hunkCount++;

      for (let i = 0; i < rleLen; i++) {
        const abs = offset + i;
        if (abs < 0 || abs >= targetSize) {
          skippedCount++;
          continue;
        }
        if (originalBytes && originalBytes[abs] === fillByte) {
          delete patches[abs];
        } else {
          patches[abs] = fillByte;
        }
        appliedCount++;
      }
    } else {
      if (cursor + length > ipsBytes.length) {
        return {
          patches,
          appliedCount,
          hunkCount,
          skippedCount,
          error: 'IPS hunk payload extends past end of patch file.',
        };
      }
      hunkCount++;
      for (let i = 0; i < length; i++) {
        const abs = offset + i;
        const val = ipsBytes[cursor + i] & 0xff;
        if (abs < 0 || abs >= targetSize) {
          skippedCount++;
          continue;
        }
        if (originalBytes && originalBytes[abs] === val) {
          delete patches[abs];
        } else {
          patches[abs] = val;
        }
        appliedCount++;
      }
      cursor += length;
    }
  }

  if (!sawEof && hunkCount === 0) {
    return {
      patches: {},
      appliedCount: 0,
      hunkCount: 0,
      skippedCount: 0,
      error: 'No valid IPS hunks found before end of file.',
    };
  }

  return { patches, appliedCount, hunkCount, skippedCount };
}

export function buildPatchReportRows(
  files: AnalyzedFile[],
  patchStates: Record<string, { patches: BytePatchMap }>
): PatchReportRow[] {
  const rows: PatchReportRow[] = [];
  for (const file of files) {
    const state = patchStates[file.id];
    if (!state) continue;
    const entries = getSortedPatchEntries(file.bytes, state.patches);
    for (const e of entries) {
      rows.push({
        fileName: file.name,
        offset: e.offset,
        originalByte: e.originalByte,
        newByte: e.newByte,
        xorDelta: e.xorDelta,
      });
    }
  }
  return rows;
}
