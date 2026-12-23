import type { AnalyzedFile } from '../types';
import { bytesToHexString, toHex } from './binaryAnalysis';
import { sliceToPrintableAscii } from './cryptanalysis';

export type CompressionFormat = 'deflate' | 'gzip' | 'deflate-raw';

export interface CarvedSignatureHit {
  id: string;
  kind: 'archive' | 'compressed' | 'image' | 'document' | 'database' | 'executable' | 'text';
  label: string;
  offset: number;
  length: number;
  ext: string;
  hexPreview: string;
  fileId: string;
  fileName: string;
  probeFormat?: CompressionFormat;
  estimatedEndOffset?: number;
}

export interface InflateProbeResult {
  ok: boolean;
  offset: number;
  format: CompressionFormat;
  outputBytes?: Uint8Array;
  outputSize: number;
  ratioLabel: string;
  asciiPreview: string;
  hexPreview: string;
  error?: string;
}

interface MagicSpec {
  id: string;
  kind: CarvedSignatureHit['kind'];
  label: string;
  bytes: number[];
  ext: string;
  probeFormat?: CompressionFormat;
}

const EMBEDDED_MAGICS: MagicSpec[] = [
  { id: 'zip-lh', kind: 'archive', label: 'ZIP Local Header', bytes: [0x50, 0x4b, 0x03, 0x04], ext: 'zip' },
  { id: 'zip-eocd', kind: 'archive', label: 'ZIP End of Central Dir', bytes: [0x50, 0x4b, 0x05, 0x06], ext: 'zip' },
  { id: 'gzip', kind: 'compressed', label: 'Gzip Stream (RFC 1952)', bytes: [0x1f, 0x8b, 0x08], ext: 'gz', probeFormat: 'gzip' },
  { id: 'bzip2', kind: 'compressed', label: 'Bzip2 Stream', bytes: [0x42, 0x5a, 0x68], ext: 'bz2' },
  { id: 'xz', kind: 'compressed', label: 'XZ Stream', bytes: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], ext: 'xz' },
  { id: 'png', kind: 'image', label: 'PNG Image', bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], ext: 'png' },
  { id: 'jpeg', kind: 'image', label: 'JPEG Image (SOI)', bytes: [0xff, 0xd8, 0xff], ext: 'jpg' },
  { id: 'gif89', kind: 'image', label: 'GIF89a Image', bytes: [0x47, 0x49, 0x46, 0x38, 0x39, 0x61], ext: 'gif' },
  { id: 'gif87', kind: 'image', label: 'GIF87a Image', bytes: [0x47, 0x49, 0x46, 0x38, 0x37, 0x61], ext: 'gif' },
  { id: 'pdf', kind: 'document', label: 'PDF Document', bytes: [0x25, 0x50, 0x44, 0x46, 0x2d], ext: 'pdf' },
  { id: 'sqlite', kind: 'database', label: 'SQLite v3 Database', bytes: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00], ext: 'sqlite' },
  { id: 'elf', kind: 'executable', label: 'ELF Binary', bytes: [0x7f, 0x45, 0x4c, 0x46], ext: 'elf' },
  { id: 'xml', kind: 'text', label: 'XML Declaration', bytes: [0x3c, 0x3f, 0x78, 0x6d, 0x6c], ext: 'xml' },
];

function findSequence(bytes: Uint8Array, seq: number[], from: number): number {
  outer: for (let i = from; i <= bytes.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) {
      if (bytes[i + j] !== seq[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function estimateEndOffset(bytes: Uint8Array, specId: string, start: number): number | undefined {
  if (specId === 'png') {
    const iend = findSequence(bytes, [0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82], start + 8);
    if (iend !== -1) return iend + 7;
  }
  if (specId === 'jpeg') {
    const eoi = findSequence(bytes, [0xff, 0xd9], start + 3);
    if (eoi !== -1) return eoi + 1;
  }
  if (specId === 'pdf') {
    const eof = findSequence(bytes, [0x25, 0x25, 0x45, 0x4f, 0x46], start + 5);
    if (eof !== -1) return eof + 4;
  }
  return undefined;
}

function isValidZlibHeader(cmf: number, flg: number): boolean {
  // RFC 1950: CM = 8 (deflate), CINFO <= 7 (max 32K window), no FDICT spam? allow all valid checksums
  const cm = cmf & 0x0f;
  const cinfo = (cmf >> 4) & 0x0f;
  if (cm !== 8 || cinfo > 7) return false;
  return ((cmf << 8) | flg) % 31 === 0;
}

export function scanEmbeddedSignatures(file: AnalyzedFile, maxHits = 120): CarvedSignatureHit[] {
  const { bytes } = file;
  const hits: CarvedSignatureHit[] = [];

  for (const spec of EMBEDDED_MAGICS) {
    if (bytes.length < spec.bytes.length) continue;
    let pos = 0;
    while (pos <= bytes.length - spec.bytes.length && hits.length < maxHits) {
      const found = findSequence(bytes, spec.bytes, pos);
      if (found === -1) break;
      hits.push({
        id: `${spec.id}-${file.id}-${found}`,
        kind: spec.kind,
        label: spec.label,
        offset: found,
        length: spec.bytes.length,
        ext: spec.ext,
        hexPreview: bytesToHexString(bytes.subarray(found, Math.min(bytes.length, found + 12))),
        fileId: file.id,
        fileName: file.name,
        probeFormat: spec.probeFormat,
        estimatedEndOffset: estimateEndOffset(bytes, spec.id, found),
      });
      pos = found + 1;
    }
  }

  // RFC 1950 Zlib stream candidate check (requires valid header & mod 31 = 0)
  let zlibCount = 0;
  for (let i = 0; i < bytes.length - 6 && hits.length < maxHits && zlibCount < 24; i++) {
    const cmf = bytes[i];
    const flg = bytes[i + 1];
    if (
      (cmf === 0x78 && (flg === 0x01 || flg === 0x5e || flg === 0x9c || flg === 0xda)) ||
      (isValidZlibHeader(cmf, flg) && cmf === 0x78)
    ) {
      if (isValidZlibHeader(cmf, flg)) {
        hits.push({
          id: `zlib-${file.id}-${i}`,
          kind: 'compressed',
          label: `Zlib Stream (78 ${toHex(flg)})`,
          offset: i,
          length: 2,
          ext: 'zlib',
          hexPreview: bytesToHexString(bytes.subarray(i, Math.min(bytes.length, i + 12))),
          fileId: file.id,
          fileName: file.name,
          probeFormat: 'deflate',
        });
        zlibCount++;
      }
    }
  }

  hits.sort((a, b) => a.offset - b.offset);
  return hits;
}

const MAX_INFLATE_BYTES = 2 * 1024 * 1024; // 2 MB cap to prevent decompression bombs

export async function probeDecompress(
  bytes: Uint8Array,
  offset: number,
  format: CompressionFormat
): Promise<InflateProbeResult> {
  if (typeof DecompressionStream === 'undefined') {
    return {
      ok: false,
      offset,
      format,
      outputSize: 0,
      ratioLabel: '—',
      asciiPreview: '',
      hexPreview: '',
      error: 'Browser DecompressionStream API is unavailable.',
    };
  }

  if (offset < 0 || offset >= bytes.length) {
    return {
      ok: false,
      offset,
      format,
      outputSize: 0,
      ratioLabel: '—',
      asciiPreview: '',
      hexPreview: '',
      error: 'Offset is outside file bounds.',
    };
  }

  const input = bytes.subarray(offset);
  const copy = new Uint8Array(input.length);
  copy.set(input);

  try {
    const stream = new Blob([copy.buffer]).stream().pipeThrough(new DecompressionStream(format));
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > MAX_INFLATE_BYTES) {
          await reader.cancel();
          return {
            ok: false,
            offset,
            format,
            outputSize: total,
            ratioLabel: '—',
            asciiPreview: '',
            hexPreview: '',
            error: 'Decompressed stream exceeded 2 MB safety limit.',
          };
        }
        chunks.push(value);
      }
    }

    const out = new Uint8Array(total);
    let cursor = 0;
    for (const chunk of chunks) {
      out.set(chunk, cursor);
      cursor += chunk.byteLength;
    }

    const previewSlice = out.subarray(0, Math.min(256, out.length));
    const ratio = input.length > 0 ? out.length / input.length : 0;

    return {
      ok: true,
      offset,
      format,
      outputBytes: out,
      outputSize: out.length,
      ratioLabel: `${ratio.toFixed(2)}× (${input.length.toLocaleString()} B → ${out.length.toLocaleString()} B)`,
      asciiPreview: sliceToPrintableAscii(previewSlice),
      hexPreview: bytesToHexString(out.subarray(0, Math.min(96, out.length))),
    };
  } catch (err) {
    return {
      ok: false,
      offset,
      format,
      outputSize: 0,
      ratioLabel: '—',
      asciiPreview: '',
      hexPreview: '',
      error:
        err instanceof Error
          ? `No valid ${format} stream at 0x${toHex(offset, 4)} (${err.message}).`
          : `No valid ${format} stream at 0x${toHex(offset, 4)}.`,
    };
  }
}

export async function sweepDeflateProbe(
  bytes: Uint8Array,
  candidates: number[],
  format: CompressionFormat
): Promise<InflateProbeResult[]> {
  const hits: InflateProbeResult[] = [];
  for (const offset of candidates) {
    const res = await probeDecompress(bytes, offset, format);
    if (res.ok && res.outputSize > 0) {
      hits.push(res);
      if (hits.length >= 10) break;
    }
  }
  return hits;
}
