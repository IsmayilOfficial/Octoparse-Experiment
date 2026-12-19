import type { AnalyzedFile, AsciiRun, BlockDiffResult } from '../types';

export function toHex(value: number, pad = 2): string {
  return value.toString(16).toUpperCase().padStart(pad, '0');
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  return `${kb.toFixed(2)} KB (${bytes.toLocaleString()} B)`;
}

export function bytesToHexString(bytes: Uint8Array, separator = ' '): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push(toHex(bytes[i]));
  }
  return parts.join(separator);
}

export function computeEntropy(bytes: Uint8Array): { entropy: number; histogram: number[] } {
  const histogram = new Array<number>(256).fill(0);
  if (bytes.length === 0) return { entropy: 0, histogram };

  for (let i = 0; i < bytes.length; i++) {
    histogram[bytes[i]]++;
  }

  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const count = histogram[i];
    if (count > 0) {
      const p = count / bytes.length;
      entropy -= p * Math.log2(p);
    }
  }
  return { entropy, histogram };
}

export async function computeSha256(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  const arr = new Uint8Array(digest);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function detectFormat(bytes: Uint8Array, fileName: string): {
  magicSignature: string;
  detectedFormat: string;
} {
  if (bytes.length === 0) {
    return { magicSignature: 'Empty', detectedFormat: 'Empty file' };
  }

  const sig = bytesToHexString(bytes.subarray(0, Math.min(8, bytes.length)));

  // Standard signatures
  if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return { magicSignature: sig, detectedFormat: 'ZIP archive' };
  }
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    return { magicSignature: sig, detectedFormat: 'Gzip compressed stream' };
  }
  if (bytes[0] === 0x3c && (bytes[1] === 0x3f || bytes[1] === 0x21 || bytes[1] > 0x40)) {
    return { magicSignature: sig, detectedFormat: 'XML / HTML text' };
  }
  if (bytes[0] === 0x7b || bytes[0] === 0x5b) {
    return { magicSignature: sig, detectedFormat: 'JSON text' };
  }
  if (fileName.toLowerCase().endsWith('.otd')) {
    const { entropy } = computeEntropy(bytes);
    if (entropy > 7.5 && bytes.length % 16 === 0) {
      return {
        magicSignature: sig,
        detectedFormat: 'Octoparse encrypted task binary (16-byte block aligned)',
      };
    }
    return {
      magicSignature: sig,
      detectedFormat: 'Octoparse task definition (.otd)',
    };
  }
  if (fileName.toLowerCase().endsWith('.md')) {
    return { magicSignature: sig, detectedFormat: 'Markdown document' };
  }
  return { magicSignature: sig, detectedFormat: 'Binary / opaque data' };
}

export async function analyzeBytes(
  bytes: Uint8Array,
  options: { id: string; name: string; source: 'repository' | 'uploaded'; path?: string }
): Promise<AnalyzedFile> {
  const { entropy, histogram } = computeEntropy(bytes);
  const sha256 = await computeSha256(bytes);

  let printableCount = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b <= 0x7e) printableCount++;
  }

  const { magicSignature, detectedFormat } = detectFormat(bytes, options.name);

  return {
    id: options.id,
    name: options.name,
    source: options.source,
    path: options.path,
    bytes,
    size: bytes.length,
    sha256,
    mod16: bytes.length % 16,
    blockCount16: Math.ceil(bytes.length / 16),
    entropy,
    byteHistogram: histogram,
    asciiPercent: bytes.length ? (printableCount / bytes.length) * 100 : 0,
    printableCount,
    headerHex: bytesToHexString(bytes.subarray(0, Math.min(32, bytes.length))),
    magicSignature,
    detectedFormat,
  };
}

export function extractAsciiRuns(bytes: Uint8Array, minLength = 6): AsciiRun[] {
  const runs: AsciiRun[] = [];
  let start = -1;
  let current = '';

  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b <= 0x7e) {
      if (start === -1) start = i;
      current += String.fromCharCode(b);
    } else {
      if (current.length >= minLength) {
        runs.push({
          offset: start,
          offsetHex: `0x${toHex(start, 4)}`,
          text: current,
          length: current.length,
        });
      }
      start = -1;
      current = '';
    }
  }

  if (current.length >= minLength) {
    runs.push({
      offset: start,
      offsetHex: `0x${toHex(start, 4)}`,
      text: current,
      length: current.length,
    });
  }

  return runs;
}

export function compareFilesByBlock(a: Uint8Array, b: Uint8Array): BlockDiffResult {
  const minLen = Math.min(a.length, b.length);
  const maxLen = Math.max(a.length, b.length);

  let commonPrefixBytes = 0;
  while (commonPrefixBytes < minLen && a[commonPrefixBytes] === b[commonPrefixBytes]) {
    commonPrefixBytes++;
  }

  let identicalByteCount = 0;
  for (let i = 0; i < minLen; i++) {
    if (a[i] === b[i]) identicalByteCount++;
  }

  const minBlocks16 = Math.floor(minLen / 16);
  const maxBlocks16 = Math.ceil(maxLen / 16);
  const matchingOffsets = new Set<number>();

  for (let offset = 0; offset < minLen; offset += 16) {
    const end = Math.min(offset + 16, minLen);
    let equal = end - offset === 16;
    if (equal) {
      for (let j = offset; j < end; j++) {
        if (a[j] !== b[j]) {
          equal = false;
          break;
        }
      }
    }
    if (equal) matchingOffsets.add(offset);
  }

  return {
    commonPrefixBytes,
    commonPrefixBlocks16: Math.floor(commonPrefixBytes / 16),
    totalIdenticalBlocks16: matchingOffsets.size,
    minBlocks16,
    maxBlocks16,
    matchingOffsets,
    identicalByteCount,
    byteSimilarityPercent: maxLen > 0 ? (identicalByteCount / maxLen) * 100 : 0,
  };
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function downloadBytesFile(filename: string, bytes: Uint8Array) {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  const blob = new Blob([copy.buffer], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}
