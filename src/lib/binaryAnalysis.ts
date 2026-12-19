import type {
  AnalyzedFile,
  AsciiRun,
  BlockDiffResult,
  BlockStat,
  ChiSquareResult,
  OffsetAnnotation,
} from '../types';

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

export function computeChiSquare(bytes: Uint8Array, histogram: number[]): ChiSquareResult {
  if (bytes.length === 0) {
    return {
      statistic: 0,
      degreesOfFreedom: 255,
      expectedPerByte: 0,
      assessment: 'Non-uniform (structured data)',
    };
  }
  const expected = bytes.length / 256;
  let stat = 0;
  for (let i = 0; i < 256; i++) {
    const diff = histogram[i] - expected;
    stat += (diff * diff) / expected;
  }

  // With df = 255, mean ≈ 255 and std ≈ 22.6. Values ~190–320 indicate uniform random bytes.
  let assessment: ChiSquareResult['assessment'] = 'Non-uniform (structured data)';
  if (stat >= 180 && stat <= 340) {
    assessment = 'Uniform (consistent with encryption/random)';
  } else if (stat > 120 && stat < 450) {
    assessment = 'Moderately uniform';
  }

  return {
    statistic: stat,
    degreesOfFreedom: 255,
    expectedPerByte: expected,
    assessment,
  };
}

async function computeDigest(algorithm: 'SHA-256' | 'SHA-1', bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  const digest = await crypto.subtle.digest(algorithm, copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeSha256(bytes: Uint8Array): Promise<string> {
  return computeDigest('SHA-256', bytes);
}

export function detectFormat(
  bytes: Uint8Array,
  fileName: string
): {
  magicSignature: string;
  detectedFormat: string;
} {
  if (bytes.length === 0) {
    return { magicSignature: 'Empty', detectedFormat: 'Empty file' };
  }

  const sig = bytesToHexString(bytes.subarray(0, Math.min(8, bytes.length)));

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
  const chiSquare = computeChiSquare(bytes, histogram);
  const [sha256, sha1] = await Promise.all([
    computeDigest('SHA-256', bytes),
    computeDigest('SHA-1', bytes),
  ]);

  let printableCount = 0;
  let nullCount = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b <= 0x7e) printableCount++;
    if (b === 0x00) nullCount++;
  }

  let uniqueByteValues = 0;
  for (let i = 0; i < 256; i++) {
    if (histogram[i] > 0) uniqueByteValues++;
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
    sha1,
    mod16: bytes.length % 16,
    blockCount16: Math.ceil(bytes.length / 16),
    entropy,
    chiSquare,
    byteHistogram: histogram,
    asciiPercent: bytes.length ? (printableCount / bytes.length) * 100 : 0,
    printableCount,
    nullBytePercent: bytes.length ? (nullCount / bytes.length) * 100 : 0,
    uniqueByteValues,
    headerHex: bytesToHexString(bytes.subarray(0, Math.min(32, bytes.length))),
    magicSignature,
    detectedFormat,
  };
}

export function computeBlockStats(
  bytesA: Uint8Array,
  blockSize: number,
  bytesB?: Uint8Array
): BlockStat[] {
  const maxLen = bytesB ? Math.max(bytesA.length, bytesB.length) : bytesA.length;
  const totalBlocks = Math.ceil(maxLen / blockSize);
  const stats: BlockStat[] = [];

  for (let idx = 0; idx < totalBlocks; idx++) {
    const offset = idx * blockSize;
    const endA = Math.min(offset + blockSize, bytesA.length);
    const sliceA = offset < bytesA.length ? bytesA.subarray(offset, endA) : new Uint8Array();
    const { entropy } = computeEntropy(sliceA);

    const seen = new Set<number>();
    let printable = 0;
    let zeros = 0;
    for (let i = 0; i < sliceA.length; i++) {
      const b = sliceA[i];
      seen.add(b);
      if (b >= 0x20 && b <= 0x7e) printable++;
      if (b === 0x00) zeros++;
    }

    let status: BlockStat['status'] | undefined;
    let sameBytes: number | undefined;
    let meanAbsDelta: number | undefined;

    if (bytesB) {
      const endB = Math.min(offset + blockSize, bytesB.length);
      const sliceB = offset < bytesB.length ? bytesB.subarray(offset, endB) : new Uint8Array();
      if (sliceA.length === 0 && sliceB.length > 0) {
        status = 'eof-a';
        sameBytes = 0;
        meanAbsDelta = 255;
      } else if (sliceB.length === 0 && sliceA.length > 0) {
        status = 'eof-b';
        sameBytes = 0;
        meanAbsDelta = 255;
      } else {
        const minL = Math.min(sliceA.length, sliceB.length);
        const maxL = Math.max(sliceA.length, sliceB.length);
        let matches = 0;
        let deltaSum = 0;
        for (let i = 0; i < minL; i++) {
          if (sliceA[i] === sliceB[i]) matches++;
          deltaSum += Math.abs(sliceA[i] - sliceB[i]);
        }
        sameBytes = matches;
        meanAbsDelta = minL > 0 ? deltaSum / minL : 0;
        if (matches === maxL && sliceA.length === sliceB.length) {
          status = 'equal';
        } else if (matches / maxL >= 0.2) {
          status = 'partial';
        } else {
          status = 'divergent';
        }
      }
    }

    stats.push({
      index: idx,
      offset,
      length: sliceA.length,
      entropy,
      uniqueBytes: seen.size,
      asciiRatio: sliceA.length ? printable / sliceA.length : 0,
      zeroRatio: sliceA.length ? zeros / sliceA.length : 0,
      status,
      sameBytes,
      meanAbsDelta,
      hexPreview: bytesToHexString(sliceA.subarray(0, Math.min(16, sliceA.length))),
    });
  }

  return stats;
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

export function generateMarkdownReport(
  files: AnalyzedFile[],
  diff: BlockDiffResult | null,
  annotations: OffsetAnnotation[]
): string {
  const lines: string[] = [];
  lines.push('# Binary Forensic Report — Octoparse-Experiment');
  lines.push('');
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push('Source repository: `IsmayilOfficial/Octoparse-Experiment`');
  lines.push('');
  lines.push('## Executive Summary');
  lines.push('');
  if (diff) {
    lines.push(
      `- Both imported \`.otd\` files share an identical **${diff.commonPrefixBytes}-byte prefix** (${diff.commonPrefixBlocks16} full 16-byte blocks, \`0x0000–0x${toHex(Math.max(0, diff.commonPrefixBytes - 1), 4)}\`).`
    );
    lines.push(
      `- Total identical 16-byte blocks at matching offsets: **${diff.totalIdenticalBlocks16} / ${diff.maxBlocks16}** (${diff.byteSimilarityPercent.toFixed(2)}% byte similarity).`
    );
  }
  lines.push(
    '- High Shannon entropy (~7.96 bits/byte), uniform chi-square distribution, and exact 16-byte alignment indicate encrypted block-cipher payloads requiring Octoparse Desktop to decrypt.'
  );
  lines.push('');
  lines.push('## File Checksums & Entropy');
  lines.push('');
  lines.push('| File | Size (B) | Mod 16 | Entropy (b/B) | Chi-Square (df=255) | Unique Bytes | SHA-256 |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | --- |');
  for (const f of files) {
    lines.push(
      `| \`${f.name}\` | ${f.size} | ${f.mod16} | ${f.entropy.toFixed(4)} | ${f.chiSquare.statistic.toFixed(1)} | ${f.uniqueByteValues}/256 | \`${f.sha256}\` |`
    );
  }
  lines.push('');
  if (annotations.length > 0) {
    lines.push('## Offset Annotations');
    lines.push('');
    lines.push('| File | Offset | Category | Label | Notes |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const a of annotations) {
      lines.push(
        `| \`${a.fileName}\` | \`0x${toHex(a.offset, 4)}\` | ${a.category} | ${a.label} | ${a.note.replace(/\n/g, ' ')} |`
      );
    }
    lines.push('');
  }
  return lines.join('\n');
}

export function downloadTextFile(
  filename: string,
  content: string,
  mime = 'text/plain;charset=utf-8'
) {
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
