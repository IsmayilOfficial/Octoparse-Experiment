import type {
  AnalyzedFile,
  AsciiRun,
  BlockDiffResult,
  BlockStat,
  ChiSquareResult,
  OffsetAnnotation,
  PatchReportRow,
  SavedRangeBookmark,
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

// IEEE 802.3 CRC32 lookup table
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32Hex(bytes: Uint8Array): string {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

export function computeAdler32Hex(bytes: Uint8Array): string {
  let a = 1;
  let b = 0;
  const MOD = 65521;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % MOD;
    b = (b + a) % MOD;
  }
  return (((b << 16) | a) >>> 0).toString(16).toUpperCase().padStart(8, '0');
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

export interface SlidingEntropyPoint {
  offset: number;
  entropy: number;
}

export interface EntropyRegion {
  startOffset: number;
  endOffset: number;
  length: number;
  avgEntropy: number;
  classification: 'Encrypted / Random' | 'Compressed Stream' | 'Structured / Text' | 'Sparse / Padding';
}

export function computeSlidingWindowEntropy(
  bytes: Uint8Array,
  windowSize: number,
  stepSize: number
): SlidingEntropyPoint[] {
  if (bytes.length === 0) return [];
  const win = Math.max(16, Math.min(windowSize, bytes.length));
  const step = Math.max(1, stepSize);
  const counts = new Int32Array(256);
  const points: SlidingEntropyPoint[] = [];

  // Initialize first window
  for (let i = 0; i < win; i++) {
    counts[bytes[i]]++;
  }

  const calcEntropy = (len: number): number => {
    let h = 0;
    for (let i = 0; i < 256; i++) {
      const c = counts[i];
      if (c > 0) {
        const p = c / len;
        h -= p * Math.log2(p);
      }
    }
    return h;
  };

  points.push({ offset: 0, entropy: calcEntropy(win) });

  for (let start = step; start + win <= bytes.length; start += step) {
    const prevStart = start - step;
    for (let i = prevStart; i < start; i++) {
      counts[bytes[i]]--;
    }
    for (let i = prevStart + win; i < start + win; i++) {
      counts[bytes[i]]++;
    }
    points.push({ offset: start, entropy: calcEntropy(win) });
  }

  return points;
}

export function classifyEntropy(entropy: number): EntropyRegion['classification'] {
  if (entropy >= 7.5) return 'Encrypted / Random';
  if (entropy >= 6.0) return 'Compressed Stream';
  if (entropy >= 3.5) return 'Structured / Text';
  return 'Sparse / Padding';
}

export function detectEntropyRegions(
  points: SlidingEntropyPoint[],
  windowSize: number,
  totalLength: number
): EntropyRegion[] {
  if (points.length === 0) return [];
  const regions: EntropyRegion[] = [];
  let currentClass = classifyEntropy(points[0].entropy);
  let start = points[0].offset;
  let sumH = points[0].entropy;
  let count = 1;

  for (let i = 1; i < points.length; i++) {
    const cls = classifyEntropy(points[i].entropy);
    if (cls !== currentClass) {
      const end = Math.min(totalLength - 1, points[i - 1].offset + windowSize - 1);
      regions.push({
        startOffset: start,
        endOffset: end,
        length: Math.max(1, end - start + 1),
        avgEntropy: sumH / count,
        classification: currentClass,
      });
      currentClass = cls;
      start = points[i].offset;
      sumH = points[i].entropy;
      count = 1;
    } else {
      sumH += points[i].entropy;
      count++;
    }
  }

  const lastEnd = Math.min(totalLength - 1, Math.max(points[points.length - 1].offset + windowSize - 1, totalLength - 1));
  regions.push({
    startOffset: start,
    endOffset: lastEnd,
    length: Math.max(1, lastEnd - start + 1),
    avgEntropy: sumH / count,
    classification: currentClass,
  });

  return regions;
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
  const crc32Hex = computeCrc32Hex(bytes);
  const adler32Hex = computeAdler32Hex(bytes);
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
    crc32Hex,
    adler32Hex,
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
          byteLength: current.length,
          encoding: 'ASCII',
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
      byteLength: current.length,
      encoding: 'ASCII',
    });
  }

  return runs;
}

export function extractUtf16Runs(
  bytes: Uint8Array,
  minLength = 4,
  endian: 'le' | 'be' = 'le'
): AsciiRun[] {
  const runs: AsciiRun[] = [];
  const encoding = endian === 'le' ? 'UTF-16LE' : 'UTF-16BE';

  for (const align of [0, 1]) {
    let start = -1;
    let current = '';

    for (let i = align; i + 1 < bytes.length; i += 2) {
      const charByte = endian === 'le' ? bytes[i] : bytes[i + 1];
      const nullByte = endian === 'le' ? bytes[i + 1] : bytes[i];

      if (nullByte === 0x00 && ((charByte >= 0x20 && charByte <= 0x7e) || charByte === 0x09)) {
        if (start === -1) start = i;
        current += String.fromCharCode(charByte);
      } else {
        if (current.length >= minLength) {
          runs.push({
            offset: start,
            offsetHex: `0x${toHex(start, 4)}`,
            text: current,
            length: current.length,
            byteLength: current.length * 2,
            encoding,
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
        byteLength: current.length * 2,
        encoding,
      });
    }
  }

  return runs.sort((a, b) => a.offset - b.offset);
}

export function extractAllStringRuns(bytes: Uint8Array, minLength = 5): AsciiRun[] {
  const ascii = extractAsciiRuns(bytes, minLength);
  const utf16le = extractUtf16Runs(bytes, minLength, 'le');
  const utf16be = extractUtf16Runs(bytes, minLength, 'be');
  return [...ascii, ...utf16le, ...utf16be].sort(
    (a, b) => a.offset - b.offset || (a.encoding ?? 'ASCII').localeCompare(b.encoding ?? 'ASCII')
  );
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
  annotations: OffsetAnnotation[],
  savedRanges: SavedRangeBookmark[] = [],
  patchRows: PatchReportRow[] = []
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
  lines.push(
    '| File | Size (B) | Mod 16 | Entropy | Chi-Square | CRC32 | Adler-32 | SHA-256 |'
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | --- | --- | --- |');
  for (const f of files) {
    lines.push(
      `| \`${f.name}\` | ${f.size} | ${f.mod16} | ${f.entropy.toFixed(4)} | ${f.chiSquare.statistic.toFixed(1)} | \`${f.crc32Hex}\` | \`${f.adler32Hex}\` | \`${f.sha256}\` |`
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
  if (savedRanges.length > 0) {
    lines.push('## Saved Byte Ranges');
    lines.push('');
    lines.push('| Name | File | Range | Size (B) | CRC32 | Adler-32 | Entropy | Category | Notes |');
    lines.push('| --- | --- | --- | ---: | --- | --- | ---: | --- | --- |');
    for (const r of savedRanges) {
      const rangeHex = `\`0x${toHex(r.startOffset, 4)}–0x${toHex(r.endOffset, 4)}\``;
      lines.push(
        `| ${r.name} | \`${r.fileName}\` | ${rangeHex} | ${r.length} | \`${r.crc32}\` | \`${r.adler32}\` | ${r.entropy.toFixed(4)} | ${r.category} | ${(r.note || '—').replace(/\n/g, ' ')} |`
      );
    }
    lines.push('');
  }
  if (patchRows.length > 0) {
    lines.push('## In-Memory Byte Patches');
    lines.push('');
    lines.push('| File | Offset | Original | Patched | XOR Delta |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const p of patchRows) {
      lines.push(
        `| \`${p.fileName}\` | \`0x${toHex(p.offset, 4)}\` | \`0x${toHex(p.originalByte)}\` | \`0x${toHex(p.newByte)}\` | \`0x${toHex(p.xorDelta)}\` |`
      );
    }
    lines.push('');
  }
  return lines.join('\n');
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildHistogramSvg(file: AnalyzedFile): string {
  const width = 480;
  const height = 100;
  const bars: string[] = [];
  const barW = width / 16 - 4;
  for (let b = 0; b < 16; b++) {
    let sum = 0;
    for (let v = b * 16; v < (b + 1) * 16; v++) {
      sum += file.byteHistogram[v] ?? 0;
    }
    const pct = file.size > 0 ? (sum / file.size) * 100 : 0;
    const h = Math.min(height - 20, (pct / 12) * (height - 20));
    const x = b * (width / 16) + 2;
    const y = height - 16 - h;
    bars.push(
      `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" fill="#1d4ed8" opacity="0.88" />` +
        `<text x="${(x + barW / 2).toFixed(1)}" y="${height - 3}" text-anchor="middle" font-family="monospace" font-size="9" fill="#64748b">${toHex(b * 16)}</text>`
    );
  }
  const baseLineY = (height - 16 - (6.25 / 12) * (height - 20)).toFixed(1);
  return `<svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img" aria-label="Byte distribution for ${escapeHtml(file.name)}">
    <line x1="0" y1="${baseLineY}" x2="${width}" y2="${baseLineY}" stroke="#94a3b8" stroke-dasharray="4 3" />
    ${bars.join('')}
  </svg>`;
}

export function generateHtmlReport(
  files: AnalyzedFile[],
  diff: BlockDiffResult | null,
  annotations: OffsetAnnotation[],
  savedRanges: SavedRangeBookmark[] = [],
  patchRows: PatchReportRow[] = []
): string {
  const otdFiles = files.filter((f) => f.name.toLowerCase().endsWith('.otd'));
  const fileRows = files
    .map(
      (f) => `<tr>
        <td class="mono">${escapeHtml(f.name)}</td>
        <td class="num mono">${f.size.toLocaleString()}</td>
        <td class="num mono">${f.mod16}</td>
        <td class="num mono">${f.entropy.toFixed(4)}</td>
        <td class="num mono">${f.chiSquare.statistic.toFixed(1)}</td>
        <td class="mono">${escapeHtml(f.crc32Hex)}</td>
        <td class="mono">${escapeHtml(f.adler32Hex)}</td>
        <td class="mono hash">${escapeHtml(f.sha256)}</td>
      </tr>`
    )
    .join('\n');

  const chartsHtml = otdFiles
    .map(
      (f) => `<div class="chart-card">
        <div class="chart-title">${escapeHtml(f.name)} · Entropy ${f.entropy.toFixed(4)} b/B · Unique ${f.uniqueByteValues}/256</div>
        ${buildHistogramSvg(f)}
      </div>`
    )
    .join('\n');

  const annotationsHtml =
    annotations.length === 0
      ? '<p class="muted">No saved offset annotations were included in this report.</p>'
      : `<table>
          <thead><tr><th>File</th><th>Offset</th><th>Category</th><th>Label</th><th>Notes</th></tr></thead>
          <tbody>
            ${annotations
              .map(
                (a) => `<tr>
                  <td class="mono">${escapeHtml(a.fileName)}</td>
                  <td class="mono">0x${toHex(a.offset, 4)}</td>
                  <td>${escapeHtml(a.category)}</td>
                  <td><strong>${escapeHtml(a.label)}</strong></td>
                  <td>${escapeHtml(a.note || '—')}</td>
                </tr>`
              )
              .join('\n')}
          </tbody>
        </table>`;

  const rangesHtml =
    savedRanges.length === 0
      ? '<p class="muted">No saved byte ranges were included in this report.</p>'
      : `<table>
          <thead><tr><th>Name</th><th>File</th><th>Range</th><th class="num">Size (B)</th><th>CRC32</th><th>Adler-32</th><th class="num">Entropy</th><th>Category</th><th>Notes</th></tr></thead>
          <tbody>
            ${savedRanges
              .map(
                (r) => `<tr>
                  <td><strong>${escapeHtml(r.name)}</strong></td>
                  <td class="mono">${escapeHtml(r.fileName)}</td>
                  <td class="mono">0x${toHex(r.startOffset, 4)}–0x${toHex(r.endOffset, 4)}</td>
                  <td class="num mono">${r.length.toLocaleString()}</td>
                  <td class="mono">${escapeHtml(r.crc32)}</td>
                  <td class="mono">${escapeHtml(r.adler32)}</td>
                  <td class="num mono">${r.entropy.toFixed(4)}</td>
                  <td>${escapeHtml(r.category)}</td>
                  <td>${escapeHtml(r.note || '—')}</td>
                </tr>`
              )
              .join('\n')}
          </tbody>
        </table>`;

  const patchesHtml =
    patchRows.length === 0
      ? '<p class="muted">No in-memory byte patches were present when this report was exported.</p>'
      : `<table>
          <thead><tr><th>File</th><th>Offset</th><th>Original</th><th>Patched</th><th>XOR Delta</th></tr></thead>
          <tbody>
            ${patchRows
              .map(
                (p) => `<tr>
                  <td class="mono">${escapeHtml(p.fileName)}</td>
                  <td class="mono">0x${toHex(p.offset, 4)}</td>
                  <td class="mono">0x${toHex(p.originalByte)}</td>
                  <td class="mono"><strong>0x${toHex(p.newByte)}</strong></td>
                  <td class="mono">0x${toHex(p.xorDelta)}</td>
                </tr>`
              )
              .join('\n')}
          </tbody>
        </table>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Binary Forensic Report — Octoparse-Experiment</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }
  main { max-width: 1080px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; padding: 32px; }
  h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }
  h2 { margin: 28px 0 12px; font-size: 15px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
  .meta { font-size: 12px; color: #64748b; margin-bottom: 20px; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0; border: 1px solid #e2e8f0; margin-bottom: 24px; }
  .stat { padding: 14px; border-right: 1px solid #e2e8f0; }
  .stat:last-child { border-right: 0; }
  .stat-label { font-size: 11px; color: #64748b; }
  .stat-val { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 18px; font-weight: 600; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; color: #475569; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .hash { font-size: 10px; word-break: break-all; color: #475569; }
  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .chart-card { border: 1px solid #e2e8f0; padding: 12px 14px; }
  .chart-title { font-size: 12px; font-weight: 600; margin-bottom: 8px; color: #334155; }
  .muted { font-size: 12px; color: #64748b; }
  @media print { body { background: #fff; padding: 0; } main { border: 0; padding: 0; } }
</style>
</head>
<body>
<main>
  <h1>Binary Forensic Report — Octoparse-Experiment</h1>
  <div class="meta">Source: IsmayilOfficial/Octoparse-Experiment · Generated ${escapeHtml(new Date().toISOString())}</div>
  <div class="stats">
    <div class="stat"><div class="stat-label">Analyzed Files</div><div class="stat-val">${files.length}</div></div>
    <div class="stat"><div class="stat-label">Shared .otd Prefix</div><div class="stat-val">${diff ? `${diff.commonPrefixBytes} B` : '—'}</div></div>
    <div class="stat"><div class="stat-label">Identical 16B Blocks</div><div class="stat-val">${diff ? `${diff.totalIdenticalBlocks16}/${diff.maxBlocks16}` : '—'}</div></div>
    <div class="stat"><div class="stat-label">Notes / Byte Ranges</div><div class="stat-val">${annotations.length} / ${savedRanges.length}</div></div>
  </div>
  <h2>File Checksums &amp; Entropy</h2>
  <table>
    <thead><tr><th>File</th><th class="num">Size (B)</th><th class="num">Mod 16</th><th class="num">Entropy</th><th class="num">Chi-Sq</th><th>CRC32</th><th>Adler-32</th><th>SHA-256</th></tr></thead>
    <tbody>${fileRows}</tbody>
  </table>
  <h2>Byte-Value Distributions (Uniform baseline = 6.25%)</h2>
  <div class="charts">${chartsHtml}</div>
  <h2>Saved Offset Annotations (${annotations.length})</h2>
  ${annotationsHtml}
  <h2>Saved Byte Ranges (${savedRanges.length})</h2>
  ${rangesHtml}
  <h2>In-Memory Byte Patches (${patchRows.length})</h2>
  ${patchesHtml}
</main>
</body>
</html>`;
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
