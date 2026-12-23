import { computeEntropy } from './binaryAnalysis';

export type RegionKind =
  | 'padding'
  | 'ascii'
  | 'structured'
  | 'dense'
  | 'compressed'
  | 'encrypted';

export interface BinaryRegion {
  index: number;
  kind: RegionKind;
  label: string;
  startOffset: number;
  endOffset: number;
  length: number;
  percent: number;
  entropy: number;
  asciiRatio: number;
  zeroRatio: number;
  uniqueBytes: number;
}

export interface RegionShare {
  kind: RegionKind;
  label: string;
  bytes: number;
  percent: number;
  count: number;
}

export interface TriageSummary {
  totalBytes: number;
  windowSize: number;
  regions: BinaryRegion[];
  shares: RegionShare[];
  dominantKind: RegionKind;
  transitionCount: number;
  highEntropyPercent: number;
  verdict: string;
  nextStep: string;
}

export const REGION_META: Record<
  RegionKind,
  { label: string; barClass: string; badgeClass: string; swatchClass: string; short: string }
> = {
  padding: {
    label: 'Padding / Null',
    short: 'Pad',
    barClass: 'bg-slate-300 dark:bg-slate-600',
    badgeClass:
      'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
    swatchClass: 'bg-slate-400 dark:bg-slate-500',
  },
  ascii: {
    label: 'Plaintext ASCII',
    short: 'ASCII',
    barClass: 'bg-emerald-500 dark:bg-emerald-500',
    badgeClass:
      'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800',
    swatchClass: 'bg-emerald-500',
  },
  structured: {
    label: 'Structured / Header',
    short: 'Struct',
    barClass: 'bg-blue-500 dark:bg-blue-500',
    badgeClass:
      'bg-blue-50 text-blue-800 border-blue-200 dark:bg-blue-950/40 dark:text-blue-300 dark:border-blue-800',
    swatchClass: 'bg-blue-500',
  },
  dense: {
    label: 'Dense / Obfuscated',
    short: 'Dense',
    barClass: 'bg-violet-500 dark:bg-violet-500',
    badgeClass:
      'bg-violet-50 text-violet-800 border-violet-200 dark:bg-violet-950/40 dark:text-violet-300 dark:border-violet-800',
    swatchClass: 'bg-violet-500',
  },
  compressed: {
    label: 'Likely Compressed',
    short: 'Comp',
    barClass: 'bg-amber-500 dark:bg-amber-500',
    badgeClass:
      'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800',
    swatchClass: 'bg-amber-500',
  },
  encrypted: {
    label: 'High-Entropy / Crypto',
    short: 'Crypto',
    barClass: 'bg-rose-500 dark:bg-rose-500',
    badgeClass:
      'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/40 dark:text-rose-300 dark:border-rose-800',
    swatchClass: 'bg-rose-500',
  },
};

// Expected Shannon entropy (bits/byte) for a uniform random sample of length W from 256 values
function expectedRandomEntropy(windowLen: number): number {
  if (windowLen <= 1) return 1;
  if (windowLen <= 32) return 4.88;
  if (windowLen <= 64) return 5.77;
  if (windowLen <= 128) return 6.56;
  if (windowLen <= 256) return 7.18;
  if (windowLen <= 512) return 7.61;
  return 7.85;
}

function classifyWindow(slice: Uint8Array): RegionKind {
  if (slice.length === 0) return 'padding';

  const counts = new Uint16Array(256);
  let printable = 0;
  let zeros = 0;
  let maxCount = 0;

  for (let i = 0; i < slice.length; i++) {
    const b = slice[i];
    const next = counts[b] + 1;
    counts[b] = next;
    if (next > maxCount) maxCount = next;
    if (b === 0) zeros++;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
      printable++;
    }
  }

  const uniformRatio = maxCount / slice.length;
  const zeroRatio = zeros / slice.length;
  const asciiRatio = printable / slice.length;
  const entropy = computeEntropy(slice).entropy;
  const randRef = expectedRandomEntropy(slice.length);
  const normEntropy = randRef > 0 ? entropy / randRef : 0;

  if (zeroRatio >= 0.85 || (uniformRatio >= 0.9 && entropy < 0.8)) {
    return 'padding';
  }
  if (asciiRatio >= 0.72 && normEntropy <= 0.9) {
    return 'ascii';
  }
  if (normEntropy < 0.8) {
    return 'structured';
  }
  if (normEntropy < 0.89) {
    return 'dense';
  }
  if (normEntropy < 0.945) {
    return 'compressed';
  }
  return 'encrypted';
}

function summarizeSliceMetrics(slice: Uint8Array) {
  let printable = 0;
  let zeros = 0;
  const seen = new Set<number>();
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i];
    seen.add(b);
    if (b === 0) zeros++;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
      printable++;
    }
  }
  return {
    entropy: computeEntropy(slice).entropy,
    asciiRatio: slice.length ? printable / slice.length : 0,
    zeroRatio: slice.length ? zeros / slice.length : 0,
    uniqueBytes: seen.size,
  };
}

const ORDERED_KINDS: RegionKind[] = [
  'padding',
  'ascii',
  'structured',
  'dense',
  'compressed',
  'encrypted',
];

export function segmentBinaryRegions(bytes: Uint8Array, windowSize = 64): TriageSummary {
  const safeWindow = Math.max(16, windowSize);

  if (bytes.length === 0) {
    return {
      totalBytes: 0,
      windowSize: safeWindow,
      regions: [],
      shares: ORDERED_KINDS.map((kind) => ({
        kind,
        label: REGION_META[kind].label,
        bytes: 0,
        percent: 0,
        count: 0,
      })),
      dominantKind: 'padding',
      transitionCount: 0,
      highEntropyPercent: 0,
      verdict: 'Empty binary (0 bytes).',
      nextStep: 'Upload a file or select another sample to run segmentation.',
    };
  }

  const rawSegments: Array<{ kind: RegionKind; startOffset: number; endOffset: number }> = [];

  for (let offset = 0; offset < bytes.length; offset += safeWindow) {
    const endOffset = Math.min(bytes.length - 1, offset + safeWindow - 1);
    const slice = bytes.subarray(offset, endOffset + 1);
    const kind = classifyWindow(slice);
    const prev = rawSegments[rawSegments.length - 1];
    if (prev && prev.kind === kind) {
      prev.endOffset = endOffset;
    } else {
      rawSegments.push({ kind, startOffset: offset, endOffset });
    }
  }

  const regions: BinaryRegion[] = rawSegments.map((seg, index) => {
    const slice = bytes.subarray(seg.startOffset, seg.endOffset + 1);
    const metrics = summarizeSliceMetrics(slice);
    const length = seg.endOffset - seg.startOffset + 1;
    return {
      index,
      kind: seg.kind,
      label: REGION_META[seg.kind].label,
      startOffset: seg.startOffset,
      endOffset: seg.endOffset,
      length,
      percent: (length / bytes.length) * 100,
      entropy: metrics.entropy,
      asciiRatio: metrics.asciiRatio,
      zeroRatio: metrics.zeroRatio,
      uniqueBytes: metrics.uniqueBytes,
    };
  });

  const shareMap = new Map<RegionKind, { bytes: number; count: number }>();
  for (const kind of ORDERED_KINDS) {
    shareMap.set(kind, { bytes: 0, count: 0 });
  }
  for (const r of regions) {
    const entry = shareMap.get(r.kind)!;
    entry.bytes += r.length;
    entry.count += 1;
  }

  const shares: RegionShare[] = ORDERED_KINDS.map((kind) => {
    const entry = shareMap.get(kind)!;
    return {
      kind,
      label: REGION_META[kind].label,
      bytes: entry.bytes,
      count: entry.count,
      percent: (entry.bytes / bytes.length) * 100,
    };
  });

  const sortedShares = [...shares].sort((a, b) => b.bytes - a.bytes);
  const dominantKind = sortedShares[0]?.kind ?? 'structured';
  const highEntropyPercent = shares
    .filter((s) => s.kind === 'compressed' || s.kind === 'encrypted')
    .reduce((sum, s) => sum + s.percent, 0);
  const asciiPercent = shares.find((s) => s.kind === 'ascii')?.percent ?? 0;
  const paddingPercent = shares.find((s) => s.kind === 'padding')?.percent ?? 0;
  const structuredPercent = shares.find((s) => s.kind === 'structured')?.percent ?? 0;
  const transitionCount = Math.max(0, regions.length - 1);

  let verdict: string;
  let nextStep: string;

  if (highEntropyPercent >= 85) {
    verdict = `Dominated by high-entropy content (${highEntropyPercent.toFixed(
      1
    )}%) across ${regions.length} segment${regions.length === 1 ? '' : 's'} — consistent with an encrypted or strongly compressed container.`;
    nextStep =
      'Check Block Diff for a shared plaintext header, inspect Cryptanalysis for padding/IoC, or probe candidate offsets with the Zlib inflate carver.';
  } else if (asciiPercent >= 65) {
    verdict = `Mostly printable ASCII (${asciiPercent.toFixed(1)}%) — reads like plaintext configuration, source text, or serialized markup.`;
    nextStep =
      'Open Strings Extractor to search UTF-16/ASCII keys, or inspect non-ASCII regions in Hex & Decoder.';
  } else if (paddingPercent >= 50) {
    verdict = `Heavy null/uniform padding (${paddingPercent.toFixed(1)}%) — likely sparse alignment, reserved slots, or uninitialized buffers.`;
    nextStep =
      'Click the non-padding regions below to jump straight to active headers or embedded data in Hex & Decoder.';
  } else if (structuredPercent >= 40 && highEntropyPercent >= 15) {
    verdict = `Mixed container layout (${structuredPercent.toFixed(
      1
    )}% structured, ${highEntropyPercent.toFixed(
      1
    )}% high-entropy) with ${transitionCount} region transitions.`;
    nextStep =
      'Parse leading structured regions with the Struct Parser in Hex & Decoder and run Pattern Scanner on transition boundaries.';
  } else {
    verdict = `Mixed binary distribution dominated by ${REGION_META[
      dominantKind
    ].label.toLowerCase()} across ${regions.length} detected regions (${transitionCount} transitions).`;
    nextStep =
      'Inspect transition boundaries in the Entropy Heatmap and compare adjacent regions in Hex & Decoder.';
  }

  return {
    totalBytes: bytes.length,
    windowSize: safeWindow,
    regions,
    shares,
    dominantKind,
    transitionCount,
    highEntropyPercent,
    verdict,
    nextStep,
  };
}
