import type { AnalyzedFile } from '../types';
import { computeEntropy } from './binaryAnalysis';

export interface FileStatProfile {
  entropy: number;
  chiSquare: number;
  ioc: number;
  serialCorrelation: number;
  uniqueBytes: number;
  asciiPct: number;
  nullPct: number;
  meanByte: number;
  hammingWeightPct: number;
  mod16Entropy: number[];
  mod16Variance: number;
}

export interface PairDeltaBin {
  start: number;
  end: number;
  meanHammingBits: number; // 0..8 (random ≈ 4.0)
  meanAbsDelta: number; // 0..255 (random ≈ 85.3)
  diffPct: number; // 0..100
}

export interface ByteDivergenceItem {
  byteVal: number;
  pctA: number;
  pctB: number;
  deltaPct: number;
}

export interface PairDeepStats {
  profileA: FileStatProfile;
  profileB: FileStatProfile;
  overlapBytes: number;
  pearsonCorrelation: number;
  meanHammingBits: number;
  meanAbsDelta: number;
  xorEntropy: number;
  deltaBins: PairDeltaBin[];
  topDivergentBytes: ByteDivergenceItem[];
}

const POPCOUNT_8 = (() => {
  const lut = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    let c = 0;
    let x = i;
    while (x) {
      c += x & 1;
      x >>>= 1;
    }
    lut[i] = c;
  }
  return lut;
})();

export function computeFileStatProfile(file: AnalyzedFile): FileStatProfile {
  const { bytes, byteHistogram, size } = file;
  if (size === 0) {
    return {
      entropy: 0,
      chiSquare: 0,
      ioc: 0,
      serialCorrelation: 0,
      uniqueBytes: 0,
      asciiPct: 0,
      nullPct: 0,
      meanByte: 0,
      hammingWeightPct: 0,
      mod16Entropy: new Array<number>(16).fill(0),
      mod16Variance: 0,
    };
  }

  let iocNum = 0;
  for (let i = 0; i < 256; i++) {
    const c = byteHistogram[i] ?? 0;
    if (c > 1) iocNum += c * (c - 1);
  }
  const ioc = size > 1 ? iocNum / (size * (size - 1)) : 0;

  let sumX = 0;
  let sumX2 = 0;
  let sumXY = 0;
  let totalBitsSet = 0;

  for (let i = 0; i < size; i++) {
    const x = bytes[i];
    const y = bytes[(i + 1) % size];
    sumX += x;
    sumX2 += x * x;
    sumXY += x * y;
    totalBitsSet += POPCOUNT_8[x];
  }

  const denom = size * sumX2 - sumX * sumX;
  const serialCorrelation = denom !== 0 ? (size * sumXY - sumX * sumX) / denom : 0;
  const meanByte = sumX / size;
  const hammingWeightPct = (totalBitsSet / (size * 8)) * 100;

  // Per-position (offset mod 16) Shannon entropy to expose repeating structure or key lanes
  const mod16Entropy: number[] = [];
  for (let lane = 0; lane < 16; lane++) {
    const counts = new Int32Array(256);
    let laneLen = 0;
    for (let i = lane; i < size; i += 16) {
      counts[bytes[i]]++;
      laneLen++;
    }
    let h = 0;
    if (laneLen > 0) {
      for (let v = 0; v < 256; v++) {
        const c = counts[v];
        if (c > 0) {
          const p = c / laneLen;
          h -= p * Math.log2(p);
        }
      }
    }
    mod16Entropy.push(h);
  }

  const avgMod16 = mod16Entropy.reduce((a, b) => a + b, 0) / 16;
  const mod16Variance =
    mod16Entropy.reduce((acc, v) => acc + (v - avgMod16) * (v - avgMod16), 0) / 16;

  return {
    entropy: file.entropy,
    chiSquare: file.chiSquare.statistic,
    ioc,
    serialCorrelation,
    uniqueBytes: file.uniqueByteValues,
    asciiPct: file.asciiPercent,
    nullPct: file.nullBytePercent,
    meanByte,
    hammingWeightPct,
    mod16Entropy,
    mod16Variance,
  };
}

export function computePairDeepStats(fileA: AnalyzedFile, fileB: AnalyzedFile): PairDeepStats {
  const profileA = computeFileStatProfile(fileA);
  const profileB = computeFileStatProfile(fileB);
  const overlap = Math.min(fileA.size, fileB.size);

  let pearsonCorrelation = 0;
  let meanHammingBits = 0;
  let meanAbsDelta = 0;
  let xorEntropy = 0;

  if (overlap > 0) {
    let sumA = 0;
    let sumB = 0;
    let sumA2 = 0;
    let sumB2 = 0;
    let sumAB = 0;
    let totalHam = 0;
    let totalAbs = 0;
    const xorBytes = new Uint8Array(overlap);

    for (let i = 0; i < overlap; i++) {
      const a = fileA.bytes[i];
      const b = fileB.bytes[i];
      const x = a ^ b;
      xorBytes[i] = x;
      sumA += a;
      sumB += b;
      sumA2 += a * a;
      sumB2 += b * b;
      sumAB += a * b;
      totalHam += POPCOUNT_8[x];
      totalAbs += Math.abs(a - b);
    }

    const num = overlap * sumAB - sumA * sumB;
    const denA = overlap * sumA2 - sumA * sumA;
    const denB = overlap * sumB2 - sumB * sumB;
    const den = Math.sqrt(Math.max(0, denA) * Math.max(0, denB));
    pearsonCorrelation = den > 0 ? num / den : 0;
    meanHammingBits = totalHam / overlap;
    meanAbsDelta = totalAbs / overlap;
    xorEntropy = computeEntropy(xorBytes).entropy;
  }

  // Up to 48 positional delta bins across overlapping region
  const maxLen = Math.max(fileA.size, fileB.size);
  const binCount = Math.min(48, Math.max(1, Math.ceil(maxLen / 16)));
  const binSize = Math.max(1, Math.ceil(maxLen / binCount));
  const deltaBins: PairDeltaBin[] = [];

  for (let start = 0; start < maxLen; start += binSize) {
    const end = Math.min(maxLen - 1, start + binSize - 1);
    let hamSum = 0;
    let absSum = 0;
    let diffCount = 0;
    const len = end - start + 1;
    for (let i = start; i <= end; i++) {
      const aMiss = i >= fileA.size;
      const bMiss = i >= fileB.size;
      if (aMiss || bMiss) {
        hamSum += 8;
        absSum += 255;
        diffCount++;
      } else {
        const a = fileA.bytes[i];
        const b = fileB.bytes[i];
        if (a !== b) {
          hamSum += POPCOUNT_8[a ^ b];
          absSum += Math.abs(a - b);
          diffCount++;
        }
      }
    }
    deltaBins.push({
      start,
      end,
      meanHammingBits: hamSum / len,
      meanAbsDelta: absSum / len,
      diffPct: (diffCount / len) * 100,
    });
  }

  // Top byte-value frequency divergences between File A and File B
  const divergences: ByteDivergenceItem[] = [];
  for (let v = 0; v < 256; v++) {
    const pctA = fileA.size > 0 ? ((fileA.byteHistogram[v] ?? 0) / fileA.size) * 100 : 0;
    const pctB = fileB.size > 0 ? ((fileB.byteHistogram[v] ?? 0) / fileB.size) * 100 : 0;
    const deltaPct = Math.abs(pctA - pctB);
    if (deltaPct > 0) {
      divergences.push({ byteVal: v, pctA, pctB, deltaPct });
    }
  }
  divergences.sort((a, b) => b.deltaPct - a.deltaPct);

  return {
    profileA,
    profileB,
    overlapBytes: overlap,
    pearsonCorrelation,
    meanHammingBits,
    meanAbsDelta,
    xorEntropy,
    deltaBins,
    topDivergentBytes: divergences.slice(0, 6),
  };
}
