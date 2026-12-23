import { useMemo, useState } from 'react';
import { ArrowRight, ArrowLeftRight } from 'lucide-react';
import type { AnalyzedFile, SavedRangeBookmark } from '../types';
import {
  computeAdler32Hex,
  computeCrc32Hex,
  computeEntropy,
  toHex,
} from '../lib/binaryAnalysis';

interface RangeComparePanelProps {
  files: AnalyzedFile[];
  savedRanges: SavedRangeBookmark[];
  defaultFileAId: string;
  defaultFileBId: string;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
}

interface RangeChoice {
  id: string;
  label: string;
  fileId: string;
  fileName: string;
  start: number;
  end: number;
  isSaved: boolean;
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

export function RangeComparePanel({
  files,
  savedRanges,
  defaultFileAId,
  defaultFileBId,
  onOpenOffsetInHex,
}: RangeComparePanelProps) {
  const choices = useMemo<RangeChoice[]>(() => {
    const list: RangeChoice[] = [];
    for (const r of savedRanges) {
      const f = files.find((item) => item.name === r.fileName);
      if (f) {
        list.push({
          id: `saved:${r.id}`,
          label: `${r.name} · ${r.fileName} (0x${toHex(r.startOffset, 4)}–0x${toHex(r.endOffset, 4)})`,
          fileId: f.id,
          fileName: f.name,
          start: Math.max(0, Math.min(f.size - 1, r.startOffset)),
          end: Math.max(0, Math.min(f.size - 1, r.endOffset)),
          isSaved: true,
        });
      }
    }
    // Always provide built-in quick slices so Range Compare works out of the box
    const fA = files.find((f) => f.id === defaultFileAId) ?? files[0];
    const fB = files.find((f) => f.id === defaultFileBId) ?? files[1] ?? fA;
    if (fA && fA.size >= 192) {
      list.push({
        id: `preset:a-prefix:${fA.id}`,
        label: `Header 0x0000–0x00BF · ${fA.name} (192 B)`,
        fileId: fA.id,
        fileName: fA.name,
        start: 0,
        end: 191,
        isSaved: false,
      });
    }
    if (fB && fB.size >= 192) {
      list.push({
        id: `preset:b-prefix:${fB.id}`,
        label: `Header 0x0000–0x00BF · ${fB.name} (192 B)`,
        fileId: fB.id,
        fileName: fB.name,
        start: 0,
        end: 191,
        isSaved: false,
      });
    }
    if (fA && fA.size >= 384) {
      list.push({
        id: `preset:a-body:${fA.id}`,
        label: `Body 0x00C0–0x017F · ${fA.name} (192 B)`,
        fileId: fA.id,
        fileName: fA.name,
        start: 192,
        end: 383,
        isSaved: false,
      });
    }
    return list;
  }, [savedRanges, files, defaultFileAId, defaultFileBId]);

  const [rangeAId, setRangeAId] = useState<string>('');
  const [rangeBId, setRangeBId] = useState<string>('');

  const choiceA = choices.find((c) => c.id === rangeAId) ?? choices[0] ?? null;
  const choiceB =
    choices.find((c) => c.id === rangeBId) ?? choices[1] ?? choices[0] ?? null;

  const stats = useMemo(() => {
    if (!choiceA || !choiceB) return null;
    const fA = files.find((f) => f.id === choiceA.fileId);
    const fB = files.find((f) => f.id === choiceB.fileId);
    if (!fA || !fB) return null;

    const sliceA = fA.bytes.subarray(choiceA.start, choiceA.end + 1);
    const sliceB = fB.bytes.subarray(choiceB.start, choiceB.end + 1);
    const minLen = Math.min(sliceA.length, sliceB.length);
    const maxLen = Math.max(sliceA.length, sliceB.length);

    let identical = 0;
    let commonPrefix = 0;
    let stillPrefix = true;
    let hammingSum = 0;

    for (let i = 0; i < minLen; i++) {
      if (sliceA[i] === sliceB[i]) {
        identical++;
        if (stillPrefix) commonPrefix++;
      } else {
        stillPrefix = false;
        hammingSum += POPCOUNT_8[sliceA[i] ^ sliceB[i]];
      }
    }

    return {
      sliceA,
      sliceB,
      minLen,
      maxLen,
      identical,
      commonPrefix,
      similarityPct: maxLen > 0 ? (identical / maxLen) * 100 : 0,
      meanHamming: minLen > 0 ? hammingSum / minLen : 0,
      entropyA: computeEntropy(sliceA).entropy,
      entropyB: computeEntropy(sliceB).entropy,
      crcA: computeCrc32Hex(sliceA),
      crcB: computeCrc32Hex(sliceB),
      adlerA: computeAdler32Hex(sliceA),
      adlerB: computeAdler32Hex(sliceB),
    };
  }, [choiceA, choiceB, files]);

  if (!choiceA || !choiceB || !stats) {
    return (
      <section className="border border-slate-200 bg-white p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        Save byte ranges in Hex &amp; Decoder to compare them side by side here.
      </section>
    );
  }

  const rowCount = Math.min(32, Math.ceil(stats.maxLen / 16));

  return (
    <section className="space-y-4 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
        <div className="min-w-0 flex-1">
          <label
            htmlFor="rc-select-a"
            className="text-xs font-medium text-blue-700 dark:text-blue-400"
          >
            Range A
          </label>
          <select
            id="rc-select-a"
            value={choiceA.id}
            onChange={(e) => setRangeAId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            {choices.map((c) => (
              <option key={c.id} value={c.id}>
                {c.isSaved ? '★ ' : ''}
                {c.label}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => {
            const prevA = choiceA.id;
            const prevB = choiceB.id;
            setRangeAId(prevB);
            setRangeBId(prevA);
          }}
          className="inline-flex h-[32px] shrink-0 items-center justify-center gap-1 rounded-lg border border-slate-300 bg-white px-3 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
        >
          <ArrowLeftRight className="h-3.5 w-3.5" />
          Swap
        </button>

        <div className="min-w-0 flex-1">
          <label
            htmlFor="rc-select-b"
            className="text-xs font-medium text-amber-700 dark:text-amber-400"
          >
            Range B
          </label>
          <select
            id="rc-select-b"
            value={choiceB.id}
            onChange={(e) => setRangeBId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            {choices.map((c) => (
              <option key={c.id} value={c.id}>
                {c.isSaved ? '★ ' : ''}
                {c.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Comparative Range Summary */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-slate-50/50 dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-950/50 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-3.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Byte Similarity</div>
          <div className="mt-0.5 font-mono text-lg font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {stats.similarityPct.toFixed(1)}%
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            {stats.identical}/{stats.maxLen} equal · prefix {stats.commonPrefix} B
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Mean Hamming</div>
          <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {stats.meanHamming.toFixed(2)} b/B
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            Random ≈ 4.00 b/B
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">Entropy (A / B)</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {stats.entropyA.toFixed(3)} / {stats.entropyB.toFixed(3)}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            {stats.sliceA.length} B vs {stats.sliceB.length} B
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">CRC32 (A / B)</div>
          <div className="mt-0.5 font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
            {stats.crcA} / {stats.crcB}
          </div>
          <div className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
            Adler: {stats.adlerA} / {stats.adlerB}
          </div>
        </div>
      </div>

      {/* Aligned Side-by-Side Range Hex & XOR Grid */}
      <div className="overflow-x-auto border border-slate-200 dark:border-slate-800">
        <table className="w-full min-w-[780px] border-collapse font-mono text-[11px] tabular-nums">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-left text-[10px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/70 dark:text-slate-400">
              <th className="w-16 px-3 py-2">Rel +</th>
              <th className="px-3 py-2 text-blue-700 dark:text-blue-400">
                Range A ({choiceA.fileName.slice(0, 18)}… 0x{toHex(choiceA.start, 4)})
              </th>
              <th className="px-3 py-2 text-amber-700 dark:text-amber-400">
                Range B ({choiceB.fileName.slice(0, 18)}… 0x{toHex(choiceB.start, 4)})
              </th>
              <th className="px-3 py-2">XOR (A ⊕ B)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {Array.from({ length: rowCount }).map((_, r) => {
              const rel = r * 16;
              return (
                <tr key={rel}>
                  <td className="px-3 py-1 text-slate-400">+0x{toHex(rel, 3)}</td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {Array.from({ length: 16 }).map((__, i) => {
                      const idx = rel + i;
                      const a = idx < stats.sliceA.length ? stats.sliceA[idx] : null;
                      const b = idx < stats.sliceB.length ? stats.sliceB[idx] : null;
                      const diff = a !== b;
                      return (
                        <span
                          key={i}
                          className={`inline-block w-[1.15rem] text-center ${
                            i === 8 ? 'ml-1' : ''
                          } ${
                            a === null
                              ? 'text-slate-300 dark:text-slate-700'
                              : diff
                                ? 'rounded-[2px] bg-rose-100 font-semibold text-rose-800 dark:bg-rose-900/50 dark:text-rose-200'
                                : 'text-slate-700 dark:text-slate-300'
                          }`}
                        >
                          {a === null ? '--' : toHex(a)}
                        </span>
                      );
                    })}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {Array.from({ length: 16 }).map((__, i) => {
                      const idx = rel + i;
                      const a = idx < stats.sliceA.length ? stats.sliceA[idx] : null;
                      const b = idx < stats.sliceB.length ? stats.sliceB[idx] : null;
                      const diff = a !== b;
                      return (
                        <span
                          key={i}
                          className={`inline-block w-[1.15rem] text-center ${
                            i === 8 ? 'ml-1' : ''
                          } ${
                            b === null
                              ? 'text-slate-300 dark:text-slate-700'
                              : diff
                                ? 'rounded-[2px] bg-rose-100 font-semibold text-rose-800 dark:bg-rose-900/50 dark:text-rose-200'
                                : 'text-slate-700 dark:text-slate-300'
                          }`}
                        >
                          {b === null ? '--' : toHex(b)}
                        </span>
                      );
                    })}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {Array.from({ length: 16 }).map((__, i) => {
                      const idx = rel + i;
                      const a = idx < stats.sliceA.length ? stats.sliceA[idx] : null;
                      const b = idx < stats.sliceB.length ? stats.sliceB[idx] : null;
                      const x = a !== null && b !== null ? a ^ b : null;
                      return (
                        <span
                          key={i}
                          className={`inline-block w-[1.15rem] text-center ${
                            i === 8 ? 'ml-1' : ''
                          } ${
                            x === null
                              ? 'text-slate-300 dark:text-slate-700'
                              : x === 0
                                ? 'text-slate-300 dark:text-slate-600'
                                : 'rounded-[2px] bg-amber-100 font-medium text-amber-900 dark:bg-amber-500/25 dark:text-amber-200'
                          }`}
                        >
                          {x === null ? '··' : toHex(x)}
                        </span>
                      );
                    })}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
        <span>
          {savedRanges.length === 0
            ? 'Showing built-in header/body presets. Save named byte ranges in Hex & Decoder to compare custom slices.'
            : `Showing ${Math.min(stats.maxLen, 512)} of ${stats.maxLen} bytes aligned from byte +0x000.`}
        </span>
        <div className="flex items-center gap-4">
          <button
            type="button"
            onClick={() => onOpenOffsetInHex(choiceA.fileId, choiceA.start, choiceA.end)}
            className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400"
          >
            Open A
            <ArrowRight className="h-3 w-3" />
          </button>
          <button
            type="button"
            onClick={() => onOpenOffsetInHex(choiceB.fileId, choiceB.start, choiceB.end)}
            className="inline-flex items-center gap-1 font-medium text-amber-700 hover:text-amber-800 dark:text-amber-400"
          >
            Open B
            <ArrowRight className="h-3 w-3" />
          </button>
        </div>
      </div>
    </section>
  );
}
