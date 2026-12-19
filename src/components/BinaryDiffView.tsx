import { useMemo, useState } from 'react';
import type { AnalyzedFile } from '../types';
import { compareFilesByBlock, toHex } from '../lib/binaryAnalysis';

interface BinaryDiffViewProps {
  files: AnalyzedFile[];
}

export function BinaryDiffView({ files }: BinaryDiffViewProps) {
  const otdFiles = files.filter((f) => f.name.toLowerCase().endsWith('.otd'));
  const defaultA = otdFiles[0]?.id ?? files[0]?.id ?? '';
  const defaultB = otdFiles[1]?.id ?? files[1]?.id ?? defaultA;

  const [fileAId, setFileAId] = useState(defaultA);
  const [fileBId, setFileBId] = useState(defaultB);
  const [filter, setFilter] = useState<'all' | 'matching' | 'divergent'>('all');
  const [maxBlocksShown, setMaxBlocksShown] = useState(32);

  const fileA = files.find((f) => f.id === fileAId) ?? files[0];
  const fileB = files.find((f) => f.id === fileBId) ?? files[1] ?? fileA;

  const diff = useMemo(() => {
    if (!fileA || !fileB) return null;
    return compareFilesByBlock(fileA.bytes, fileB.bytes);
  }, [fileA, fileB]);

  const blocks = useMemo(() => {
    if (!fileA || !fileB || !diff) return [];
    const list: {
      index: number;
      offset: number;
      hexA: string;
      hexB: string;
      equal: boolean;
    }[] = [];

    for (let i = 0; i < diff.maxBlocks16; i++) {
      const offset = i * 16;
      const sliceA = fileA.bytes.subarray(offset, Math.min(offset + 16, fileA.bytes.length));
      const sliceB = fileB.bytes.subarray(offset, Math.min(offset + 16, fileB.bytes.length));
      const equal = diff.matchingOffsets.has(offset);

      if (filter === 'matching' && !equal) continue;
      if (filter === 'divergent' && equal) continue;

      list.push({
        index: i,
        offset,
        hexA: sliceA.length
          ? Array.from(sliceA)
              .map((b) => toHex(b))
              .join(' ')
          : '— EOF —',
        hexB: sliceB.length
          ? Array.from(sliceB)
              .map((b) => toHex(b))
              .join(' ')
          : '— EOF —',
        equal,
      });
    }
    return list;
  }, [fileA, fileB, diff, filter]);

  // Bucketed byte distribution chart (16 buckets of 16 byte values each: 0x00-0x0F ... 0xF0-0xFF)
  const histogramBuckets = useMemo(() => {
    if (!fileA || !fileB) return [];
    const buckets: { label: string; pctA: number; pctB: number }[] = [];
    for (let b = 0; b < 16; b++) {
      let sumA = 0;
      let sumB = 0;
      for (let v = b * 16; v < (b + 1) * 16; v++) {
        sumA += fileA.byteHistogram[v] ?? 0;
        sumB += fileB.byteHistogram[v] ?? 0;
      }
      buckets.push({
        label: `${toHex(b * 16)}–${toHex(b * 16 + 15)}`,
        pctA: fileA.size ? (sumA / fileA.size) * 100 : 0,
        pctB: fileB.size ? (sumB / fileB.size) * 100 : 0,
      });
    }
    return buckets;
  }, [fileA, fileB]);

  if (!fileA || !fileB || !diff) return null;

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium text-slate-500">16-Byte Block Analysis</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900">
          Binary Block Diff
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-slate-600">
          Compare two files block-by-block (16 bytes per block, matching AES/Rijndael block size)
          and inspect byte-value uniformity across the full payload.
        </p>
      </div>

      {/* File pickers */}
      <div className="grid grid-cols-1 gap-4 border border-slate-200 bg-white p-4 md:grid-cols-2">
        <div>
          <label htmlFor="diff-file-a" className="text-xs font-medium text-slate-500">
            File A
          </label>
          <select
            id="diff-file-a"
            value={fileA.id}
            onChange={(e) => setFileAId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="diff-file-b" className="text-xs font-medium text-slate-500">
            File B
          </label>
          <select
            id="diff-file-b"
            value={fileB.id}
            onChange={(e) => setFileBId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Diff summary metrics */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-slate-500">Common Prefix</div>
          <div className="mt-1 font-mono text-xl font-semibold text-blue-700 tabular-nums">
            {diff.commonPrefixBytes} B
          </div>
          <div className="text-xs text-slate-500">
            {diff.commonPrefixBlocks16} full 16-byte blocks
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">Matching Blocks</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums">
            {diff.totalIdenticalBlocks16} / {diff.maxBlocks16}
          </div>
          <div className="text-xs text-slate-500">At identical offsets</div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">Byte Similarity</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums">
            {diff.byteSimilarityPercent.toFixed(2)}%
          </div>
          <div className="text-xs text-slate-500">
            {diff.identicalByteCount.toLocaleString()} identical bytes
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">Size Delta</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums">
            {Math.abs(fileA.size - fileB.size).toLocaleString()} B
          </div>
          <div className="text-xs text-slate-500">
            {Math.abs(fileA.blockCount16 - fileB.blockCount16)} blocks difference
          </div>
        </div>
      </div>

      {/* Byte frequency histogram */}
      <section className="border border-slate-200 bg-white p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Byte-Value Distribution (16 Hex Ranges)
            </h2>
            <p className="text-xs text-slate-500">
              Uniform encrypted data hovers near the dashed 6.25% line per bucket.
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs text-slate-600">
            <span>Blue: File A ({fileA.entropy.toFixed(2)} b/B)</span>
            <span>Slate: File B ({fileB.entropy.toFixed(2)} b/B)</span>
          </div>
        </div>

        <div className="relative mt-5 h-44">
          {/* 6.25% uniform baseline */}
          <div
            className="pointer-events-none absolute inset-x-0 border-t border-dashed border-slate-300"
            style={{ bottom: `${(6.25 / 12) * 100}%` }}
          >
            <span className="absolute -top-4 right-0 font-mono text-[10px] text-slate-400">
              Uniform 6.25%
            </span>
          </div>
          <div className="grid h-full grid-cols-16 items-end gap-1.5 pb-6">
            {histogramBuckets.map((b) => (
              <div key={b.label} className="flex h-full flex-col items-center justify-end gap-1">
                <div className="flex h-full w-full items-end justify-center gap-0.5">
                  <div
                    className="w-1/2 bg-blue-600/85 transition-transform"
                    style={{ height: `${Math.min(100, (b.pctA / 12) * 100)}%` }}
                    title={`File A (${b.label}): ${b.pctA.toFixed(2)}%`}
                  />
                  <div
                    className="w-1/2 bg-slate-400 transition-transform"
                    style={{ height: `${Math.min(100, (b.pctB / 12) * 100)}%` }}
                    title={`File B (${b.label}): ${b.pctB.toFixed(2)}%`}
                  />
                </div>
                <span className="font-mono text-[9px] text-slate-400">
                  {b.label.slice(0, 2)}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Block diff table */}
      <section className="border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3">
          <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 p-1">
            {(['all', 'matching', 'divergent'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`rounded-md px-3 py-1 text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                  filter === tab
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            Showing {Math.min(maxBlocksShown, blocks.length)} of {blocks.length} blocks
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] border-collapse font-mono text-xs tabular-nums">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500">
                <th className="w-20 px-4 py-2">Offset</th>
                <th className="w-20 px-3 py-2">Match</th>
                <th className="px-3 py-2">File A</th>
                <th className="px-3 py-2">File B</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {blocks.slice(0, maxBlocksShown).map((row) => (
                <tr key={row.offset} className={row.equal ? 'bg-blue-50/40' : 'hover:bg-slate-50'}>
                  <td className="px-4 py-1.5 text-slate-500">0x{toHex(row.offset, 4)}</td>
                  <td className={`px-3 py-1.5 font-sans text-xs font-medium ${row.equal ? 'text-blue-700' : 'text-amber-700'}`}>
                    {row.equal ? 'Equal' : 'Diff'}
                  </td>
                  <td className="px-3 py-1.5 text-slate-800 whitespace-nowrap">{row.hexA}</td>
                  <td className="px-3 py-1.5 text-slate-600 whitespace-nowrap">{row.hexB}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {blocks.length > maxBlocksShown && (
          <div className="border-t border-slate-200 px-5 py-3 text-center">
            <button
              type="button"
              onClick={() => setMaxBlocksShown((n) => n + 64)}
              className="text-xs font-medium text-blue-700 transition-colors hover:text-blue-800"
            >
              Show 64 more blocks ({blocks.length - maxBlocksShown} remaining)
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
