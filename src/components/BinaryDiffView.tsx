import { useMemo, useRef, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  ArrowLeftRight,
  ArrowRight,
  Download,
} from 'lucide-react';
import type { AnalyzedFile, SavedRangeBookmark } from '../types';
import { compareFilesByBlock, downloadTextFile, toHex } from '../lib/binaryAnalysis';
import { computePairDeepStats } from '../lib/diffStats';
import { RangeComparePanel } from './RangeComparePanel';

interface BinaryDiffViewProps {
  files: AnalyzedFile[];
  fileAId: string;
  fileBId: string;
  savedRanges?: SavedRangeBookmark[];
  onSelectFileAId: (id: string) => void;
  onSelectFileBId: (id: string) => void;
  onSwapPair: () => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
}

type DiffViewMode = 'hex' | 'blocks' | 'ranges';

const BYTES_PER_ROW = 16;
const ROWS_PER_PAGE = 32;

interface DiffRun {
  start: number;
  end: number;
}

function parseHexOrDecOffset(raw: string, maxLen: number): number | null {
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned) return null;
  const parsed = cleaned.startsWith('0x') ? parseInt(cleaned, 16) : parseInt(cleaned, 10);
  if (Number.isNaN(parsed) || parsed < 0 || parsed >= maxLen) return null;
  return parsed;
}

export function BinaryDiffView({
  files,
  fileAId,
  fileBId,
  savedRanges = [],
  onSelectFileAId,
  onSelectFileBId,
  onSwapPair,
  onOpenOffsetInHex,
}: BinaryDiffViewProps) {
  const [viewMode, setViewMode] = useState<DiffViewMode>('hex');
  const [showXorPane, setShowXorPane] = useState(true);
  const [page, setPage] = useState(0);
  const [selectedOffset, setSelectedOffset] = useState(0);
  const [jumpInput, setJumpInput] = useState('');
  const [filter, setFilter] = useState<'all' | 'matching' | 'divergent'>('all');
  const [maxBlocksShown, setMaxBlocksShown] = useState(32);

  // Synchronized scroll refs across the dual/triple hex panes
  const paneARef = useRef<HTMLDivElement | null>(null);
  const paneBRef = useRef<HTMLDivElement | null>(null);
  const paneXorRef = useRef<HTMLDivElement | null>(null);
  const syncingRef = useRef(false);

  const fileA = files.find((f) => f.id === fileAId) ?? files[0];
  const fileB =
    files.find((f) => f.id === fileBId) ?? files.find((f) => f.id !== fileA?.id) ?? fileA;

  const diff = useMemo(() => {
    if (!fileA || !fileB) return null;
    return compareFilesByBlock(fileA.bytes, fileB.bytes);
  }, [fileA, fileB]);

  const maxLen = Math.max(fileA?.size ?? 0, fileB?.size ?? 0);
  const totalRows = Math.max(1, Math.ceil(maxLen / BYTES_PER_ROW));
  const totalPages = Math.max(1, Math.ceil(totalRows / ROWS_PER_PAGE));
  const safePage = Math.min(page, totalPages - 1);
  const safeOffset = Math.min(Math.max(0, selectedOffset), Math.max(0, maxLen - 1));

  // Contiguous differing byte runs so Prev/Next Diff jumps between real diff regions
  const diffRuns = useMemo<DiffRun[]>(() => {
    if (!fileA || !fileB) return [];
    const a = fileA.bytes;
    const b = fileB.bytes;
    const runs: DiffRun[] = [];
    let inRun = false;
    let start = 0;

    for (let i = 0; i < maxLen; i++) {
      const differs = i >= a.length || i >= b.length || a[i] !== b[i];
      if (differs && !inRun) {
        inRun = true;
        start = i;
      } else if (!differs && inRun) {
        runs.push({ start, end: i - 1 });
        inRun = false;
        if (runs.length >= 2000) break;
      }
    }
    if (inRun) {
      runs.push({ start, end: maxLen - 1 });
    }
    return runs;
  }, [fileA, fileB, maxLen]);

  const activeRunIndex = useMemo(() => {
    if (diffRuns.length === 0) return -1;
    const inside = diffRuns.findIndex((r) => safeOffset >= r.start && safeOffset <= r.end);
    if (inside !== -1) return inside;
    return diffRuns.findIndex((r) => r.start > safeOffset);
  }, [diffRuns, safeOffset]);

  const jumpToOffset = (offset: number) => {
    if (maxLen === 0) return;
    const clamped = Math.max(0, Math.min(maxLen - 1, offset));
    setSelectedOffset(clamped);
    setPage(Math.floor(Math.floor(clamped / BYTES_PER_ROW) / ROWS_PER_PAGE));
  };

  const handleJumpNextDiff = () => {
    if (diffRuns.length === 0) return;
    const next = diffRuns.find((r) => r.start > safeOffset) ?? diffRuns[0];
    jumpToOffset(next.start);
  };

  const handleJumpPrevDiff = () => {
    if (diffRuns.length === 0) return;
    let prev: DiffRun | undefined;
    for (let i = diffRuns.length - 1; i >= 0; i--) {
      if (diffRuns[i].start < safeOffset) {
        prev = diffRuns[i];
        break;
      }
    }
    jumpToOffset((prev ?? diffRuns[diffRuns.length - 1]).start);
  };

  const handleJumpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseHexOrDecOffset(jumpInput, maxLen);
    if (parsed !== null) jumpToOffset(parsed);
  };

  const handleSyncedScroll = (source: 'a' | 'b' | 'xor') => {
    if (syncingRef.current) return;
    const srcEl =
      source === 'a' ? paneARef.current : source === 'b' ? paneBRef.current : paneXorRef.current;
    if (!srcEl) return;

    syncingRef.current = true;
    const { scrollTop, scrollLeft } = srcEl;
    const targets = [paneARef.current, paneBRef.current, paneXorRef.current];
    for (const el of targets) {
      if (el && el !== srcEl) {
        el.scrollTop = scrollTop;
        el.scrollLeft = scrollLeft;
      }
    }
    window.requestAnimationFrame(() => {
      syncingRef.current = false;
    });
  };

  const hexRows = useMemo(() => {
    if (!fileA || !fileB) return [];
    const startRow = safePage * ROWS_PER_PAGE;
    const endRow = Math.min(totalRows, startRow + ROWS_PER_PAGE);
    const rows: { offset: number; diffCount: number }[] = [];
    for (let r = startRow; r < endRow; r++) {
      const offset = r * BYTES_PER_ROW;
      let diffCount = 0;
      for (let i = 0; i < BYTES_PER_ROW; i++) {
        const abs = offset + i;
        if (abs >= maxLen) break;
        const aMissing = abs >= fileA.bytes.length;
        const bMissing = abs >= fileB.bytes.length;
        if (aMissing || bMissing || fileA.bytes[abs] !== fileB.bytes[abs]) diffCount++;
      }
      rows.push({ offset, diffCount });
    }
    return rows;
  }, [fileA, fileB, safePage, totalRows, maxLen]);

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

  const deepStats = useMemo(() => {
    if (!fileA || !fileB) return null;
    return computePairDeepStats(fileA, fileB);
  }, [fileA, fileB]);

  const handleExportDiffJson = () => {
    if (!fileA || !fileB || !diff) return;
    const payload = {
      fileA: { name: fileA.name, size: fileA.size, crc32: fileA.crc32Hex, entropy: fileA.entropy },
      fileB: { name: fileB.name, size: fileB.size, crc32: fileB.crc32Hex, entropy: fileB.entropy },
      commonPrefixBytes: diff.commonPrefixBytes,
      totalIdenticalBlocks16: diff.totalIdenticalBlocks16,
      maxBlocks16: diff.maxBlocks16,
      byteSimilarityPercent: Number(diff.byteSimilarityPercent.toFixed(4)),
      diffRegionCount: diffRuns.length,
      diffRegions: diffRuns.slice(0, 200).map((r) => ({
        startHex: `0x${toHex(r.start, 4)}`,
        endHex: `0x${toHex(r.end, 4)}`,
        lengthBytes: r.end - r.start + 1,
      })),
    };
    downloadTextFile(
      'octoparse-binary-diff-summary.json',
      JSON.stringify(payload, null, 2),
      'application/json'
    );
  };

  if (!fileA || !fileB || !diff) return null;

  const byteA = safeOffset < fileA.bytes.length ? fileA.bytes[safeOffset] : null;
  const byteB = safeOffset < fileB.bytes.length ? fileB.bytes[safeOffset] : null;
  const xorVal = byteA !== null && byteB !== null ? byteA ^ byteB : null;
  const deltaAbs = byteA !== null && byteB !== null ? Math.abs(byteA - byteB) : null;
  const pageStart = safePage * ROWS_PER_PAGE * BYTES_PER_ROW;
  const pageEnd = Math.min(maxLen - 1, (safePage + 1) * ROWS_PER_PAGE * BYTES_PER_ROW - 1);
  const currentRun = activeRunIndex >= 0 ? diffRuns[activeRunIndex] : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Synchronized Dual-File Comparison
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Binary &amp; Hex Diff
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Compare any two files byte-by-byte with synchronized scrolling, live{' '}
            <span className="font-mono">A ⊕ B</span> XOR delta view, and instant jumps between
            differing regions.
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <div className="inline-flex rounded-lg bg-slate-200/80 p-1 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setViewMode('hex')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                viewMode === 'hex'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              Synced Hex Diff
            </button>
            <button
              type="button"
              onClick={() => setViewMode('blocks')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                viewMode === 'blocks'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              16B Block Table
            </button>
            <button
              type="button"
              onClick={() => setViewMode('ranges')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                viewMode === 'ranges'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              Range Compare
            </button>
          </div>
          <button
            type="button"
            onClick={handleExportDiffJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Export Diff
          </button>
        </div>
      </div>

      {/* File pickers */}
      <div className="flex flex-col gap-3 border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 md:flex-row md:items-end">
        <div className="flex-1">
          <label
            htmlFor="diff-file-a"
            className="text-xs font-medium text-slate-500 dark:text-slate-400"
          >
            File A
          </label>
          <select
            id="diff-file-a"
            value={fileA.id}
            onChange={(e) => {
              onSelectFileAId(e.target.value);
              setPage(0);
              setSelectedOffset(0);
            }}
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          onClick={onSwapPair}
          className="inline-flex h-[34px] shrink-0 items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          title="Swap File A and File B"
        >
          <ArrowLeftRight className="h-3.5 w-3.5" />
          Swap
        </button>
        <div className="flex-1">
          <label
            htmlFor="diff-file-b"
            className="text-xs font-medium text-slate-500 dark:text-slate-400"
          >
            File B
          </label>
          <select
            id="diff-file-b"
            value={fileB.id}
            onChange={(e) => {
              onSelectFileBId(e.target.value);
              setPage(0);
              setSelectedOffset(0);
            }}
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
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
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Common Prefix</div>
          <div className="mt-1 font-mono text-xl font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {diff.commonPrefixBytes} B
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {diff.commonPrefixBlocks16} full 16-byte blocks
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Diff Regions</div>
          <div className="mt-1 font-mono text-xl font-semibold text-rose-700 tabular-nums dark:text-rose-400">
            {diffRuns.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Contiguous mismatch spans
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Byte Similarity</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {diff.byteSimilarityPercent.toFixed(2)}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {diff.identicalByteCount.toLocaleString()} identical bytes
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Size Delta</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {Math.abs(fileA.size - fileB.size).toLocaleString()} B
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {Math.abs(fileA.blockCount16 - fileB.blockCount16)} blocks difference
          </div>
        </div>
      </div>

      {viewMode === 'ranges' ? (
        <RangeComparePanel
          files={files}
          savedRanges={savedRanges}
          defaultFileAId={fileA.id}
          defaultFileBId={fileB.id}
          onOpenOffsetInHex={onOpenOffsetInHex}
        />
      ) : viewMode === 'hex' ? (
        <section className="space-y-3">
          {/* Synchronized Hex Diff toolbar */}
          <div className="flex flex-col gap-3 border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-slate-900 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={diffRuns.length === 0}
                onClick={handleJumpPrevDiff}
                className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Prev Diff
              </button>
              <button
                type="button"
                disabled={diffRuns.length === 0}
                onClick={handleJumpNextDiff}
                className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                Next Diff
                <ChevronRight className="h-3.5 w-3.5" />
              </button>

              <form onSubmit={handleJumpSubmit} className="ml-1 flex items-center gap-1.5">
                <input
                  type="text"
                  value={jumpInput}
                  onChange={(e) => setJumpInput(e.target.value)}
                  placeholder="0x00C0"
                  className="w-24 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  Go
                </button>
              </form>

              <label className="ml-2 inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={showXorPane}
                  onChange={(e) => setShowXorPane(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 accent-blue-700"
                />
                Show XOR (A ⊕ B)
              </label>
            </div>

            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-mono tabular-nums">
                0x{toHex(pageStart, 4)}–0x{toHex(Math.max(0, pageEnd), 4)}
              </span>
              <button
                type="button"
                disabled={safePage === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded border border-slate-300 p-1 text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                aria-label="Previous page"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </button>
              <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
                {safePage + 1}/{totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages - 1}
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                className="rounded border border-slate-300 p-1 text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                aria-label="Next page"
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Synchronized Multi-Pane Hex Diff Grid */}
          <div
            className={`grid grid-cols-1 gap-2.5 ${
              showXorPane ? 'xl:grid-cols-3' : 'lg:grid-cols-2'
            }`}
          >
            {/* Pane A */}
            <div className="overflow-hidden border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-950/70">
                <span className="truncate font-mono font-semibold text-blue-700 dark:text-blue-400">
                  A: {fileA.name}
                </span>
                <span className="shrink-0 font-mono text-[10px] text-slate-500">
                  {fileA.size.toLocaleString()} B
                </span>
              </div>
              <div
                ref={paneARef}
                onScroll={() => handleSyncedScroll('a')}
                className="max-h-[460px] overflow-auto font-mono text-[10.5px] leading-tight tabular-nums"
              >
                <div className="min-w-[320px]">
                  {hexRows.map(({ offset }) => {
                    const inPrefix = fileA.id !== fileB.id && offset < diff.commonPrefixBytes;
                    return (
                      <div
                        key={offset}
                        className={`flex items-center gap-1.5 border-b border-slate-100 px-2 py-1 dark:border-slate-800/70 ${
                          inPrefix ? 'bg-blue-50/45 dark:bg-blue-950/25' : ''
                        }`}
                      >
                        <span className="w-8 shrink-0 text-[10px] text-slate-400 dark:text-slate-500">
                          {toHex(offset, 4)}
                        </span>
                        <div className="flex items-center gap-px">
                          {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
                            const abs = offset + i;
                            if (abs >= maxLen) {
                              return (
                                <span
                                  key={i}
                                  className={`inline-block w-[1.02rem] text-center ${i === 8 ? 'ml-1' : ''}`}
                                />
                              );
                            }
                            const valA = abs < fileA.bytes.length ? fileA.bytes[abs] : null;
                            const valB = abs < fileB.bytes.length ? fileB.bytes[abs] : null;
                            const differs = valA !== valB;
                            const isSelected = abs === safeOffset;
                            return (
                              <span
                                key={i}
                                onClick={() => setSelectedOffset(abs)}
                                className={`inline-block w-[1.02rem] cursor-pointer rounded-[2px] text-center ${
                                  i === 8 ? 'ml-1' : ''
                                } ${
                                  isSelected
                                    ? 'bg-amber-400 font-bold text-slate-950 ring-1 ring-slate-900 dark:ring-white'
                                    : differs
                                      ? valA === null
                                        ? 'bg-slate-200 text-slate-400 dark:bg-slate-800 dark:text-slate-600'
                                        : 'bg-rose-100 font-semibold text-rose-800 dark:bg-rose-900/50 dark:text-rose-200'
                                      : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                                }`}
                              >
                                {valA === null ? '--' : toHex(valA)}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Pane B */}
            <div className="overflow-hidden border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-950/70">
                <span className="truncate font-mono font-semibold text-amber-700 dark:text-amber-400">
                  B: {fileB.name}
                </span>
                <span className="shrink-0 font-mono text-[10px] text-slate-500">
                  {fileB.size.toLocaleString()} B
                </span>
              </div>
              <div
                ref={paneBRef}
                onScroll={() => handleSyncedScroll('b')}
                className="max-h-[460px] overflow-auto font-mono text-[10.5px] leading-tight tabular-nums"
              >
                <div className="min-w-[320px]">
                  {hexRows.map(({ offset }) => {
                    const inPrefix = fileA.id !== fileB.id && offset < diff.commonPrefixBytes;
                    return (
                      <div
                        key={offset}
                        className={`flex items-center gap-1.5 border-b border-slate-100 px-2 py-1 dark:border-slate-800/70 ${
                          inPrefix ? 'bg-blue-50/45 dark:bg-blue-950/25' : ''
                        }`}
                      >
                        <span className="w-8 shrink-0 text-[10px] text-slate-400 dark:text-slate-500">
                          {toHex(offset, 4)}
                        </span>
                        <div className="flex items-center gap-px">
                          {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
                            const abs = offset + i;
                            if (abs >= maxLen) {
                              return (
                                <span
                                  key={i}
                                  className={`inline-block w-[1.02rem] text-center ${i === 8 ? 'ml-1' : ''}`}
                                />
                              );
                            }
                            const valA = abs < fileA.bytes.length ? fileA.bytes[abs] : null;
                            const valB = abs < fileB.bytes.length ? fileB.bytes[abs] : null;
                            const differs = valA !== valB;
                            const isSelected = abs === safeOffset;
                            return (
                              <span
                                key={i}
                                onClick={() => setSelectedOffset(abs)}
                                className={`inline-block w-[1.02rem] cursor-pointer rounded-[2px] text-center ${
                                  i === 8 ? 'ml-1' : ''
                                } ${
                                  isSelected
                                    ? 'bg-amber-400 font-bold text-slate-950 ring-1 ring-slate-900 dark:ring-white'
                                    : differs
                                      ? valB === null
                                        ? 'bg-slate-200 text-slate-400 dark:bg-slate-800 dark:text-slate-600'
                                        : 'bg-rose-100 font-semibold text-rose-800 dark:bg-rose-900/50 dark:text-rose-200'
                                      : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                                }`}
                              >
                                {valB === null ? '--' : toHex(valB)}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Optional XOR Delta Pane */}
            {showXorPane && (
              <div className="overflow-hidden border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
                <div className="flex items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-950/70">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    XOR Delta (A ⊕ B)
                  </span>
                  <span className="text-[10px] text-slate-500">00 = match</span>
                </div>
                <div
                  ref={paneXorRef}
                  onScroll={() => handleSyncedScroll('xor')}
                  className="max-h-[460px] overflow-auto font-mono text-[10.5px] leading-tight tabular-nums"
                >
                  <div className="min-w-[320px]">
                    {hexRows.map(({ offset }) => {
                      const inPrefix = fileA.id !== fileB.id && offset < diff.commonPrefixBytes;
                      return (
                        <div
                          key={offset}
                          className={`flex items-center gap-1.5 border-b border-slate-100 px-2 py-1 dark:border-slate-800/70 ${
                            inPrefix ? 'bg-blue-50/45 dark:bg-blue-950/25' : ''
                          }`}
                        >
                          <span className="w-8 shrink-0 text-[10px] text-slate-400 dark:text-slate-500">
                            {toHex(offset, 4)}
                          </span>
                          <div className="flex items-center gap-px">
                            {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
                              const abs = offset + i;
                              if (abs >= maxLen) {
                                return (
                                  <span
                                    key={i}
                                    className={`inline-block w-[1.02rem] text-center ${i === 8 ? 'ml-1' : ''}`}
                                  />
                                );
                              }
                              const valA = abs < fileA.bytes.length ? fileA.bytes[abs] : null;
                              const valB = abs < fileB.bytes.length ? fileB.bytes[abs] : null;
                              const x = valA !== null && valB !== null ? valA ^ valB : null;
                              const isSelected = abs === safeOffset;
                              return (
                                <span
                                  key={i}
                                  onClick={() => setSelectedOffset(abs)}
                                  className={`inline-block w-[1.02rem] cursor-pointer rounded-[2px] text-center ${
                                    i === 8 ? 'ml-1' : ''
                                  } ${
                                    isSelected
                                      ? 'bg-amber-400 font-bold text-slate-950 ring-1 ring-slate-900 dark:ring-white'
                                      : x === null
                                        ? 'bg-slate-200 text-slate-500 dark:bg-slate-800 dark:text-slate-500'
                                        : x === 0
                                          ? 'text-slate-300 dark:text-slate-600'
                                          : 'bg-amber-100 font-medium text-amber-900 dark:bg-amber-500/25 dark:text-amber-200'
                                  }`}
                                >
                                  {x === null ? '··' : toHex(x)}
                                </span>
                              );
                            })}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Live selected byte delta inspector strip */}
          <div className="flex flex-wrap items-center justify-between gap-4 border border-slate-200 bg-white px-4 py-3 text-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center gap-4 font-mono tabular-nums">
              <span>
                <span className="font-sans text-slate-500 dark:text-slate-400">Offset: </span>
                <strong className="text-slate-900 dark:text-slate-100">
                  0x{toHex(safeOffset, 4)}
                </strong>{' '}
                <span className="text-slate-400">({safeOffset})</span>
              </span>
              <span>
                <span className="font-sans text-slate-500 dark:text-slate-400">A: </span>
                <span className="text-blue-700 dark:text-blue-400">
                  {byteA !== null ? `0x${toHex(byteA)}` : 'EOF'}
                </span>
              </span>
              <span>
                <span className="font-sans text-slate-500 dark:text-slate-400">B: </span>
                <span className="text-amber-700 dark:text-amber-400">
                  {byteB !== null ? `0x${toHex(byteB)}` : 'EOF'}
                </span>
              </span>
              <span>
                <span className="font-sans text-slate-500 dark:text-slate-400">A ⊕ B: </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {xorVal !== null ? `0x${toHex(xorVal)}` : '—'}
                </span>
              </span>
              {deltaAbs !== null && (
                <span>
                  <span className="font-sans text-slate-500 dark:text-slate-400">|Δ|: </span>
                  <span className="text-slate-800 dark:text-slate-200">{deltaAbs}</span>
                </span>
              )}
              {currentRun && safeOffset >= currentRun.start && safeOffset <= currentRun.end && (
                <span className="text-rose-700 dark:text-rose-400">
                  Diff span: 0x{toHex(currentRun.start, 4)}–0x{toHex(currentRun.end, 4)} (
                  {currentRun.end - currentRun.start + 1} B)
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={() =>
                onOpenOffsetInHex(
                  fileA.id,
                  safeOffset,
                  currentRun && safeOffset >= currentRun.start && safeOffset <= currentRun.end
                    ? currentRun.end
                    : undefined
                )
              }
              className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
            >
              Open in Hex Inspector
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </section>
      ) : (
        /* Classic 16-Byte Block Diff Table */
        <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-800">
              {(['all', 'matching', 'divergent'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`rounded-md px-3 py-1 text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                    filter === tab
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
            <span className="font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
              Showing {Math.min(maxBlocksShown, blocks.length)} of {blocks.length} blocks
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] border-collapse font-mono text-xs tabular-nums">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <th className="w-20 px-4 py-2">Offset</th>
                  <th className="w-20 px-3 py-2">Match</th>
                  <th className="px-3 py-2">File A</th>
                  <th className="px-3 py-2">File B</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {blocks.slice(0, maxBlocksShown).map((row) => (
                  <tr
                    key={row.offset}
                    className={
                      row.equal
                        ? 'bg-blue-50/40 dark:bg-blue-950/30'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                    }
                  >
                    <td className="px-4 py-1.5">
                      <button
                        type="button"
                        onClick={() => onOpenOffsetInHex(fileA.id, row.offset)}
                        className="text-blue-700 hover:underline dark:text-blue-400"
                        title={`Open 0x${toHex(row.offset, 4)} in Hex Inspector`}
                      >
                        0x{toHex(row.offset, 4)}
                      </button>
                    </td>
                    <td
                      className={`px-3 py-1.5 font-sans text-xs font-medium ${
                        row.equal
                          ? 'text-blue-700 dark:text-blue-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {row.equal ? 'Equal' : 'Diff'}
                    </td>
                    <td className="px-3 py-1.5 text-slate-800 whitespace-nowrap dark:text-slate-200">
                      {row.hexA}
                    </td>
                    <td className="px-3 py-1.5 text-slate-600 whitespace-nowrap dark:text-slate-400">
                      {row.hexB}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {blocks.length > maxBlocksShown && (
            <div className="border-t border-slate-200 px-5 py-3 text-center dark:border-slate-800">
              <button
                type="button"
                onClick={() => setMaxBlocksShown((n) => n + 64)}
                className="text-xs font-medium text-blue-700 transition-colors hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
              >
                Show 64 more blocks ({blocks.length - maxBlocksShown} remaining)
              </button>
            </div>
          )}
        </section>
      )}

      {/* Byte frequency histogram */}
      <section className="border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Byte-Value Distribution (16 Hex Ranges)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Uniform encrypted data hovers near the dashed 6.25% reference line per bucket.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-blue-600 dark:bg-blue-500" />
              File A ({fileA.entropy.toFixed(2)} b/B)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-slate-400 dark:bg-slate-600" />
              File B ({fileB.entropy.toFixed(2)} b/B)
            </span>
            <span className="font-mono text-[11px] text-slate-400">Dashed: 6.25% uniform</span>
          </div>
        </div>

        <div className="relative mt-5 h-44">
          <div
            className="pointer-events-none absolute inset-x-0 border-t border-dashed border-slate-300 dark:border-slate-700"
            style={{ bottom: `${(6.25 / 12) * 100}%` }}
          />
          <div className="grid h-full grid-cols-16 items-end gap-1.5 pb-6">
            {histogramBuckets.map((b) => (
              <div key={b.label} className="flex h-full flex-col items-center justify-end gap-1">
                <div className="flex h-full w-full items-end justify-center gap-0.5">
                  <div
                    className="w-1/2 bg-blue-600/85 dark:bg-blue-500"
                    style={{ height: `${Math.min(100, (b.pctA / 12) * 100)}%` }}
                    title={`File A (${b.label}): ${b.pctA.toFixed(2)}%`}
                  />
                  <div
                    className="w-1/2 bg-slate-400 dark:bg-slate-600"
                    style={{ height: `${Math.min(100, (b.pctB / 12) * 100)}%` }}
                    title={`File B (${b.label}): ${b.pctB.toFixed(2)}%`}
                  />
                </div>
                <span className="font-mono text-[9px] text-slate-400">{b.label.slice(0, 2)}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Deep Statistical File A vs File B Comparison */}
      {deepStats && (
        <section className="space-y-5 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Deep Statistical Comparison (File A vs File B)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Compare correlation, bit density, mod-16 lane entropy, and positional Hamming
                distance across the overlapping{' '}
                <span className="font-mono tabular-nums">
                  {deepStats.overlapBytes.toLocaleString()} B
                </span>
                .
              </p>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
              <span className="whitespace-nowrap rounded border border-slate-200 bg-slate-50 px-2 py-1 text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                Pearson r: <strong>{deepStats.pearsonCorrelation.toFixed(4)}</strong>
              </span>
              <span className="whitespace-nowrap rounded border border-slate-200 bg-slate-50 px-2 py-1 text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                XOR H: <strong>{deepStats.xorEntropy.toFixed(3)} b/B</strong>
              </span>
              <span className="whitespace-nowrap rounded border border-slate-200 bg-slate-50 px-2 py-1 text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                Hamming: <strong>{deepStats.meanHammingBits.toFixed(2)} b/B</strong>
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Mod-16 Lane Entropy Chart */}
            <div className="border border-slate-200 bg-slate-50/40 p-4 dark:border-slate-800 dark:bg-slate-950/40">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-200">
                  Per-Position Entropy (offset mod 16)
                </span>
                <span className="font-mono text-[10px] text-slate-400">Dashed: 7.50 b/B</span>
              </div>
              <div className="mt-3">
                <div className="relative h-28">
                  <div
                    className="pointer-events-none absolute inset-x-0 z-10 border-t border-dashed border-rose-400/80 dark:border-rose-500/70"
                    style={{ bottom: `${(7.5 / 8) * 100}%` }}
                  />
                  <div className="grid h-full grid-cols-16 items-end gap-1">
                    {deepStats.profileA.mod16Entropy.map((hA, lane) => {
                      const hB = deepStats.profileB.mod16Entropy[lane] ?? 0;
                      return (
                        <div
                          key={lane}
                          className="flex h-full w-full items-end justify-center gap-px"
                        >
                          <div
                            className="w-1/2 rounded-t-[1px] bg-blue-600/85 dark:bg-blue-500"
                            style={{ height: `${Math.max(2, (hA / 8) * 100)}%` }}
                            title={`Lane +0x${toHex(lane, 1)} — File A: ${hA.toFixed(3)} b/B`}
                          />
                          <div
                            className="w-1/2 rounded-t-[1px] bg-slate-400 dark:bg-slate-600"
                            style={{ height: `${Math.max(2, (hB / 8) * 100)}%` }}
                            title={`Lane +0x${toHex(lane, 1)} — File B: ${hB.toFixed(3)} b/B`}
                          />
                        </div>
                      );
                    })}
                  </div>
                </div>
                <div className="mt-1 grid grid-cols-16 gap-1 text-center font-mono text-[9px] text-slate-400">
                  {deepStats.profileA.mod16Entropy.map((_, lane) => (
                    <span key={lane}>{toHex(lane, 1)}</span>
                  ))}
                </div>
              </div>
            </div>

            {/* Positional Hamming Distance Profile */}
            <div className="border border-slate-200 bg-slate-50/40 p-4 dark:border-slate-800 dark:bg-slate-950/40">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-200">
                  Positional Hamming Delta (click to jump)
                </span>
                <span className="font-mono text-[10px] text-slate-400">Dashed: 4.0 b/B random</span>
              </div>
              <div className="mt-3">
                <div className="relative h-28">
                  <div
                    className="pointer-events-none absolute inset-x-0 z-10 border-t border-dashed border-amber-500/80 dark:border-amber-400/70"
                    style={{ bottom: `${(4 / 8) * 100}%` }}
                  />
                  <div className="flex h-full items-end gap-[2px]">
                    {deepStats.deltaBins.map((bin) => {
                      const pctH = Math.max(2, (bin.meanHammingBits / 8) * 100);
                      const isIdentical = bin.diffPct === 0;
                      return (
                        <button
                          key={bin.start}
                          type="button"
                          onClick={() => {
                            setViewMode('hex');
                            jumpToOffset(bin.start);
                          }}
                          className={`flex h-full flex-1 flex-col justify-end rounded-t-[1px] transition-opacity hover:opacity-100 ${
                            isIdentical ? 'bg-blue-500/20' : 'opacity-90'
                          }`}
                          title={`0x${toHex(bin.start, 4)}–0x${toHex(bin.end, 4)} · Hamming ${bin.meanHammingBits.toFixed(2)} b/B · ${bin.diffPct.toFixed(0)}% differ`}
                        >
                          <span
                            className={`block w-full rounded-t-[1px] ${
                              isIdentical
                                ? 'bg-blue-500/70'
                                : bin.meanHammingBits >= 4.5
                                  ? 'bg-rose-500/80 dark:bg-rose-400/80'
                                  : 'bg-amber-500/85 dark:bg-amber-400/85'
                            }`}
                            style={{ height: `${pctH}%` }}
                          />
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="mt-1 flex justify-between font-mono text-[9px] text-slate-400">
                  <span>0x0000</span>
                  <span>0x{toHex(Math.floor(maxLen / 2), 4)}</span>
                  <span>0x{toHex(Math.max(0, maxLen - 1), 4)}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Comparative Stats Table + Top Byte Divergences */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <div className="overflow-x-auto lg:col-span-2">
              <table className="w-full min-w-[440px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                    <th className="px-3 py-2">Metric</th>
                    <th className="px-3 py-2 text-right text-blue-700 dark:text-blue-400">
                      File A
                    </th>
                    <th className="px-3 py-2 text-right">File B</th>
                    <th className="px-3 py-2 text-right">Delta (A − B)</th>
                    <th className="px-3 py-2 text-right">Random Ref</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums dark:divide-slate-800/80">
                  {[
                    {
                      label: 'Shannon Entropy',
                      a: deepStats.profileA.entropy,
                      b: deepStats.profileB.entropy,
                      fmt: (v: number) => `${v.toFixed(4)}`,
                      ref: '~7.96–8.00',
                    },
                    {
                      label: 'Chi-Square (df=255)',
                      a: deepStats.profileA.chiSquare,
                      b: deepStats.profileB.chiSquare,
                      fmt: (v: number) => `${v.toFixed(1)}`,
                      ref: '~255.0',
                    },
                    {
                      label: 'Index of Coincidence',
                      a: deepStats.profileA.ioc,
                      b: deepStats.profileB.ioc,
                      fmt: (v: number) => `${v.toFixed(5)}`,
                      ref: '0.00391',
                    },
                    {
                      label: 'Serial Correlation',
                      a: deepStats.profileA.serialCorrelation,
                      b: deepStats.profileB.serialCorrelation,
                      fmt: (v: number) => `${v.toFixed(4)}`,
                      ref: '≈ 0.0000',
                    },
                    {
                      label: 'Mean Byte Value',
                      a: deepStats.profileA.meanByte,
                      b: deepStats.profileB.meanByte,
                      fmt: (v: number) => `${v.toFixed(2)}`,
                      ref: '127.50',
                    },
                    {
                      label: 'Bit Density (1s)',
                      a: deepStats.profileA.hammingWeightPct,
                      b: deepStats.profileB.hammingWeightPct,
                      fmt: (v: number) => `${v.toFixed(2)}%`,
                      ref: '50.00%',
                    },
                    {
                      label: 'Mod-16 H Variance',
                      a: deepStats.profileA.mod16Variance,
                      b: deepStats.profileB.mod16Variance,
                      fmt: (v: number) => `${v.toFixed(4)}`,
                      ref: '< 0.05',
                    },
                  ].map((row) => {
                    const delta = row.a - row.b;
                    return (
                      <tr key={row.label} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="px-3 py-1.5 font-sans text-slate-700 dark:text-slate-300">
                          {row.label}
                        </td>
                        <td className="px-3 py-1.5 text-right text-slate-900 dark:text-slate-100">
                          {row.fmt(row.a)}
                        </td>
                        <td className="px-3 py-1.5 text-right text-slate-700 dark:text-slate-300">
                          {row.fmt(row.b)}
                        </td>
                        <td className="px-3 py-1.5 text-right text-slate-500 dark:text-slate-400">
                          {delta >= 0 ? '+' : ''}
                          {row.fmt(delta)}
                        </td>
                        <td className="px-3 py-1.5 text-right text-slate-400">{row.ref}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="border border-slate-200 bg-slate-50/50 p-3.5 dark:border-slate-800 dark:bg-slate-950/40">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Top Byte Frequency Divergences
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                Largest |A − B| frequency gaps across 0x00–0xFF.
              </p>
              <div className="mt-3 space-y-1.5 font-mono text-[11px] tabular-nums">
                {deepStats.topDivergentBytes.map((d) => (
                  <div
                    key={d.byteVal}
                    className="flex items-center justify-between gap-2 border-b border-slate-200/70 pb-1 last:border-b-0 dark:border-slate-800"
                  >
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      0x{toHex(d.byteVal)}
                    </span>
                    <span className="text-slate-500 dark:text-slate-400">
                      {d.pctA.toFixed(2)}% vs {d.pctB.toFixed(2)}%
                    </span>
                    <span className="font-semibold text-blue-700 dark:text-blue-400">
                      Δ {d.deltaPct.toFixed(2)}%
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
