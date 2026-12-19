import { useMemo, useState } from 'react';
import { ArrowRight, BookmarkPlus, Info } from 'lucide-react';
import type { AnalyzedFile, AnnotationCategory, BlockStat, OffsetAnnotation } from '../types';
import { compareFilesByBlock, computeBlockStats, toHex } from '../lib/binaryAnalysis';
import { SlidingEntropyChart } from './SlidingEntropyChart';

interface HeatmapViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  compareFileId: string;
  onSelectFileId: (id: string) => void;
  onSelectCompareFileId: (id: string) => void;
  annotations: OffsetAnnotation[];
  onAddAnnotation: (entry: Omit<OffsetAnnotation, 'id' | 'createdAt'>) => void;
  onOpenOffsetInHex: (fileId: string, offset: number) => void;
}

type HeatmapMode = 'entropy' | 'diff' | 'delta';
type BlockSize = 16 | 32 | 64 | 128;

function entropyColor(entropy: number, maxEntropy: number): string {
  const ratio = maxEntropy > 0 ? Math.min(1, Math.max(0, entropy / maxEntropy)) : 0;
  if (ratio < 0.25) return 'bg-sky-200 dark:bg-sky-900/70';
  if (ratio < 0.5) return 'bg-cyan-400 dark:bg-cyan-700';
  if (ratio < 0.72) return 'bg-teal-500 dark:bg-teal-600';
  if (ratio < 0.85) return 'bg-amber-400 dark:bg-amber-500';
  if (ratio < 0.93) return 'bg-orange-500 dark:bg-orange-500';
  return 'bg-rose-600 dark:bg-rose-500';
}

function diffColor(status?: BlockStat['status']): string {
  switch (status) {
    case 'equal':
      return 'bg-blue-600 dark:bg-blue-500';
    case 'partial':
      return 'bg-amber-400 dark:bg-amber-500';
    case 'eof-a':
    case 'eof-b':
      return 'bg-slate-300 dark:bg-slate-700';
    default:
      return 'bg-rose-500/85 dark:bg-rose-600/80';
  }
}

function deltaColor(meanAbsDelta?: number): string {
  const d = meanAbsDelta ?? 0;
  if (d === 0) return 'bg-blue-600 dark:bg-blue-500';
  if (d < 40) return 'bg-cyan-400 dark:bg-cyan-600';
  if (d < 70) return 'bg-amber-300 dark:bg-amber-500/90';
  if (d < 95) return 'bg-orange-500 dark:bg-orange-500';
  return 'bg-rose-600 dark:bg-rose-500';
}

export function HeatmapView({
  files,
  selectedFileId,
  compareFileId,
  onSelectFileId,
  onSelectCompareFileId,
  annotations,
  onAddAnnotation,
  onOpenOffsetInHex,
}: HeatmapViewProps) {
  const [mode, setMode] = useState<HeatmapMode>('diff');
  const [blockSize, setBlockSize] = useState<BlockSize>(16);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const [annotLabel, setAnnotLabel] = useState('');
  const [annotCategory, setAnnotCategory] = useState<AnnotationCategory>('Header');
  const [annotNote, setAnnotNote] = useState('');

  const fileA = files.find((f) => f.id === selectedFileId) ?? files[0];
  const fileB =
    files.find((f) => f.id === compareFileId) ??
    files.find((f) => f.id !== fileA?.id) ??
    fileA;

  const maxBlockEntropy = useMemo(() => Math.log2(Math.min(256, blockSize)), [blockSize]);

  const blocks = useMemo(() => {
    if (!fileA) return [];
    const bytesB = mode === 'entropy' ? undefined : fileB?.bytes;
    return computeBlockStats(fileA.bytes, blockSize, bytesB);
  }, [fileA, fileB, blockSize, mode]);

  const commonPrefixBytes = useMemo(() => {
    if (!fileA || !fileB || fileA.id === fileB.id) return 0;
    return compareFilesByBlock(fileA.bytes, fileB.bytes).commonPrefixBytes;
  }, [fileA, fileB]);

  const handleSelectOffset = (offset: number) => {
    const idx = Math.min(Math.max(0, blocks.length - 1), Math.floor(offset / blockSize));
    setSelectedIndex(idx);
  };

  const summary = useMemo(() => {
    if (blocks.length === 0) {
      return { minEntropy: 0, maxEntropy: 0, avgEntropy: 0, equalCount: 0, partialCount: 0, diffCount: 0 };
    }
    let minE = Infinity;
    let maxE = -Infinity;
    let sumE = 0;
    let equalCount = 0;
    let partialCount = 0;
    let diffCount = 0;
    for (const b of blocks) {
      if (b.length > 0) {
        if (b.entropy < minE) minE = b.entropy;
        if (b.entropy > maxE) maxE = b.entropy;
        sumE += b.entropy;
      }
      if (b.status === 'equal') equalCount++;
      else if (b.status === 'partial') partialCount++;
      else if (b.status === 'divergent') diffCount++;
    }
    const valid = blocks.filter((b) => b.length > 0).length || 1;
    return {
      minEntropy: minE === Infinity ? 0 : minE,
      maxEntropy: maxE === -Infinity ? 0 : maxE,
      avgEntropy: sumE / valid,
      equalCount,
      partialCount,
      diffCount,
    };
  }, [blocks]);

  const safeActiveIndex = Math.min(
    hoveredIndex ?? selectedIndex,
    Math.max(0, blocks.length - 1)
  );
  const activeBlock = blocks[safeActiveIndex] ?? null;

  const annotatedOffsets = useMemo(() => {
    const set = new Set<number>();
    if (!fileA) return set;
    for (const a of annotations) {
      if (a.fileName === fileA.name) {
        set.add(Math.floor(a.offset / blockSize) * blockSize);
      }
    }
    return set;
  }, [annotations, fileA, blockSize]);

  const handleSaveAnnotation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!fileA || !activeBlock || !annotLabel.trim()) return;
    onAddAnnotation({
      fileName: fileA.name,
      offset: activeBlock.offset,
      label: annotLabel.trim(),
      category: annotCategory,
      note: annotNote.trim(),
    });
    setAnnotLabel('');
    setAnnotNote('');
  };

  if (!fileA) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Visual Binary Structure
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Entropy &amp; Diff Heatmap
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Inspect per-block Shannon entropy, identical header spans, and byte-delta magnitude
            across the file. Hover any cell to preview it, or click to inspect and bookmark it.
          </p>
        </div>

        {/* Mode toggle */}
        <div className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-slate-200/80 p-1 dark:bg-slate-800">
          {(
            [
              { id: 'diff', label: 'Block Diff' },
              { id: 'entropy', label: 'Entropy' },
              { id: 'delta', label: 'Byte Delta' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setMode(item.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                mode === item.id
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {/* Controls */}
      <div className="flex flex-col gap-4 border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <label
              htmlFor="hm-file-a"
              className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
            >
              {mode === 'entropy' ? 'Target File' : 'File A'}
            </label>
            <select
              id="hm-file-a"
              value={fileA.id}
              onChange={(e) => {
                onSelectFileId(e.target.value);
                setSelectedIndex(0);
              }}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              {files.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name} ({f.size.toLocaleString()} B)
                </option>
              ))}
            </select>
          </div>

          {mode !== 'entropy' && (
            <div className="flex items-center gap-2">
              <label
                htmlFor="hm-file-b"
                className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
              >
                File B
              </label>
              <select
                id="hm-file-b"
                value={fileB?.id ?? ''}
                onChange={(e) => {
                  onSelectCompareFileId(e.target.value);
                  setSelectedIndex(0);
                }}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {files.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name} ({f.size.toLocaleString()} B)
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
            Block size
          </span>
          <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 p-0.5 dark:bg-slate-800">
            {([16, 32, 64, 128] as const).map((sz) => (
              <button
                key={sz}
                type="button"
                onClick={() => {
                  setBlockSize(sz);
                  setSelectedIndex(0);
                }}
                className={`rounded-md px-2.5 py-1 font-mono text-xs font-medium tabular-nums transition-colors ${
                  blockSize === sz
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                {sz}B
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Summary strip */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Blocks</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {blocks.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">{blockSize} bytes each</div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {mode === 'entropy' ? 'Avg Block Entropy' : 'Equal Blocks'}
          </div>
          <div className="mt-1 font-mono text-xl font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {mode === 'entropy'
              ? `${summary.avgEntropy.toFixed(2)}`
              : `${summary.equalCount}`}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {mode === 'entropy'
              ? `max theoretical ${maxBlockEntropy.toFixed(2)} b/B`
              : `${summary.equalCount * blockSize} B identical`}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {mode === 'entropy' ? 'Min / Max Block' : 'Divergent Blocks'}
          </div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {mode === 'entropy'
              ? `${summary.minEntropy.toFixed(2)} / ${summary.maxEntropy.toFixed(2)}`
              : `${summary.diffCount}`}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {mode === 'entropy' ? 'bits/byte range' : `${summary.partialCount} partial overlap`}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Pinned Offsets</div>
          <div className="mt-1 font-mono text-xl font-semibold text-amber-700 tabular-nums dark:text-amber-400">
            {annotatedOffsets.size}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">In {fileA.name.slice(0, 18)}…</div>
        </div>
      </div>

      {/* Interactive Sliding Window Entropy Chart */}
      <SlidingEntropyChart
        fileA={fileA}
        fileB={fileB}
        commonPrefixBytes={commonPrefixBytes}
        selectedOffset={activeBlock?.offset ?? 0}
        annotations={annotations}
        onSelectOffset={handleSelectOffset}
        onOpenOffsetInHex={onOpenOffsetInHex}
      />

      {/* Main heatmap grid + right inspector */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <section className="border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {mode === 'entropy'
                ? 'Per-Block Shannon Entropy Map'
                : mode === 'diff'
                  ? 'Block Match & Divergence Map'
                  : 'Mean Byte-Delta Magnitude Map'}
            </h2>
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
              {mode === 'diff' ? (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-blue-600 dark:bg-blue-500" />
                    Equal
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-amber-400 dark:bg-amber-500" />
                    Partial
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-rose-500/85 dark:bg-rose-600/80" />
                    Divergent
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-slate-300 dark:bg-slate-700" />
                    EOF overhang
                  </span>
                </>
              ) : (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-sky-200 dark:bg-sky-900/70" />
                    Low
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-teal-500 dark:bg-teal-600" />
                    Mid
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-amber-400 dark:bg-amber-500" />
                    High
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-xs bg-rose-600 dark:bg-rose-500" />
                    Max / Ciphertext
                  </span>
                </>
              )}
            </div>
          </div>

          <div
            className="grid gap-1"
            style={{
              gridTemplateColumns: 'repeat(auto-fill, minmax(18px, 1fr))',
            }}
            onMouseLeave={() => setHoveredIndex(null)}
          >
            {blocks.map((block) => {
              const color =
                mode === 'entropy'
                  ? entropyColor(block.entropy, maxBlockEntropy)
                  : mode === 'diff'
                    ? diffColor(block.status)
                    : deltaColor(block.meanAbsDelta);
              const isSelected = block.index === selectedIndex;
              const hasPin = annotatedOffsets.has(block.offset);

              return (
                <button
                  key={block.offset}
                  type="button"
                  onMouseEnter={() => setHoveredIndex(block.index)}
                  onClick={() => setSelectedIndex(block.index)}
                  title={`0x${toHex(block.offset, 4)} · H=${block.entropy.toFixed(2)} b/B${
                    block.status ? ` · ${block.status}` : ''
                  }`}
                  className={`relative h-[18px] w-full rounded-[2px] transition-transform duration-100 hover:scale-110 focus:outline-none ${color} ${
                    isSelected
                      ? 'ring-2 ring-slate-900 ring-offset-1 dark:ring-white dark:ring-offset-slate-900'
                      : ''
                  }`}
                  aria-label={`Block at offset 0x${toHex(block.offset, 4)}`}
                >
                  {hasPin && (
                    <span className="absolute right-0.5 top-0.5 h-1.5 w-1.5 rounded-full bg-white ring-1 ring-slate-900" />
                  )}
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex items-start gap-2 border-t border-slate-100 pt-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              {fileA.id !== fileB.id && commonPrefixBytes > 0 ? (
                <>
                  In Diff mode, solid blue leading blocks mark the shared {commonPrefixBytes}-byte
                  prefix (<span className="font-mono">0x0000–0x{toHex(commonPrefixBytes - 1, 4)}</span>).
                  White dots indicate offsets with saved annotations.
                </>
              ) : (
                <>
                  Select any two files as File A and File B to compare blocks side by side. White
                  dots indicate offsets with saved annotations.
                </>
              )}
            </span>
          </div>
        </section>

        {/* Active block inspector + annotation form */}
        <aside className="flex flex-col justify-between border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          {activeBlock ? (
            <div className="space-y-5">
              <div>
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Selected Block #{activeBlock.index}
                </div>
                <div className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                  0x{toHex(activeBlock.offset, 4)}–0x
                  {toHex(activeBlock.offset + Math.max(0, activeBlock.length - 1), 4)}
                </div>
                <dl className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                  <div className="flex justify-between py-2">
                    <dt className="text-slate-500 dark:text-slate-400">Block entropy</dt>
                    <dd className="font-mono font-medium text-slate-900 tabular-nums dark:text-slate-100">
                      {activeBlock.entropy.toFixed(4)} / {maxBlockEntropy.toFixed(2)}
                    </dd>
                  </div>
                  <div className="flex justify-between py-2">
                    <dt className="text-slate-500 dark:text-slate-400">Unique bytes</dt>
                    <dd className="font-mono text-slate-800 tabular-nums dark:text-slate-200">
                      {activeBlock.uniqueBytes} / {activeBlock.length}
                    </dd>
                  </div>
                  <div className="flex justify-between py-2">
                    <dt className="text-slate-500 dark:text-slate-400">Printable ASCII</dt>
                    <dd className="font-mono text-slate-800 tabular-nums dark:text-slate-200">
                      {(activeBlock.asciiRatio * 100).toFixed(1)}%
                    </dd>
                  </div>
                  <div className="flex justify-between py-2">
                    <dt className="text-slate-500 dark:text-slate-400">Null bytes (0x00)</dt>
                    <dd className="font-mono text-slate-800 tabular-nums dark:text-slate-200">
                      {(activeBlock.zeroRatio * 100).toFixed(1)}%
                    </dd>
                  </div>
                  {activeBlock.status && (
                    <div className="flex justify-between py-2">
                      <dt className="text-slate-500 dark:text-slate-400">Diff status</dt>
                      <dd
                        className={`font-medium capitalize ${
                          activeBlock.status === 'equal'
                            ? 'text-blue-700 dark:text-blue-400'
                            : activeBlock.status === 'partial'
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-rose-700 dark:text-rose-400'
                        }`}
                      >
                        {activeBlock.status}
                        {activeBlock.sameBytes !== undefined
                          ? ` (${activeBlock.sameBytes} B same)`
                          : ''}
                      </dd>
                    </div>
                  )}
                  {activeBlock.meanAbsDelta !== undefined && mode !== 'entropy' && (
                    <div className="flex justify-between py-2">
                      <dt className="text-slate-500 dark:text-slate-400">Mean |Δ byte|</dt>
                      <dd className="font-mono text-slate-800 tabular-nums dark:text-slate-200">
                        {activeBlock.meanAbsDelta.toFixed(1)}
                      </dd>
                    </div>
                  )}
                </dl>

                <div className="mt-3">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    Hex Preview
                  </div>
                  <pre className="mt-1 overflow-x-auto border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
                    {activeBlock.hexPreview || '— EOF —'}
                  </pre>
                </div>

                <button
                  type="button"
                  onClick={() => onOpenOffsetInHex(fileA.id, activeBlock.offset)}
                  className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
                >
                  Open Offset in Hex Inspector
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>

              <form
                onSubmit={handleSaveAnnotation}
                className="space-y-2.5 border-t border-slate-200 pt-4 dark:border-slate-800"
              >
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Annotate 0x{toHex(activeBlock.offset, 4)}
                </div>
                <input
                  type="text"
                  value={annotLabel}
                  onChange={(e) => setAnnotLabel(e.target.value)}
                  placeholder="Label (e.g. Shared AES Header)"
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
                />
                <div className="flex gap-2">
                  <select
                    value={annotCategory}
                    onChange={(e) => setAnnotCategory(e.target.value as AnnotationCategory)}
                    className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  >
                    <option value="Header">Header</option>
                    <option value="Key Material">Key Material</option>
                    <option value="Payload">Payload</option>
                    <option value="Anomaly">Anomaly</option>
                    <option value="Note">Note</option>
                  </select>
                  <button
                    type="submit"
                    disabled={!annotLabel.trim()}
                    className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
                  >
                    <BookmarkPlus className="h-3.5 w-3.5" />
                    Save Pin
                  </button>
                </div>
                <textarea
                  rows={2}
                  value={annotNote}
                  onChange={(e) => setAnnotNote(e.target.value)}
                  placeholder="Optional forensic notes…"
                  className="w-full resize-none rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
                />
              </form>
            </div>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
