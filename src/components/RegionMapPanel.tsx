import { useMemo, useState } from 'react';
import { Download, Layers } from 'lucide-react';
import type { AnalyzedFile } from '../types';
import { downloadTextFile, formatBytes, toHex } from '../lib/binaryAnalysis';
import { REGION_META, segmentBinaryRegions } from '../lib/regionMap';

interface RegionMapPanelProps {
  files: AnalyzedFile[];
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
}

const WINDOW_OPTIONS = [32, 64, 128, 256] as const;

export function RegionMapPanel({ files, onOpenOffsetInHex }: RegionMapPanelProps) {
  const defaultFileId =
    files.find((f) => f.name.toLowerCase().endsWith('.otd'))?.id ?? files[0]?.id ?? '';
  const [selectedFileId, setSelectedFileId] = useState(defaultFileId);
  const [windowSize, setWindowSize] = useState<(typeof WINDOW_OPTIONS)[number]>(64);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];

  const triage = useMemo(() => {
    if (!activeFile) return null;
    return segmentBinaryRegions(activeFile.bytes, windowSize);
  }, [activeFile, windowSize]);

  if (!activeFile || !triage) return null;

  const activeShares = triage.shares.filter((s) => s.bytes > 0);
  const hoveredRegion = hoveredIdx !== null ? triage.regions[hoveredIdx] ?? null : null;

  const exportRegionJson = () => {
    const payload = {
      file: activeFile.name,
      totalBytes: triage.totalBytes,
      windowSizeBytes: triage.windowSize,
      dominantKind: triage.dominantKind,
      highEntropyPercent: Number(triage.highEntropyPercent.toFixed(2)),
      transitionCount: triage.transitionCount,
      verdict: triage.verdict,
      regions: triage.regions.map((r) => ({
        index: r.index,
        kind: r.kind,
        label: r.label,
        startOffsetHex: `0x${toHex(r.startOffset, 4)}`,
        endOffsetHex: `0x${toHex(r.endOffset, 4)}`,
        lengthBytes: r.length,
        percent: Number(r.percent.toFixed(2)),
        entropyBitsPerByte: Number(r.entropy.toFixed(4)),
        asciiPercent: Number((r.asciiRatio * 100).toFixed(1)),
        nullPercent: Number((r.zeroRatio * 100).toFixed(1)),
        uniqueBytes: r.uniqueBytes,
      })),
    };
    downloadTextFile(
      `${activeFile.name}.regions.json`,
      JSON.stringify(payload, null, 2),
      'application/json'
    );
  };

  return (
    <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-blue-700 dark:text-blue-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Auto-Segmented Binary Region Map
          </h2>
          <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
            {triage.regions.length} regions · {triage.transitionCount} transitions
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <select
            aria-label="Select file for region map"
            value={activeFile.id}
            onChange={(e) => {
              setSelectedFileId(e.target.value);
              setHoveredIdx(null);
            }}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>

          <div
            className="inline-flex rounded-md bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800"
            role="group"
            aria-label="Segmentation window size"
          >
            {WINDOW_OPTIONS.map((w) => (
              <button
                key={w}
                type="button"
                onClick={() => setWindowSize(w)}
                className={`rounded px-2 py-0.5 font-mono transition-colors ${
                  windowSize === w
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                {w}B
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={exportRegionJson}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3 w-3" />
            JSON
          </button>
        </div>
      </div>

      <div className="space-y-4 p-5">
        {/* Proportional interactive bar */}
        <div className="space-y-2">
          <div className="flex h-7 w-full overflow-hidden rounded border border-slate-200 bg-slate-100 dark:border-slate-700 dark:bg-slate-950">
            {triage.regions.map((r) => {
              const meta = REGION_META[r.kind];
              const isHovered = hoveredIdx === r.index;
              return (
                <button
                  key={r.index}
                  type="button"
                  onMouseEnter={() => setHoveredIdx(r.index)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  onClick={() => onOpenOffsetInHex(activeFile.id, r.startOffset, r.endOffset)}
                  style={{ width: `${Math.max(r.percent, 0.35)}%` }}
                  title={`${meta.label}: 0x${toHex(r.startOffset, 4)}–0x${toHex(
                    r.endOffset,
                    4
                  )} (${r.length} B, H=${r.entropy.toFixed(2)})`}
                  className={`h-full transition-opacity ${meta.barClass} ${
                    hoveredIdx !== null && !isHovered ? 'opacity-45' : 'opacity-100'
                  } border-r border-white/40 last:border-r-0 dark:border-slate-950/50`}
                />
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              {activeShares.map((s) => (
                <span
                  key={s.kind}
                  className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300"
                >
                  <span
                    className={`inline-block h-2 w-2 rounded-xs ${REGION_META[s.kind].swatchClass}`}
                  />
                  <span>{s.label}</span>
                  <span className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {s.percent.toFixed(1)}%
                  </span>
                </span>
              ))}
            </div>
            <span className="font-mono text-[10.5px] text-slate-500 tabular-nums dark:text-slate-400">
              {hoveredRegion
                ? `0x${toHex(hoveredRegion.startOffset, 4)}–0x${toHex(
                    hoveredRegion.endOffset,
                    4
                  )} · ${hoveredRegion.length} B · H=${hoveredRegion.entropy.toFixed(2)}`
                : `0x0000–0x${toHex(Math.max(0, triage.totalBytes - 1), 4)} · click segment to inspect`}
            </span>
          </div>
        </div>

        {/* Triage verdict callout */}
        <div className="rounded-md border border-slate-200 bg-slate-50/80 px-4 py-2.5 text-xs leading-5 dark:border-slate-800 dark:bg-slate-950/60">
          <div className="font-medium text-slate-900 dark:text-slate-100">{triage.verdict}</div>
          <div className="mt-0.5 text-slate-600 dark:text-slate-400">{triage.nextStep}</div>
        </div>

        {/* Compact region breakdown table */}
        <div className="max-h-56 overflow-auto border border-slate-200 dark:border-slate-800">
          <table className="w-full min-w-[680px] border-collapse text-left font-mono text-[11px] tabular-nums">
            <thead className="sticky top-0 bg-slate-50 dark:bg-slate-950">
              <tr className="border-b border-slate-200 font-sans text-[10.5px] font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="w-10 px-3 py-2">#</th>
                <th className="px-3 py-2">Region Class</th>
                <th className="px-3 py-2">Offset Range</th>
                <th className="px-3 py-2 text-right">Size</th>
                <th className="px-3 py-2 text-right">Share</th>
                <th className="px-3 py-2 text-right">Entropy</th>
                <th className="px-3 py-2 text-right">ASCII</th>
                <th className="px-3 py-2 text-right">Null</th>
                <th className="px-3 py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {triage.regions.map((r) => {
                const meta = REGION_META[r.kind];
                return (
                  <tr
                    key={r.index}
                    onMouseEnter={() => setHoveredIdx(r.index)}
                    onMouseLeave={() => setHoveredIdx(null)}
                    className={`transition-colors ${
                      hoveredIdx === r.index
                        ? 'bg-slate-50 dark:bg-slate-800/60'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="px-3 py-1.5 text-slate-400">{r.index + 1}</td>
                    <td className="px-3 py-1.5 font-sans">
                      <span className="inline-flex items-center gap-1.5 text-slate-800 dark:text-slate-200">
                        <span className={`inline-block h-2 w-2 rounded-xs ${meta.swatchClass}`} />
                        {meta.label}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-blue-700 whitespace-nowrap dark:text-blue-400">
                      0x{toHex(r.startOffset, 4)}–0x{toHex(r.endOffset, 4)}
                    </td>
                    <td className="px-3 py-1.5 text-right text-slate-700 whitespace-nowrap dark:text-slate-300">
                      {formatBytes(r.length)}
                    </td>
                    <td className="px-3 py-1.5 text-right text-slate-600 dark:text-slate-400">
                      {r.percent.toFixed(1)}%
                    </td>
                    <td className="px-3 py-1.5 text-right text-slate-800 dark:text-slate-200">
                      {r.entropy.toFixed(3)}
                    </td>
                    <td className="px-3 py-1.5 text-right text-slate-600 dark:text-slate-400">
                      {(r.asciiRatio * 100).toFixed(0)}%
                    </td>
                    <td className="px-3 py-1.5 text-right text-slate-600 dark:text-slate-400">
                      {(r.zeroRatio * 100).toFixed(0)}%
                    </td>
                    <td className="px-3 py-1.5 text-right font-sans">
                      <button
                        type="button"
                        onClick={() => onOpenOffsetInHex(activeFile.id, r.startOffset, r.endOffset)}
                        className="font-medium text-blue-700 hover:underline dark:text-blue-400"
                      >
                        Hex
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
