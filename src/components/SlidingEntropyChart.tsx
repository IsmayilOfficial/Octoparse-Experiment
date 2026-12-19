import { useMemo, useRef, useState } from 'react';
import { Download, ArrowRight } from 'lucide-react';
import type { AnalyzedFile, OffsetAnnotation } from '../types';
import {
  classifyEntropy,
  computeSlidingWindowEntropy,
  detectEntropyRegions,
  downloadTextFile,
  toHex,
} from '../lib/binaryAnalysis';

interface SlidingEntropyChartProps {
  fileA: AnalyzedFile;
  fileB?: AnalyzedFile | null;
  commonPrefixBytes?: number;
  selectedOffset: number;
  annotations: OffsetAnnotation[];
  onSelectOffset: (offset: number) => void;
  onOpenOffsetInHex: (fileId: string, offset: number) => void;
}

const CHART_W = 860;
const CHART_H = 220;
const PAD_L = 42;
const PAD_R = 16;
const PAD_T = 16;
const PAD_B = 28;
const PLOT_W = CHART_W - PAD_L - PAD_R;
const PLOT_H = CHART_H - PAD_T - PAD_B;

const WINDOW_SIZES = [64, 128, 256, 512] as const;
const STEP_SIZES = [16, 32, 64] as const;

export function SlidingEntropyChart({
  fileA,
  fileB,
  commonPrefixBytes = 0,
  selectedOffset,
  annotations,
  onSelectOffset,
  onOpenOffsetInHex,
}: SlidingEntropyChartProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [windowSize, setWindowSize] = useState<number>(256);
  const [stepSize, setStepSize] = useState<number>(16);
  const [showOverlay, setShowOverlay] = useState<boolean>(true);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const hasOverlay = Boolean(fileB && fileB.id !== fileA.id);

  const pointsA = useMemo(
    () => computeSlidingWindowEntropy(fileA.bytes, windowSize, stepSize),
    [fileA.bytes, windowSize, stepSize]
  );

  const pointsB = useMemo(() => {
    if (!hasOverlay || !showOverlay || !fileB) return [];
    return computeSlidingWindowEntropy(fileB.bytes, windowSize, stepSize);
  }, [hasOverlay, showOverlay, fileB, windowSize, stepSize]);

  const regions = useMemo(
    () => detectEntropyRegions(pointsA, windowSize, fileA.size),
    [pointsA, windowSize, fileA.size]
  );

  const maxOffset = useMemo(() => {
    const endA = pointsA.length ? pointsA[pointsA.length - 1].offset : Math.max(1, fileA.size);
    const endB = pointsB.length ? pointsB[pointsB.length - 1].offset : 0;
    return Math.max(1, endA, endB);
  }, [pointsA, pointsB, fileA.size]);

  const xOf = (offset: number) => PAD_L + (Math.min(offset, maxOffset) / maxOffset) * PLOT_W;
  const yOf = (entropy: number) => PAD_T + PLOT_H - (Math.min(8, Math.max(0, entropy)) / 8) * PLOT_H;

  const pathA = useMemo(() => {
    if (pointsA.length === 0) return '';
    return pointsA
      .map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(p.offset).toFixed(1)},${yOf(p.entropy).toFixed(1)}`)
      .join(' ');
  }, [pointsA, maxOffset]);

  const areaA = useMemo(() => {
    if (pointsA.length === 0) return '';
    const first = pointsA[0];
    const last = pointsA[pointsA.length - 1];
    return `${pathA} L${xOf(last.offset).toFixed(1)},${(PAD_T + PLOT_H).toFixed(1)} L${xOf(first.offset).toFixed(1)},${(PAD_T + PLOT_H).toFixed(1)} Z`;
  }, [pathA, pointsA, maxOffset]);

  const pathB = useMemo(() => {
    if (pointsB.length === 0) return '';
    return pointsB
      .map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(p.offset).toFixed(1)},${yOf(p.entropy).toFixed(1)}`)
      .join(' ');
  }, [pointsB, maxOffset]);

  const pinOffsets = useMemo(
    () => annotations.filter((a) => a.fileName === fileA.name).map((a) => a.offset),
    [annotations, fileA.name]
  );

  // Pick nearest point in pointsA from SVG pointer coordinates
  const findNearestIndex = (clientX: number): number | null => {
    if (!svgRef.current || pointsA.length === 0) return null;
    const rect = svgRef.current.getBoundingClientRect();
    const relX = ((clientX - rect.left) / rect.width) * CHART_W;
    const ratio = Math.max(0, Math.min(1, (relX - PAD_L) / PLOT_W));
    const targetOffset = ratio * maxOffset;
    let best = 0;
    let bestDist = Infinity;
    for (let i = 0; i < pointsA.length; i++) {
      const d = Math.abs(pointsA[i].offset - targetOffset);
      if (d < bestDist) {
        bestDist = d;
        best = i;
      }
    }
    return best;
  };

  const activeIdx = useMemo(() => {
    if (hoverIdx !== null) return Math.min(hoverIdx, Math.max(0, pointsA.length - 1));
    if (pointsA.length === 0) return null;
    let best = 0;
    let bestDist = Infinity;
    for (let i = 0; i < pointsA.length; i++) {
      const d = Math.abs(pointsA[i].offset - selectedOffset);
      if (d < bestDist) {
        bestDist = d;
        best = i;
      }
    }
    return best;
  }, [hoverIdx, pointsA, selectedOffset]);

  const activePoint = activeIdx !== null ? pointsA[activeIdx] : null;
  const activePointB = useMemo(() => {
    if (!activePoint || pointsB.length === 0) return null;
    let best = pointsB[0];
    let bestDist = Infinity;
    for (const p of pointsB) {
      const d = Math.abs(p.offset - activePoint.offset);
      if (d < bestDist) {
        bestDist = d;
        best = p;
      }
    }
    return best;
  }, [activePoint, pointsB]);

  const activeClass = activePoint ? classifyEntropy(activePoint.entropy) : null;

  const exportCsv = () => {
    const header = hasOverlay
      ? 'offset_hex,offset_dec,entropy_a,entropy_b,classification'
      : 'offset_hex,offset_dec,entropy_a,classification';
    const lines = pointsA.map((p) => {
      const cls = classifyEntropy(p.entropy);
      if (hasOverlay) {
        const matchB = pointsB.find((pb) => pb.offset === p.offset);
        return `0x${toHex(p.offset, 4)},${p.offset},${p.entropy.toFixed(5)},${matchB ? matchB.entropy.toFixed(5) : ''},${cls}`;
      }
      return `0x${toHex(p.offset, 4)},${p.offset},${p.entropy.toFixed(5)},${cls}`;
    });
    downloadTextFile(
      `${fileA.name}.sliding-entropy-w${windowSize}.csv`,
      [header, ...lines].join('\n'),
      'text/csv;charset=utf-8'
    );
  };

  // X-axis ticks (5 evenly spaced offset labels)
  const xTicks = useMemo(() => {
    const ticks: number[] = [];
    const count = 4;
    for (let i = 0; i <= count; i++) {
      ticks.push(Math.round((maxOffset * i) / count));
    }
    return ticks;
  }, [maxOffset]);

  const classificationStyle = (cls: string) => {
    if (cls === 'Encrypted / Random') {
      return 'text-rose-700 dark:text-rose-400';
    }
    if (cls === 'Compressed Stream') {
      return 'text-amber-700 dark:text-amber-400';
    }
    if (cls === 'Structured / Text') {
      return 'text-teal-700 dark:text-teal-400';
    }
    return 'text-sky-700 dark:text-sky-400';
  };

  return (
    <section className="border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
      {/* Header & Controls */}
      <div className="flex flex-col gap-3 pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Sliding Window Entropy Chart
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Bands above <span className="font-mono">7.5 b/B</span> indicate encrypted/random
            ciphertext; <span className="font-mono">6.0–7.5 b/B</span> suggests compressed streams.
            Click any point to sync the block inspector.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Window
            </span>
            <div className="inline-flex rounded-md bg-slate-100 p-0.5 dark:bg-slate-800">
              {WINDOW_SIZES.map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => setWindowSize(w)}
                  className={`rounded px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums transition-colors ${
                    windowSize === w
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {w}B
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Step
            </span>
            <div className="inline-flex rounded-md bg-slate-100 p-0.5 dark:bg-slate-800">
              {STEP_SIZES.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setStepSize(s)}
                  className={`rounded px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums transition-colors ${
                    stepSize === s
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {s}B
                </button>
              ))}
            </div>
          </div>

          {hasOverlay && (
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] font-medium text-slate-600 dark:text-slate-300 whitespace-nowrap">
              <input
                type="checkbox"
                checked={showOverlay}
                onChange={(e) => setShowOverlay(e.target.checked)}
                className="accent-blue-700"
              />
              Overlay File B
            </label>
          )}

          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <Download className="h-3 w-3" />
            CSV
          </button>
        </div>
      </div>

      {/* Live readout bar */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border border-slate-200 bg-slate-50/70 px-3.5 py-2 text-xs dark:border-slate-800 dark:bg-slate-950/60">
        {activePoint ? (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="font-mono font-semibold text-slate-900 tabular-nums dark:text-slate-100">
              0x{toHex(activePoint.offset, 4)}–0x
              {toHex(Math.min(fileA.size - 1, activePoint.offset + windowSize - 1), 4)}
            </span>
            <span className="font-mono text-blue-700 tabular-nums dark:text-blue-400">
              File A: {activePoint.entropy.toFixed(4)} b/B
            </span>
            {activePointB && showOverlay && hasOverlay && (
              <span className="font-mono text-slate-600 tabular-nums dark:text-slate-300">
                File B: {activePointB.entropy.toFixed(4)} b/B
              </span>
            )}
            {activeClass && (
              <span className={`font-medium ${classificationStyle(activeClass)}`}>
                {activeClass}
              </span>
            )}
          </div>
        ) : (
          <span className="text-slate-500 dark:text-slate-400">
            Hover the chart to inspect entropy at any offset.
          </span>
        )}
        {activePoint && (
          <button
            type="button"
            onClick={() => onOpenOffsetInHex(fileA.id, activePoint.offset)}
            className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap dark:text-blue-400 dark:hover:text-blue-300"
          >
            Jump to Hex
            <ArrowRight className="h-3 w-3" />
          </button>
        )}
      </div>

      {/* SVG Plot */}
      <div className="w-full overflow-x-auto">
        <svg
          ref={svgRef}
          viewBox={`0 0 ${CHART_W} ${CHART_H}`}
          className="h-56 w-full min-w-[560px] cursor-crosshair select-none"
          role="img"
          aria-label={`Sliding window entropy chart for ${fileA.name}`}
          onMouseMove={(e) => {
            const idx = findNearestIndex(e.clientX);
            if (idx !== null) setHoverIdx(idx);
          }}
          onMouseLeave={() => setHoverIdx(null)}
          onClick={(e) => {
            const idx = findNearestIndex(e.clientX);
            if (idx !== null && pointsA[idx]) {
              onSelectOffset(pointsA[idx].offset);
            }
          }}
          onDoubleClick={(e) => {
            const idx = findNearestIndex(e.clientX);
            if (idx !== null && pointsA[idx]) {
              onOpenOffsetInHex(fileA.id, pointsA[idx].offset);
            }
          }}
        >
          <defs>
            <linearGradient id="entropyAreaGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#1d4ed8" stopOpacity="0.22" />
              <stop offset="100%" stopColor="#1d4ed8" stopOpacity="0.02" />
            </linearGradient>
          </defs>

          {/* Classification background bands */}
          <rect
            x={PAD_L}
            y={yOf(8)}
            width={PLOT_W}
            height={yOf(7.5) - yOf(8)}
            className="fill-rose-500/8 dark:fill-rose-500/12"
          />
          <rect
            x={PAD_L}
            y={yOf(7.5)}
            width={PLOT_W}
            height={yOf(6.0) - yOf(7.5)}
            className="fill-amber-500/7 dark:fill-amber-500/10"
          />

          {/* Shared prefix shading (e.g. 192B Octoparse header) */}
          {commonPrefixBytes > 0 && (
            <rect
              x={PAD_L}
              y={PAD_T}
              width={Math.max(4, xOf(commonPrefixBytes) - PAD_L)}
              height={PLOT_H}
              className="fill-blue-500/10 dark:fill-blue-400/15"
            />
          )}

          {/* Horizontal Y grid lines & labels */}
          {[0, 2, 4, 6, 7.5, 8].map((val) => {
            const y = yOf(val);
            const isThreshold = val === 6 || val === 7.5;
            return (
              <g key={val}>
                <line
                  x1={PAD_L}
                  y1={y}
                  x2={PAD_L + PLOT_W}
                  y2={y}
                  className={
                    isThreshold
                      ? val === 7.5
                        ? 'stroke-rose-400/70 dark:stroke-rose-500/60'
                        : 'stroke-amber-400/70 dark:stroke-amber-500/60'
                      : 'stroke-slate-200 dark:stroke-slate-800'
                  }
                  strokeDasharray={isThreshold ? '4 3' : undefined}
                  strokeWidth={1}
                />
                <text
                  x={PAD_L - 6}
                  y={y + 3}
                  textAnchor="end"
                  className="fill-slate-400 font-mono text-[10px]"
                >
                  {val === 7.5 ? '7.5' : val}
                </text>
              </g>
            );
          })}

          {/* Threshold inline tags */}
          <text
            x={PAD_L + PLOT_W - 4}
            y={yOf(7.5) - 3}
            textAnchor="end"
            className="fill-rose-600/80 font-mono text-[9px] dark:fill-rose-400/80"
          >
            Crypto threshold (7.5)
          </text>
          <text
            x={PAD_L + PLOT_W - 4}
            y={yOf(6.0) - 3}
            textAnchor="end"
            className="fill-amber-700/80 font-mono text-[9px] dark:fill-amber-400/80"
          >
            Compressed stream (6.0)
          </text>

          {/* Saved annotation vertical markers */}
          {pinOffsets.map((off, i) => (
            <line
              key={`${off}-${i}`}
              x1={xOf(off)}
              y1={PAD_T}
              x2={xOf(off)}
              y2={PAD_T + PLOT_H}
              className="stroke-amber-500/60"
              strokeWidth={1}
              strokeDasharray="2 2"
            />
          ))}

          {/* Area + Curve A */}
          {areaA && <path d={areaA} fill="url(#entropyAreaGrad)" />}
          {pathB && (
            <path
              d={pathB}
              fill="none"
              className="stroke-slate-400 dark:stroke-slate-500"
              strokeWidth={1.35}
              strokeDasharray="4 2.5"
            />
          )}
          {pathA && (
            <path
              d={pathA}
              fill="none"
              className="stroke-blue-700 dark:stroke-blue-400"
              strokeWidth={1.75}
              strokeLinejoin="round"
            />
          )}

          {/* Active cursor & point */}
          {activePoint && (
            <g>
              <line
                x1={xOf(activePoint.offset)}
                y1={PAD_T}
                x2={xOf(activePoint.offset)}
                y2={PAD_T + PLOT_H}
                className="stroke-slate-700/60 dark:stroke-slate-300/60"
                strokeWidth={1}
              />
              <circle
                cx={xOf(activePoint.offset)}
                cy={yOf(activePoint.entropy)}
                r={4}
                className="fill-blue-700 stroke-white dark:fill-blue-400 dark:stroke-slate-900"
                strokeWidth={1.5}
              />
              {activePointB && showOverlay && hasOverlay && (
                <circle
                  cx={xOf(activePointB.offset)}
                  cy={yOf(activePointB.entropy)}
                  r={3.5}
                  className="fill-slate-500 stroke-white dark:fill-slate-300 dark:stroke-slate-900"
                  strokeWidth={1.5}
                />
              )}
            </g>
          )}

          {/* X axis labels */}
          {xTicks.map((off) => (
            <text
              key={off}
              x={xOf(off)}
              y={CHART_H - 8}
              textAnchor={off === 0 ? 'start' : off === maxOffset ? 'end' : 'middle'}
              className="fill-slate-400 font-mono text-[10px]"
            >
              0x{toHex(off, 4)}
            </text>
          ))}
        </svg>
      </div>

      {/* Detected regions summary */}
      {regions.length > 0 && (
        <div className="mt-4 border-t border-slate-100 pt-3 dark:border-slate-800">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
            <span className="font-medium text-slate-700 dark:text-slate-300">
              Detected Entropy Regions ({regions.length})
            </span>
            <div className="flex items-center gap-3">
              <span>Solid blue: File A</span>
              {hasOverlay && showOverlay && <span>Dashed slate: File B</span>}
              {commonPrefixBytes > 0 && (
                <span>Blue band: Shared {commonPrefixBytes}B header</span>
              )}
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {regions.slice(0, 8).map((r) => (
              <button
                key={`${r.startOffset}-${r.endOffset}`}
                type="button"
                onClick={() => onSelectOffset(r.startOffset)}
                className="inline-flex items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-left text-[11px] transition-colors hover:border-blue-400 hover:bg-blue-50/50 dark:border-slate-700 dark:bg-slate-800/70 dark:hover:border-blue-500/60"
              >
                <span className="font-mono font-medium text-slate-800 tabular-nums dark:text-slate-100">
                  0x{toHex(r.startOffset, 4)}–0x{toHex(r.endOffset, 4)}
                </span>
                <span className="text-slate-400">·</span>
                <span className={`font-medium ${classificationStyle(r.classification)}`}>
                  {r.classification}
                </span>
                <span className="font-mono text-slate-500 tabular-nums dark:text-slate-400">
                  ({r.avgEntropy.toFixed(2)})
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
