import { useEffect, useMemo, useRef, useState } from 'react';
import { Download, ArrowRight } from 'lucide-react';
import type { AnalyzedFile } from '../types';
import { downloadTextFile, toHex } from '../lib/binaryAnalysis';

interface ByteMapsViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  compareFileId: string;
  onSelectFileId: (id: string) => void;
  onOpenOffsetInHex: (fileId: string, offset: number) => void;
}

type HilbertColorMode = 'class' | 'value' | 'diff';
type DigraphScope = 'full' | 'prefix' | 'afterPrefix';

// Convert Hilbert curve distance d -> (x, y) in an n x n grid (n = power of 2)
function hilbertD2XY(n: number, d: number): { x: number; y: number } {
  let x = 0;
  let y = 0;
  let t = d;
  for (let s = 1; s < n; s *= 2) {
    const rx = 1 & (t >> 1);
    const ry = 1 & (t ^ rx);
    if (ry === 0) {
      if (rx === 1) {
        x = s - 1 - x;
        y = s - 1 - y;
      }
      const tmp = x;
      x = y;
      y = tmp;
    }
    x += s * rx;
    y += s * ry;
    t = t >>> 2;
  }
  return { x, y };
}

// Inverse mapping (x, y) -> Hilbert distance d
function hilbertXY2D(n: number, x0: number, y0: number): number {
  let x = x0;
  let y = y0;
  let d = 0;
  for (let s = n >> 1; s > 0; s >>= 1) {
    const rx = (x & s) > 0 ? 1 : 0;
    const ry = (y & s) > 0 ? 1 : 0;
    d += s * s * ((3 * rx) ^ ry);
    if (ry === 0) {
      if (rx === 1) {
        x = s - 1 - x;
        y = s - 1 - y;
      }
      const tmp = x;
      x = y;
      y = tmp;
    }
  }
  return d;
}

function chooseGridOrder(length: number): number {
  if (length <= 4096) return 64;
  if (length <= 16384) return 128;
  return 256;
}

function classRgb(b: number): [number, number, number] {
  if (b === 0x00) return [30, 41, 59]; // Null byte: slate-800
  if (b >= 0x20 && b <= 0x7e) return [37, 99, 235]; // Printable ASCII: blue-600
  if (b < 0x20 || b === 0x7f) return [245, 158, 11]; // Control: amber-500
  return [225, 29, 72]; // High/extended (0x80-0xFF): rose-600
}

export function ByteMapsView({
  files,
  selectedFileId,
  compareFileId,
  onSelectFileId,
  onOpenOffsetInHex,
}: ByteMapsViewProps) {
  const digraphCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const hilbertCanvasRef = useRef<HTMLCanvasElement | null>(null);

  const [digraphScope, setDigraphScope] = useState<DigraphScope>('full');
  const [hilbertMode, setHilbertMode] = useState<HilbertColorMode>('class');
  const [hoveredPair, setHoveredPair] = useState<{
    x: number;
    y: number;
    count: number;
  } | null>(null);
  const [hoveredHilbert, setHoveredHilbert] = useState<{
    offset: number;
    byteVal: number;
    differs?: boolean;
  } | null>(null);

  const fileA = files.find((f) => f.id === selectedFileId) ?? files[0];
  const fileB =
    files.find((f) => f.id === compareFileId) ?? files.find((f) => f.id !== fileA?.id) ?? fileA;

  const digraphSlice = useMemo(() => {
    if (!fileA) return new Uint8Array();
    if (digraphScope === 'prefix') {
      return fileA.bytes.subarray(0, Math.min(192, fileA.bytes.length));
    }
    if (digraphScope === 'afterPrefix') {
      return fileA.bytes.subarray(Math.min(192, fileA.bytes.length));
    }
    return fileA.bytes;
  }, [fileA, digraphScope]);

  const digraphData = useMemo(() => {
    const matrix = new Uint32Array(256 * 256);
    let maxCount = 0;
    let uniquePairs = 0;
    let asciiPairs = 0;
    let diagonalPairs = 0;
    const totalTransitions = Math.max(0, digraphSlice.length - 1);

    for (let i = 0; i < totalTransitions; i++) {
      const a = digraphSlice[i];
      const b = digraphSlice[i + 1];
      const idx = (b << 8) | a;
      const next = matrix[idx] + 1;
      matrix[idx] = next;
      if (next === 1) uniquePairs++;
      if (next > maxCount) maxCount = next;
      if (a >= 0x20 && a <= 0x7e && b >= 0x20 && b <= 0x7e) asciiPairs++;
      if (a === b) diagonalPairs++;
    }

    return {
      matrix,
      maxCount,
      uniquePairs,
      totalTransitions,
      asciiPairPct: totalTransitions > 0 ? (asciiPairs / totalTransitions) * 100 : 0,
      diagonalPct: totalTransitions > 0 ? (diagonalPairs / totalTransitions) * 100 : 0,
    };
  }, [digraphSlice]);

  // Draw 256x256 Byte-Pair Transition Digraph
  useEffect(() => {
    const canvas = digraphCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const img = ctx.createImageData(256, 256);
    const data = img.data;
    const denom = Math.log1p(Math.max(1, digraphData.maxCount));

    for (let y = 0; y < 256; y++) {
      for (let x = 0; x < 256; x++) {
        const count = digraphData.matrix[(y << 8) | x];
        const p = (y * 256 + x) * 4;
        if (count === 0) {
          data[p] = 15;
          data[p + 1] = 23;
          data[p + 2] = 42;
          data[p + 3] = 255;
        } else {
          const norm = Math.log1p(count) / denom;
          // Blue -> Cyan -> Amber -> Rose thermal gradient
          let r = 37;
          let g = 99;
          let b = 235;
          if (norm > 0.72) {
            r = 244;
            g = 63;
            b = 94;
          } else if (norm > 0.45) {
            r = 245;
            g = 158;
            b = 11;
          } else if (norm > 0.22) {
            r = 34;
            g = 211;
            b = 238;
          }
          data[p] = r;
          data[p + 1] = g;
          data[p + 2] = b;
          data[p + 3] = 255;
        }
      }
    }

    ctx.putImageData(img, 0, 0);
  }, [digraphData]);

  const gridOrder = useMemo(() => chooseGridOrder(fileA?.size ?? 0), [fileA?.size]);
  const bytesPerCell = useMemo(() => {
    if (!fileA || fileA.size === 0) return 1;
    const cap = gridOrder * gridOrder;
    return Math.max(1, Math.ceil(fileA.size / cap));
  }, [fileA, gridOrder]);

  // Draw 2D Hilbert Space-Filling Curve
  useEffect(() => {
    const canvas = hilbertCanvasRef.current;
    if (!canvas || !fileA) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const n = gridOrder;
    const img = ctx.createImageData(n, n);
    const data = img.data;

    // Fill background slate-900
    for (let i = 0; i < data.length; i += 4) {
      data[i] = 15;
      data[i + 1] = 23;
      data[i + 2] = 42;
      data[i + 3] = 255;
    }

    const totalCells = Math.min(n * n, Math.ceil(fileA.size / bytesPerCell));
    for (let d = 0; d < totalCells; d++) {
      const offset = d * bytesPerCell;
      const b = fileA.bytes[offset];
      const { x, y } = hilbertD2XY(n, d);
      const p = (y * n + x) * 4;

      if (hilbertMode === 'class') {
        const [r, g, bl] = classRgb(b);
        data[p] = r;
        data[p + 1] = g;
        data[p + 2] = bl;
      } else if (hilbertMode === 'value') {
        data[p] = b;
        data[p + 1] = Math.round(60 + (b / 255) * 145);
        data[p + 2] = 255 - Math.round((b / 255) * 110);
      } else {
        const b2 = fileB && offset < fileB.bytes.length ? fileB.bytes[offset] : null;
        if (b2 === null) {
          data[p] = 100;
          data[p + 1] = 116;
          data[p + 2] = 139;
        } else if (b === b2) {
          data[p] = 37;
          data[p + 1] = 99;
          data[p + 2] = 235;
        } else {
          data[p] = 244;
          data[p + 1] = 63;
          data[p + 2] = 94;
        }
      }
      data[p + 3] = 255;
    }

    ctx.putImageData(img, 0, 0);
  }, [fileA, fileB, gridOrder, bytesPerCell, hilbertMode]);

  const handleDigraphMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = Math.min(255, Math.max(0, Math.floor(((e.clientX - rect.left) / rect.width) * 256)));
    const y = Math.min(255, Math.max(0, Math.floor(((e.clientY - rect.top) / rect.height) * 256)));
    setHoveredPair({ x, y, count: digraphData.matrix[(y << 8) | x] });
  };

  const resolveHilbertOffset = (e: React.MouseEvent<HTMLCanvasElement>): number | null => {
    if (!fileA || fileA.size === 0) return null;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = Math.min(
      gridOrder - 1,
      Math.max(0, Math.floor(((e.clientX - rect.left) / rect.width) * gridOrder))
    );
    const y = Math.min(
      gridOrder - 1,
      Math.max(0, Math.floor(((e.clientY - rect.top) / rect.height) * gridOrder))
    );
    const d = hilbertXY2D(gridOrder, x, y);
    const offset = d * bytesPerCell;
    if (offset >= fileA.size) return null;
    return offset;
  };

  const handleHilbertMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!fileA) return;
    const offset = resolveHilbertOffset(e);
    if (offset === null) {
      setHoveredHilbert(null);
      return;
    }
    const byteVal = fileA.bytes[offset];
    const differs = fileB && offset < fileB.bytes.length ? byteVal !== fileB.bytes[offset] : true;
    setHoveredHilbert({ offset, byteVal, differs });
  };

  const handleHilbertClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!fileA) return;
    const offset = resolveHilbertOffset(e);
    if (offset !== null) {
      onOpenOffsetInHex(fileA.id, offset);
    }
  };

  const exportDigraphCsv = () => {
    if (!fileA) return;
    const lines = ['byte_a_hex,byte_b_hex,count'];
    for (let y = 0; y < 256; y++) {
      for (let x = 0; x < 256; x++) {
        const c = digraphData.matrix[(y << 8) | x];
        if (c > 0) {
          lines.push(`0x${toHex(x)},0x${toHex(y)},${c}`);
        }
      }
    }
    downloadTextFile(`${fileA.name}.digraph.csv`, lines.join('\n'), 'text/csv;charset=utf-8');
  };

  if (!fileA) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Spatial &amp; Transition Fingerprinting
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            2D Byte Digraph &amp; Hilbert Map
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Uniform encrypted payloads fill the 256×256 digraph evenly and scatter across the
            Hilbert curve, while structured headers, ASCII tables, or padding form crisp clusters.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={fileA.id}
            onChange={(e) => onSelectFileId(e.target.value)}
            aria-label="Target file for 2D byte maps"
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={exportDigraphCsv}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Digraph CSV
          </button>
        </div>
      </div>

      {/* Summary strip */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Unique Byte Pairs</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {digraphData.uniquePairs.toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            of 65,536 possible ({((digraphData.uniquePairs / 65536) * 100).toFixed(1)}%)
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Printable ASCII Pairs</div>
          <div className="mt-1 font-mono text-xl font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {digraphData.asciiPairPct.toFixed(2)}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Random baseline ≈ 13.7%
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Diagonal Repeats (x=y)</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {digraphData.diagonalPct.toFixed(2)}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Random baseline ≈ 0.39%
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Hilbert Grid Order</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {gridOrder}×{gridOrder}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {bytesPerCell} byte{bytesPerCell === 1 ? '' : 's'} per pixel
          </div>
        </div>
      </div>

      {/* Dual 2D Canvases */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Left: 256x256 Byte-Pair Transition Digraph */}
        <section className="flex flex-col border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                256×256 Byte-Pair Digraph (b[i] → b[i+1])
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                X = byte[i] (00–FF), Y = byte[i+1] (00–FF).
              </p>
            </div>
            <div className="inline-flex rounded-lg bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800">
              {(
                [
                  { id: 'full', label: 'Full' },
                  { id: 'prefix', label: '0–191' },
                  { id: 'afterPrefix', label: '192+' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setDigraphScope(item.id)}
                  className={`rounded-md px-2.5 py-1 transition-colors ${
                    digraphScope === item.id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          <div className="relative mx-auto aspect-square w-full max-w-[420px] overflow-hidden border border-slate-300 bg-slate-900 dark:border-slate-700">
            <canvas
              ref={digraphCanvasRef}
              width={256}
              height={256}
              onMouseMove={handleDigraphMove}
              onMouseLeave={() => setHoveredPair(null)}
              className="h-full w-full cursor-crosshair"
              style={{ imageRendering: 'pixelated' }}
            />
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400">
            <span className="font-mono">
              {hoveredPair
                ? `0x${toHex(hoveredPair.x)} → 0x${toHex(hoveredPair.y)} · ${hoveredPair.count} transition${
                    hoveredPair.count === 1 ? '' : 's'
                  }`
                : 'Hover canvas to inspect any byte transition'}
            </span>
            <span className="text-[11px] text-slate-400">
              Max density: {digraphData.maxCount}×
            </span>
          </div>
        </section>

        {/* Right: 2D Hilbert Space-Filling Curve */}
        <section className="flex flex-col border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                2D Hilbert Space-Filling Map
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Preserves locality across contiguous byte blocks. Click any pixel to open in Hex.
              </p>
            </div>
            <div className="inline-flex rounded-lg bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800">
              {(
                [
                  { id: 'class', label: 'Byte Class' },
                  { id: 'value', label: 'Byte Value' },
                  { id: 'diff', label: 'Diff vs B' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setHilbertMode(item.id)}
                  className={`rounded-md px-2.5 py-1 transition-colors ${
                    hilbertMode === item.id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          <div className="relative mx-auto aspect-square w-full max-w-[420px] overflow-hidden border border-slate-300 bg-slate-900 dark:border-slate-700">
            <canvas
              ref={hilbertCanvasRef}
              width={gridOrder}
              height={gridOrder}
              onMouseMove={handleHilbertMove}
              onMouseLeave={() => setHoveredHilbert(null)}
              onClick={handleHilbertClick}
              className="h-full w-full cursor-pointer"
              style={{ imageRendering: 'pixelated' }}
            />
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400">
            {hoveredHilbert ? (
              <span className="inline-flex items-center gap-1.5 font-mono text-slate-800 dark:text-slate-200">
                0x{toHex(hoveredHilbert.offset, 4)} · 0x{toHex(hoveredHilbert.byteVal)} (
                {hoveredHilbert.byteVal >= 0x20 && hoveredHilbert.byteVal <= 0x7e
                  ? `'${String.fromCharCode(hoveredHilbert.byteVal)}'`
                  : 'non-ASCII'}
                )
                <ArrowRight className="h-3 w-3 text-blue-700 dark:text-blue-400" />
              </span>
            ) : (
              <div className="flex flex-wrap items-center gap-3 text-[11px]">
                {hilbertMode === 'class' ? (
                  <>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2.5 w-2.5 rounded-xs bg-blue-600" /> ASCII
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2.5 w-2.5 rounded-xs bg-amber-500" /> Control
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2.5 w-2.5 rounded-xs bg-rose-600" /> High (80–FF)
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2.5 w-2.5 rounded-xs bg-slate-800 ring-1 ring-slate-600" /> 0x00
                    </span>
                  </>
                ) : hilbertMode === 'diff' ? (
                  <>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2.5 w-2.5 rounded-xs bg-blue-600" /> Matches {fileB?.name.slice(0, 12)}…
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="h-2.5 w-2.5 rounded-xs bg-rose-500" /> Differs
                    </span>
                  </>
                ) : (
                  <span>Gradient maps byte intensity 0x00 → 0xFF across Hilbert curve.</span>
                )}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
