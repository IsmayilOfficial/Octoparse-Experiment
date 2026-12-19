import { useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Copy, Check, Search } from 'lucide-react';
import type { AnalyzedFile, BlockDiffResult } from '../types';
import { toHex } from '../lib/binaryAnalysis';

interface HexInspectorViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  onSelectFileId: (id: string) => void;
  diff: BlockDiffResult | null;
}

const BYTES_PER_ROW = 16;
const ROWS_PER_PAGE = 24;

export function HexInspectorView({
  files,
  selectedFileId,
  onSelectFileId,
  diff,
}: HexInspectorViewProps) {
  const [page, setPage] = useState(0);
  const [jumpInput, setJumpInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightOffset, setHighlightOffset] = useState<number | null>(null);
  const [copiedRow, setCopiedRow] = useState<number | null>(null);

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];
  const bytes = activeFile?.bytes ?? new Uint8Array();
  const totalRows = Math.max(1, Math.ceil(bytes.length / BYTES_PER_ROW));
  const totalPages = Math.max(1, Math.ceil(totalRows / ROWS_PER_PAGE));
  const safePage = Math.min(page, totalPages - 1);

  const rows = useMemo(() => {
    const startRow = safePage * ROWS_PER_PAGE;
    const endRow = Math.min(totalRows, startRow + ROWS_PER_PAGE);
    const list: { offset: number; slice: Uint8Array }[] = [];
    for (let r = startRow; r < endRow; r++) {
      const offset = r * BYTES_PER_ROW;
      list.push({
        offset,
        slice: bytes.subarray(offset, Math.min(offset + BYTES_PER_ROW, bytes.length)),
      });
    }
    return list;
  }, [bytes, safePage, totalRows]);

  const handleFileChange = (id: string) => {
    onSelectFileId(id);
    setPage(0);
    setHighlightOffset(null);
  };

  const handleJump = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = jumpInput.trim().toLowerCase();
    if (!cleaned) return;
    const parsed = cleaned.startsWith('0x') ? parseInt(cleaned, 16) : parseInt(cleaned, 10);
    if (Number.isNaN(parsed) || parsed < 0 || parsed >= bytes.length) return;
    const targetRow = Math.floor(parsed / BYTES_PER_ROW);
    setPage(Math.floor(targetRow / ROWS_PER_PAGE));
    setHighlightOffset(parsed);
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q || bytes.length === 0) return;

    // Interpret hex pair sequence if all tokens are 2-char hex
    const tokens = q.split(/\s+/);
    const isHexPattern = tokens.every((t) => /^[0-9a-fA-F]{2}$/.test(t));
    const needle = isHexPattern
      ? tokens.map((t) => parseInt(t, 16))
      : Array.from(q).map((c) => c.charCodeAt(0));

    const startSearch = highlightOffset !== null ? highlightOffset + 1 : 0;
    let found = -1;
    for (let i = startSearch; i <= bytes.length - needle.length; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) {
        if (bytes[i + j] !== needle[j]) {
          ok = false;
          break;
        }
      }
      if (ok) {
        found = i;
        break;
      }
    }
    // Wrap around from 0 if not found after current offset
    if (found === -1 && startSearch > 0) {
      for (let i = 0; i < Math.min(startSearch, bytes.length - needle.length + 1); i++) {
        let ok = true;
        for (let j = 0; j < needle.length; j++) {
          if (bytes[i + j] !== needle[j]) {
            ok = false;
            break;
          }
        }
        if (ok) {
          found = i;
          break;
        }
      }
    }

    if (found !== -1) {
      setHighlightOffset(found);
      setPage(Math.floor(Math.floor(found / BYTES_PER_ROW) / ROWS_PER_PAGE));
    }
  };

  const copyRowHex = async (offset: number, slice: Uint8Array) => {
    const line = `0x${toHex(offset, 4)}: ${Array.from(slice)
      .map((b) => toHex(b))
      .join(' ')}`;
    await navigator.clipboard.writeText(line);
    setCopiedRow(offset);
    window.setTimeout(() => setCopiedRow((prev) => (prev === offset ? null : prev)), 1500);
  };

  if (!activeFile) return null;

  const isOtd = activeFile.name.toLowerCase().endsWith('.otd');

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500">Byte-Level Inspection</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900">
            Hex Dump Viewer
          </h1>
        </div>
        <div className="flex items-center gap-2">
          <label htmlFor="hex-file-select" className="text-xs font-medium text-slate-500 whitespace-nowrap">
            File
          </label>
          <select
            id="hex-file-select"
            value={activeFile.id}
            onChange={(e) => handleFileChange(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Controls bar */}
      <div className="flex flex-col gap-3 border border-slate-200 bg-white p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <form onSubmit={handleSearch} className="flex items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search hex (41 D7) or ASCII"
                className="w-56 rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap"
            >
              Find Next
            </button>
          </form>

          <form onSubmit={handleJump} className="flex items-center gap-2">
            <input
              type="text"
              value={jumpInput}
              onChange={(e) => setJumpInput(e.target.value)}
              placeholder="Offset (e.g. 0x00C0)"
              className="w-40 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
            />
            <button
              type="submit"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap"
            >
              Jump
            </button>
          </form>
        </div>

        <div className="flex items-center gap-3 text-xs text-slate-500">
          <span className="font-mono tabular-nums">
            Showing 0x{toHex(safePage * ROWS_PER_PAGE * BYTES_PER_ROW, 4)}–0x
            {toHex(
              Math.min(bytes.length, (safePage + 1) * ROWS_PER_PAGE * BYTES_PER_ROW) - 1,
              4
            )}
          </span>
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="rounded-md border border-slate-300 p-1 text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-40"
              aria-label="Previous page"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <span className="px-2 font-mono tabular-nums text-slate-700">
              {safePage + 1} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="rounded-md border border-slate-300 p-1 text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-40"
              aria-label="Next page"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Legend */}
      {isOtd && diff && (
        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600">
          <span>
            Blue-tinted rows (0x0000–0x{toHex(Math.max(0, diff.commonPrefixBytes - 1), 4)}) indicate
            the {diff.commonPrefixBytes}-byte prefix shared by both imported .otd files.
          </span>
          {highlightOffset !== null && (
            <span className="font-mono text-amber-700">
              Selected offset: 0x{toHex(highlightOffset, 4)} ({highlightOffset})
            </span>
          )}
        </div>
      )}

      {/* Hex table */}
      <div className="overflow-x-auto border border-slate-200 bg-white">
        <table className="w-full min-w-[780px] border-collapse font-mono text-xs tabular-nums">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500">
              <th className="w-20 px-4 py-2">Offset</th>
              <th className="px-3 py-2">00 01 02 03 04 05 06 07 &nbsp; 08 09 0A 0B 0C 0D 0E 0F</th>
              <th className="w-48 px-3 py-2">ASCII</th>
              <th className="w-12 px-3 py-2 text-right">Copy</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.map(({ offset, slice }) => {
              const inSharedPrefix = isOtd && diff !== null && offset < diff.commonPrefixBytes;
              const ascii = Array.from(slice)
                .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '·'))
                .join('');

              return (
                <tr
                  key={offset}
                  className={inSharedPrefix ? 'bg-blue-50/60 hover:bg-blue-50' : 'hover:bg-slate-50'}
                >
                  <td className="px-4 py-1.5 font-medium text-slate-500">
                    0x{toHex(offset, 4)}
                  </td>
                  <td className="px-3 py-1.5 text-slate-800">
                    <div className="flex flex-wrap items-center gap-x-1">
                      {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
                        const absolute = offset + i;
                        const exists = i < slice.length;
                        const isMatch = highlightOffset === absolute;
                        return (
                          <span
                            key={i}
                            onClick={() => exists && setHighlightOffset(absolute)}
                            className={`inline-block w-[1.35rem] cursor-pointer rounded-sm text-center ${
                              i === 8 ? 'ml-2' : ''
                            } ${
                              isMatch
                                ? 'bg-amber-200 font-semibold text-slate-900'
                                : exists
                                  ? 'hover:bg-slate-200/70'
                                  : 'text-slate-300'
                            }`}
                          >
                            {exists ? toHex(slice[i]) : '  '}
                          </span>
                        );
                      })}
                    </div>
                  </td>
                  <td className="px-3 py-1.5 tracking-tight text-slate-600 whitespace-pre">
                    {ascii}
                  </td>
                  <td className="px-3 py-1.5 text-right">
                    <button
                      type="button"
                      onClick={() => copyRowHex(offset, slice)}
                      className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-200/60 hover:text-slate-700"
                      aria-label={`Copy row at offset 0x${toHex(offset, 4)}`}
                    >
                      {copiedRow === offset ? (
                        <Check className="h-3.5 w-3.5 text-emerald-600" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
