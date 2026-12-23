import { useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import type { AnalyzedFile, StringEncoding } from '../types';
import {
  downloadTextFile,
  escapeCsvCell,
  extractAsciiRuns,
  extractUtf16Runs,
} from '../lib/binaryAnalysis';

interface StringsViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  onSelectFileId: (id: string) => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
}

type EncodingFilter = 'ALL' | StringEncoding;

const ENCODING_STYLES: Record<StringEncoding, string> = {
  ASCII: 'text-slate-600 dark:text-slate-300',
  'UTF-16LE': 'text-blue-700 dark:text-blue-400',
  'UTF-16BE': 'text-violet-700 dark:text-violet-400',
};

export function StringsView({
  files,
  selectedFileId,
  onSelectFileId,
  onOpenOffsetInHex,
}: StringsViewProps) {
  const [minLength, setMinLength] = useState(5);
  const [query, setQuery] = useState('');
  const [encodingFilter, setEncodingFilter] = useState<EncodingFilter>('ALL');

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];

  const groupedRuns = useMemo(() => {
    if (!activeFile) {
      return { ascii: [], utf16le: [], utf16be: [], all: [] };
    }
    const ascii = extractAsciiRuns(activeFile.bytes, minLength);
    const utf16le = extractUtf16Runs(activeFile.bytes, minLength, 'le');
    const utf16be = extractUtf16Runs(activeFile.bytes, minLength, 'be');
    const all = [...ascii, ...utf16le, ...utf16be].sort(
      (a, b) => a.offset - b.offset || (a.encoding ?? 'ASCII').localeCompare(b.encoding ?? 'ASCII')
    );
    return { ascii, utf16le, utf16be, all };
  }, [activeFile, minLength]);

  const activeRuns = useMemo(() => {
    if (encodingFilter === 'ASCII') return groupedRuns.ascii;
    if (encodingFilter === 'UTF-16LE') return groupedRuns.utf16le;
    if (encodingFilter === 'UTF-16BE') return groupedRuns.utf16be;
    return groupedRuns.all;
  }, [encodingFilter, groupedRuns]);

  const filteredRuns = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return activeRuns;
    return activeRuns.filter(
      (r) =>
        r.text.toLowerCase().includes(q) ||
        r.offsetHex.toLowerCase().includes(q) ||
        (r.encoding ?? 'ASCII').toLowerCase().includes(q)
    );
  }, [activeRuns, query]);

  const exportCsv = () => {
    if (!activeFile) return;
    const header = 'offset_hex,offset_dec,encoding,char_length,byte_length,text';
    const lines = filteredRuns.map((r) => {
      const enc = r.encoding ?? 'ASCII';
      const byteLen = r.byteLength ?? r.length;
      return `${r.offsetHex},${r.offset},${enc},${r.length},${byteLen},${escapeCsvCell(r.text)}`;
    });
    downloadTextFile(
      `${activeFile.name}.strings.csv`,
      [header, ...lines].join('\n'),
      'text/csv;charset=utf-8'
    );
  };

  if (!activeFile) return null;

  const filterOptions: Array<{ id: EncodingFilter; label: string; count: number }> = [
    { id: 'ALL', label: 'All', count: groupedRuns.all.length },
    { id: 'ASCII', label: 'ASCII', count: groupedRuns.ascii.length },
    { id: 'UTF-16LE', label: 'UTF-16LE', count: groupedRuns.utf16le.length },
    { id: 'UTF-16BE', label: 'UTF-16BE', count: groupedRuns.utf16be.length },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            ASCII &amp; Wide-String Scan
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Strings Extractor
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Scans raw bytes for printable ASCII runs (0x20–0x7E) plus null-interleaved{' '}
            <span className="font-mono text-slate-800 dark:text-slate-200">UTF-16LE</span> and{' '}
            <span className="font-mono text-slate-800 dark:text-slate-200">UTF-16BE</span> sequences
            across even and odd byte alignments.
          </p>
        </div>
        <button
          type="button"
          onClick={exportCsv}
          disabled={filteredRuns.length === 0}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          <Download className="h-4 w-4" />
          Export CSV
        </button>
      </div>

      {/* Controls */}
      <div className="flex flex-col gap-3 border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <label
                htmlFor="strings-file"
                className="text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                File
              </label>
              <select
                id="strings-file"
                value={activeFile.id}
                onChange={(e) => onSelectFileId(e.target.value)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {files.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center gap-2.5">
              <label
                htmlFor="min-len"
                className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
              >
                Min length:{' '}
                <span className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                  {minLength}
                </span>
              </label>
              <input
                id="min-len"
                type="range"
                min={3}
                max={12}
                value={minLength}
                onChange={(e) => setMinLength(Number(e.target.value))}
                className="w-28 accent-blue-700 dark:accent-blue-500"
              />
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter text, encoding, or offset…"
                className="w-60 rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>
            <span className="font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap dark:text-slate-400">
              {filteredRuns.length} found
            </span>
          </div>
        </div>

        {/* Encoding selector */}
        <div className="flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
          <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Encoding:
          </span>
          <div
            className="inline-flex flex-wrap rounded-md bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800"
            role="group"
            aria-label="String encoding filter"
          >
            {filterOptions.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setEncodingFilter(opt.id)}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-0.5 transition-colors whitespace-nowrap ${
                  encodingFilter === opt.id
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                <span>{opt.label}</span>
                <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                  {opt.count}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Results table */}
      <section className="overflow-x-auto border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        {filteredRuns.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No matching strings found
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Switch encoding filter, lower the minimum run length, or clear your search query.
            </p>
          </div>
        ) : (
          <table className="w-full min-w-[640px] border-collapse font-mono text-xs tabular-nums">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="w-24 px-5 py-2.5">Offset</th>
                <th className="w-24 px-3 py-2.5">Encoding</th>
                <th className="w-20 px-3 py-2.5 text-right">Chars</th>
                <th className="w-20 px-3 py-2.5 text-right">Bytes</th>
                <th className="px-4 py-2.5">Decoded String</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredRuns.slice(0, 200).map((run) => {
                const enc = run.encoding ?? 'ASCII';
                const byteLen = run.byteLength ?? run.length;
                return (
                  <tr
                    key={`${enc}-${run.offset}-${byteLen}`}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                  >
                    <td className="px-5 py-2">
                      <button
                        type="button"
                        onClick={() =>
                          onOpenOffsetInHex(activeFile.id, run.offset, run.offset + byteLen - 1)
                        }
                        className="text-blue-700 hover:underline dark:text-blue-400"
                        title={`Highlight ${byteLen} bytes in Hex Inspector`}
                      >
                        {run.offsetHex}
                      </button>
                    </td>
                    <td className={`px-3 py-2 font-sans text-[11px] font-medium ${ENCODING_STYLES[enc]}`}>
                      {enc}
                    </td>
                    <td className="px-3 py-2 text-right text-slate-600 dark:text-slate-300">
                      {run.length}
                    </td>
                    <td className="px-3 py-2 text-right text-slate-500 dark:text-slate-400">
                      {byteLen}
                    </td>
                    <td className="px-4 py-2 text-slate-900 break-all dark:text-slate-100">
                      {run.text}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {filteredRuns.length > 200 && (
          <div className="border-t border-slate-200 px-5 py-2.5 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            Showing the first 200 of {filteredRuns.length} runs. Export CSV to download all results.
          </div>
        )}
      </section>
    </div>
  );
}
