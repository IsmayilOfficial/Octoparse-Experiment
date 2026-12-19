import { useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import type { AnalyzedFile } from '../types';
import { downloadTextFile, escapeCsvCell, extractAsciiRuns } from '../lib/binaryAnalysis';

interface StringsViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  onSelectFileId: (id: string) => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
}

export function StringsView({
  files,
  selectedFileId,
  onSelectFileId,
  onOpenOffsetInHex,
}: StringsViewProps) {
  const [minLength, setMinLength] = useState(5);
  const [query, setQuery] = useState('');

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];

  const allRuns = useMemo(() => {
    if (!activeFile) return [];
    return extractAsciiRuns(activeFile.bytes, minLength);
  }, [activeFile, minLength]);

  const filteredRuns = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allRuns;
    return allRuns.filter(
      (r) => r.text.toLowerCase().includes(q) || r.offsetHex.toLowerCase().includes(q)
    );
  }, [allRuns, query]);

  const exportCsv = () => {
    if (!activeFile) return;
    const header = 'offset_hex,offset_dec,length,text';
    const lines = filteredRuns.map(
      (r) => `${r.offsetHex},${r.offset},${r.length},${escapeCsvCell(r.text)}`
    );
    downloadTextFile(
      `${activeFile.name}.strings.csv`,
      [header, ...lines].join('\n'),
      'text/csv;charset=utf-8'
    );
  };

  if (!activeFile) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Printable ASCII Scan
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            ASCII Strings Extractor
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Scans raw bytes for contiguous printable ASCII runs (0x20–0x7E). In encrypted files,
            short coincidental sequences appear uniformly without readable keywords or URLs.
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
      <div className="flex flex-col gap-4 border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 lg:flex-row lg:items-center lg:justify-between">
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
              placeholder="Filter sequences or offset…"
              className="w-56 rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap dark:text-slate-400">
            {filteredRuns.length} found
          </span>
        </div>
      </div>

      {/* Results table */}
      <section className="overflow-x-auto border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        {filteredRuns.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No ASCII sequences found
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Lower the minimum run length or clear your search filter.
            </p>
          </div>
        ) : (
          <table className="w-full min-w-[600px] border-collapse font-mono text-xs tabular-nums">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="w-24 px-5 py-2.5">Offset</th>
                <th className="w-20 px-4 py-2.5 text-right">Length</th>
                <th className="px-4 py-2.5">ASCII Sequence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredRuns.slice(0, 200).map((run) => (
                <tr
                  key={`${run.offset}-${run.length}`}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <td className="px-5 py-2">
                    <button
                      type="button"
                      onClick={() =>
                        onOpenOffsetInHex(activeFile.id, run.offset, run.offset + run.length - 1)
                      }
                      className="text-blue-700 hover:underline dark:text-blue-400"
                      title="Highlight this ASCII string in Hex Inspector"
                    >
                      {run.offsetHex}
                    </button>
                  </td>
                  <td className="px-4 py-2 text-right text-slate-600 dark:text-slate-300">
                    {run.length}
                  </td>
                  <td className="px-4 py-2 text-slate-900 break-all dark:text-slate-100">
                    {run.text}
                  </td>
                </tr>
              ))}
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
