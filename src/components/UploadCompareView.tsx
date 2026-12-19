import { useMemo, useRef, useState } from 'react';
import { Upload, Trash2, ArrowRight, ArrowLeftRight } from 'lucide-react';
import type { AnalyzedFile, NavSection } from '../types';
import { analyzeBytes, compareFilesByBlock, formatBytes, toHex } from '../lib/binaryAnalysis';

interface UploadCompareViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  compareFileId: string;
  onSelectFileId: (id: string) => void;
  onSelectCompareFileId: (id: string) => void;
  onSwapPair: () => void;
  onAddFile: (file: AnalyzedFile) => void;
  onRemoveUploaded: (id: string) => void;
  onSelectFileAndNavigate: (fileId: string, section: NavSection) => void;
  onNavigate: (section: NavSection) => void;
}

export function UploadCompareView({
  files,
  selectedFileId,
  compareFileId,
  onSelectFileId,
  onSelectCompareFileId,
  onSwapPair,
  onAddFile,
  onRemoveUploaded,
  onSelectFileAndNavigate,
  onNavigate,
}: UploadCompareViewProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const fileA = files.find((f) => f.id === selectedFileId) ?? files[0];
  const fileB =
    files.find((f) => f.id === compareFileId) ??
    files.find((f) => f.id !== fileA?.id) ??
    fileA;

  const uploadedFiles = files.filter((f) => f.source === 'uploaded');

  const pairDiff = useMemo(() => {
    if (!fileA || !fileB) return null;
    return compareFilesByBlock(fileA.bytes, fileB.bytes);
  }, [fileA, fileB]);

  const processFileList = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    setError(null);
    setBusy(true);
    try {
      const added: AnalyzedFile[] = [];
      for (const file of Array.from(list)) {
        if (file.size > 20 * 1024 * 1024) {
          setError(`${file.name} exceeds the 20 MB browser inspection limit.`);
          continue;
        }
        const buffer = await file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        const analyzed = await analyzeBytes(bytes, {
          id: `upload-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          name: file.name,
          source: 'uploaded',
        });
        onAddFile(analyzed);
        added.push(analyzed);
      }
      if (added.length >= 2) {
        onSelectFileId(added[0].id);
        onSelectCompareFileId(added[1].id);
      } else if (added.length === 1) {
        onSelectCompareFileId(added[0].id);
      }
    } catch {
      setError('Unable to read the selected file in this browser.');
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = '';
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
          Multi-File Local Workspace
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
          Upload &amp; Arbitrary Pair Compare
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
          Add any local <span className="font-mono">.otd</span> or binary files entirely in your
          browser. Every uploaded file is immediately available across Heatmap, Hex &amp; Decoder,
          Cryptanalysis, Pattern Scanner, Block Diff, and ASCII Strings.
        </p>
      </div>

      {/* Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          void processFileList(e.dataTransfer.files);
        }}
        className={`flex flex-col items-center justify-center border border-dashed bg-white px-6 py-10 text-center transition-colors dark:bg-slate-900 ${
          dragActive
            ? 'border-blue-600 bg-blue-50/40 dark:border-blue-500 dark:bg-blue-950/30'
            : 'border-slate-300 dark:border-slate-700'
        }`}
      >
        <Upload className="h-6 w-6 text-slate-400 dark:text-slate-500" />
        <p className="mt-3 text-sm font-medium text-slate-900 dark:text-slate-100">
          Drop one or more binary files here to analyze
        </p>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Client-side SHA-256, CRC32, Adler-32, entropy, chi-square, and pair comparison · Max 20 MB
        </p>
        <input
          ref={inputRef}
          type="file"
          multiple
          className="sr-only"
          onChange={(e) => void processFileList(e.target.files)}
        />
        <button
          type="button"
          disabled={busy}
          onClick={() => inputRef.current?.click()}
          className="mt-4 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-blue-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          {busy ? 'Analyzing…' : 'Choose Files'}
        </button>
        {error && (
          <p className="mt-3 text-xs font-medium text-red-700 dark:text-red-400">{error}</p>
        )}
      </div>

      {/* Arbitrary Pair Comparison Workbench */}
      {fileA && fileB && pairDiff && (
        <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Active Comparison Pair (Synced Across Tabs)
            </h2>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('diff')}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
              >
                Open Block Diff
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('heatmap')}
                className="text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
              >
                Heatmap
              </button>
            </div>
          </div>

          <div className="flex flex-col gap-3 p-5 md:flex-row md:items-end">
            <div className="flex-1">
              <label
                htmlFor="pair-a"
                className="text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                File A (Primary)
              </label>
              <select
                id="pair-a"
                value={fileA.id}
                onChange={(e) => onSelectFileId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {files.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name} ({f.source === 'uploaded' ? 'Uploaded' : 'Repo'} · {formatBytes(f.size)})
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={onSwapPair}
              className="inline-flex h-[34px] shrink-0 items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              title="Swap File A and File B"
            >
              <ArrowLeftRight className="h-3.5 w-3.5" />
              Swap
            </button>

            <div className="flex-1">
              <label
                htmlFor="pair-b"
                className="text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                File B (Compare Target)
              </label>
              <select
                id="pair-b"
                value={fileB.id}
                onChange={(e) => onSelectCompareFileId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {files.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name} ({f.source === 'uploaded' ? 'Uploaded' : 'Repo'} · {formatBytes(f.size)})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 divide-y divide-slate-200 border-t border-slate-200 dark:divide-slate-800 dark:border-slate-800 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">Common Prefix</div>
              <div className="mt-1 font-mono text-lg font-semibold text-blue-700 tabular-nums dark:text-blue-400">
                {pairDiff.commonPrefixBytes} B
              </div>
              <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {pairDiff.commonPrefixBytes > 0
                  ? `0x0000–0x${toHex(pairDiff.commonPrefixBytes - 1, 4)}`
                  : 'Diverges at 0x0000'}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">Equal 16B Blocks</div>
              <div className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                {pairDiff.totalIdenticalBlocks16} / {pairDiff.maxBlocks16}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">At same offset</div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">Byte Similarity</div>
              <div className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                {pairDiff.byteSimilarityPercent.toFixed(2)}%
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {pairDiff.identicalByteCount.toLocaleString()} B match
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">Size Delta</div>
              <div className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                {Math.abs(fileA.size - fileB.size).toLocaleString()} B
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                ΔH = {Math.abs(fileA.entropy - fileB.entropy).toFixed(3)} b/B
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Workspace Files Table (Repo + Uploaded) */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Workspace Library ({files.length} files · {uploadedFiles.length} uploaded)
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Small uploaded files (≤ 256 KB) embed automatically in workspace JSON snapshots.
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="px-5 py-2.5">File</th>
                <th className="px-3 py-2.5">Role</th>
                <th className="px-3 py-2.5 text-right">Size</th>
                <th className="px-3 py-2.5 text-right">Entropy</th>
                <th className="px-3 py-2.5 text-right">Prefix vs {fileA?.name.slice(0, 12) ?? 'A'}…</th>
                <th className="px-3 py-2.5">CRC32</th>
                <th className="px-5 py-2.5 text-right">Open / Assign</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {files.map((file) => {
                const isA = file.id === fileA?.id;
                const isB = file.id === fileB?.id;
                const prefixMatch =
                  fileA && fileA.id !== file.id
                    ? compareFilesByBlock(file.bytes, fileA.bytes).commonPrefixBytes
                    : file.size;

                return (
                  <tr
                    key={file.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                  >
                    <td className="px-5 py-3">
                      <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                        {file.name}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {file.source === 'uploaded' ? 'Uploaded locally' : 'Repository file'}
                      </div>
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap font-mono text-[11px]">
                      {isA && isB ? (
                        <span className="font-semibold text-blue-700 dark:text-blue-400">A / B</span>
                      ) : isA ? (
                        <span className="font-semibold text-blue-700 dark:text-blue-400">File A</span>
                      ) : isB ? (
                        <span className="font-semibold text-amber-700 dark:text-amber-400">File B</span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-slate-700 tabular-nums dark:text-slate-300">
                      {formatBytes(file.size)}
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-slate-700 tabular-nums dark:text-slate-300">
                      {file.entropy.toFixed(4)}
                    </td>
                    <td className="px-3 py-3 text-right font-mono tabular-nums">
                      {fileA?.id === file.id ? (
                        <span className="text-slate-400">Self</span>
                      ) : (
                        <span
                          className={
                            prefixMatch >= 16
                              ? 'font-medium text-blue-700 dark:text-blue-400'
                              : 'text-slate-600 dark:text-slate-400'
                          }
                        >
                          {prefixMatch} B
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-3 font-mono text-slate-600 dark:text-slate-400">
                      {file.crc32Hex}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2.5">
                        <button
                          type="button"
                          onClick={() => onSelectFileId(file.id)}
                          className="text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                        >
                          Set A
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectCompareFileId(file.id)}
                          className="text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                        >
                          Set B
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectFileAndNavigate(file.id, 'hex')}
                          className="font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                        >
                          Hex
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectFileAndNavigate(file.id, 'cryptanalysis')}
                          className="font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                        >
                          Crypto
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectFileAndNavigate(file.id, 'strings')}
                          className="font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                        >
                          Strings
                        </button>
                        {file.source === 'uploaded' && (
                          <button
                            type="button"
                            onClick={() => onRemoveUploaded(file.id)}
                            className="ml-1 text-slate-400 transition-colors hover:text-red-700 dark:hover:text-red-400"
                            aria-label={`Remove ${file.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
