import { useRef, useState } from 'react';
import { Upload, Trash2, ArrowRight } from 'lucide-react';
import type { AnalyzedFile, NavSection } from '../types';
import { analyzeBytes, compareFilesByBlock, formatBytes } from '../lib/binaryAnalysis';

interface UploadCompareViewProps {
  files: AnalyzedFile[];
  onAddFile: (file: AnalyzedFile) => void;
  onRemoveUploaded: (id: string) => void;
  onSelectFileAndNavigate: (fileId: string, section: NavSection) => void;
}

export function UploadCompareView({
  files,
  onAddFile,
  onRemoveUploaded,
  onSelectFileAndNavigate,
}: UploadCompareViewProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const repoOtdFiles = files.filter(
    (f) => f.source === 'repository' && f.name.toLowerCase().endsWith('.otd')
  );
  const uploadedFiles = files.filter((f) => f.source === 'uploaded');

  const processFileList = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    setError(null);
    setBusy(true);
    try {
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
          Local Browser Analysis
        </p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
          Upload &amp; Compare Files
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
          Inspect additional <span className="font-mono">.otd</span> or binary files entirely in
          your browser. Uploaded files are never sent to a server and are compared against the
          repository’s shared 192-byte Octoparse header.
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
        className={`flex flex-col items-center justify-center border border-dashed bg-white px-6 py-12 text-center transition-colors dark:bg-slate-900 ${
          dragActive
            ? 'border-blue-600 bg-blue-50/40 dark:border-blue-500 dark:bg-blue-950/30'
            : 'border-slate-300 dark:border-slate-700'
        }`}
      >
        <Upload className="h-6 w-6 text-slate-400 dark:text-slate-500" />
        <p className="mt-3 text-sm font-medium text-slate-900 dark:text-slate-100">
          Drop an .otd or binary file here to analyze
        </p>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Client-side SHA-256, Shannon entropy, chi-square, 16-byte alignment, and prefix match · Max 20 MB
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

      {/* Uploaded list */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Uploaded Files ({uploadedFiles.length})
          </h2>
        </div>

        {uploadedFiles.length === 0 ? (
          <div className="px-6 py-10 text-center">
            <p className="text-sm text-slate-600 dark:text-slate-300">No extra files uploaded yet.</p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Uploaded files will immediately appear in the Heatmap, Hex Viewer, Block Diff, and
              Strings tabs for comparison against the imported repository.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[740px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <th className="px-5 py-2.5">File</th>
                  <th className="px-4 py-2.5 text-right">Size</th>
                  <th className="px-4 py-2.5 text-right">Entropy</th>
                  <th className="px-4 py-2.5 text-right">Prefix Match vs Repo .otd</th>
                  <th className="px-4 py-2.5">SHA-256</th>
                  <th className="px-5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {uploadedFiles.map((file) => {
                  const prefixMatch = repoOtdFiles[0]
                    ? compareFilesByBlock(file.bytes, repoOtdFiles[0].bytes).commonPrefixBytes
                    : 0;
                  return (
                    <tr
                      key={file.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    >
                      <td className="px-5 py-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                        {file.name}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-slate-700 tabular-nums dark:text-slate-300">
                        {formatBytes(file.size)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-slate-700 tabular-nums dark:text-slate-300">
                        {file.entropy.toFixed(4)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums">
                        <span
                          className={
                            prefixMatch >= 16
                              ? 'font-medium text-blue-700 dark:text-blue-400'
                              : 'text-slate-600 dark:text-slate-400'
                          }
                        >
                          {prefixMatch} B
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-500 dark:text-slate-400">
                        {file.sha256.slice(0, 14)}…
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => onSelectFileAndNavigate(file.id, 'heatmap')}
                            className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                          >
                            Heatmap
                            <ArrowRight className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onRemoveUploaded(file.id)}
                            className="text-slate-400 transition-colors hover:text-red-700 dark:hover:text-red-400"
                            aria-label={`Remove ${file.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
