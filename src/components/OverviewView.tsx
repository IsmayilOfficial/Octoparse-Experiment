import { Download, ArrowRight, FileCode2, FileText } from 'lucide-react';
import type { AnalyzedFile, BlockDiffResult, NavSection } from '../types';
import { downloadBytesFile, downloadTextFile, formatBytes } from '../lib/binaryAnalysis';

interface OverviewViewProps {
  files: AnalyzedFile[];
  readmeText: string;
  diff: BlockDiffResult | null;
  onSelectFileAndNavigate: (fileId: string, section: NavSection) => void;
  onNavigate: (section: NavSection) => void;
}

export function OverviewView({
  files,
  readmeText,
  diff,
  onSelectFileAndNavigate,
  onNavigate,
}: OverviewViewProps) {
  const otdFiles = files.filter((f) => f.name.toLowerCase().endsWith('.otd'));
  const totalBytes = files.reduce((sum, f) => sum + f.size, 0);

  const exportReport = () => {
    const report = {
      repository: 'IsmayilOfficial/Octoparse-Experiment',
      inspectedAt: new Date().toISOString(),
      migrationNote:
        'Repository contains encrypted Octoparse Desktop (.otd) task files and README.md. No runnable web or server source code was present.',
      commonPrefixBytesBetweenOtd: diff?.commonPrefixBytes ?? 0,
      files: files.map((f) => ({
        name: f.name,
        source: f.source,
        sizeBytes: f.size,
        mod16: f.mod16,
        entropyBitsPerByte: Number(f.entropy.toFixed(4)),
        printableAsciiPercent: Number(f.asciiPercent.toFixed(2)),
        sha256: f.sha256,
        magicSignature: f.magicSignature,
        detectedFormat: f.detectedFormat,
      })),
    };
    downloadTextFile(
      'octoparse-experiment-inspection.json',
      JSON.stringify(report, null, 2),
      'application/json'
    );
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500">
            IsmayilOfficial/Octoparse-Experiment · Binary Repository
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900">
            Imported Repository Overview
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-600">
            This repository contains two proprietary encrypted Octoparse Desktop task files
            (<span className="font-mono text-slate-800">.otd</span>) and a single-line README, with
            no runnable web or backend code. Use the tools here to inspect the real binary files,
            compare their shared header blocks, extract ASCII sequences, or prepare reference
            YouTube scraping schemas.
          </p>
        </div>
        <button
          type="button"
          onClick={exportReport}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap"
        >
          <Download className="h-4 w-4" />
          Export Report JSON
        </button>
      </div>

      {/* Flat hairline summary strip */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Repository Files</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {files.length}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {otdFiles.length} .otd tasks · {files.length - otdFiles.length} README
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Total Size</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {totalBytes.toLocaleString()} B
          </div>
          <div className="mt-1 text-xs text-slate-500">Raw imported assets</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Shared .otd Prefix</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-blue-700 tabular-nums">
            {diff ? `${diff.commonPrefixBytes} B` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {diff ? `${diff.commonPrefixBlocks16} identical 16-byte blocks` : 'Comparing files'}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Payload Entropy</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-amber-700 tabular-nums">
            {otdFiles.length
              ? `${(otdFiles.reduce((s, f) => s + f.entropy, 0) / otdFiles.length).toFixed(2)}`
              : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">bits/byte (max 8.00)</div>
        </div>
      </div>

      {/* File inventory table */}
      <section className="border border-slate-200 bg-white">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-slate-900">Analyzed Files</h2>
          <button
            type="button"
            onClick={() => onNavigate('diff')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 transition-colors hover:text-blue-800 whitespace-nowrap"
          >
            Open Block Diff
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="px-5 py-2.5">File</th>
                <th className="px-4 py-2.5">Format</th>
                <th className="px-4 py-2.5 text-right">Size</th>
                <th className="px-4 py-2.5 text-right">Mod 16</th>
                <th className="px-4 py-2.5 text-right">Entropy</th>
                <th className="px-4 py-2.5">SHA-256</th>
                <th className="px-5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {files.map((file) => {
                const isOtd = file.name.toLowerCase().endsWith('.otd');
                return (
                  <tr key={file.id} className="transition-colors hover:bg-slate-50/80">
                    <td className="px-5 py-3">
                      <div className="flex items-center gap-2.5">
                        {isOtd ? (
                          <FileCode2 className="h-4 w-4 shrink-0 text-blue-700" />
                        ) : (
                          <FileText className="h-4 w-4 shrink-0 text-slate-400" />
                        )}
                        <div className="min-w-0">
                          <div className="truncate font-mono text-xs font-medium text-slate-900">
                            {file.name}
                          </div>
                          <div className="text-xs text-slate-500">
                            {file.source === 'repository' ? 'Imported from GitHub' : 'Uploaded locally'}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600">{file.detectedFormat}</td>
                    <td className="px-4 py-3 text-right font-mono text-xs text-slate-800 tabular-nums whitespace-nowrap">
                      {formatBytes(file.size)}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs text-slate-700 tabular-nums">
                      {file.mod16}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs tabular-nums">
                      <span className={file.entropy > 7.5 ? 'font-medium text-amber-700' : 'text-slate-700'}>
                        {file.entropy.toFixed(4)}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-500 tabular-nums">
                      <span title={file.sha256}>{file.sha256.slice(0, 14)}…</span>
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onSelectFileAndNavigate(file.id, 'hex')}
                          className="text-xs font-medium text-blue-700 transition-colors hover:text-blue-800"
                        >
                          Hex View
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadBytesFile(file.name, file.bytes)}
                          className="text-xs font-medium text-slate-600 transition-colors hover:text-slate-900"
                        >
                          Download
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Two-column editorial explanation */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="border border-slate-200 bg-white p-5">
          <h2 className="text-sm font-semibold text-slate-900">Forensic Findings</h2>
          <dl className="mt-4 divide-y divide-slate-100 text-sm">
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500">Block alignment</dt>
              <dd className="text-right font-mono text-xs text-slate-800 tabular-nums">
                4992 = 312 × 16 · 6832 = 427 × 16
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500">Common header</dt>
              <dd className="text-right text-xs text-slate-800">
                First <span className="font-mono tabular-nums">192 bytes</span> (0x0000–0x00BF) match byte-for-byte
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500">Randomness profile</dt>
              <dd className="text-right text-xs text-slate-800">
                ~7.96 bits/byte indicates encrypted ciphertext, not plain XML/JSON
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500">Runtime compatibility</dt>
              <dd className="text-right text-xs text-slate-800">
                Requires Octoparse Desktop to decrypt and execute tasks
              </dd>
            </div>
          </dl>
        </section>

        <section className="border border-slate-200 bg-white p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">README.md Contents</h2>
            <button
              type="button"
              onClick={() => onNavigate('workflows')}
              className="text-xs font-medium text-blue-700 transition-colors hover:text-blue-800 whitespace-nowrap"
            >
              View Reference Schemas
            </button>
          </div>
          <pre className="mt-4 overflow-x-auto border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-6 text-slate-700">
            {readmeText || '# Octoparse-Experiment'}
          </pre>
          <p className="mt-3 text-xs leading-5 text-slate-500">
            Both <span className="font-mono">.otd</span> files remain unmodified in the repository
            root and can be downloaded directly above to open inside Octoparse Desktop.
          </p>
        </section>
      </div>
    </div>
  );
}
