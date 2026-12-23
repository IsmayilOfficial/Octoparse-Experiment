import { Download, Upload, ArrowRight, FileCode2, FileText, Trash2 } from 'lucide-react';
import type {
  AnalyzedFile,
  BlockDiffResult,
  NavSection,
  OffsetAnnotation,
  PatchReportRow,
  SavedRangeBookmark,
} from '../types';
import {
  downloadBytesFile,
  downloadTextFile,
  formatBytes,
  generateHtmlReport,
  generateMarkdownReport,
  toHex,
} from '../lib/binaryAnalysis';
import { RegionMapPanel } from './RegionMapPanel';

interface OverviewViewProps {
  files: AnalyzedFile[];
  readmeText: string;
  diff: BlockDiffResult | null;
  pairLabel: string;
  annotations: OffsetAnnotation[];
  savedRanges: SavedRangeBookmark[];
  patchRows?: PatchReportRow[];
  onRemoveAnnotation: (id: string) => void;
  onRemoveRange: (id: string) => void;
  onSelectFileAndNavigate: (fileId: string, section: NavSection) => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
  onNavigate: (section: NavSection) => void;
  onExportSnapshot: () => void;
  onTriggerImportSnapshot: () => void;
}

export function OverviewView({
  files,
  readmeText,
  diff,
  pairLabel,
  annotations,
  savedRanges,
  patchRows = [],
  onRemoveAnnotation,
  onRemoveRange,
  onSelectFileAndNavigate,
  onOpenOffsetInHex,
  onNavigate,
  onExportSnapshot,
  onTriggerImportSnapshot,
}: OverviewViewProps) {
  const otdFiles = files.filter((f) => f.name.toLowerCase().endsWith('.otd'));
  const totalBytes = files.reduce((sum, f) => sum + f.size, 0);

  const exportJsonReport = () => {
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
        chiSquareDf255: Number(f.chiSquare.statistic.toFixed(2)),
        chiSquareAssessment: f.chiSquare.assessment,
        uniqueByteValues: f.uniqueByteValues,
        nullBytePercent: Number(f.nullBytePercent.toFixed(2)),
        printableAsciiPercent: Number(f.asciiPercent.toFixed(2)),
        crc32: f.crc32Hex,
        adler32: f.adler32Hex,
        sha256: f.sha256,
        sha1: f.sha1,
        magicSignature: f.magicSignature,
        detectedFormat: f.detectedFormat,
      })),
      annotations,
      savedRanges,
      inMemoryPatches: patchRows.map((p) => ({
        file: p.fileName,
        offsetHex: `0x${toHex(p.offset, 4)}`,
        originalHex: `0x${toHex(p.originalByte)}`,
        patchedHex: `0x${toHex(p.newByte)}`,
        xorDeltaHex: `0x${toHex(p.xorDelta)}`,
      })),
    };
    downloadTextFile(
      'octoparse-experiment-forensic-report.json',
      JSON.stringify(report, null, 2),
      'application/json'
    );
  };

  const exportMarkdownReport = () => {
    const md = generateMarkdownReport(files, diff, annotations, savedRanges, patchRows);
    downloadTextFile(
      'octoparse-experiment-forensic-report.md',
      md,
      'text/markdown;charset=utf-8'
    );
  };

  const exportHtmlReport = () => {
    const html = generateHtmlReport(files, diff, annotations, savedRanges, patchRows);
    downloadTextFile(
      'octoparse-experiment-forensic-report.html',
      html,
      'text/html;charset=utf-8'
    );
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            IsmayilOfficial/Octoparse-Experiment · Binary Forensic Analysis
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Imported Repository Overview
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-600 dark:text-slate-400">
            This repository contains two proprietary encrypted Octoparse Desktop task files
            (<span className="font-mono text-slate-800 dark:text-slate-200">.otd</span>) and a
            single-line README, with no runnable web or backend code. Press{' '}
            <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] dark:border-slate-700 dark:bg-slate-800">
              Ctrl+K
            </kbd>{' '}
            to jump to any view, file, or hex offset.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onTriggerImportSnapshot}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Upload className="h-3.5 w-3.5" />
            Import Snapshot
          </button>
          <button
            type="button"
            onClick={onExportSnapshot}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Save Snapshot
          </button>
          <button
            type="button"
            onClick={exportMarkdownReport}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Markdown
          </button>
          <button
            type="button"
            onClick={exportJsonReport}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            JSON
          </button>
          <button
            type="button"
            onClick={exportHtmlReport}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Download className="h-3.5 w-3.5" />
            Export HTML
          </button>
        </div>
      </div>

      {/* Flat hairline summary strip */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Analyzed Files
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-slate-50">
            {files.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {otdFiles.length} .otd tasks · {files.length - otdFiles.length} other
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Total Size</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-slate-50">
            {totalBytes.toLocaleString()} B
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Raw imported assets</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Active Pair Prefix
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {diff ? `${diff.commonPrefixBytes} B` : '—'}
          </div>
          <div className="mt-1 truncate text-xs text-slate-500 dark:text-slate-400" title={pairLabel}>
            {pairLabel}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Payload Entropy
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-amber-700 tabular-nums dark:text-amber-400">
            {otdFiles.length
              ? `${(otdFiles.reduce((s, f) => s + f.entropy, 0) / otdFiles.length).toFixed(2)}`
              : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">bits/byte (max 8.00)</div>
        </div>
      </div>

      {/* File inventory table */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Analyzed Files &amp; Checksums
          </h2>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 transition-colors hover:text-blue-800 whitespace-nowrap dark:text-blue-400 dark:hover:text-blue-300"
            >
              Pattern Scanner
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate('heatmap')}
              className="text-xs font-medium text-slate-600 transition-colors hover:text-slate-900 whitespace-nowrap dark:text-slate-400 dark:hover:text-slate-100"
            >
              Heatmap
            </button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="px-5 py-2.5">File</th>
                <th className="px-3 py-2.5 text-right">Size</th>
                <th className="px-3 py-2.5 text-right">Entropy</th>
                <th className="px-3 py-2.5 text-right">Chi-Sq</th>
                <th className="px-3 py-2.5">CRC32</th>
                <th className="px-3 py-2.5">Adler-32</th>
                <th className="px-3 py-2.5">SHA-256</th>
                <th className="px-5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {files.map((file) => {
                const isOtd = file.name.toLowerCase().endsWith('.otd');
                return (
                  <tr
                    key={file.id}
                    className="transition-colors hover:bg-slate-50/80 dark:hover:bg-slate-800/50"
                  >
                    <td className="px-5 py-3">
                      <div className="flex items-center gap-2.5">
                        {isOtd ? (
                          <FileCode2 className="h-4 w-4 shrink-0 text-blue-700 dark:text-blue-400" />
                        ) : (
                          <FileText className="h-4 w-4 shrink-0 text-slate-400" />
                        )}
                        <div className="min-w-0">
                          <div className="truncate font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                            {file.name}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            {file.source === 'repository'
                              ? 'Imported from GitHub'
                              : 'Uploaded locally'}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-xs text-slate-800 tabular-nums whitespace-nowrap dark:text-slate-200">
                      {formatBytes(file.size)}
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-xs tabular-nums">
                      <span
                        className={
                          file.entropy > 7.5
                            ? 'font-medium text-amber-700 dark:text-amber-400'
                            : 'text-slate-700 dark:text-slate-300'
                        }
                      >
                        {file.entropy.toFixed(4)}
                      </span>
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-xs text-slate-700 tabular-nums dark:text-slate-300">
                      {file.chiSquare.statistic.toFixed(1)}
                    </td>
                    <td className="px-3 py-3 font-mono text-xs text-slate-800 tabular-nums dark:text-slate-200">
                      {file.crc32Hex}
                    </td>
                    <td className="px-3 py-3 font-mono text-xs text-slate-700 tabular-nums dark:text-slate-300">
                      {file.adler32Hex}
                    </td>
                    <td className="px-3 py-3 font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
                      <span title={file.sha256}>{file.sha256.slice(0, 12)}…</span>
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onSelectFileAndNavigate(file.id, 'hex')}
                          className="text-xs font-medium text-blue-700 transition-colors hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                        >
                          Hex
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadBytesFile(file.name, file.bytes)}
                          className="text-xs font-medium text-slate-600 transition-colors hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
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

      {/* Auto-Segmented Binary Region Map & Triage Summary */}
      <RegionMapPanel files={files} onOpenOffsetInHex={onOpenOffsetInHex} />

      {/* Persisted Offset Annotations */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Saved Offset Annotations ({annotations.length})
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('heatmap')}
            className="text-xs font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
          >
            Add from Heatmap
          </button>
        </div>
        {annotations.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No offset bookmarks saved yet. Click any block in the Entropy Heatmap, any byte in
            Hex &amp; Decoder, or any match in Pattern Scanner to pin notes here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[700px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <th className="px-5 py-2.5">File</th>
                  <th className="px-4 py-2.5">Offset</th>
                  <th className="px-4 py-2.5">Category</th>
                  <th className="px-4 py-2.5">Label</th>
                  <th className="px-4 py-2.5">Notes</th>
                  <th className="px-5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {annotations.map((entry) => {
                  const target = files.find((f) => f.name === entry.fileName);
                  return (
                    <tr
                      key={entry.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    >
                      <td className="px-5 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                        {entry.fileName}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-blue-700 tabular-nums dark:text-blue-400">
                        0x{toHex(entry.offset, 4)}
                      </td>
                      <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                        {entry.category}
                      </td>
                      <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                        {entry.label}
                      </td>
                      <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                        {entry.note || '—'}
                      </td>
                      <td className="px-5 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-3">
                          {target && (
                            <button
                              type="button"
                              onClick={() => onOpenOffsetInHex(target.id, entry.offset)}
                              className="font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                            >
                              Jump
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onRemoveAnnotation(entry.id)}
                            className="text-slate-400 hover:text-red-700 dark:hover:text-red-400"
                            aria-label={`Delete annotation ${entry.label}`}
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

      {/* Saved Named Byte Ranges */}
      {savedRanges.length > 0 && (
        <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Saved Byte Ranges ({savedRanges.length})
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('hex')}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
            >
              Open Hex &amp; Decoder
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <th className="px-5 py-2.5">Name</th>
                  <th className="px-4 py-2.5">File</th>
                  <th className="px-4 py-2.5">Slice</th>
                  <th className="px-4 py-2.5">CRC32</th>
                  <th className="px-4 py-2.5">Adler-32</th>
                  <th className="px-4 py-2.5 text-right">Entropy</th>
                  <th className="px-5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {savedRanges.map((entry) => {
                  const target = files.find((f) => f.name === entry.fileName);
                  return (
                    <tr
                      key={entry.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    >
                      <td className="px-5 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                        {entry.name}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                        {entry.fileName}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-amber-700 tabular-nums dark:text-amber-400">
                        0x{toHex(entry.startOffset, 4)}–0x{toHex(entry.endOffset, 4)} ({entry.length} B)
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                        {entry.crc32}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                        {entry.adler32}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-slate-700 tabular-nums dark:text-slate-300">
                        {entry.entropy.toFixed(3)}
                      </td>
                      <td className="px-5 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-3">
                          {target && (
                            <button
                              type="button"
                              onClick={() =>
                                onOpenOffsetInHex(target.id, entry.startOffset, entry.endOffset)
                              }
                              className="font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                            >
                              Select
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onRemoveRange(entry.id)}
                            className="text-slate-400 hover:text-red-700 dark:hover:text-red-400"
                            aria-label={`Delete saved range ${entry.name}`}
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
        </section>
      )}

      {/* Two-column editorial explanation */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Forensic Findings
          </h2>
          <dl className="mt-4 divide-y divide-slate-100 text-sm dark:divide-slate-800">
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Block alignment</dt>
              <dd className="text-right font-mono text-xs text-slate-800 tabular-nums dark:text-slate-200">
                4992 = 312 × 16 · 6832 = 427 × 16
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Common header</dt>
              <dd className="text-right text-xs text-slate-800 dark:text-slate-200">
                First <span className="font-mono tabular-nums">192 bytes</span> (0x0000–0x00BF)
                match byte-for-byte
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Uniformity test</dt>
              <dd className="text-right text-xs text-slate-800 dark:text-slate-200">
                Chi-square (df=255) near ~255 matches random/encrypted distribution
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Runtime compatibility</dt>
              <dd className="text-right text-xs text-slate-800 dark:text-slate-200">
                Requires Octoparse Desktop to decrypt and execute tasks
              </dd>
            </div>
          </dl>
        </section>

        <section className="border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              README.md Contents
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('workflows')}
              className="text-xs font-medium text-blue-700 transition-colors hover:text-blue-800 whitespace-nowrap dark:text-blue-400 dark:hover:text-blue-300"
            >
              View Reference Schemas
            </button>
          </div>
          <pre className="mt-4 overflow-x-auto border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-6 text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
            {readmeText || '# Octoparse-Experiment'}
          </pre>
          <p className="mt-3 text-xs leading-5 text-slate-500 dark:text-slate-400">
            Both <span className="font-mono">.otd</span> files remain unmodified in the repository
            root and can be downloaded directly above to open inside Octoparse Desktop.
          </p>
        </section>
      </div>
    </div>
  );
}
