import { useMemo, useState } from 'react';
import { Copy, Check, ArrowRight, Download } from 'lucide-react';
import type { AnalyzedFile } from '../types';
import {
  bytesToBase64,
  estimateRepeatingXorKeyLengths,
  parseXorKeyInput,
  rankSingleByteXorKeys,
  repeatingXorTransform,
  runCryptanalysis,
  sliceToPrintableAscii,
  tryDecodeBase64Text,
  xorTransform,
} from '../lib/cryptanalysis';
import { bytesToHexString, downloadBytesFile, toHex } from '../lib/binaryAnalysis';

interface CryptanalysisViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  onSelectFileId: (id: string) => void;
  onOpenOffsetInHex: (fileId: string, offset: number) => void;
}

export function CryptanalysisView({
  files,
  selectedFileId,
  onSelectFileId,
  onOpenOffsetInHex,
}: CryptanalysisViewProps) {
  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];

  const [sliceOffsetInput, setSliceOffsetInput] = useState('0x0000');
  const [sliceLength, setSliceLength] = useState(64);
  const [xorKey, setXorKey] = useState(0x42);
  const [copiedB64, setCopiedB64] = useState(false);

  const [repKeyMode, setRepKeyMode] = useState<'hex' | 'ascii'>('hex');
  const [repKeyInput, setRepKeyInput] = useState('41 D7 2D 70');
  const [repScope, setRepScope] = useState<'slice' | 'full'>('slice');

  const report = useMemo(() => {
    if (!activeFile) return null;
    return runCryptanalysis(activeFile.bytes, activeFile.byteHistogram);
  }, [activeFile]);

  const sliceStart = useMemo(() => {
    if (!activeFile) return 0;
    const cleaned = sliceOffsetInput.trim().toLowerCase();
    const parsed = cleaned.startsWith('0x') ? parseInt(cleaned, 16) : parseInt(cleaned, 10);
    if (Number.isNaN(parsed) || parsed < 0) return 0;
    return Math.min(Math.max(0, activeFile.size - 1), parsed);
  }, [sliceOffsetInput, activeFile]);

  const slice = useMemo(() => {
    if (!activeFile) return new Uint8Array();
    return activeFile.bytes.subarray(sliceStart, Math.min(activeFile.size, sliceStart + sliceLength));
  }, [activeFile, sliceStart, sliceLength]);

  const xorResult = useMemo(() => xorTransform(slice, xorKey), [slice, xorKey]);
  const topXorKeys = useMemo(() => rankSingleByteXorKeys(slice, 6), [slice]);
  const base64Encoded = useMemo(() => bytesToBase64(slice), [slice]);
  const base64DecodedAttempt = useMemo(() => tryDecodeBase64Text(slice), [slice]);

  const keyLengthCandidates = useMemo(
    () => (activeFile ? estimateRepeatingXorKeyLengths(activeFile.bytes, 2, 24) : []),
    [activeFile]
  );
  const parsedRepKey = useMemo(
    () => parseXorKeyInput(repKeyInput, repKeyMode),
    [repKeyInput, repKeyMode]
  );
  const repTargetSlice = useMemo(() => {
    if (!activeFile) return new Uint8Array();
    return repScope === 'full' ? activeFile.bytes : slice;
  }, [activeFile, repScope, slice]);
  const repDecoded = useMemo(
    () => repeatingXorTransform(repTargetSlice, parsedRepKey),
    [repTargetSlice, parsedRepKey]
  );

  const maxLagRate = useMemo(() => {
    if (!report) return 1;
    return Math.max(2, ...report.lagMatches.map((l) => l.matchRatePct));
  }, [report]);

  const copyBase64 = async () => {
    await navigator.clipboard.writeText(base64Encoded);
    setCopiedB64(true);
    window.setTimeout(() => setCopiedB64(false), 1400);
  };

  if (!activeFile || !report) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Structural &amp; Transform Diagnostics
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Cryptanalysis &amp; Slice Lab
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Test block alignment, ECB duplicate blocks, PKCS#7 padding, Index of Coincidence,
            autocorrelation lags, and single-byte XOR / Base64 previews on any slice.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label
            htmlFor="crypto-file-select"
            className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
          >
            Target File
          </label>
          <select
            id="crypto-file-select"
            value={activeFile.id}
            onChange={(e) => onSelectFileId(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            {files.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name} ({f.size.toLocaleString()} B)
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Diagnostic summary strip */}
      <div className="grid grid-cols-2 divide-y divide-slate-200 border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Index of Coincidence</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {report.indexOfCoincidence.toFixed(5)}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Random ≈ 0.00391
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Serial Correlation</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {report.serialCorrelation.toFixed(4)}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Near 0.00 = independent
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Duplicate 16B Blocks</div>
          <div
            className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
              report.duplicateBlocks16.length > 0
                ? 'text-amber-700 dark:text-amber-400'
                : 'text-blue-700 dark:text-blue-400'
            }`}
          >
            {report.duplicateBlocks16.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {report.duplicateBlocks8.length} duplicate 8B blocks
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Alignment (8 / 16 / 32)</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {report.mod8} / {report.mod16} / {report.mod32}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {report.mod16 === 0 ? 'AES 16-byte aligned' : 'Not 16-byte aligned'}
          </div>
        </div>
      </div>

      {/* Two-column checks: ECB/Padding + Autocorrelation lag chart */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-4 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              ECB Repeat &amp; Tail Padding Check
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {report.ecbRisk}
            </p>
          </div>

          <div className="space-y-2 border-t border-slate-100 pt-3 text-xs dark:border-slate-800">
            <div className="flex justify-between">
              <span className="text-slate-500 dark:text-slate-400">Tail padding status</span>
              <span className="font-medium text-slate-900 dark:text-slate-100">
                {report.padding.pkcs7Valid
                  ? `Valid PKCS#7 (${report.padding.pkcs7PadLength}B)`
                  : report.padding.trailingZeroCount >= 2
                    ? `Zero tail (${report.padding.trailingZeroCount}B)`
                    : 'Ciphertext / unpadded tail'}
              </span>
            </div>
            <p className="text-slate-600 dark:text-slate-400">{report.padding.summary}</p>
            <pre className="overflow-x-auto border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
              {report.padding.last16Hex || '— empty —'}
            </pre>
          </div>

          {report.duplicateBlocks16.length > 0 && (
            <div className="border-t border-slate-100 pt-3 dark:border-slate-800">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Repeated 16-Byte Blocks
              </div>
              <div className="mt-2 max-h-36 space-y-1.5 overflow-y-auto font-mono text-[11px]">
                {report.duplicateBlocks16.slice(0, 8).map((g) => (
                  <div
                    key={g.blockHex}
                    className="flex flex-wrap items-center justify-between gap-2 border border-slate-200 bg-slate-50 px-2.5 py-1.5 dark:border-slate-700 dark:bg-slate-950"
                  >
                    <span className="truncate text-slate-700 dark:text-slate-300">
                      {g.blockHex}
                    </span>
                    <button
                      type="button"
                      onClick={() => onOpenOffsetInHex(activeFile.id, g.offsets[0])}
                      className="text-blue-700 hover:text-blue-800 dark:text-blue-400"
                    >
                      {g.offsets.length}× ({g.offsets.map((o) => `0x${toHex(o, 4)}`).join(', ')})
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        <section className="border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Autocorrelation Lag Match Rate (1–32 Bytes)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Spikes above baseline reveal periodicity; uniform ciphertext stays near random chance.
              </p>
            </div>
            <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Dashed: 0.39% random
            </span>
          </div>

          <div className="relative mt-6 h-40">
            <div
              className="pointer-events-none absolute inset-x-0 border-t border-dashed border-slate-300 dark:border-slate-700"
              style={{ bottom: `${Math.min(90, (0.39 / maxLagRate) * 100) + 12}%` }}
            />
            <div className="flex h-full items-end gap-1 pb-6">
              {report.lagMatches.map((item) => {
                const heightPct = Math.min(100, (item.matchRatePct / maxLagRate) * 100);
                const isSpike = item.matchRatePct > 1.2;
                return (
                  <div
                    key={item.lag}
                    className="flex h-full flex-1 flex-col items-center justify-end"
                    title={`Lag ${item.lag}: ${item.matchRatePct.toFixed(2)}% matching bytes`}
                  >
                    <div
                      className={`w-full rounded-t-[2px] ${
                        isSpike
                          ? 'bg-amber-500 dark:bg-amber-400'
                          : 'bg-blue-600/80 dark:bg-blue-500/80'
                      }`}
                      style={{ height: `${Math.max(3, heightPct)}%` }}
                    />
                    {item.lag % 4 === 0 && (
                      <span className="mt-1 font-mono text-[9px] text-slate-400">{item.lag}</span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </div>

      {/* Single-byte XOR & Base64 Slice Preview */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Single-Byte XOR &amp; Base64 Slice Preview
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Inspect a raw byte slice, test any XOR key (0x00–0xFF), rank candidate keys by ASCII
              score, or encode/decode Base64.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1.5">
              <label
                htmlFor="slice-offset"
                className="text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                Offset
              </label>
              <input
                id="slice-offset"
                type="text"
                value={sliceOffsetInput}
                onChange={(e) => setSliceOffsetInput(e.target.value)}
                className="w-24 rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div className="flex items-center gap-1.5">
              <label
                htmlFor="slice-len"
                className="text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                Length
              </label>
              <select
                id="slice-len"
                value={sliceLength}
                onChange={(e) => setSliceLength(Number(e.target.value))}
                className="rounded-lg border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {[16, 32, 64, 128, 256].map((n) => (
                  <option key={n} value={n}>
                    {n} B
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              onClick={() => onOpenOffsetInHex(activeFile.id, sliceStart)}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300 whitespace-nowrap"
            >
              Hex View
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 divide-y divide-slate-200 dark:divide-slate-800 lg:grid-cols-2 lg:divide-x lg:divide-y-0">
          {/* Interactive XOR control */}
          <div className="space-y-4 p-5">
            <div className="flex items-center justify-between gap-3">
              <label
                htmlFor="xor-slider"
                className="text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                XOR Key:{' '}
                <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                  0x{toHex(xorKey)}
                </span>{' '}
                <span className="font-mono text-slate-500 dark:text-slate-400">({xorKey})</span>
              </label>
              <input
                id="xor-slider"
                type="range"
                min={0}
                max={255}
                value={xorKey}
                onChange={(e) => setXorKey(Number(e.target.value))}
                className="w-40 accent-blue-700 dark:accent-blue-500"
              />
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                XOR Decoded ASCII (0x{toHex(sliceStart, 4)}, {slice.length} B)
              </div>
              <pre className="mt-1 overflow-x-auto break-all whitespace-pre-wrap border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100">
                {sliceToPrintableAscii(xorResult)}
              </pre>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                XOR Decoded Hex
              </div>
              <pre className="mt-1 max-h-24 overflow-y-auto border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                {bytesToHexString(xorResult)}
              </pre>
            </div>

            <div>
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Base64 Encoded Slice
                </span>
                <button
                  type="button"
                  onClick={copyBase64}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400"
                >
                  {copiedB64 ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy
                    </>
                  )}
                </button>
              </div>
              <pre className="mt-1 max-h-20 overflow-y-auto break-all whitespace-pre-wrap border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
                {base64Encoded}
              </pre>
              <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
                Base64 decode attempt:{' '}
                <span className={base64DecodedAttempt.valid ? 'font-mono text-emerald-700 dark:text-emerald-400' : ''}>
                  {base64DecodedAttempt.text}
                </span>
              </p>
            </div>
          </div>

          {/* Ranked XOR candidates */}
          <div className="p-5">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Top Single-Byte XOR Key Candidates
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Click any candidate row to apply its key in the preview pane.
            </p>
            <div className="mt-3 overflow-x-auto border border-slate-200 dark:border-slate-800">
              <table className="w-full border-collapse font-mono text-xs tabular-nums">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                    <th className="px-3 py-2">Key</th>
                    <th className="px-3 py-2 text-right">ASCII %</th>
                    <th className="px-3 py-2">Preview</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {topXorKeys.map((cand) => (
                    <tr
                      key={cand.key}
                      onClick={() => setXorKey(cand.key)}
                      className={`cursor-pointer transition-colors ${
                        cand.key === xorKey
                          ? 'bg-blue-50 dark:bg-blue-950/40'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <td className="px-3 py-2 font-semibold text-blue-700 whitespace-nowrap dark:text-blue-400">
                        {cand.keyHex}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-700 whitespace-nowrap dark:text-slate-300">
                        {(cand.printableRatio * 100).toFixed(0)}%
                      </td>
                      <td className="max-w-[220px] truncate px-3 py-2 text-slate-800 dark:text-slate-200">
                        {cand.preview}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* Kasiski Key-Length Estimator & Repeating-Key XOR Lab */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Kasiski Key-Length Estimator &amp; Repeating-Key XOR
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Ranks candidate repeating XOR key lengths (2–24 bytes) by normalized Hamming distance,
              column IoC, and trigram repeat spacing. Click any candidate row to apply its recovered key.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setRepScope('slice')}
                className={`rounded-md px-2.5 py-1 transition-colors ${
                  repScope === 'slice'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Current Slice ({slice.length} B)
              </button>
              <button
                type="button"
                onClick={() => setRepScope('full')}
                className={`rounded-md px-2.5 py-1 transition-colors ${
                  repScope === 'full'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Full File
              </button>
            </div>
            <button
              type="button"
              disabled={parsedRepKey.length === 0 || repDecoded.length === 0}
              onClick={() =>
                downloadBytesFile(`${activeFile.name}.xor-decoded.bin`, repDecoded)
              }
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" />
              Save .bin
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 divide-y divide-slate-200 dark:divide-slate-800 lg:grid-cols-2 lg:divide-x lg:divide-y-0">
          {/* Candidate key-length table */}
          <div className="p-5">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Top Candidate Key Lengths (2–24 B)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              True repeating XOR exhibits low Hamming distance (&lt;3.0 bits/byte) and high column IoC (&gt;0.05).
            </p>
            <div className="mt-3 overflow-x-auto border border-slate-200 dark:border-slate-800">
              <table className="w-full border-collapse font-mono text-xs tabular-nums">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                    <th className="px-3 py-2">Len</th>
                    <th className="px-3 py-2 text-right">Hamming</th>
                    <th className="px-3 py-2 text-right">Col IoC</th>
                    <th className="px-3 py-2 text-right">Kasiski</th>
                    <th className="px-3 py-2">Recovered Key (Hex)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {keyLengthCandidates.map((cand) => (
                    <tr
                      key={cand.keyLength}
                      onClick={() => {
                        setRepKeyMode('hex');
                        setRepKeyInput(cand.guessedKeyHex);
                      }}
                      className="cursor-pointer transition-colors hover:bg-blue-50/60 dark:hover:bg-blue-950/40"
                    >
                      <td className="px-3 py-2 font-semibold text-blue-700 dark:text-blue-400">
                        {cand.keyLength} B
                      </td>
                      <td className="px-3 py-2 text-right text-slate-700 dark:text-slate-300">
                        {cand.normalizedHamming.toFixed(2)}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-700 dark:text-slate-300">
                        {cand.avgColumnIoC.toFixed(4)}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-500 dark:text-slate-400">
                        {cand.kasiskiHits}
                      </td>
                      <td className="max-w-[180px] truncate px-3 py-2 text-slate-800 dark:text-slate-200">
                        {cand.guessedKeyHex}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Interactive Repeating-Key XOR Tester */}
          <div className="space-y-3 p-5">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={repKeyMode}
                onChange={(e) => setRepKeyMode(e.target.value as 'hex' | 'ascii')}
                aria-label="Repeating XOR key format"
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="hex">Hex Key</option>
                <option value="ascii">ASCII Key</option>
              </select>
              <input
                type="text"
                value={repKeyInput}
                onChange={(e) => setRepKeyInput(e.target.value)}
                placeholder={repKeyMode === 'hex' ? '41 D7 2D 70' : 'secret-key'}
                className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {parsedRepKey.length} B
              </span>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Repeating XOR Output (ASCII preview, first 256 B)
              </div>
              <pre className="mt-1 max-h-28 overflow-y-auto break-all whitespace-pre-wrap border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100">
                {sliceToPrintableAscii(repDecoded.subarray(0, Math.min(256, repDecoded.length)))}
              </pre>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Repeating XOR Output (Hex, first 96 B)
              </div>
              <pre className="mt-1 max-h-24 overflow-y-auto border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                {bytesToHexString(repDecoded.subarray(0, Math.min(96, repDecoded.length)))}
              </pre>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
