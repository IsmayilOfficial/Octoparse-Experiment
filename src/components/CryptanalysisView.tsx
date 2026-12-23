import { useEffect, useMemo, useState } from 'react';
import {
  Copy,
  Check,
  ArrowRight,
  Download,
  ArrowUp,
  ArrowDown,
  Plus,
  Trash2,
} from 'lucide-react';
import type { AnalyzedFile, SavedRangeBookmark } from '../types';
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
import {
  bytesToHexString,
  computeCrc32Hex,
  computeEntropy,
  downloadBytesFile,
  toHex,
} from '../lib/binaryAnalysis';
import {
  RECIPES_STORAGE_KEY,
  RECIPE_PRESETS,
  TRANSFORM_OP_META,
  runTransformPipeline,
  type PipelineRunResult,
  type TransformOp,
  type TransformStep,
} from '../lib/transformPipeline';

interface CryptanalysisViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  savedRanges?: SavedRangeBookmark[];
  onSelectFileId: (id: string) => void;
  onOpenOffsetInHex: (fileId: string, offset: number) => void;
}

const DEFAULT_RECIPE_STEPS: TransformStep[] = [
  { id: 'step-default-1', op: 'xor', param: '42', enabled: true },
  { id: 'step-default-2', op: 'reverse', param: '', enabled: true },
];

function loadSavedRecipeSteps(): TransformStep[] {
  try {
    const raw = window.localStorage.getItem(RECIPES_STORAGE_KEY);
    if (!raw) return DEFAULT_RECIPE_STEPS;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return DEFAULT_RECIPE_STEPS;
    const valid = parsed.filter(
      (item): item is TransformStep =>
        item &&
        typeof item.id === 'string' &&
        typeof item.op === 'string' &&
        item.op in TRANSFORM_OP_META &&
        typeof item.param === 'string' &&
        typeof item.enabled === 'boolean'
    );
    return valid.length > 0 ? valid : DEFAULT_RECIPE_STEPS;
  } catch {
    return DEFAULT_RECIPE_STEPS;
  }
}

export function CryptanalysisView({
  files,
  selectedFileId,
  savedRanges = [],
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

  // Chained transform recipe lab state
  const [recipeSteps, setRecipeSteps] = useState<TransformStep[]>(() => loadSavedRecipeSteps());
  const [recipeSource, setRecipeSource] = useState<string>('slice');
  const [newStepOp, setNewStepOp] = useState<TransformOp>('xor');
  const [pipelineResult, setPipelineResult] = useState<PipelineRunResult | null>(null);
  const [pipelineRunning, setPipelineRunning] = useState(false);
  const [copiedRecipeMode, setCopiedRecipeMode] = useState<'hex' | 'ascii' | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(RECIPES_STORAGE_KEY, JSON.stringify(recipeSteps));
    } catch {
      // Ignore storage quota errors
    }
  }, [recipeSteps]);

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

  const fileSavedRanges = useMemo(
    () => (activeFile ? savedRanges.filter((r) => r.fileName === activeFile.name) : []),
    [savedRanges, activeFile]
  );

  const recipeInputBytes = useMemo(() => {
    if (!activeFile) return new Uint8Array();
    if (recipeSource === 'full') return activeFile.bytes;
    if (recipeSource.startsWith('range:')) {
      const rid = recipeSource.slice(6);
      const found = fileSavedRanges.find((r) => r.id === rid);
      if (found) {
        const s = Math.max(0, Math.min(activeFile.size - 1, found.startOffset));
        const e = Math.max(s, Math.min(activeFile.size - 1, found.endOffset));
        return activeFile.bytes.subarray(s, e + 1);
      }
    }
    return slice;
  }, [activeFile, recipeSource, fileSavedRanges, slice]);

  const recipeInputStats = useMemo(
    () => ({
      size: recipeInputBytes.length,
      entropy: computeEntropy(recipeInputBytes).entropy,
      crc32: computeCrc32Hex(recipeInputBytes),
    }),
    [recipeInputBytes]
  );

  useEffect(() => {
    let cancelled = false;
    setPipelineRunning(true);
    runTransformPipeline(recipeInputBytes, recipeSteps)
      .then((res) => {
        if (!cancelled) {
          setPipelineResult(res);
          setPipelineRunning(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setPipelineRunning(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [recipeInputBytes, recipeSteps]);

  const handleAddRecipeStep = () => {
    const meta = TRANSFORM_OP_META[newStepOp];
    setRecipeSteps((prev) => [
      ...prev,
      {
        id: `step-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        op: newStepOp,
        param: meta.defaultParam ?? '',
        enabled: true,
      },
    ]);
  };

  const handleApplyPreset = (presetId: string) => {
    const preset = RECIPE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setRecipeSteps(
      preset.steps.map((s, idx) => ({
        ...s,
        id: `preset-${preset.id}-${Date.now()}-${idx}`,
      }))
    );
  };

  const handleMoveRecipeStep = (index: number, delta: -1 | 1) => {
    setRecipeSteps((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.length) return prev;
      const copy = [...prev];
      const [item] = copy.splice(index, 1);
      copy.splice(target, 0, item);
      return copy;
    });
  };

  const handleCopyRecipeOutput = async (mode: 'hex' | 'ascii') => {
    if (!pipelineResult) return;
    const text =
      mode === 'hex'
        ? bytesToHexString(pipelineResult.output)
        : sliceToPrintableAscii(pipelineResult.output);
    await navigator.clipboard.writeText(text);
    setCopiedRecipeMode(mode);
    window.setTimeout(() => setCopiedRecipeMode(null), 1400);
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
              <pre className="mt-1 max-h-24 overflow-y-auto whitespace-pre-wrap break-words border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                {bytesToHexString(repDecoded.subarray(0, Math.min(96, repDecoded.length)))}
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* Chained Transform & Decoding Recipe Lab */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Chained Transform &amp; Decoding Recipe Lab
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Chain bitwise, byte-order, Base64, Hex, and zlib/deflate/gzip operations in sequence
              with live size, entropy, and CRC32 tracking.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2 lg:flex-nowrap">
            <select
              value={recipeSource}
              onChange={(e) => setRecipeSource(e.target.value)}
              aria-label="Recipe input source"
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="slice">
                Current Slice (0x{toHex(sliceStart, 4)}, {slice.length} B)
              </option>
              <option value="full">
                Full File ({activeFile.size.toLocaleString()} B)
              </option>
              {fileSavedRanges.map((r) => (
                <option key={r.id} value={`range:${r.id}`}>
                  ★ {r.name} (0x{toHex(r.startOffset, 4)}–0x{toHex(r.endOffset, 4)})
                </option>
              ))}
            </select>

            <button
              type="button"
              disabled={!pipelineResult || pipelineResult.output.length === 0}
              onClick={() =>
                pipelineResult &&
                downloadBytesFile(`${activeFile.name}.recipe-output.bin`, pipelineResult.output)
              }
              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" />
              Save Output .bin
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 divide-y divide-slate-200 dark:divide-slate-800 lg:grid-cols-2 lg:divide-x lg:divide-y-0">
          {/* Left column: Recipe builder + presets */}
          <div className="space-y-3 p-5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Presets:
              </span>
              {RECIPE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleApplyPreset(preset.id)}
                  className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10.5px] text-slate-700 transition-colors hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-blue-700 dark:hover:bg-blue-950/40 dark:hover:text-blue-300"
                >
                  {preset.name}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <select
                value={newStepOp}
                onChange={(e) => setNewStepOp(e.target.value as TransformOp)}
                aria-label="Operation to add"
                className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {(Object.keys(TRANSFORM_OP_META) as TransformOp[]).map((op) => (
                  <option key={op} value={op}>
                    {TRANSFORM_OP_META[op].label}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={handleAddRecipeStep}
                className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Step
              </button>
            </div>

            {recipeSteps.length === 0 ? (
              <div className="border border-dashed border-slate-300 p-4 text-center text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
                No steps configured. Add an operation or click a preset above.
              </div>
            ) : (
              <div className="space-y-2">
                {recipeSteps.map((step, idx) => {
                  const meta = TRANSFORM_OP_META[step.op];
                  const stepResult = pipelineResult?.steps.find((s) => s.stepId === step.id);
                  return (
                    <div
                      key={step.id}
                      className={`border p-2.5 text-xs transition-colors ${
                        stepResult?.error
                          ? 'border-rose-300 bg-rose-50/50 dark:border-rose-800 dark:bg-rose-950/25'
                          : step.enabled
                            ? 'border-slate-200 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/60'
                            : 'border-slate-200/70 bg-slate-50/30 opacity-60 dark:border-slate-800/60 dark:bg-slate-950/30'
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="checkbox"
                          checked={step.enabled}
                          onChange={(e) =>
                            setRecipeSteps((prev) =>
                              prev.map((item) =>
                                item.id === step.id
                                  ? { ...item, enabled: e.target.checked }
                                  : item
                              )
                            )
                          }
                          aria-label={`Enable step ${idx + 1}: ${meta.label}`}
                          className="h-3.5 w-3.5 rounded border-slate-300 accent-blue-700"
                        />
                        <span className="font-mono text-[10.5px] font-semibold text-slate-400">
                          {idx + 1}.
                        </span>
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {meta.label}
                        </span>
                        {meta.needsParam && (
                          <input
                            type="text"
                            value={step.param}
                            onChange={(e) =>
                              setRecipeSteps((prev) =>
                                prev.map((item) =>
                                  item.id === step.id
                                    ? { ...item, param: e.target.value }
                                    : item
                                )
                              )
                            }
                            placeholder={meta.placeholder}
                            className="w-24 rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                          />
                        )}
                        <div className="ml-auto flex items-center gap-0.5">
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => handleMoveRecipeStep(idx, -1)}
                            className="rounded p-1 text-slate-500 hover:bg-slate-200 hover:text-slate-900 disabled:opacity-30 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                            title="Move step up"
                            aria-label="Move step up"
                          >
                            <ArrowUp className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={idx === recipeSteps.length - 1}
                            onClick={() => handleMoveRecipeStep(idx, 1)}
                            className="rounded p-1 text-slate-500 hover:bg-slate-200 hover:text-slate-900 disabled:opacity-30 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                            title="Move step down"
                            aria-label="Move step down"
                          >
                            <ArrowDown className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setRecipeSteps((prev) => prev.filter((item) => item.id !== step.id))
                            }
                            className="rounded p-1 text-slate-400 hover:bg-rose-100 hover:text-rose-700 dark:hover:bg-rose-950/60 dark:hover:text-rose-400"
                            title="Remove step"
                            aria-label="Remove step"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      {stepResult && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-3 pl-6 font-mono text-[10.5px] tabular-nums text-slate-500 dark:text-slate-400">
                          {stepResult.error ? (
                            <span className="font-sans text-rose-700 dark:text-rose-400">
                              {stepResult.error}
                            </span>
                          ) : (
                            <>
                              <span>
                                {stepResult.inputSize} → {stepResult.outputSize} B
                              </span>
                              <span>H: {stepResult.entropy.toFixed(3)} b/B</span>
                              <span>CRC: {stepResult.crc32}</span>
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 font-mono text-[11px] tabular-nums text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <span>
                Input: {recipeInputStats.size} B · H {recipeInputStats.entropy.toFixed(3)} · CRC{' '}
                {recipeInputStats.crc32}
              </span>
              {pipelineRunning && <span className="font-sans text-blue-600">Running…</span>}
            </div>
          </div>

          {/* Right column: Final output previews */}
          <div className="space-y-3 p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Pipeline Output{' '}
                {pipelineResult && (
                  <span className="font-mono font-normal text-slate-500 dark:text-slate-400">
                    ({pipelineResult.output.length.toLocaleString()} B
                    {pipelineResult.hasError ? ' · stopped on error' : ''})
                  </span>
                )}
              </h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!pipelineResult || pipelineResult.output.length === 0}
                  onClick={() => handleCopyRecipeOutput('ascii')}
                  className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  {copiedRecipeMode === 'ascii' ? (
                    <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  Copy ASCII
                </button>
                <button
                  type="button"
                  disabled={!pipelineResult || pipelineResult.output.length === 0}
                  onClick={() => handleCopyRecipeOutput('hex')}
                  className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  {copiedRecipeMode === 'hex' ? (
                    <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  Copy Hex
                </button>
              </div>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Output ASCII Preview (first 256 B)
              </div>
              <pre className="mt-1 max-h-28 overflow-y-auto break-all whitespace-pre-wrap border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100">
                {pipelineResult
                  ? sliceToPrintableAscii(
                      pipelineResult.output.subarray(0, Math.min(256, pipelineResult.output.length))
                    )
                  : '—'}
              </pre>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Output Hex Preview (first 128 B)
              </div>
              <pre className="mt-1 max-h-28 overflow-y-auto whitespace-pre-wrap break-words border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                {pipelineResult
                  ? bytesToHexString(
                      pipelineResult.output.subarray(0, Math.min(128, pipelineResult.output.length))
                    )
                  : '—'}
              </pre>
            </div>

            {pipelineResult && pipelineResult.steps.length > 0 && (
              <div>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Step-by-Step Readout
                </div>
                <div className="mt-1 overflow-x-auto border border-slate-200 dark:border-slate-800">
                  <table className="w-full border-collapse font-mono text-[11px] tabular-nums">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50 text-left text-[10px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                        <th className="px-2.5 py-1.5">Step</th>
                        <th className="px-2.5 py-1.5 text-right">Size Δ</th>
                        <th className="px-2.5 py-1.5 text-right">Entropy</th>
                        <th className="px-2.5 py-1.5 text-right">CRC32</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {pipelineResult.steps.map((s, idx) => (
                        <tr key={s.stepId}>
                          <td className="px-2.5 py-1 text-slate-800 dark:text-slate-200">
                            {idx + 1}. {s.label}
                          </td>
                          <td
                            className={`px-2.5 py-1 text-right ${
                              s.error
                                ? 'text-rose-600 dark:text-rose-400'
                                : 'text-slate-600 dark:text-slate-400'
                            }`}
                          >
                            {s.error ? 'ERR' : `${s.inputSize}→${s.outputSize}`}
                          </td>
                          <td className="px-2.5 py-1 text-right text-slate-700 dark:text-slate-300">
                            {s.entropy.toFixed(3)}
                          </td>
                          <td className="px-2.5 py-1 text-right text-slate-500 dark:text-slate-400">
                            {s.crc32}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
