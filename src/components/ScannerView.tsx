import { useMemo, useState } from 'react';
import {
  Plus,
  Trash2,
  Download,
  BookmarkPlus,
  ArrowRight,
  RotateCcw,
  PackageSearch,
  Play,
  Search,
  X,
} from 'lucide-react';
import type { AnalyzedFile, OffsetAnnotation, PatternMatch, PatternRule } from '../types';
import {
  DEFAULT_PATTERN_RULES,
  compilePatternRule,
  scanFileWithQuickQuery,
  scanFileWithRule,
  type QuickSearchMode,
} from '../lib/scanner';
import {
  probeDecompress,
  scanEmbeddedSignatures,
  sweepDeflateProbe,
  type CarvedSignatureHit,
  type CompressionFormat,
  type InflateProbeResult,
} from '../lib/signatureCarver';
import { downloadBytesFile, downloadTextFile, escapeCsvCell, toHex } from '../lib/binaryAnalysis';

interface ScannerViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  onSelectFileId: (id: string) => void;
  rules: PatternRule[];
  onChangeRules: (next: PatternRule[]) => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
  onAddAnnotation: (entry: Omit<OffsetAnnotation, 'id' | 'createdAt'>) => void;
}

export function ScannerView({
  files,
  selectedFileId,
  onSelectFileId,
  rules,
  onChangeRules,
  onOpenOffsetInHex,
  onAddAnnotation,
}: ScannerViewProps) {
  const [scope, setScope] = useState<'all' | 'selected'>('all');
  const [newName, setNewName] = useState('');
  const [newMode, setNewMode] = useState<'hex' | 'ascii' | 'regex'>('hex');
  const [newPattern, setNewPattern] = useState('');
  const [newCaseSensitive, setNewCaseSensitive] = useState(false);
  const [newDesc, setNewDesc] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const [probeOffsetInput, setProbeOffsetInput] = useState('0x0000');
  const [probeFormat, setProbeFormat] = useState<CompressionFormat>('deflate');
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeResult, setProbeResult] = useState<InflateProbeResult | null>(null);
  const [sweepHits, setSweepHits] = useState<InflateProbeResult[] | null>(null);

  // Dedicated ad-hoc Regex / Hex Wildcard / ASCII search state
  const [quickMode, setQuickMode] = useState<QuickSearchMode>('hex');
  const [quickQuery, setQuickQuery] = useState('41 D7 ?? 70');
  const [quickCaseSensitive, setQuickCaseSensitive] = useState(false);
  const [activeQuick, setActiveQuick] = useState<{
    mode: QuickSearchMode;
    query: string;
    caseSensitive: boolean;
  } | null>(null);

  const activeFile = useMemo(
    () => files.find((f) => f.id === selectedFileId) ?? files[0] ?? null,
    [files, selectedFileId]
  );

  const targetFiles = useMemo(() => {
    if (scope === 'all') return files;
    return activeFile ? [activeFile] : [];
  }, [files, scope, activeFile]);

  const carvedHits = useMemo<CarvedSignatureHit[]>(() => {
    const all: CarvedSignatureHit[] = [];
    for (const file of targetFiles) {
      all.push(...scanEmbeddedSignatures(file, 40));
    }
    return all;
  }, [targetFiles]);

  const runProbeAt = async (file: AnalyzedFile, offset: number, format: CompressionFormat) => {
    setProbeLoading(true);
    setSweepHits(null);
    setProbeOffsetInput(`0x${toHex(offset, 4)}`);
    setProbeFormat(format);
    const res = await probeDecompress(file.bytes, offset, format);
    setProbeResult(res);
    setProbeLoading(false);
  };

  const handleManualProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFile) return;
    const raw = probeOffsetInput.trim().toLowerCase();
    const parsed = raw.startsWith('0x') ? parseInt(raw, 16) : parseInt(raw, 10);
    if (Number.isNaN(parsed) || parsed < 0 || parsed >= activeFile.size) {
      setProbeResult({
        ok: false,
        offset: 0,
        format: probeFormat,
        outputSize: 0,
        ratioLabel: '—',
        asciiPreview: '',
        hexPreview: '',
        error: `Offset must be between 0x0000 and 0x${toHex(Math.max(0, activeFile.size - 1), 4)}.`,
      });
      return;
    }
    await runProbeAt(activeFile, parsed, probeFormat);
  };

  const handleSweepCompressed = async () => {
    if (!activeFile) return;
    setProbeLoading(true);
    setProbeResult(null);
    const hits = carvedHits
      .filter((h) => h.fileId === activeFile.id && h.probeFormat === probeFormat)
      .map((h) => h.offset);
    const candidates =
      hits.length > 0
        ? hits
        : Array.from({ length: Math.min(64, Math.ceil(activeFile.size / 16)) }, (_, i) => i * 16);
    const found = await sweepDeflateProbe(activeFile.bytes, candidates, probeFormat);
    setSweepHits(found);
    setProbeLoading(false);
  };

  const handleCarveSignature = (hit: CarvedSignatureHit) => {
    const file = files.find((f) => f.id === hit.fileId);
    if (!file) return;
    const end =
      hit.estimatedEndOffset !== undefined
        ? hit.estimatedEndOffset + 1
        : Math.min(file.bytes.length, hit.offset + 512);
    downloadBytesFile(
      `${file.name}.0x${toHex(hit.offset, 4)}.${hit.ext}`,
      file.bytes.subarray(hit.offset, end)
    );
  };

  const quickSearchResult = useMemo(() => {
    if (!activeQuick || !activeQuick.query.trim()) {
      return { matches: [] as PatternMatch[], error: undefined as string | undefined, truncated: false };
    }
    const allMatches: PatternMatch[] = [];
    let firstError: string | undefined;
    let truncated = false;
    for (const file of targetFiles) {
      const res = scanFileWithQuickQuery(
        file,
        activeQuick.mode,
        activeQuick.query,
        activeQuick.caseSensitive,
        100
      );
      if (res.error && !firstError) firstError = res.error;
      if (res.truncated) truncated = true;
      allMatches.push(...res.matches);
    }
    return { matches: allMatches, error: firstError, truncated };
  }, [activeQuick, targetFiles]);

  const handleQuickSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickQuery.trim()) {
      setActiveQuick(null);
      return;
    }
    setActiveQuick({
      mode: quickMode,
      query: quickQuery,
      caseSensitive: quickCaseSensitive,
    });
  };

  const handleApplyQuickPreset = (mode: QuickSearchMode, query: string) => {
    setQuickMode(mode);
    setQuickQuery(query);
    setActiveQuick({ mode, query, caseSensitive: quickCaseSensitive });
  };

  const handlePromoteQuickToRule = () => {
    if (!quickQuery.trim()) return;
    const compiled = compilePatternRule({ mode: quickMode, pattern: quickQuery });
    if (compiled.error) {
      setActiveQuick({ mode: quickMode, query: quickQuery, caseSensitive: quickCaseSensitive });
      return;
    }
    const label = quickMode === 'regex' ? 'REGEX' : quickMode.toUpperCase();
    const rule: PatternRule = {
      id: `custom-${Date.now()}`,
      name: `${label}: ${quickQuery.trim().slice(0, 24)}`,
      mode: quickMode,
      pattern: quickQuery.trim(),
      caseSensitive: quickCaseSensitive,
      description:
        quickMode === 'regex'
          ? 'Saved raw-byte regex from Quick Search'
          : 'Saved from Quick Search',
      enabled: true,
      isBuiltIn: false,
    };
    onChangeRules([rule, ...rules]);
  };

  const exportQuickCsv = () => {
    const header = 'mode,query,file,offset_hex,offset_dec,length,matched_hex,context_ascii';
    const rows = quickSearchResult.matches.map((m) =>
      [
        escapeCsvCell(activeQuick?.mode ?? quickMode),
        escapeCsvCell(activeQuick?.query ?? quickQuery),
        escapeCsvCell(m.fileName),
        `0x${toHex(m.offset, 4)}`,
        m.offset,
        m.length,
        escapeCsvCell(m.matchedHex),
        escapeCsvCell(m.contextAscii),
      ].join(',')
    );
    downloadTextFile(
      'octoparse-quick-search-matches.csv',
      [header, ...rows].join('\n'),
      'text/csv;charset=utf-8'
    );
  };

  const { matches, errorsByRule } = useMemo(() => {
    const allMatches: PatternMatch[] = [];
    const errors = new Map<string, string>();
    for (const rule of rules) {
      if (!rule.enabled) continue;
      for (const file of targetFiles) {
        const res = scanFileWithRule(file, rule, 100);
        if (res.error) errors.set(rule.id, res.error);
        allMatches.push(...res.matches);
      }
    }
    return { matches: allMatches, errorsByRule: errors };
  }, [rules, targetFiles]);

  const handleToggleRule = (id: string) => {
    onChangeRules(rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  };

  const handleDeleteRule = (id: string) => {
    onChangeRules(rules.filter((r) => r.id !== id));
  };

  const handleResetRules = () => {
    onChangeRules(DEFAULT_PATTERN_RULES);
  };

  const handleAddRule = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!newName.trim()) {
      setFormError('Rule name is required.');
      return;
    }
    const compiled = compilePatternRule({ mode: newMode, pattern: newPattern });
    if (compiled.error) {
      setFormError(compiled.error);
      return;
    }
    const rule: PatternRule = {
      id: `custom-${Date.now()}`,
      name: newName.trim(),
      mode: newMode,
      pattern: newPattern.trim(),
      caseSensitive: newCaseSensitive,
      description: newDesc.trim() || 'Custom user rule',
      enabled: true,
      isBuiltIn: false,
    };
    onChangeRules([rule, ...rules]);
    setNewName('');
    setNewPattern('');
    setNewDesc('');
  };

  const exportMatchesCsv = () => {
    const header = 'rule_name,file,offset_hex,offset_dec,length,matched_hex,context_ascii';
    const rows = matches.map((m) =>
      [
        escapeCsvCell(m.ruleName),
        escapeCsvCell(m.fileName),
        `0x${toHex(m.offset, 4)}`,
        m.offset,
        m.length,
        escapeCsvCell(m.matchedHex),
        escapeCsvCell(m.contextAscii),
      ].join(',')
    );
    downloadTextFile(
      'octoparse-pattern-matches.csv',
      [header, ...rows].join('\n'),
      'text/csv;charset=utf-8'
    );
  };

  const enabledCount = rules.filter((r) => r.enabled).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Signature &amp; Wildcard Search
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Pattern Scanner
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Search arbitrary byte sequences with raw-byte regular expressions, hex masks with{' '}
            <span className="font-mono">??</span> / nibble wildcards (e.g.{' '}
            <span className="font-mono">4?</span>), or ASCII literals. Custom rules persist in{' '}
            <span className="font-mono">localStorage</span>.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg bg-slate-200/80 p-1 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setScope('all')}
              className={`rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                scope === 'all'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              All Files ({files.length})
            </button>
            <button
              type="button"
              onClick={() => setScope('selected')}
              className={`rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                scope === 'selected'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Active File
            </button>
          </div>
          {scope === 'selected' && (
            <select
              value={selectedFileId}
              onChange={(e) => onSelectFileId(e.target.value)}
              aria-label="Target file for scan"
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            >
              {files.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            onClick={exportMatchesCsv}
            disabled={matches.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {/* Summary metrics */}
      <div className="grid grid-cols-3 divide-x divide-slate-200 border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Active Rules</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {enabledCount} / {rules.length}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Scanned Files</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {targetFiles.length}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Matches</div>
          <div className="mt-1 font-mono text-xl font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {matches.length}
          </div>
        </div>
      </div>

      {/* Dedicated Regex & Custom Hex Wildcard Search */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="space-y-3 p-5">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Quick Regex &amp; Hex Wildcard Search
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Run ad-hoc raw-byte regex (<span className="font-mono">\x41\xD7.\x70</span>), hex
                wildcard masks (<span className="font-mono">41 D7 ?? 7?</span>), or ASCII queries
                across the selected scope.
              </p>
            </div>
            <div className="inline-flex shrink-0 rounded-lg bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800">
              {(
                [
                  ['hex', 'Hex Wildcard'],
                  ['regex', 'Regex'],
                  ['ascii', 'ASCII'],
                ] as const
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setQuickMode(mode)}
                  className={`rounded-md px-2.5 py-1 transition-colors whitespace-nowrap ${
                    quickMode === mode
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={handleQuickSearchSubmit} className="flex flex-col gap-2 sm:flex-row">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={quickQuery}
                onChange={(e) => setQuickQuery(e.target.value)}
                aria-label="Quick byte search query"
                placeholder={
                  quickMode === 'hex'
                    ? 'e.g. 41 D7 ?? 70 3? ?? 2D  or  41D7??70'
                    : quickMode === 'regex'
                      ? 'e.g. \\x41\\xD7.{2}\\x3F  or  [\\x20-\\x7E]{5,}'
                      : 'e.g. Octoparse'
                }
                className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-8 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
              {quickQuery && (
                <button
                  type="button"
                  onClick={() => {
                    setQuickQuery('');
                    setActiveQuick(null);
                  }}
                  aria-label="Clear search query"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {quickMode !== 'hex' && (
              <label className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs text-slate-700 whitespace-nowrap dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={quickCaseSensitive}
                  onChange={(e) => setQuickCaseSensitive(e.target.checked)}
                  className="h-3.5 w-3.5 accent-blue-700"
                />
                Case sensitive
              </label>
            )}

            <button
              type="submit"
              className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg bg-blue-700 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <Search className="h-3.5 w-3.5" />
              Search
            </button>

            <button
              type="button"
              onClick={handlePromoteQuickToRule}
              disabled={!quickQuery.trim()}
              className="inline-flex shrink-0 items-center justify-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <Plus className="h-3.5 w-3.5" />
              Save Rule
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="text-slate-500 dark:text-slate-400">Examples:</span>
            {quickMode === 'hex' &&
              ['41 D7 ?? 70', '4? D7 ?? 7?', '00 00 ?? ??', '1F 8B 08'].map((ex) => (
                <button
                  key={ex}
                  type="button"
                  onClick={() => handleApplyQuickPreset('hex', ex)}
                  className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10.5px] text-slate-700 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-blue-700 dark:hover:bg-blue-950/40"
                >
                  {ex}
                </button>
              ))}
            {quickMode === 'regex' &&
              ['\\x41\\xD7.{2}\\x3F', '[\\x20-\\x7E]{6,}', '[\\x00]{4,}', '\\x2D\\x70.'].map(
                (ex) => (
                  <button
                    key={ex}
                    type="button"
                    onClick={() => handleApplyQuickPreset('regex', ex)}
                    className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10.5px] text-slate-700 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-blue-700 dark:hover:bg-blue-950/40"
                  >
                    {ex}
                  </button>
                )
              )}
            {quickMode === 'ascii' &&
              ['http', '<?xml', 'SQLite'].map((ex) => (
                <button
                  key={ex}
                  type="button"
                  onClick={() => handleApplyQuickPreset('ascii', ex)}
                  className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10.5px] text-slate-700 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:border-blue-700 dark:hover:bg-blue-950/40"
                >
                  {ex}
                </button>
              ))}
          </div>
        </div>

        {activeQuick && (
          <div className="border-t border-slate-200 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-50/70 px-5 py-2.5 text-xs dark:bg-slate-950/60">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Quick Search Results ({quickSearchResult.matches.length})
                </span>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {activeQuick.mode.toUpperCase()}: {activeQuick.query}
                </span>
                {quickSearchResult.truncated && (
                  <span className="text-[11px] text-amber-700 dark:text-amber-400">
                    (scan capped)
                  </span>
                )}
              </div>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  disabled={quickSearchResult.matches.length === 0}
                  onClick={exportQuickCsv}
                  className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 disabled:opacity-40 dark:text-blue-400"
                >
                  <Download className="h-3 w-3" />
                  CSV
                </button>
                <button
                  type="button"
                  onClick={() => setActiveQuick(null)}
                  className="text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
            </div>

            {quickSearchResult.error && (
              <div className="border-t border-rose-200 bg-rose-50 px-5 py-2.5 text-xs font-medium text-rose-700 dark:border-rose-900/60 dark:bg-rose-950/30 dark:text-rose-300">
                {quickSearchResult.error}
              </div>
            )}

            {quickSearchResult.matches.length === 0 ? (
              !quickSearchResult.error && (
                <div className="px-5 py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                  No byte sequences matched{' '}
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    {activeQuick.query}
                  </span>{' '}
                  in the scanned files.
                </div>
              )
            ) : (
              <div className="max-h-72 overflow-auto">
                <table className="w-full min-w-[720px] border-collapse text-left text-xs">
                  <thead className="sticky top-0 bg-slate-50 dark:bg-slate-950">
                    <tr className="border-b border-slate-200 font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                      <th className="px-5 py-2">File</th>
                      <th className="px-4 py-2">Offset</th>
                      <th className="px-4 py-2">Len</th>
                      <th className="px-4 py-2">Matched Hex</th>
                      <th className="px-4 py-2">Context ASCII</th>
                      <th className="px-5 py-2 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                    {quickSearchResult.matches.map((m, idx) => (
                      <tr
                        key={`${m.fileId}-${m.offset}-${idx}`}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                      >
                        <td className="px-5 py-2 font-mono text-slate-700 dark:text-slate-300">
                          {m.fileName}
                        </td>
                        <td className="px-4 py-2 font-mono text-blue-700 tabular-nums dark:text-blue-400">
                          0x{toHex(m.offset, 4)}
                        </td>
                        <td className="px-4 py-2 font-mono text-slate-500 tabular-nums dark:text-slate-400">
                          {m.length} B
                        </td>
                        <td className="px-4 py-2 font-mono text-slate-800 dark:text-slate-200">
                          {m.matchedHex}
                        </td>
                        <td className="px-4 py-2 font-mono text-slate-500 dark:text-slate-400">
                          {m.contextAscii}
                        </td>
                        <td className="px-5 py-2 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-3">
                            <button
                              type="button"
                              onClick={() =>
                                onAddAnnotation({
                                  fileName: m.fileName,
                                  offset: m.offset,
                                  label: `${activeQuick.mode.toUpperCase()} match`,
                                  category: 'Anomaly',
                                  note: `Query "${activeQuick.query}" matched ${m.matchedHex}`,
                                })
                              }
                              className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                            >
                              <BookmarkPlus className="h-3.5 w-3.5" />
                              Pin
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                onOpenOffsetInHex(
                                  m.fileId,
                                  m.offset,
                                  m.offset + Math.max(1, m.length) - 1
                                )
                              }
                              className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                            >
                              Hex
                              <ArrowRight className="h-3 w-3" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Compact Embedded Signature Carving & Zlib Inflate Probe */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <section className="flex flex-col border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <PackageSearch className="h-4 w-4 text-blue-700 dark:text-blue-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Embedded Signatures &amp; Carver ({carvedHits.length})
              </h2>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              Detects ZIP · Gzip · Zlib (RFC 1950) · PNG · JPEG · PDF · SQLite · ELF · XML headers
            </p>
          </div>
          {carvedHits.length === 0 ? (
            <div className="px-5 py-7 text-center text-xs text-slate-500 dark:text-slate-400">
              No known embedded file or RFC 1950 zlib stream headers detected in the scanned
              files—consistent with encrypted payloads.
            </div>
          ) : (
            <div className="max-h-60 overflow-y-auto divide-y divide-slate-100 text-xs dark:divide-slate-800">
              {carvedHits.map((hit) => (
                <div
                  key={hit.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {hit.label}
                      </span>
                      <span className="font-mono text-blue-700 tabular-nums dark:text-blue-400">
                        0x{toHex(hit.offset, 4)}
                      </span>
                      {hit.estimatedEndOffset !== undefined && (
                        <span className="font-mono text-[10px] text-emerald-700 dark:text-emerald-400">
                          → 0x{toHex(hit.estimatedEndOffset, 4)}
                        </span>
                      )}
                    </div>
                    <div className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {hit.fileName} · {hit.hexPreview}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {hit.probeFormat && (
                      <button
                        type="button"
                        onClick={() => {
                          const f = files.find((item) => item.id === hit.fileId);
                          if (f) {
                            onSelectFileId(f.id);
                            void runProbeAt(f, hit.offset, hit.probeFormat!);
                          }
                        }}
                        className="rounded border border-blue-200 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300"
                      >
                        Probe
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => handleCarveSignature(hit)}
                      className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                    >
                      Carve
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onOpenOffsetInHex(
                          hit.fileId,
                          hit.offset,
                          hit.estimatedEndOffset ?? hit.offset + hit.length - 1
                        )
                      }
                      className="font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400"
                    >
                      Hex
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="flex flex-col space-y-3 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Zlib / Deflate / Gzip Inflate Probe
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Test whether{' '}
              <span className="font-mono text-slate-700 dark:text-slate-300">
                {activeFile?.name ?? 'active file'}
              </span>{' '}
              contains a valid compressed stream starting at any offset (2 MB safety cap).
            </p>
          </div>
          <form onSubmit={handleManualProbe} className="flex flex-wrap items-center gap-2">
            <select
              value={probeFormat}
              onChange={(e) => setProbeFormat(e.target.value as CompressionFormat)}
              aria-label="Decompression stream format"
              className="rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="deflate">zlib (deflate)</option>
              <option value="deflate-raw">raw deflate</option>
              <option value="gzip">gzip</option>
            </select>
            <input
              type="text"
              value={probeOffsetInput}
              onChange={(e) => setProbeOffsetInput(e.target.value)}
              placeholder="0x0000"
              aria-label="Inflate probe offset"
              className="w-24 rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={probeLoading || !activeFile}
              className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <Play className="h-3 w-3" />
              {probeLoading ? 'Probing…' : 'Inflate'}
            </button>
            <button
              type="button"
              disabled={probeLoading || !activeFile}
              onClick={() => void handleSweepCompressed()}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Sweep Offsets
            </button>
          </form>

          {probeResult && (
            <div
              className={`space-y-2 border p-3 text-xs ${
                probeResult.ok
                  ? 'border-emerald-200 bg-emerald-50/70 dark:border-emerald-900/60 dark:bg-emerald-950/30'
                  : 'border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/60'
              }`}
            >
              {probeResult.ok ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-emerald-800 dark:text-emerald-300">
                      Valid {probeResult.format} stream at 0x{toHex(probeResult.offset, 4)} ·{' '}
                      {probeResult.ratioLabel}
                    </span>
                    {probeResult.outputBytes && activeFile && (
                      <button
                        type="button"
                        onClick={() =>
                          downloadBytesFile(
                            `${activeFile.name}.0x${toHex(probeResult.offset, 4)}.inflated.bin`,
                            probeResult.outputBytes!
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-white px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:border-emerald-700 dark:bg-slate-900 dark:text-emerald-300"
                      >
                        <Download className="h-3 w-3" />
                        Save .bin
                      </button>
                    )}
                  </div>
                  <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all border border-emerald-200/70 bg-white p-2 font-mono text-[11px] text-slate-800 dark:border-emerald-900/40 dark:bg-slate-950 dark:text-slate-200">
                    {probeResult.asciiPreview || '(empty)'}
                  </pre>
                </>
              ) : (
                <div className="text-slate-600 dark:text-slate-400">{probeResult.error}</div>
              )}
            </div>
          )}

          {sweepHits && (
            <div className="border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              {sweepHits.length === 0 ? (
                <span>
                  Offset sweep found no valid <span className="font-mono">{probeFormat}</span>{' '}
                  streams in <span className="font-mono">{activeFile?.name}</span>.
                </span>
              ) : (
                <div className="space-y-1.5">
                  <div className="font-medium text-emerald-700 dark:text-emerald-400">
                    Found {sweepHits.length} valid stream{sweepHits.length === 1 ? '' : 's'}:
                  </div>
                  {sweepHits.map((s) => (
                    <button
                      key={s.offset}
                      type="button"
                      onClick={() => setProbeResult(s)}
                      className="block w-full rounded border border-slate-200 bg-white px-2.5 py-1 text-left font-mono text-[11px] text-slate-800 hover:border-blue-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                    >
                      0x{toHex(s.offset, 4)} · {s.ratioLabel}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Rules + Add Rule */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 xl:col-span-2">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Signature Rules
            </h2>
            <button
              type="button"
              onClick={handleResetRules}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Defaults
            </button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {rules.map((rule) => {
              const hitCount = matches.filter((m) => m.ruleId === rule.id).length;
              const err = errorsByRule.get(rule.id);
              return (
                <div
                  key={rule.id}
                  className="flex items-start justify-between gap-3 px-5 py-3 hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                >
                  <div className="flex min-w-0 items-start gap-3">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onChange={() => handleToggleRule(rule.id)}
                      className="mt-1 h-4 w-4 rounded border-slate-300 accent-blue-700"
                      aria-label={`Toggle rule ${rule.name}`}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                          {rule.name}
                        </span>
                        <span className="text-[11px] text-slate-500 dark:text-slate-400">
                          {rule.mode.toUpperCase()}
                        </span>
                        <span className="text-[11px] text-slate-500 dark:text-slate-400">·</span>
                        <span className="font-mono text-[11px] text-blue-700 tabular-nums dark:text-blue-400">
                          {hitCount} hit{hitCount === 1 ? '' : 's'}
                        </span>
                      </div>
                      <div className="mt-0.5 break-all font-mono text-xs text-slate-700 dark:text-slate-300">
                        {rule.pattern}
                      </div>
                      <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                        {err ? <span className="text-red-600 dark:text-red-400">{err}</span> : rule.description}
                      </div>
                    </div>
                  </div>
                  {!rule.isBuiltIn && (
                    <button
                      type="button"
                      onClick={() => handleDeleteRule(rule.id)}
                      className="shrink-0 rounded p-1 text-slate-400 hover:text-red-700 dark:hover:text-red-400"
                      aria-label={`Delete rule ${rule.name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        {/* New rule form */}
        <form
          onSubmit={handleAddRule}
          className="space-y-3 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
        >
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Add Custom Rule
          </h2>
          <div>
            <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Rule Name
            </label>
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. Custom Header Mask"
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={newMode}
              onChange={(e) => setNewMode(e.target.value as 'hex' | 'ascii' | 'regex')}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="hex">Hex Mask</option>
              <option value="regex">Regex (Raw Bytes)</option>
              <option value="ascii">ASCII Text</option>
            </select>
            {newMode !== 'hex' && (
              <label className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400">
                <input
                  type="checkbox"
                  checked={newCaseSensitive}
                  onChange={(e) => setNewCaseSensitive(e.target.checked)}
                  className="accent-blue-700"
                />
                Case sensitive
              </label>
            )}
          </div>
          <div>
            <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Pattern{' '}
              {newMode === 'hex'
                ? '(supports ?? and nibble wildcards)'
                : newMode === 'regex'
                  ? '(raw-byte JS regex, e.g. \\x41\\xD7.)'
                  : '(literal string)'}
            </label>
            <input
              type="text"
              value={newPattern}
              onChange={(e) => setNewPattern(e.target.value)}
              placeholder={
                newMode === 'hex'
                  ? '41 D7 ?? 70 3F ??'
                  : newMode === 'regex'
                    ? '\\x41\\xD7.{2}\\x3F'
                    : 'Octoparse'
              }
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Description
            </label>
            <input
              type="text"
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Optional note about what this matches"
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          {formError && (
            <p className="text-xs font-medium text-red-700 dark:text-red-400">{formError}</p>
          )}
          <button
            type="submit"
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-blue-700 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Plus className="h-3.5 w-3.5" />
            Save &amp; Scan Rule
          </button>
        </form>
      </div>

      {/* Matches table */}
      <section className="overflow-x-auto border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Rule Match Results ({matches.length})
          </h2>
        </div>
        {matches.length === 0 ? (
          <div className="px-6 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
            No pattern matches found across the selected files with the enabled rules.
          </div>
        ) : (
          <table className="w-full min-w-[780px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="px-5 py-2.5">Rule</th>
                <th className="px-4 py-2.5">File</th>
                <th className="px-4 py-2.5">Offset</th>
                <th className="px-4 py-2.5">Matched Hex</th>
                <th className="px-4 py-2.5">Context ASCII</th>
                <th className="px-5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {matches.map((m, idx) => (
                <tr
                  key={`${m.ruleId}-${m.fileId}-${m.offset}-${idx}`}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <td className="px-5 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                    {m.ruleName}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                    {m.fileName}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-blue-700 tabular-nums dark:text-blue-400">
                    0x{toHex(m.offset, 4)}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                    {m.matchedHex}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                    {m.contextAscii}
                  </td>
                  <td className="px-5 py-2.5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() =>
                          onAddAnnotation({
                            fileName: m.fileName,
                            offset: m.offset,
                            label: m.ruleName,
                            category: 'Anomaly',
                            note: `Matched ${m.matchedHex}`,
                          })
                        }
                        className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                      >
                        <BookmarkPlus className="h-3.5 w-3.5" />
                        Pin
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenOffsetInHex(m.fileId, m.offset, m.offset + m.length - 1)}
                        className="inline-flex items-center gap-1 font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                      >
                        Hex
                        <ArrowRight className="h-3 w-3" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
