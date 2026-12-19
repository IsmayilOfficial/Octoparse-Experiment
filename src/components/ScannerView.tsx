import { useMemo, useState } from 'react';
import { Plus, Trash2, Download, BookmarkPlus, ArrowRight, RotateCcw } from 'lucide-react';
import type { AnalyzedFile, OffsetAnnotation, PatternMatch, PatternRule } from '../types';
import {
  DEFAULT_PATTERN_RULES,
  compilePatternRule,
  scanFileWithRule,
} from '../lib/scanner';
import { downloadTextFile, escapeCsvCell, toHex } from '../lib/binaryAnalysis';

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
  const [newMode, setNewMode] = useState<'hex' | 'ascii'>('hex');
  const [newPattern, setNewPattern] = useState('');
  const [newCaseSensitive, setNewCaseSensitive] = useState(false);
  const [newDesc, setNewDesc] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const targetFiles = useMemo(() => {
    if (scope === 'all') return files;
    const one = files.find((f) => f.id === selectedFileId) ?? files[0];
    return one ? [one] : [];
  }, [files, scope, selectedFileId]);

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
            Scan files using custom hex masks with <span className="font-mono">??</span> wildcards
            or ASCII literals. Custom rules persist in <span className="font-mono">localStorage</span>.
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
          <div className="flex items-center gap-2">
            <select
              value={newMode}
              onChange={(e) => setNewMode(e.target.value as 'hex' | 'ascii')}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="hex">Hex Mask</option>
              <option value="ascii">ASCII Text</option>
            </select>
            {newMode === 'ascii' && (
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
              Pattern {newMode === 'hex' ? '(supports ?? wildcards)' : '(literal string)'}
            </label>
            <input
              type="text"
              value={newPattern}
              onChange={(e) => setNewPattern(e.target.value)}
              placeholder={newMode === 'hex' ? '41 D7 ?? 70 3F ??' : 'Octoparse'}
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
            Match Results ({matches.length})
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
