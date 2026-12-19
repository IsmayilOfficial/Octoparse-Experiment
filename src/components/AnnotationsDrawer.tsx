import { useMemo, useRef, useState } from 'react';
import { X, Plus, Trash2, Download, Upload, Search } from 'lucide-react';
import type {
  AnalyzedFile,
  AnnotationCategory,
  OffsetAnnotation,
  SavedRangeBookmark,
} from '../types';
import { downloadTextFile, toHex } from '../lib/binaryAnalysis';

interface AnnotationsDrawerProps {
  open: boolean;
  onClose: () => void;
  files: AnalyzedFile[];
  annotations: OffsetAnnotation[];
  savedRanges: SavedRangeBookmark[];
  onAddAnnotation: (entry: Omit<OffsetAnnotation, 'id' | 'createdAt'>) => void;
  onRemoveAnnotation: (id: string) => void;
  onRemoveRange: (id: string) => void;
  onImportAnnotations: (entries: OffsetAnnotation[]) => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
}

const CATEGORIES: AnnotationCategory[] = ['Header', 'Key Material', 'Payload', 'Anomaly', 'Note'];

export function AnnotationsDrawer({
  open,
  onClose,
  files,
  annotations,
  savedRanges,
  onAddAnnotation,
  onRemoveAnnotation,
  onRemoveRange,
  onImportAnnotations,
  onOpenOffsetInHex,
}: AnnotationsDrawerProps) {
  const importRef = useRef<HTMLInputElement | null>(null);
  const [tab, setTab] = useState<'offsets' | 'ranges'>('offsets');
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'All' | AnnotationCategory>('All');
  const [newFileName, setNewFileName] = useState(files[0]?.name ?? '');
  const [newOffset, setNewOffset] = useState('0x0000');
  const [newCategory, setNewCategory] = useState<AnnotationCategory>('Note');
  const [newLabel, setNewLabel] = useState('');
  const [newNote, setNewNote] = useState('');
  const [importStatus, setImportStatus] = useState<string | null>(null);

  const filteredOffsets = useMemo(() => {
    const q = query.trim().toLowerCase();
    return annotations.filter((a) => {
      if (categoryFilter !== 'All' && a.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        a.label.toLowerCase().includes(q) ||
        a.fileName.toLowerCase().includes(q) ||
        a.note.toLowerCase().includes(q) ||
        `0x${toHex(a.offset, 4)}`.toLowerCase().includes(q)
      );
    });
  }, [annotations, query, categoryFilter]);

  const filteredRanges = useMemo(() => {
    const q = query.trim().toLowerCase();
    return savedRanges.filter((r) => {
      if (categoryFilter !== 'All' && r.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.fileName.toLowerCase().includes(q) ||
        r.note.toLowerCase().includes(q) ||
        `0x${toHex(r.startOffset, 4)}`.toLowerCase().includes(q) ||
        r.crc32.toLowerCase().includes(q)
      );
    });
  }, [savedRanges, query, categoryFilter]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const targetName = newFileName || files[0]?.name;
    if (!targetName || !newLabel.trim()) return;
    const cleaned = newOffset.trim().toLowerCase();
    const parsed = cleaned.startsWith('0x') ? parseInt(cleaned, 16) : parseInt(cleaned, 10);
    const offset = Number.isNaN(parsed) || parsed < 0 ? 0 : parsed;
    onAddAnnotation({
      fileName: targetName,
      offset,
      category: newCategory,
      label: newLabel.trim(),
      note: newNote.trim(),
    });
    setNewLabel('');
    setNewNote('');
  };

  const handleExport = () => {
    if (tab === 'ranges') {
      downloadTextFile(
        'octoparse-saved-ranges.json',
        JSON.stringify(savedRanges, null, 2),
        'application/json'
      );
      return;
    }
    downloadTextFile(
      'octoparse-annotations.json',
      JSON.stringify(annotations, null, 2),
      'application/json'
    );
  };

  const handleImport = async (list: FileList | null) => {
    const file = list?.[0];
    if (!file) return;
    setImportStatus(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as unknown;
      if (!Array.isArray(parsed)) {
        setImportStatus('Expected a JSON array of annotations.');
        return;
      }
      const valid: OffsetAnnotation[] = [];
      for (const item of parsed) {
        if (
          item &&
          typeof item === 'object' &&
          'fileName' in item &&
          'offset' in item &&
          'label' in item
        ) {
          const rec = item as Partial<OffsetAnnotation>;
          valid.push({
            id: `imp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            fileName: String(rec.fileName),
            offset: Math.max(0, Number(rec.offset) || 0),
            label: String(rec.label),
            category: CATEGORIES.includes(rec.category as AnnotationCategory)
              ? (rec.category as AnnotationCategory)
              : 'Note',
            note: String(rec.note ?? ''),
            createdAt: rec.createdAt ? String(rec.createdAt) : new Date().toISOString(),
          });
        }
      }
      if (valid.length === 0) {
        setImportStatus('No valid annotations found in file.');
        return;
      }
      onImportAnnotations(valid);
      setImportStatus(`Imported ${valid.length} annotation${valid.length === 1 ? '' : 's'}.`);
    } catch {
      setImportStatus('Failed to parse JSON file.');
    } finally {
      if (importRef.current) importRef.current.value = '';
    }
  };

  return (
    <>
      {/* Backdrop */}
      <div
        className={`fixed inset-0 z-40 bg-slate-900/35 transition-opacity duration-200 dark:bg-black/55 ${
          open ? 'pointer-events-auto opacity-100' : 'pointer-events-none opacity-0'
        }`}
        onClick={onClose}
        aria-hidden={!open}
      />

      {/* Slide-over panel */}
      <aside
        className={`fixed inset-y-0 right-0 z-50 flex w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-xl transition-transform duration-200 dark:border-slate-800 dark:bg-slate-900 ${
          open ? 'translate-x-0' : 'translate-x-full'
        }`}
        aria-label="Bookmarks & Annotations Drawer"
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Bookmarks ({annotations.length + savedRanges.length})
            </h2>
          </div>
          <div className="flex items-center gap-1.5">
            {tab === 'offsets' && (
              <>
                <input
                  ref={importRef}
                  type="file"
                  accept=".json,application/json"
                  className="sr-only"
                  onChange={(e) => void handleImport(e.target.files)}
                />
                <button
                  type="button"
                  onClick={() => importRef.current?.click()}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                  title="Import JSON annotations"
                >
                  <Upload className="h-3 w-3" />
                  Import
                </button>
              </>
            )}
            <button
              type="button"
              onClick={handleExport}
              disabled={tab === 'offsets' ? annotations.length === 0 : savedRanges.length === 0}
              className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              title={tab === 'offsets' ? 'Export JSON annotations' : 'Export JSON saved ranges'}
            >
              <Download className="h-3 w-3" />
              Export
            </button>
            <button
              type="button"
              onClick={onClose}
              className="ml-1 rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
              aria-label="Close annotations drawer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Tab switch */}
        <div className="grid grid-cols-2 border-b border-slate-200 bg-slate-50 text-xs font-medium dark:border-slate-800 dark:bg-slate-950/60">
          <button
            type="button"
            onClick={() => setTab('offsets')}
            className={`py-2.5 transition-colors ${
              tab === 'offsets'
                ? 'border-b-2 border-blue-700 bg-white text-slate-900 dark:border-blue-400 dark:bg-slate-900 dark:text-slate-100'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            Offsets ({annotations.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('ranges')}
            className={`py-2.5 transition-colors ${
              tab === 'ranges'
                ? 'border-b-2 border-blue-700 bg-white text-slate-900 dark:border-blue-400 dark:bg-slate-900 dark:text-slate-100'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            Named Ranges ({savedRanges.length})
          </button>
        </div>

        {/* Search & category filter */}
        <div className="space-y-2.5 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={
                tab === 'offsets'
                  ? 'Search labels, notes, or offsets…'
                  : 'Search range names, offsets, or CRC32…'
              }
              className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {(['All', ...CATEGORIES] as const).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                  categoryFilter === cat
                    ? 'bg-slate-900 text-white dark:bg-blue-600'
                    : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
          {importStatus && (
            <p className="text-[11px] text-blue-700 dark:text-blue-400">{importStatus}</p>
          )}
        </div>

        {/* Scrollable list */}
        <div className="flex-1 overflow-y-auto px-5 py-3">
          {tab === 'offsets' ? (
            filteredOffsets.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                {annotations.length === 0
                  ? 'No offset pins saved yet. Add one below or pin any byte from Hex Inspector or Heatmap.'
                  : 'No annotations match your filter.'}
              </div>
            ) : (
              <ul className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredOffsets.map((item) => {
                  const target = files.find((f) => f.name === item.fileName);
                  return (
                    <li key={item.id} className="py-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                            <span className="font-mono font-medium text-blue-700 tabular-nums dark:text-blue-400">
                              0x{toHex(item.offset, 4)}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>{item.category}</span>
                          </div>
                          <div className="mt-0.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                            {item.label}
                          </div>
                          <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {item.fileName}
                          </div>
                          {item.note && (
                            <p className="mt-1 text-xs leading-5 text-slate-600 dark:text-slate-300">
                              {item.note}
                            </p>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => onRemoveAnnotation(item.id)}
                          className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-red-700 dark:hover:bg-slate-800 dark:hover:text-red-400"
                          aria-label={`Remove ${item.label}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                      {target && (
                        <button
                          type="button"
                          onClick={() => {
                            onOpenOffsetInHex(target.id, item.offset);
                            onClose();
                          }}
                          className="mt-2 text-xs font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                        >
                          Jump to Hex Offset →
                        </button>
                      )}
                    </li>
                  );
                })}
              </ul>
            )
          ) : filteredRanges.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              {savedRanges.length === 0
                ? 'No named byte ranges saved yet. Highlight any slice in Hex & Decoder and click Save Range.'
                : 'No saved ranges match your filter.'}
            </div>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredRanges.map((item) => {
                const target = files.find((f) => f.name === item.fileName);
                return (
                  <li key={item.id} className="py-3">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                          <span className="font-mono font-medium text-amber-700 tabular-nums dark:text-amber-400">
                            0x{toHex(item.startOffset, 4)}–0x{toHex(item.endOffset, 4)}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{item.length} B</span>
                          <span aria-hidden="true">·</span>
                          <span>{item.category}</span>
                        </div>
                        <div className="mt-0.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                          {item.name}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {item.fileName}
                        </div>
                        <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          CRC32 {item.crc32} · Adler-32 {item.adler32} · H={item.entropy.toFixed(3)}
                        </div>
                        {item.note && (
                          <p className="mt-1 text-xs leading-5 text-slate-600 dark:text-slate-300">
                            {item.note}
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => onRemoveRange(item.id)}
                        className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-red-700 dark:hover:bg-slate-800 dark:hover:text-red-400"
                        aria-label={`Remove range ${item.name}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    {target ? (
                      <button
                        type="button"
                        onClick={() => {
                          onOpenOffsetInHex(target.id, item.startOffset, item.endOffset);
                          onClose();
                        }}
                        className="mt-2 text-xs font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-300"
                      >
                        Select Range in Hex Inspector →
                      </button>
                    ) : (
                      <p className="mt-1.5 text-[11px] text-slate-400">
                        Upload {item.fileName} to reopen this slice.
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Add form */}
        {tab === 'offsets' && (
          <form
            onSubmit={handleSubmit}
            className="space-y-2.5 border-t border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/70"
          >
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Quick Add Offset Pin
            </div>
            <select
              value={newFileName || files[0]?.name || ''}
              onChange={(e) => setNewFileName(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            >
              {files.map((f) => (
                <option key={f.id} value={f.name}>
                  {f.name}
                </option>
              ))}
            </select>
            <div className="flex gap-2">
              <input
                type="text"
                value={newOffset}
                onChange={(e) => setNewOffset(e.target.value)}
                placeholder="0x0000"
                className="w-24 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              />
              <select
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value as AnnotationCategory)}
                className="flex-1 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
            <input
              type="text"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              placeholder="Label (required)"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            <textarea
              rows={2}
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="Optional note…"
              className="w-full resize-none rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={!newLabel.trim()}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-blue-700 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <Plus className="h-3.5 w-3.5" />
              Save Offset Pin
            </button>
          </form>
        )}
      </aside>
    </>
  );
}
