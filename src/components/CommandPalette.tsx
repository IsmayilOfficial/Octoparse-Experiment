import { useEffect, useMemo, useRef, useState } from 'react';
import { Search, ArrowRight, Bookmark, FileCode2, Sun, Download, Compass } from 'lucide-react';
import type { AnalyzedFile, NavSection, OffsetAnnotation, SavedRangeBookmark } from '../types';
import { toHex } from '../lib/binaryAnalysis';

interface CommandItem {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: typeof Compass;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  files: AnalyzedFile[];
  selectedFileId: string;
  annotations: OffsetAnnotation[];
  savedRanges: SavedRangeBookmark[];
  onNavigate: (section: NavSection) => void;
  onOpenOffsetInHex: (fileId: string, offset: number, endOffset?: number) => void;
  onToggleTheme: () => void;
  onOpenAnnotations: () => void;
  onExportHtml: () => void;
  onExportMarkdown: () => void;
  onExportSnapshot: () => void;
  onTriggerImportSnapshot: () => void;
}

const VIEW_LIST: { id: NavSection; label: string; hint: string }[] = [
  { id: 'overview', label: 'Overview', hint: 'Checksums, findings, and exports' },
  { id: 'heatmap', label: 'Entropy Heatmap', hint: 'Per-block diff, entropy, and byte delta' },
  { id: 'bytemap', label: 'Byte Maps', hint: '256×256 digraph & Hilbert space-filling curve' },
  { id: 'hex', label: 'Hex & Decoder', hint: 'Hex dump, range CRC32, and data decoder' },
  { id: 'cryptanalysis', label: 'Cryptanalysis', hint: 'ECB checks, padding, XOR, and Base64' },
  { id: 'scanner', label: 'Pattern Scanner', hint: 'Hex masks with ?? wildcards and signatures' },
  { id: 'diff', label: 'Block Diff', hint: '16-byte side-by-side comparison' },
  { id: 'strings', label: 'ASCII Strings', hint: 'Extract printable sequences' },
  { id: 'compare', label: 'Upload & Compare', hint: 'Inspect local .otd or binary files' },
  { id: 'workflows', label: 'Workflow Specs', hint: 'Editable reference scraping schemas' },
];

export function CommandPalette({
  open,
  onClose,
  files,
  selectedFileId,
  annotations,
  savedRanges,
  onNavigate,
  onOpenOffsetInHex,
  onToggleTheme,
  onOpenAnnotations,
  onExportHtml,
  onExportMarkdown,
  onExportSnapshot,
  onTriggerImportSnapshot,
}: CommandPaletteProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];

  const items = useMemo<CommandItem[]>(() => {
    const q = query.trim();
    const ql = q.toLowerCase();
    const list: CommandItem[] = [];

    // Direct offset jump (e.g. 0x00C0 or :192 or 192)
    if (activeFile && /^(?:0x[0-9a-f]+|:[0-9]+|[0-9]+)$/i.test(q)) {
      const cleaned = q.startsWith(':') ? q.slice(1) : q;
      const offset = cleaned.toLowerCase().startsWith('0x')
        ? parseInt(cleaned, 16)
        : parseInt(cleaned, 10);
      if (!Number.isNaN(offset) && offset >= 0 && offset < activeFile.size) {
        list.push({
          id: `jump-${offset}`,
          group: 'Quick Offset Jump',
          label: `Jump to 0x${toHex(offset, 4)} (byte ${offset})`,
          hint: activeFile.name,
          icon: ArrowRight,
          run: () => onOpenOffsetInHex(activeFile.id, offset),
        });
      }
    }

    for (const v of VIEW_LIST) {
      if (!ql || v.label.toLowerCase().includes(ql) || v.hint.toLowerCase().includes(ql)) {
        list.push({
          id: `view-${v.id}`,
          group: 'Views',
          label: v.label,
          hint: v.hint,
          icon: Compass,
          run: () => onNavigate(v.id),
        });
      }
    }

    for (const f of files) {
      if (!ql || f.name.toLowerCase().includes(ql)) {
        list.push({
          id: `file-${f.id}`,
          group: 'Files',
          label: f.name,
          hint: `${f.size.toLocaleString()} B · CRC32 ${f.crc32Hex}`,
          icon: FileCode2,
          run: () => onOpenOffsetInHex(f.id, 0),
        });
      }
    }

    for (const a of annotations) {
      const offHex = `0x${toHex(a.offset, 4)}`;
      if (
        !ql ||
        a.label.toLowerCase().includes(ql) ||
        a.fileName.toLowerCase().includes(ql) ||
        offHex.toLowerCase().includes(ql)
      ) {
        const target = files.find((f) => f.name === a.fileName);
        if (target) {
          list.push({
            id: `note-${a.id}`,
            group: 'Saved Annotations',
            label: `${offHex} — ${a.label}`,
            hint: `${a.category} · ${a.fileName}`,
            icon: Bookmark,
            run: () => onOpenOffsetInHex(target.id, a.offset),
          });
        }
      }
    }

    for (const r of savedRanges) {
      const rangeHex = `0x${toHex(r.startOffset, 4)}–0x${toHex(r.endOffset, 4)}`;
      if (
        !ql ||
        r.name.toLowerCase().includes(ql) ||
        r.fileName.toLowerCase().includes(ql) ||
        rangeHex.toLowerCase().includes(ql)
      ) {
        const target = files.find((f) => f.name === r.fileName);
        if (target) {
          list.push({
            id: `range-${r.id}`,
            group: 'Saved Byte Ranges',
            label: `${r.name} (${rangeHex})`,
            hint: `${r.length} B · CRC32 ${r.crc32}`,
            icon: Bookmark,
            run: () => onOpenOffsetInHex(target.id, r.startOffset, r.endOffset),
          });
        }
      }
    }

    const actions: CommandItem[] = [
      {
        id: 'act-snap-export',
        group: 'Actions',
        label: 'Export Workspace Snapshot (JSON)',
        icon: Download,
        run: onExportSnapshot,
      },
      {
        id: 'act-snap-import',
        group: 'Actions',
        label: 'Import Workspace Snapshot (JSON)',
        icon: Compass,
        run: onTriggerImportSnapshot,
      },
      {
        id: 'act-theme',
        group: 'Actions',
        label: 'Toggle Light / Dark Theme',
        icon: Sun,
        run: onToggleTheme,
      },
      {
        id: 'act-notes',
        group: 'Actions',
        label: 'Open Bookmarks & Annotations Drawer',
        icon: Bookmark,
        run: onOpenAnnotations,
      },
      {
        id: 'act-html',
        group: 'Actions',
        label: 'Export Standalone HTML Report',
        icon: Download,
        run: onExportHtml,
      },
      {
        id: 'act-md',
        group: 'Actions',
        label: 'Export Markdown Forensic Report',
        icon: Download,
        run: onExportMarkdown,
      },
    ];

    for (const act of actions) {
      if (!ql || act.label.toLowerCase().includes(ql)) {
        list.push(act);
      }
    }

    return list;
  }, [
    query,
    activeFile,
    files,
    annotations,
    savedRanges,
    onNavigate,
    onOpenOffsetInHex,
    onToggleTheme,
    onOpenAnnotations,
    onExportHtml,
    onExportMarkdown,
    onExportSnapshot,
    onTriggerImportSnapshot,
  ]);

  const safeIndex = Math.min(activeIndex, Math.max(0, items.length - 1));

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((i) => (items.length ? (i + 1) % items.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
    } else if (e.key === 'Enter' && items[safeIndex]) {
      e.preventDefault();
      items[safeIndex].run();
      onClose();
    }
  };

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-900/45 px-4 pt-[12vh] dark:bg-black/65"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Quick Jump Command Palette"
    >
      <div
        className="w-full max-w-xl overflow-hidden border border-slate-200 bg-white shadow-2xl dark:border-slate-700 dark:bg-slate-900"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="flex items-center gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <Search className="h-4 w-4 shrink-0 text-slate-400" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Jump to view, file, annotation, or hex offset (e.g. 0x00C0)…"
            className="w-full bg-transparent text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
          />
          <kbd className="shrink-0 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400">
            ESC
          </kbd>
        </div>

        <div className="max-h-[55vh] overflow-y-auto py-2">
          {items.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching commands, files, or offsets.
            </div>
          ) : (
            items.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === safeIndex;
              const showGroup = idx === 0 || items[idx - 1].group !== item.group;
              return (
                <div key={item.id}>
                  {showGroup && (
                    <div className="px-4 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                      {item.group}
                    </div>
                  )}
                  <button
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.run();
                      onClose();
                    }}
                    className={`flex w-full items-center justify-between gap-3 px-4 py-2 text-left text-sm transition-colors ${
                      active
                        ? 'bg-blue-50 text-blue-900 dark:bg-blue-950/60 dark:text-blue-100'
                        : 'text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800/60'
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          active
                            ? 'text-blue-700 dark:text-blue-400'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      />
                      <span className="truncate font-medium">{item.label}</span>
                    </div>
                    {item.hint && (
                      <span className="shrink-0 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {item.hint}
                      </span>
                    )}
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
