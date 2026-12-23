import { useEffect, useMemo, useRef, useState } from 'react';
import {
  FileSearch,
  LayoutGrid,
  Binary,
  ShieldCheck,
  ScanSearch,
  GitCompare,
  Type,
  Upload,
  Workflow,
  Bookmark,
  Search,
  Menu,
  X,
  Sun,
  Moon,
  Download,
  FolderOpen,
  ArrowLeftRight,
  Grid3x3,
} from 'lucide-react';
import type {
  AnalyzedFile,
  JumpTarget,
  NavSection,
  OffsetAnnotation,
  PatternRule,
  SavedRangeBookmark,
  WorkflowTemplate,
} from './types';
import {
  analyzeBytes,
  compareFilesByBlock,
  downloadTextFile,
  generateHtmlReport,
  generateMarkdownReport,
} from './lib/binaryAnalysis';
import { DEFAULT_PATTERN_RULES } from './lib/scanner';
import { DEFAULT_WORKFLOW_TEMPLATES } from './lib/workflowTemplates';
import {
  ANNOTATIONS_KEY,
  RANGES_KEY,
  RULES_STORAGE_KEY,
  THEME_KEY,
  WORKFLOWS_STORAGE_KEY,
  buildWorkspaceSnapshot,
  parseWorkspaceSnapshot,
} from './lib/workspaceSnapshot';
import { OverviewView } from './components/OverviewView';
import { HeatmapView } from './components/HeatmapView';
import { ByteMapsView } from './components/ByteMapsView';
import { HexInspectorView } from './components/HexInspectorView';
import { buildPatchReportRows, type BytePatchMap } from './lib/hexPatch';
import { CryptanalysisView } from './components/CryptanalysisView';
import { ScannerView } from './components/ScannerView';
import { BinaryDiffView } from './components/BinaryDiffView';
import { StringsView } from './components/StringsView';
import { UploadCompareView } from './components/UploadCompareView';
import { WorkflowsView } from './components/WorkflowsView';
import { AnnotationsDrawer } from './components/AnnotationsDrawer';
import { CommandPalette } from './components/CommandPalette';

const REPO_FILES = [
  {
    id: 'repo-video-info',
    name: 'WorldCup2018YouTube_VideoInformation_Copy.otd',
    path: '/repo/WorldCup2018YouTube_VideoInformation_Copy.otd',
  },
  {
    id: 'repo-comments',
    name: 'Worldcup2018YouTube_Comment_Copy.otd',
    path: '/repo/Worldcup2018YouTube_Comment_Copy.otd',
  },
  {
    id: 'repo-readme',
    name: 'README.md',
    path: '/repo/README.md',
  },
];

const NAV_ITEMS: { id: NavSection; label: string; icon: typeof FileSearch }[] = [
  { id: 'overview', label: 'Overview', icon: FileSearch },
  { id: 'heatmap', label: 'Entropy Heatmap', icon: LayoutGrid },
  { id: 'bytemap', label: 'Byte Maps', icon: Grid3x3 },
  { id: 'hex', label: 'Hex & Decoder', icon: Binary },
  { id: 'cryptanalysis', label: 'Cryptanalysis', icon: ShieldCheck },
  { id: 'scanner', label: 'Pattern Scanner', icon: ScanSearch },
  { id: 'diff', label: 'Block Diff', icon: GitCompare },
  { id: 'strings', label: 'ASCII Strings', icon: Type },
  { id: 'compare', label: 'Upload & Compare', icon: Upload },
  { id: 'workflows', label: 'Workflow Specs', icon: Workflow },
];

export function App() {
  const snapshotInputRef = useRef<HTMLInputElement | null>(null);
  const [section, setSection] = useState<NavSection>('overview');
  const [files, setFiles] = useState<AnalyzedFile[]>([]);
  const [readmeText, setReadmeText] = useState('');
  const [selectedFileId, setSelectedFileId] = useState('repo-video-info');
  const [compareFileId, setCompareFileId] = useState('repo-comments');
  const [jumpTarget, setJumpTarget] = useState<JumpTarget | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toast, setToast] = useState<{ kind: 'ok' | 'error'; message: string } | null>(null);

  const [isDark, setIsDark] = useState<boolean>(() => {
    if (typeof document !== 'undefined') {
      return document.documentElement.classList.contains('dark');
    }
    return false;
  });

  const [annotations, setAnnotations] = useState<OffsetAnnotation[]>(() => {
    try {
      const saved = window.localStorage.getItem(ANNOTATIONS_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as OffsetAnnotation[];
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Ignore storage read errors
    }
    return [];
  });

  const [savedRanges, setSavedRanges] = useState<SavedRangeBookmark[]>(() => {
    try {
      const saved = window.localStorage.getItem(RANGES_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as SavedRangeBookmark[];
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Ignore storage read errors
    }
    return [];
  });

  const [scannerRules, setScannerRules] = useState<PatternRule[]>(() => {
    try {
      const saved = window.localStorage.getItem(RULES_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as PatternRule[];
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // Fallback to default rules
    }
    return DEFAULT_PATTERN_RULES;
  });

  const [workflows, setWorkflows] = useState<WorkflowTemplate[]>(() => {
    try {
      const saved = window.localStorage.getItem(WORKFLOWS_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as WorkflowTemplate[];
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // Fallback to default templates
    }
    return DEFAULT_WORKFLOW_TEMPLATES;
  });

  // Non-destructive in-memory byte patch states (keyed by fileId)
  const [filePatchStates, setFilePatchStates] = useState<
    Record<string, { patches: BytePatchMap; undo: BytePatchMap[]; redo: BytePatchMap[] }>
  >({});

  const showToast = (kind: 'ok' | 'error', message: string) => {
    setToast({ kind, message });
    window.setTimeout(() => {
      setToast((curr) => (curr?.message === message ? null : curr));
    }, 4500);
  };

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      window.localStorage.setItem(THEME_KEY, isDark ? 'dark' : 'light');
    } catch {
      // Ignore storage write errors
    }
  }, [isDark]);

  useEffect(() => {
    try {
      window.localStorage.setItem(ANNOTATIONS_KEY, JSON.stringify(annotations));
    } catch {
      // Ignore storage write errors
    }
  }, [annotations]);

  useEffect(() => {
    try {
      window.localStorage.setItem(RANGES_KEY, JSON.stringify(savedRanges));
    } catch {
      // Ignore storage write errors
    }
  }, [savedRanges]);

  useEffect(() => {
    try {
      window.localStorage.setItem(RULES_STORAGE_KEY, JSON.stringify(scannerRules));
    } catch {
      // Ignore storage write errors
    }
  }, [scannerRules]);

  useEffect(() => {
    try {
      window.localStorage.setItem(WORKFLOWS_STORAGE_KEY, JSON.stringify(workflows));
    } catch {
      // Ignore storage write errors
    }
  }, [workflows]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    let active = true;

    async function loadRepositoryFiles() {
      try {
        const analyzed: AnalyzedFile[] = [];
        for (const entry of REPO_FILES) {
          const res = await fetch(entry.path);
          if (!res.ok) {
            throw new Error(`Failed to fetch ${entry.name} (${res.status})`);
          }
          const buffer = await res.arrayBuffer();
          const bytes = new Uint8Array(buffer);
          if (entry.name === 'README.md') {
            setReadmeText(new TextDecoder('utf-8').decode(bytes));
          }
          const item = await analyzeBytes(bytes, {
            id: entry.id,
            name: entry.name,
            source: 'repository',
            path: entry.path,
          });
          analyzed.push(item);
        }
        if (active) {
          setFiles(analyzed);
          setSelectedFileId(analyzed[0]?.id ?? '');
          setCompareFileId(analyzed[1]?.id ?? analyzed[0]?.id ?? '');
        }
      } catch (err) {
        if (active) {
          setLoadError(err instanceof Error ? err.message : 'Unable to load repository files.');
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    void loadRepositoryFiles();
    return () => {
      active = false;
    };
  }, []);

  const fileA = useMemo(
    () => files.find((f) => f.id === selectedFileId) ?? files[0] ?? null,
    [files, selectedFileId]
  );

  const fileB = useMemo(
    () =>
      files.find((f) => f.id === compareFileId) ??
      files.find((f) => f.id !== fileA?.id) ??
      fileA,
    [files, compareFileId, fileA]
  );

  const pairDiff = useMemo(() => {
    if (!fileA || !fileB) return null;
    return compareFilesByBlock(fileA.bytes, fileB.bytes);
  }, [fileA, fileB]);

  const pairLabel = useMemo(() => {
    if (!fileA || !fileB) return 'Comparing files';
    if (fileA.id === fileB.id) return `${fileA.name} (self)`;
    return `${fileA.name.slice(0, 14)}… vs ${fileB.name.slice(0, 14)}…`;
  }, [fileA, fileB]);

  const handleSwapPair = () => {
    if (!fileA || !fileB) return;
    setSelectedFileId(fileB.id);
    setCompareFileId(fileA.id);
  };

  const handleSelectFileAndNavigate = (fileId: string, next: NavSection) => {
    setSelectedFileId(fileId);
    setSection(next);
    setMobileMenuOpen(false);
  };

  const handleOpenOffsetInHex = (fileId: string, offset: number, endOffset?: number) => {
    setSelectedFileId(fileId);
    setJumpTarget({ offset, endOffset, nonce: Date.now() });
    setSection('hex');
    setMobileMenuOpen(false);
  };

  const handleAddAnnotation = (entry: Omit<OffsetAnnotation, 'id' | 'createdAt'>) => {
    const item: OffsetAnnotation = {
      ...entry,
      id: `note-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      createdAt: new Date().toISOString(),
    };
    setAnnotations((prev) => [item, ...prev]);
  };

  const handleImportAnnotations = (entries: OffsetAnnotation[]) => {
    setAnnotations((prev) => [...entries, ...prev]);
  };

  const handleRemoveAnnotation = (id: string) => {
    setAnnotations((prev) => prev.filter((a) => a.id !== id));
  };

  const handleAddRange = (entry: Omit<SavedRangeBookmark, 'id' | 'createdAt'>) => {
    const item: SavedRangeBookmark = {
      ...entry,
      id: `range-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      createdAt: new Date().toISOString(),
    };
    setSavedRanges((prev) => [item, ...prev]);
    showToast('ok', `Saved byte range "${item.name}".`);
  };

  const handleRemoveRange = (id: string) => {
    setSavedRanges((prev) => prev.filter((r) => r.id !== id));
  };

  const handleAddUploaded = (file: AnalyzedFile) => {
    setFiles((prev) => [...prev, file]);
  };

  const handleRemoveUploaded = (id: string) => {
    setFiles((prev) => prev.filter((f) => f.id !== id));
    if (selectedFileId === id) {
      setSelectedFileId('repo-video-info');
    }
    if (compareFileId === id) {
      setCompareFileId('repo-comments');
    }
  };

  const patchReportRows = useMemo(
    () => buildPatchReportRows(files, filePatchStates),
    [files, filePatchStates]
  );

  const handleExportHtml = () => {
    const html = generateHtmlReport(files, pairDiff, annotations, savedRanges, patchReportRows);
    downloadTextFile(
      'octoparse-experiment-forensic-report.html',
      html,
      'text/html;charset=utf-8'
    );
  };

  const handleExportMarkdown = () => {
    const md = generateMarkdownReport(files, pairDiff, annotations, savedRanges, patchReportRows);
    downloadTextFile(
      'octoparse-experiment-forensic-report.md',
      md,
      'text/markdown;charset=utf-8'
    );
  };

  const handleExportSnapshot = () => {
    const snapshot = buildWorkspaceSnapshot({
      theme: isDark ? 'dark' : 'light',
      selectedFileName: fileA?.name ?? '',
      compareFileName: fileB?.name ?? '',
      annotations,
      savedRanges,
      scannerRules,
      workflows,
      files,
    });
    const stamp = new Date().toISOString().slice(0, 10);
    downloadTextFile(
      `octoparse-workspace-snapshot-${stamp}.json`,
      JSON.stringify(snapshot, null, 2),
      'application/json'
    );
    showToast('ok', 'Exported workspace snapshot JSON.');
  };

  const handleImportSnapshotFile = async (list: FileList | null) => {
    const file = list?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const { snapshot, error } = parseWorkspaceSnapshot(text);
      if (error || !snapshot) {
        showToast('error', error ?? 'Unable to read workspace snapshot.');
        return;
      }

      if (snapshot.theme) {
        setIsDark(snapshot.theme === 'dark');
      }
      if (snapshot.annotations) {
        setAnnotations(snapshot.annotations);
      }
      if (snapshot.savedRanges) {
        setSavedRanges(snapshot.savedRanges);
      }
      if (snapshot.scannerRules) {
        setScannerRules(snapshot.scannerRules);
      }
      if (snapshot.workflows) {
        setWorkflows(snapshot.workflows);
      }

      let restoredFiles: AnalyzedFile[] = [];
      if (snapshot.embeddedFiles.length > 0) {
        const nextFiles: AnalyzedFile[] = [];
        for (const item of snapshot.embeddedFiles) {
          const analyzed = await analyzeBytes(item.bytes, {
            id: `upload-snap-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
            name: item.name,
            source: 'uploaded',
          });
          nextFiles.push(analyzed);
        }
        restoredFiles = nextFiles;
      }

      const mergedFiles =
        restoredFiles.length > 0
          ? [
              ...files.filter(
                (existing) =>
                  existing.source === 'repository' ||
                  !restoredFiles.some((r) => r.name === existing.name)
              ),
              ...restoredFiles,
            ]
          : files;

      if (restoredFiles.length > 0) {
        setFiles(mergedFiles);
      }

      if (snapshot.selectedFileName) {
        const matchA = mergedFiles.find((f) => f.name === snapshot.selectedFileName);
        if (matchA) setSelectedFileId(matchA.id);
      }
      if (snapshot.compareFileName) {
        const matchB = mergedFiles.find((f) => f.name === snapshot.compareFileName);
        if (matchB) setCompareFileId(matchB.id);
      }

      const parts: string[] = [];
      if (snapshot.annotations) parts.push(`${snapshot.annotations.length} notes`);
      if (snapshot.savedRanges) parts.push(`${snapshot.savedRanges.length} ranges`);
      if (snapshot.scannerRules) parts.push(`${snapshot.scannerRules.length} rules`);
      if (restoredFiles.length > 0) parts.push(`${restoredFiles.length} file${restoredFiles.length === 1 ? '' : 's'}`);
      const skipNote =
        snapshot.skippedLargeFileNames.length > 0
          ? ` (re-upload large file${snapshot.skippedLargeFileNames.length === 1 ? '' : 's'}: ${snapshot.skippedLargeFileNames.join(', ')})`
          : '';
      showToast('ok', `Snapshot restored: ${parts.join(', ')}.${skipNote}`);
    } catch {
      showToast('error', 'Failed to import workspace snapshot.');
    } finally {
      if (snapshotInputRef.current) snapshotInputRef.current.value = '';
    }
  };

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === section)?.label ?? 'Overview';
  const totalBookmarks = annotations.length + savedRanges.length;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Hidden snapshot file input shared by sidebar, Overview, and Command Palette */}
      <input
        ref={snapshotInputRef}
        type="file"
        accept=".json,application/json"
        className="sr-only"
        onChange={(e) => void handleImportSnapshotFile(e.target.files)}
      />

      {/* Mobile drawer backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/40 dark:bg-black/60 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <div className="flex min-h-screen">
        {/* Sidebar */}
        <aside
          className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-200 dark:border-slate-800 dark:bg-slate-900 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
            mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
          }`}
        >
          <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5 dark:border-slate-800">
            <span className="font-display text-sm font-bold tracking-tight text-slate-900 whitespace-nowrap dark:text-slate-100">
              Octoparse Inspector
            </span>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="rounded p-1 text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800 lg:hidden"
              aria-label="Close navigation"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <nav className="flex-1 space-y-0.5 overflow-y-auto px-3 py-3" aria-label="Primary">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSection(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-slate-100 text-slate-900 dark:bg-slate-800 dark:text-slate-100'
                      : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      active
                        ? 'text-blue-700 dark:text-blue-400'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  />
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Compact Workspace File A / File B Pair Switcher */}
          {files.length > 0 && (
            <div className="space-y-2 border-t border-slate-200 px-4 py-3 dark:border-slate-800">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Active Pair
                </span>
                <button
                  type="button"
                  onClick={handleSwapPair}
                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                  title="Swap File A and File B"
                >
                  <ArrowLeftRight className="h-3 w-3" />
                  Swap
                </button>
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center gap-1.5">
                  <span className="w-4 shrink-0 font-mono text-[10px] font-semibold text-blue-700 dark:text-blue-400">
                    A
                  </span>
                  <select
                    value={fileA?.id ?? ''}
                    onChange={(e) => setSelectedFileId(e.target.value)}
                    aria-label="Active File A"
                    className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  >
                    {files.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-4 shrink-0 font-mono text-[10px] font-semibold text-amber-700 dark:text-amber-400">
                    B
                  </span>
                  <select
                    value={fileB?.id ?? ''}
                    onChange={(e) => setCompareFileId(e.target.value)}
                    aria-label="Active File B"
                    className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  >
                    {files.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}

          {/* One-click JSON Workspace Snapshot controls */}
          <div className="space-y-2 border-t border-slate-200 px-4 py-3 dark:border-slate-800">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Workspace Snapshot
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              <button
                type="button"
                onClick={handleExportSnapshot}
                className="inline-flex items-center justify-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <Download className="h-3 w-3" />
                Save JSON
              </button>
              <button
                type="button"
                onClick={() => snapshotInputRef.current?.click()}
                className="inline-flex items-center justify-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <FolderOpen className="h-3 w-3" />
                Load JSON
              </button>
            </div>
          </div>

          <div className="border-t border-slate-200 px-5 py-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <div className="font-medium text-slate-700 dark:text-slate-300">Source Repo</div>
            <div className="mt-0.5 truncate font-mono text-[11px]">
              IsmayilOfficial/Octoparse-Experiment
            </div>
          </div>
        </aside>

        {/* Main workspace */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white px-5 dark:border-slate-800 dark:bg-slate-900 lg:px-8">
            <div className="flex min-w-0 items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="rounded-md p-1.5 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 lg:hidden"
                aria-label="Open navigation"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div className="truncate text-sm text-slate-500 dark:text-slate-400">
                <span>Octoparse-Experiment</span>
                <span className="mx-2 text-slate-300 dark:text-slate-700">/</span>
                <span className="font-medium text-slate-900 dark:text-slate-100">
                  {currentNavLabel}
                </span>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="inline-flex h-8 items-center gap-2 rounded-lg border border-slate-300 bg-white px-2.5 text-xs text-slate-500 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400 dark:hover:bg-slate-700"
                title="Open Quick Jump (Ctrl/Cmd+K)"
              >
                <Search className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Jump…</span>
                <kbd className="hidden rounded border border-slate-200 bg-slate-50 px-1 py-0.5 font-mono text-[10px] text-slate-500 sm:inline dark:border-slate-600 dark:bg-slate-900 dark:text-slate-400">
                  ⌘K
                </kbd>
              </button>
              <button
                type="button"
                onClick={() => setDrawerOpen(true)}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
              >
                <Bookmark className="h-3.5 w-3.5 text-blue-700 dark:text-blue-400" />
                Bookmarks ({totalBookmarks})
              </button>
              <button
                type="button"
                onClick={() => setIsDark((prev) => !prev)}
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
                title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
              >
                {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>
            </div>
          </header>

          {/* Status feedback banner (non-blocking, no window.alert) */}
          {toast && (
            <div
              className={`border-b px-5 py-2 text-xs font-medium lg:px-8 ${
                toast.kind === 'ok'
                  ? 'border-blue-200 bg-blue-50 text-blue-900 dark:border-blue-900/60 dark:bg-blue-950/50 dark:text-blue-200'
                  : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200'
              }`}
              role="status"
            >
              <div className="mx-auto flex max-w-6xl items-center justify-between gap-3">
                <span>{toast.message}</span>
                <button
                  type="button"
                  onClick={() => setToast(null)}
                  className="opacity-70 hover:opacity-100"
                  aria-label="Dismiss notification"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          <main className="mx-auto w-full max-w-6xl flex-1 px-5 py-8 lg:px-8">
            {loading ? (
              <div className="space-y-4">
                <div className="h-8 w-64 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-24 w-full animate-pulse rounded border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
                <div className="h-64 w-full animate-pulse rounded border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
              </div>
            ) : loadError ? (
              <div className="border border-red-200 bg-red-50 p-5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-300">
                {loadError}
              </div>
            ) : (
              <>
                {section === 'overview' && (
                  <OverviewView
                    files={files}
                    readmeText={readmeText}
                    diff={pairDiff}
                    pairLabel={pairLabel}
                    annotations={annotations}
                    savedRanges={savedRanges}
                    patchRows={patchReportRows}
                    onRemoveAnnotation={handleRemoveAnnotation}
                    onRemoveRange={handleRemoveRange}
                    onSelectFileAndNavigate={handleSelectFileAndNavigate}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                    onNavigate={setSection}
                    onExportSnapshot={handleExportSnapshot}
                    onTriggerImportSnapshot={() => snapshotInputRef.current?.click()}
                  />
                )}
                {section === 'heatmap' && (
                  <HeatmapView
                    files={files}
                    selectedFileId={selectedFileId}
                    compareFileId={compareFileId}
                    onSelectFileId={setSelectedFileId}
                    onSelectCompareFileId={setCompareFileId}
                    annotations={annotations}
                    onAddAnnotation={handleAddAnnotation}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                  />
                )}
                {section === 'bytemap' && (
                  <ByteMapsView
                    files={files}
                    selectedFileId={selectedFileId}
                    compareFileId={compareFileId}
                    onSelectFileId={setSelectedFileId}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                  />
                )}
                {section === 'hex' && (
                  <HexInspectorView
                    files={files}
                    selectedFileId={selectedFileId}
                    compareFileName={fileB?.name}
                    onSelectFileId={setSelectedFileId}
                    diff={pairDiff}
                    jumpTarget={jumpTarget}
                    annotations={annotations}
                    onAddAnnotation={handleAddAnnotation}
                    savedRanges={savedRanges}
                    onAddRange={handleAddRange}
                    onRemoveRange={handleRemoveRange}
                    patchState={filePatchStates[selectedFileId]}
                    onChangePatchState={(fileId, next) =>
                      setFilePatchStates((prev) => ({ ...prev, [fileId]: next }))
                    }
                  />
                )}
                {section === 'cryptanalysis' && (
                  <CryptanalysisView
                    files={files}
                    selectedFileId={selectedFileId}
                    savedRanges={savedRanges}
                    onSelectFileId={setSelectedFileId}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                  />
                )}
                {section === 'scanner' && (
                  <ScannerView
                    files={files}
                    selectedFileId={selectedFileId}
                    onSelectFileId={setSelectedFileId}
                    rules={scannerRules}
                    onChangeRules={setScannerRules}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                    onAddAnnotation={handleAddAnnotation}
                  />
                )}
                {section === 'diff' && (
                  <BinaryDiffView
                    files={files}
                    fileAId={selectedFileId}
                    fileBId={compareFileId}
                    savedRanges={savedRanges}
                    onSelectFileAId={setSelectedFileId}
                    onSelectFileBId={setCompareFileId}
                    onSwapPair={handleSwapPair}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                  />
                )}
                {section === 'strings' && (
                  <StringsView
                    files={files}
                    selectedFileId={selectedFileId}
                    onSelectFileId={setSelectedFileId}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                  />
                )}
                {section === 'compare' && (
                  <UploadCompareView
                    files={files}
                    selectedFileId={selectedFileId}
                    compareFileId={compareFileId}
                    onSelectFileId={setSelectedFileId}
                    onSelectCompareFileId={setCompareFileId}
                    onSwapPair={handleSwapPair}
                    onAddFile={handleAddUploaded}
                    onRemoveUploaded={handleRemoveUploaded}
                    onSelectFileAndNavigate={handleSelectFileAndNavigate}
                    onNavigate={setSection}
                  />
                )}
                {section === 'workflows' && (
                  <WorkflowsView
                    templates={workflows}
                    onChangeTemplates={setWorkflows}
                  />
                )}
              </>
            )}
          </main>
        </div>
      </div>

      {/* Global slide-over bookmarks & annotations drawer */}
      <AnnotationsDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        files={files}
        annotations={annotations}
        savedRanges={savedRanges}
        onAddAnnotation={handleAddAnnotation}
        onRemoveAnnotation={handleRemoveAnnotation}
        onRemoveRange={handleRemoveRange}
        onImportAnnotations={handleImportAnnotations}
        onOpenOffsetInHex={handleOpenOffsetInHex}
      />

      {/* Global Cmd/Ctrl+K quick jump palette */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        files={files}
        selectedFileId={selectedFileId}
        annotations={annotations}
        savedRanges={savedRanges}
        onNavigate={setSection}
        onOpenOffsetInHex={handleOpenOffsetInHex}
        onToggleTheme={() => setIsDark((prev) => !prev)}
        onOpenAnnotations={() => setDrawerOpen(true)}
        onExportHtml={handleExportHtml}
        onExportMarkdown={handleExportMarkdown}
        onExportSnapshot={handleExportSnapshot}
        onTriggerImportSnapshot={() => snapshotInputRef.current?.click()}
      />
    </div>
  );
}

export default App;
