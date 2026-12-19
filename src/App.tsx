import { useEffect, useMemo, useState } from 'react';
import {
  FileSearch,
  LayoutGrid,
  Binary,
  GitCompare,
  Type,
  Upload,
  Workflow,
  Menu,
  X,
  Sun,
  Moon,
} from 'lucide-react';
import type { AnalyzedFile, NavSection, OffsetAnnotation } from './types';
import { analyzeBytes, compareFilesByBlock } from './lib/binaryAnalysis';
import { OverviewView } from './components/OverviewView';
import { HeatmapView } from './components/HeatmapView';
import { HexInspectorView } from './components/HexInspectorView';
import { BinaryDiffView } from './components/BinaryDiffView';
import { StringsView } from './components/StringsView';
import { UploadCompareView } from './components/UploadCompareView';
import { WorkflowsView } from './components/WorkflowsView';

const ANNOTATIONS_KEY = 'octoparse-experiment-annotations-v1';
const THEME_KEY = 'octoparse-theme';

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
  { id: 'hex', label: 'Hex Inspector', icon: Binary },
  { id: 'diff', label: 'Block Diff', icon: GitCompare },
  { id: 'strings', label: 'ASCII Strings', icon: Type },
  { id: 'compare', label: 'Upload & Compare', icon: Upload },
  { id: 'workflows', label: 'Workflow Specs', icon: Workflow },
];

export function App() {
  const [section, setSection] = useState<NavSection>('overview');
  const [files, setFiles] = useState<AnalyzedFile[]>([]);
  const [readmeText, setReadmeText] = useState('');
  const [selectedFileId, setSelectedFileId] = useState('repo-video-info');
  const [jumpTarget, setJumpTarget] = useState<{ offset: number; nonce: number } | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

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

  const otdDiff = useMemo(() => {
    const otds = files.filter(
      (f) => f.source === 'repository' && f.name.toLowerCase().endsWith('.otd')
    );
    if (otds.length < 2) return null;
    return compareFilesByBlock(otds[0].bytes, otds[1].bytes);
  }, [files]);

  const handleSelectFileAndNavigate = (fileId: string, next: NavSection) => {
    setSelectedFileId(fileId);
    setSection(next);
    setMobileMenuOpen(false);
  };

  const handleOpenOffsetInHex = (fileId: string, offset: number) => {
    setSelectedFileId(fileId);
    setJumpTarget({ offset, nonce: Date.now() });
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

  const handleRemoveAnnotation = (id: string) => {
    setAnnotations((prev) => prev.filter((a) => a.id !== id));
  };

  const handleAddUploaded = (file: AnalyzedFile) => {
    setFiles((prev) => [...prev, file]);
  };

  const handleRemoveUploaded = (id: string) => {
    setFiles((prev) => prev.filter((f) => f.id !== id));
    if (selectedFileId === id) {
      setSelectedFileId('repo-video-info');
    }
  };

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === section)?.label ?? 'Overview';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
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
          className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-200 dark:border-slate-800 dark:bg-slate-900 lg:static lg:translate-x-0 ${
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

          <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Primary">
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
                  className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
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

          <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <div className="font-medium text-slate-700 dark:text-slate-300">Source Repo</div>
            <div className="mt-1 truncate font-mono text-[11px]">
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
                onClick={() => setIsDark((prev) => !prev)}
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
                title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
              >
                {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>
              <button
                type="button"
                onClick={() => setSection('compare')}
                className="shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
              >
                Upload .otd
              </button>
            </div>
          </header>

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
                    diff={otdDiff}
                    annotations={annotations}
                    onRemoveAnnotation={handleRemoveAnnotation}
                    onSelectFileAndNavigate={handleSelectFileAndNavigate}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                    onNavigate={setSection}
                  />
                )}
                {section === 'heatmap' && (
                  <HeatmapView
                    files={files}
                    selectedFileId={selectedFileId}
                    onSelectFileId={setSelectedFileId}
                    annotations={annotations}
                    onAddAnnotation={handleAddAnnotation}
                    onOpenOffsetInHex={handleOpenOffsetInHex}
                  />
                )}
                {section === 'hex' && (
                  <HexInspectorView
                    files={files}
                    selectedFileId={selectedFileId}
                    onSelectFileId={setSelectedFileId}
                    diff={otdDiff}
                    jumpTarget={jumpTarget}
                    annotations={annotations}
                    onAddAnnotation={handleAddAnnotation}
                  />
                )}
                {section === 'diff' && <BinaryDiffView files={files} />}
                {section === 'strings' && (
                  <StringsView
                    files={files}
                    selectedFileId={selectedFileId}
                    onSelectFileId={setSelectedFileId}
                  />
                )}
                {section === 'compare' && (
                  <UploadCompareView
                    files={files}
                    onAddFile={handleAddUploaded}
                    onRemoveUploaded={handleRemoveUploaded}
                    onSelectFileAndNavigate={handleSelectFileAndNavigate}
                  />
                )}
                {section === 'workflows' && <WorkflowsView />}
              </>
            )}
          </main>
        </div>
      </div>
    </div>
  );
}

export default App;
