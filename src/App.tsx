import { useEffect, useMemo, useState } from 'react';
import {
  FileSearch,
  Binary,
  GitCompare,
  Type,
  Upload,
  Workflow,
  Menu,
  X,
} from 'lucide-react';
import type { AnalyzedFile, NavSection } from './types';
import { analyzeBytes, compareFilesByBlock } from './lib/binaryAnalysis';
import { OverviewView } from './components/OverviewView';
import { HexInspectorView } from './components/HexInspectorView';
import { BinaryDiffView } from './components/BinaryDiffView';
import { StringsView } from './components/StringsView';
import { UploadCompareView } from './components/UploadCompareView';
import { WorkflowsView } from './components/WorkflowsView';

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
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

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
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Mobile drawer backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/30 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <div className="flex min-h-screen">
        {/* Sidebar */}
        <aside
          className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-200 lg:static lg:translate-x-0 ${
            mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
          }`}
        >
          <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5">
            <span className="font-display text-sm font-bold tracking-tight text-slate-900 whitespace-nowrap">
              Octoparse Inspector
            </span>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="rounded p-1 text-slate-500 hover:bg-slate-100 lg:hidden"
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
                      ? 'bg-slate-100 text-slate-900'
                      : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${active ? 'text-blue-700' : 'text-slate-400'}`}
                  />
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-500">
            <div className="font-medium text-slate-700">Source Repo</div>
            <div className="mt-1 truncate font-mono text-[11px]">
              IsmayilOfficial/Octoparse-Experiment
            </div>
          </div>
        </aside>

        {/* Main workspace */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white px-5 lg:px-8">
            <div className="flex min-w-0 items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="rounded-md p-1.5 text-slate-600 hover:bg-slate-100 lg:hidden"
                aria-label="Open navigation"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div className="truncate text-sm text-slate-500">
                <span>Octoparse-Experiment</span>
                <span className="mx-2 text-slate-300">/</span>
                <span className="font-medium text-slate-900">{currentNavLabel}</span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSection('compare')}
              className="shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap"
            >
              Upload .otd
            </button>
          </header>

          <main className="mx-auto w-full max-w-6xl flex-1 px-5 py-8 lg:px-8">
            {loading ? (
              <div className="space-y-4">
                <div className="h-8 w-64 animate-pulse rounded bg-slate-200" />
                <div className="h-24 w-full animate-pulse rounded border border-slate-200 bg-white" />
                <div className="h-64 w-full animate-pulse rounded border border-slate-200 bg-white" />
              </div>
            ) : loadError ? (
              <div className="border border-red-200 bg-red-50 p-5 text-sm text-red-800">
                {loadError}
              </div>
            ) : (
              <>
                {section === 'overview' && (
                  <OverviewView
                    files={files}
                    readmeText={readmeText}
                    diff={otdDiff}
                    onSelectFileAndNavigate={handleSelectFileAndNavigate}
                    onNavigate={setSection}
                  />
                )}
                {section === 'hex' && (
                  <HexInspectorView
                    files={files}
                    selectedFileId={selectedFileId}
                    onSelectFileId={setSelectedFileId}
                    diff={otdDiff}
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
