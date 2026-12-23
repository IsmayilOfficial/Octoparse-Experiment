import type {
  AnalyzedFile,
  AnnotationCategory,
  OffsetAnnotation,
  PatternRule,
  SavedRangeBookmark,
  WorkflowTemplate,
} from '../types';
import { bytesToBase64 } from './cryptanalysis';

export const ANNOTATIONS_KEY = 'octoparse-experiment-annotations-v1';
export const RANGES_KEY = 'octoparse-experiment-ranges-v1';
export const RULES_STORAGE_KEY = 'octoparse-experiment-scanner-rules-v1';
export const WORKFLOWS_STORAGE_KEY = 'octoparse-experiment-workflows-v1';
export const THEME_KEY = 'octoparse-theme';

const MAX_EMBEDDED_FILE_BYTES = 256 * 1024;
const VALID_CATEGORIES: AnnotationCategory[] = [
  'Header',
  'Key Material',
  'Payload',
  'Anomaly',
  'Note',
];

export interface SnapshotUploadedFile {
  name: string;
  size: number;
  sha256: string;
  crc32Hex: string;
  adler32Hex: string;
  entropy: number;
  dataBase64?: string;
}

export interface WorkspaceSnapshot {
  app: 'octoparse-inspector';
  version: 1;
  exportedAt: string;
  theme: 'light' | 'dark';
  selectedFileName: string;
  compareFileName: string;
  annotations: OffsetAnnotation[];
  savedRanges: SavedRangeBookmark[];
  scannerRules: PatternRule[];
  workflows: WorkflowTemplate[];
  uploadedFiles: SnapshotUploadedFile[];
}

export function buildWorkspaceSnapshot(input: {
  theme: 'light' | 'dark';
  selectedFileName: string;
  compareFileName: string;
  annotations: OffsetAnnotation[];
  savedRanges: SavedRangeBookmark[];
  scannerRules: PatternRule[];
  workflows: WorkflowTemplate[];
  files: AnalyzedFile[];
}): WorkspaceSnapshot {
  const uploadedFiles: SnapshotUploadedFile[] = input.files
    .filter((f) => f.source === 'uploaded')
    .map((f) => ({
      name: f.name,
      size: f.size,
      sha256: f.sha256,
      crc32Hex: f.crc32Hex,
      adler32Hex: f.adler32Hex,
      entropy: Number(f.entropy.toFixed(5)),
      ...(f.size <= MAX_EMBEDDED_FILE_BYTES ? { dataBase64: bytesToBase64(f.bytes) } : {}),
    }));

  return {
    app: 'octoparse-inspector',
    version: 1,
    exportedAt: new Date().toISOString(),
    theme: input.theme,
    selectedFileName: input.selectedFileName,
    compareFileName: input.compareFileName,
    annotations: input.annotations,
    savedRanges: input.savedRanges,
    scannerRules: input.scannerRules,
    workflows: input.workflows,
    uploadedFiles,
  };
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = window.atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export interface ParsedWorkspaceSnapshot {
  theme?: 'light' | 'dark';
  selectedFileName?: string;
  compareFileName?: string;
  annotations?: OffsetAnnotation[];
  savedRanges?: SavedRangeBookmark[];
  scannerRules?: PatternRule[];
  workflows?: WorkflowTemplate[];
  embeddedFiles: { name: string; bytes: Uint8Array }[];
  skippedLargeFileNames: string[];
}

export function parseWorkspaceSnapshot(raw: string): {
  snapshot?: ParsedWorkspaceSnapshot;
  error?: string;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { error: 'Invalid JSON file.' };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { error: 'Expected a workspace snapshot JSON object.' };
  }

  const obj = parsed as Record<string, unknown>;
  const result: ParsedWorkspaceSnapshot = {
    embeddedFiles: [],
    skippedLargeFileNames: [],
  };

  if (obj.theme === 'dark' || obj.theme === 'light') {
    result.theme = obj.theme;
  }
  if (typeof obj.selectedFileName === 'string' && obj.selectedFileName.trim()) {
    result.selectedFileName = obj.selectedFileName.trim();
  }
  if (typeof obj.compareFileName === 'string' && obj.compareFileName.trim()) {
    result.compareFileName = obj.compareFileName.trim();
  }

  if (Array.isArray(obj.annotations)) {
    const clean: OffsetAnnotation[] = [];
    for (const item of obj.annotations) {
      if (item && typeof item === 'object' && 'fileName' in item && 'label' in item) {
        const rec = item as Partial<OffsetAnnotation>;
        clean.push({
          id:
            typeof rec.id === 'string' && rec.id
              ? rec.id
              : `note-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          fileName: String(rec.fileName),
          offset: Math.max(0, Math.floor(Number(rec.offset) || 0)),
          label: String(rec.label),
          category: VALID_CATEGORIES.includes(rec.category as AnnotationCategory)
            ? (rec.category as AnnotationCategory)
            : 'Note',
          note: String(rec.note ?? ''),
          createdAt: rec.createdAt ? String(rec.createdAt) : new Date().toISOString(),
        });
      }
    }
    result.annotations = clean;
  }

  if (Array.isArray(obj.savedRanges)) {
    const clean: SavedRangeBookmark[] = [];
    for (const item of obj.savedRanges) {
      if (
        item &&
        typeof item === 'object' &&
        'fileName' in item &&
        'name' in item &&
        'startOffset' in item &&
        'endOffset' in item
      ) {
        const rec = item as Partial<SavedRangeBookmark>;
        const s = Math.max(0, Math.floor(Number(rec.startOffset) || 0));
        const e = Math.max(s, Math.floor(Number(rec.endOffset) || s));
        clean.push({
          id:
            typeof rec.id === 'string' && rec.id
              ? rec.id
              : `range-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          fileName: String(rec.fileName),
          name: String(rec.name),
          startOffset: s,
          endOffset: e,
          length: e - s + 1,
          category: VALID_CATEGORIES.includes(rec.category as AnnotationCategory)
            ? (rec.category as AnnotationCategory)
            : 'Note',
          note: String(rec.note ?? ''),
          crc32: String(rec.crc32 ?? '—'),
          adler32: String(rec.adler32 ?? '—'),
          entropy: Number.isFinite(Number(rec.entropy)) ? Number(rec.entropy) : 0,
          createdAt: rec.createdAt ? String(rec.createdAt) : new Date().toISOString(),
        });
      }
    }
    result.savedRanges = clean;
  }

  if (Array.isArray(obj.scannerRules)) {
    const clean: PatternRule[] = [];
    for (const item of obj.scannerRules) {
      if (
        item &&
        typeof item === 'object' &&
        'name' in item &&
        'mode' in item &&
        'pattern' in item
      ) {
        const rec = item as Partial<PatternRule>;
        if (rec.mode !== 'hex' && rec.mode !== 'ascii' && rec.mode !== 'regex') continue;
        clean.push({
          id:
            typeof rec.id === 'string' && rec.id
              ? rec.id
              : `rule-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          name: String(rec.name),
          mode: rec.mode,
          pattern: String(rec.pattern),
          caseSensitive: Boolean(rec.caseSensitive),
          description: String(rec.description ?? ''),
          enabled: rec.enabled !== false,
          isBuiltIn: Boolean(rec.isBuiltIn),
        });
      }
    }
    if (clean.length > 0) result.scannerRules = clean;
  }

  if (Array.isArray(obj.workflows)) {
    const clean: WorkflowTemplate[] = [];
    for (const item of obj.workflows) {
      if (item && typeof item === 'object' && 'id' in item && 'title' in item && 'fields' in item) {
        const rec = item as WorkflowTemplate;
        if (Array.isArray(rec.fields)) clean.push(rec);
      }
    }
    if (clean.length > 0) result.workflows = clean;
  }

  if (Array.isArray(obj.uploadedFiles)) {
    for (const item of obj.uploadedFiles) {
      if (!item || typeof item !== 'object' || !('name' in item)) continue;
      const rec = item as Partial<SnapshotUploadedFile>;
      if (!rec.name) continue;
      if (typeof rec.dataBase64 === 'string' && rec.dataBase64.length > 0) {
        try {
          const bytes = base64ToBytes(rec.dataBase64);
          result.embeddedFiles.push({ name: String(rec.name), bytes });
        } catch {
          result.skippedLargeFileNames.push(String(rec.name));
        }
      } else {
        result.skippedLargeFileNames.push(String(rec.name));
      }
    }
  }

  const hasAnything =
    result.annotations !== undefined ||
    result.savedRanges !== undefined ||
    result.scannerRules !== undefined ||
    result.workflows !== undefined ||
    result.embeddedFiles.length > 0;

  if (!hasAnything) {
    return { error: 'Snapshot contains no recognized workspace sections.' };
  }

  return { snapshot: result };
}
