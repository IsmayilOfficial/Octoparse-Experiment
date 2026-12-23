import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Copy,
  Check,
  Search,
  BookmarkPlus,
  Bookmark,
  Trash2,
  Download,
  Upload,
  Braces,
  Pencil,
  Undo2,
  Redo2,
  RotateCcw,
} from 'lucide-react';
import type {
  AnalyzedFile,
  AnnotationCategory,
  BlockDiffResult,
  JumpTarget,
  OffsetAnnotation,
  SavedRangeBookmark,
} from '../types';
import {
  bytesToHexString,
  classifyEntropy,
  computeAdler32Hex,
  computeChiSquare,
  computeCrc32Hex,
  computeEntropy,
  computeSha256,
  downloadBytesFile,
  downloadTextFile,
  toHex,
} from '../lib/binaryAnalysis';
import { decodeAtOffset, sliceToPrintableAscii, xorTransform } from '../lib/cryptanalysis';
import { generateSliceSnippet, type SnippetFormat } from '../lib/snippetExport';
import {
  applyBytePatches,
  exportPatchesAsIps,
  exportPatchesAsJson,
  exportPatchesAsTextDiff,
  getSortedPatchEntries,
  parseHexByteInput,
  parseIpsPatch,
  type BytePatchMap,
} from '../lib/hexPatch';
import {
  STRUCT_FIELD_COLORS,
  buildStructOffsetMap,
  parseStructTemplate,
} from '../lib/structTemplate';
import {
  StructTemplatePanel,
  loadInitialStructTemplate,
} from './StructTemplatePanel';

export interface FilePatchState {
  patches: BytePatchMap;
  undo: BytePatchMap[];
  redo: BytePatchMap[];
}

const EMPTY_PATCH_STATE: FilePatchState = { patches: {}, undo: [], redo: [] };

interface HexInspectorViewProps {
  files: AnalyzedFile[];
  selectedFileId: string;
  compareFileName?: string;
  onSelectFileId: (id: string) => void;
  diff: BlockDiffResult | null;
  jumpTarget?: JumpTarget | null;
  annotations: OffsetAnnotation[];
  onAddAnnotation: (entry: Omit<OffsetAnnotation, 'id' | 'createdAt'>) => void;
  savedRanges: SavedRangeBookmark[];
  onAddRange: (entry: Omit<SavedRangeBookmark, 'id' | 'createdAt'>) => void;
  onRemoveRange: (id: string) => void;
  patchState?: FilePatchState;
  onChangePatchState?: (fileId: string, next: FilePatchState) => void;
}

const BYTES_PER_ROW = 16;
const ROWS_PER_PAGE = 24;

function parseOffsetInput(raw: string, maxLen: number): number | null {
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned) return null;
  const parsed = cleaned.startsWith('0x') ? parseInt(cleaned, 16) : parseInt(cleaned, 10);
  if (Number.isNaN(parsed) || parsed < 0 || parsed >= maxLen) return null;
  return parsed;
}

export function HexInspectorView({
  files,
  selectedFileId,
  compareFileName,
  onSelectFileId,
  diff,
  jumpTarget,
  annotations,
  onAddAnnotation,
  savedRanges,
  onAddRange,
  onRemoveRange,
  patchState,
  onChangePatchState,
}: HexInspectorViewProps) {
  const [page, setPage] = useState(0);
  const [jumpInput, setJumpInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightOffset, setHighlightOffset] = useState<number>(0);
  const [rangeEnd, setRangeEnd] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [rangeStartInput, setRangeStartInput] = useState('0x0000');
  const [rangeEndInput, setRangeEndInput] = useState('');
  const [rangeLenInput, setRangeLenInput] = useState('');
  const [rangeSha256, setRangeSha256] = useState<string>('');
  const [rangeBookmarkName, setRangeBookmarkName] = useState('');
  const [rangeBookmarkCategory, setRangeBookmarkCategory] = useState<AnnotationCategory>('Header');
  const [rangeBookmarkNote, setRangeBookmarkNote] = useState('');

  const [copiedRow, setCopiedRow] = useState<number | null>(null);
  const [copiedKey, setCopiedKey] = useState<'hex' | 'ascii' | 'sha' | 'snippet' | null>(null);
  const [snippetFormat, setSnippetFormat] = useState<SnippetFormat>('python');
  const [pinLabel, setPinLabel] = useState('');
  const [pinCategory, setPinCategory] = useState<AnnotationCategory>('Note');
  const [littleEndian, setLittleEndian] = useState(true);
  const [quickXorKey, setQuickXorKey] = useState(0x00);
  const [sparkHoverIdx, setSparkHoverIdx] = useState<number | null>(null);

  // In-memory hex editor state (non-destructive overlay)
  const [editMode, setEditMode] = useState(false);
  const [editByteInput, setEditByteInput] = useState('');
  const [editError, setEditError] = useState<string | null>(null);
  const [ipsMessage, setIpsMessage] = useState<string | null>(null);
  const ipsInputRef = useRef<HTMLInputElement | null>(null);
  const [localPatchStates, setLocalPatchStates] = useState<Record<string, FilePatchState>>({});

  // Custom binary struct template parser state
  const [showStructParser, setShowStructParser] = useState(false);
  const [structTemplateText, setStructTemplateText] = useState<string>(() =>
    loadInitialStructTemplate()
  );
  const [structBaseMode, setStructBaseMode] = useState<'start' | 'anchor'>('start');
  const [structOverlayEnabled, setStructOverlayEnabled] = useState(true);

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];
  const activePatchState: FilePatchState =
    patchState ?? (activeFile ? localPatchStates[activeFile.id] : undefined) ?? EMPTY_PATCH_STATE;
  const originalBytes = useMemo(() => activeFile?.bytes ?? new Uint8Array(), [activeFile]);
  const bytes = useMemo(
    () => applyBytePatches(originalBytes, activePatchState.patches),
    [originalBytes, activePatchState.patches]
  );
  const patchEntries = useMemo(
    () => getSortedPatchEntries(originalBytes, activePatchState.patches),
    [originalBytes, activePatchState.patches]
  );
  const totalRows = Math.max(1, Math.ceil(bytes.length / BYTES_PER_ROW));
  const totalPages = Math.max(1, Math.ceil(totalRows / ROWS_PER_PAGE));
  const safePage = Math.min(page, totalPages - 1);
  const safeOffset = Math.min(highlightOffset, Math.max(0, bytes.length - 1));

  useEffect(() => {
    if (bytes.length > 0) {
      setEditByteInput(toHex(bytes[safeOffset]));
      setEditError(null);
    }
  }, [safeOffset, bytes]);

  const updatePatchState = (next: FilePatchState) => {
    if (!activeFile) return;
    if (onChangePatchState) {
      onChangePatchState(activeFile.id, next);
    } else {
      setLocalPatchStates((prev) => ({ ...prev, [activeFile.id]: next }));
    }
  };

  const commitByteChange = (offset: number, newVal: number, advance = false) => {
    if (!activeFile || offset < 0 || offset >= originalBytes.length) return;
    const clean = newVal & 0xff;
    const nextPatches: BytePatchMap = { ...activePatchState.patches };
    if (clean === originalBytes[offset]) {
      delete nextPatches[offset];
    } else {
      nextPatches[offset] = clean;
    }
    const prevVal = bytes[offset];
    if (prevVal === clean) {
      if (advance && offset + 1 < originalBytes.length) {
        const nextOff = offset + 1;
        setHighlightOffset(nextOff);
        setPage(Math.floor(Math.floor(nextOff / BYTES_PER_ROW) / ROWS_PER_PAGE));
      }
      return;
    }
    updatePatchState({
      patches: nextPatches,
      undo: [...activePatchState.undo.slice(-49), activePatchState.patches],
      redo: [],
    });
    if (advance && offset + 1 < originalBytes.length) {
      const nextOff = offset + 1;
      setHighlightOffset(nextOff);
      setPage(Math.floor(Math.floor(nextOff / BYTES_PER_ROW) / ROWS_PER_PAGE));
    }
  };

  const handleApplyByteEdit = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseHexByteInput(editByteInput);
    if (parsed === null) {
      setEditError('Enter hex 00–FF');
      return;
    }
    setEditError(null);
    commitByteChange(safeOffset, parsed, true);
  };

  const handleFillRangeZero = () => {
    if (!activeFile || !selectionRange) return;
    const nextPatches: BytePatchMap = { ...activePatchState.patches };
    let changed = false;
    const end = Math.min(selectionRange.end, selectionRange.start + 4095);
    for (let i = selectionRange.start; i <= end; i++) {
      if (bytes[i] !== 0x00) changed = true;
      if (originalBytes[i] === 0x00) delete nextPatches[i];
      else nextPatches[i] = 0x00;
    }
    if (!changed) return;
    updatePatchState({
      patches: nextPatches,
      undo: [...activePatchState.undo.slice(-49), activePatchState.patches],
      redo: [],
    });
  };

  const handleUndoPatch = () => {
    if (activePatchState.undo.length === 0) return;
    const previous = activePatchState.undo[activePatchState.undo.length - 1];
    updatePatchState({
      patches: previous,
      undo: activePatchState.undo.slice(0, -1),
      redo: [activePatchState.patches, ...activePatchState.redo.slice(0, 49)],
    });
  };

  const handleRedoPatch = () => {
    if (activePatchState.redo.length === 0) return;
    const next = activePatchState.redo[0];
    updatePatchState({
      patches: next,
      undo: [...activePatchState.undo.slice(-49), activePatchState.patches],
      redo: activePatchState.redo.slice(1),
    });
  };

  const handleRevertAllPatches = () => {
    if (patchEntries.length === 0) return;
    setIpsMessage(null);
    updatePatchState({
      patches: {},
      undo: [...activePatchState.undo.slice(-49), activePatchState.patches],
      redo: [],
    });
  };

  const handleImportIpsFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !activeFile) return;
    try {
      const buf = await file.arrayBuffer();
      const res = parseIpsPatch(new Uint8Array(buf), originalBytes.length, originalBytes);
      if (res.error) {
        setEditError(res.error);
        setIpsMessage(null);
        return;
      }
      const nextPatches: BytePatchMap = { ...activePatchState.patches };
      for (const [k, v] of Object.entries(res.patches)) {
        const off = Number(k);
        if (originalBytes[off] === v) delete nextPatches[off];
        else nextPatches[off] = v;
      }
      updatePatchState({
        patches: nextPatches,
        undo: [...activePatchState.undo.slice(-49), activePatchState.patches],
        redo: [],
      });
      setEditMode(true);
      setEditError(null);
      setIpsMessage(
        `Applied ${res.appliedCount} B from ${file.name} (${res.hunkCount} hunk${res.hunkCount === 1 ? '' : 's'}${res.skippedCount > 0 ? `, ${res.skippedCount} OOB skipped` : ''}).`
      );
    } catch {
      setEditError('Failed to read IPS patch file.');
      setIpsMessage(null);
    }
  };

  const structParsed = useMemo(
    () =>
      parseStructTemplate(
        bytes,
        structTemplateText,
        structBaseMode === 'start' ? 0 : safeOffset
      ),
    [bytes, structTemplateText, structBaseMode, safeOffset]
  );

  const structOffsetMap = useMemo(
    () =>
      showStructParser && structOverlayEnabled
        ? buildStructOffsetMap(structParsed.fields)
        : new Map(),
    [showStructParser, structOverlayEnabled, structParsed.fields]
  );

  useEffect(() => {
    const handleMouseUp = () => setIsDragging(false);
    window.addEventListener('mouseup', handleMouseUp);
    return () => window.removeEventListener('mouseup', handleMouseUp);
  }, []);

  const selectionRange = useMemo(() => {
    if (rangeEnd === null || bytes.length === 0) return null;
    const clampedEnd = Math.min(Math.max(0, rangeEnd), bytes.length - 1);
    const start = Math.min(safeOffset, clampedEnd);
    const end = Math.max(safeOffset, clampedEnd);
    return { start, end, length: end - start + 1 };
  }, [safeOffset, rangeEnd, bytes.length]);

  useEffect(() => {
    if (selectionRange) {
      setRangeStartInput(`0x${toHex(selectionRange.start, 4)}`);
      setRangeEndInput(`0x${toHex(selectionRange.end, 4)}`);
      setRangeLenInput(String(selectionRange.length));
    } else {
      setRangeStartInput(`0x${toHex(safeOffset, 4)}`);
      setRangeEndInput('');
      setRangeLenInput('');
    }
  }, [selectionRange, safeOffset]);

  const rangeStats = useMemo(() => {
    if (!selectionRange || bytes.length === 0) return null;
    const slice = bytes.subarray(selectionRange.start, selectionRange.end + 1);
    const { entropy, histogram } = computeEntropy(slice);
    const chiSquare = computeChiSquare(slice, histogram);
    let unique = 0;
    for (let i = 0; i < 256; i++) if (histogram[i] > 0) unique++;
    let printable = 0;
    let nulls = 0;
    for (let i = 0; i < slice.length; i++) {
      if (slice[i] >= 0x20 && slice[i] <= 0x7e) printable++;
      if (slice[i] === 0x00) nulls++;
    }
    return {
      slice,
      entropy,
      classification: classifyEntropy(entropy),
      chiSquare: chiSquare.statistic,
      unique,
      asciiPct: (printable / slice.length) * 100,
      nullPct: (nulls / slice.length) * 100,
      mod16: slice.length % 16,
      crc32: computeCrc32Hex(slice),
      adler32: computeAdler32Hex(slice),
    };
  }, [selectionRange, bytes]);

  useEffect(() => {
    let active = true;
    if (!rangeStats) {
      setRangeSha256('');
      return;
    }
    void computeSha256(rangeStats.slice).then((digest) => {
      if (active) setRangeSha256(digest);
    });
    return () => {
      active = false;
    };
  }, [rangeStats]);

  const snippetOutput = useMemo(() => {
    if (!selectionRange || !rangeStats || !activeFile) return null;
    return generateSliceSnippet(snippetFormat, {
      fileName: activeFile.name,
      startOffset: selectionRange.start,
      endOffset: selectionRange.end,
      bytes: rangeStats.slice,
      crc32: rangeStats.crc32,
      adler32: rangeStats.adler32,
      sha256: rangeSha256,
      entropy: rangeStats.entropy,
    });
  }, [selectionRange, rangeStats, activeFile, snippetFormat, rangeSha256]);

  useEffect(() => {
    if (!jumpTarget) return;
    const clampedStart = Math.max(0, Math.min(Math.max(0, bytes.length - 1), jumpTarget.offset));
    setHighlightOffset(clampedStart);
    if (jumpTarget.endOffset !== undefined && jumpTarget.endOffset >= clampedStart) {
      setRangeEnd(Math.min(Math.max(0, bytes.length - 1), jumpTarget.endOffset));
    } else {
      setRangeEnd(null);
    }
    setPage(Math.floor(Math.floor(clampedStart / BYTES_PER_ROW) / ROWS_PER_PAGE));
  }, [jumpTarget, bytes.length]);

  const sparklineData = useMemo(() => {
    if (bytes.length === 0) {
      return { bars: [] as { start: number; end: number; entropy: number }[], step: 16 };
    }
    const maxBars = 96;
    const rawStep = Math.ceil(bytes.length / maxBars);
    const step = bytes.length <= 16 ? bytes.length : Math.max(16, Math.ceil(rawStep / 16) * 16);
    const winTarget = Math.min(bytes.length, 256);
    const bars: { start: number; end: number; entropy: number }[] = [];

    for (let start = 0; start < bytes.length; start += step) {
      const end = Math.min(bytes.length - 1, start + step - 1);
      const center = Math.floor((start + end + 1) / 2);
      const winStart = Math.max(
        0,
        Math.min(bytes.length - winTarget, center - Math.floor(winTarget / 2))
      );
      const winSlice = bytes.subarray(winStart, Math.min(bytes.length, winStart + winTarget));
      const { entropy, histogram } = computeEntropy(winSlice);
      let unique = 0;
      for (let i = 0; i < 256; i++) {
        if (histogram[i] > 0) unique++;
      }
      const correction =
        winSlice.length > 0 ? (unique - 1) / (2 * winSlice.length * Math.LN2) : 0;
      const estimated = Math.min(8, Math.max(0, entropy + correction));
      bars.push({ start, end, entropy: estimated });
    }
    return { bars, step };
  }, [bytes]);

  const rows = useMemo(() => {
    const startRow = safePage * ROWS_PER_PAGE;
    const endRow = Math.min(totalRows, startRow + ROWS_PER_PAGE);
    const list: { offset: number; slice: Uint8Array }[] = [];
    for (let r = startRow; r < endRow; r++) {
      const offset = r * BYTES_PER_ROW;
      list.push({
        offset,
        slice: bytes.subarray(offset, Math.min(offset + BYTES_PER_ROW, bytes.length)),
      });
    }
    return list;
  }, [bytes, safePage, totalRows]);

  const pinnedByteSet = useMemo(() => {
    const set = new Set<number>();
    if (!activeFile) return set;
    for (const a of annotations) {
      if (a.fileName === activeFile.name) set.add(a.offset);
    }
    return set;
  }, [annotations, activeFile]);

  const decoded = useMemo(
    () => decodeAtOffset(bytes, safeOffset, littleEndian),
    [bytes, safeOffset, littleEndian]
  );

  const xorPreview16 = useMemo(() => {
    if (bytes.length === 0) return '';
    const slice = bytes.subarray(safeOffset, Math.min(bytes.length, safeOffset + 16));
    return sliceToPrintableAscii(xorTransform(slice, quickXorKey));
  }, [bytes, safeOffset, quickXorKey]);

  const applyRange = (start: number, end: number) => {
    if (bytes.length === 0) return;
    const s = Math.max(0, Math.min(bytes.length - 1, start));
    const e = Math.max(0, Math.min(bytes.length - 1, end));
    setHighlightOffset(Math.min(s, e));
    setRangeEnd(Math.max(s, e));
    setPage(Math.floor(Math.floor(Math.min(s, e) / BYTES_PER_ROW) / ROWS_PER_PAGE));
  };

  const handleApplyRangeForm = (e: React.FormEvent) => {
    e.preventDefault();
    if (bytes.length === 0) return;
    const parsedStart = parseOffsetInput(rangeStartInput, bytes.length) ?? safeOffset;
    const parsedEnd = parseOffsetInput(rangeEndInput, bytes.length);
    if (parsedEnd !== null) {
      applyRange(parsedStart, parsedEnd);
      return;
    }
    const lenVal = parseInt(rangeLenInput.trim(), 10);
    if (!Number.isNaN(lenVal) && lenVal > 0) {
      applyRange(parsedStart, Math.min(bytes.length - 1, parsedStart + lenVal - 1));
    }
  };

  const nudgeRangeEnd = (delta: number) => {
    if (bytes.length === 0) return;
    const baseStart = selectionRange ? selectionRange.start : safeOffset;
    const currentEnd = selectionRange ? selectionRange.end : safeOffset;
    const nextEnd = Math.max(baseStart, Math.min(bytes.length - 1, currentEnd + delta));
    setHighlightOffset(baseStart);
    setRangeEnd(nextEnd);
  };

  const handleFileChange = (id: string) => {
    onSelectFileId(id);
    setPage(0);
    setHighlightOffset(0);
    setRangeEnd(null);
  };

  const handleByteMouseDown = (absoluteOffset: number, shiftKey: boolean) => {
    if (shiftKey) {
      setRangeEnd(absoluteOffset);
      return;
    }
    setHighlightOffset(absoluteOffset);
    setRangeEnd(null);
    setIsDragging(true);
  };

  const handleByteMouseEnter = (absoluteOffset: number) => {
    if (!isDragging) return;
    setRangeEnd(absoluteOffset);
  };

  const handleJump = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseOffsetInput(jumpInput, bytes.length);
    if (parsed === null) return;
    const targetRow = Math.floor(parsed / BYTES_PER_ROW);
    setPage(Math.floor(targetRow / ROWS_PER_PAGE));
    setHighlightOffset(parsed);
    setRangeEnd(null);
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q || bytes.length === 0) return;

    const tokens = q.split(/\s+/);
    const isHexPattern = tokens.every((t) => /^[0-9a-fA-F]{2}$/.test(t));
    const needle = isHexPattern
      ? tokens.map((t) => parseInt(t, 16))
      : Array.from(q).map((c) => c.charCodeAt(0));

    const startSearch = safeOffset + 1;
    let found = -1;
    for (let i = startSearch; i <= bytes.length - needle.length; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) {
        if (bytes[i + j] !== needle[j]) {
          ok = false;
          break;
        }
      }
      if (ok) {
        found = i;
        break;
      }
    }
    if (found === -1 && startSearch > 0) {
      for (let i = 0; i < Math.min(startSearch, bytes.length - needle.length + 1); i++) {
        let ok = true;
        for (let j = 0; j < needle.length; j++) {
          if (bytes[i + j] !== needle[j]) {
            ok = false;
            break;
          }
        }
        if (ok) {
          found = i;
          break;
        }
      }
    }

    if (found !== -1) {
      setHighlightOffset(found);
      setRangeEnd(needle.length > 1 ? found + needle.length - 1 : null);
      setPage(Math.floor(Math.floor(found / BYTES_PER_ROW) / ROWS_PER_PAGE));
    }
  };

  const copyRowHex = async (offset: number, slice: Uint8Array) => {
    const line = `0x${toHex(offset, 4)}: ${Array.from(slice)
      .map((b) => toHex(b))
      .join(' ')}`;
    await navigator.clipboard.writeText(line);
    setCopiedRow(offset);
    window.setTimeout(() => setCopiedRow((prev) => (prev === offset ? null : prev)), 1500);
  };

  const copyRangeData = async (kind: 'hex' | 'ascii' | 'sha') => {
    if (!rangeStats) return;
    const text =
      kind === 'hex'
        ? bytesToHexString(rangeStats.slice)
        : kind === 'ascii'
          ? sliceToPrintableAscii(rangeStats.slice)
          : rangeSha256;
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopiedKey(kind);
    window.setTimeout(() => setCopiedKey((prev) => (prev === kind ? null : prev)), 1400);
  };

  const downloadRangeBin = () => {
    if (!selectionRange || !rangeStats || !activeFile) return;
    downloadBytesFile(
      `${activeFile.name}.0x${toHex(selectionRange.start, 4)}-0x${toHex(selectionRange.end, 4)}.bin`,
      rangeStats.slice
    );
  };

  const downloadRangeJson = () => {
    if (!selectionRange || !rangeStats || !activeFile) return;
    const payload = {
      file: activeFile.name,
      startOffset: selectionRange.start,
      startHex: `0x${toHex(selectionRange.start, 4)}`,
      endOffset: selectionRange.end,
      endHex: `0x${toHex(selectionRange.end, 4)}`,
      lengthBytes: selectionRange.length,
      mod16: rangeStats.mod16,
      crc32: rangeStats.crc32,
      adler32: rangeStats.adler32,
      sha256: rangeSha256,
      entropyBitsPerByte: Number(rangeStats.entropy.toFixed(5)),
      classification: rangeStats.classification,
      chiSquareDf255: Number(rangeStats.chiSquare.toFixed(2)),
      uniqueByteValues: rangeStats.unique,
      printableAsciiPercent: Number(rangeStats.asciiPct.toFixed(2)),
      nullBytePercent: Number(rangeStats.nullPct.toFixed(2)),
    };
    downloadTextFile(
      `${activeFile.name}.range-0x${toHex(selectionRange.start, 4)}.json`,
      JSON.stringify(payload, null, 2),
      'application/json'
    );
  };

  const handlePinOffset = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFile || !pinLabel.trim()) return;
    const note =
      selectionRange && rangeStats
        ? `Range 0x${toHex(selectionRange.start, 4)}–0x${toHex(selectionRange.end, 4)} (${selectionRange.length} B) · CRC32 ${rangeStats.crc32} · Adler-32 ${rangeStats.adler32} · H=${rangeStats.entropy.toFixed(3)}`
        : '';
    onAddAnnotation({
      fileName: activeFile.name,
      offset: selectionRange ? selectionRange.start : safeOffset,
      label: pinLabel.trim(),
      category: pinCategory,
      note,
    });
    setPinLabel('');
  };

  const handleSaveNamedRange = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFile || !selectionRange || !rangeStats || !rangeBookmarkName.trim()) return;
    onAddRange({
      fileName: activeFile.name,
      name: rangeBookmarkName.trim(),
      startOffset: selectionRange.start,
      endOffset: selectionRange.end,
      length: selectionRange.length,
      category: rangeBookmarkCategory,
      note: rangeBookmarkNote.trim(),
      crc32: rangeStats.crc32,
      adler32: rangeStats.adler32,
      entropy: Number(rangeStats.entropy.toFixed(4)),
    });
    setRangeBookmarkName('');
    setRangeBookmarkNote('');
  };

  if (!activeFile) return null;

  const hasSharedPrefix = Boolean(diff && diff.commonPrefixBytes > 0 && compareFileName !== activeFile.name);
  const fileSavedRanges = savedRanges.filter((r) => r.fileName === activeFile.name);
  const pageStart = safePage * ROWS_PER_PAGE * BYTES_PER_ROW;
  const pageEnd = Math.min(bytes.length - 1, (safePage + 1) * ROWS_PER_PAGE * BYTES_PER_ROW - 1);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Byte-Level Inspection
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Hex Dump &amp; Data Decoder
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowStructParser((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              showStructParser
                ? 'border-violet-600 bg-violet-600 text-white hover:bg-violet-700 dark:border-violet-500 dark:bg-violet-600'
                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800'
            }`}
          >
            <Braces className="h-3.5 w-3.5" />
            Struct Parser
          </button>
          <button
            type="button"
            onClick={() => setEditMode((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              editMode
                ? 'border-emerald-600 bg-emerald-600 text-white hover:bg-emerald-700 dark:border-emerald-500 dark:bg-emerald-600'
                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800'
            }`}
          >
            <Pencil className="h-3.5 w-3.5" />
            {editMode ? 'Editing' : 'Edit Mode'}
            {patchEntries.length > 0 && (
              <span
                className={`rounded px-1.5 py-0.5 font-mono text-[10px] leading-none tabular-nums ${
                  editMode
                    ? 'bg-emerald-800/70 text-white'
                    : 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/60 dark:text-emerald-200'
                }`}
              >
                {patchEntries.length}
              </span>
            )}
          </button>
          <label
            htmlFor="hex-file-select"
            className="text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
          >
            File
          </label>
          <select
            id="hex-file-select"
            value={activeFile.id}
            onChange={(e) => handleFileChange(e.target.value)}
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

      {/* Compact In-Memory Hex Editor & Patch Export Bar */}
      {(editMode || patchEntries.length > 0) && (
        <div className="flex flex-col gap-2 border border-emerald-200 bg-emerald-50/55 px-4 py-2.5 dark:border-emerald-900/60 dark:bg-emerald-950/25">
          {/* Row 1: Direct byte editing + IPS import status */}
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-semibold text-emerald-900 dark:text-emerald-200">
                0x{toHex(safeOffset, 4)}
              </span>
              <span className="font-mono text-[11px] text-slate-600 dark:text-slate-400">
                orig {toHex(originalBytes[safeOffset] ?? 0)} → cur {toHex(bytes[safeOffset] ?? 0)}
              </span>
              <form onSubmit={handleApplyByteEdit} className="flex items-center gap-1.5">
                <input
                  type="text"
                  value={editByteInput}
                  onChange={(e) => {
                    setEditByteInput(e.target.value.slice(0, 4));
                    setEditError(null);
                  }}
                  aria-label="New byte hex value"
                  placeholder="4F"
                  className="w-16 rounded-md border border-emerald-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:outline-none dark:border-emerald-700 dark:bg-slate-950 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="rounded-md bg-emerald-700 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-800 whitespace-nowrap dark:bg-emerald-600 dark:hover:bg-emerald-500"
                >
                  Write Byte
                </button>
              </form>
              <button
                type="button"
                onClick={() => commitByteChange(safeOffset, (bytes[safeOffset] ?? 0) - 1)}
                className="rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                title="Decrement byte by 1"
              >
                -1
              </button>
              <button
                type="button"
                onClick={() => commitByteChange(safeOffset, (bytes[safeOffset] ?? 0) + 1)}
                className="rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                title="Increment byte by 1"
              >
                +1
              </button>
              {selectionRange && (
                <button
                  type="button"
                  onClick={handleFillRangeZero}
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                >
                  Zero Range
                </button>
              )}
              {editError && (
                <span className="text-[11px] font-medium text-rose-700 dark:text-rose-400">
                  {editError}
                </span>
              )}
              {ipsMessage && !editError && (
                <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                  {ipsMessage}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-emerald-800 tabular-nums whitespace-nowrap dark:text-emerald-300">
                {patchEntries.length} modified
              </span>
              <input
                ref={ipsInputRef}
                type="file"
                accept=".ips,application/octet-stream"
                onChange={(e) => void handleImportIpsFile(e)}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => ipsInputRef.current?.click()}
                className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-white px-2 py-1 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100/70 whitespace-nowrap dark:border-emerald-700 dark:bg-slate-900 dark:text-emerald-300"
                title="Import a binary IPS patch file onto the active file"
              >
                <Upload className="h-3 w-3" />
                Import IPS
              </button>
            </div>
          </div>

          {/* Row 2: History & Patch exports */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-emerald-200/70 pt-2 dark:border-emerald-900/50">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={activePatchState.undo.length === 0}
                onClick={handleUndoPatch}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                title="Undo last byte edit"
              >
                <Undo2 className="h-3 w-3" />
                Undo
              </button>
              <button
                type="button"
                disabled={activePatchState.redo.length === 0}
                onClick={handleRedoPatch}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                title="Redo byte edit"
              >
                <Redo2 className="h-3 w-3" />
                Redo
              </button>
              <button
                type="button"
                disabled={patchEntries.length === 0}
                onClick={handleRevertAllPatches}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-rose-400"
                title="Revert all in-memory edits"
              >
                <RotateCcw className="h-3 w-3" />
                Revert
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-0.5 text-[10.5px] font-medium text-slate-500 dark:text-slate-400">
                Export:
              </span>
              <button
                type="button"
                disabled={patchEntries.length === 0}
                onClick={() => downloadBytesFile(`${activeFile.name}.patched.bin`, bytes)}
                className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-white px-2 py-1 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100/70 disabled:opacity-40 whitespace-nowrap dark:border-emerald-700 dark:bg-slate-900 dark:text-emerald-300"
              >
                <Download className="h-3 w-3" />
                Patched .bin
              </button>
              <button
                type="button"
                disabled={patchEntries.length === 0}
                onClick={() =>
                  downloadBytesFile(
                    `${activeFile.name}.ips`,
                    exportPatchesAsIps(originalBytes, activePatchState.patches)
                  )
                }
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                IPS
              </button>
              <button
                type="button"
                disabled={patchEntries.length === 0}
                onClick={() =>
                  downloadTextFile(
                    `${activeFile.name}.patch.json`,
                    exportPatchesAsJson(activeFile.name, originalBytes, activePatchState.patches),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                JSON
              </button>
              <button
                type="button"
                disabled={patchEntries.length === 0}
                onClick={() =>
                  downloadTextFile(
                    `${activeFile.name}.patch.txt`,
                    exportPatchesAsTextDiff(activeFile.name, originalBytes, activePatchState.patches),
                    'text/plain'
                  )
                }
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                Diff .txt
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Optional Custom Binary Struct Template Parser panel */}
      {showStructParser && (
        <StructTemplatePanel
          templateText={structTemplateText}
          onChangeTemplateText={setStructTemplateText}
          baseMode={structBaseMode}
          onChangeBaseMode={setStructBaseMode}
          anchorOffset={safeOffset}
          overlayEnabled={structOverlayEnabled}
          onChangeOverlayEnabled={setStructOverlayEnabled}
          parsed={structParsed}
          onHighlightField={(s, e) => applyRange(s, e)}
        />
      )}

      {/* Search / Jump / Pagination toolbar */}
      <div className="flex flex-col gap-3 border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <form onSubmit={handleSearch} className="flex items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search hex (41 D7) or ASCII"
                className="w-64 rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              Find Next
            </button>
          </form>

          <form onSubmit={handleJump} className="flex items-center gap-2">
            <input
              type="text"
              value={jumpInput}
              onChange={(e) => setJumpInput(e.target.value)}
              placeholder="Offset (e.g. 0x00C0)"
              className="w-40 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
            <button
              type="submit"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              Jump
            </button>
          </form>
        </div>

        <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span className="font-mono tabular-nums">
            Showing 0x{toHex(pageStart, 4)}–0x{toHex(Math.max(0, pageEnd), 4)}
          </span>
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="rounded-md border border-slate-300 p-1 text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              aria-label="Previous page"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <span className="px-2 font-mono tabular-nums text-slate-700 dark:text-slate-300">
              {safePage + 1} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="rounded-md border border-slate-300 p-1 text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              aria-label="Next page"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Granular Byte Range Selection Workbench bar */}
      <div className="space-y-3 border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <form onSubmit={handleApplyRangeForm} className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
              Byte Range
            </span>
            <input
              type="text"
              value={rangeStartInput}
              onChange={(e) => setRangeStartInput(e.target.value)}
              placeholder="Start (0x0000)"
              aria-label="Range start offset"
              className="w-24 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <span className="text-xs text-slate-400">to</span>
            <input
              type="text"
              value={rangeEndInput}
              onChange={(e) => {
                setRangeEndInput(e.target.value);
                setRangeLenInput('');
              }}
              placeholder="End (0x00BF)"
              aria-label="Range end offset"
              className="w-24 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <span className="text-xs text-slate-400">or len</span>
            <input
              type="text"
              value={rangeLenInput}
              onChange={(e) => {
                setRangeLenInput(e.target.value);
                setRangeEndInput('');
              }}
              placeholder="Bytes"
              aria-label="Range length in bytes"
              className="w-20 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <button
              type="submit"
              className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              Select
            </button>
            <div className="inline-flex items-center gap-1 pl-1">
              {([-16, -1, 1, 16] as const).map((step) => (
                <button
                  key={step}
                  type="button"
                  onClick={() => nudgeRangeEnd(step)}
                  className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                  title={`${step > 0 ? 'Expand' : 'Shrink'} range end by ${Math.abs(step)} byte${Math.abs(step) === 1 ? '' : 's'}`}
                >
                  {step > 0 ? `+${step}` : step}
                </button>
              ))}
            </div>
          </form>

          <div className="flex flex-wrap items-center gap-1.5">
            {hasSharedPrefix && diff && (
              <>
                <button
                  type="button"
                  onClick={() => applyRange(0, diff.commonPrefixBytes - 1)}
                  className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-blue-400 dark:hover:bg-slate-700"
                >
                  Prefix (0–{diff.commonPrefixBytes - 1})
                </button>
                <button
                  type="button"
                  onClick={() => applyRange(diff.commonPrefixBytes, bytes.length - 1)}
                  className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                >
                  After Prefix
                </button>
              </>
            )}
            <button
              type="button"
              onClick={() => {
                const bStart = Math.floor(safeOffset / 16) * 16;
                applyRange(bStart, Math.min(bytes.length - 1, bStart + 15));
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
            >
              16B Block
            </button>
            <button
              type="button"
              onClick={() => applyRange(pageStart, Math.max(pageStart, pageEnd))}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
            >
              Page
            </button>
            <button
              type="button"
              onClick={() => applyRange(0, bytes.length - 1)}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
            >
              All
            </button>
            {selectionRange && (
              <button
                type="button"
                onClick={() => setRangeEnd(null)}
                className="px-2 py-1 text-[11px] font-medium text-rose-700 hover:text-rose-800 whitespace-nowrap dark:text-rose-400"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Reusable Saved Named Byte Ranges strip */}
        {fileSavedRanges.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
              <Bookmark className="h-3 w-3 text-blue-700 dark:text-blue-400" />
              Saved Ranges ({fileSavedRanges.length}):
            </span>
            {fileSavedRanges.map((r) => {
              const isActive =
                selectionRange?.start === r.startOffset && selectionRange?.end === r.endOffset;
              return (
                <div
                  key={r.id}
                  className={`inline-flex items-center rounded border text-[11px] transition-colors ${
                    isActive
                      ? 'border-blue-600 bg-blue-50 text-blue-900 dark:border-blue-500 dark:bg-blue-950/60 dark:text-blue-100'
                      : 'border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => applyRange(r.startOffset, r.endOffset)}
                    className="px-2 py-0.5 text-left hover:text-blue-700 dark:hover:text-blue-300"
                    title={`${r.category} · ${r.length} B · CRC32 ${r.crc32} · H=${r.entropy.toFixed(3)}`}
                  >
                    <span className="font-medium">{r.name}</span>{' '}
                    <span className="font-mono text-[10px] opacity-75">
                      0x{toHex(r.startOffset, 4)}–0x{toHex(r.endOffset, 4)}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onRemoveRange(r.id)}
                    className="border-l border-slate-200 px-1.5 py-0.5 text-slate-400 hover:text-red-700 dark:border-slate-700 dark:hover:text-red-400"
                    aria-label={`Delete saved range ${r.name}`}
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Main split: Hex Table + Range Stats & Live Data Decoder */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <div className="text-xs text-slate-600 dark:text-slate-400">
            {hasSharedPrefix && diff
              ? `Blue-tinted rows (0x0000–0x${toHex(Math.max(0, diff.commonPrefixBytes - 1), 4)}) match ${compareFileName ?? 'File B'}. `
              : ''}
            Click-and-drag or <strong className="font-medium text-slate-800 dark:text-slate-200">Shift + Click</strong> across bytes to highlight a slice and calculate checksums and entropy.
          </div>

          <div className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            {/* Inline Mini Entropy Sparkline */}
            {sparklineData.bars.length > 0 && (
              <div className="border-b border-slate-200 bg-slate-50/75 px-4 py-2 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      Block Entropy Sparkline
                    </span>
                    <span className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
                      {sparklineData.step}B steps · dashed 7.5 crypto threshold
                    </span>
                  </div>
                  <div className="font-mono text-[10px] tabular-nums text-slate-600 dark:text-slate-300">
                    {sparkHoverIdx !== null && sparklineData.bars[sparkHoverIdx] ? (
                      <>
                        0x{toHex(sparklineData.bars[sparkHoverIdx].start, 4)}–0x
                        {toHex(sparklineData.bars[sparkHoverIdx].end, 4)} ·{' '}
                        <span className="font-semibold">
                          {sparklineData.bars[sparkHoverIdx].entropy.toFixed(2)} b/B
                        </span>
                      </>
                    ) : (
                      <>
                        File avg {activeFile.entropy.toFixed(2)} b/B · Page 0x{toHex(pageStart, 4)}–0x
                        {toHex(Math.max(0, pageEnd), 4)}
                      </>
                    )}
                  </div>
                </div>

                <svg
                  viewBox="0 0 640 32"
                  preserveAspectRatio="none"
                  className="h-8 w-full cursor-pointer select-none"
                  role="img"
                  aria-label={`Inline entropy sparkline for ${activeFile.name}`}
                  onMouseMove={(e) => {
                    const rect = e.currentTarget.getBoundingClientRect();
                    const ratio = Math.max(0, Math.min(0.9999, (e.clientX - rect.left) / rect.width));
                    const idx = Math.floor(ratio * sparklineData.bars.length);
                    setSparkHoverIdx(idx);
                  }}
                  onMouseLeave={() => setSparkHoverIdx(null)}
                  onClick={(e) => {
                    const rect = e.currentTarget.getBoundingClientRect();
                    const ratio = Math.max(0, Math.min(0.9999, (e.clientX - rect.left) / rect.width));
                    const idx = Math.floor(ratio * sparklineData.bars.length);
                    const target = sparklineData.bars[idx];
                    if (target) {
                      setHighlightOffset(target.start);
                      setRangeEnd(null);
                      setPage(Math.floor(Math.floor(target.start / BYTES_PER_ROW) / ROWS_PER_PAGE));
                    }
                  }}
                >
                  {/* Active page window */}
                  {bytes.length > 0 && (
                    <g>
                      <rect
                        x={(pageStart / bytes.length) * 640}
                        y={0}
                        width={Math.max(
                          4,
                          ((Math.max(pageStart, pageEnd) - pageStart + 1) / bytes.length) * 640
                        )}
                        height={32}
                        className="fill-blue-500/12 dark:fill-blue-400/18"
                      />
                      <rect
                        x={(pageStart / bytes.length) * 640}
                        y={0}
                        width={Math.max(
                          4,
                          ((Math.max(pageStart, pageEnd) - pageStart + 1) / bytes.length) * 640
                        )}
                        height={2}
                        className="fill-blue-600 dark:fill-blue-400"
                      />
                    </g>
                  )}

                  {/* Highlighted selection span */}
                  {selectionRange && bytes.length > 0 && (
                    <g>
                      <rect
                        x={(selectionRange.start / bytes.length) * 640}
                        y={0}
                        width={Math.max(3, (selectionRange.length / bytes.length) * 640)}
                        height={32}
                        className="fill-amber-400/25 dark:fill-amber-400/25"
                      />
                      <rect
                        x={(selectionRange.start / bytes.length) * 640}
                        y={30}
                        width={Math.max(3, (selectionRange.length / bytes.length) * 640)}
                        height={2}
                        className="fill-amber-500 dark:fill-amber-400"
                      />
                    </g>
                  )}

                  {/* Shared 192B prefix boundary marker */}
                  {hasSharedPrefix && diff && bytes.length > 0 && (
                    <line
                      x1={(diff.commonPrefixBytes / bytes.length) * 640}
                      y1={0}
                      x2={(diff.commonPrefixBytes / bytes.length) * 640}
                      y2={32}
                      className="stroke-blue-600/70 dark:stroke-blue-400/70"
                      strokeWidth={1}
                    />
                  )}

                  {/* Cryptographic 7.5 b/B threshold line */}
                  <line
                    x1={0}
                    y1={32 - (7.5 / 8) * 30}
                    x2={640}
                    y2={32 - (7.5 / 8) * 30}
                    className="stroke-rose-500/50 dark:stroke-rose-400/45"
                    strokeDasharray="3 3"
                    strokeWidth={0.8}
                  />

                  {/* Per-block entropy bars */}
                  {sparklineData.bars.map((bar, idx) => {
                    const count = sparklineData.bars.length;
                    const slotW = 640 / count;
                    const barW = Math.max(1.2, slotW - 0.8);
                    const h = Math.max(2, (bar.entropy / 8) * 30);
                    const isHovered = sparkHoverIdx === idx;
                    const colorClass =
                      bar.entropy >= 7.3
                        ? 'fill-rose-500/80 dark:fill-rose-400/80'
                        : bar.entropy >= 6.0
                          ? 'fill-amber-500/80 dark:fill-amber-400/80'
                          : 'fill-blue-600/80 dark:fill-blue-400/80';
                    return (
                      <rect
                        key={bar.start}
                        x={idx * slotW}
                        y={32 - h}
                        width={barW}
                        height={h}
                        rx={0.5}
                        className={`${colorClass} ${isHovered ? 'opacity-100' : 'opacity-85'}`}
                      />
                    );
                  })}

                  {/* Active byte anchor hairline */}
                  {bytes.length > 0 && (
                    <line
                      x1={(safeOffset / bytes.length) * 640}
                      y1={0}
                      x2={(safeOffset / bytes.length) * 640}
                      y2={32}
                      className="stroke-slate-900 dark:stroke-slate-100"
                      strokeWidth={1.2}
                    />
                  )}
                </svg>
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full min-w-[660px] border-collapse font-mono text-xs tabular-nums">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-left text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                    <th className="w-20 px-4 py-2">Offset</th>
                    <th className="px-2 py-2">
                      00 01 02 03 04 05 06 07 &nbsp; 08 09 0A 0B 0C 0D 0E 0F
                    </th>
                    <th className="w-40 px-2 py-2">ASCII</th>
                    <th className="w-10 px-2 py-2 text-right">Copy</th>
                  </tr>
                </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {rows.map(({ offset, slice }) => {
                  const inSharedPrefix = hasSharedPrefix && diff !== null && offset < diff.commonPrefixBytes;
                  const ascii = Array.from(slice)
                    .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '·'))
                    .join('');

                  return (
                    <tr
                      key={offset}
                      className={
                        inSharedPrefix
                          ? 'bg-blue-50/60 hover:bg-blue-50 dark:bg-blue-950/35 dark:hover:bg-blue-950/55'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }
                    >
                      <td className="px-4 py-1.5 font-medium text-slate-500 dark:text-slate-400">
                        0x{toHex(offset, 4)}
                      </td>
                      <td className="px-2 py-1.5 text-slate-800 dark:text-slate-200">
                        <div className="flex flex-wrap items-center gap-x-0.5">
                          {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
                            const absolute = offset + i;
                            const exists = i < slice.length;
                            const isAnchor = safeOffset === absolute;
                            const inSelection =
                              selectionRange !== null &&
                              absolute >= selectionRange.start &&
                              absolute <= selectionRange.end;
                            const isPinned = pinnedByteSet.has(absolute);
                            const isModified =
                              exists &&
                              Object.prototype.hasOwnProperty.call(
                                activePatchState.patches,
                                absolute
                              ) &&
                              activePatchState.patches[absolute] !== originalBytes[absolute];
                            const structField = exists ? structOffsetMap.get(absolute) : undefined;
                            return (
                              <span
                                key={i}
                                onMouseDown={(e) =>
                                  exists && handleByteMouseDown(absolute, e.shiftKey)
                                }
                                onMouseEnter={() => exists && handleByteMouseEnter(absolute)}
                                title={
                                  isModified
                                    ? `Modified: 0x${toHex(originalBytes[absolute])} → 0x${toHex(slice[i])}`
                                    : structField
                                      ? `${structField.name} (${structField.typeLabel}): ${structField.valueDisplay}`
                                      : undefined
                                }
                                className={`inline-block w-[1.25rem] cursor-pointer select-none rounded-sm text-center ${
                                  i === 8 ? 'ml-1.5' : ''
                                } ${
                                  isAnchor
                                    ? 'bg-amber-300 font-semibold text-slate-950 ring-1 ring-slate-900/50 dark:bg-amber-400 dark:ring-white/60'
                                    : isModified
                                      ? 'bg-emerald-100 font-semibold text-emerald-900 ring-1 ring-emerald-500/60 dark:bg-emerald-900/55 dark:text-emerald-200 dark:ring-emerald-400/60'
                                      : inSelection
                                        ? 'bg-amber-100 font-medium text-slate-900 dark:bg-amber-500/30 dark:text-amber-100'
                                        : structField
                                          ? STRUCT_FIELD_COLORS[structField.colorIndex]
                                          : isPinned
                                            ? 'bg-blue-200/80 font-semibold text-blue-950 dark:bg-blue-500/40 dark:text-blue-100'
                                            : exists
                                              ? 'hover:bg-slate-200/70 dark:hover:bg-slate-700/70'
                                              : 'text-slate-300 dark:text-slate-700'
                                }`}
                              >
                                {exists ? toHex(slice[i]) : '  '}
                              </span>
                            );
                          })}
                        </div>
                      </td>
                      <td className="px-2 py-1.5 tracking-tight text-slate-600 whitespace-pre dark:text-slate-400">
                        {ascii}
                      </td>
                      <td className="px-2 py-1.5 text-right">
                        <button
                          type="button"
                          onClick={() => copyRowHex(offset, slice)}
                          className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-200/60 hover:text-slate-700 dark:hover:bg-slate-700 dark:hover:text-slate-200"
                          aria-label={`Copy row at offset 0x${toHex(offset, 4)}`}
                        >
                          {copiedRow === offset ? (
                            <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Side panel: Range Selection Stats + Live Data Decoder */}
        <aside className="space-y-4 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          {selectionRange && rangeStats && (
            <div className="space-y-3 border-b border-slate-200 pb-4 dark:border-slate-800">
              <div>
                <div className="text-xs font-medium text-amber-700 dark:text-amber-400">
                  Highlighted Slice Statistics
                </div>
                <div className="mt-0.5 font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                  0x{toHex(selectionRange.start, 4)}–0x{toHex(selectionRange.end, 4)}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {selectionRange.length.toLocaleString()} B · mod 16 = {rangeStats.mod16} ·{' '}
                  <span className="font-medium text-slate-700 dark:text-slate-200">
                    {rangeStats.classification}
                  </span>
                </div>
              </div>

              {/* Entropy progress bar */}
              <div>
                <div className="flex justify-between text-[11px]">
                  <span className="text-slate-500 dark:text-slate-400">Shannon Entropy</span>
                  <span className="font-mono font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                    {rangeStats.entropy.toFixed(4)} / 8.00 b/B
                  </span>
                </div>
                <div className="mt-1 h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div
                    className={`h-full transition-all ${
                      rangeStats.entropy >= 7.5
                        ? 'bg-rose-500'
                        : rangeStats.entropy >= 6.0
                          ? 'bg-amber-500'
                          : rangeStats.entropy >= 3.5
                            ? 'bg-teal-500'
                            : 'bg-sky-500'
                    }`}
                    style={{ width: `${Math.min(100, (rangeStats.entropy / 8) * 100)}%` }}
                  />
                </div>
              </div>

              <dl className="divide-y divide-slate-100 text-xs dark:divide-slate-800">
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">CRC32 (IEEE)</dt>
                  <dd className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                    {rangeStats.crc32}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">Adler-32</dt>
                  <dd className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {rangeStats.adler32}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">SHA-256</dt>
                  <dd className="flex items-center gap-1.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    <span title={rangeSha256}>
                      {rangeSha256 ? `${rangeSha256.slice(0, 12)}…` : '…'}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyRangeData('sha')}
                      className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                      aria-label="Copy slice SHA-256"
                    >
                      {copiedKey === 'sha' ? (
                        <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                    </button>
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">Chi-Square (df=255)</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {rangeStats.chiSquare.toFixed(1)}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">Unique / Null %</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {rangeStats.unique}/256 · {rangeStats.nullPct.toFixed(1)}%
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">Printable ASCII</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {rangeStats.asciiPct.toFixed(1)}%
                  </dd>
                </div>
              </dl>

              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => copyRangeData('hex')}
                  className="inline-flex items-center justify-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  {copiedKey === 'hex' ? (
                    <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  Copy Hex
                </button>
                <button
                  type="button"
                  onClick={() => copyRangeData('ascii')}
                  className="inline-flex items-center justify-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  {copiedKey === 'ascii' ? (
                    <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  Copy ASCII
                </button>
                <button
                  type="button"
                  onClick={downloadRangeBin}
                  className="inline-flex items-center justify-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <Download className="h-3 w-3" />
                  Slice .bin
                </button>
                <button
                  type="button"
                  onClick={downloadRangeJson}
                  className="inline-flex items-center justify-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <Download className="h-3 w-3" />
                  Stats JSON
                </button>
              </div>

              {/* Compact Python / C / YARA Snippet Generator */}
              {snippetOutput && (
                <div className="space-y-1.5 border-t border-slate-100 pt-3 dark:border-slate-800">
                  <div className="flex items-center justify-between gap-2">
                    <div className="inline-flex rounded bg-slate-100 p-0.5 text-[10px] font-medium dark:bg-slate-800">
                      {(
                        [
                          { id: 'python', label: 'Python' },
                          { id: 'c', label: 'C' },
                          { id: 'yara', label: 'YARA' },
                        ] as const
                      ).map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          onClick={() => setSnippetFormat(tab.id)}
                          className={`rounded px-2 py-0.5 transition-colors ${
                            snippetFormat === tab.id
                              ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                              : 'text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          {tab.label}
                        </button>
                      ))}
                    </div>
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={async () => {
                          await navigator.clipboard.writeText(snippetOutput.code);
                          setCopiedKey('snippet');
                          window.setTimeout(
                            () => setCopiedKey((prev) => (prev === 'snippet' ? null : prev)),
                            1400
                          );
                        }}
                        className="inline-flex items-center gap-1 text-[10px] font-medium text-blue-700 hover:text-blue-800 dark:text-blue-400"
                      >
                        {copiedKey === 'snippet' ? (
                          <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        Copy
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          const ext =
                            snippetFormat === 'python'
                              ? 'py'
                              : snippetFormat === 'c'
                                ? 'h'
                                : 'yar';
                          downloadTextFile(
                            `${activeFile.name}.0x${toHex(selectionRange.start, 4)}.${ext}`,
                            snippetOutput.code
                          );
                        }}
                        className="text-[10px] font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                      >
                        Save
                      </button>
                    </div>
                  </div>
                  <pre className="max-h-36 overflow-auto border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] leading-4 text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
                    {snippetOutput.code}
                  </pre>
                </div>
              )}

              {/* Save Named Range Bookmark form */}
              <form
                onSubmit={handleSaveNamedRange}
                className="space-y-1.5 border-t border-slate-100 pt-3 dark:border-slate-800"
              >
                <div className="text-[11px] font-semibold text-slate-800 dark:text-slate-200">
                  Save Reusable Range Bookmark
                </div>
                <input
                  type="text"
                  value={rangeBookmarkName}
                  onChange={(e) => setRangeBookmarkName(e.target.value)}
                  placeholder="Range name (e.g. Shared Header)"
                  className="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
                <input
                  type="text"
                  value={rangeBookmarkNote}
                  onChange={(e) => setRangeBookmarkNote(e.target.value)}
                  placeholder="Optional note…"
                  className="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
                <div className="flex gap-1.5">
                  <select
                    value={rangeBookmarkCategory}
                    onChange={(e) => setRangeBookmarkCategory(e.target.value as AnnotationCategory)}
                    className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  >
                    <option value="Header">Header</option>
                    <option value="Key Material">Key Material</option>
                    <option value="Payload">Payload</option>
                    <option value="Anomaly">Anomaly</option>
                    <option value="Note">Note</option>
                  </select>
                  <button
                    type="submit"
                    disabled={!rangeBookmarkName.trim()}
                    className="inline-flex flex-1 items-center justify-center gap-1 rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500"
                  >
                    <BookmarkPlus className="h-3.5 w-3.5" />
                    Save Range
                  </button>
                </div>
              </form>
            </div>
          )}

          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Data Decoder
              </div>
              <div className="mt-0.5 font-mono text-lg font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                0x{toHex(safeOffset, 4)}{' '}
                <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
                  (byte {safeOffset})
                </span>
              </div>
            </div>
            <div className="inline-flex rounded-md bg-slate-100 p-0.5 text-[11px] font-medium dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setLittleEndian(true)}
                className={`rounded px-2 py-1 transition-colors ${
                  littleEndian
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                LE
              </button>
              <button
                type="button"
                onClick={() => setLittleEndian(false)}
                className={`rounded px-2 py-1 transition-colors ${
                  !littleEndian
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                BE
              </button>
            </div>
          </div>

          {decoded && (
            <>
              <div>
                <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                  <span>Binary (8-bit)</span>
                  <span className="font-mono">MSB 7..0 LSB</span>
                </div>
                <div className="mt-1.5 grid grid-cols-8 gap-1">
                  {decoded.binary8.split('').map((bit, i) => (
                    <div
                      key={i}
                      className={`rounded-sm py-1 text-center font-mono text-xs font-semibold ${
                        bit === '1'
                          ? 'bg-blue-600 text-white dark:bg-blue-500'
                          : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                      }`}
                    >
                      {bit}
                    </div>
                  ))}
                </div>
              </div>

              <dl className="divide-y divide-slate-100 text-xs dark:divide-slate-800">
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">uint8 / int8</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {decoded.uint8} / {decoded.int8}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">uint16 / int16</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {decoded.uint16 !== null ? `${decoded.uint16} / ${decoded.int16}` : '—'}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">uint32 / int32</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {decoded.uint32 !== null ? `${decoded.uint32} / ${decoded.int32}` : '—'}
                  </dd>
                </div>
                <div className="flex justify-between gap-3 py-1.5">
                  <dt className="shrink-0 text-slate-500 dark:text-slate-400">uint64</dt>
                  <dd className="truncate font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {decoded.uint64 ?? '—'}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">float32</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {decoded.float32 !== null
                      ? Number.isFinite(decoded.float32)
                        ? decoded.float32.toPrecision(6)
                        : String(decoded.float32)
                      : '—'}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">float64</dt>
                  <dd className="font-mono text-slate-900 tabular-nums dark:text-slate-100">
                    {decoded.float64 !== null
                      ? Number.isFinite(decoded.float64)
                        ? decoded.float64.toPrecision(6)
                        : String(decoded.float64)
                      : '—'}
                  </dd>
                </div>
                <div className="flex justify-between py-1.5">
                  <dt className="text-slate-500 dark:text-slate-400">UTF-8</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {decoded.utf8Char}
                  </dd>
                </div>
                {decoded.unixTimestampUtc && (
                  <div className="flex justify-between gap-2 py-1.5">
                    <dt className="shrink-0 text-slate-500 dark:text-slate-400">Unix UTC</dt>
                    <dd className="truncate font-mono text-[11px] text-slate-800 dark:text-slate-200">
                      {decoded.unixTimestampUtc}
                    </dd>
                  </div>
                )}
              </dl>

              <div className="space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-medium text-slate-500 dark:text-slate-400">
                    Next 16B XOR (0x{toHex(quickXorKey)})
                  </span>
                  <input
                    type="range"
                    min={0}
                    max={255}
                    value={quickXorKey}
                    onChange={(e) => setQuickXorKey(Number(e.target.value))}
                    className="w-24 accent-blue-700 dark:accent-blue-500"
                    aria-label="Quick XOR key"
                  />
                </div>
                <pre className="overflow-x-auto border border-slate-200 bg-slate-50 p-2 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
                  {xorPreview16}
                </pre>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Next 16B Base64
                </div>
                <pre className="overflow-x-auto break-all whitespace-pre-wrap border border-slate-200 bg-slate-50 p-2 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
                  {decoded.base64Next16}
                </pre>
              </div>
            </>
          )}

          <form
            onSubmit={handlePinOffset}
            className="space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800"
          >
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Pin{' '}
              {selectionRange
                ? `Range Start 0x${toHex(selectionRange.start, 4)}`
                : `0x${toHex(safeOffset, 4)}`}
            </div>
            <input
              type="text"
              value={pinLabel}
              onChange={(e) => setPinLabel(e.target.value)}
              placeholder="Bookmark label…"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <div className="flex gap-2">
              <select
                value={pinCategory}
                onChange={(e) => setPinCategory(e.target.value as AnnotationCategory)}
                className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="Note">Note</option>
                <option value="Header">Header</option>
                <option value="Key Material">Key Material</option>
                <option value="Payload">Payload</option>
                <option value="Anomaly">Anomaly</option>
              </select>
              <button
                type="submit"
                disabled={!pinLabel.trim()}
                className="inline-flex flex-1 items-center justify-center gap-1 rounded-lg bg-blue-700 px-3 py-1 text-xs font-medium text-white transition-colors hover:bg-blue-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                <BookmarkPlus className="h-3.5 w-3.5" />
                Save Pin
              </button>
            </div>
          </form>
        </aside>
      </div>
    </div>
  );
}
