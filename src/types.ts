export type NavSection =
  | 'overview'
  | 'heatmap'
  | 'bytemap'
  | 'hex'
  | 'cryptanalysis'
  | 'scanner'
  | 'diff'
  | 'strings'
  | 'compare'
  | 'workflows';

export type AnnotationCategory = 'Header' | 'Key Material' | 'Payload' | 'Anomaly' | 'Note';

export interface OffsetAnnotation {
  id: string;
  fileName: string;
  offset: number;
  label: string;
  category: AnnotationCategory;
  note: string;
  createdAt: string;
}

export interface SavedRangeBookmark {
  id: string;
  fileName: string;
  name: string;
  startOffset: number;
  endOffset: number;
  length: number;
  category: AnnotationCategory;
  note: string;
  crc32: string;
  adler32: string;
  entropy: number;
  createdAt: string;
}

export interface JumpTarget {
  offset: number;
  endOffset?: number;
  nonce: number;
}

export interface ChiSquareResult {
  statistic: number;
  degreesOfFreedom: number;
  expectedPerByte: number;
  assessment: 'Uniform (consistent with encryption/random)' | 'Moderately uniform' | 'Non-uniform (structured data)';
}

export interface BlockStat {
  index: number;
  offset: number;
  length: number;
  entropy: number;
  uniqueBytes: number;
  asciiRatio: number;
  zeroRatio: number;
  status?: 'equal' | 'partial' | 'divergent' | 'eof-a' | 'eof-b';
  sameBytes?: number;
  meanAbsDelta?: number;
  hexPreview: string;
}

export interface AnalyzedFile {
  id: string;
  name: string;
  source: 'repository' | 'uploaded';
  path?: string;
  bytes: Uint8Array;
  size: number;
  sha256: string;
  sha1: string;
  crc32Hex: string;
  adler32Hex: string;
  mod16: number;
  blockCount16: number;
  entropy: number;
  chiSquare: ChiSquareResult;
  byteHistogram: number[];
  asciiPercent: number;
  printableCount: number;
  nullBytePercent: number;
  uniqueByteValues: number;
  headerHex: string;
  magicSignature: string;
  detectedFormat: string;
}

export type StringEncoding = 'ASCII' | 'UTF-16LE' | 'UTF-16BE';

export interface AsciiRun {
  offset: number;
  offsetHex: string;
  text: string;
  length: number;
  byteLength?: number;
  encoding?: StringEncoding;
}

export interface BlockDiffResult {
  commonPrefixBytes: number;
  commonPrefixBlocks16: number;
  totalIdenticalBlocks16: number;
  minBlocks16: number;
  maxBlocks16: number;
  matchingOffsets: Set<number>;
  identicalByteCount: number;
  byteSimilarityPercent: number;
}

export interface WorkflowField {
  id: string;
  name: string;
  type: 'text' | 'number' | 'datetime' | 'url';
  exampleSelector: string;
  description: string;
}

export interface WorkflowTemplate {
  id: string;
  fileName: string;
  title: string;
  summary: string;
  targetPattern: string;
  paginationStrategy: string;
  rateLimitNote: string;
  fields: WorkflowField[];
}

export interface PatternRule {
  id: string;
  name: string;
  mode: 'hex' | 'ascii' | 'regex';
  pattern: string;
  caseSensitive?: boolean;
  description: string;
  enabled: boolean;
  isBuiltIn?: boolean;
}

export interface PatternMatch {
  ruleId: string;
  ruleName: string;
  fileId: string;
  fileName: string;
  offset: number;
  length: number;
  matchedHex: string;
  contextAscii: string;
}

export interface PatchReportRow {
  fileName: string;
  offset: number;
  originalByte: number;
  newByte: number;
  xorDelta: number;
}
