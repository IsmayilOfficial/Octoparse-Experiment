export type NavSection =
  | 'overview'
  | 'heatmap'
  | 'hex'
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

export interface AsciiRun {
  offset: number;
  offsetHex: string;
  text: string;
  length: number;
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
