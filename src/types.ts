export type NavSection =
  | 'overview'
  | 'hex'
  | 'diff'
  | 'strings'
  | 'compare'
  | 'workflows';

export interface AnalyzedFile {
  id: string;
  name: string;
  source: 'repository' | 'uploaded';
  path?: string;
  bytes: Uint8Array;
  size: number;
  sha256: string;
  mod16: number;
  blockCount16: number;
  entropy: number;
  byteHistogram: number[];
  asciiPercent: number;
  printableCount: number;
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
