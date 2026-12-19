import type { AnalyzedFile, PatternMatch, PatternRule } from '../types';
import { bytesToHexString } from './binaryAnalysis';

export const DEFAULT_PATTERN_RULES: PatternRule[] = [
  {
    id: 'builtin-octoparse-hdr',
    name: 'Octoparse Shared Header',
    mode: 'hex',
    pattern: '41 D7 2D 70 3F ?? 2D',
    description: 'Leading signature bytes observed in both imported .otd files',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-zip',
    name: 'ZIP Local File Header',
    mode: 'hex',
    pattern: '50 4B 03 04',
    description: 'PKZIP / DOCX / XLSX / JAR archive signature',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-gzip',
    name: 'Gzip Magic Bytes',
    mode: 'hex',
    pattern: '1F 8B 08',
    description: 'Deflate-compressed Gzip stream header',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-xml',
    name: 'XML Declaration',
    mode: 'ascii',
    pattern: '<?xml',
    caseSensitive: false,
    description: 'Plaintext XML header marker',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-pdf',
    name: 'PDF Header',
    mode: 'hex',
    pattern: '25 50 44 46 2D',
    description: 'Portable Document Format (%PDF-) magic header',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-sqlite',
    name: 'SQLite Database',
    mode: 'ascii',
    pattern: 'SQLite format 3',
    caseSensitive: true,
    description: 'SQLite v3 database header string',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-null-run',
    name: 'Null Run (8 Bytes)',
    mode: 'hex',
    pattern: '00 00 00 00 00 00 00 00',
    description: 'Padding or uninitialized zero region',
    enabled: true,
    isBuiltIn: true,
  },
  {
    id: 'builtin-url',
    name: 'HTTP(S) Prefix',
    mode: 'ascii',
    pattern: 'http',
    caseSensitive: false,
    description: 'Potential plaintext URL prefix',
    enabled: false,
    isBuiltIn: true,
  },
];

export interface CompiledPattern {
  values: (number | null)[]; // null means wildcard byte ??
  error?: string;
}

export function compilePatternRule(rule: Pick<PatternRule, 'mode' | 'pattern'>): CompiledPattern {
  const raw = rule.pattern.trim();
  if (!raw) {
    return { values: [], error: 'Pattern cannot be empty.' };
  }

  if (rule.mode === 'ascii') {
    const bytes = new TextEncoder().encode(raw);
    return { values: Array.from(bytes) };
  }

  // Hex mask mode: allow spaces/commas/colons between byte pairs, ?? or ** wildcards
  const cleaned = raw.replace(/[,:\-\s]+/g, ' ').trim();
  const tokens = cleaned.split(' ').filter(Boolean);
  const values: (number | null)[] = [];

  for (const tok of tokens) {
    if (tok === '??' || tok === '?' || tok === '**' || tok === '*') {
      values.push(null);
      continue;
    }
    if (/^[0-9a-fA-F]{2}$/.test(tok)) {
      values.push(parseInt(tok, 16));
      continue;
    }
    // Support compact continuous hex string without spaces
    if (tokens.length === 1 && tok.length % 2 === 0 && /^(?:[0-9a-fA-F]{2}|\?\?)+$/.test(tok)) {
      for (let i = 0; i < tok.length; i += 2) {
        const pair = tok.slice(i, i + 2);
        values.push(pair === '??' ? null : parseInt(pair, 16));
      }
      return { values };
    }
    return { values: [], error: `Invalid hex token "${tok}". Use 2-digit hex or ?? wildcards.` };
  }

  return { values };
}

export function scanFileWithRule(
  file: AnalyzedFile,
  rule: PatternRule,
  maxMatches = 200
): { matches: PatternMatch[]; error?: string } {
  const compiled = compilePatternRule(rule);
  if (compiled.error) {
    return { matches: [], error: compiled.error };
  }
  const needle = compiled.values;
  if (needle.length === 0 || file.bytes.length < needle.length) {
    return { matches: [] };
  }

  const matches: PatternMatch[] = [];
  const bytes = file.bytes;
  const ignoreCase = rule.mode === 'ascii' && !rule.caseSensitive;

  for (let i = 0; i <= bytes.length - needle.length; i++) {
    let ok = true;
    for (let j = 0; j < needle.length; j++) {
      const target = needle[j];
      if (target === null) continue;
      let b = bytes[i + j];
      let t = target;
      if (ignoreCase) {
        if (b >= 0x41 && b <= 0x5a) b += 0x20;
        if (t >= 0x41 && t <= 0x5a) t += 0x20;
      }
      if (b !== t) {
        ok = false;
        break;
      }
    }
    if (ok) {
      const ctxStart = Math.max(0, i - 6);
      const ctxEnd = Math.min(bytes.length, i + needle.length + 6);
      let ctxAscii = '';
      for (let k = ctxStart; k < ctxEnd; k++) {
        const ch = bytes[k];
        ctxAscii += ch >= 0x20 && ch <= 0x7e ? String.fromCharCode(ch) : '·';
      }
      matches.push({
        ruleId: rule.id,
        ruleName: rule.name,
        fileId: file.id,
        fileName: file.name,
        offset: i,
        length: needle.length,
        matchedHex: bytesToHexString(bytes.subarray(i, i + needle.length)),
        contextAscii: ctxAscii,
      });
      if (matches.length >= maxMatches) break;
    }
  }

  return { matches };
}
