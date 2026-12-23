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
  values: (number | null)[]; // null means full-byte wildcard ??
  masks: number[]; // bitmask per byte (0x00 wildcard, 0xFF exact, 0xF0/0x0F nibble)
  error?: string;
}

export type QuickSearchMode = 'hex' | 'regex' | 'ascii';

export function compilePatternRule(rule: Pick<PatternRule, 'mode' | 'pattern'>): CompiledPattern {
  const raw = rule.pattern.trim();
  if (!raw) {
    return { values: [], masks: [], error: 'Pattern cannot be empty.' };
  }

  if (rule.mode === 'regex') {
    if (raw.length > 512) {
      return {
        values: [],
        masks: [],
        error: 'Regex pattern exceeds 512-character safety limit.',
      };
    }
    try {
      new RegExp(raw, 'gs');
      return { values: [], masks: [] };
    } catch (err) {
      return {
        values: [],
        masks: [],
        error: err instanceof Error ? err.message : 'Invalid regular expression.',
      };
    }
  }

  if (rule.mode === 'ascii') {
    const bytes = new TextEncoder().encode(raw);
    return {
      values: Array.from(bytes),
      masks: Array.from(bytes, () => 0xff),
    };
  }

  // Hex mask mode: allow spaces/commas/colons between byte pairs, ?? / ** wildcards, or nibble masks (e.g. 4?, ?F)
  const cleaned = raw.replace(/[,:\-\s]+/g, ' ').trim();
  const tokens = cleaned.split(' ').filter(Boolean);
  const values: (number | null)[] = [];
  const masks: number[] = [];

  const pushByteToken = (tok: string): boolean => {
    if (tok === '??' || tok === '?' || tok === '**' || tok === '*') {
      values.push(null);
      masks.push(0x00);
      return true;
    }
    if (/^[0-9a-fA-F]{2}$/.test(tok)) {
      values.push(parseInt(tok, 16));
      masks.push(0xff);
      return true;
    }
    if (/^[0-9a-fA-F]\?$/.test(tok)) {
      values.push(parseInt(`${tok[0]}0`, 16));
      masks.push(0xf0);
      return true;
    }
    if (/^\?[0-9a-fA-F]$/.test(tok)) {
      values.push(parseInt(`0${tok[1]}`, 16));
      masks.push(0x0f);
      return true;
    }
    return false;
  };

  for (const tok of tokens) {
    if (pushByteToken(tok)) continue;
    // Support compact continuous hex string without spaces (e.g. 41D7??70)
    if (tokens.length === 1 && tok.length % 2 === 0 && /^(?:[0-9a-fA-F?]{2})+$/.test(tok)) {
      for (let i = 0; i < tok.length; i += 2) {
        if (!pushByteToken(tok.slice(i, i + 2))) {
          return {
            values: [],
            masks: [],
            error: `Invalid hex pair "${tok.slice(i, i + 2)}". Use 2-digit hex or ? wildcards.`,
          };
        }
      }
      return { values, masks };
    }
    return {
      values: [],
      masks: [],
      error: `Invalid hex token "${tok}". Use 2-digit hex, ??, or nibble masks like 4?.`,
    };
  }

  return { values, masks };
}

function buildContextAscii(bytes: Uint8Array, offset: number, length: number): string {
  const ctxStart = Math.max(0, offset - 6);
  const ctxEnd = Math.min(bytes.length, offset + length + 6);
  let ctxAscii = '';
  for (let k = ctxStart; k < ctxEnd; k++) {
    const ch = bytes[k];
    ctxAscii += ch >= 0x20 && ch <= 0x7e ? String.fromCharCode(ch) : '·';
  }
  return ctxAscii;
}

function bytesToLatin1String(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  let out = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    out += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + CHUNK)));
  }
  return out;
}

export function scanFileWithRule(
  file: AnalyzedFile,
  rule: PatternRule,
  maxMatches = 200
): { matches: PatternMatch[]; error?: string } {
  if (rule.mode === 'regex') {
    const res = scanFileWithRegex(file, rule.pattern, Boolean(rule.caseSensitive), maxMatches);
    return {
      error: res.error,
      matches: res.matches.map((m) => ({
        ...m,
        ruleId: rule.id,
        ruleName: rule.name,
      })),
    };
  }

  const compiled = compilePatternRule(rule);
  if (compiled.error) {
    return { matches: [], error: compiled.error };
  }
  const needle = compiled.values;
  const masks = compiled.masks;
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
      const mask = masks[j] ?? 0xff;
      if (target === null || mask === 0x00) continue;
      let b = bytes[i + j];
      let t = target;
      if (ignoreCase) {
        if (b >= 0x41 && b <= 0x5a) b += 0x20;
        if (t >= 0x41 && t <= 0x5a) t += 0x20;
      }
      if ((b & mask) !== (t & mask)) {
        ok = false;
        break;
      }
    }
    if (ok) {
      matches.push({
        ruleId: rule.id,
        ruleName: rule.name,
        fileId: file.id,
        fileName: file.name,
        offset: i,
        length: needle.length,
        matchedHex: bytesToHexString(bytes.subarray(i, i + needle.length)),
        contextAscii: buildContextAscii(bytes, i, needle.length),
      });
      if (matches.length >= maxMatches) break;
    }
  }

  return { matches };
}

export function scanFileWithRegex(
  file: AnalyzedFile,
  pattern: string,
  caseSensitive: boolean,
  maxMatches = 200
): { matches: PatternMatch[]; error?: string; truncated?: boolean } {
  const trimmed = pattern;
  if (!trimmed.length) {
    return { matches: [], error: 'Regex pattern cannot be empty.' };
  }
  if (trimmed.length > 512) {
    return { matches: [], error: 'Regex pattern exceeds 512-character safety limit.' };
  }

  let regex: RegExp;
  try {
    regex = new RegExp(trimmed, caseSensitive ? 'gs' : 'gis');
  } catch (err) {
    return {
      matches: [],
      error: err instanceof Error ? err.message : 'Invalid regular expression.',
    };
  }

  const MAX_BYTES = 2 * 1024 * 1024;
  const truncated = file.bytes.length > MAX_BYTES;
  const scanBytes = truncated ? file.bytes.subarray(0, MAX_BYTES) : file.bytes;
  const haystack = bytesToLatin1String(scanBytes);
  const matches: PatternMatch[] = [];
  const deadline = performance.now() + 250;

  let m: RegExpExecArray | null;
  while ((m = regex.exec(haystack)) !== null) {
    const matchLen = m[0].length;
    if (matchLen === 0) {
      regex.lastIndex++;
      if (regex.lastIndex > haystack.length) break;
      continue;
    }
    const offset = m.index;
    const displayLen = Math.min(matchLen, 64);
    matches.push({
      ruleId: 'quick-regex',
      ruleName: 'Regex Search',
      fileId: file.id,
      fileName: file.name,
      offset,
      length: matchLen,
      matchedHex:
        bytesToHexString(scanBytes.subarray(offset, offset + displayLen)) +
        (matchLen > displayLen ? ' …' : ''),
      contextAscii: buildContextAscii(scanBytes, offset, Math.min(matchLen, 32)),
    });
    if (matches.length >= maxMatches) break;
    if (performance.now() > deadline) {
      return {
        matches,
        truncated: true,
        error: 'Search stopped early after 250 ms to keep the browser responsive.',
      };
    }
  }

  return { matches, truncated };
}

export function scanFileWithQuickQuery(
  file: AnalyzedFile,
  mode: QuickSearchMode,
  query: string,
  caseSensitive: boolean,
  maxMatches = 200
): { matches: PatternMatch[]; error?: string; truncated?: boolean } {
  if (mode === 'regex') {
    return scanFileWithRegex(file, query, caseSensitive, maxMatches);
  }
  return scanFileWithRule(
    file,
    {
      id: `quick-${mode}`,
      name: mode === 'hex' ? 'Hex Wildcard' : 'ASCII Search',
      mode,
      pattern: query,
      caseSensitive,
      description: 'Quick ad-hoc search',
      enabled: true,
      isBuiltIn: false,
    },
    maxMatches
  );
}
