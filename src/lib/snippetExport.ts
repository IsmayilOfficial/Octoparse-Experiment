import { toHex } from './binaryAnalysis';

export type SnippetFormat = 'python' | 'c' | 'yara';

interface SnippetOptions {
  fileName: string;
  startOffset: number;
  endOffset: number;
  bytes: Uint8Array;
  crc32: string;
  adler32: string;
  sha256: string;
  entropy: number;
}

const MAX_INLINE_BYTES = 1024;

function sanitizeIdent(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
  if (!cleaned) return 'slice';
  return /^[0-9]/.test(cleaned) ? `s_${cleaned}` : cleaned;
}

export function generateSliceSnippet(format: SnippetFormat, opts: SnippetOptions): {
  code: string;
  truncated: boolean;
  includedBytes: number;
} {
  const truncated = opts.bytes.length > MAX_INLINE_BYTES;
  const view = truncated ? opts.bytes.subarray(0, MAX_INLINE_BYTES) : opts.bytes;
  const rangeLabel = `0x${toHex(opts.startOffset, 4)}-0x${toHex(opts.endOffset, 4)}`;
  const safeBase = sanitizeIdent(
    opts.fileName.replace(/\.[^.]+$/, '').slice(0, 28) + `_0x${toHex(opts.startOffset, 4)}`
  );

  if (format === 'python') {
    const lines: string[] = [
      `# Source: ${opts.fileName} [${rangeLabel}] (${opts.bytes.length} B)`,
      `# CRC32: ${opts.crc32} | Adler-32: ${opts.adler32} | H = ${opts.entropy.toFixed(4)} b/B`,
    ];
    if (opts.sha256) lines.push(`# SHA-256: ${opts.sha256}`);
    if (truncated) {
      lines.push(`# Note: preview capped to first ${MAX_INLINE_BYTES} B of ${opts.bytes.length} B`);
    }
    lines.push(`${safeBase.toLowerCase()} = bytes([`);
    for (let i = 0; i < view.length; i += 16) {
      const chunk = Array.from(view.subarray(i, i + 16))
        .map((b) => `0x${toHex(b)}`)
        .join(', ');
      lines.push(`    ${chunk},`);
    }
    lines.push(`])`);
    return { code: lines.join('\n'), truncated, includedBytes: view.length };
  }

  if (format === 'c') {
    const ident = safeBase.toLowerCase();
    const lines: string[] = [
      `/* Source: ${opts.fileName} [${rangeLabel}] (${opts.bytes.length} B) */`,
      `/* CRC32: ${opts.crc32} | Adler-32: ${opts.adler32} | H = ${opts.entropy.toFixed(4)} b/B */`,
    ];
    if (opts.sha256) lines.push(`/* SHA-256: ${opts.sha256} */`);
    if (truncated) {
      lines.push(`/* Note: preview capped to first ${MAX_INLINE_BYTES} B of ${opts.bytes.length} B */`);
    }
    lines.push(`#include <stdint.h>`);
    lines.push(`#include <stddef.h>`);
    lines.push(``);
    lines.push(`static const uint8_t ${ident}[${view.length}] = {`);
    for (let i = 0; i < view.length; i += 12) {
      const chunk = Array.from(view.subarray(i, i + 12))
        .map((b) => `0x${toHex(b)}`)
        .join(', ');
      const suffix = i + 12 < view.length ? ',' : '';
      lines.push(`    ${chunk}${suffix}`);
    }
    lines.push(`};`);
    lines.push(`static const size_t ${ident}_len = sizeof(${ident});`);
    return { code: lines.join('\n'), truncated, includedBytes: view.length };
  }

  // YARA rule (cap hex pattern cleanly to 64 bytes for practical signature readability)
  const yaraBytes = view.subarray(0, Math.min(view.length, 64));
  const yaraTrunc = opts.bytes.length > 64;
  const hexLines: string[] = [];
  for (let i = 0; i < yaraBytes.length; i += 16) {
    hexLines.push(
      `            ${Array.from(yaraBytes.subarray(i, i + 16))
        .map((b) => toHex(b))
        .join(' ')}`
    );
  }
  const ruleLines = [
    `rule ${safeBase} {`,
    `    meta:`,
    `        source_file = "${opts.fileName.replace(/"/g, '\\"')}"`,
    `        slice_range = "${rangeLabel}"`,
    `        slice_length = ${opts.bytes.length}`,
    `        crc32 = "${opts.crc32}"`,
    `        adler32 = "${opts.adler32}"`,
    `        entropy = "${opts.entropy.toFixed(4)}"`,
    ...(opts.sha256 ? [`        sha256 = "${opts.sha256}"`] : []),
    ...(yaraTrunc ? [`        note = "Hex pattern uses leading 64 bytes of slice"`] : []),
    `    strings:`,
    `        $slice = {`,
    ...hexLines,
    `        }`,
    `    condition:`,
    `        $slice`,
    `}`,
  ];
  return { code: ruleLines.join('\n'), truncated: yaraTrunc, includedBytes: yaraBytes.length };
}
