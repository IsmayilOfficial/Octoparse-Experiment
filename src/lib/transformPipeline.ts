import { computeCrc32Hex, computeEntropy } from './binaryAnalysis';
import { bytesToBase64, parseXorKeyInput, repeatingXorTransform } from './cryptanalysis';
import { probeDecompress } from './signatureCarver';

export type TransformOp =
  | 'xor'
  | 'add'
  | 'sub'
  | 'rol'
  | 'not'
  | 'reverse'
  | 'swap16'
  | 'base64_decode'
  | 'base64_encode'
  | 'hex_decode'
  | 'hex_encode'
  | 'zlib_inflate'
  | 'raw_deflate'
  | 'gzip_inflate';

export interface TransformStep {
  id: string;
  op: TransformOp;
  param: string;
  enabled: boolean;
}

export interface TransformStepResult {
  stepId: string;
  op: TransformOp;
  label: string;
  inputSize: number;
  outputSize: number;
  entropy: number;
  crc32: string;
  error?: string;
}

export interface PipelineRunResult {
  output: Uint8Array;
  steps: TransformStepResult[];
  hasError: boolean;
}

export const TRANSFORM_OP_META: Record<
  TransformOp,
  { label: string; needsParam: boolean; placeholder?: string; defaultParam?: string }
> = {
  xor: { label: 'XOR (Hex Key)', needsParam: true, placeholder: '41 D7', defaultParam: '42' },
  add: { label: 'ADD Byte (+N)', needsParam: true, placeholder: '1..255', defaultParam: '1' },
  sub: { label: 'SUB Byte (-N)', needsParam: true, placeholder: '1..255', defaultParam: '1' },
  rol: { label: 'Rotate Left (bits)', needsParam: true, placeholder: '1..7', defaultParam: '1' },
  not: { label: 'Bitwise NOT (~b)', needsParam: false },
  reverse: { label: 'Reverse Bytes', needsParam: false },
  swap16: { label: 'Swap 16-bit Pairs', needsParam: false },
  base64_decode: { label: 'Base64 Decode', needsParam: false },
  base64_encode: { label: 'Base64 Encode', needsParam: false },
  hex_decode: { label: 'Hex Decode', needsParam: false },
  hex_encode: { label: 'Hex Encode', needsParam: false },
  zlib_inflate: { label: 'Zlib Inflate', needsParam: false },
  raw_deflate: { label: 'Raw Deflate Inflate', needsParam: false },
  gzip_inflate: { label: 'Gzip Inflate', needsParam: false },
};

export interface RecipePreset {
  id: string;
  name: string;
  steps: Omit<TransformStep, 'id'>[];
}

export const RECIPE_PRESETS: RecipePreset[] = [
  {
    id: 'xor-rev',
    name: 'XOR 0x42 → Reverse',
    steps: [
      { op: 'xor', param: '42', enabled: true },
      { op: 'reverse', param: '', enabled: true },
    ],
  },
  {
    id: 'b64-inflate',
    name: 'Base64 → Zlib Inflate',
    steps: [
      { op: 'base64_decode', param: '', enabled: true },
      { op: 'zlib_inflate', param: '', enabled: true },
    ],
  },
  {
    id: 'swap-not',
    name: 'Swap16 → NOT',
    steps: [
      { op: 'swap16', param: '', enabled: true },
      { op: 'not', param: '', enabled: true },
    ],
  },
];

export const RECIPES_STORAGE_KEY = 'octoparse.inspector.recipeSteps.v1';

function parseByteShift(raw: string): number {
  const s = raw.trim().toLowerCase();
  const n = s.startsWith('0x') ? parseInt(s, 16) : parseInt(s, 10);
  if (Number.isNaN(n)) return 0;
  return ((n % 256) + 256) % 256;
}

export async function runTransformPipeline(
  input: Uint8Array,
  steps: TransformStep[]
): Promise<PipelineRunResult> {
  let current = new Uint8Array(input);
  const results: TransformStepResult[] = [];
  let hasError = false;

  for (const step of steps) {
    if (!step.enabled) continue;
    const meta = TRANSFORM_OP_META[step.op];
    const inSize = current.length;
    let next = current;
    let err: string | undefined;

    try {
      switch (step.op) {
        case 'xor': {
          const key = parseXorKeyInput(step.param || '00', 'hex');
          if (key.length === 0) throw new Error('Enter valid hex key bytes (e.g. 42 or 41 D7).');
          next = new Uint8Array(repeatingXorTransform(current, key));
          break;
        }
        case 'add': {
          const shift = parseByteShift(step.param);
          next = new Uint8Array(current.length);
          for (let i = 0; i < current.length; i++) next[i] = (current[i] + shift) & 0xff;
          break;
        }
        case 'sub': {
          const shift = parseByteShift(step.param);
          next = new Uint8Array(current.length);
          for (let i = 0; i < current.length; i++) next[i] = (current[i] - shift + 256) & 0xff;
          break;
        }
        case 'rol': {
          const bits = Math.max(0, Math.min(7, parseInt(step.param || '1', 10) || 1));
          next = new Uint8Array(current.length);
          for (let i = 0; i < current.length; i++) {
            const b = current[i];
            next[i] = ((b << bits) | (b >>> (8 - bits))) & 0xff;
          }
          break;
        }
        case 'not': {
          next = new Uint8Array(current.length);
          for (let i = 0; i < current.length; i++) next[i] = (~current[i]) & 0xff;
          break;
        }
        case 'reverse': {
          next = new Uint8Array(current.length);
          for (let i = 0; i < current.length; i++) next[i] = current[current.length - 1 - i];
          break;
        }
        case 'swap16': {
          next = new Uint8Array(current.length);
          for (let i = 0; i < current.length; i += 2) {
            if (i + 1 < current.length) {
              next[i] = current[i + 1];
              next[i + 1] = current[i];
            } else {
              next[i] = current[i];
            }
          }
          break;
        }
        case 'base64_decode': {
          const raw = new TextDecoder('ascii', { fatal: false }).decode(current).replace(/\s+/g, '');
          if (raw.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
            throw new Error('Input is not valid Base64 text.');
          }
          const bin = atob(raw);
          next = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) next[i] = bin.charCodeAt(i);
          break;
        }
        case 'base64_encode': {
          next = new TextEncoder().encode(bytesToBase64(current));
          break;
        }
        case 'hex_decode': {
          const raw = new TextDecoder('ascii', { fatal: false })
            .decode(current)
            .replace(/0x/gi, '')
            .replace(/[^0-9a-fA-F]/g, '');
          if (raw.length === 0 || raw.length % 2 !== 0) {
            throw new Error('Input must contain an even number of hex characters.');
          }
          next = new Uint8Array(raw.length / 2);
          for (let i = 0; i < next.length; i++) {
            next[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
          }
          break;
        }
        case 'hex_encode': {
          const hex = Array.from(current)
            .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
            .join('');
          next = new TextEncoder().encode(hex);
          break;
        }
        case 'zlib_inflate':
        case 'raw_deflate':
        case 'gzip_inflate': {
          const format =
            step.op === 'zlib_inflate'
              ? 'deflate'
              : step.op === 'gzip_inflate'
                ? 'gzip'
                : 'deflate-raw';
          const res = await probeDecompress(current, 0, format);
          if (!res.ok || !res.outputBytes) {
            throw new Error(res.error ?? `${meta.label} failed.`);
          }
          next = new Uint8Array(res.outputBytes);
          break;
        }
      }
    } catch (e) {
      hasError = true;
      err = e instanceof Error ? e.message : 'Transform failed.';
    }

    const { entropy } = computeEntropy(next);
    const crc32 = computeCrc32Hex(next);
    results.push({
      stepId: step.id,
      op: step.op,
      label: meta.label,
      inputSize: inSize,
      outputSize: next.length,
      entropy,
      crc32,
      error: err,
    });

    if (err) {
      current = next;
      break;
    }
    current = next;
  }

  return { output: current, steps: results, hasError };
}
