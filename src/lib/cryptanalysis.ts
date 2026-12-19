import { bytesToHexString, toHex } from './binaryAnalysis';

export interface DuplicateBlockGroup {
  blockHex: string;
  offsets: number[];
}

export interface PaddingReport {
  last16Hex: string;
  lastByte: number;
  pkcs7Valid: boolean;
  pkcs7PadLength: number | null;
  trailingZeroCount: number;
  summary: string;
}

export interface CryptanalysisReport {
  mod8: number;
  mod16: number;
  mod32: number;
  duplicateBlocks16: DuplicateBlockGroup[];
  duplicateBlocks8: DuplicateBlockGroup[];
  indexOfCoincidence: number;
  serialCorrelation: number;
  lagMatches: { lag: number; matchRatePct: number }[];
  padding: PaddingReport;
  ecbRisk: 'Low (no duplicate 16B blocks)' | 'Elevated (repeated 16B blocks detected)';
}

export interface XorCandidate {
  key: number;
  keyHex: string;
  printableRatio: number;
  alnumRatio: number;
  preview: string;
}

export interface DecodedValues {
  offset: number;
  availableBytes: number;
  binary8: string;
  uint8: number;
  int8: number;
  uint16: number | null;
  int16: number | null;
  uint32: number | null;
  int32: number | null;
  uint64: string | null;
  float32: number | null;
  float64: number | null;
  utf8Char: string;
  asciiPreview16: string;
  base64Next16: string;
  unixTimestampUtc: string | null;
}

function findDuplicateBlocks(bytes: Uint8Array, blockSize: number): DuplicateBlockGroup[] {
  const seen = new Map<string, number[]>();
  for (let offset = 0; offset + blockSize <= bytes.length; offset += blockSize) {
    const key = bytesToHexString(bytes.subarray(offset, offset + blockSize), '');
    const list = seen.get(key);
    if (list) {
      list.push(offset);
    } else {
      seen.set(key, [offset]);
    }
  }
  const groups: DuplicateBlockGroup[] = [];
  for (const [hexKey, offsets] of seen.entries()) {
    if (offsets.length > 1) {
      const spaced = hexKey.match(/.{1,2}/g)?.join(' ') ?? hexKey;
      groups.push({ blockHex: spaced, offsets });
    }
  }
  groups.sort((a, b) => b.offsets.length - a.offsets.length);
  return groups;
}

function inspectPadding(bytes: Uint8Array): PaddingReport {
  if (bytes.length === 0) {
    return {
      last16Hex: '',
      lastByte: 0,
      pkcs7Valid: false,
      pkcs7PadLength: null,
      trailingZeroCount: 0,
      summary: 'Empty file',
    };
  }

  const tail = bytes.subarray(Math.max(0, bytes.length - 16));
  const lastByte = bytes[bytes.length - 1];

  let trailingZeroCount = 0;
  for (let i = bytes.length - 1; i >= 0; i--) {
    if (bytes[i] === 0x00) trailingZeroCount++;
    else break;
  }

  let pkcs7Valid = false;
  let pkcs7PadLength: number | null = null;
  if (lastByte >= 1 && lastByte <= 16 && bytes.length >= lastByte) {
    let ok = true;
    for (let i = bytes.length - lastByte; i < bytes.length; i++) {
      if (bytes[i] !== lastByte) {
        ok = false;
        break;
      }
    }
    if (ok) {
      pkcs7Valid = true;
      pkcs7PadLength = lastByte;
    }
  }

  let summary = 'No plaintext PKCS#7 or zero-byte tail detected (expected for ciphertext).';
  if (pkcs7Valid && pkcs7PadLength !== null) {
    summary = `Matches PKCS#7 padding of length ${pkcs7PadLength} (byte 0x${toHex(pkcs7PadLength)} repeated).`;
  } else if (trailingZeroCount >= 2) {
    summary = `Contains ${trailingZeroCount} trailing null (0x00) bytes (possible zero-padding).`;
  }

  return {
    last16Hex: bytesToHexString(tail),
    lastByte,
    pkcs7Valid,
    pkcs7PadLength,
    trailingZeroCount,
    summary,
  };
}

export function runCryptanalysis(bytes: Uint8Array, histogram: number[]): CryptanalysisReport {
  const n = bytes.length;

  // Index of Coincidence (normalized 0..1; uniform random ≈ 1/256 = 0.003906)
  let iocNum = 0;
  for (let i = 0; i < 256; i++) {
    const c = histogram[i] ?? 0;
    iocNum += c * (c - 1);
  }
  const indexOfCoincidence = n > 1 ? iocNum / (n * (n - 1)) : 0;

  // Serial Correlation Coefficient (Pearson correlation between byte[i] and byte[(i+1)%n])
  let serialCorrelation = 0;
  if (n > 2) {
    let sumX = 0;
    let sumX2 = 0;
    let sumXY = 0;
    for (let i = 0; i < n; i++) {
      const x = bytes[i];
      const y = bytes[(i + 1) % n];
      sumX += x;
      sumX2 += x * x;
      sumXY += x * y;
    }
    const denom = n * sumX2 - sumX * sumX;
    serialCorrelation = denom !== 0 ? (n * sumXY - sumX * sumX) / denom : 0;
  }

  // Lag-N byte equality rate (lags 1..32)
  const lagMatches: { lag: number; matchRatePct: number }[] = [];
  for (let lag = 1; lag <= 32; lag++) {
    if (n <= lag) {
      lagMatches.push({ lag, matchRatePct: 0 });
      continue;
    }
    let eq = 0;
    const count = n - lag;
    for (let i = 0; i < count; i++) {
      if (bytes[i] === bytes[i + lag]) eq++;
    }
    lagMatches.push({ lag, matchRatePct: (eq / count) * 100 });
  }

  const duplicateBlocks16 = findDuplicateBlocks(bytes, 16);
  const duplicateBlocks8 = findDuplicateBlocks(bytes, 8);

  return {
    mod8: n % 8,
    mod16: n % 16,
    mod32: n % 32,
    duplicateBlocks16,
    duplicateBlocks8,
    indexOfCoincidence,
    serialCorrelation,
    lagMatches,
    padding: inspectPadding(bytes),
    ecbRisk:
      duplicateBlocks16.length > 0
        ? 'Elevated (repeated 16B blocks detected)'
        : 'Low (no duplicate 16B blocks)',
  };
}

export function xorTransform(slice: Uint8Array, key: number): Uint8Array {
  const out = new Uint8Array(slice.length);
  const k = key & 0xff;
  for (let i = 0; i < slice.length; i++) {
    out[i] = slice[i] ^ k;
  }
  return out;
}

export function sliceToPrintableAscii(slice: Uint8Array): string {
  let out = '';
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i];
    out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '·';
  }
  return out;
}

export function rankSingleByteXorKeys(slice: Uint8Array, limit = 6): XorCandidate[] {
  if (slice.length === 0) return [];
  const results: XorCandidate[] = [];

  for (let key = 0; key < 256; key++) {
    let printable = 0;
    let alnum = 0;
    for (let i = 0; i < slice.length; i++) {
      const b = slice[i] ^ key;
      if (b >= 0x20 && b <= 0x7e) {
        printable++;
        if (
          (b >= 0x30 && b <= 0x39) ||
          (b >= 0x41 && b <= 0x5a) ||
          (b >= 0x61 && b <= 0x7a) ||
          b === 0x20
        ) {
          alnum++;
        }
      }
    }
    const decoded = xorTransform(slice, key);
    results.push({
      key,
      keyHex: `0x${toHex(key)}`,
      printableRatio: printable / slice.length,
      alnumRatio: alnum / slice.length,
      preview: sliceToPrintableAscii(decoded.subarray(0, Math.min(64, decoded.length))),
    });
  }

  results.sort((a, b) => {
    const scoreA = a.alnumRatio * 1.4 + a.printableRatio;
    const scoreB = b.alnumRatio * 1.4 + b.printableRatio;
    return scoreB - scoreA;
  });

  return results.slice(0, limit);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function tryDecodeBase64Text(bytes: Uint8Array): { valid: boolean; text: string } {
  const raw = new TextDecoder('ascii', { fatal: false }).decode(bytes).replace(/\s+/g, '');
  if (raw.length < 4 || raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    return { valid: false, text: 'Slice is not valid Base64-encoded ASCII text.' };
  }
  try {
    const decoded = atob(raw);
    const out = new Uint8Array(decoded.length);
    for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
    return { valid: true, text: sliceToPrintableAscii(out) };
  } catch {
    return { valid: false, text: 'Base64 decode failed for this slice.' };
  }
}

export function decodeAtOffset(
  bytes: Uint8Array,
  offset: number,
  littleEndian: boolean
): DecodedValues | null {
  if (bytes.length === 0 || offset < 0 || offset >= bytes.length) return null;
  const avail = bytes.length - offset;
  const copy = new Uint8Array(bytes.subarray(offset, offset + Math.min(16, avail)));
  const view = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);

  const uint8 = view.getUint8(0);
  const int8 = view.getInt8(0);
  const uint16 = avail >= 2 ? view.getUint16(0, littleEndian) : null;
  const int16 = avail >= 2 ? view.getInt16(0, littleEndian) : null;
  const uint32 = avail >= 4 ? view.getUint32(0, littleEndian) : null;
  const int32 = avail >= 4 ? view.getInt32(0, littleEndian) : null;
  const uint64 = avail >= 8 ? view.getBigUint64(0, littleEndian).toString() : null;
  const float32 = avail >= 4 ? view.getFloat32(0, littleEndian) : null;
  const float64 = avail >= 8 ? view.getFloat64(0, littleEndian) : null;

  let utf8Char = '·';
  try {
    const txt = new TextDecoder('utf-8', { fatal: true }).decode(
      bytes.subarray(offset, offset + Math.min(4, avail))
    );
    utf8Char = txt.slice(0, 1) || '·';
  } catch {
    utf8Char = uint8 >= 0x20 && uint8 <= 0x7e ? String.fromCharCode(uint8) : 'invalid UTF-8';
  }

  let unixTimestampUtc: string | null = null;
  if (uint32 !== null && uint32 >= 946684800 && uint32 <= 2524608000) {
    unixTimestampUtc = new Date(uint32 * 1000).toISOString();
  }

  return {
    offset,
    availableBytes: avail,
    binary8: uint8.toString(2).padStart(8, '0'),
    uint8,
    int8,
    uint16,
    int16,
    uint32,
    int32,
    uint64,
    float32,
    float64,
    utf8Char,
    asciiPreview16: sliceToPrintableAscii(copy),
    base64Next16: bytesToBase64(copy),
    unixTimestampUtc,
  };
}
