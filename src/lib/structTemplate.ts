import { bytesToHexString, toHex } from './binaryAnalysis';

export type StructFieldType =
  | 'u8'
  | 'i8'
  | 'u16le'
  | 'u16be'
  | 'i16le'
  | 'i16be'
  | 'u32le'
  | 'u32be'
  | 'i32le'
  | 'i32be'
  | 'f32le'
  | 'f32be'
  | 'bytes'
  | 'hex'
  | 'ascii';

export interface ParsedStructField {
  name: string;
  typeLabel: string;
  startOffset: number;
  endOffset: number;
  length: number;
  valueDisplay: string;
  hexPreview: string;
  colorIndex: number;
  truncated: boolean;
}

export interface StructTemplateResult {
  fields: ParsedStructField[];
  totalBytes: number;
  errors: string[];
}

export interface StructPreset {
  id: string;
  name: string;
  template: string;
}

export const STRUCT_TEMPLATE_STORAGE_KEY = 'octoparse.inspector.structTemplate.v1';

export const STRUCT_PRESETS: StructPreset[] = [
  {
    id: 'otd-probe',
    name: 'Octoparse Header Probe',
    template: `# Lines: <field_name> <type>
magic        hex[4]
header_flags u16le
marker_tag   u16be
field_a      u32le
field_b      u32be
block_1      bytes[16]
block_2      bytes[16]`,
  },
  {
    id: 'generic-tlv',
    name: 'Generic TLV Header',
    template: `tag          u8
flags        u8
length       u16le
crc32        u32le
payload      bytes[16]`,
  },
  {
    id: 'zip-local',
    name: 'ZIP Local Header',
    template: `signature    ascii[4]
version      u16le
flags        u16le
compression  u16le
mod_time     u16le
mod_date     u16le
crc32        u32le
comp_size    u32le
uncomp_size  u32le
name_len     u16le
extra_len    u16le`,
  },
];

export const STRUCT_FIELD_COLORS = [
  'bg-sky-100/85 text-sky-950 dark:bg-sky-500/25 dark:text-sky-100',
  'bg-violet-100/85 text-violet-950 dark:bg-violet-500/25 dark:text-violet-100',
  'bg-teal-100/85 text-teal-950 dark:bg-teal-500/25 dark:text-teal-100',
  'bg-rose-100/85 text-rose-950 dark:bg-rose-500/25 dark:text-rose-100',
  'bg-indigo-100/85 text-indigo-950 dark:bg-indigo-500/25 dark:text-indigo-100',
  'bg-cyan-100/85 text-cyan-950 dark:bg-cyan-500/25 dark:text-cyan-100',
];

export const STRUCT_SWATCH_COLORS = [
  'bg-sky-500',
  'bg-violet-500',
  'bg-teal-500',
  'bg-rose-500',
  'bg-indigo-500',
  'bg-cyan-500',
];

const FIXED_SIZES: Record<string, number> = {
  u8: 1,
  i8: 1,
  u16le: 2,
  u16be: 2,
  i16le: 2,
  i16be: 2,
  u32le: 4,
  u32be: 4,
  i32le: 4,
  i32be: 4,
  f32le: 4,
  f32be: 4,
};

export function parseStructTemplate(
  bytes: Uint8Array,
  templateText: string,
  baseOffset = 0
): StructTemplateResult {
  const lines = templateText.split(/\r?\n/);
  const fields: ParsedStructField[] = [];
  const errors: string[] = [];
  const safeBase = Math.max(0, Math.min(Math.max(0, bytes.length), baseOffset));
  let cursor = safeBase;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  lines.forEach((rawLine, lineIdx) => {
    const cleaned = rawLine.replace(/(\/\/|#).*$/, '').trim();
    if (!cleaned) return;
    const parts = cleaned.split(/\s+/);
    if (parts.length < 2) {
      errors.push(`Line ${lineIdx + 1}: expected "<name> <type>", got "${cleaned}".`);
      return;
    }

    const name = parts[0];
    const typeRaw = parts[1].toLowerCase();
    let length = 0;
    let baseType: StructFieldType | null = null;

    if (typeRaw in FIXED_SIZES) {
      baseType = typeRaw as StructFieldType;
      length = FIXED_SIZES[typeRaw];
    } else {
      const arrayMatch = /^(bytes|hex|ascii)\[(\d+)\]$/.exec(typeRaw);
      if (arrayMatch) {
        baseType = arrayMatch[1] as StructFieldType;
        length = Math.min(256, Math.max(1, parseInt(arrayMatch[2], 10)));
      } else {
        errors.push(
          `Line ${lineIdx + 1}: unknown type "${parts[1]}". Use u8/i8/u16le/u16be/u32le/u32be/i32le/f32le/bytes[N]/hex[N]/ascii[N].`
        );
        return;
      }
    }

    const startOffset = cursor;
    const endOffset = startOffset + length - 1;
    const available = Math.max(0, bytes.length - startOffset);
    const truncated = available < length;
    const slice = bytes.subarray(startOffset, Math.min(bytes.length, startOffset + length));
    const hexPreview = bytesToHexString(slice.subarray(0, Math.min(12, slice.length)));

    let valueDisplay = '— (EOF)';
    if (!truncated) {
      switch (baseType) {
        case 'u8':
          valueDisplay = `${view.getUint8(startOffset)} (0x${toHex(view.getUint8(startOffset))})`;
          break;
        case 'i8':
          valueDisplay = `${view.getInt8(startOffset)} (0x${toHex(view.getUint8(startOffset))})`;
          break;
        case 'u16le':
          valueDisplay = `${view.getUint16(startOffset, true)} (0x${toHex(view.getUint16(startOffset, true), 4)})`;
          break;
        case 'u16be':
          valueDisplay = `${view.getUint16(startOffset, false)} (0x${toHex(view.getUint16(startOffset, false), 4)})`;
          break;
        case 'i16le':
          valueDisplay = `${view.getInt16(startOffset, true)}`;
          break;
        case 'i16be':
          valueDisplay = `${view.getInt16(startOffset, false)}`;
          break;
        case 'u32le':
          valueDisplay = `${view.getUint32(startOffset, true)} (0x${toHex(view.getUint32(startOffset, true), 8)})`;
          break;
        case 'u32be':
          valueDisplay = `${view.getUint32(startOffset, false)} (0x${toHex(view.getUint32(startOffset, false), 8)})`;
          break;
        case 'i32le':
          valueDisplay = `${view.getInt32(startOffset, true)}`;
          break;
        case 'i32be':
          valueDisplay = `${view.getInt32(startOffset, false)}`;
          break;
        case 'f32le': {
          const v = view.getFloat32(startOffset, true);
          valueDisplay = Number.isFinite(v) ? v.toPrecision(6) : String(v);
          break;
        }
        case 'f32be': {
          const v = view.getFloat32(startOffset, false);
          valueDisplay = Number.isFinite(v) ? v.toPrecision(6) : String(v);
          break;
        }
        case 'hex':
        case 'bytes':
          valueDisplay = bytesToHexString(slice.subarray(0, Math.min(16, slice.length))) + (slice.length > 16 ? ' …' : '');
          break;
        case 'ascii':
          valueDisplay = Array.from(slice)
            .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '·'))
            .join('');
          break;
      }
    }

    fields.push({
      name,
      typeLabel: typeRaw,
      startOffset,
      endOffset: Math.max(startOffset, Math.min(bytes.length - 1, endOffset)),
      length,
      valueDisplay,
      hexPreview,
      colorIndex: fields.length % STRUCT_FIELD_COLORS.length,
      truncated,
    });

    cursor += length;
  });

  return { fields, totalBytes: cursor - safeBase, errors };
}

export function buildStructOffsetMap(fields: ParsedStructField[]): Map<number, ParsedStructField> {
  const map = new Map<number, ParsedStructField>();
  for (const field of fields) {
    if (field.truncated) continue;
    for (let off = field.startOffset; off <= field.endOffset; off++) {
      map.set(off, field);
    }
  }
  return map;
}
