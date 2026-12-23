import { useEffect, useState } from 'react';
import { Braces } from 'lucide-react';
import { toHex } from '../lib/binaryAnalysis';
import {
  STRUCT_PRESETS,
  STRUCT_SWATCH_COLORS,
  STRUCT_TEMPLATE_STORAGE_KEY,
  type StructTemplateResult,
} from '../lib/structTemplate';

interface StructTemplatePanelProps {
  templateText: string;
  onChangeTemplateText: (next: string) => void;
  baseMode: 'start' | 'anchor';
  onChangeBaseMode: (mode: 'start' | 'anchor') => void;
  anchorOffset: number;
  overlayEnabled: boolean;
  onChangeOverlayEnabled: (next: boolean) => void;
  parsed: StructTemplateResult;
  onHighlightField: (startOffset: number, endOffset: number) => void;
}

export function loadInitialStructTemplate(): string {
  try {
    const saved = window.localStorage.getItem(STRUCT_TEMPLATE_STORAGE_KEY);
    if (saved && saved.trim()) return saved;
  } catch {
    // Fallback to default preset
  }
  return STRUCT_PRESETS[0].template;
}

export function StructTemplatePanel({
  templateText,
  onChangeTemplateText,
  baseMode,
  onChangeBaseMode,
  anchorOffset,
  overlayEnabled,
  onChangeOverlayEnabled,
  parsed,
  onHighlightField,
}: StructTemplatePanelProps) {
  const [activePreset, setActivePreset] = useState<string>('otd-probe');

  useEffect(() => {
    try {
      window.localStorage.setItem(STRUCT_TEMPLATE_STORAGE_KEY, templateText);
    } catch {
      // Ignore storage quota errors
    }
  }, [templateText]);

  const effectiveBase = baseMode === 'start' ? 0 : anchorOffset;

  return (
    <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-col gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-2">
          <Braces className="h-4 w-4 text-violet-700 dark:text-violet-400" />
          <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Binary Struct Template Parser
          </h2>
          <span className="font-mono text-[10.5px] text-slate-500 dark:text-slate-400">
            base 0x{toHex(effectiveBase, 4)} · {parsed.totalBytes} B · {parsed.fields.length}{' '}
            fields
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px]">
          <div className="inline-flex rounded-md bg-slate-100 p-0.5 font-medium dark:bg-slate-800">
            <button
              type="button"
              onClick={() => onChangeBaseMode('start')}
              className={`rounded px-2 py-0.5 transition-colors ${
                baseMode === 'start'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              0x0000
            </button>
            <button
              type="button"
              onClick={() => onChangeBaseMode('anchor')}
              className={`rounded px-2 py-0.5 transition-colors ${
                baseMode === 'anchor'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Anchor (0x{toHex(anchorOffset, 4)})
            </button>
          </div>

          <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={overlayEnabled}
              onChange={(e) => onChangeOverlayEnabled(e.target.checked)}
              className="h-3.5 w-3.5 accent-violet-700"
            />
            Hex overlay colors
          </label>
        </div>
      </div>

      <div className="grid grid-cols-1 divide-y divide-slate-200 dark:divide-slate-800 lg:grid-cols-5 lg:divide-x lg:divide-y-0">
        {/* Template editor */}
        <div className="space-y-2 p-4 lg:col-span-2">
          <div className="flex flex-wrap items-center gap-1">
            {STRUCT_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setActivePreset(preset.id);
                  onChangeTemplateText(preset.template);
                }}
                className={`rounded border px-2 py-0.5 text-[10.5px] font-medium transition-colors whitespace-nowrap ${
                  activePreset === preset.id
                    ? 'border-violet-400 bg-violet-50 text-violet-800 dark:border-violet-700 dark:bg-violet-950/40 dark:text-violet-300'
                    : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-400'
                }`}
              >
                {preset.name}
              </button>
            ))}
          </div>

          <textarea
            value={templateText}
            onChange={(e) => {
              setActivePreset('custom');
              onChangeTemplateText(e.target.value);
            }}
            rows={7}
            spellCheck={false}
            aria-label="Binary struct template definition"
            className="w-full resize-y rounded-md border border-slate-300 bg-slate-50 p-2.5 font-mono text-[11px] leading-5 text-slate-900 focus:border-violet-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />

          <p className="text-[10.5px] leading-relaxed text-slate-500 dark:text-slate-400">
            <span className="mr-1 font-medium">Types:</span>
            <span className="font-mono">
              u8, i8, u16le/be, u32le/be, i32le/be, f32le/be, bytes[N], hex[N], ascii[N]
            </span>
          </p>

          {parsed.errors.length > 0 && (
            <div className="space-y-0.5 rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700 dark:border-rose-900/60 dark:bg-rose-950/30 dark:text-rose-300">
              {parsed.errors.slice(0, 3).map((err, i) => (
                <div key={i}>{err}</div>
              ))}
            </div>
          )}
        </div>

        {/* Parsed fields readout */}
        <div className="max-h-64 overflow-auto lg:col-span-3">
          {parsed.fields.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              Define one field per line (<span className="font-mono">name type</span>) to parse
              bytes live.
            </div>
          ) : (
            <table className="w-full min-w-[460px] border-collapse text-left font-mono text-[11px] tabular-nums">
              <thead className="sticky top-0 bg-slate-50 dark:bg-slate-950">
                <tr className="border-b border-slate-200 text-[10px] font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="px-3 py-2">Field</th>
                  <th className="px-2 py-2">Type</th>
                  <th className="px-2 py-2">Range</th>
                  <th className="px-3 py-2">Parsed Value</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {parsed.fields.map((f, idx) => (
                  <tr
                    key={`${f.name}-${idx}`}
                    onClick={() => !f.truncated && onHighlightField(f.startOffset, f.endOffset)}
                    className={`cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                      f.truncated ? 'opacity-50' : ''
                    }`}
                    title="Click to highlight this field in the hex table"
                  >
                    <td className="px-3 py-1.5 font-semibold text-slate-900 dark:text-slate-100">
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className={`inline-block h-2 w-2 rounded-xs ${STRUCT_SWATCH_COLORS[f.colorIndex]}`}
                        />
                        {f.name}
                      </span>
                    </td>
                    <td className="px-2 py-1.5 text-slate-500 dark:text-slate-400">
                      {f.typeLabel}
                    </td>
                    <td className="px-2 py-1.5 text-blue-700 whitespace-nowrap dark:text-blue-400">
                      0x{toHex(f.startOffset, 4)}–0x{toHex(f.endOffset, 4)}
                    </td>
                    <td className="max-w-[240px] truncate px-3 py-1.5 text-slate-800 dark:text-slate-200">
                      {f.valueDisplay}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </section>
  );
}
