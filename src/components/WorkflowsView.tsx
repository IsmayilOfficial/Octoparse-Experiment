import { useEffect, useState } from 'react';
import { Download, Plus, RotateCcw, Trash2 } from 'lucide-react';
import type { WorkflowField, WorkflowTemplate } from '../types';
import { DEFAULT_WORKFLOW_TEMPLATES } from '../lib/workflowTemplates';
import { downloadTextFile } from '../lib/binaryAnalysis';

const STORAGE_KEY = 'octoparse-experiment-workflows-v1';

export function WorkflowsView() {
  const [templates, setTemplates] = useState<WorkflowTemplate[]>(() => {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as WorkflowTemplate[];
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // Fallback to default templates if storage is unavailable
    }
    return DEFAULT_WORKFLOW_TEMPLATES;
  });

  const [activeId, setActiveId] = useState(templates[0]?.id ?? 'video-info');
  const [newFieldName, setNewFieldName] = useState('');
  const [newFieldType, setNewFieldType] = useState<WorkflowField['type']>('text');
  const [newFieldSelector, setNewFieldSelector] = useState('');

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(templates));
    } catch {
      // Ignore storage quota issues
    }
  }, [templates]);

  const activeTemplate = templates.find((t) => t.id === activeId) ?? templates[0];

  const handleAddField = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newFieldName.trim();
    if (!cleaned || !activeTemplate) return;

    const field: WorkflowField = {
      id: `field-${Date.now()}`,
      name: cleaned.toLowerCase().replace(/\s+/g, '_'),
      type: newFieldType,
      exampleSelector: newFieldSelector.trim() || 'CSS / XPath selector',
      description: 'Custom field added to reference template',
    };

    setTemplates((prev) =>
      prev.map((t) =>
        t.id === activeTemplate.id ? { ...t, fields: [...t.fields, field] } : t
      )
    );
    setNewFieldName('');
    setNewFieldSelector('');
  };

  const handleDeleteField = (fieldId: string) => {
    if (!activeTemplate) return;
    setTemplates((prev) =>
      prev.map((t) =>
        t.id === activeTemplate.id
          ? { ...t, fields: t.fields.filter((f) => f.id !== fieldId) }
          : t
      )
    );
  };

  const handleReset = () => {
    setTemplates(DEFAULT_WORKFLOW_TEMPLATES);
    window.localStorage.removeItem(STORAGE_KEY);
  };

  const handleExportJson = () => {
    if (!activeTemplate) return;
    downloadTextFile(
      `${activeTemplate.id}-reference-schema.json`,
      JSON.stringify(activeTemplate, null, 2),
      'application/json'
    );
  };

  if (!activeTemplate) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Reference Schema Builder
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            Workflow Templates
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Because the original <span className="font-mono">.otd</span> payloads are encrypted,
            these editable schemas are reference templates inferred solely from the two task
            filenames. Customize fields locally and export JSON to recreate the workflow.
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Template switcher */}
      <div className="inline-flex flex-wrap items-center gap-1 rounded-lg bg-slate-200/70 p-1 dark:bg-slate-800">
        {templates.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setActiveId(t.id)}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              activeTemplate.id === t.id
                ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            {t.title}
          </button>
        ))}
      </div>

      {/* Template metadata */}
      <section className="grid grid-cols-1 gap-4 border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 md:grid-cols-3">
        <div>
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Source Task File
          </div>
          <div className="mt-1 break-all font-mono text-xs text-slate-900 dark:text-slate-100">
            {activeTemplate.fileName}
          </div>
        </div>
        <div>
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Target URL Pattern
          </div>
          <div className="mt-1 break-all font-mono text-xs text-slate-900 dark:text-slate-100">
            {activeTemplate.targetPattern}
          </div>
        </div>
        <div>
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Pagination / Loop Strategy
          </div>
          <div className="mt-1 text-xs text-slate-700 dark:text-slate-300">
            {activeTemplate.paginationStrategy}
          </div>
        </div>
      </section>

      {/* Fields table */}
      <section className="border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Extraction Fields ({activeTemplate.fields.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {activeTemplate.summary}
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="px-5 py-2.5">Field Name</th>
                <th className="w-24 px-4 py-2.5">Type</th>
                <th className="px-4 py-2.5">Reference Selector</th>
                <th className="px-4 py-2.5">Notes</th>
                <th className="w-14 px-5 py-2.5 text-right">Remove</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {activeTemplate.fields.map((field) => (
                <tr
                  key={field.id}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <td className="px-5 py-2.5 font-mono font-medium text-slate-900 dark:text-slate-100">
                    {field.name}
                  </td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">{field.type}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                    {field.exampleSelector}
                  </td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                    {field.description}
                  </td>
                  <td className="px-5 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleDeleteField(field.id)}
                      className="rounded p-1 text-slate-400 transition-colors hover:text-red-700 dark:hover:text-red-400"
                      aria-label={`Remove ${field.name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Add field form */}
        <form
          onSubmit={handleAddField}
          className="flex flex-col gap-3 border-t border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60 sm:flex-row sm:items-center"
        >
          <input
            type="text"
            value={newFieldName}
            onChange={(e) => setNewFieldName(e.target.value)}
            placeholder="New field name (e.g. duration_sec)"
            className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-500"
          />
          <select
            value={newFieldType}
            onChange={(e) => setNewFieldType(e.target.value as WorkflowField['type'])}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            <option value="text">text</option>
            <option value="number">number</option>
            <option value="datetime">datetime</option>
            <option value="url">url</option>
          </select>
          <input
            type="text"
            value={newFieldSelector}
            onChange={(e) => setNewFieldSelector(e.target.value)}
            placeholder="Optional CSS / XPath selector"
            className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-500"
          />
          <button
            type="submit"
            className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg bg-blue-700 px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Field
          </button>
        </form>
      </section>
    </div>
  );
}
