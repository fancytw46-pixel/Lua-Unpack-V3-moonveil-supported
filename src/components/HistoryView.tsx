import React, { useMemo, useState } from 'react';
import { Download, RotateCcw, Search, Trash2 } from 'lucide-react';
import { HistoryEntry } from '../types/deobfuscator';
import { downloadTextFile, formatBytes } from '../utils/storage';

interface HistoryViewProps {
  entries: HistoryEntry[];
  onRestoreEntry: (entry: HistoryEntry) => void;
  onDeleteEntry: (id: string) => void;
  onClearAll: () => void;
  onGoToWorkbench: () => void;
}

export const HistoryView: React.FC<HistoryViewProps> = ({
  entries,
  onRestoreEntry,
  onDeleteEntry,
  onClearAll,
  onGoToWorkbench,
}) => {
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.detectedSignature.toLowerCase().includes(q) ||
        (item.obfuscatorProfile || '').toLowerCase().includes(q) ||
        item.selectedStageId.toLowerCase().includes(q)
    );
  }, [entries, query]);

  return (
    <div className="bg-[#111827] border border-[#1F2937] rounded-lg overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 border-b border-[#1F2937]">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-100">
            Local Analysis History
          </h2>
          <p className="text-xs text-slate-400">
            Saved automatically in your browser. Restore any run or export its selected Lua output.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search saved runs..."
              className="w-48 sm:w-60 pl-9 pr-3 py-1.5 text-xs bg-[#0B0F17] border border-[#273244] rounded text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
            />
          </div>
          {entries.length > 0 && (
            <button
              type="button"
              onClick={onClearAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 rounded transition-colors whitespace-nowrap shrink-0"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear All</span>
            </button>
          )}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="py-16 px-6 text-center">
          <p className="text-sm text-slate-300 mb-1">
            {entries.length === 0
              ? 'No deobfuscation runs saved yet.'
              : 'No history items match your search.'}
          </p>
          <p className="text-xs text-slate-500 mb-5">
            Run any script in the workbench to record its decoded stages and selected output locally.
          </p>
          <button
            type="button"
            onClick={onGoToWorkbench}
            className="px-4 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg transition-colors"
          >
            Open Workbench
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="border-b border-[#1F2937] text-xs font-medium text-slate-400">
              <tr>
                <th className="py-3 px-5">Script</th>
                <th className="py-3 px-4">Signature</th>
                <th className="py-3 px-4">Selected Output</th>
                <th className="py-3 px-4 text-right">Input Size</th>
                <th className="py-3 px-4 text-right">Strings / Trace</th>
                <th className="py-3 px-4">Saved</th>
                <th className="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F2937]/70 text-xs">
              {filtered.map((entry) => (
                <tr key={entry.id} className="hover:bg-[#162032] transition-colors">
                  <td className="py-3 px-5 font-medium text-slate-100 max-w-[220px] truncate">
                    {entry.title}
                  </td>
                  <td className="py-3 px-4 text-slate-300 whitespace-nowrap">
                    {entry.detectedSignature}
                  </td>
                  <td className="py-3 px-4 text-emerald-400 font-medium capitalize whitespace-nowrap">
                    {entry.selectedStageId}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-slate-300 tabular-nums whitespace-nowrap">
                    {formatBytes(entry.inputBytes)}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-slate-300 tabular-nums whitespace-nowrap">
                    {entry.decodedStringCount} / {entry.traceEventCount}
                  </td>
                  <td className="py-3 px-4 text-slate-400 tabular-nums whitespace-nowrap">
                    {new Date(entry.createdAt).toLocaleString()}
                  </td>
                  <td className="py-3 px-5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onRestoreEntry(entry)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-200 bg-[#1A2234] hover:bg-[#243047] border border-[#273244] rounded transition-colors"
                      >
                        <RotateCcw className="w-3 h-3" />
                        <span>Open</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          downloadTextFile(
                            `${entry.title.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${entry.selectedStageId}.lua`,
                            entry.selectedOutputCode
                          )
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 rounded transition-colors"
                      >
                        <Download className="w-3 h-3" />
                        <span>.lua</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteEntry(entry.id)}
                        aria-label={`Delete ${entry.title}`}
                        className="p-1.5 text-slate-400 hover:text-rose-400 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
