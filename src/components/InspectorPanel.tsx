import React, { useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { DecodedConstant, DeobfuscationDiagnostics, TraceEvent } from '../types/deobfuscator';
import { downloadTextFile } from '../utils/storage';

interface InspectorPanelProps {
  constants: DecodedConstant[];
  traceEvents: TraceEvent[];
  diagnostics: DeobfuscationDiagnostics;
  title: string;
  onJumpToSymbol?: (query: string) => void;
}

export const InspectorPanel: React.FC<InspectorPanelProps> = ({
  constants,
  traceEvents,
  diagnostics,
  title,
  onJumpToSymbol,
}) => {
  const [activeTab, setActiveTab] = useState<'strings' | 'trace'>(
    traceEvents.length > 0 && constants.length === 0 ? 'trace' : 'strings'
  );
  const [stringFilter, setStringFilter] = useState('');
  const [printableOnly, setPrintableOnly] = useState(true);
  const [traceFilter, setTraceFilter] = useState('');
  const [traceCategory, setTraceCategory] = useState<string>('all');

  const filteredConstants = useMemo(() => {
    const q = stringFilter.trim().toLowerCase();
    return constants.filter((c) => {
      if (printableOnly && !c.isPrintable) return false;
      if (!q) return true;
      return (
        c.decodedValue.toLowerCase().includes(q) ||
        c.rawEncoded.toLowerCase().includes(q) ||
        String(c.index) === q
      );
    });
  }, [constants, stringFilter, printableOnly]);

  const filteredTrace = useMemo(() => {
    const q = traceFilter.trim().toLowerCase();
    return traceEvents.filter((ev) => {
      if (traceCategory !== 'all' && ev.category !== traceCategory) return false;
      if (!q) return true;
      return (
        ev.target.toLowerCase().includes(q) ||
        ev.detail.toLowerCase().includes(q) ||
        ev.category.toLowerCase().includes(q)
      );
    });
  }, [traceEvents, traceFilter, traceCategory]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const ev of traceEvents) set.add(ev.category);
    return ['all', ...Array.from(set)];
  }, [traceEvents]);

  const handleExportReport = () => {
    const safeName = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'analysis';
    const report = {
      title,
      diagnostics,
      decodedConstants: constants,
      traceEvents,
    };
    downloadTextFile(`${safeName}-report.json`, JSON.stringify(report, null, 2), 'application/json');
  };

  return (
    <div className="bg-[#111827] border border-[#1F2937] rounded-lg overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 border-b border-[#1F2937]">
        <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1F2937] rounded-lg">
          <button
            type="button"
            onClick={() => setActiveTab('strings')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === 'strings'
                ? 'bg-[#1A2234] text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Decoded String Table ({constants.length.toLocaleString()})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('trace')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === 'trace'
                ? 'bg-[#1A2234] text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Safe Sandbox Trace ({traceEvents.length.toLocaleString()})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
          <span>{diagnostics.detectedSignature}</span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span className="tabular-nums">
            {diagnostics.sandboxStepsExecuted.toLocaleString()} VM steps
          </span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span
            className={
              diagnostics.sandboxStatus === 'completed'
                ? 'text-emerald-400'
                : diagnostics.sandboxStatus === 'step-limit'
                  ? 'text-amber-400'
                  : 'text-slate-300'
            }
          >
            {diagnostics.sandboxStatus === 'completed'
              ? 'Sandbox Completed'
              : diagnostics.sandboxStatus === 'step-limit'
                ? 'Step Budget Paused'
                : diagnostics.sandboxStatus === 'skipped'
                  ? 'Static Unpack Only'
                  : 'Runtime Boundary Reached'}
          </span>
          <button
            type="button"
            onClick={handleExportReport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#1A2234] hover:bg-[#232D45] border border-[#273244] rounded transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {diagnostics.sandboxNote && (
        <div className="px-4 py-2 text-xs text-amber-300 bg-amber-500/5 border-b border-[#1F2937]">
          {diagnostics.sandboxNote}
        </div>
      )}

      {activeTab === 'strings' ? (
        <div>
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 bg-[#0E1420] border-b border-[#1F2937]">
            <div className="relative flex-1 min-w-[220px] max-w-md">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={stringFilter}
                onChange={(e) => setStringFilter(e.target.value)}
                placeholder="Filter decoded strings, raw tokens, or index..."
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#0B0F17] border border-[#273244] rounded text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex items-center gap-4 text-xs">
              <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={printableOnly}
                  onChange={(e) => setPrintableOnly(e.target.checked)}
                  className="rounded border-slate-700 bg-[#0B0F17] text-emerald-500 focus:ring-emerald-500"
                />
                <span>Readable ASCII/UTF-8 only</span>
              </label>
              <span className="text-slate-400 font-mono tabular-nums">
                Showing {filteredConstants.length.toLocaleString()} of {constants.length.toLocaleString()}
              </span>
            </div>
          </div>

          {filteredConstants.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              No decoded constant entries match the current filter.
            </div>
          ) : (
            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-[#111827] border-b border-[#1F2937] text-xs font-medium text-slate-400">
                  <tr>
                    <th className="py-2.5 px-4 w-16">#</th>
                    <th className="py-2.5 px-4 w-28">Encoding</th>
                    <th className="py-2.5 px-4">Decoded Value</th>
                    <th className="py-2.5 px-4 w-56 hidden md:table-cell">Raw Encoded Token</th>
                    <th className="py-2.5 px-4 w-20 text-right">Refs</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2937]/70 text-xs font-mono">
                  {filteredConstants.slice(0, 500).map((item) => (
                    <tr
                      key={item.index}
                      onClick={() => item.isPrintable && onJumpToSymbol?.(item.decodedValue)}
                      className="hover:bg-[#162032] transition-colors cursor-pointer"
                    >
                      <td className="py-2 px-4 text-slate-500 tabular-nums">{item.index}</td>
                      <td className="py-2 px-4 text-slate-300">{item.encodingType}</td>
                      <td className="py-2 px-4 text-emerald-300 break-all max-w-md">
                        {item.decodedValue}
                      </td>
                      <td className="py-2 px-4 text-slate-500 truncate max-w-[220px] hidden md:table-cell">
                        {item.rawEncoded}
                      </td>
                      <td className="py-2 px-4 text-right text-slate-400 tabular-nums">
                        {item.referenceCount}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div>
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 bg-[#0E1420] border-b border-[#1F2937]">
            <div className="relative flex-1 min-w-[220px] max-w-md">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={traceFilter}
                onChange={(e) => setTraceFilter(e.target.value)}
                placeholder="Filter traced APIs, services, URLs, or remotes..."
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#0B0F17] border border-[#273244] rounded text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1">
              {categories.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setTraceCategory(cat)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    traceCategory === cat
                      ? 'bg-[#1A2234] text-emerald-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {cat === 'all' ? 'All' : cat}
                </button>
              ))}
            </div>
          </div>

          {filteredTrace.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              No sandbox trace events recorded for this filter.
            </div>
          ) : (
            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-[#111827] border-b border-[#1F2937] text-xs font-medium text-slate-400">
                  <tr>
                    <th className="py-2.5 px-4 w-16">Seq</th>
                    <th className="py-2.5 px-4 w-28">Category</th>
                    <th className="py-2.5 px-4 w-64">Target API / Object</th>
                    <th className="py-2.5 px-4">Arguments / Resolved Value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2937]/70 text-xs font-mono">
                  {filteredTrace.map((ev) => (
                    <tr key={ev.seq} className="hover:bg-[#162032] transition-colors">
                      <td className="py-2 px-4 text-slate-500 tabular-nums">{ev.seq}</td>
                      <td className="py-2 px-4 text-sky-300">{ev.category}</td>
                      <td className="py-2 px-4 text-slate-200 break-all">{ev.target}</td>
                      <td className="py-2 px-4 text-amber-300 break-all">{ev.detail || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
