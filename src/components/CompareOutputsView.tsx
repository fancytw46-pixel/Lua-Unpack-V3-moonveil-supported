import React, { useState } from 'react';
import { Check, CheckCircle2, Columns2, LayoutGrid, Link2, Unlink } from 'lucide-react';
import { DeobfuscationStageId, StageOutput } from '../types/deobfuscator';
import { formatBytes } from '../utils/storage';
import { CodeViewer } from './CodeViewer';

interface CompareOutputsViewProps {
  stages: Record<DeobfuscationStageId, StageOutput>;
  selectedBestStageId: DeobfuscationStageId;
  onSelectBestStage: (stageId: DeobfuscationStageId) => void;
}

const STAGE_OPTIONS: { id: DeobfuscationStageId; label: string }[] = [
  { id: 'beautified', label: '01. Beautified & Formatted' },
  { id: 'strings', label: '02. Strings Resolved' },
  { id: 'folded', label: '03. Constant-Folded AST' },
  { id: 'unpacked', label: '04. Unpacked + Sandbox Traced' },
];

export const CompareOutputsView: React.FC<CompareOutputsViewProps> = ({
  stages,
  selectedBestStageId,
  onSelectBestStage,
}) => {
  const [layoutMode, setLayoutMode] = useState<'two-up' | 'matrix'>('two-up');
  const [leftStage, setLeftStage] = useState<DeobfuscationStageId>('strings');
  const [rightStage, setRightStage] = useState<DeobfuscationStageId>('unpacked');
  const [syncScroll, setSyncScroll] = useState(false);
  const [sharedScrollTop, setSharedScrollTop] = useState(0);

  const renderSelectButton = (stageId: DeobfuscationStageId) => {
    const isBest = selectedBestStageId === stageId;
    return (
      <button
        type="button"
        onClick={() => onSelectBestStage(stageId)}
        className={`inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
          isBest
            ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
            : 'bg-[#1A2234] hover:bg-emerald-600 text-slate-200 hover:text-white border border-[#273244] hover:border-emerald-500'
        }`}
      >
        {isBest ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Check className="w-3.5 h-3.5" />}
        <span>{isBest ? 'Selected Best' : 'Select as Best'}</span>
      </button>
    );
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 p-4 bg-[#111827] border border-[#1F2937] rounded-lg">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-100">
            Compare Deobfuscated Outputs
          </h2>
          <p className="text-xs text-slate-400">
            Inspect each stage side by side and select the output you want to export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {layoutMode === 'two-up' && (
            <button
              type="button"
              onClick={() => setSyncScroll((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border transition-colors whitespace-nowrap shrink-0 ${
                syncScroll
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  : 'bg-[#0B0F17] text-slate-300 border-[#273244] hover:border-slate-600'
              }`}
            >
              {syncScroll ? <Link2 className="w-3.5 h-3.5" /> : <Unlink className="w-3.5 h-3.5" />}
              <span>{syncScroll ? 'Scroll Synced' : 'Sync Scroll'}</span>
            </button>
          )}

          <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1F2937] rounded-lg">
            <button
              type="button"
              onClick={() => setLayoutMode('two-up')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                layoutMode === 'two-up'
                  ? 'bg-[#1A2234] text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Columns2 className="w-3.5 h-3.5" />
              <span>2-Up Side by Side</span>
            </button>
            <button
              type="button"
              onClick={() => setLayoutMode('matrix')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                layoutMode === 'matrix'
                  ? 'bg-[#1A2234] text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LayoutGrid className="w-3.5 h-3.5" />
              <span>All 4 Outputs Matrix</span>
            </button>
          </div>
        </div>
      </div>

      {layoutMode === 'two-up' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {[
            { side: 'left', value: leftStage, setter: setLeftStage },
            { side: 'right', value: rightStage, setter: setRightStage },
          ].map(({ side, value, setter }) => {
            const st = stages[value];
            return (
              <div key={side} className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2 px-3 py-2 bg-[#111827] border border-[#1F2937] rounded-lg">
                  <select
                    value={value}
                    onChange={(e) => setter(e.target.value as DeobfuscationStageId)}
                    aria-label={`Select ${side} comparison stage`}
                    className="bg-[#0B0F17] border border-[#273244] rounded px-2.5 py-1.5 text-xs font-medium text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    {STAGE_OPTIONS.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-xs font-mono text-slate-400 tabular-nums hidden sm:inline">
                      {st.lineCount.toLocaleString()} lines · {formatBytes(st.byteSize)}
                    </span>
                    {renderSelectButton(value)}
                  </div>
                </div>
                <CodeViewer
                  code={st.code}
                  title={st.label}
                  subtitle={`${st.lineCount.toLocaleString()} lines · ${formatBytes(st.byteSize)} · ${st.durationMs} ms`}
                  heightClass="h-[560px]"
                  externalScrollTop={syncScroll ? sharedScrollTop : undefined}
                  onScrollTopChange={syncScroll ? setSharedScrollTop : undefined}
                />
              </div>
            );
          })}
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {STAGE_OPTIONS.map(({ id }) => {
            const st = stages[id];
            return (
              <CodeViewer
                key={id}
                code={st.code}
                title={st.label}
                subtitle={`${st.lineCount.toLocaleString()} lines · ${formatBytes(st.byteSize)} · ${st.durationMs} ms`}
                heightClass="h-[390px]"
                headerActions={renderSelectButton(id)}
              />
            );
          })}
        </div>
      )}
    </div>
  );
};
