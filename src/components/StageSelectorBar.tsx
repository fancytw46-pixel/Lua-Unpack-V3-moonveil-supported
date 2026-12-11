import React from 'react';
import { Check, CheckCircle2 } from 'lucide-react';
import { DeobfuscationStageId, StageOutput } from '../types/deobfuscator';
import { formatBytes } from '../utils/storage';

interface StageSelectorBarProps {
  stages: Record<DeobfuscationStageId, StageOutput>;
  previewStageId: DeobfuscationStageId;
  selectedBestStageId: DeobfuscationStageId;
  onPreviewStage: (stageId: DeobfuscationStageId) => void;
  onSelectBestStage: (stageId: DeobfuscationStageId) => void;
}

const STAGE_ORDER: DeobfuscationStageId[] = ['beautified', 'strings', 'folded', 'unpacked'];

export const StageSelectorBar: React.FC<StageSelectorBarProps> = ({
  stages,
  previewStageId,
  selectedBestStageId,
  onPreviewStage,
  onSelectBestStage,
}) => {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
      {STAGE_ORDER.map((id) => {
        const stage = stages[id];
        const isPreviewing = previewStageId === id;
        const isSelectedBest = selectedBestStageId === id;

        return (
          <div
            key={id}
            onClick={() => onPreviewStage(id)}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onPreviewStage(id);
              }
            }}
            className={`group flex flex-col justify-between p-4 rounded-lg border text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 ${
              isPreviewing
                ? 'bg-[#162032] border-emerald-500/70'
                : 'bg-[#111827] border-[#1F2937] hover:border-slate-700 hover:bg-[#141D2E]'
            }`}
          >
            <div>
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <h3 className="font-display text-sm font-semibold text-slate-100 truncate">
                  {stage.label}
                </h3>
                {isSelectedBest ? (
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 whitespace-nowrap shrink-0">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Selected
                  </span>
                ) : stage.isRecommended ? (
                  <span className="text-xs font-medium text-amber-400 whitespace-nowrap shrink-0">
                    Recommended
                  </span>
                ) : null}
              </div>

              <p className="text-xs text-slate-400 leading-relaxed line-clamp-2 mb-3">
                {stage.description}
              </p>

              <div className="flex items-center gap-2 text-xs text-slate-400 font-mono tabular-nums mb-3">
                <span>{stage.lineCount.toLocaleString()} lines</span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span>{formatBytes(stage.byteSize)}</span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span>{stage.durationMs} ms</span>
              </div>

              <div className="space-y-1 mb-4">
                {stage.highlights.map((item, idx) => (
                  <div key={idx} className="text-xs text-slate-300 tabular-nums truncate">
                    {item}
                  </div>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 pt-3 border-t border-[#1F2937]">
              <span className="text-xs font-medium text-slate-400 group-hover:text-slate-200 whitespace-nowrap">
                {isPreviewing ? 'Viewing output' : 'Preview output'}
              </span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectBestStage(id);
                  onPreviewStage(id);
                }}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  isSelectedBest
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-[#1A2234] hover:bg-emerald-600 text-slate-200 hover:text-white border border-[#273244] hover:border-emerald-500'
                }`}
              >
                <Check className="w-3.5 h-3.5" />
                <span>{isSelectedBest ? 'Best Selected' : 'Select as Best'}</span>
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
};
