import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  Loader2,
  Play,
  Trash2,
  Upload,
} from 'lucide-react';
import { CodeViewer } from './components/CodeViewer';
import { CompareOutputsView } from './components/CompareOutputsView';
import { HistoryView } from './components/HistoryView';
import { InspectorPanel } from './components/InspectorPanel';
import { StageSelectorBar } from './components/StageSelectorBar';
import { SAMPLE_SCRIPTS } from './data/samples';
import { deobfuscateAsync } from './engine/workerClient';
import {
  DeobfuscationResult,
  DeobfuscationStageId,
  HistoryEntry,
  OBFUSCATOR_PROFILES,
  ObfuscatorFamilyId,
  ObfuscatorProfileId,
  SampleScript,
} from './types/deobfuscator';
import {
  clearHistory,
  deleteHistoryEntry,
  downloadTextFile,
  formatBytes,
  loadHistory,
  saveHistoryEntry,
  updateHistorySelection,
} from './utils/storage';

type ActiveView = 'workbench' | 'compare' | 'inspector' | 'history';

export default function App() {
  const [activeView, setActiveView] = useState<ActiveView>('workbench');
  const [inputTitle, setInputTitle] = useState<string>(
    SAMPLE_SCRIPTS[0]?.name ?? 'MoonVeil v2.0.26 · Fox VM Payload'
  );
  const [inputCode, setInputCode] = useState<string>('');
  const [selectedProfile, setSelectedProfile] = useState<ObfuscatorProfileId>('auto');
  const [isProcessing, setIsProcessing] = useState<boolean>(false);
  const [isLoadingSample, setIsLoadingSample] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [result, setResult] = useState<DeobfuscationResult | null>(null);
  const [previewStageId, setPreviewStageId] = useState<DeobfuscationStageId>('unpacked');
  const [selectedBestStageId, setSelectedBestStageId] = useState<DeobfuscationStageId>('unpacked');
  const [highlightQuery, setHighlightQuery] = useState<string>('');
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const didInitRef = useRef<boolean>(false);
  const profileSourceRef = useRef<'preset' | 'manual'>('preset');

  const showToast = useCallback((msg: string) => {
    setToastMessage(msg);
    window.setTimeout(() => {
      setToastMessage((cur) => (cur === msg ? null : cur));
    }, 2800);
  }, []);

  const runAnalysis = useCallback(
    async (
      codeToAnalyze: string,
      titleToUse: string,
      profileOverride?: ObfuscatorProfileId
    ) => {
      if (!codeToAnalyze.trim()) {
        setErrorMsg('Paste or upload a Lua/Luau script before running deobfuscation.');
        return;
      }
      const profileToUse = profileOverride !== undefined ? profileOverride : selectedProfile;
      setErrorMsg(null);
      setIsProcessing(true);
      try {
        const res = await deobfuscateAsync(codeToAnalyze, titleToUse, profileToUse);
        setResult(res);
        setPreviewStageId(res.recommendedStage);
        setSelectedBestStageId(res.recommendedStage);
        const updatedHistory = saveHistoryEntry(res, res.recommendedStage);
        setHistory(updatedHistory);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to analyze Lua script.');
      } finally {
        setIsProcessing(false);
      }
    },
    [selectedProfile]
  );

  const handleLoadSample = useCallback(
    async (sample: SampleScript) => {
      setErrorMsg(null);
      setIsLoadingSample(true);
      try {
        let code = sample.code || '';
        if (sample.url) {
          const resp = await fetch(sample.url);
          if (!resp.ok) throw new Error(`Unable to fetch sample (${resp.status})`);
          code = await resp.text();
        }
        const sampleProfile: ObfuscatorProfileId = sample.profileId ?? 'auto';
        profileSourceRef.current = 'preset';
        setInputTitle(sample.name);
        setInputCode(code);
        setSelectedProfile(sampleProfile);
        await runAnalysis(code, sample.name, sampleProfile);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load sample script.');
      } finally {
        setIsLoadingSample(false);
      }
    },
    [runAnalysis]
  );

  // Automatically load and deobfuscate MoonVeil v2.0.26 once on initial launch
  useEffect(() => {
    if (didInitRef.current) return;
    didInitRef.current = true;
    const attached = SAMPLE_SCRIPTS[0];
    if (attached) {
      handleLoadSample(attached);
    }
  }, [handleLoadSample]);

  const handleSelectBestStage = (stageId: DeobfuscationStageId) => {
    setSelectedBestStageId(stageId);
    if (result) {
      const updated = updateHistorySelection(
        result.jobId,
        stageId,
        result.stages[stageId].code
      );
      setHistory(updated);
      showToast(`Selected "${result.stages[stageId].shortLabel}" as best output`);
    }
  };

  const handleExportLua = () => {
    if (!result) return;
    const chosen = result.stages[selectedBestStageId];
    const slug =
      result.title
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '') || 'deobfuscated';
    downloadTextFile(`${slug}-${chosen.stageId}.lua`, chosen.code);
    showToast(`Exported ${slug}-${chosen.stageId}.lua`);
  };

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await file.text();
      profileSourceRef.current = 'manual';
      setInputTitle(file.name);
      setInputCode(text);
      setSelectedProfile('auto');
      setResult(null);
      setErrorMsg(null);
      setActiveView('workbench');
      showToast(`Loaded "${file.name}" — choose an obfuscator or click Deobfuscate (Auto-Detect)`);
    } catch {
      setErrorMsg('Could not read the selected file.');
    }
  };

  const handleRestoreHistory = async (entry: HistoryEntry) => {
    const restoredProfile: ObfuscatorProfileId = entry.obfuscatorProfile ?? 'auto';
    profileSourceRef.current = 'preset';
    setInputTitle(entry.title);
    setInputCode(entry.inputCode);
    setSelectedProfile(restoredProfile);
    setActiveView('workbench');
    await runAnalysis(entry.inputCode, entry.title, restoredProfile);
    setSelectedBestStageId(entry.selectedStageId);
    setPreviewStageId(entry.selectedStageId);
  };

  const handleJumpToSymbol = (query: string) => {
    setHighlightQuery(query);
    setPreviewStageId('strings');
    setActiveView('workbench');
    showToast(`Highlighting "${query.slice(0, 32)}" in Strings Resolved`);
  };

  const handleInputChange = (nextVal: string) => {
    const wasNonEmpty = inputCode.trim().length > 0;
    const isLargeReplacement = wasNonEmpty && Math.abs(nextVal.length - inputCode.length) > 40;
    const wasSample = SAMPLE_SCRIPTS.some((s) => s.name === inputTitle);

    if (!nextVal.trim()) {
      profileSourceRef.current = 'manual';
      setSelectedProfile('auto');
      setResult(null);
      setErrorMsg(null);
      setInputTitle('Custom Script');
    } else if (
      profileSourceRef.current === 'preset' &&
      (isLargeReplacement || (wasSample && nextVal !== inputCode))
    ) {
      profileSourceRef.current = 'manual';
      setSelectedProfile('auto');
      setResult(null);
      setErrorMsg(null);
      if (wasSample) setInputTitle('Custom Script');
    } else if (wasSample && nextVal !== inputCode) {
      setInputTitle('Custom Script');
    }
    setInputCode(nextVal);
  };

  const inputBytes = new Blob([inputCode]).size;
  const activeStage = result ? result.stages[previewStageId] : null;
  const selectedStage = result ? result.stages[selectedBestStageId] : null;
  const activeProfileMeta = OBFUSCATOR_PROFILES.find((p) => p.id === selectedProfile) || null;
  const selectedFamily: ObfuscatorFamilyId =
    activeProfileMeta?.family ?? 'auto';

  const handleSelectProfile = useCallback(
    (nextProfile: ObfuscatorProfileId) => {
      profileSourceRef.current = 'manual';
      setSelectedProfile(nextProfile);
      setErrorMsg(null);
      if (inputCode.trim() && !isProcessing && !isLoadingSample) {
        void runAnalysis(inputCode, inputTitle, nextProfile);
      }
    },
    [inputCode, inputTitle, isLoadingSample, isProcessing, runAnalysis]
  );

  const handleSelectFamily = (family: ObfuscatorFamilyId) => {
    if (family === 'auto') {
      handleSelectProfile('auto');
    } else if (family === 'hercules') {
      handleSelectProfile(
        selectedFamily === 'hercules' ? selectedProfile : 'hercules'
      );
    } else if (family === 'moonveil') {
      handleSelectProfile(
        selectedFamily === 'moonveil' ? selectedProfile : 'moonveil'
      );
    } else if (family === 'psu') {
      handleSelectProfile(
        selectedFamily === 'psu' ? selectedProfile : 'psu45'
      );
    } else {
      handleSelectProfile(family);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100 flex flex-col">
      {/* Three-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 bg-[#0B0F17]/95 backdrop-blur-sm border-b border-[#1F2937]">
        <div className="max-w-[1440px] mx-auto px-6 h-14 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => setActiveView('workbench')}
            className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 rounded"
          >
            LuaUnpack Studio
          </button>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium">
            {(
              [
                { id: 'workbench', label: 'Workbench' },
                { id: 'compare', label: 'Compare Outputs' },
                { id: 'inspector', label: 'String & Trace' },
                { id: 'history', label: `History (${history.length})` },
              ] as { id: ActiveView; label: string }[]
            ).map((nav) => {
              const isActive = activeView === nav.id;
              return (
                <button
                  key={nav.id}
                  type="button"
                  onClick={() => setActiveView(nav.id)}
                  className={`py-1 transition-colors whitespace-nowrap shrink-0 border-b-2 ${
                    isActive
                      ? 'text-slate-100 border-emerald-500'
                      : 'text-slate-400 border-transparent hover:text-slate-200'
                  }`}
                >
                  {nav.label}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleExportLua}
              disabled={!result}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 disabled:pointer-events-none rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export .lua</span>
            </button>
          </div>
        </div>

        {/* Mobile view switch bar */}
        <div className="flex md:hidden items-center gap-4 px-6 pb-2.5 overflow-x-auto text-xs font-medium">
          {(
            [
              { id: 'workbench', label: 'Workbench' },
              { id: 'compare', label: 'Compare Outputs' },
              { id: 'inspector', label: 'String & Trace' },
              { id: 'history', label: `History (${history.length})` },
            ] as { id: ActiveView; label: string }[]
          ).map((nav) => (
            <button
              key={nav.id}
              type="button"
              onClick={() => setActiveView(nav.id)}
              className={`whitespace-nowrap shrink-0 pb-1 border-b-2 ${
                activeView === nav.id
                  ? 'text-slate-100 border-emerald-500'
                  : 'text-slate-400 border-transparent'
              }`}
            >
              {nav.label}
            </button>
          ))}
        </div>
      </header>

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-6 py-6 space-y-6">
        {/* Workbench Toolbar & Script Selector */}
        <section className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#1F2937]">
          <div className="min-w-0">
            <h1 className="font-display text-xl font-semibold text-slate-100 tracking-tight truncate">
              {inputTitle}
            </h1>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 tabular-nums mt-0.5">
              <span>
                {result
                  ? result.diagnostics.detectedSignature
                  : activeProfileMeta
                    ? activeProfileMeta.label
                    : 'Select an obfuscator profile'}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span>{formatBytes(inputBytes)}</span>
              {result && (
                <>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span>{result.diagnostics.dialect}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span>{result.decodedConstants.length.toLocaleString()} strings decoded</span>
                  {result.diagnostics.bytecodeProtoCount ? (
                    <>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span>
                        {result.diagnostics.bytecodeProtoCount.toLocaleString()} protos /{' '}
                        {(result.diagnostics.bytecodeInstructionCount ?? 0).toLocaleString()} ops
                      </span>
                    </>
                  ) : null}
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span>{result.traceEvents.length.toLocaleString()} sandbox trace calls</span>
                </>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Load sample script"
              value=""
              onChange={(e) => {
                const found = SAMPLE_SCRIPTS.find((s) => s.id === e.target.value);
                if (found) handleLoadSample(found);
              }}
              className="px-3 py-2 text-xs font-medium bg-[#111827] border border-[#273244] rounded-lg text-slate-200 focus:outline-none focus:border-emerald-500"
            >
              <option value="" disabled>
                Load sample script...
              </option>
              {SAMPLE_SCRIPTS.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.badge})
                </option>
              ))}
            </select>

            <input
              ref={fileInputRef}
              type="file"
              accept=".lua,.luau,.txt"
              className="hidden"
              onChange={(e) => {
                handleFileUpload(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#111827] hover:bg-[#1A2234] border border-[#273244] rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Upload className="w-3.5 h-3.5 text-slate-400" />
              <span>Upload .lua / .txt</span>
            </button>

            <button
              type="button"
              onClick={() => runAnalysis(inputCode, inputTitle)}
              disabled={isProcessing || isLoadingSample || !inputCode.trim()}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 disabled:opacity-45 disabled:pointer-events-none rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              {isProcessing || isLoadingSample ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              <span>{isProcessing ? 'Deobfuscating...' : 'Deobfuscate'}</span>
            </button>
          </div>
        </section>

        {/* Explicit Obfuscator & Tier Selector */}
        <section
          aria-label="Obfuscator engine and tier selector"
          className="bg-[#111827] border border-[#1F2937] rounded-lg px-4 py-3 space-y-2.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mr-1 whitespace-nowrap shrink-0">
                Obfuscator
              </span>
              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B0F17] border border-[#1F2937] rounded-md">
                {(
                  [
                    { id: 'auto', label: 'Auto-Detect' },
                    { id: 'hercules', label: 'Hercules v1.6.2' },
                    { id: 'moonveil', label: 'MoonVeil' },
                    { id: 'psu', label: 'PSU 4.0–5.0' },
                    { id: 'wearedevs', label: 'WeAreDevs' },
                    { id: 'luaobfuscator', label: 'LuaObfuscator' },
                    { id: 'generic', label: 'Generic Lua' },
                  ] as { id: ObfuscatorFamilyId; label: string }[]
                ).map((fam) => {
                  const isActive = selectedFamily === fam.id;
                  return (
                    <button
                      key={fam.id}
                      type="button"
                      onClick={() => handleSelectFamily(fam.id)}
                      className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                        isActive
                          ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                          : 'text-slate-400 hover:text-slate-200 border border-transparent'
                      }`}
                    >
                      {fam.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {selectedFamily === 'hercules' && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 whitespace-nowrap shrink-0">
                  Hercules Tier
                </span>
                <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1F2937] rounded-md">
                  {(
                    [
                      { id: 'hercules', label: 'Auto Tier' },
                      { id: 'hercules_min', label: 'Minimum' },
                      { id: 'hercules_med', label: 'Medium' },
                      { id: 'hercules_max', label: 'Maximum' },
                    ] as { id: ObfuscatorProfileId; label: string }[]
                  ).map((tier) => {
                    const isActive = selectedProfile === tier.id;
                    return (
                      <button
                        key={tier.id}
                        type="button"
                        onClick={() => handleSelectProfile(tier.id)}
                        className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                          isActive
                            ? 'bg-[#1A2234] text-emerald-300 border border-emerald-500/40'
                            : 'text-slate-400 hover:text-slate-200 border border-transparent'
                        }`}
                      >
                        {tier.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {selectedFamily === 'moonveil' && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 whitespace-nowrap shrink-0">
                  MoonVeil Version
                </span>
                <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1F2937] rounded-md">
                  {(
                    [
                      { id: 'moonveil', label: 'Auto Version' },
                      { id: 'moonveil_145', label: 'v1.4.5' },
                      { id: 'moonveil_2026', label: 'v2.0.26' },
                    ] as { id: ObfuscatorProfileId; label: string }[]
                  ).map((ver) => {
                    const isActive = selectedProfile === ver.id;
                    return (
                      <button
                        key={ver.id}
                        type="button"
                        onClick={() => handleSelectProfile(ver.id)}
                        className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                          isActive
                            ? 'bg-[#1A2234] text-emerald-300 border border-emerald-500/40'
                            : 'text-slate-400 hover:text-slate-200 border border-transparent'
                        }`}
                      >
                        {ver.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {selectedFamily === 'psu' && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 whitespace-nowrap shrink-0">
                  PSU Version
                </span>
                <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1F2937] rounded-md">
                  {(
                    [
                      { id: 'psu40', label: 'PSU 4.0' },
                      { id: 'psu45', label: 'PSU 4.5' },
                      { id: 'psu50', label: 'PSU 5.0' },
                    ] as { id: ObfuscatorProfileId; label: string }[]
                  ).map((ver) => {
                    const isActive = selectedProfile === ver.id;
                    return (
                      <button
                        key={ver.id}
                        type="button"
                        onClick={() => handleSelectProfile(ver.id)}
                        className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                          isActive
                            ? 'bg-[#1A2234] text-emerald-300 border border-emerald-500/40'
                            : 'text-slate-400 hover:text-slate-200 border border-transparent'
                        }`}
                      >
                        {ver.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span>{activeProfileMeta?.description}</span>
            {selectedProfile === 'auto' && result && (
              <span className="font-mono text-emerald-400 whitespace-nowrap shrink-0">
                Detected: {result.diagnostics.detectedSignature}
              </span>
            )}
          </div>
        </section>

        {errorMsg && (
          <div className="flex items-center gap-3 px-4 py-3 text-xs text-rose-200 bg-rose-500/10 border border-rose-500/30 rounded-lg">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* Selected Best Output Confirmation Banner */}
        {result && selectedStage && activeView !== 'history' && (
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs text-slate-300">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>
                  Best output selected:{' '}
                  <strong className="text-slate-100 font-semibold">{selectedStage.label}</strong>
                </span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono text-slate-400 tabular-nums">
                  {selectedStage.lineCount.toLocaleString()} lines · {formatBytes(selectedStage.byteSize)}
                </span>
              </div>
              {activeView === 'workbench' && (
                <button
                  type="button"
                  onClick={() => setActiveView('compare')}
                  className="text-xs font-medium text-emerald-400 hover:text-emerald-300 transition-colors whitespace-nowrap shrink-0"
                >
                  Compare all outputs side by side
                </button>
              )}
            </div>

            <StageSelectorBar
              stages={result.stages}
              previewStageId={previewStageId}
              selectedBestStageId={selectedBestStageId}
              onPreviewStage={(id) => {
                setPreviewStageId(id);
                if (activeView === 'inspector') setActiveView('workbench');
              }}
              onSelectBestStage={handleSelectBestStage}
            />
          </section>
        )}

        {activeView === 'workbench' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
              {/* Left: Obfuscated Source Input */}
              <div className="lg:col-span-5 flex flex-col bg-[#111827] border border-[#1F2937] rounded-lg overflow-hidden">
                <div className="flex items-center justify-between gap-2 px-4 py-2.5 border-b border-[#1F2937]">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileCode2 className="w-4 h-4 text-slate-400 shrink-0" />
                    <span className="text-sm font-semibold text-slate-100 truncate">
                      Obfuscated Input
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {formatBytes(inputBytes)}
                    </span>
                    {inputCode && (
                      <button
                        type="button"
                        onClick={() => {
                          profileSourceRef.current = 'manual';
                          setInputCode('');
                          setInputTitle('Custom Script');
                          setSelectedProfile('auto');
                          setResult(null);
                          setErrorMsg(null);
                        }}
                        aria-label="Clear input script"
                        className="p-1 text-slate-400 hover:text-rose-400 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                <textarea
                  value={inputCode}
                  onChange={(e) => handleInputChange(e.target.value)}
                  onDrop={(e) => {
                    e.preventDefault();
                    handleFileUpload(e.dataTransfer.files?.[0]);
                  }}
                  onDragOver={(e) => e.preventDefault()}
                  spellCheck={false}
                  placeholder="Paste obfuscated Lua / Luau script here, or drop a .lua / .txt file..."
                  className="flex-1 min-h-[520px] w-full p-4 bg-[#0E1420] font-mono text-xs leading-relaxed text-slate-300 placeholder:text-slate-600 resize-none focus:outline-none"
                />
              </div>

              {/* Right: Active Deobfuscated Stage Viewer */}
              <div className="lg:col-span-7 flex flex-col">
                {isProcessing || isLoadingSample ? (
                  <div className="flex-1 min-h-[565px] flex flex-col items-center justify-center bg-[#111827] border border-[#1F2937] rounded-lg p-8 text-center">
                    <Loader2 className="w-6 h-6 text-emerald-400 animate-spin mb-3" />
                    <p className="text-sm font-medium text-slate-200">
                      Running multi-stage deobfuscator and Lua sandbox tracer...
                    </p>
                    <p className="text-xs text-slate-400 mt-1">
                      Decoding string tables, folding math expressions, and tracing runtime calls.
                    </p>
                  </div>
                ) : activeStage ? (
                  <CodeViewer
                    code={activeStage.code}
                    highlightQuery={highlightQuery}
                    title={activeStage.label}
                    subtitle={`${activeStage.lineCount.toLocaleString()} lines · ${formatBytes(activeStage.byteSize)} · ${activeStage.durationMs} ms`}
                    heightClass="h-[520px]"
                    headerActions={
                      <button
                        type="button"
                        onClick={() => handleSelectBestStage(activeStage.stageId)}
                        className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                          selectedBestStageId === activeStage.stageId
                            ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                            : 'bg-emerald-600 hover:bg-emerald-500 text-white'
                        }`}
                      >
                        {selectedBestStageId === activeStage.stageId
                          ? 'Best Output Selected'
                          : 'Select as Best'}
                      </button>
                    }
                  />
                ) : (
                  <div className="flex-1 min-h-[565px] flex flex-col items-center justify-center bg-[#111827] border border-[#1F2937] rounded-lg p-8 text-center">
                    <p className="text-sm font-medium text-slate-200 mb-1">
                      Ready to inspect obfuscated Lua scripts
                    </p>
                    <p className="text-xs text-slate-400 max-w-md mb-4">
                      Paste or upload a script on the left, choose an obfuscator profile above, and click Deobfuscate to generate all four selectable outputs.
                    </p>
                  </div>
                )}
              </div>
            </div>

            {result && (
              <InspectorPanel
                constants={result.decodedConstants}
                traceEvents={result.traceEvents}
                diagnostics={result.diagnostics}
                title={result.title}
                onJumpToSymbol={handleJumpToSymbol}
              />
            )}
          </div>
        )}

        {activeView === 'compare' && result && (
          <CompareOutputsView
            stages={result.stages}
            selectedBestStageId={selectedBestStageId}
            onSelectBestStage={handleSelectBestStage}
          />
        )}

        {activeView === 'compare' && !result && (
          <div className="p-12 text-center bg-[#111827] border border-[#1F2937] rounded-lg">
            <p className="text-sm text-slate-300 mb-3">Run a script in the workbench first to compare its four outputs.</p>
            <button
              type="button"
              onClick={() => setActiveView('workbench')}
              className="px-4 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg"
            >
              Return to Workbench
            </button>
          </div>
        )}

        {activeView === 'inspector' && result && (
          <InspectorPanel
            constants={result.decodedConstants}
            traceEvents={result.traceEvents}
            diagnostics={result.diagnostics}
            title={result.title}
            onJumpToSymbol={handleJumpToSymbol}
          />
        )}

        {activeView === 'inspector' && !result && (
          <div className="p-12 text-center bg-[#111827] border border-[#1F2937] rounded-lg">
            <p className="text-sm text-slate-300 mb-3">Run a script in the workbench first to inspect decoded strings and sandbox traces.</p>
            <button
              type="button"
              onClick={() => setActiveView('workbench')}
              className="px-4 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg"
            >
              Return to Workbench
            </button>
          </div>
        )}

        {activeView === 'history' && (
          <HistoryView
            entries={history}
            onRestoreEntry={handleRestoreHistory}
            onDeleteEntry={(id) => setHistory(deleteHistoryEntry(id))}
            onClearAll={() => setHistory(clearHistory())}
            onGoToWorkbench={() => setActiveView('workbench')}
          />
        )}
      </main>

      {toastMessage && (
        <div className="fixed bottom-5 right-5 z-50 flex items-center gap-2 px-4 py-2.5 text-xs font-medium text-emerald-100 bg-[#162032] border border-emerald-500/40 rounded-lg shadow-lg">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
}
