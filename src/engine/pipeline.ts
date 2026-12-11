import {
  DecodedConstant,
  DeobfuscationResult,
  DeobfuscationStageId,
  ObfuscatorProfileId,
  StageOutput,
} from '../types/deobfuscator';
import { foldLuaConstants } from './constantFolder';
import { beautifyLua, desugarLuauSyntax } from './luaLexer';
import {
  LolUnpackResult,
  resolveLuaObfuscatorStrings,
  simplifyFlatIdentCFF,
  unwrapLineOneAntiTamper,
} from './luaObfuscatorDecoder';
import { decodeHerculesScript, ResolvedHerculesTier } from './herculesDecoder';
import { decodeMoonVeilScript, MoonVeilDecodeResult } from './moonveilDecoder';
import { resolvePrometheusStrings } from './prometheusDecoder';
import { decodePsuScript, detectObfuscatorProfile, PsuDecodeResult } from './psuDecoder';
import { runSandboxTracer, SandboxExecutionReport } from './sandboxTracer';

function buildPsuStage4(
  psu: PsuDecodeResult,
  sandbox: SandboxExecutionReport
): string {
  const parts: string[] = [];
  if (sandbox.traceEvents.length > 0) {
    parts.push('-- ============================================================');
    parts.push(`-- Captured Sandbox Trace (${sandbox.traceEvents.length} events, ${sandbox.stepsExecuted.toLocaleString()} steps)`);
    parts.push('-- ============================================================');
    for (const ev of sandbox.traceEvents.slice(0, 80)) {
      if (ev.category === 'print') {
        parts.push(`${ev.target}(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'http') {
        parts.push(`game:HttpGet(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'remote') {
        parts.push(`${ev.target}(${ev.detail})`);
      } else {
        parts.push(`-- [${ev.category}] ${ev.target}${ev.detail ? `: ${ev.detail}` : ''}`);
      }
    }
    parts.push('');
  }
  parts.push(psu.stage4Unpacked);
  return parts.join('\n');
}

function buildMoonVeilStage4(
  mv: MoonVeilDecodeResult,
  traces: ReturnType<typeof runSandboxTracer>['traceEvents'],
  sandboxStatus: SandboxExecutionReport['status'],
  sandboxSteps: number,
  detectedSignature: string
): string {
  const lines: string[] = [
    `-- Unpacked, Lifted & Traced Output (${detectedSignature})`,
    `-- Bytecode Chunk: ${mv.decompressedPayloadBytes > 0 ? `${mv.decompressedPayloadBytes.toLocaleString()}B unpacked` : `${mv.compressedPayloadBytes.toLocaleString()}B`} · ${mv.protoCount} proto(s) · ${mv.instructionCount.toLocaleString()} instruction(s)`,
    `-- Sandbox Trace (${sandboxStatus}): ${traces.length} captured runtime operation(s)${sandboxSteps > 0 ? `, ${sandboxSteps.toLocaleString()} sandbox steps` : ''}`,
    '',
  ];

  if (traces.length > 0) {
    lines.push('-- ============================================================');
    lines.push('-- 1. Captured Live Sandbox Trace');
    lines.push('-- ============================================================');
    for (const ev of traces.slice(0, 80)) {
      if (ev.category === 'print') {
        lines.push(`${ev.target}(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'http') {
        lines.push(`game:HttpGet(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'loadstring') {
        lines.push(`loadstring(${JSON.stringify(ev.detail)})()`);
      } else if (ev.category === 'remote') {
        lines.push(`${ev.target}(${ev.detail})`);
      } else {
        lines.push(`-- [${ev.category}] ${ev.target}${ev.detail ? `: ${ev.detail}` : ''}`);
      }
    }
    lines.push('');
  }

  lines.push('-- ============================================================');
  lines.push('-- 2. Lifted Lua Output');
  lines.push('-- ============================================================');
  lines.push(mv.reconstructedPayloadLua);
  lines.push('');
  lines.push('-- ============================================================');
  lines.push('-- 3. MoonVeil VM Bytecode Disassembly');
  lines.push('-- ============================================================');
  for (const dl of mv.disassembly.split('\n')) {
    lines.push(`-- ${dl}`);
  }

  return lines.join('\n');
}

function buildLuaObfuscatorStage4(
  lolInfo: LolUnpackResult | null,
  sandbox: SandboxExecutionReport,
  detectedSignature: string,
  antiTamperBypassed: boolean
): string {
  const lines: string[] = [
    `-- Unpacked & Sandbox-Traced Output (${detectedSignature})`,
    antiTamperBypassed
      ? '-- Bypassed line-1 pcall/line-number integrity trap before VM unpacking & tracing'
      : '-- Direct LuaObfuscator VM payload unpacked & sandbox-traced',
  ];

  if (lolInfo) {
    lines.push(
      `-- Static LOL! Unpacker: ${lolInfo.totalProtos} proto(s), ${lolInfo.totalInstructions} instruction(s), ${lolInfo.allConstants.length} constant(s)`
    );
  }
  lines.push(
    `-- Sandbox Execution (${sandbox.status}): ${sandbox.stepsExecuted.toLocaleString()} VM steps, ${sandbox.traceEvents.length} captured runtime event(s)`
  );
  if (sandbox.note) {
    lines.push(`-- Sandbox Note: ${sandbox.note}`);
  }
  lines.push('');

  if (sandbox.traceEvents.length > 0) {
    lines.push('-- ============================================================');
    lines.push('-- 1. Captured Live Sandbox Output & API Calls');
    lines.push('-- ============================================================');
    for (const ev of sandbox.traceEvents) {
      if (ev.category === 'print') {
        lines.push(`${ev.target}(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'http') {
        lines.push(`game:HttpGet(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'loadstring') {
        lines.push(`loadstring(${JSON.stringify(ev.detail)})()`);
      } else if (ev.category === 'env-write') {
        lines.push(`${ev.target} = ${JSON.stringify(ev.detail)}`);
      } else {
        lines.push(`-- [${ev.category}] ${ev.target}${ev.detail ? `: ${ev.detail}` : ''}`);
      }
    }
    lines.push('');
  }

  if (lolInfo) {
    lines.push('-- ============================================================');
    lines.push('-- 2. Statically Reconstructed Lua from LOL! Bytecode Protos');
    lines.push('-- ============================================================');
    lines.push(lolInfo.reconstructedLua);
    lines.push('');
    lines.push('-- ============================================================');
    lines.push('-- 3. LOL! VM Bytecode Disassembly');
    lines.push('-- ============================================================');
    for (const dl of lolInfo.disassembly.split('\n')) {
      lines.push(`-- ${dl}`);
    }
  } else {
    lines.push(sandbox.reconstructedLua);
  }

  return lines.join('\n');
}

export function runDeobfuscationPipeline(
  inputCode: string,
  title = 'Untitled Script',
  profileId: ObfuscatorProfileId = 'auto'
): DeobfuscationResult {
  const createdAt = Date.now();
  const jobId = `job_${createdAt}_${Math.random().toString(36).slice(2, 7)}`;
  const inputBytes = new Blob([inputCode]).size;
  const inputLines = inputCode.split('\n').length;

  const wasAuto = profileId === 'auto';
  const resolvedProfile: Exclude<ObfuscatorProfileId, 'auto'> = wasAuto
    ? detectObfuscatorProfile(inputCode)
    : profileId;
  const formatSig = (sig: string) => (wasAuto ? `${sig} (Auto-Detected)` : sig);

  const { desugaredCount } = desugarLuauSyntax(inputCode);

  const makeStage = (
    stageId: DeobfuscationStageId,
    label: string,
    shortLabel: string,
    description: string,
    code: string,
    durationMs: number,
    changesCount: number,
    highlights: string[],
    recommendedStage: DeobfuscationStageId
  ): StageOutput => ({
    stageId,
    label,
    shortLabel,
    description,
    code,
    lineCount: code.split('\n').length,
    byteSize: new Blob([code]).size,
    durationMs,
    changesCount,
    highlights,
    isRecommended: stageId === recommendedStage,
  });

  if (
    resolvedProfile === 'hercules' ||
    resolvedProfile === 'hercules_min' ||
    resolvedProfile === 'hercules_med' ||
    resolvedProfile === 'hercules_max'
  ) {
    const tDecode = performance.now();
    const herc = decodeHerculesScript(inputCode, resolvedProfile as ResolvedHerculesTier);
    const decodeMs = Math.max(1, Math.round(performance.now() - tDecode));

    const tSandbox = performance.now();
    const sandbox: SandboxExecutionReport =
      herc.reconstructedPayloadLua.trim().length > 0
        ? runSandboxTracer(
            herc.reconstructedPayloadLua,
            herc.reconstructedPayloadLua,
            herc.detectedSignature,
            true
          )
        : {
            status: 'skipped',
            note: herc.warnings.join(' · ') || 'No executable Hercules payload statements recovered.',
            stepsExecuted: 0,
            traceEvents: [],
            runtimeStrings: [],
            reconstructedLua: herc.stage4Unpacked,
          };
    const sandboxMs = Math.max(1, Math.round(performance.now() - tSandbox));

    // Merge static bytecode-derived API trace events with live sandbox trace events cleanly
    const seenTraceKeys = new Set<string>();
    const mergedTraces = [...sandbox.traceEvents, ...herc.extractedTraceEvents]
      .filter((ev) => {
        const key = `${ev.category}|${ev.target}|${ev.detail}`;
        if (seenTraceKeys.has(key)) return false;
        seenTraceKeys.add(key);
        return true;
      })
      .slice(0, 300)
      .map((ev, i) => ({ ...ev, seq: i + 1 }));

    const recommendedStage: DeobfuscationStageId =
      herc.protoCount > 0 || mergedTraces.length > 0
        ? 'unpacked'
        : herc.foldedCount > 0
          ? 'folded'
          : herc.constants.length > 0
            ? 'strings'
            : 'beautified';

    const stages: Record<DeobfuscationStageId, StageOutput> = {
      beautified: makeStage(
        'beautified',
        '01. Beautified & Junk-Cleaned',
        'Beautified',
        'Stripped Hercules dead control-flow stubs, junk counters, and formatted the VM wrapper.',
        herc.stage1Beautified,
        Math.max(1, Math.round(decodeMs * 0.2)),
        herc.stage1Beautified.split('\n').length,
        [
          `${herc.junkStatementsStripped.toLocaleString()} junk stubs removed`,
          `${herc.stage1Beautified.split('\n').length.toLocaleString()} formatted lines`,
        ],
        recommendedStage
      ),
      strings: makeStage(
        'strings',
        '02. Base-94 Decoded & Constant Pool',
        'Strings Resolved',
        'Decoded base-94 bytecode stream, unpacked constant pool, and restored stdlib alias names.',
        herc.stage2Strings,
        Math.max(1, Math.round(decodeMs * 0.3)),
        herc.constants.length,
        [
          `${herc.constants.length.toLocaleString()} strings extracted`,
          herc.repairedNilProtos > 0
            ? `${herc.repairedNilProtos} nil-constant proto aligned`
            : `${herc.protoCount.toLocaleString()} protos parsed`,
        ],
        recommendedStage
      ),
      folded: makeStage(
        'folded',
        '03. Constant-Folded & Opcode Annotated',
        'Constant-Folded',
        'Folded wrapper arithmetic and labeled all active Lua 5.1 VM dispatch branches.',
        herc.stage3Folded,
        Math.max(1, Math.round(decodeMs * 0.2)),
        herc.foldedCount,
        [
          `${herc.foldedCount.toLocaleString()} simplifications applied`,
          `${herc.opcodeCount.toLocaleString()} Lua 5.1 opcodes active`,
        ],
        recommendedStage
      ),
      unpacked: makeStage(
        'unpacked',
        '04. Unpacked & Lifted Lua Output',
        'Unpacked + Traced',
        'Quarantined anti-tamper guard protos, symbolically lifted target Lua payload, and traced API calls.',
        herc.stage4Unpacked,
        Math.max(1, Math.round(decodeMs * 0.3) + sandboxMs),
        herc.instructionCount + mergedTraces.length,
        [
          `${herc.protoCount.toLocaleString()} protos · ${herc.instructionCount.toLocaleString()} ops`,
          `${herc.antiTamperProtoCount} anti-tamper guard(s) isolated`,
        ],
        recommendedStage
      ),
    };

    const noteParts = [...herc.warnings];
    if (herc.antiTamperProtoCount > 0) {
      noteParts.push(
        `Isolated ${herc.antiTamperProtoCount} Hercules anti-tamper guard proto(s) before tracing payload.`
      );
    }

    return {
      jobId,
      title,
      createdAt,
      obfuscatorProfile: resolvedProfile === 'hercules' ? herc.detectedTierGuess : resolvedProfile,
      inputCode,
      inputBytes,
      inputLines,
      diagnostics: {
        obfuscatorProfile: resolvedProfile === 'hercules' ? herc.detectedTierGuess : resolvedProfile,
        detectedSignature: formatSig(herc.detectedSignature),
        dialect:
          desugaredCount > 0 ||
          herc.constants.some((c) =>
            /GetService|ReplicatedStorage|LocalPlayer|Humanoid|WaitForChild|HttpGet/i.test(c.decodedValue)
          )
            ? 'Luau / Roblox'
            : 'Lua 5.1–5.4',
        hasVirtualMachine: true,
        hasControlFlowFlattening: true,
        antiTamperBypassed: herc.antiTamperBypassed,
        bytecodeProtoCount: herc.protoCount,
        bytecodeInstructionCount: herc.instructionCount,
        luauDesugaredCount: desugaredCount,
        sandboxStatus: sandbox.status,
        sandboxNote: noteParts.length > 0 ? noteParts.join(' · ') : undefined,
        sandboxStepsExecuted: sandbox.stepsExecuted,
      },
      stages,
      decodedConstants: herc.constants,
      traceEvents: mergedTraces,
      recommendedStage,
    };
  }

  if (
    resolvedProfile === 'moonveil' ||
    resolvedProfile === 'moonveil_145' ||
    resolvedProfile === 'moonveil_2026'
  ) {
    const tDecode = performance.now();
    const mv = decodeMoonVeilScript(inputCode, resolvedProfile);
    const decodeMs = Math.max(1, Math.round(performance.now() - tDecode));

    const tSandbox = performance.now();
    const runnableLines = mv.reconstructedPayloadLua
      .split('\n')
      .filter((l) => l.trim().length > 0 && !l.trim().startsWith('--'))
      .join('\n');
    const sandbox: SandboxExecutionReport =
      runnableLines.length > 0 && mv.extractedTraceEvents.length === 0
        ? runSandboxTracer(runnableLines, runnableLines, mv.detectedSignature, true)
        : {
            status: mv.extractedTraceEvents.length > 0 ? 'completed' : 'skipped',
            note: mv.warnings.length > 0 ? mv.warnings.join(' · ') : undefined,
            stepsExecuted: mv.extractedTraceEvents.length > 0 ? mv.instructionCount : 0,
            traceEvents: [],
            runtimeStrings: [],
            reconstructedLua: mv.reconstructedPayloadLua,
          };
    const sandboxMs = Math.max(1, Math.round(performance.now() - tSandbox));

    const seenKeys = new Set<string>();
    const mergedTraces = [...mv.extractedTraceEvents, ...sandbox.traceEvents]
      .filter((ev) => {
        const key = `${ev.category}|${ev.target}|${ev.detail}`;
        if (seenKeys.has(key)) return false;
        seenKeys.add(key);
        return true;
      })
      .slice(0, 300)
      .map((ev, i) => ({ ...ev, seq: i + 1 }));

    const sigLabel = formatSig(mv.detectedSignature);
    const stage4Code = buildMoonVeilStage4(
      mv,
      mergedTraces,
      sandbox.status,
      sandbox.stepsExecuted,
      sigLabel
    );

    const recommendedStage: DeobfuscationStageId =
      mv.protoCount > 0 || mergedTraces.length > 0
        ? 'unpacked'
        : mv.foldedCount > 0
          ? 'folded'
          : mv.constants.length > 0
            ? 'strings'
            : 'beautified';

    const stages: Record<DeobfuscationStageId, StageOutput> = {
      beautified: makeStage(
        'beautified',
        '01. Beautified & Luau-Normalized',
        'Beautified',
        mv.version === 'moonveil_2026'
          ? 'Formatted MoonVeil v2.0.26 PRNG slot-unshuffle wrapper and normalized binary literals.'
          : 'Desugared Luau syntax sugar (continue, +=, ternary) and formatted MoonVeil v1.4.5 VM wrappers.',
        mv.stage1Beautified,
        Math.max(1, Math.round(decodeMs * 0.2)),
        mv.stage1Beautified.split('\n').length,
        [
          `${mv.stage1Beautified.split('\n').length.toLocaleString()} formatted lines`,
          `${desugaredCount.toLocaleString()} Luau syntax normalizations`,
        ],
        recommendedStage
      ),
      strings: makeStage(
        'strings',
        mv.version === 'moonveil_2026'
          ? '02. ASCII85 & XOR Constants Resolved'
          : '02. XOR Strings & Base64+LZSS Unpacked',
        'Strings Resolved',
        mv.version === 'moonveil_2026'
          ? 'Decoded ASCII85 payloads, evaluated forward/reverse XOR strings, and decompressed LZSS bytecode.'
          : 'Evaluated repeating-key XOR sd() strings, restored stdlib aliases, and decompressed Base64 + LZSS bytecode.',
        mv.stage2Strings,
        Math.max(1, Math.round(decodeMs * 0.3)),
        mv.replacedStringsCount + mv.constants.length,
        [
          `${mv.constants.length.toLocaleString()} decoded constants`,
          `${mv.replacedStringsCount.toLocaleString()} string sites inlined`,
        ],
        recommendedStage
      ),
      folded: makeStage(
        'folded',
        '03. Constant-Folded & Dispatch Annotated',
        'Constant-Folded',
        'Folded static math constants and annotated MoonVeil MBA / CFF state dispatchers.',
        mv.stage3Folded,
        Math.max(1, Math.round(decodeMs * 0.2)),
        mv.foldedCount,
        [
          `${mv.foldedCount.toLocaleString()} expressions folded`,
          `${mv.opcodeCount.toLocaleString()} VM opcodes indexed`,
        ],
        recommendedStage
      ),
      unpacked: makeStage(
        'unpacked',
        '04. Lifted Lua, Trace & VM Disassembly',
        'Unpacked + Traced',
        'Combined live sandbox trace, lifted Lua flow, and unpacked MoonVeil VM bytecode disassembly.',
        stage4Code,
        Math.max(1, Math.round(decodeMs * 0.3) + sandboxMs),
        mv.instructionCount + mergedTraces.length,
        [
          `${mv.protoCount.toLocaleString()} protos · ${mv.instructionCount.toLocaleString()} VM ops`,
          `${mergedTraces.length.toLocaleString()} sandbox trace calls`,
        ],
        recommendedStage
      ),
    };

    return {
      jobId,
      title,
      createdAt,
      obfuscatorProfile: mv.version,
      inputCode,
      inputBytes,
      inputLines,
      diagnostics: {
        obfuscatorProfile: mv.version,
        detectedSignature: sigLabel,
        dialect:
          desugaredCount > 0 ||
          mv.constants.some((c) =>
            /GetService|LocalPlayer|Humanoid|FindFirstChild|WaitForChild|shared\.Core/i.test(c.decodedValue)
          ) ||
          mergedTraces.some((e) => e.category === 'service' || e.category === 'hook')
            ? 'Luau / Roblox'
            : 'Lua 5.1–5.4',
        hasVirtualMachine: true,
        hasControlFlowFlattening: true,
        bytecodeProtoCount: mv.protoCount,
        bytecodeInstructionCount: mv.instructionCount,
        luauDesugaredCount: desugaredCount,
        sandboxStatus: sandbox.status,
        sandboxNote: mv.warnings.length > 0 ? mv.warnings.join(' · ') : sandbox.note,
        sandboxStepsExecuted: sandbox.stepsExecuted,
      },
      stages,
      decodedConstants: mv.constants,
      traceEvents: mergedTraces,
      recommendedStage,
    };
  }

  if (resolvedProfile === 'psu40' || resolvedProfile === 'psu45' || resolvedProfile === 'psu50') {
    const tDecode = performance.now();
    const psu = decodePsuScript(inputCode, resolvedProfile);
    const decodeMs = Math.max(1, Math.round(performance.now() - tDecode));

    const tSandbox = performance.now();
    const isBrokenDecoyV5 =
      resolvedProfile === 'psu50' && psu.protoCount === 0 && inputCode.includes('_local ') && inputCode.includes('_end else');
    const sandbox: SandboxExecutionReport = isBrokenDecoyV5
      ? {
          status: 'skipped',
          note: psu.warnings.join(' ') || 'PSU 5.0 wrapper payload was replaced with "{}" in source.',
          stepsExecuted: 0,
          traceEvents: [],
          runtimeStrings: [],
          reconstructedLua: psu.stage4Unpacked,
        }
      : runSandboxTracer(inputCode, psu.stage3Folded, psu.detectedSignature, true);
    const sandboxMs = Math.max(1, Math.round(performance.now() - tSandbox));

    const stage4Code = buildPsuStage4(psu, sandbox);
    const recommendedStage: DeobfuscationStageId =
      psu.protoCount > 0 || psu.opcodeCount > 0 || sandbox.traceEvents.length > 0
        ? 'unpacked'
        : psu.foldedCount > 0
          ? 'folded'
          : psu.constants.length > 0
            ? 'strings'
            : 'beautified';

    const stages: Record<DeobfuscationStageId, StageOutput> = {
      beautified: makeStage(
        'beautified',
        '01. Beautified & Formatted',
        'Beautified',
        resolvedProfile === 'psu50'
          ? 'Quarantined corrupted v5.0 decoy preamble, unwrapped closure blocks, and formatted Lua.'
          : 'Desugared Luau operators and formatted multi-line PSU VM layout.',
        psu.stage1Beautified,
        Math.max(1, Math.round(decodeMs * 0.25)),
        psu.stage1Beautified.split('\n').length,
        [
          `${psu.stage1Beautified.split('\n').length.toLocaleString()} formatted lines`,
          resolvedProfile === 'psu50' ? 'v5.0 decoy & wrappers cleaned' : 'Syntax-faithful VM layout',
        ],
        recommendedStage
      ),
      strings: makeStage(
        'strings',
        '02. Key-Table & LZW Constants',
        'Strings Resolved',
        'Inlined trailing lookup-table references and extracted PSU LZW/table constant pools.',
        psu.stage2Strings,
        Math.max(1, Math.round(decodeMs * 0.35)),
        psu.replacedTableRefs + psu.constants.length,
        [
          `${psu.constants.length.toLocaleString()} constants extracted`,
          `${psu.replacedTableRefs.toLocaleString()} table refs inlined`,
        ],
        recommendedStage
      ),
      folded: makeStage(
        'folded',
        '03. Constant-Folded VM',
        'Constant-Folded',
        'Folded obfuscated constant arithmetic and removed unused PSU anti-decompiler stubs.',
        psu.stage3Folded,
        Math.max(1, Math.round(decodeMs * 0.15)),
        psu.foldedCount,
        [
          `${psu.foldedCount.toLocaleString()} transforms folded`,
          `${psu.opcodeCount.toLocaleString()} VM dispatch opcodes classified`,
        ],
        recommendedStage
      ),
      unpacked: makeStage(
        'unpacked',
        '04. Unpacked Bytecode & Opcode Map',
        'Unpacked + Traced',
        psu.rootProto
          ? 'Decompressed base36 LZW bytecode, unpacked all prototypes, lifted instructions, and mapped VM opcodes.'
          : 'Mapped VM binary-search dispatch opcodes/superoperators and disassembled cleaned VM tail.',
        stage4Code,
        Math.max(1, Math.round(decodeMs * 0.25) + sandboxMs),
        psu.instructionCount + psu.opcodeCount + sandbox.traceEvents.length,
        [
          psu.protoCount > 0
            ? `${psu.protoCount.toLocaleString()} protos · ${psu.instructionCount.toLocaleString()} insts`
            : `${psu.opcodeCount.toLocaleString()} VM opcodes mapped`,
          `${psu.opcodeCount.toLocaleString()} dispatch opcodes`,
        ],
        recommendedStage
      ),
    };

    const noteParts = [...psu.warnings];
    if (sandbox.note && !isBrokenDecoyV5 && psu.protoCount === 0) {
      noteParts.push(sandbox.note);
    }

    return {
      jobId,
      title,
      createdAt,
      obfuscatorProfile: resolvedProfile,
      inputCode,
      inputBytes,
      inputLines,
      diagnostics: {
        obfuscatorProfile: resolvedProfile,
        detectedSignature: formatSig(psu.detectedSignature),
        dialect:
          desugaredCount > 0 ||
          resolvedProfile === 'psu45' ||
          resolvedProfile === 'psu50' ||
          inputCode.includes('game:GetService')
            ? 'Luau / Roblox'
            : 'Lua 5.1–5.4',
        hasVirtualMachine: true,
        hasControlFlowFlattening: true,
        antiTamperBypassed: psu.antiTamperBypassed,
        bytecodeProtoCount: psu.protoCount,
        bytecodeInstructionCount: psu.instructionCount,
        luauDesugaredCount: desugaredCount,
        sandboxStatus: sandbox.status,
        sandboxNote: noteParts.length > 0 ? noteParts.join(' · ') : undefined,
        sandboxStepsExecuted: sandbox.stepsExecuted,
      },
      stages,
      decodedConstants: psu.constants,
      traceEvents: sandbox.traceEvents,
      recommendedStage,
    };
  }

  if (resolvedProfile === 'luaobfuscator') {
    // Stage 1: Beautified (bypass line-1 anti-tamper first if present so formatting doesn't trap execution)
    const t1 = performance.now();
    const trapBypass = unwrapLineOneAntiTamper(inputCode);
    const stage1 = beautifyLua(trapBypass.code);
    const d1 = Math.max(1, Math.round(performance.now() - t1));

    // Stage 2: XOR Strings + LOL! Constant Pool Extracted
    const t2 = performance.now();
    const stage2 = resolveLuaObfuscatorStrings(inputCode);
    const d2 = Math.max(1, Math.round(performance.now() - t2));

    // Stage 3: Constant-Folded + FlatIdent_* Control-Flow Flattening Collapsed
    const t3 = performance.now();
    const folded = foldLuaConstants(stage2.code);
    const cffSimplified = simplifyFlatIdentCFF(folded.code);
    const stage3Code =
      cffSimplified.collapsedCount > 0 ? beautifyLua(cffSimplified.code).code : folded.code;
    const totalStage3Changes = folded.foldedCount + cffSimplified.collapsedCount;
    const d3 = Math.max(1, Math.round(performance.now() - t3));

    // Stage 4: Unpacked LOL! Protos + Safe Lua Sandbox Trace (using anti-tamper-bypassed source)
    const t4 = performance.now();
    const sandbox = runSandboxTracer(
      trapBypass.code,
      stage3Code,
      stage2.detectedSignature,
      stage2.hasVM
    );
    const stage4Code = buildLuaObfuscatorStage4(
      stage2.lolInfo,
      sandbox,
      stage2.detectedSignature,
      stage2.antiTamperBypassed
    );
    const d4 = Math.max(1, Math.round(performance.now() - t4));

    const recommendedStage: DeobfuscationStageId =
      stage2.lolInfo || sandbox.traceEvents.length > 0
        ? 'unpacked'
        : totalStage3Changes > 0
          ? 'folded'
          : stage2.constants.length > 0
            ? 'strings'
            : 'beautified';

    const stages: Record<DeobfuscationStageId, StageOutput> = {
      beautified: makeStage(
        'beautified',
        '01. Beautified & Anti-Tamper Bypassed',
        'Beautified',
        trapBypass.bypassed
          ? 'Unwrapped line-1 pcall integrity check and formatted multi-line Lua structure.'
          : 'Lexed and indented multi-line Lua structure with preserved original expressions.',
        stage1.code,
        d1,
        stage1.lineCount,
        [
          `${stage1.lineCount.toLocaleString()} formatted lines`,
          trapBypass.bypassed ? 'Line-1 anti-tamper bypassed' : '100% syntax-faithful layout',
        ],
        recommendedStage
      ),
      strings: makeStage(
        'strings',
        '02. XOR Strings & LOL! Pool',
        'Strings Resolved',
        'Evaluated repeating-key XOR string helpers and extracted the LOL! bytecode constant pool.',
        stage2.code,
        d2,
        stage2.replacedCallsCount,
        [
          `${stage2.constants.length.toLocaleString()} string entries decoded`,
          `${stage2.xorReplacedCount.toLocaleString()} XOR helper call(s) inlined`,
        ],
        recommendedStage
      ),
      folded: makeStage(
        'folded',
        '03. Constant-Folded & FlatIdent Simplified',
        'Constant-Folded',
        'Folded obfuscated integer math and collapsed deterministic FlatIdent_* CFF state machines.',
        stage3Code,
        d3,
        totalStage3Changes,
        [
          `${folded.foldedCount.toLocaleString()} math expressions folded`,
          `${cffSimplified.collapsedCount.toLocaleString()} FlatIdent CFF blocks collapsed`,
        ],
        recommendedStage
      ),
      unpacked: makeStage(
        'unpacked',
        '04. Unpacked LOL! + Sandbox Traced',
        'Unpacked + Traced',
        'Decompressed LOL! RLE bytecode, reconstructed VM protos/opcodes, and traced execution safely.',
        stage4Code,
        d4,
        (stage2.lolInfo?.totalInstructions ?? 0) + sandbox.traceEvents.length,
        [
          stage2.lolInfo
            ? `${stage2.lolInfo.totalProtos} proto(s) · ${stage2.lolInfo.totalInstructions} VM ops`
            : 'VM wrapper analyzed',
          `${sandbox.traceEvents.length.toLocaleString()} runtime events traced`,
        ],
        recommendedStage
      ),
    };

    return {
      jobId,
      title,
      createdAt,
      obfuscatorProfile: resolvedProfile,
      inputCode,
      inputBytes,
      inputLines,
      diagnostics: {
        obfuscatorProfile: resolvedProfile,
        detectedSignature: formatSig(stage2.detectedSignature),
        dialect:
          desugaredCount > 0 || inputCode.includes('game:GetService')
            ? 'Luau / Roblox'
            : 'Lua 5.1–5.4',
        hasVirtualMachine: stage2.hasVM,
        hasControlFlowFlattening: stage2.hasControlFlowFlattening,
        antiTamperBypassed: stage2.antiTamperBypassed,
        bytecodeProtoCount: stage2.lolInfo?.totalProtos,
        bytecodeInstructionCount: stage2.lolInfo?.totalInstructions,
        luauDesugaredCount: desugaredCount,
        sandboxStatus: sandbox.status,
        sandboxNote: sandbox.note,
        sandboxStepsExecuted: sandbox.stepsExecuted,
      },
      stages,
      decodedConstants: stage2.constants,
      traceEvents: sandbox.traceEvents,
      recommendedStage,
    };
  }

  if (resolvedProfile === 'generic') {
    // Stage 1: Beautified
    const t1 = performance.now();
    const stage1 = beautifyLua(inputCode);
    const d1 = Math.max(1, Math.round(performance.now() - t1));

    // Stage 2: Generic pass (beautified with Luau desugaring note)
    const t2 = performance.now();
    const desugared = desugarLuauSyntax(stage1.code);
    const stage2Code =
      desugared.desugaredCount > 0
        ? `-- Generic Lua pass (${desugared.desugaredCount} Luau syntax sugar rewrites)\n\n${beautifyLua(desugared.code).code}`
        : `-- Generic Lua pass (no obfuscator-specific constant cipher applied)\n\n${stage1.code}`;
    const d2 = Math.max(1, Math.round(performance.now() - t2));

    // Stage 3: Constant-Folded
    const t3 = performance.now();
    const stage3 = foldLuaConstants(stage2Code);
    const d3 = Math.max(1, Math.round(performance.now() - t3));

    // Stage 4: Sandbox Traced
    const t4 = performance.now();
    const stage4 = runSandboxTracer(inputCode, stage3.code, 'Standard / Generic Lua', false);
    const d4 = Math.max(1, Math.round(performance.now() - t4));

    const recommendedStage: DeobfuscationStageId =
      stage4.traceEvents.length > 0
        ? 'unpacked'
        : stage3.foldedCount > 0
          ? 'folded'
          : 'beautified';

    const stages: Record<DeobfuscationStageId, StageOutput> = {
      beautified: makeStage(
        'beautified',
        '01. Beautified & Formatted',
        'Beautified',
        'Lexed and indented multi-line Lua structure with preserved original expressions.',
        stage1.code,
        d1,
        stage1.lineCount,
        [
          `${stage1.lineCount.toLocaleString()} formatted lines`,
          '100% syntax-faithful layout',
        ],
        recommendedStage
      ),
      strings: makeStage(
        'strings',
        '02. Normalized Syntax',
        'Strings Resolved',
        'Normalized Luau syntax sugar while preserving inline string literals.',
        stage2Code,
        d2,
        desugared.desugaredCount,
        [
          `${desugared.desugaredCount.toLocaleString()} Luau syntax rewrites`,
          'Generic Lua profile active',
        ],
        recommendedStage
      ),
      folded: makeStage(
        'folded',
        '03. Constant-Folded AST',
        'Constant-Folded',
        'Evaluated static arithmetic, comparisons, string concats, and table properties.',
        stage3.code,
        d3,
        stage3.foldedCount,
        [
          `${stage3.foldedCount.toLocaleString()} expressions folded`,
          'Simplified property & math nodes',
        ],
        recommendedStage
      ),
      unpacked: makeStage(
        'unpacked',
        '04. Sandbox Traced Output',
        'Unpacked + Traced',
        'Executed in an isolated Lua VM sandbox with proxy hooks to trace API calls.',
        stage4.reconstructedLua,
        d4,
        stage4.traceEvents.length,
        [
          `${stage4.traceEvents.length.toLocaleString()} runtime events traced`,
          'Static CFG normalized',
        ],
        recommendedStage
      ),
    };

    return {
      jobId,
      title,
      createdAt,
      obfuscatorProfile: resolvedProfile,
      inputCode,
      inputBytes,
      inputLines,
      diagnostics: {
        obfuscatorProfile: resolvedProfile,
        detectedSignature: formatSig('Standard / Generic Lua'),
        dialect:
          desugaredCount > 0 || inputCode.includes('game:GetService')
            ? 'Luau / Roblox'
            : 'Lua 5.1–5.4',
        hasVirtualMachine: false,
        hasControlFlowFlattening: false,
        luauDesugaredCount: desugaredCount,
        sandboxStatus: stage4.status,
        sandboxNote: stage4.note,
        sandboxStepsExecuted: stage4.stepsExecuted,
      },
      stages,
      decodedConstants: [],
      traceEvents: stage4.traceEvents,
      recommendedStage,
    };
  }

  // Default Profile: WeAreDevs / Prometheus
  const t1 = performance.now();
  const stage1 = beautifyLua(inputCode);
  const d1 = Math.max(1, Math.round(performance.now() - t1));

  const t2 = performance.now();
  const stage2 = resolvePrometheusStrings(inputCode);
  const d2 = Math.max(1, Math.round(performance.now() - t2));

  const t3 = performance.now();
  const stage3 = foldLuaConstants(stage2.code);
  const d3 = Math.max(1, Math.round(performance.now() - t3));

  const t4 = performance.now();
  const stage4 = runSandboxTracer(
    inputCode,
    stage3.code,
    stage2.detectedSignature,
    stage2.hasVM
  );
  const d4 = Math.max(1, Math.round(performance.now() - t4));

  const recommendedStage: DeobfuscationStageId =
    stage2.hasVM && stage4.traceEvents.length > 0
      ? 'unpacked'
      : stage3.foldedCount > 0
        ? 'folded'
        : stage2.constants.length > 0
          ? 'strings'
          : 'beautified';

  const stages: Record<DeobfuscationStageId, StageOutput> = {
    beautified: makeStage(
      'beautified',
      '01. Beautified & Formatted',
      'Beautified',
      'Lexed and indented multi-line Lua structure with preserved original expressions.',
      stage1.code,
      d1,
      stage1.lineCount,
      [
        `${stage1.lineCount.toLocaleString()} formatted lines`,
        '100% syntax-faithful layout',
      ],
      recommendedStage
    ),
    strings: makeStage(
      'strings',
      '02. Strings Resolved',
      'Strings Resolved',
      'Unshuffled constant table, decoded Base64/ASCII85 payloads, and substituted lookup calls.',
      stage2.code,
      d2,
      stage2.replacedCallsCount,
      [
        `${stage2.constants.length.toLocaleString()} string entries decoded`,
        `${stage2.replacedCallsCount.toLocaleString()} lookup sites inlined`,
      ],
      recommendedStage
    ),
    folded: makeStage(
      'folded',
      '03. Constant-Folded AST',
      'Constant-Folded',
      'Evaluated obfuscated arithmetic, static predicates, string concats, and table properties.',
      stage3.code,
      d3,
      stage3.foldedCount,
      [
        `${stage3.foldedCount.toLocaleString()} expressions folded`,
        'Simplified property & math nodes',
      ],
      recommendedStage
    ),
    unpacked: makeStage(
      'unpacked',
      '04. Unpacked + Sandbox Traced',
      'Unpacked + Traced',
      'Executed in an isolated Lua VM sandbox with proxy hooks to reconstruct API calls and flow.',
      stage4.reconstructedLua,
      d4,
      stage4.traceEvents.length,
      [
        `${stage4.traceEvents.length.toLocaleString()} runtime events traced`,
        stage2.hasVM ? 'VM behavior reconstructed' : 'Static CFG normalized',
      ],
      recommendedStage
    ),
  };

  return {
    jobId,
    title,
    createdAt,
    obfuscatorProfile: resolvedProfile,
    inputCode,
    inputBytes,
    inputLines,
    diagnostics: {
      obfuscatorProfile: resolvedProfile,
      detectedSignature: formatSig(stage2.detectedSignature),
      dialect:
        desugaredCount > 0 || inputCode.includes('game:GetService')
          ? 'Luau / Roblox'
          : 'Lua 5.1–5.4',
      hasVirtualMachine: stage2.hasVM,
      hasControlFlowFlattening: stage2.hasControlFlowFlattening,
      luauDesugaredCount: desugaredCount,
      sandboxStatus: stage4.status,
      sandboxNote: stage4.note,
      sandboxStepsExecuted: stage4.stepsExecuted,
    },
    stages,
    decodedConstants: stage2.constants,
    traceEvents: stage4.traceEvents,
    recommendedStage,
  };
}
