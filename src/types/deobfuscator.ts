export type DeobfuscationStageId = 'beautified' | 'strings' | 'folded' | 'unpacked';

export type ObfuscatorProfileId =
  | 'auto'
  | 'hercules'
  | 'hercules_min'
  | 'hercules_med'
  | 'hercules_max'
  | 'moonveil'
  | 'moonveil_145'
  | 'moonveil_2026'
  | 'psu40'
  | 'psu45'
  | 'psu50'
  | 'wearedevs'
  | 'luaobfuscator'
  | 'generic';

export type ObfuscatorFamilyId =
  | 'auto'
  | 'hercules'
  | 'moonveil'
  | 'psu'
  | 'wearedevs'
  | 'luaobfuscator'
  | 'generic';

export interface ObfuscatorProfileOption {
  id: ObfuscatorProfileId;
  family: ObfuscatorFamilyId;
  label: string;
  shortLabel: string;
  description: string;
}

export const OBFUSCATOR_PROFILES: ObfuscatorProfileOption[] = [
  {
    id: 'auto',
    family: 'auto',
    label: 'Auto-Detect Obfuscator',
    shortLabel: 'Auto-Detect',
    description: 'Detects Hercules v1.6.2, MoonVeil 1.4.5 / 2.0.26, PSU 4.0 / 4.5 / 5.0, WeAreDevs / Prometheus, LuaObfuscator, or standard Lua automatically.',
  },
  {
    id: 'hercules',
    family: 'hercules',
    label: 'Hercules v1.6.2 (Auto Tier)',
    shortLabel: 'Hercules Auto',
    description: 'Decodes base-94 serialized Hercules v1.6.2 bytecode, repairs constant alignment, isolates anti-tamper guards, and lifts Lua.',
  },
  {
    id: 'hercules_min',
    family: 'hercules',
    label: 'Hercules v1.6.2 (Minimum)',
    shortLabel: 'Hercules Min',
    description: 'Targets Hercules Minimum preset: cleans junk wrapper guards, decodes base-94 Lua 5.1 bytecode, and lifts readable Lua.',
  },
  {
    id: 'hercules_med',
    family: 'hercules',
    label: 'Hercules v1.6.2 (Medium)',
    shortLabel: 'Hercules Med',
    description: 'Targets Hercules Medium preset: strips opaque loops, folds expressions, resolves nested closures, and unpacks bytecode.',
  },
  {
    id: 'hercules_max',
    family: 'hercules',
    label: 'Hercules v1.6.2 (Maximum)',
    shortLabel: 'Hercules Max',
    description: 'Targets Hercules Maximum preset: quarantines all anti-tamper protos, prunes dead stubs, and lifts full nested protos.',
  },
  {
    id: 'moonveil',
    family: 'moonveil',
    label: 'MoonVeil (Auto Version)',
    shortLabel: 'MoonVeil Auto',
    description: 'Auto-selects MoonVeil v1.4.5 or v2.0.26: decodes ASCII85/Base64 + LZSS payloads, XOR strings, VM bytecode, and traces execution.',
  },
  {
    id: 'moonveil_145',
    family: 'moonveil',
    label: 'MoonVeil v1.4.5',
    shortLabel: 'MoonVeil 1.4.5',
    description: 'Decodes repeating-XOR sd() strings, decompresses Base64 + LZSS bytecode, unpacks Luau VM protos, and traces execution.',
  },
  {
    id: 'moonveil_2026',
    family: 'moonveil',
    label: 'MoonVeil v2.0.26',
    shortLabel: 'MoonVeil 2.0.26',
    description: 'Unshuffles PRNG slots, decodes ASCII85 + forward/reverse XOR strings, unpacks LZSS bytecode, lifts Lua, and traces execution.',
  },
  {
    id: 'psu40',
    family: 'psu',
    label: 'PSU 4.0 (LZW + Custom VM)',
    shortLabel: 'PSU 4.0',
    description: 'Resolves PSU 4.0 key tables, decompresses PSU| LZW bytecode, maps VM opcodes, and traces execution.',
  },
  {
    id: 'psu45',
    family: 'psu',
    label: 'PSU 4.5 (Luau + Anti-Tamper VM)',
    shortLabel: 'PSU 4.5',
    description: 'Evaluates anti-tamper seed closures, unpacks PSU| LZW bytecode, lifts superoperators, and traces execution.',
  },
  {
    id: 'psu50',
    family: 'psu',
    label: 'PSU 5.0 (Wrapped / Decoy VM)',
    shortLabel: 'PSU 5.0',
    description: 'Strips v5.0 decoy preambles, unwraps closure wrappers, recovers key tables, and unpacks PSU| bytecode.',
  },
  {
    id: 'wearedevs',
    family: 'wearedevs',
    label: 'WeAreDevs / Prometheus',
    shortLabel: 'WeAreDevs',
    description: 'Unshuffles d[] constant arrays, decodes ASCII85/Base64 strings, folds math, and traces VM.',
  },
  {
    id: 'luaobfuscator',
    family: 'luaobfuscator',
    label: 'LuaObfuscator (Chaotic Good / Evil)',
    shortLabel: 'LuaObfuscator',
    description: 'Bypasses line-1 integrity traps, decodes XOR strings, simplifies FlatIdent CFF, and unpacks LOL! bytecode.',
  },
  {
    id: 'generic',
    family: 'generic',
    label: 'Standard / Generic Lua',
    shortLabel: 'Generic Lua',
    description: 'Formats syntax, folds constant math/strings, and runs safe sandbox API tracing.',
  },
];

export interface StageOutput {
  stageId: DeobfuscationStageId;
  label: string;
  shortLabel: string;
  description: string;
  code: string;
  lineCount: number;
  byteSize: number;
  durationMs: number;
  changesCount: number;
  highlights: string[];
  isRecommended: boolean;
}

export interface DecodedConstant {
  index: number;
  rawEncoded: string;
  decodedValue: string;
  encodingType:
    | 'ASCII85'
    | 'Base64'
    | 'Runtime-XOR'
    | 'LOL-Bytecode'
    | 'PSU-LZW'
    | 'PSU-Table'
    | 'Hercules-Bytecode'
    | 'MoonVeil-Bytecode'
    | 'Literal';
  isPrintable: boolean;
  referenceCount: number;
}

export interface TraceEvent {
  seq: number;
  category:
    | 'service'
    | 'http'
    | 'loadstring'
    | 'instance'
    | 'remote'
    | 'hook'
    | 'ui'
    | 'env-read'
    | 'env-write'
    | 'print'
    | 'runtime-string';
  target: string;
  detail: string;
  lineHint?: string;
}

export interface DeobfuscationDiagnostics {
  obfuscatorProfile: ObfuscatorProfileId;
  detectedSignature: string;
  dialect: 'Luau / Roblox' | 'Lua 5.1–5.4';
  hasVirtualMachine: boolean;
  hasControlFlowFlattening: boolean;
  antiTamperBypassed?: boolean;
  bytecodeProtoCount?: number;
  bytecodeInstructionCount?: number;
  luauDesugaredCount: number;
  sandboxStatus: 'completed' | 'step-limit' | 'runtime-stopped' | 'skipped';
  sandboxNote?: string;
  sandboxStepsExecuted: number;
}

export interface DeobfuscationResult {
  jobId: string;
  title: string;
  createdAt: number;
  obfuscatorProfile: ObfuscatorProfileId;
  inputCode: string;
  inputBytes: number;
  inputLines: number;
  diagnostics: DeobfuscationDiagnostics;
  stages: Record<DeobfuscationStageId, StageOutput>;
  decodedConstants: DecodedConstant[];
  traceEvents: TraceEvent[];
  recommendedStage: DeobfuscationStageId;
}

export interface HistoryEntry {
  id: string;
  title: string;
  createdAt: number;
  obfuscatorProfile?: ObfuscatorProfileId;
  detectedSignature: string;
  inputBytes: number;
  decodedStringCount: number;
  traceEventCount: number;
  selectedStageId: DeobfuscationStageId;
  inputSnippet: string;
  inputCode: string;
  selectedOutputCode: string;
}

export interface SampleScript {
  id: string;
  name: string;
  badge: string;
  description: string;
  profileId?: ObfuscatorProfileId;
  url?: string;
  code?: string;
}
