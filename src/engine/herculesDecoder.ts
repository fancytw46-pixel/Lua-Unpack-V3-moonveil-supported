import { DecodedConstant, TraceEvent } from '../types/deobfuscator';
import { beautifyLua, desugarLuauSyntax } from './luaLexer';
import { formatLuaStringLiteral, tryEvalLuaMathExpr } from './prometheusDecoder';

export type ResolvedHerculesTier = 'hercules' | 'hercules_min' | 'hercules_med' | 'hercules_max';

export interface HerculesInstruction {
  pc: number;
  m: number;
  op: number;
  opName: string;
  mode: 1 | 2 | 3; // 1 = ABC, 2 = ABx, 3 = AsBx
  a: number;
  flagB: number;
  flagC: number;
  b: number; // raw B (may be >= 256 if RK constant)
  c: number; // raw C (may be >= 256 if RK constant)
  bx: number; // F (ABx unsigned)
  sbx: number; // f = F - 131071 (AsBx signed)
}

export type HerculesConstant = string | number | boolean | null;

export interface HerculesProto {
  id: string;
  index: number;
  upvalCount: number;
  numParams: number;
  maxStack: number;
  declaredConstCount: number;
  missingNilCount: number;
  constants: HerculesConstant[];
  instructions: HerculesInstruction[];
  children: HerculesProto[];
  isAntiTamper: boolean;
  isDeadStub: boolean;
  tamperReason?: string;
}

export interface HerculesDecodeResult {
  tier: ResolvedHerculesTier;
  detectedTierGuess: 'hercules_min' | 'hercules_med' | 'hercules_max';
  detectedSignature: string;
  stage1Beautified: string;
  stage2Strings: string;
  stage3Folded: string;
  stage4Unpacked: string;
  reconstructedPayloadLua: string;
  constants: DecodedConstant[];
  extractedTraceEvents: TraceEvent[];
  rootProto: HerculesProto | null;
  protoCount: number;
  instructionCount: number;
  opcodeCount: number;
  antiTamperProtoCount: number;
  deadStubProtoCount: number;
  repairedNilProtos: number;
  junkStatementsStripped: number;
  foldedCount: number;
  antiTamperBypassed: boolean;
  warnings: string[];
}

const LUA51_OPNAMES: Record<number, string> = {
  0: 'MOVE',
  1: 'LOADK',
  2: 'LOADBOOL',
  3: 'LOADNIL',
  4: 'GETUPVAL',
  5: 'GETGLOBAL',
  6: 'GETTABLE',
  7: 'SETGLOBAL',
  8: 'SETUPVAL',
  9: 'SETTABLE',
  10: 'NEWTABLE',
  11: 'SELF',
  12: 'ADD',
  13: 'SUB',
  14: 'MUL',
  15: 'DIV',
  16: 'MOD',
  17: 'POW',
  18: 'UNM',
  19: 'NOT',
  20: 'LEN',
  21: 'CONCAT',
  22: 'JMP',
  23: 'EQ',
  24: 'LT',
  25: 'LE',
  26: 'TEST',
  27: 'TESTSET',
  28: 'CALL',
  29: 'TAILCALL',
  30: 'RETURN',
  31: 'FORLOOP',
  32: 'FORPREP',
  33: 'TFORLOOP',
  34: 'SETLIST',
  35: 'CLOSE',
  36: 'CLOSURE',
  37: 'VARARG',
};

export function isHerculesSource(src: string): boolean {
  const head = src.slice(0, 6000).toLowerCase();
  const bodySample = src.slice(0, 24000);
  const tail = src.length > 6000 ? src.slice(-6000) : src;

  if (
    head.includes('obfuscated by hercules') ||
    head.includes('hercules-obfuscator') ||
    bodySample.includes('Protected By Hercules') ||
    bodySample.includes('github.com/zeusssz/hercules-obfuscator')
  ) {
    return true;
  }

  return (
    bodySample.includes(':gmatch("([^_]+)")') &&
    bodySample.includes(':gmatch("(.?)\\\\")') &&
    tail.includes('(getfenv and getfenv(0))or _ENV)()')
  );
}

/**
 * Guesses Hercules protection tier (`hercules_min` / `hercules_med` / `hercules_max`)
 * from decoded proto complexity and wrapper signals.
 */
export function inferHerculesTierFromStats(
  totalBytes: number,
  protoCount: number,
  instructionCount: number,
  nestedPayloadDepth: number
): 'hercules_min' | 'hercules_med' | 'hercules_max' {
  if (nestedPayloadDepth >= 2 || (protoCount >= 40 && instructionCount >= 1600 && totalBytes >= 350_000)) {
    return totalBytes >= 550_000 || protoCount >= 70 ? 'hercules_med' : 'hercules_max';
  }
  if (totalBytes >= 500_000 || protoCount >= 55) return 'hercules_med';
  if (totalBytes >= 350_000 || instructionCount >= 1500) return 'hercules_max';
  return 'hercules_min';
}

function unescapeLuaStringToBytes(rawInner: string, isLongBracket = false): Uint8Array {
  if (isLongBracket) {
    return new TextEncoder().encode(rawInner);
  }
  const bytes: number[] = [];
  for (let i = 0; i < rawInner.length; i++) {
    const ch = rawInner[i];
    if (ch !== '\\') {
      const code = rawInner.charCodeAt(i);
      if (code < 128) bytes.push(code);
      else bytes.push(...new TextEncoder().encode(ch));
      continue;
    }
    i++;
    if (i >= rawInner.length) break;
    const esc = rawInner[i];
    if (esc === 'n') bytes.push(10);
    else if (esc === 'r') bytes.push(13);
    else if (esc === 't') bytes.push(9);
    else if (esc === 'a') bytes.push(7);
    else if (esc === 'b') bytes.push(8);
    else if (esc === 'f') bytes.push(12);
    else if (esc === 'v') bytes.push(11);
    else if (esc === '\\') bytes.push(92);
    else if (esc === '"') bytes.push(34);
    else if (esc === "'") bytes.push(39);
    else if (esc === 'z') {
      while (i + 1 < rawInner.length && /\s/.test(rawInner[i + 1])) i++;
    } else if (esc === 'x' && i + 2 < rawInner.length) {
      const hex = rawInner.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
      } else {
        bytes.push(120);
      }
    } else if (esc >= '0' && esc <= '9') {
      let digits = esc;
      if (i + 1 < rawInner.length && rawInner[i + 1] >= '0' && rawInner[i + 1] <= '9') {
        digits += rawInner[++i];
        if (i + 1 < rawInner.length && rawInner[i + 1] >= '0' && rawInner[i + 1] <= '9') {
          digits += rawInner[++i];
        }
      }
      bytes.push(parseInt(digits, 10) & 0xff);
    } else {
      bytes.push(esc.charCodeAt(0) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

interface ExtractedPayloadPair {
  payloadRaw: string;
  alphabetRaw: string;
  isLongBracket: boolean;
  startIdx: number;
  endIdx: number;
}

function extractHerculesPayloadPair(src: string): ExtractedPayloadPair | null {
  // Primary Hercules v1.6.2 call site right before `(getfenv and getfenv(0))or _ENV)()`
  const tailSingle = src.match(/\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)\s*,\s*\(\s*getfenv\b/);
  if (tailSingle && tailSingle.index !== undefined) {
    return {
      payloadRaw: tailSingle[1],
      alphabetRaw: tailSingle[2],
      isLongBracket: false,
      startIdx: tailSingle.index,
      endIdx: tailSingle.index + tailSingle[0].length,
    };
  }

  const tailDouble = src.match(/\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)\s*,\s*\(\s*getfenv\b/);
  if (tailDouble && tailDouble.index !== undefined) {
    return {
      payloadRaw: tailDouble[1],
      alphabetRaw: tailDouble[2],
      isLongBracket: false,
      startIdx: tailDouble.index,
      endIdx: tailDouble.index + tailDouble[0].length,
    };
  }

  const tailBracket = src.match(/\(\s*\[\[([\s\S]*?)\]\]\s*,\s*(?:\[\[([\s\S]*?)\]\]|'([^']*)'|"([^"]*)")\s*\)\s*,\s*\(\s*getfenv\b/);
  if (tailBracket && tailBracket.index !== undefined) {
    return {
      payloadRaw: tailBracket[1],
      alphabetRaw: tailBracket[2] ?? tailBracket[3] ?? tailBracket[4] ?? '',
      isLongBracket: true,
      startIdx: tailBracket.index,
      endIdx: tailBracket.index + tailBracket[0].length,
    };
  }

  // Fallback: largest underscore-delimited string literal paired with a 64..128 byte alphabet literal
  const genericPair = src.match(/\(\s*'([^']{40,})'\s*,\s*'([^']{30,180})'\s*\)/);
  if (genericPair && genericPair.index !== undefined) {
    return {
      payloadRaw: genericPair[1],
      alphabetRaw: genericPair[2],
      isLongBracket: false,
      startIdx: genericPair.index,
      endIdx: genericPair.index + genericPair[0].length,
    };
  }

  return null;
}

/**
 * Decodes Hercules's `_`-delimited base-N chunk and `.?\\` serialized stream into raw bytecode bytes.
 */
export function decodeHerculesByteStream(
  payloadRaw: string,
  alphabetRaw: string,
  isLongBracket = false
): { rawBytes: Uint8Array; base: number; intermediateLen: number } | null {
  const pBytes = unescapeLuaStringToBytes(payloadRaw, isLongBracket);
  const aBytes = unescapeLuaStringToBytes(alphabetRaw, false);
  const base = aBytes.length;
  if (base < 16 || pBytes.length < 8) return null;

  const charMap = new Map<number, number>();
  for (let i = 0; i < aBytes.length; i++) {
    charMap.set(aBytes[i], i);
  }

  const zz: number[] = [];
  let acc = 0;
  let hasDigit = false;
  for (let i = 0; i <= pBytes.length; i++) {
    if (i === pBytes.length || pBytes[i] === 95 /* '_' */) {
      if (hasDigit) {
        zz.push(acc & 0xff);
        acc = 0;
        hasDigit = false;
      }
    } else {
      const digit = charMap.get(pBytes[i]);
      if (digit === undefined) return null;
      acc = acc * base + digit;
      hasDigit = true;
    }
  }

  // Exact simulation of Lua `:gmatch("(.?)\\")` greedy capture + `if #char > 0`
  const raw: number[] = [];
  let idx = 0;
  while (idx < zz.length) {
    if (idx + 1 < zz.length && zz[idx + 1] === 92 /* '\\' */) {
      raw.push(zz[idx]);
      idx += 2;
    } else if (zz[idx] === 92) {
      idx += 1;
    } else {
      idx += 1;
    }
  }

  return {
    rawBytes: new Uint8Array(raw),
    base,
    intermediateLen: zz.length,
  };
}

function readDoubleLE(bytes: Uint8Array, offset: number): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  return view.getFloat64(0, true);
}

const ANTI_TAMPER_MARKER_RE =
  /Tamper Detected!|Metamethod tampered:|Package\.debug modified|Debug library incomplete|Suspicious upvalue:|Suspicious local:|Native function replaced/i;

function classifyHerculesProto(
  insts: HerculesInstruction[],
  consts: HerculesConstant[],
  children: HerculesProto[]
): { isAntiTamper: boolean; isDeadStub: boolean; tamperReason?: string } {
  const strConsts = consts.filter((c): c is string => typeof c === 'string');
  for (const s of strConsts) {
    if (ANTI_TAMPER_MARKER_RE.test(s)) {
      return { isAntiTamper: true, isDeadStub: false, tamperReason: s };
    }
  }
  const hasTamperCheckCombo =
    (strConsts.includes('getinfo') &&
      (strConsts.includes('sethook') || strConsts.includes('linedefined') || strConsts.includes('getupvalue') || strConsts.includes('getlocal') || strConsts.includes('what'))) ||
    (strConsts.includes('xpcall') && strConsts.includes('rawget') && strConsts.includes('collectgarbage') && strConsts.includes('error'));

  if (hasTamperCheckCombo) {
    return { isAntiTamper: true, isDeadStub: false, tamperReason: 'Debug/environment integrity check' };
  }

  // Dead decoy / noop closures emitted by Hercules obfuscator: e.g. `local v = 42; return` (`ic <= 3` with only LOADK/LOADNIL/RETURN)
  const isTrivialStub =
    children.length === 0 &&
    insts.length <= 3 &&
    insts.every((ins) => ins.op === 1 || ins.op === 2 || ins.op === 3 || ins.op === 30) &&
    consts.every((c) => typeof c !== 'string');

  if (isTrivialStub) {
    return { isAntiTamper: false, isDeadStub: true };
  }

  return { isAntiTamper: false, isDeadStub: false };
}

/**
 * When Hercules's serializer omits a `nil` constant from the binary stream while counting it in `kc`,
 * finds the most likely constant index where inserting `null` aligns all `K[idx]` references.
 */
function realignMissingNilConstants(
  consts: HerculesConstant[],
  insts: HerculesInstruction[],
  missingCount: number
): HerculesConstant[] {
  if (missingCount <= 0) return consts;
  const result = [...consts];
  if (missingCount > 2) {
    while (result.length < consts.length + missingCount) result.push(null);
    return result;
  }

  // Single-missing-nil insertion search: score each candidate insertion index `pos` in 0..consts.length
  const findBestInsertSlot = (arr: HerculesConstant[]): number => {
    let bestSlot = arr.length;
    let bestScore = -1e9;
    const extendedLen = arr.length + 1;

    for (let slot = 0; slot <= arr.length; slot++) {
      let score = 0;
      for (const ins of insts) {
        const readAt = (kIdx: number): HerculesConstant | undefined => {
          if (kIdx < 0 || kIdx >= extendedLen) return undefined;
          if (kIdx === slot) return null;
          return kIdx < slot ? arr[kIdx] : arr[kIdx - 1];
        };

        // GETGLOBAL (5), SETGLOBAL (7): Bx MUST be a valid non-empty identifier string
        if ((ins.op === 5 || ins.op === 7) && ins.flagB === 1) {
          const val = readAt(ins.bx);
          if (typeof val === 'string' && /^[A-Za-z_]\w*$/.test(val)) score += 12;
          else score -= 40;
        }
        // SELF (11): RK(C) method name MUST be a valid identifier string
        if (ins.op === 11 && ins.flagC === 1 && ins.c > 255) {
          const val = readAt(ins.c - 256);
          if (typeof val === 'string' && /^[A-Za-z_]\w*$/.test(val)) score += 12;
          else score -= 40;
        }
        // GETTABLE (6) / SETTABLE (9): RK(C) / RK(B) key is strongly expected to be string/number/bool, not nil
        if (ins.op === 6 && ins.flagC === 1 && ins.c > 255) {
          const val = readAt(ins.c - 256);
          if (typeof val === 'string' || typeof val === 'number') score += 6;
          else if (val === null) score -= 25;
        }
        if (ins.op === 9 && ins.flagB === 1 && ins.b > 255) {
          const val = readAt(ins.b - 256);
          if (typeof val === 'string' || typeof val === 'number') score += 6;
          else if (val === null) score -= 25;
        }
        // Arithmetic ops expect numbers for K operands
        if (ins.op >= 12 && ins.op <= 17) {
          if (ins.flagB === 1 && ins.b > 255) {
            const val = readAt(ins.b - 256);
            score += typeof val === 'number' ? 5 : -15;
          }
          if (ins.flagC === 1 && ins.c > 255) {
            const val = readAt(ins.c - 256);
            score += typeof val === 'number' ? 5 : -15;
          }
        }
        // Any K reference >= arr.length proves `slot <= refIdx`!
        const checkBounds = (kIdx: number) => {
          if (kIdx >= arr.length) {
            if (kIdx < extendedLen && slot <= kIdx) score += 20;
            else score -= 100;
          }
        };
        if (ins.mode === 2 && ins.flagB === 1) checkBounds(ins.bx);
        if (ins.mode === 1) {
          if (ins.flagB === 1 && ins.b > 255) checkBounds(ins.b - 256);
          if (ins.flagC === 1 && ins.c > 255) checkBounds(ins.c - 256);
        }
        // EQ (23): `nil` is very commonly compared here!
        if (ins.op === 23) {
          if (ins.flagB === 1 && ins.b > 255 && ins.b - 256 === slot) score += 4;
          if (ins.flagC === 1 && ins.c > 255 && ins.c - 256 === slot) score += 4;
        }
      }

      if (score > bestScore) {
        bestScore = score;
        bestSlot = slot;
      }
    }
    return bestSlot;
  };

  for (let m = 0; m < missingCount; m++) {
    const slot = findBestInsertSlot(result);
    result.splice(slot, 0, null);
  }
  return result;
}

/**
 * Parses Hercules little-endian bytecode stream into a full proto tree,
 * handling serialized nil-constant omissions via deterministic backtracking.
 */
export function parseHerculesBytecode(raw: Uint8Array): {
  root: HerculesProto | null;
  protoCount: number;
  instructionCount: number;
  repairedNilProtos: number;
  opcodesObserved: Set<number>;
} {
  const dec = new TextDecoder('utf-8', { fatal: false });
  const len = raw.length;
  const u8 = (p: number) => (p < len ? raw[p] : -1);
  const u16 = (p: number) => (p + 1 < len ? raw[p] + raw[p + 1] * 256 : -1);
  const u32 = (p: number) =>
    p + 3 < len
      ? raw[p] + raw[p + 1] * 256 + raw[p + 2] * 65536 + raw[p + 3] * 16777216
      : -1;

  let nextProtoIndex = 0;

  function tryReadProto(
    startPos: number,
    isRoot: boolean,
    pid: string
  ): { nextPos: number; proto: HerculesProto } | null {
    let pos = startPos;
    if (pos + 7 > len) return null;
    const upvalCount = u8(pos++);
    const numParams = u8(pos++);
    const maxStack = u8(pos++);
    if (upvalCount > 250 || numParams > 250 || maxStack > 255) return null;

    const instCount = u32(pos);
    pos += 4;
    if (instCount < 0 || instCount > 80000 || pos + instCount * 14 > len) return null;

    const insts: HerculesInstruction[] = [];
    for (let i = 0; i < instCount; i++) {
      if (pos + 14 > len) return null;
      const m = u32(pos);
      pos += 4;
      const S = u8(pos++);
      const t = u8(pos++);
      const A = u16(pos);
      pos += 2;
      const flagB = u8(pos++);
      const flagC = u8(pos++);
      if ((t !== 1 && t !== 2 && t !== 3) || S > 60 || flagB > 1 || flagC > 1) return null;

      if (t === 1) {
        const B = u16(pos);
        pos += 2;
        const C = u16(pos);
        pos += 2;
        insts.push({
          pc: i,
          m,
          op: S,
          opName: LUA51_OPNAMES[S] ?? `OP_${S}`,
          mode: 1,
          a: A,
          flagB,
          flagC,
          b: B,
          c: C,
          bx: 0,
          sbx: 0,
        });
      } else {
        const F = u32(pos);
        pos += 4;
        insts.push({
          pc: i,
          m,
          op: S,
          opName: LUA51_OPNAMES[S] ?? `OP_${S}`,
          mode: t === 2 ? 2 : 3,
          a: A,
          flagB,
          flagC,
          b: 0,
          c: 0,
          bx: F,
          sbx: F - 131071,
        });
      }
    }

    const kc = u32(pos);
    pos += 4;
    if (kc < 0 || kc > 25000) return null;

    const checkpoints: number[] = [pos];
    const parsedConsts: HerculesConstant[] = [];
    let cPos = pos;

    for (let i = 0; i < kc; i++) {
      if (cPos >= len) break;
      const kt = u8(cPos++);
      if (kt === 1) {
        if (cPos >= len) break;
        const bv = u8(cPos++);
        parsedConsts.push(bv !== 0);
      } else if (kt === 3) {
        if (cPos + 8 > len) break;
        parsedConsts.push(readDoubleLE(raw, cPos));
        cPos += 8;
      } else if (kt === 4) {
        if (cPos + 4 > len) break;
        const slen = u32(cPos);
        cPos += 4;
        if (slen < 0 || cPos + slen > len) break;
        if (slen === 0) {
          parsedConsts.push(null);
        } else {
          const strBytes = raw.subarray(cPos, cPos + slen);
          parsedConsts.push(dec.decode(strBytes));
          cPos += slen;
        }
      } else {
        break;
      }
      checkpoints.push(cPos);
    }

    const minTry = Math.max(0, parsedConsts.length - 4);
    for (let count = parsedConsts.length; count >= minTry; count--) {
      let cur = checkpoints[count];
      if (cur + 4 > len) continue;
      const pc = u32(cur);
      cur += 4;
      if (pc < 0 || pc > 1000) continue;

      const savedProtoIdx = nextProtoIndex;
      const myProtoIdx = nextProtoIndex++;
      const children: HerculesProto[] = [];
      let ok = true;
      for (let i = 0; i < pc; i++) {
        const sub = tryReadProto(cur, false, `${pid}.${i}`);
        if (!sub) {
          ok = false;
          break;
        }
        children.push(sub.proto);
        cur = sub.nextPos;
      }
      if (!ok || (isRoot && cur !== len)) {
        nextProtoIndex = savedProtoIdx;
        continue;
      }

      const missingNilCount = kc - count;
      const alignedConsts = realignMissingNilConstants(
        parsedConsts.slice(0, count),
        insts,
        missingNilCount
      );
      const cls = classifyHerculesProto(insts, alignedConsts, children);

      return {
        nextPos: cur,
        proto: {
          id: pid,
          index: myProtoIdx,
          upvalCount,
          numParams,
          maxStack,
          declaredConstCount: kc,
          missingNilCount,
          constants: alignedConsts,
          instructions: insts,
          children,
          isAntiTamper: cls.isAntiTamper,
          isDeadStub: cls.isDeadStub,
          tamperReason: cls.tamperReason,
        },
      };
    }

    return null;
  }

  const rootRes = tryReadProto(0, true, '0');
  if (!rootRes) {
    return {
      root: null,
      protoCount: 0,
      instructionCount: 0,
      repairedNilProtos: 0,
      opcodesObserved: new Set(),
    };
  }

  let protoCount = 0;
  let instructionCount = 0;
  let repairedNilProtos = 0;
  const opcodesObserved = new Set<number>();

  const walk = (p: HerculesProto) => {
    protoCount++;
    instructionCount += p.instructions.length;
    if (p.missingNilCount > 0) repairedNilProtos++;
    for (const ins of p.instructions) opcodesObserved.add(ins.op);
    for (const c of p.children) walk(c);
  };
  walk(rootRes.proto);

  return {
    root: rootRes.proto,
    protoCount,
    instructionCount,
    repairedNilProtos,
    opcodesObserved,
  };
}

/**
 * Strips Hercules dead junk blocks (`if true then ...`, `if false then ...`, `while false do ...`,
 * unused 1-line decoy functions, and dead arithmetic counters) without altering VM behavior.
 */
function stripHerculesJunk(src: string): { cleaned: string; strippedCount: number } {
  let cleaned = src;
  let strippedCount = 0;

  const patterns: RegExp[] = [
    /\bif\s+false\s+then\s+local\s+[A-Za-z_]\w*\s*=\s*-?\d+\s+end\b/g,
    /\bif\s+true\s+then\s+local\s+[A-Za-z_]\w*\s*=\s*-?\d+\s+end\b/g,
    /\bwhile\s+false\s+do\s+local\s+[A-Za-z_]\w*\s*=\s*-?\d+\s+break\s+end\b/g,
    /\blocal\s+function\s+[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*\)\s*local\s+[A-Za-z_]\w*\s*=\s*-?\d+\s+end\b/g,
    /\blocal\s+([A-Za-z_]\w*)\s*=\s*\d+\s*;\s*\1\s*=\s*\1\s*[+\-*]\s*\d+\s*;?/g,
  ];

  for (const re of patterns) {
    cleaned = cleaned.replace(re, () => {
      strippedCount++;
      return ' ';
    });
  }

  // Collapse multi-spaces created by junk removal
  cleaned = cleaned.replace(/[ \t]{2,}/g, ' ').trim();
  return { cleaned, strippedCount };
}

/**
 * Beautifies Hercules wrapper cleanly while temporarily masking massive >4 KB payload string
 * literals so formatting runs in milliseconds even on 600 KB Medium scripts.
 */
function fastBeautifyHercules(code: string): string {
  const savedLiterals: string[] = [];
  const placeholder = (idx: number) => `__HERCULES_STR_${idx}__`;
  const masked = code.replace(/'([^']{2048,})'|"([^"]{2048,})"/g, (full) => {
    const idx = savedLiterals.length;
    savedLiterals.push(full);
    return placeholder(idx);
  });

  const formatted = beautifyLua(desugarLuauSyntax(masked).code).code;
  return formatted.replace(/__HERCULES_STR_(\d+)__/g, (_m, idxStr) => {
    const raw = savedLiterals[Number(idxStr)] ?? '""';
    if (raw.length > 600) {
      return `${raw.slice(0, 120)} ... [truncated ${raw.length.toLocaleString()} chars] ... ${raw.slice(-48)}`;
    }
    return raw;
  });
}

function isLuaIdentifier(s: string): boolean {
  return (
    /^[A-Za-z_][A-Za-z0-9_]*$/.test(s) &&
    ![
      'and',
      'break',
      'do',
      'else',
      'elseif',
      'end',
      'false',
      'for',
      'function',
      'if',
      'in',
      'local',
      'nil',
      'not',
      'or',
      'repeat',
      'return',
      'then',
      'true',
      'until',
      'while',
    ].includes(s)
  );
}

function formatHerculesConst(c: HerculesConstant | undefined): string {
  if (c === null || c === undefined) return 'nil';
  if (typeof c === 'boolean') return c ? 'true' : 'false';
  if (typeof c === 'number') {
    if (!Number.isFinite(c)) return Number.isNaN(c) ? '0/0' : c > 0 ? 'math.huge' : '-math.huge';
    return String(c);
  }
  return formatLuaStringLiteral(c);
}

function extractWrapperAliases(src: string): Map<string, string> {
  const aliases = new Map<string, string>();
  const assignRe = /\b([A-Za-z_]\w*)\s*=\s*(ipairs|pairs|tonumber|tostring|type|math\.abs|math\.floor|math\.ldexp|string\.char|string\.format|table\.concat|table\.unpack|unpack|select)\b/g;
  let m: RegExpExecArray | null;
  while ((m = assignRe.exec(src.slice(0, 6000))) !== null) {
    if (!aliases.has(m[1])) aliases.set(m[1], m[2]);
  }
  return aliases;
}

interface LifterRegState {
  expr: string;
  isLocal?: boolean;
  selfObj?: string;
  selfMethod?: string;
}

/**
 * Symbolically lifts a single Hercules Lua 5.1 proto into clean, readable Lua statements,
 * preserving inline child closures (`OP_CLOSURE`) and extracting live API trace hints.
 */
function liftProtoToLua(
  proto: HerculesProto,
  indentLevel: number,
  options: {
    skipAntiTamperInit?: boolean;
    inlineClosures?: boolean;
    traceCollector?: TraceEvent[];
  }
): string[] {
  const pad = '  '.repeat(indentLevel);
  const insts = proto.instructions;
  const consts = proto.constants;
  const regs = new Map<number, LifterRegState>();
  const lines: string[] = [];

  for (let p = 0; p < proto.numParams; p++) {
    regs.set(p, { expr: `arg${p + 1}`, isLocal: true });
  }

  const getReg = (r: number): string => regs.get(r)?.expr ?? `v${r}`;
  const getRK = (idxOrReg: number, isKFlag: number): string => {
    if (isKFlag === 1 && idxOrReg > 255) {
      return formatHerculesConst(consts[idxOrReg - 256]);
    }
    return getReg(idxOrReg);
  };
  const getRKRawConst = (idxOrReg: number, isKFlag: number): HerculesConstant | undefined => {
    if (isKFlag === 1 && idxOrReg > 255) return consts[idxOrReg - 256];
    return undefined;
  };
  const getGlobalName = (bx: number): string => {
    const v = consts[bx];
    return typeof v === 'string' && isLuaIdentifier(v) ? v : `_ENV[${formatHerculesConst(v)}]`;
  };

  let varCounter = 0;
  const nextVar = (hint?: string): string => {
    varCounter++;
    if (hint && isLuaIdentifier(hint) && hint.length <= 16) {
      return `v_${hint.slice(0, 12)}_${varCounter}`;
    }
    return `v${varCounter}`;
  };

  const emit = (stmt: string) => lines.push(`${pad}${stmt}`);

  // Track simple jump labels (`-- [L_pc]`) only when a backward/forward jump targets them
  const jumpTargets = new Set<number>();
  for (const ins of insts) {
    if (ins.op === 22 || ins.op === 31 || ins.op === 32) {
      const target = ins.pc + 1 + ins.sbx;
      if (target >= 0 && target <= insts.length) jumpTargets.add(target);
    }
  }

  const recordTrace = (category: TraceEvent['category'], target: string, detail: string) => {
    if (!options.traceCollector || options.traceCollector.length >= 250) return;
    options.traceCollector.push({
      seq: options.traceCollector.length + 1,
      category,
      target: target.slice(0, 200),
      detail: detail.slice(0, 240),
    });
  };

  // Detect if proto[0] invokes Hercules anti-tamper guard closures at the start (`child[0..9]`)
  const antiTamperChildIndices = new Set<number>();
  for (let idx = 0; idx < proto.children.length; idx++) {
    if (proto.children[idx].isAntiTamper || proto.children[idx].isDeadStub) {
      antiTamperChildIndices.add(idx);
    }
  }

  // Detect Hercules's inline anti-tamper guard preamble in root proto[0] (`Tamper Detected! Reason: ...`)
  let startPc = 0;
  if (options.skipAntiTamperInit && proto.index === 0) {
    let lastTamperPc = -1;
    for (let i = 0; i < Math.min(insts.length, 180); i++) {
      const ins = insts[i];
      if (ins.op === 1 && ins.flagB === 1) {
        const kv = consts[ins.bx];
        if (typeof kv === 'string' && ANTI_TAMPER_MARKER_RE.test(kv)) {
          lastTamperPc = i;
        }
      }
      if (ins.op === 36) {
        const ch = proto.children[ins.bx];
        if (ch?.isAntiTamper) lastTamperPc = i;
      }
    }
    if (lastTamperPc !== -1) {
      // Advance past the entire `"Tamper Detected!" .. tostring(...)` -> `error(...)` CALL sequence
      let endCallPc = lastTamperPc + 1;
      for (let scan = lastTamperPc + 1; scan < Math.min(insts.length, lastTamperPc + 14); scan++) {
        if (insts[scan].op === 28 || insts[scan].op === 29) {
          endCallPc = scan + 1;
        }
        // Stop once we pass into a JMP away from the error block or reach a GETGLOBAL after error
        if (scan > lastTamperPc + 2 && insts[scan].op === 22 && insts[scan].sbx >= 0) {
          break;
        }
      }
      if (endCallPc > 0 && endCallPc < insts.length) {
        startPc = endCallPc;
        emit(`-- [Bypassed Hercules Anti-Tamper Preamble (PC 0..${startPc - 1})]`);
      }
    }
  }

  // Track which CLOSURE indices are inline-emitted vs skipped
  const closedAntiTamperRegs = new Set<string>();
  const pendingIfEnds = new Map<number, number>();
  let tableCounter = 0;

  for (let pc = startPc; pc < insts.length; pc++) {
    const endsHere = pendingIfEnds.get(pc) ?? 0;
    if (endsHere > 0) {
      for (let k = 0; k < endsHere; k++) emit('end');
      pendingIfEnds.delete(pc);
    }

    const ins = insts[pc];

    const setReg = (r: number, expr: string, meta?: Partial<LifterRegState>) => {
      regs.set(r, { expr, ...meta });
    };

    if (jumpTargets.has(pc) && pc > startPc) {
      // Only annotate backward loop targets cleanly without clutter
      const prevIsLoop = insts.some(
        (other) => (other.op === 31 || (other.op === 22 && other.sbx < 0)) && other.pc + 1 + other.sbx === pc
      );
      if (prevIsLoop) emit(`-- loop target PC_${pc}`);
    }

    switch (ins.op) {
      case 0: {
        // MOVE
        setReg(ins.a, getReg(ins.b));
        break;
      }
      case 1: {
        // LOADK
        const kVal = consts[ins.bx];
        setReg(ins.a, formatHerculesConst(kVal));
        break;
      }
      case 2: {
        // LOADBOOL
        setReg(ins.a, ins.b !== 0 ? 'true' : 'false');
        if (ins.c !== 0) pc++;
        break;
      }
      case 3: {
        // LOADNIL
        for (let r = ins.a; r <= ins.b; r++) {
          setReg(r, 'nil');
        }
        break;
      }
      case 4: {
        // GETUPVAL
        setReg(ins.a, `upval_${ins.b}`);
        break;
      }
      case 5: {
        // GETGLOBAL
        setReg(ins.a, getGlobalName(ins.bx));
        break;
      }
      case 6: {
        // GETTABLE
        const tbl = getReg(ins.b);
        const rawKey = getRKRawConst(ins.c, ins.flagC);
        let accessExpr: string;
        if (typeof rawKey === 'string' && isLuaIdentifier(rawKey)) {
          accessExpr = `${tbl}.${rawKey}`;
        } else {
          accessExpr = `${tbl}[${getRK(ins.c, ins.flagC)}]`;
        }
        if (typeof rawKey === 'string' && rawKey === 'LocalPlayer') {
          recordTrace('service', accessExpr, 'Accessed Players.LocalPlayer');
        }
        setReg(ins.a, accessExpr);
        break;
      }
      case 7: {
        // SETGLOBAL
        const gName = getGlobalName(ins.bx);
        const valExpr = getReg(ins.a);
        emit(`${gName} = ${valExpr}`);
        recordTrace('env-write', gName, valExpr);
        break;
      }
      case 8: {
        // SETUPVAL
        emit(`upval_${ins.b} = ${getReg(ins.a)}`);
        break;
      }
      case 9: {
        // SETTABLE
        const tbl = getReg(ins.a);
        const rawKey = getRKRawConst(ins.b, ins.flagB);
        const lhs =
          typeof rawKey === 'string' && isLuaIdentifier(rawKey)
            ? `${tbl}.${rawKey}`
            : `${tbl}[${getRK(ins.b, ins.flagB)}]`;
        const rhs = getRK(ins.c, ins.flagC);
        if (!closedAntiTamperRegs.has(tbl)) {
          emit(`${lhs} = ${rhs}`);
          if (typeof rawKey === 'string' && /Text|Value|Adornee|Parent|Enabled|Color|Position/i.test(rawKey)) {
            recordTrace('instance', lhs, rhs);
          }
        }
        break;
      }
      case 10: {
        // NEWTABLE: bind a local table variable if mutated shortly after by SETTABLE/SETLIST
        let isMutated = false;
        for (let look = pc + 1; look < Math.min(insts.length, pc + 24); look++) {
          const li = insts[look];
          if ((li.op === 9 || li.op === 34) && li.a === ins.a) {
            isMutated = true;
            break;
          }
          if (li.a === ins.a && li.op !== 9 && li.op !== 34) break;
        }
        if (isMutated) {
          tableCounter++;
          const tblVar = `tbl_${tableCounter}`;
          emit(`local ${tblVar} = {}`);
          setReg(ins.a, tblVar, { isLocal: true });
        } else {
          setReg(ins.a, '{}');
        }
        break;
      }
      case 11: {
        // SELF
        const obj = getReg(ins.b);
        const rawMethod = getRKRawConst(ins.c, ins.flagC);
        const methodName =
          typeof rawMethod === 'string' && isLuaIdentifier(rawMethod)
            ? rawMethod
            : `[${getRK(ins.c, ins.flagC)}]`;
        setReg(ins.a + 1, obj);
        setReg(ins.a, `${obj}:${methodName}`, { selfObj: obj, selfMethod: methodName });
        break;
      }
      case 12:
      case 13:
      case 14:
      case 15:
      case 16:
      case 17: {
        const ops: Record<number, string> = { 12: '+', 13: '-', 14: '*', 15: '/', 16: '%', 17: '^' };
        const lhs = getRK(ins.b, ins.flagB);
        const rhs = getRK(ins.c, ins.flagC);
        const combined = `(${lhs} ${ops[ins.op]} ${rhs})`;
        const folded = tryEvalLuaMathExpr(combined);
        setReg(ins.a, folded !== null ? String(folded) : combined);
        break;
      }
      case 18: {
        setReg(ins.a, `-${getReg(ins.b)}`);
        break;
      }
      case 19: {
        setReg(ins.a, `not ${getReg(ins.b)}`);
        break;
      }
      case 20: {
        setReg(ins.a, `#${getReg(ins.b)}`);
        break;
      }
      case 21: {
        const parts: string[] = [];
        for (let r = ins.b; r <= ins.c; r++) parts.push(getReg(r));
        setReg(ins.a, parts.join(' .. '));
        break;
      }
      case 22: {
        // JMP
        if (ins.sbx !== 0) {
          const target = pc + 1 + ins.sbx;
          if (ins.sbx < 0) {
            emit(`-- repeat/while back-jump to PC_${target}`);
          } else {
            emit(`-- skip/jump to PC_${target}`);
          }
        }
        break;
      }
      case 23:
      case 24:
      case 25: {
        const cmpMap: Record<number, [string, string]> = {
          23: ['==', '~='],
          24: ['<', '>='],
          25: ['<=', '>'],
        };
        const [eqOp, neqOp] = cmpMap[ins.op];
        const opSym = ins.a === 0 ? eqOp : neqOp;
        const condExpr = `${getRK(ins.b, ins.flagB)} ${opSym} ${getRK(ins.c, ins.flagC)}`;
        const nextInst = insts[pc + 1];
        if (nextInst && nextInst.op === 22) {
          const jumpTarget = nextInst.pc + 1 + nextInst.sbx;
          if (jumpTarget > pc + 1 && jumpTarget <= insts.length) {
            pendingIfEnds.set(jumpTarget, (pendingIfEnds.get(jumpTarget) ?? 0) + 1);
            emit(`if ${condExpr} then`);
          } else {
            emit(`-- if ${condExpr} then (jump -> PC_${jumpTarget})`);
          }
          pc++; // consume paired JMP
        } else {
          emit(`-- assert(${condExpr})`);
        }
        break;
      }
      case 26: {
        const val = getReg(ins.a);
        const cond = ins.c === 0 ? val : `not (${val})`;
        const nextInst = insts[pc + 1];
        if (nextInst && nextInst.op === 22) {
          const jumpTarget = nextInst.pc + 1 + nextInst.sbx;
          if (jumpTarget > pc + 1 && jumpTarget <= insts.length) {
            pendingIfEnds.set(jumpTarget, (pendingIfEnds.get(jumpTarget) ?? 0) + 1);
            emit(`if ${cond} then`);
          } else {
            emit(`-- if ${cond} then (jump -> PC_${jumpTarget})`);
          }
          pc++;
        } else {
          emit(`-- if ${cond} then`);
        }
        break;
      }
      case 27: {
        const val = getReg(ins.b);
        setReg(ins.a, val);
        const nextInst = insts[pc + 1];
        if (nextInst && nextInst.op === 22) pc++;
        break;
      }
      case 28:
      case 29: {
        // CALL / TAILCALL
        const fnState = regs.get(ins.a);
        const fnExpr = fnState?.expr ?? getReg(ins.a);
        const isSelf = Boolean(fnState?.selfObj && fnState?.selfMethod);

        const argStart = isSelf ? ins.a + 2 : ins.a + 1;
        const args: string[] = [];
        if (ins.b === 0) {
          args.push(getReg(argStart));
        } else {
          const argEnd = ins.a + ins.b - 1;
          for (let r = argStart; r <= argEnd; r++) {
            args.push(getReg(r));
          }
        }

        const callableExpr = fnExpr.startsWith('function(') ? `(${fnExpr})` : fnExpr;
        const callExpr = isSelf
          ? `${fnState!.selfObj}:${fnState!.selfMethod}(${args.join(', ')})`
          : `${callableExpr}(${args.join(', ')})`;

        const isBypassedTamperCall = closedAntiTamperRegs.has(fnExpr);
        if (options.skipAntiTamperInit && isBypassedTamperCall) {
          if (ins.op === 29) emit(`-- [bypassed anti-tamper guard call]`);
          break;
        }

        // Capture real API trace from payload call sites
        if (fnExpr.includes('HttpGet')) {
          recordTrace('http', 'game:HttpGet', args[0] ?? '');
        } else if (fnExpr === 'loadstring' || fnExpr === 'load') {
          recordTrace('loadstring', fnExpr, args[0] ?? '');
        } else if (fnExpr.includes('GetService')) {
          recordTrace('service', 'game:GetService', args[0] ?? '');
        } else if (fnExpr.includes('WaitForChild') || fnExpr.includes('FindFirstChild')) {
          recordTrace('service', fnExpr, args[0] ?? '');
        } else if (fnExpr.includes('Connect') || fnExpr.includes('Once')) {
          recordTrace('hook', fnExpr, args[0] ?? 'callback');
        } else if (fnExpr === 'setclipboard' || fnExpr === 'write_clipboard') {
          recordTrace('env-write', 'setclipboard', args[0] ?? '');
        } else if (fnExpr === 'print' || fnExpr === 'warn') {
          recordTrace('print', fnExpr, args.join(', '));
        } else if (fnExpr.includes('Instance.new')) {
          recordTrace('instance', 'Instance.new', args.join(', '));
        } else if (fnExpr.includes('FireServer') || fnExpr.includes('InvokeServer')) {
          recordTrace('remote', fnExpr, args.join(', '));
        } else if (fnExpr.includes('Toggle') || fnExpr.includes('MakeNotification') || fnExpr.includes('CreateWindow')) {
          recordTrace('ui', fnExpr, args.join(', '));
        }

        const numResults = ins.c === 0 ? -1 : ins.c - 1;
        if (ins.op === 29) {
          emit(`return ${callExpr}`);
        } else if (numResults === 0) {
          emit(callExpr);
        } else if (numResults === 1) {
          const hint = fnState?.selfMethod ?? fnExpr.split('.').pop();
          // Keep clean inline expression when used immediately unless complex
          if (callExpr.length <= 72 && !callExpr.includes('\n')) {
            setReg(ins.a, callExpr);
          } else {
            const v = nextVar(hint);
            emit(`local ${v} = ${callExpr}`);
            setReg(ins.a, v, { isLocal: true });
          }
        } else {
          const outVars: string[] = [];
          const count = numResults > 0 ? numResults : 2;
          for (let k = 0; k < count; k++) {
            const v = nextVar();
            outVars.push(v);
            setReg(ins.a + k, v, { isLocal: true });
          }
          emit(`local ${outVars.join(', ')} = ${callExpr}`);
        }
        break;
      }
      case 30: {
        // RETURN
        if (ins.b === 1) {
          if (proto.index !== 0) emit('return');
        } else if (ins.b === 2) {
          emit(`return ${getReg(ins.a)}`);
        } else if (ins.b > 2) {
          const rets: string[] = [];
          for (let r = ins.a; r < ins.a + ins.b - 1; r++) rets.push(getReg(r));
          emit(`return ${rets.join(', ')}`);
        } else {
          emit(`return ${getReg(ins.a)}`);
        }
        break;
      }
      case 31: {
        // FORLOOP
        emit(`end -- numeric for loop (PC_${pc + 1 + ins.sbx}..${pc})`);
        break;
      }
      case 32: {
        // FORPREP
        const idxVar = `idx_${ins.a}`;
        const init = getReg(ins.a);
        const limit = getReg(ins.a + 1);
        const step = getReg(ins.a + 2);
        setReg(ins.a + 3, idxVar, { isLocal: true });
        emit(`for ${idxVar} = ${init}, ${limit}, ${step} do`);
        break;
      }
      case 33: {
        // TFORLOOP
        const vars: string[] = [];
        const cCount = Math.max(1, ins.c);
        for (let k = 1; k <= cCount; k++) {
          const vn = k === 1 ? 'k' : k === 2 ? 'v' : `v${k}`;
          vars.push(vn);
          setReg(ins.a + 2 + k, vn, { isLocal: true });
        }
        const iter = getReg(ins.a);
        emit(`for ${vars.join(', ')} in ${iter} do`);
        break;
      }
      case 34: {
        // SETLIST
        const tbl = getReg(ins.a);
        const items: string[] = [];
        for (let k = 1; k <= ins.b; k++) items.push(getReg(ins.a + k));
        if (items.length > 0) emit(`-- list init ${tbl}: { ${items.join(', ')} }`);
        break;
      }
      case 35: {
        // CLOSE
        break;
      }
      case 36: {
        // CLOSURE
        const child = proto.children[ins.bx];
        if (!child) {
          setReg(ins.a, `proto_${ins.bx}`);
          break;
        }
        if (options.skipAntiTamperInit && (child.isAntiTamper || child.isDeadStub)) {
          const marker = `__hercules_tamper_${child.id.replace(/\./g, '_')}`;
          closedAntiTamperRegs.add(marker);
          setReg(ins.a, marker);
          break;
        }
        const paramList = Array.from({ length: child.numParams }, (_, i) => `arg${i + 1}`).join(', ');
        if (options.inlineClosures && child.instructions.length <= 140) {
          const bodyLines = liftProtoToLua(child, indentLevel + 1, options);
          const fnBlock =
            bodyLines.length > 0
              ? `function(${paramList})\n${bodyLines.join('\n')}\n${pad}end`
              : `function(${paramList}) end`;
          setReg(ins.a, fnBlock);
        } else {
          setReg(ins.a, `fn_proto_${child.index}`);
        }
        break;
      }
      case 37: {
        // VARARG
        setReg(ins.a, '...');
        break;
      }
      default:
        emit(`-- [${ins.pc}] ${ins.opName} A=${ins.a} B=${ins.b} C=${ins.c} Bx=${ins.bx}`);
    }
  }

  const trailingEnds = pendingIfEnds.get(insts.length) ?? 0;
  for (let k = 0; k < trailingEnds; k++) emit('end');

  return lines;
}

function renderHerculesDisassembly(proto: HerculesProto, indentLevel = 0): string {
  const pad = '  '.repeat(indentLevel);
  const tag = proto.isAntiTamper
    ? ' [ANTI-TAMPER]'
    : proto.isDeadStub
      ? ' [DEAD-STUB]'
      : '';
  const out: string[] = [
    `${pad}-- Proto #${proto.index} (${proto.id})${tag}: upvals=${proto.upvalCount}, params=${proto.numParams}, maxStack=${proto.maxStack}, consts=${proto.constants.length}, insts=${proto.instructions.length}, children=${proto.children.length}`,
  ];
  for (const ins of proto.instructions.slice(0, 60)) {
    let detail = '';
    if (ins.mode === 1) {
      const bDisp = ins.flagB === 1 && ins.b > 255 ? `K[${ins.b - 256}]=${formatHerculesConst(proto.constants[ins.b - 256])}` : `R${ins.b}`;
      const cDisp = ins.flagC === 1 && ins.c > 255 ? `K[${ins.c - 256}]=${formatHerculesConst(proto.constants[ins.c - 256])}` : `R${ins.c}`;
      detail = `A=${ins.a} B=${bDisp} C=${cDisp}`;
    } else if (ins.mode === 2) {
      const dDisp = ins.flagB === 1 ? `K[${ins.bx}]=${formatHerculesConst(proto.constants[ins.bx])}` : `Bx=${ins.bx}`;
      detail = `A=${ins.a} ${dDisp}`;
    } else {
      detail = `A=${ins.a} sBx=${ins.sbx >= 0 ? `+${ins.sbx}` : ins.sbx}`;
    }
    out.push(`${pad}--   [${String(ins.pc).padStart(3, '0')}] ${ins.opName.padEnd(10, ' ')} ${detail}`);
  }
  if (proto.instructions.length > 60) {
    out.push(`${pad}--   ... (${proto.instructions.length - 60} more instructions omitted)`);
  }
  for (const child of proto.children) {
    out.push(renderHerculesDisassembly(child, indentLevel + 1));
  }
  return out.join('\n');
}

export function decodeHerculesScript(
  inputCode: string,
  requestedTier: ResolvedHerculesTier = 'hercules'
): HerculesDecodeResult {
  const warnings: string[] = [];

  // Stage 1: Strip dead junk guards and fast-beautify wrapper
  const junk = stripHerculesJunk(inputCode);
  const stage1Formatted = fastBeautifyHercules(junk.cleaned);
  const aliases = extractWrapperAliases(inputCode);

  // Stage 2: Extract & decode base-94 bytecode stream + proto tree
  const pair = extractHerculesPayloadPair(inputCode);
  let rawBytes: Uint8Array | null = null;
  let baseN = 94;
  let intermediateLen = 0;

  if (pair) {
    const dec = decodeHerculesByteStream(pair.payloadRaw, pair.alphabetRaw, pair.isLongBracket);
    if (dec) {
      rawBytes = dec.rawBytes;
      baseN = dec.base;
      intermediateLen = dec.intermediateLen;
    } else {
      warnings.push('Located Hercules payload literal, but base-N character decoding failed.');
    }
  } else {
    warnings.push('Could not locate embedded Hercules base-N bytecode literal in wrapper.');
  }

  let parsed = {
    root: null as HerculesProto | null,
    protoCount: 0,
    instructionCount: 0,
    repairedNilProtos: 0,
    opcodesObserved: new Set<number>(),
  };

  if (rawBytes) {
    parsed = parseHerculesBytecode(rawBytes);
    if (!parsed.root) {
      warnings.push(`Decoded ${rawBytes.length} raw bytes, but proto header structure did not reach clean EOF.`);
    }
  }

  // Collect all protos flat & inspect depth
  const allProtos: HerculesProto[] = [];
  let maxDepth = 0;
  let antiTamperProtoCount = 0;
  let deadStubProtoCount = 0;

  const collectProtos = (p: HerculesProto, depth: number) => {
    maxDepth = Math.max(maxDepth, depth);
    allProtos.push(p);
    if (p.isAntiTamper) antiTamperProtoCount++;
    if (p.isDeadStub) deadStubProtoCount++;
    for (const c of p.children) collectProtos(c, depth + 1);
  };
  if (parsed.root) collectProtos(parsed.root, 0);

  const detectedTierGuess = inferHerculesTierFromStats(
    inputCode.length,
    parsed.protoCount,
    parsed.instructionCount,
    maxDepth
  );
  const effectiveTier = requestedTier === 'hercules' ? detectedTierGuess : requestedTier;
  const tierLabel =
    effectiveTier === 'hercules_min'
      ? 'Minimum'
      : effectiveTier === 'hercules_med'
        ? 'Medium'
        : 'Maximum';
  const detectedSignature = `Hercules v1.6.2 (${tierLabel})`;

  // Extract deduplicated DecodedConstants (prioritizing payload strings over anti-tamper boilerplate)
  const constCountMap = new Map<string, { protoId: string; kIdx: number; isTamper: boolean; val: string; count: number }>();
  const payloadProtosFirst = [
    ...allProtos.filter((p) => !p.isAntiTamper && !p.isDeadStub),
    ...allProtos.filter((p) => p.isAntiTamper),
  ];

  for (const pr of payloadProtosFirst) {
    pr.constants.forEach((c, kIdx) => {
      if (typeof c !== 'string' || c.length === 0) return;
      const existing = constCountMap.get(c);
      if (existing) {
        existing.count += 1;
      } else {
        constCountMap.set(c, {
          protoId: pr.id,
          kIdx,
          isTamper: pr.isAntiTamper,
          val: c,
          count: 1,
        });
      }
    });
  }

  const decodedConstants: DecodedConstant[] = Array.from(constCountMap.values()).map((entry, idx) => ({
    index: idx + 1,
    rawEncoded: `proto[${entry.protoId}].K[${entry.kIdx}]${entry.isTamper ? ' [guard]' : ''}`,
    decodedValue: entry.val,
    encodingType: 'Hercules-Bytecode',
    isPrintable: /^[\x20-\x7e\r\n\t]+$/.test(entry.val),
    referenceCount: entry.count,
  }));

  // Build Stage 2 view (Constant Pool + Alias-Resolved Wrapper)
  let aliasResolved = stage1Formatted;
  let aliasReplacementCount = 0;
  for (const [obfVar, stdName] of aliases.entries()) {
    const idRe = new RegExp(`\\b${obfVar}\\b`, 'g');
    aliasResolved = aliasResolved.replace(idRe, () => {
      aliasReplacementCount++;
      return stdName;
    });
  }

  const stage2Lines: string[] = [
    `-- ${detectedSignature} · Base-${baseN} Bytecode & Constant Pool Decoded`,
    rawBytes
      ? `-- Stream: ${intermediateLen.toLocaleString()} base-${baseN} tokens -> ${rawBytes.length.toLocaleString()} bytecode bytes · ${parsed.protoCount} protos · ${parsed.instructionCount} instructions`
      : '-- Stream: Raw bytecode payload not extracted',
    `-- Extracted ${decodedConstants.length.toLocaleString()} unique string constants (${antiTamperProtoCount} anti-tamper guard protos identified)`,
    ...(parsed.repairedNilProtos > 0
      ? [`-- Repaired missing nil-constant alignment in ${parsed.repairedNilProtos} proto(s)`]
      : []),
    '',
    '-- ============================================================',
    '-- Decoded Payload Constants Pool',
    '-- ============================================================',
  ];

  const payloadOnlyConsts = decodedConstants.filter((c) => !c.rawEncoded.includes('[guard]'));
  const samplePool = (payloadOnlyConsts.length > 0 ? payloadOnlyConsts : decodedConstants).slice(0, 120);
  for (const item of samplePool) {
    stage2Lines.push(`-- ${item.rawEncoded.padEnd(24, ' ')} = ${formatLuaStringLiteral(item.decodedValue)}`);
  }
  if (decodedConstants.length > samplePool.length) {
    stage2Lines.push(`-- ... (${decodedConstants.length - samplePool.length} additional constants in Inspector table)`);
  }
  stage2Lines.push('');
  stage2Lines.push('-- Cleaned & Alias-Resolved VM Wrapper:');
  stage2Lines.push(aliasResolved);

  // Build Stage 3 view (Folded arithmetic + Annotated VM Opcode Switch)
  let stage3Body = aliasResolved;
  let foldedCount = junk.strippedCount + aliasReplacementCount + parsed.repairedNilProtos;

  stage3Body = stage3Body.replace(/\(\s*(-?\d+(?:\s*[+\-*/%^]\s*-?\d+)+)\s*\)/g, (m, expr) => {
    const ev = tryEvalLuaMathExpr(expr);
    if (ev !== null && Number.isFinite(ev)) {
      foldedCount++;
      return String(ev);
    }
    return m;
  });

  // Annotate `if (S == N) then` opcode branches with standard Lua 5.1 opcode names
  stage3Body = stage3Body.replace(
    /\b(elseif|if)\s*\(\s*S\s*==\s*(\d+)\s*\)\s*then/g,
    (_m, kw, opStr) => {
      const opNum = Number(opStr);
      const opName = LUA51_OPNAMES[opNum] ?? `OP_${opNum}`;
      foldedCount++;
      return `${kw} (S == ${opStr}) then -- [[ OP_${opStr}: ${opName} ]]`;
    }
  );

  const stage3Header = [
    `-- ${detectedSignature} · Constant-Folded & Annotated VM`,
    `-- ${foldedCount.toLocaleString()} simplifications applied · ${parsed.opcodesObserved.size} active Lua 5.1 VM opcodes`,
    `-- Stripped ${junk.strippedCount.toLocaleString()} dead control-flow/junk statements from wrapper`,
    '',
  ].join('\n');

  // Build Stage 4 view: Statically Reconstructed Payload Lua + Guard Quarantine + Bytecode Disassembly
  const traceCollector: TraceEvent[] = [];
  let reconstructedPayloadLua = '';
  let stage4Unpacked = '';

  if (parsed.root) {
    const payloadMainLines = liftProtoToLua(parsed.root, 0, {
      skipAntiTamperInit: true,
      inlineClosures: true,
      traceCollector,
    });

    // Also include standalone non-tamper payload child protos that weren't inlined cleanly if any
    const largeChildProtos = allProtos.filter(
      (p) => p.index !== 0 && !p.isAntiTamper && !p.isDeadStub && p.instructions.length > 140
    );

    const payloadSections: string[] = [];
    for (const child of largeChildProtos) {
      const params = Array.from({ length: child.numParams }, (_, i) => `arg${i + 1}`).join(', ');
      payloadSections.push(`local function fn_proto_${child.index}(${params})`);
      payloadSections.push(
        ...liftProtoToLua(child, 1, {
          skipAntiTamperInit: true,
          inlineClosures: true,
          traceCollector,
        })
      );
      payloadSections.push('end');
      payloadSections.push('');
    }

    reconstructedPayloadLua = [...payloadSections, ...payloadMainLines].join('\n');

    const stage4Lines: string[] = [
      `-- Unpacked & Lifted Output (${detectedSignature})`,
      `-- Deobfuscated ${parsed.protoCount} protos, ${parsed.instructionCount} Lua 5.1 instructions, ${decodedConstants.length} unique strings`,
      `-- Quarantined ${antiTamperProtoCount} Hercules anti-tamper guard proto(s) and ${deadStubProtoCount} dead stub(s)`,
      '',
      '-- ============================================================',
      '-- 1. Lifted Target Lua Payload',
      '-- ============================================================',
      reconstructedPayloadLua || '-- (No executable payload statements in root chunk)',
      '',
    ];

    const tamperProtos = allProtos.filter((p) => p.isAntiTamper);
    if (tamperProtos.length > 0) {
      stage4Lines.push('-- ============================================================');
      stage4Lines.push(`-- 2. Quarantined Hercules Anti-Tamper Guards (${tamperProtos.length})`);
      stage4Lines.push('-- ============================================================');
      for (const tp of tamperProtos) {
        stage4Lines.push(
          `-- Proto #${tp.index} (${tp.id}): ${tp.tamperReason ?? 'Environment/Debug check'} (${tp.instructions.length} ops)`
        );
      }
      stage4Lines.push('');
    }

    stage4Lines.push('-- ============================================================');
    stage4Lines.push('-- 3. Hercules Lua 5.1 Bytecode Disassembly');
    stage4Lines.push('-- ============================================================');
    stage4Lines.push(renderHerculesDisassembly(parsed.root, 0));

    stage4Unpacked = stage4Lines.join('\n');
  } else {
    stage4Unpacked = [
      `-- ${detectedSignature} · Fallback VM Analysis`,
      ...warnings.map((w) => `-- Note: ${w}`),
      '',
      stage3Body,
    ].join('\n');
    reconstructedPayloadLua = '';
  }

  return {
    tier: effectiveTier,
    detectedTierGuess,
    detectedSignature,
    stage1Beautified: `-- ${detectedSignature} · Cleaned & Beautified Wrapper\n${stage1Formatted}`,
    stage2Strings: stage2Lines.join('\n'),
    stage3Folded: stage3Header + stage3Body,
    stage4Unpacked,
    reconstructedPayloadLua,
    constants: decodedConstants,
    extractedTraceEvents: traceCollector,
    rootProto: parsed.root,
    protoCount: parsed.protoCount,
    instructionCount: parsed.instructionCount,
    opcodeCount: parsed.opcodesObserved.size,
    antiTamperProtoCount,
    deadStubProtoCount,
    repairedNilProtos: parsed.repairedNilProtos,
    junkStatementsStripped: junk.strippedCount,
    foldedCount,
    antiTamperBypassed: antiTamperProtoCount > 0 || junk.strippedCount > 0,
    warnings,
  };
}
