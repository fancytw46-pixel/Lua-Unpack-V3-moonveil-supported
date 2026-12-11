import * as luaparse from 'luaparse';
import { DecodedConstant } from '../types/deobfuscator';
import { foldLuaConstants } from './constantFolder';
import { beautifyLua, LuaToken, tokenizeLua } from './luaLexer';
import { formatLuaStringLiteral } from './prometheusDecoder';

export interface AntiTamperBypassResult {
  code: string;
  bypassed: boolean;
  wrapperName?: string;
}

export interface LuaObfuscatorConstantDecodeResult {
  code: string;
  constants: DecodedConstant[];
  replacedCallsCount: number;
  xorReplacedCount: number;
  detectedSignature: string;
  hasVM: boolean;
  hasControlFlowFlattening: boolean;
  antiTamperBypassed: boolean;
  lolInfo: LolUnpackResult | null;
}

export interface LolConstant {
  index: number; // 1-based Lua index
  type: 'boolean' | 'number' | 'string';
  value: boolean | number | string;
  rawBytes?: Uint8Array;
  isPrintable: boolean;
  displayValue: string;
}

export interface LolInstruction {
  pc: number; // 1-based
  flag: number;
  mode: number; // 0: ABC, 1: ABx, 2: AsBx, 3: AsBxC
  kMask: number;
  op: number;
  a: number | LolConstant;
  b: number | LolConstant | null;
  c: number | LolConstant | null;
  rawA: number;
  rawB: number;
  rawC: number;
  semanticOp?: string;
  upvalueNote?: string;
}

export interface LolProto {
  id: string;
  numParams: number;
  constants: LolConstant[];
  instructions: LolInstruction[];
  subProtos: LolProto[];
}

export interface LolUnpackResult {
  rootProto: LolProto;
  totalProtos: number;
  totalInstructions: number;
  allConstants: LolConstant[];
  opcodeNames: Map<number, string>;
  disassembly: string;
  reconstructedLua: string;
}

/**
 * Parses a quoted Lua string literal into raw byte values (handling \ddd decimal escapes, \xHH hex escapes, etc.).
 */
export function parseLuaStringBytes(tokenValue: string): Uint8Array | null {
  if (
    !(
      (tokenValue.startsWith('"') && tokenValue.endsWith('"')) ||
      (tokenValue.startsWith("'") && tokenValue.endsWith("'"))
    )
  ) {
    return null;
  }
  const inner = tokenValue.slice(1, -1);
  const bytes: number[] = [];
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] !== '\\') {
      bytes.push(inner.charCodeAt(i) & 0xff);
      continue;
    }
    i++;
    if (i >= inner.length) break;
    const esc = inner[i];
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
    else if (esc === 'x' && i + 2 < inner.length) {
      const hex = inner.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
      } else {
        bytes.push(esc.charCodeAt(0) & 0xff);
      }
    } else if (/[0-9]/.test(esc)) {
      let digits = esc;
      if (i + 1 < inner.length && /[0-9]/.test(inner[i + 1])) {
        digits += inner[++i];
        if (i + 1 < inner.length && /[0-9]/.test(inner[i + 1])) {
          digits += inner[++i];
        }
      }
      bytes.push(parseInt(digits, 10) & 0xff);
    } else {
      bytes.push(esc.charCodeAt(0) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function bytesToDisplay(bytes: Uint8Array): { text: string; isPrintable: boolean } {
  const isPrintable = Array.from(bytes).every(
    (b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9
  );
  if (isPrintable) {
    return {
      text: new TextDecoder('utf-8', { fatal: false }).decode(bytes),
      isPrintable: true,
    };
  }
  const hex = Array.from(bytes.slice(0, 14))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
  return {
    text: `<binary ${bytes.length}B: ${hex}${bytes.length > 14 ? '...' : ''}>`,
    isPrintable: false,
  };
}

/**
 * Unwraps LuaObfuscator.com Chaotic Evil line-1 anti-tamper integrity check:
 * `local obf_stringmatch=string.match; ... local function obf_adjnqwidqwjhdpoq() local function obf_wrapperfunc(obf_arg) if obf_arg then <PAYLOAD> else ... end end if ... ":%d+:" ... == 1 then return obf_wrapperfunc({}); else return obf_adjnqwidqwjhdpoq(); end end return obf_adjnqwidqwjhdpoq();`
 */
export function unwrapLineOneAntiTamper(src: string): AntiTamperBypassResult {
  const hasTrapMarkers =
    /obf_wrapperfunc|obf_adjnq|:%d\+:|integrity protected/i.test(src) &&
    /pcall\s*\(/.test(src);

  if (!hasTrapMarkers) {
    return { code: src, bypassed: false };
  }

  const tokens = tokenizeLua(src);
  // Find `function obf_wrapperfunc ( obf_arg )` or any `function <ident> ( <arg> ) if <arg> then`
  let sig: { tokIdx: number; kind: string }[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tp = tokens[i].type;
    if (tp !== 'whitespace' && tp !== 'newline' && tp !== 'comment') {
      sig.push({ tokIdx: i, kind: tokens[i].value });
    }
  }

  // Locate pattern: `function <wrapperName> ( <argName> ) if <argName> then`
  for (let s = 0; s + 7 < sig.length; s++) {
    if (
      tokens[sig[s].tokIdx].value === 'function' &&
      tokens[sig[s + 1].tokIdx].type === 'identifier' &&
      tokens[sig[s + 2].tokIdx].value === '(' &&
      tokens[sig[s + 3].tokIdx].type === 'identifier' &&
      tokens[sig[s + 4].tokIdx].value === ')' &&
      tokens[sig[s + 5].tokIdx].value === 'if' &&
      tokens[sig[s + 6].tokIdx].value === tokens[sig[s + 3].tokIdx].value &&
      tokens[sig[s + 7].tokIdx].value === 'then'
    ) {
      const wrapperName = tokens[sig[s + 1].tokIdx].value;
      // Verify trap pattern follows after this wrapper (`:%d+:` in string)
      const tailText = src.slice(tokens[sig[s + 7].tokIdx].end);
      if (!tailText.includes(':%d+:') && !wrapperName.startsWith('obf_')) {
        continue;
      }

      // Walk tokens from `then` matching nested blocks (`if`, `while`, `for`, `function`, `repeat`, `do` vs `end`/`until`)
      let depth = 1; // already inside `if obf_arg then`
      let bodyStartChar = tokens[sig[s + 7].tokIdx].end;
      let bodyEndChar = -1;
      let expectDo = false;

      for (let k = s + 8; k < sig.length; k++) {
        const tv = tokens[sig[k].tokIdx].value;
        if (tv === 'for' || tv === 'while') {
          expectDo = true;
          depth++;
        } else if (tv === 'do') {
          if (expectDo) {
            expectDo = false;
          } else {
            depth++;
          }
        } else if (tv === 'if' || tv === 'function' || tv === 'repeat') {
          depth++;
        } else if (tv === 'else' && depth === 1) {
          bodyEndChar = tokens[sig[k].tokIdx].start;
          break;
        } else if (tv === 'end' || tv === 'until') {
          depth--;
          if (depth === 0) {
            bodyEndChar = tokens[sig[k].tokIdx].start;
            break;
          }
        }
      }

      if (bodyEndChar > bodyStartChar) {
        const innerBody = src.slice(bodyStartChar, bodyEndChar).trim();
        // Preserve comment banner if present in the source (such as LuaObfuscator ASCII art)
        const bannerMatches = src.match(/--\[\[[\s\S]*?\]\]--/g) || [];
        const uniqueBanners = Array.from(new Set(bannerMatches));
        const rebuilt = [
          '-- Anti-tamper bypassed: unwrapped line-1 pcall/line-number integrity trap',
          ...uniqueBanners,
          innerBody,
        ].join('\n');

        return {
          code: rebuilt,
          bypassed: true,
          wrapperName,
        };
      }
    }
  }

  return { code: src, bypassed: false };
}

/**
 * Evaluates LuaObfuscator repeating-key XOR string helper calls (`v7("\242...", "\122...")`) statically.
 */
function decodeXorHelperCalls(src: string): {
  code: string;
  constants: DecodedConstant[];
  replacedCount: number;
} {
  // Detect XOR helper function names: function <name>(p1, p2) ... bxor ... % #p2
  const candidateHelpers = new Set<string>();
  const helperRegex = /local\s+function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*[A-Za-z_]\w*\s*,\s*([A-Za-z_]\w*)\s*\)[\s\S]{0,650}?%\s*#\s*\2/g;
  let m: RegExpExecArray | null;
  while ((m = helperRegex.exec(src)) !== null) {
    candidateHelpers.add(m[1]);
  }
  if (candidateHelpers.size === 0) {
    // Fallback heuristic: `v7("...", "...")` with backslash escapes in both args
    const callFallback = /\b(v\d+)\(\s*"(?:\\.|[^"\\])*"\s*,\s*"(?:\\.|[^"\\])*"\s*\)/g;
    while ((m = callFallback.exec(src)) !== null) {
      if (m[0].includes('\\')) {
        candidateHelpers.add(m[1]);
      }
    }
  }

  if (candidateHelpers.size === 0) {
    return { code: src, constants: [], replacedCount: 0 };
  }

  const tokens = tokenizeLua(src);
  const sig: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tp = tokens[i].type;
    if (tp !== 'whitespace' && tp !== 'newline' && tp !== 'comment') {
      sig.push(i);
    }
  }

  const replacements: { start: number; end: number; replacement: string }[] = [];
  const constantsByValue = new Map<string, DecodedConstant>();
  let nextIdx = 1;
  let replacedCount = 0;

  for (let s = 0; s + 5 < sig.length; s++) {
    const fnTok = tokens[sig[s]];
    if (fnTok.type !== 'identifier' || !candidateHelpers.has(fnTok.value)) continue;
    // Skip `local function v7(` definition
    if (s > 0 && tokens[sig[s - 1]].value === 'function') continue;

    if (
      tokens[sig[s + 1]].value === '(' &&
      tokens[sig[s + 2]].type === 'string' &&
      tokens[sig[s + 3]].value === ',' &&
      tokens[sig[s + 4]].type === 'string' &&
      tokens[sig[s + 5]].value === ')'
    ) {
      const cipherBytes = parseLuaStringBytes(tokens[sig[s + 2]].value);
      const keyBytes = parseLuaStringBytes(tokens[sig[s + 4]].value);
      if (!cipherBytes || !keyBytes || keyBytes.length === 0) continue;

      const outBytes = new Uint8Array(cipherBytes.length);
      for (let k = 0; k < cipherBytes.length; k++) {
        // Lua loop: for i = 1, #v28 do keyIndex = 1 + (i % #v29) -> 0-based (k + 1) % keyLen
        outBytes[k] = (cipherBytes[k] ^ keyBytes[(k + 1) % keyBytes.length]) & 0xff;
      }

      const disp = bytesToDisplay(outBytes);
      const literal = formatLuaStringLiteral(disp.text, outBytes);

      replacements.push({
        start: fnTok.start,
        end: tokens[sig[s + 5]].end,
        replacement: literal,
      });

      const existing = constantsByValue.get(disp.text);
      if (existing) {
        existing.referenceCount++;
      } else {
        constantsByValue.set(disp.text, {
          index: nextIdx++,
          rawEncoded: `${fnTok.value}(${tokens[sig[s + 2]].value.slice(0, 28)}...)`,
          decodedValue: disp.text,
          encodingType: 'Runtime-XOR',
          isPrintable: disp.isPrintable,
          referenceCount: 1,
        });
      }
      replacedCount++;
    }
  }

  if (replacements.length === 0) {
    return { code: src, constants: [], replacedCount: 0 };
  }

  let rebuilt = '';
  let cursor = 0;
  for (const r of replacements) {
    rebuilt += src.slice(cursor, r.start) + r.replacement;
    cursor = r.end;
  }
  rebuilt += src.slice(cursor);

  return {
    code: rebuilt,
    constants: Array.from(constantsByValue.values()),
    replacedCount,
  };
}

/**
 * Extracts and decompresses `LOL!...` RLE bytecode containers used by LuaObfuscator.com / IronBrew2.
 */
function decompressLolPayload(lolString: string): Uint8Array | null {
  if (!lolString.startsWith('LOL!')) return null;
  const body = lolString.slice(4);
  const bytes: number[] = [];
  let repeatCount: number | null = null;

  for (let i = 0; i + 1 < body.length; i += 2) {
    const c1 = body[i];
    const c2 = body[i + 1];
    if (c2 === 'Q') {
      const n = parseInt(c1, 10);
      repeatCount = Number.isFinite(n) ? n : 1;
    } else {
      const byteVal = parseInt(c1 + c2, 16);
      if (!Number.isFinite(byteVal)) return null;
      if (repeatCount !== null) {
        for (let r = 0; r < repeatCount; r++) bytes.push(byteVal);
        repeatCount = null;
      } else {
        bytes.push(byteVal);
      }
    }
  }
  return new Uint8Array(bytes);
}

class BinaryReader {
  private pos = 0;
  private view: DataView;
  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  hasMore(n = 1): boolean {
    return this.pos + n <= this.buf.length;
  }
  u8(): number {
    if (!this.hasMore(1)) return 0;
    return this.buf[this.pos++];
  }
  u16(): number {
    if (!this.hasMore(2)) return 0;
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u32(): number {
    if (!this.hasMore(4)) return 0;
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
  f64(): number {
    if (!this.hasMore(8)) return 0;
    const v = this.view.getFloat64(this.pos, true);
    this.pos += 8;
    return v;
  }
  bytes(len: number): Uint8Array {
    if (len <= 0 || !this.hasMore(len)) return new Uint8Array(0);
    const slice = this.buf.slice(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }
}

function getBits(num: number, start1: number, end1?: number): number {
  if (end1 !== undefined) {
    const width = end1 - start1 + 1;
    const mask = (1 << width) - 1;
    return (num >>> (start1 - 1)) & mask;
  }
  return (num >>> (start1 - 1)) & 1;
}

/**
 * Parses a binary chunk from decompressed `LOL!` bytecode into nested prototypes.
 */
function parseLolProto(
  reader: BinaryReader,
  protoPath: string,
  tagMap: { boolTag: number; numTag: number; strTag: number },
  allConstantsOut: LolConstant[]
): LolProto {
  const numConsts = reader.u32();
  const constants: LolConstant[] = [];

  for (let i = 1; i <= numConsts && reader.hasMore(1); i++) {
    const tag = reader.u8();
    let item: LolConstant;
    if (tag === tagMap.boolTag) {
      const val = reader.u8() !== 0;
      item = {
        index: i,
        type: 'boolean',
        value: val,
        isPrintable: true,
        displayValue: String(val),
      };
    } else if (tag === tagMap.numTag) {
      const val = reader.f64();
      item = {
        index: i,
        type: 'number',
        value: val,
        isPrintable: true,
        displayValue: Number.isInteger(val) ? String(val) : String(val),
      };
    } else if (tag === tagMap.strTag) {
      const strLen = reader.u32();
      const rawBytes = reader.bytes(strLen);
      const disp = bytesToDisplay(rawBytes);
      item = {
        index: i,
        type: 'string',
        value: disp.text,
        rawBytes,
        isPrintable: disp.isPrintable,
        displayValue: disp.text,
      };
    } else {
      item = {
        index: i,
        type: 'boolean',
        value: false,
        isPrintable: true,
        displayValue: `<unknown-tag-${tag}>`,
      };
    }
    constants.push(item);
    allConstantsOut.push(item);
  }

  const numParams = reader.u8();
  const numInst = reader.u32();
  const instructions: LolInstruction[] = [];

  for (let pc = 1; pc <= numInst && reader.hasMore(1); pc++) {
    const flag = reader.u8();
    if (getBits(flag, 1) === 0) {
      const mode = getBits(flag, 2, 3);
      const kMask = getBits(flag, 4, 6);
      const op = reader.u16();
      const rawA = reader.u16();
      let rawB = 0;
      let rawC = 0;

      if (mode === 0) {
        rawB = reader.u16();
        rawC = reader.u16();
      } else if (mode === 1) {
        rawB = reader.u32();
      } else if (mode === 2) {
        rawB = reader.u32() - 65536;
      } else if (mode === 3) {
        rawB = reader.u32() - 65536;
        rawC = reader.u16();
      }

      const resolveConst = (idx1: number): LolConstant | null => {
        if (idx1 >= 1 && idx1 <= constants.length) return constants[idx1 - 1];
        return null;
      };

      const a = getBits(kMask, 1) === 1 ? (resolveConst(rawA) ?? rawA) : rawA;
      const b =
        getBits(kMask, 2) === 1
          ? (resolveConst(rawB) ?? rawB)
          : mode === 0 || mode === 1 || mode === 2 || mode === 3
            ? rawB
            : null;
      const c =
        getBits(kMask, 3) === 1
          ? (resolveConst(rawC) ?? rawC)
          : mode === 0 || mode === 3
            ? rawC
            : null;

      instructions.push({
        pc,
        flag,
        mode,
        kMask,
        op,
        a,
        b,
        c,
        rawA,
        rawB,
        rawC,
      });
    } else {
      instructions.push({
        pc,
        flag,
        mode: -1,
        kMask: 0,
        op: -1,
        a: 0,
        b: null,
        c: null,
        rawA: 0,
        rawB: 0,
        rawC: 0,
      });
    }
  }

  const numSubProtos = reader.u32();
  const subProtos: LolProto[] = [];
  for (let p = 0; p < numSubProtos && reader.hasMore(4); p++) {
    subProtos.push(parseLolProto(reader, `${protoPath}_${p}`, tagMap, allConstantsOut));
  }

  return {
    id: protoPath,
    numParams,
    constants,
    instructions,
    subProtos,
  };
}

/**
 * Collapses deterministic linear `FlatIdent_*` and numeric state-machine `while true do` blocks via luaparse AST.
 */
export function simplifyFlatIdentCFF(foldedCode: string): { code: string; collapsedCount: number } {
  let current = foldedCode;
  let totalCollapsed = 0;

  for (let pass = 0; pass < 12; pass++) {
    let ast: luaparse.Chunk;
    try {
      ast = luaparse.parse(current, { locations: true, ranges: true, comments: false, luaVersion: '5.3' });
    } catch {
      break;
    }

    interface Edit {
      start: number;
      end: number;
      text: string;
    }

    const edits: Edit[] = [];

    const extractStateCompare = (cond: luaparse.Expression): { varName: string; stateVal: number } | null => {
      if (cond.type !== 'BinaryExpression' || cond.operator !== '==') return null;
      const trySide = (
        idNode: luaparse.Expression,
        numNode: luaparse.Expression
      ): { varName: string; stateVal: number } | null => {
        if (idNode.type === 'Identifier' && numNode.type === 'NumericLiteral') {
          return { varName: idNode.name, stateVal: numNode.value };
        }
        return null;
      };
      return trySide(cond.left, cond.right) || trySide(cond.right, cond.left);
    };

    const containsIdentifier = (node: unknown, name: string): boolean => {
      if (!node || typeof node !== 'object') return false;
      if (Array.isArray(node)) return node.some((item) => containsIdentifier(item, name));
      const rec = node as Record<string, unknown>;
      if (rec.type === 'Identifier' && rec.name === name) return true;
      for (const [k, v] of Object.entries(rec)) {
        if (k === 'loc' || k === 'range') continue;
        if (containsIdentifier(v, name)) return true;
      }
      return false;
    };

    const tryCollapseStatements = (stmts: luaparse.Statement[]) => {
      for (let idx = 0; idx < stmts.length; idx++) {
        const stmt = stmts[idx];
        if (
          stmt.type === 'WhileStatement' &&
          stmt.condition.type === 'BooleanLiteral' &&
          stmt.condition.value === true &&
          stmt.body.length > 0 &&
          stmt.body.every((b) => b.type === 'IfStatement')
        ) {
          // Ensure every branch in the while loop tests `stateVar == constInt` with single clause
          const branches = new Map<number, luaparse.Statement[]>();
          let stateVar: string | null = null;
          let validShape = true;

          for (const ifStmt of stmt.body as luaparse.IfStatement[]) {
            if (ifStmt.clauses.length !== 1 || ifStmt.clauses[0].type !== 'IfClause') {
              validShape = false;
              break;
            }
            const cmp = extractStateCompare(ifStmt.clauses[0].condition);
            if (!cmp) {
              validShape = false;
              break;
            }
            if (stateVar === null) stateVar = cmp.varName;
            else if (stateVar !== cmp.varName) {
              validShape = false;
              break;
            }
            branches.set(cmp.stateVal, ifStmt.clauses[0].body);
          }

          if (!validShape || !stateVar || !stmt.range) continue;

          // Find most recent declaration/assignment of stateVar immediately before this while loop
          let initVal: number | null = null;
          let initStmtIdx = -1;
          for (let back = idx - 1; back >= 0; back--) {
            const prev = stmts[back];
            if (prev.type === 'LocalStatement') {
              const varIdx = prev.variables.findIndex((v) => v.name === stateVar);
              if (varIdx !== -1) {
                const initExpr = prev.init[varIdx];
                if (initExpr && initExpr.type === 'NumericLiteral') {
                  initVal = initExpr.value;
                  initStmtIdx = back;
                } else if (!initExpr) {
                  // Uninitialized `local stateVar;` shadows earlier value with nil!
                  initVal = null;
                }
                break;
              }
            } else if (prev.type === 'AssignmentStatement') {
              const varIdx = prev.variables.findIndex(
                (v) => v.type === 'Identifier' && v.name === stateVar
              );
              if (varIdx !== -1) {
                const initExpr = prev.init[varIdx];
                if (initExpr && initExpr.type === 'NumericLiteral') {
                  initVal = initExpr.value;
                  initStmtIdx = back;
                }
                break;
              }
            }
          }

          if (initVal === null) continue;

          // Trace acyclic deterministic execution path from initVal
          const visited = new Set<number>();
          let curState: number | null = initVal;
          const unwrappedSlices: string[] = [];
          let chainValid = true;

          while (curState !== null) {
            if (visited.has(curState) || visited.size > 20) {
              chainValid = false;
              break;
            }
            visited.add(curState);
            const branchBody = branches.get(curState);
            if (!branchBody || branchBody.length === 0) {
              chainValid = false;
              break;
            }

            // Copy statements from branchBody excluding trailing `stateVar = nextState` and `break`
            let nextState: number | null = null;
            let endedCleanly = false;
            const keptRanges: [number, number][] = [];

            for (let bIdx = 0; bIdx < branchBody.length; bIdx++) {
              const bs = branchBody[bIdx];
              const isLast = bIdx === branchBody.length - 1;
              const isSecondLastBreak =
                bIdx === branchBody.length - 2 && branchBody[bIdx + 1]?.type === 'BreakStatement';

              if (isLast && bs.type === 'BreakStatement') {
                endedCleanly = true;
                break;
              }

              if (isLast && bs.type === 'ReturnStatement') {
                if (containsIdentifier(bs, stateVar)) {
                  chainValid = false;
                  break;
                }
                if (bs.range) keptRanges.push(bs.range);
                endedCleanly = true;
                break;
              }

              if (
                (isLast || isSecondLastBreak) &&
                bs.type === 'AssignmentStatement' &&
                bs.variables.length === 1 &&
                bs.variables[0].type === 'Identifier' &&
                bs.variables[0].name === stateVar &&
                bs.init.length === 1 &&
                bs.init[0].type === 'NumericLiteral'
              ) {
                nextState = bs.init[0].value;
                if (isSecondLastBreak) bIdx++; // skip trailing break if any
                continue;
              }

              // Disallow nested/conditional references to stateVar
              if (containsIdentifier(bs, stateVar)) {
                chainValid = false;
                break;
              }
              if (bs.range) keptRanges.push(bs.range);
            }

            if (!chainValid) break;

            for (const [rs, re] of keptRanges) {
              unwrappedSlices.push(current.slice(rs, re));
            }

            if (endedCleanly) {
              curState = null;
            } else if (nextState !== null) {
              curState = nextState;
            } else {
              chainValid = false;
              break;
            }
          }

          if (chainValid && unwrappedSlices.length > 0) {
            // Check if stateVar is used anywhere else in remaining stmts after the while loop
            const usedAfter = stmts.slice(idx + 1).some((s) => containsIdentifier(s, stateVar!));
            if (!usedAfter && initStmtIdx !== -1) {
              const initStmt = stmts[initStmtIdx];
              if (
                initStmt.type === 'LocalStatement' &&
                initStmt.variables.length === 1 &&
                initStmt.range
              ) {
                edits.push({ start: initStmt.range[0], end: initStmt.range[1], text: '' });
              }
            }
            edits.push({
              start: stmt.range[0],
              end: stmt.range[1],
              text: unwrappedSlices.join('\n'),
            });
            totalCollapsed++;
          }
        }
      }
    };

    const walk = (node: unknown) => {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) {
        for (const item of node) walk(item);
        return;
      }
      const rec = node as Record<string, unknown>;
      if (Array.isArray(rec.body)) {
        tryCollapseStatements(rec.body as luaparse.Statement[]);
      }
      for (const [k, v] of Object.entries(rec)) {
        if (k === 'loc' || k === 'range') continue;
        walk(v);
      }
    };

    walk(ast);

    if (edits.length === 0) break;

    // Sort non-overlapping edits; drop inner edits nested inside outer edits for this pass
    edits.sort((a, b) => a.start - b.start || b.end - a.end);
    const nonOverlapping: Edit[] = [];
    let lastEnd = -1;
    for (const ed of edits) {
      if (ed.start >= lastEnd) {
        nonOverlapping.push(ed);
        lastEnd = ed.end;
      }
    }

    let next = '';
    let cursor = 0;
    for (const ed of nonOverlapping) {
      next += current.slice(cursor, ed.start) + ed.text;
      cursor = ed.end;
    }
    next += current.slice(cursor);
    current = next;
  }

  return {
    code: current,
    collapsedCount: totalCollapsed,
  };
}

/**
 * Classifies each VM opcode integer (`v115`) by inspecting the folded interpreter dispatch AST.
 */
function inferOpcodeSemanticsFromInterpreter(
  foldedInterpreterCode: string,
  usedOpcodes: Set<number>
): Map<number, string> {
  const map = new Map<number, string>();
  let ast: luaparse.Chunk;
  try {
    ast = luaparse.parse(foldedInterpreterCode, { luaVersion: '5.3' });
  } catch {
    return map;
  }

  // Locate interpreter function `local function v45(v84, v85, v86)` & main VM dispatch IfStatement
  let dispatchIf: luaparse.IfStatement | null = null;
  let opVar = 'v115';
  let regsVar = 'v112';
  let instVar = 'v114';
  let envVar = 'v86';
  let upvVar = 'v85';
  let pcVar = 'v106';
  let protosVar = 'v103';
  let vmClosureName = 'v45';

  // Collect all candidate `(opVar, instVar)` where `<opVar> = <instVar>[1]` appears inside a `while true do`
  const opCandidates = new Map<string, string>(); // opVar -> instVar
  const findOpAssign = (node: unknown) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) findOpAssign(item);
      return;
    }
    const rec = node as Record<string, unknown>;
    if (rec.type === 'WhileStatement' && (rec.condition as luaparse.BooleanLiteral)?.value === true) {
      const scanInner = (inner: unknown) => {
        if (!inner || typeof inner !== 'object') return;
        if (Array.isArray(inner)) {
          for (const it of inner) scanInner(it);
          return;
        }
        const r = inner as Record<string, unknown>;
        if (
          r.type === 'AssignmentStatement' &&
          Array.isArray(r.variables) &&
          r.variables.length === 1 &&
          (r.variables[0] as luaparse.Identifier).type === 'Identifier' &&
          Array.isArray(r.init) &&
          (r.init[0] as luaparse.IndexExpression)?.type === 'IndexExpression'
        ) {
          const idxExpr = r.init[0] as luaparse.IndexExpression;
          if (idxExpr.base.type === 'Identifier' && idxExpr.index.type === 'NumericLiteral' && idxExpr.index.value === 1) {
            const candidateOp = (r.variables[0] as luaparse.Identifier).name;
            if (!opCandidates.has(candidateOp)) {
              opCandidates.set(candidateOp, idxExpr.base.name);
            }
          }
        }
        for (const [k, v] of Object.entries(r)) {
          if (k === 'loc' || k === 'range') continue;
          scanInner(v);
        }
      };
      scanInner(rec.body);
    }
    for (const [k, v] of Object.entries(rec)) {
      if (k === 'loc' || k === 'range') continue;
      findOpAssign(v);
    }
  };
  findOpAssign(ast);

  const countBranches = (n: unknown): number => {
    if (!n || typeof n !== 'object') return 0;
    if (Array.isArray(n)) return n.reduce((acc, it) => acc + countBranches(it), 0);
    const r = n as Record<string, unknown>;
    let c = r.type === 'IfClause' || r.type === 'ElseifClause' ? 1 : 0;
    for (const [k, v] of Object.entries(r)) {
      if (k === 'loc' || k === 'range') continue;
      c += countBranches(v);
    }
    return c;
  };

  let bestDispatchSize = 0;
  let enclosingParams: string[] = [];

  const findDispatchLoop = (node: unknown, fnStack: luaparse.FunctionDeclaration[]) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) findDispatchLoop(item, fnStack);
      return;
    }
    const rec = node as Record<string, unknown>;
    const nextStack =
      rec.type === 'FunctionDeclaration' ? [...fnStack, rec as unknown as luaparse.FunctionDeclaration] : fnStack;

    if (rec.type === 'IfStatement' && Array.isArray(rec.clauses) && rec.clauses.length >= 1) {
      const firstCond = (rec.clauses[0] as luaparse.IfClause).condition;
      if (firstCond && firstCond.type === 'BinaryExpression') {
        const leftCand =
          firstCond.left.type === 'Identifier' && opCandidates.has(firstCond.left.name)
            ? firstCond.left.name
            : null;
        const rightCand =
          firstCond.right.type === 'Identifier' && opCandidates.has(firstCond.right.name)
            ? firstCond.right.name
            : null;
        const matchedOp = leftCand ?? rightCand;
        if (matchedOp) {
          const size = countBranches(rec);
          if (size > bestDispatchSize) {
            bestDispatchSize = size;
            dispatchIf = rec as unknown as luaparse.IfStatement;
            opVar = matchedOp;
            instVar = opCandidates.get(matchedOp)!;
            for (let f = nextStack.length - 1; f >= 0; f--) {
              const fn = nextStack[f];
              if (fn.parameters.length === 3 && fn.parameters.every((p) => p.type === 'Identifier')) {
                enclosingParams = fn.parameters.map((p) => (p as luaparse.Identifier).name);
                if (fn.identifier?.type === 'Identifier') {
                  vmClosureName = fn.identifier.name;
                }
                break;
              }
            }
          }
        }
      }
    }

    for (const [k, v] of Object.entries(rec)) {
      if (k === 'loc' || k === 'range') continue;
      findDispatchLoop(v, nextStack);
    }
  };

  findDispatchLoop(ast, []);
  if (!dispatchIf) return map;

  if (enclosingParams.length === 3) {
    upvVar = enclosingParams[1];
    envVar = enclosingParams[2];
  }

  const evalOpCond = (cond: luaparse.Expression, op: number): boolean | null => {
    if (cond.type !== 'BinaryExpression') return null;
    const isOpLeft = cond.left.type === 'Identifier' && cond.left.name === opVar;
    const isOpRight = cond.right.type === 'Identifier' && cond.right.name === opVar;
    if (isOpLeft && cond.right.type === 'NumericLiteral') {
      const n = cond.right.value;
      if (cond.operator === '<=') return op <= n;
      if (cond.operator === '<') return op < n;
      if (cond.operator === '>=') return op >= n;
      if (cond.operator === '>') return op > n;
      if (cond.operator === '==') return op === n;
      if (cond.operator === '~=') return op !== n;
    }
    if (isOpRight && cond.left.type === 'NumericLiteral') {
      const n = cond.left.value;
      if (cond.operator === '<=') return n <= op;
      if (cond.operator === '<') return n < op;
      if (cond.operator === '>=') return n >= op;
      if (cond.operator === '>') return n > op;
      if (cond.operator === '==') return n === op;
      if (cond.operator === '~=') return n !== op;
    }
    return null;
  };

  const findLeafForOp = (stmts: luaparse.Statement[], op: number): luaparse.Statement[] => {
    if (stmts.length === 1 && stmts[0].type === 'IfStatement') {
      const ifS = stmts[0];
      let matchedAny = false;
      for (const cl of ifS.clauses) {
        if (cl.type === 'ElseClause') {
          return findLeafForOp(cl.body, op);
        }
        const ev = evalOpCond(cl.condition, op);
        if (ev === null) {
          // Not an opcode binary-search branch (this is an instruction's own runtime `if`!)
          return stmts;
        }
        matchedAny = true;
        if (ev === true) {
          return findLeafForOp(cl.body, op);
        }
      }
      if (matchedAny) return [];
    }
    return stmts;
  };

  // Detect actual register/upval/env/pc/protos variable names from handler leaf shapes or outer function
  const textOfAstSlice = (stmts: luaparse.Statement[]): string => {
    // Compact structural serialization of statements
    const ser = (n: unknown): string => {
      if (!n || typeof n !== 'object') return '';
      if (Array.isArray(n)) return n.map(ser).join(' ');
      const r = n as Record<string, unknown>;
      switch (r.type) {
        case 'Identifier':
          return String(r.name);
        case 'NumericLiteral':
        case 'BooleanLiteral':
          return String(r.value);
        case 'StringLiteral':
          return JSON.stringify(r.raw ?? '');
        case 'NilLiteral':
          return 'nil';
        case 'AssignmentStatement':
          return `${ser(r.variables)}=${ser(r.init)}`;
        case 'LocalStatement':
          return `local ${ser(r.variables)}=${ser(r.init)}`;
        case 'IndexExpression':
          return `${ser(r.base)}[${ser(r.index)}]`;
        case 'BinaryExpression':
          return `(${ser(r.left)}${r.operator}${ser(r.right)})`;
        case 'UnaryExpression':
          return `${r.operator}(${ser(r.argument)})`;
        case 'CallExpression':
          return `${ser(r.base)}(${ser(r.arguments)})`;
        case 'CallStatement':
          return ser(r.expression);
        case 'TableConstructorExpression':
          return `{${ser(r.fields)}}`;
        case 'ReturnStatement':
          return `return ${ser(r.arguments)}`;
        case 'ForNumericStatement':
          return `for ${ser(r.variable)}=${ser(r.start)},${ser(r.end)} do ${ser(r.body)} end`;
        case 'IfStatement':
          return (r.clauses as unknown[]).map(ser).join(' ');
        case 'IfClause':
        case 'ElseifClause':
          return `if ${ser(r.condition)} then ${ser(r.body)}`;
        case 'ElseClause':
          return `else ${ser(r.body)}`;
        case 'DoStatement':
          return ser(r.body);
        default:
          return Object.values(r).map(ser).join(' ');
      }
    };
    return stmts.map(ser).join('; ');
  };

  // Detect regsVar, pcVar, protosVar cleanly (keeping AST-derived envVar & upvVar unless missing)
  const regsMatch = foldedInterpreterCode.match(
    new RegExp(`(v\\d+)\\[${instVar}\\[2\\]\\]\\s*=\\s*\\{\\}`)
  );
  if (regsMatch) regsVar = regsMatch[1];

  if (enclosingParams.length !== 3) {
    const envMatch = foldedInterpreterCode.match(
      new RegExp(`${regsVar}\\[${instVar}\\[2\\]\\]\\s*=\\s*(v\\d+)\\[${instVar}\\[3\\]\\](?!\\[)`)
    );
    if (envMatch && envMatch[1] !== regsVar) envVar = envMatch[1];
  }

  const pcMatch = foldedInterpreterCode.match(
    new RegExp(`(v\\d+)\\s*=\\s*${instVar}\\[3\\]`)
  );
  if (pcMatch) pcVar = pcMatch[1];
  const protosMatch = foldedInterpreterCode.match(
    new RegExp(`(v\\d+)\\[${instVar}\\[3\\]\\],\\s*nil`)
  );
  if (protosMatch) protosVar = protosMatch[1];

  for (const op of usedOpcodes) {
    if (op < 0) continue;
    const leaf = findLeafForOp([dispatchIf], op);
    if (leaf.length === 0) continue;
    const s = textOfAstSlice(leaf);

    // Classify exact VM semantics
    if (s.includes(protosVar) && (s.includes(`${vmClosureName}(`) || s.includes('__index') || s.includes('33'))) {
      map.set(op, 'CLOSURE');
    } else if (s.includes(`${regsVar}[${instVar}[2]]={}`) || s.includes(`${regsVar}[${instVar}[2]]= {}`)) {
      map.set(op, 'NEWTABLE');
    } else if (s.startsWith('for ') && s.includes('=nil')) {
      map.set(op, 'LOADNIL');
    } else if (s.includes(`return `) && !s.includes('(')) {
      map.set(op, 'RETURN');
    } else if (s.includes(`return `)) {
      if (s.includes('..') || s.includes(`${regsVar}[`)) {
        map.set(op, s.includes('(') ? 'TAILCALL' : 'RETURN');
      } else {
        map.set(op, 'RETURN');
      }
    } else if (s.includes(`${regsVar}[${instVar}[2]]=${envVar}[${instVar}[3]]`)) {
      map.set(op, 'GETGLOBAL');
    } else if (s.includes(`${envVar}[${instVar}[3]]=${regsVar}[${instVar}[2]]`)) {
      map.set(op, 'SETGLOBAL');
    } else if (s.includes(`${regsVar}[${instVar}[2]]=${upvVar}[${instVar}[3]]`)) {
      map.set(op, 'GETUPVAL');
    } else if (s.includes(`${upvVar}[${instVar}[3]]=${regsVar}[${instVar}[2]]`)) {
      map.set(op, 'SETUPVAL');
    } else if (s.includes(`${regsVar}[${instVar}[2]]=${instVar}[3]~=0`)) {
      map.set(op, s.includes(`${pcVar}=`) ? 'LOADBOOL_SKIP' : 'LOADBOOL');
    } else if (s.includes(`${regsVar}[${instVar}[2]]=${instVar}[3]`)) {
      map.set(op, 'LOADK');
    } else if (s === `${regsVar}[${instVar}[2]]=${regsVar}[${instVar}[3]]`) {
      map.set(op, 'MOVE');
    } else if (s.includes(`${regsVar}[${instVar}[2]]=${regsVar}[${instVar}[3]][`)) {
      map.set(op, 'GETTABLE');
    } else if (s.includes(`${regsVar}[${instVar}[2]][`)) {
      map.set(op, 'SETTABLE');
    } else if (s.includes(`=(${regsVar}[`) && s.includes(`+${regsVar}[`)) {
      map.set(op, 'ADD');
    } else if (s.includes(`+${instVar}[4]`) || s.includes(`${instVar}[3]+`)) {
      map.set(op, 'ADD');
    } else if (s.includes(`-${regsVar}[`) || s.includes(`-${instVar}[4]`)) {
      if (s.includes(`+`) && s.includes(`>0`)) {
        map.set(op, 'FORLOOP');
      } else {
        map.set(op, 'SUB');
      }
    } else if (s.includes(`*${regsVar}[`) || s.includes(`*${instVar}[4]`)) {
      if (s.includes('50')) map.set(op, 'SETLIST');
      else map.set(op, 'MUL');
    } else if (s.includes(`/${regsVar}[`) || s.includes(`/${instVar}[4]`)) {
      map.set(op, 'DIV');
    } else if (s.includes(`%${regsVar}[`) || s.includes(`%${instVar}[4]`)) {
      map.set(op, 'MOD');
    } else if (s.includes(`^`)) {
      map.set(op, 'POW');
    } else if (s.includes('#(') || s.includes(`=#${regsVar}`)) {
      map.set(op, 'LEN');
    } else if (s.includes('..')) {
      map.set(op, 'CONCAT');
    } else if (s.includes(`==`) && s.includes(`${pcVar}=`)) {
      map.set(op, 'EQ');
    } else if (s.includes(`~=`) && s.includes(`${pcVar}=`)) {
      map.set(op, 'NEQ');
    } else if (s.includes(`<`) && s.includes(`${pcVar}=`)) {
      map.set(op, 'LT');
    } else if (s.includes(`<=`) && s.includes(`${pcVar}=`)) {
      map.set(op, 'LE');
    } else if (s.includes(`not(`) && s.includes(`${pcVar}=`)) {
      map.set(op, 'TEST_NOT');
    } else if (s.includes(`if ${regsVar}[`) && s.includes(`${pcVar}=`)) {
      map.set(op, 'TEST');
    } else if (s.includes(`${pcVar}=${instVar}[3]`)) {
      if (s.includes(`-`)) map.set(op, 'FORPREP');
      else map.set(op, 'JMP');
    } else if (s.includes('(') && s.includes(`${instVar}[2]`)) {
      if (s.includes('+2')) map.set(op, 'TFORLOOP');
      else map.set(op, 'CALL');
    } else if (s.includes('v108[')) {
      map.set(op, 'VARARG');
    } else if (s.includes('50')) {
      map.set(op, 'SETLIST');
    } else {
      map.set(op, `OP_${op}`);
    }
  }

  return map;
}

function fmtConst(c: LolConstant): string {
  if (c.type === 'string') {
    return formatLuaStringLiteral(c.displayValue, c.rawBytes);
  }
  return c.displayValue;
}

function fmtOperand(op: number | LolConstant | null, prefix = 'r'): string {
  if (op === null) return '';
  if (typeof op === 'number') return `${prefix}${op}`;
  return fmtConst(op);
}

/**
 * Generates lifted pseudo-Lua + annotated instruction disassembly for a parsed LOL! prototype tree.
 */
function renderLolProto(
  proto: LolProto,
  opcodeNames: Map<number, string>,
  indentLevel = 0
): { luaLines: string[]; disasmLines: string[] } {
  const pad = '  '.repeat(indentLevel);
  const luaLines: string[] = [];
  const disasmLines: string[] = [];

  const params = Array.from({ length: proto.numParams }, (_, i) => `arg${i}`).join(', ');
  if (proto.id === 'main') {
    luaLines.push(`${pad}-- Unpacked Main Chunk (${proto.constants.length} constants, ${proto.instructions.length} instructions)`);
  } else {
    luaLines.push(`${pad}local function fn_${proto.id}(${params})`);
  }

  // Emit up to 40 key string/number constants as helpful header reference inside main
  if (proto.id === 'main' && proto.constants.length > 0) {
    const interesting = proto.constants
      .filter((c) => c.type !== 'string' || c.isPrintable)
      .slice(0, 24)
      .map((c) => `[${c.index}]=${fmtConst(c)}`);
    if (interesting.length > 0) {
      luaLines.push(`${pad}-- Constants: ${interesting.join(', ')}${proto.constants.length > 24 ? ' ...' : ''}`);
    }
  }

  disasmLines.push(`${pad}[proto ${proto.id}] params=${proto.numParams} consts=${proto.constants.length} insts=${proto.instructions.length}`);

  const regNames = new Map<number, string>();
  for (let i = 0; i < proto.numParams; i++) regNames.set(i, `arg${i}`);
  const rName = (idx: number) => regNames.get(idx) ?? `r${idx}`;
  const argStr = (op: number | LolConstant | null): string => {
    if (op === null) return 'nil';
    if (typeof op === 'number') return rName(op);
    return fmtConst(op);
  };

  // Pre-render nested child protos map
  const childOutputs = new Map<number, { luaLines: string[]; disasmLines: string[] }>();
  for (let i = 0; i < proto.subProtos.length; i++) {
    childOutputs.set(i, renderLolProto(proto.subProtos[i], opcodeNames, indentLevel + 1));
  }

  const insts = proto.instructions;
  for (let idx = 0; idx < insts.length; idx++) {
    const inst = insts[idx];
    const sem = opcodeNames.get(inst.op) ?? `OP_${inst.op}`;
    inst.semanticOp = sem;

    const aStr = fmtOperand(inst.a);
    const bStr = fmtOperand(inst.b, '');
    const cStr = fmtOperand(inst.c, '');
    disasmLines.push(
      `${pad}  ${String(inst.pc).padStart(4, '0')}  ${sem.padEnd(12, ' ')}  A=${aStr} B=${bStr} C=${cStr}`
    );

    const innerPad = proto.id === 'main' ? pad : pad + '  ';

    switch (sem) {
      case 'GETGLOBAL': {
        const gName = typeof inst.b === 'object' && inst.b !== null ? String(inst.b.value) : `G[${inst.rawB}]`;
        if (typeof inst.a === 'number') {
          regNames.set(inst.a, gName.replace(/[^A-Za-z0-9_]/g, '_') || `r${inst.a}`);
          luaLines.push(`${innerPad}local ${rName(inst.a)} = _G[${fmtOperand(inst.b)}]`);
        }
        break;
      }
      case 'SETGLOBAL': {
        luaLines.push(`${innerPad}_G[${fmtOperand(inst.b)}] = ${argStr(inst.a)}`);
        break;
      }
      case 'GETUPVAL': {
        luaLines.push(`${innerPad}${rName(inst.rawA)} = upval_${inst.rawB}`);
        break;
      }
      case 'SETUPVAL': {
        luaLines.push(`${innerPad}upval_${inst.rawB} = ${rName(inst.rawA)}`);
        break;
      }
      case 'LOADK': {
        luaLines.push(`${innerPad}${rName(inst.rawA)} = ${argStr(inst.b)}`);
        break;
      }
      case 'LOADBOOL':
      case 'LOADBOOL_SKIP': {
        luaLines.push(`${innerPad}${rName(inst.rawA)} = ${inst.rawB !== 0 ? 'true' : 'false'}${sem === 'LOADBOOL_SKIP' ? ' -- skip next' : ''}`);
        break;
      }
      case 'LOADNIL': {
        luaLines.push(`${innerPad}for r = ${inst.rawA}, ${inst.rawB} do reg[r] = nil end`);
        break;
      }
      case 'MOVE': {
        luaLines.push(`${innerPad}${rName(inst.rawA)} = ${rName(inst.rawB)}`);
        break;
      }
      case 'NEWTABLE': {
        luaLines.push(`${innerPad}local ${rName(inst.rawA)} = {}`);
        break;
      }
      case 'GETTABLE': {
        const keyExpr =
          typeof inst.c === 'object' && inst.c !== null
            ? typeof inst.c.value === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(inst.c.value)
              ? `.${inst.c.value}`
              : `[${fmtConst(inst.c)}]`
            : `[${rName(inst.rawC)}]`;
        luaLines.push(`${innerPad}${rName(inst.rawA)} = ${rName(inst.rawB)}${keyExpr}`);
        break;
      }
      case 'SETTABLE': {
        const keyExpr =
          typeof inst.b === 'object' && inst.b !== null
            ? typeof inst.b.value === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(inst.b.value)
              ? `.${inst.b.value}`
              : `[${fmtConst(inst.b)}]`
            : `[${rName(inst.rawB)}]`;
        luaLines.push(`${innerPad}${rName(inst.rawA)}${keyExpr} = ${argStr(inst.c)}`);
        break;
      }
      case 'ADD':
      case 'SUB':
      case 'MUL':
      case 'DIV':
      case 'MOD':
      case 'POW': {
        const opSym = { ADD: '+', SUB: '-', MUL: '*', DIV: '/', MOD: '%', POW: '^' }[sem];
        luaLines.push(`${innerPad}${rName(inst.rawA)} = ${argStr(inst.b)} ${opSym} ${argStr(inst.c)}`);
        break;
      }
      case 'CONCAT': {
        const parts: string[] = [];
        for (let r = inst.rawB; r <= inst.rawC; r++) parts.push(rName(r));
        luaLines.push(`${innerPad}${rName(inst.rawA)} = ${parts.join(' .. ') || rName(inst.rawB)}`);
        break;
      }
      case 'LEN': {
        luaLines.push(`${innerPad}${rName(inst.rawA)} = #${rName(inst.rawB)}`);
        break;
      }
      case 'CALL': {
        const args: string[] = [];
        if (inst.rawB > 1) {
          for (let r = inst.rawA + 1; r < inst.rawA + inst.rawB; r++) args.push(rName(r));
        } else if (inst.rawB === 0) {
          args.push(`...top(${rName(inst.rawA + 1)})`);
        }
        const lhs =
          inst.rawC === 1
            ? ''
            : inst.rawC === 2
              ? `${rName(inst.rawA)} = `
              : inst.rawC > 2
                ? `${Array.from({ length: inst.rawC - 1 }, (_, k) => rName(inst.rawA + k)).join(', ')} = `
                : `${rName(inst.rawA)} = `;
        luaLines.push(`${innerPad}${lhs}${rName(inst.rawA)}(${args.join(', ')})`);
        break;
      }
      case 'TAILCALL': {
        const args: string[] = [];
        for (let r = inst.rawA + 1; r < inst.rawA + Math.max(inst.rawB, 1); r++) args.push(rName(r));
        luaLines.push(`${innerPad}return ${rName(inst.rawA)}(${args.join(', ')})`);
        break;
      }
      case 'RETURN': {
        if (inst.rawB === 1) {
          luaLines.push(`${innerPad}return`);
        } else if (inst.rawB === 0) {
          luaLines.push(`${innerPad}return ${rName(inst.rawA)} -- to top`);
        } else {
          const rets = Array.from({ length: Math.max(1, inst.rawB - 1) }, (_, k) => rName(inst.rawA + k));
          luaLines.push(`${innerPad}return ${rets.join(', ')}`);
        }
        break;
      }
      case 'JMP': {
        luaLines.push(`${innerPad}-- jump -> pc ${inst.rawB}`);
        break;
      }
      case 'FORPREP': {
        luaLines.push(`${innerPad}-- for loop prep r${inst.rawA} -> pc ${inst.rawB}`);
        break;
      }
      case 'FORLOOP': {
        luaLines.push(`${innerPad}-- for loop step r${inst.rawA} -> pc ${inst.rawB}`);
        break;
      }
      case 'TFORLOOP': {
        luaLines.push(`${innerPad}-- generic for iterator r${inst.rawA} -> pc ${inst.rawB}`);
        break;
      }
      case 'EQ':
      case 'NEQ':
      case 'LT':
      case 'LE': {
        const cmpSym = { EQ: '==', NEQ: '~=', LT: '<', LE: '<=' }[sem];
        luaLines.push(`${innerPad}if ${argStr(inst.a)} ${cmpSym} ${argStr(inst.c)} then -- branch pc ${inst.rawB}`);
        break;
      }
      case 'TEST':
      case 'TEST_NOT': {
        luaLines.push(`${innerPad}if ${sem === 'TEST_NOT' ? 'not ' : ''}${rName(inst.rawA)} then -- branch pc ${inst.rawB}`);
        break;
      }
      case 'SETLIST': {
        luaLines.push(`${innerPad}-- setlist ${rName(inst.rawA)} block ${inst.rawC}`);
        break;
      }
      case 'CLOSURE': {
        const childIdx = inst.rawB;
        const childRendered = childOutputs.get(childIdx);
        if (childRendered) {
          luaLines.push(...childRendered.luaLines);
          disasmLines.push(...childRendered.disasmLines);
          luaLines.push(`${innerPad}${rName(inst.rawA)} = fn_${proto.subProtos[childIdx].id}`);
        } else {
          luaLines.push(`${innerPad}${rName(inst.rawA)} = <closure proto_${childIdx}>`);
        }
        // Skip pseudo-instructions encoding upvalues immediately following CLOSURE
        const upCount = inst.rawC || 0;
        for (let u = 0; u < upCount && idx + 1 < insts.length; u++) {
          idx++;
          const uInst = insts[idx];
          uInst.upvalueNote = `upval[${u}] = ${uInst.op === 33 ? 'local' : 'upval'}(${uInst.rawB})`;
          disasmLines.push(`${pad}  ${String(uInst.pc).padStart(4, '0')}  UPVALUE       ${uInst.upvalueNote}`);
        }
        break;
      }
      default: {
        luaLines.push(`${innerPad}-- ${sem} A=${aStr} B=${bStr} C=${cStr}`);
      }
    }
  }

  if (proto.id !== 'main') {
    luaLines.push(`${pad}end`);
  }

  return { luaLines, disasmLines };
}

/**
 * Unpacks a LuaObfuscator.com `LOL!...` payload statically, inferring VM opcodes from the interpreter loop.
 */
export function unpackLolBytecode(foldedCode: string): LolUnpackResult | null {
  // Find `LOL!...` string literal
  const lolMatch = foldedCode.match(/"(LOL![0-9A-Za-z]+)"/);
  if (!lolMatch) return null;

  const bytes = decompressLolPayload(lolMatch[1]);
  if (!bytes || bytes.length < 8) return null;

  // Detect constant type tags in v44() if present, else standard LuaObfuscator tags (1=bool, 2=double, 3=string)
  const tagMap = { boolTag: 1, numTag: 2, strTag: 3 };

  const reader = new BinaryReader(bytes);
  const allConstants: LolConstant[] = [];
  const rootProto = parseLolProto(reader, 'main', tagMap, allConstants);

  // Collect all used opcodes & total counts
  const usedOpcodes = new Set<number>();
  let totalProtos = 0;
  let totalInstructions = 0;
  const walkProto = (p: LolProto) => {
    totalProtos++;
    totalInstructions += p.instructions.length;
    for (let i = 0; i < p.instructions.length; i++) {
      const ins = p.instructions[i];
      if (ins.op >= 0) usedOpcodes.add(ins.op);
    }
    for (const sp of p.subProtos) walkProto(sp);
  };
  walkProto(rootProto);

  const opcodeNames = inferOpcodeSemanticsFromInterpreter(foldedCode, usedOpcodes);
  const rendered = renderLolProto(rootProto, opcodeNames, 0);

  return {
    rootProto,
    totalProtos,
    totalInstructions,
    allConstants,
    opcodeNames,
    disassembly: rendered.disasmLines.join('\n'),
    reconstructedLua: rendered.luaLines.join('\n'),
  };
}

/**
 * Full static Stage 2 + Stage 3 preparation for LuaObfuscator.com scripts (Chaotic Good & Chaotic Evil).
 */
export function resolveLuaObfuscatorStrings(rawSource: string): LuaObfuscatorConstantDecodeResult {
  // 1. Bypass line-1 integrity trap (`Chaotic Evil`) if present
  const trapResult = unwrapLineOneAntiTamper(rawSource);
  const working = trapResult.code;

  // 2. Decode repeating-key XOR helper calls (`v7("...", "...")`)
  const xorResult = decodeXorHelperCalls(working);

  // 3. Fold constant arithmetic to expose clean VM opcode tables and FlatIdent transitions,
  //    and also statically unpack LOL! bytecode constants so they appear in the string pool!
  const foldedForOpcodes = foldLuaConstants(xorResult.code);
  const cffCheck = simplifyFlatIdentCFF(foldedForOpcodes.code);
  const hasCFF = cffCheck.collapsedCount > 0 || /FlatIdent_[0-9A-Fa-f]+/.test(rawSource);

  const lolInfo = unpackLolBytecode(cffCheck.code);

  const allConstants: DecodedConstant[] = [...xorResult.constants];
  let idxOffset = allConstants.length + 1;

  if (lolInfo) {
    const seenLolStrings = new Set<string>();
    for (const c of lolInfo.allConstants) {
      if (c.type === 'string') {
        const key = `${c.isPrintable ? 'P' : 'B'}:${c.displayValue}`;
        if (seenLolStrings.has(key)) continue;
        seenLolStrings.add(key);
        allConstants.push({
          index: idxOffset++,
          rawEncoded: `LOL!#const[${c.index}]`,
          decodedValue: c.displayValue,
          encodingType: 'LOL-Bytecode',
          isPrintable: c.isPrintable,
          referenceCount: 1,
        });
      }
    }
  }

  let detectedSignature = 'LuaObfuscator (Alpha 0.10.9)';
  if (trapResult.bypassed && hasCFF) {
    detectedSignature = 'LuaObfuscator (Chaotic Evil · Integrity + CFF + LOL!)';
  } else if (trapResult.bypassed) {
    detectedSignature = 'LuaObfuscator (Integrity Protected + LOL!)';
  } else if (hasCFF) {
    detectedSignature = 'LuaObfuscator (FlatIdent CFF + LOL!)';
  } else if (lolInfo) {
    detectedSignature = 'LuaObfuscator (Chaotic Good · LOL! VM)';
  }

  const headerLines = [
    `-- Signature: ${detectedSignature}`,
    trapResult.bypassed
      ? `-- Anti-tamper wrapper "${trapResult.wrapperName ?? 'obf_wrapperfunc'}" unwrapped`
      : '-- Direct VM payload (no line-1 anti-tamper guard)',
    `-- Decoded ${xorResult.replacedCount} XOR string call(s)${
      lolInfo
        ? ` & ${lolInfo.allConstants.length} LOL! bytecode constant(s) across ${lolInfo.totalProtos} proto(s)`
        : ''
    }`,
    '',
  ];

  if (lolInfo) {
    const constSummary = lolInfo.allConstants
      .filter((c) => c.type !== 'string' || c.isPrintable)
      .slice(0, 40)
      .map((c) => `  [${c.index}] (${c.type}) ${fmtConst(c)}`);
    if (constSummary.length > 0) {
      headerLines.push('-- Extracted LOL! Bytecode Constant Pool:');
      headerLines.push(...constSummary.map((l) => `-- ${l}`));
      if (lolInfo.allConstants.length > 40) {
        headerLines.push(`-- ... (+${lolInfo.allConstants.length - 40} more constants in inspector)`);
      }
      headerLines.push('');
    }
  }

  const formattedBody = beautifyLua(xorResult.code).code;

  return {
    code: headerLines.join('\n') + formattedBody,
    constants: allConstants,
    replacedCallsCount: xorResult.replacedCount + (lolInfo?.allConstants.length ?? 0),
    xorReplacedCount: xorResult.replacedCount,
    detectedSignature,
    hasVM: Boolean(lolInfo) || /LOL!/.test(rawSource),
    hasControlFlowFlattening: hasCFF,
    antiTamperBypassed: trapResult.bypassed,
    lolInfo,
  };
}
