import * as fengariNs from 'fengari-web';
import luaparse from 'luaparse';
import { DecodedConstant, ObfuscatorProfileId } from '../types/deobfuscator';
import { isHerculesSource } from './herculesDecoder';
import { beautifyLua, desugarLuauSyntax, tokenizeLua } from './luaLexer';
import { detectMoonVeilVersion, isMoonVeilSource } from './moonveilDecoder';
import { formatLuaStringLiteral, tryEvalLuaMathExpr } from './prometheusDecoder';

const fengari = ((fengariNs as unknown as { lua?: unknown; default?: typeof fengariNs }).lua
  ? fengariNs
  : (fengariNs as unknown as { default: typeof fengariNs }).default ?? fengariNs) as typeof fengariNs;

export type ResolvedPsuVersion = 'psu40' | 'psu45' | 'psu50';

export interface PsuInstruction {
  index: number;
  op: number;
  opName: string;
  subOps: string[];
  a: number | string | boolean | null;
  b: number | string | boolean | null;
  c: number | string | boolean | null;
  d: number | string | boolean | null;
  bIsInstRef?: boolean;
  bResolvedByFlag?: boolean;
  nextIndex?: number;
  extraPairs?: Array<[number, number]>;
  extraList?: number[];
}

export interface PsuProto {
  protoIndex: number;
  numParams: number;
  maxStack: number;
  constants: Array<string | number | boolean | null>;
  instructions: PsuInstruction[];
  protos: PsuProto[];
}

export interface PsuDecodeResult {
  version: ResolvedPsuVersion;
  detectedSignature: string;
  stage1Beautified: string;
  stage2Strings: string;
  stage3Folded: string;
  stage4Unpacked: string;
  constants: DecodedConstant[];
  replacedTableRefs: number;
  foldedCount: number;
  rootProto: PsuProto | null;
  protoCount: number;
  instructionCount: number;
  opcodeCount: number;
  antiTamperBypassed: boolean;
  warnings: string[];
}

function countProtosAndInsts(proto: PsuProto | null): { protos: number; insts: number } {
  if (!proto) return { protos: 0, insts: 0 };
  let protos = 1;
  let insts = proto.instructions.length;
  for (const child of proto.protos) {
    const sub = countProtosAndInsts(child);
    protos += sub.protos;
    insts += sub.insts;
  }
  return { protos, insts };
}

/**
 * Fast, size-safe profile auto-detector across PSU 4.0, PSU 4.5, PSU 5.0,
 * WeAreDevs / Prometheus, LuaObfuscator, and generic Lua.
 */
export function detectObfuscatorProfile(
  src: string
): Exclude<ObfuscatorProfileId, 'auto'> {
  const head = src.slice(0, 6000);
  const tail = src.length > 6000 ? src.slice(-6000) : head;
  const headLower = head.toLowerCase();
  const tailLower = tail.toLowerCase();

  // Hercules v1.6.2 detection (Minimum / Medium / Maximum)
  if (isHerculesSource(src)) {
    return 'hercules';
  }

  // MoonVeil detection (v1.4.5 / v2.0.26)
  if (isMoonVeilSource(src)) {
    return detectMoonVeilVersion(src);
  }

  // PSU 5.0 detection: explicit v5 banner, decoy _local/_end else header, or (function()...end){} VM wrappers
  if (
    headLower.includes('psu obfuscator v5') ||
    headLower.includes('psu obfuscator 5.') ||
    (head.includes('_local ') && head.includes('_end else')) ||
    (tail.includes('function()') && tail.includes('end){}') && tail.includes('if _ENV then'))
  ) {
    return 'psu50';
  }

  // PSU 4.5 detection: explicit 4.5 banner, pairs({(function wrapper, or Luau += inside LZW
  if (
    headLower.includes('psu obfuscator 4.5') ||
    (head.includes('for ') && head.includes('in pairs({(function(') && src.includes('"PSU|')) ||
    (src.includes('"PSU|') && (head.includes('+=') || src.slice(0, 60000).includes('l+=o;')))
  ) {
    return 'psu45';
  }

  // PSU 4.0 detection: explicit 4.0 banner or PSU| LZW signature
  if (
    headLower.includes('psu obfuscator 4.0') ||
    headLower.includes('psu.dev') ||
    src.includes('"PSU|') ||
    src.includes("'PSU|")
  ) {
    return 'psu40';
  }

  // WeAreDevs / Prometheus
  if (
    headLower.includes('wearedevs.net/obfuscator') ||
    (head.includes('local d={') && /local\s+function\s+\w+\(\w+\)\s*return\s+d\[\w+/.test(head)) ||
    /ipairs\s*\(\s*\{\s*\{\s*\d+/.test(src.slice(0, 20000))
  ) {
    return 'wearedevs';
  }

  // LuaObfuscator.com (Chaotic Good / Evil, LOL! bytecode, FlatIdent, bit32.bxor XOR)
  if (
    headLower.includes('luaobfuscator.com') ||
    headLower.includes('chaotic good') ||
    headLower.includes('chaotic evil') ||
    src.includes('LOL!') ||
    /local\s+\w+\s*=\s*0\s*;\s*while\s+true\s+do/.test(src.slice(0, 20000)) ||
    (/string\.byte/.test(head) && /bit32\.bxor|bxor/.test(src.slice(0, 12000)) && /load\s*\(|loadstring\s*\(/.test(src))
  ) {
    return 'luaobfuscator';
  }

  // Fallback check anywhere in file for PSU 4.x markers
  if (tailLower.includes('discord.gg/psu') || tailLower.includes('psu ==')) {
    return head.includes('pairs({(function') ? 'psu45' : 'psu40';
  }

  return 'generic';
}

function unescapeLuaQuotedLiteral(tokenValue: string): string {
  if (tokenValue.startsWith('[[')) {
    return tokenValue.slice(2, -2);
  }
  const inner = tokenValue.slice(1, -1);
  let out = '';
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] !== '\\') {
      out += inner[i];
      continue;
    }
    i++;
    if (i >= inner.length) break;
    const esc = inner[i];
    if (esc === 'n') out += '\n';
    else if (esc === 'r') out += '\r';
    else if (esc === 't') out += '\t';
    else if (esc === 'a') out += '\x07';
    else if (esc === 'b') out += '\b';
    else if (esc === 'f') out += '\f';
    else if (esc === 'v') out += '\v';
    else if (esc === '\\') out += '\\';
    else if (esc === '"') out += '"';
    else if (esc === "'") out += "'";
    else if (esc === 'z') {
      while (i + 1 < inner.length && /\s/.test(inner[i + 1])) i++;
    } else if (esc === 'x' && i + 2 < inner.length) {
      const hex = inner.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out += String.fromCharCode(parseInt(hex, 16));
        i += 2;
      } else {
        out += 'x';
      }
    } else if (/[0-9]/.test(esc)) {
      let digits = esc;
      if (i + 1 < inner.length && /[0-9]/.test(inner[i + 1])) {
        digits += inner[++i];
        if (i + 1 < inner.length && /[0-9]/.test(inner[i + 1])) {
          digits += inner[++i];
        }
      }
      out += String.fromCharCode(parseInt(digits, 10) & 0xff);
    } else {
      out += esc;
    }
  }
  return out;
}

function unescapeLuaQuotedBytes(tokenValue: string): Uint8Array {
  if (tokenValue.startsWith('[[')) {
    return new TextEncoder().encode(tokenValue.slice(2, -2));
  }
  const inner = tokenValue.slice(1, -1);
  const bytes: number[] = [];
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] !== '\\') {
      const code = inner.charCodeAt(i);
      if (code < 128) bytes.push(code);
      else bytes.push(...new TextEncoder().encode(inner[i]));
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
    else if (esc === 'z') {
      while (i + 1 < inner.length && /\s/.test(inner[i + 1])) i++;
    } else if (esc === 'x' && i + 2 < inner.length) {
      const hex = inner.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
      } else {
        bytes.push(120);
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

/**
 * Splits a comma/semicolon separated top-level list of Lua expressions.
 */
function splitTopLevelItems(content: string): string[] {
  const items: string[] = [];
  let p = 0;
  let b = 0;
  let k = 0;
  let inStr: string | null = null;
  let start = 0;

  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (inStr) {
      if (ch === '\\') {
        i++;
      } else if (ch === inStr) {
        inStr = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      continue;
    }
    if (ch === '(') p++;
    else if (ch === ')') p = Math.max(0, p - 1);
    else if (ch === '{') b++;
    else if (ch === '}') b = Math.max(0, b - 1);
    else if (ch === '[') k++;
    else if (ch === ']') k = Math.max(0, k - 1);
    else if (p === 0 && b === 0 && k === 0 && (ch === ',' || ch === ';')) {
      const slice = content.slice(start, i).trim();
      if (slice) items.push(slice);
      start = i + 1;
    }
  }
  const tail = content.slice(start).trim();
  if (tail) items.push(tail);
  return items;
}

/**
 * Evaluates a PSU closure item like `(function(...)return 150,938,658,...;end)(187,275)`
 * returning the number of return values it yields in Lua.
 */
function countClosureReturnValues(expr: string): number | null {
  const m = expr.trim().match(
    /^\(?\s*function\s*\(\s*\.\.\.\s*\)\s*return([\s\S]*?);?\s*end\s*\)?\s*\(([\s\S]*)\)$/
  );
  if (!m) return null;
  const retList = m[1].trim();
  const argList = m[2].trim();
  const args = argList ? splitTopLevelItems(argList) : [];
  if (!retList) return 0;
  const rets = splitTopLevelItems(retList);
  if (rets.length === 0) return 0;
  if (rets[rets.length - 1] === '...') {
    return rets.length - 1 + args.length;
  }
  return rets.length;
}

function findMatchingDelimiter(src: string, openIdx: number, openCh: string, closeCh: string): number {
  let depth = 0;
  let inStr: string | null = null;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i];
    if (inStr) {
      if (ch === '\\') i++;
      else if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      continue;
    }
    if (ch === openCh) depth++;
    else if (ch === closeCh) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Evaluates PSU obfuscated numeric/string constant expressions:
 * - String literals `"..."` / `'...'` (with `\ddd` escapes)
 * - `#("...")` -> byte length of string
 * - `#{ ... }` -> Lua table array count (with vararg closure return rules)
 * - Numeric arithmetic (`+`, `-`, `*`, `/`, `%`, `^`, parentheses)
 */
export function evalPsuConstExpr(
  rawExpr: string,
  env?: Map<string, string | number>
): string | number | null {
  const trimmed = rawExpr.trim();
  if (!trimmed) return null;

  // Strip redundant outer parens recursively when they wrap the whole expression
  let expr = trimmed;
  while (expr.startsWith('(') && expr.endsWith(')')) {
    if (findMatchingDelimiter(expr, 0, '(', ')') === expr.length - 1) {
      expr = expr.slice(1, -1).trim();
    } else {
      break;
    }
  }

  // Single quoted string literal
  if (
    (expr.startsWith('"') && expr.endsWith('"')) ||
    (expr.startsWith("'") && expr.endsWith("'"))
  ) {
    // Make sure it's a single string token, not `"a".."b"`
    const toks = tokenizeLua(expr).filter((t) => t.type !== 'whitespace' && t.type !== 'newline');
    if (toks.length === 1 && toks[0].type === 'string') {
      return unescapeLuaQuotedLiteral(toks[0].value);
    }
  }

  // Replace `#("...")` and `#('...')` with byte lengths
  let normalized = '';
  for (let i = 0; i < expr.length; i++) {
    if (expr[i] === '#') {
      let j = i + 1;
      while (j < expr.length && /\s/.test(expr[j])) j++;
      if (expr[j] === '(') {
        const closeP = findMatchingDelimiter(expr, j, '(', ')');
        if (closeP !== -1) {
          const inner = expr.slice(j + 1, closeP).trim();
          if (
            (inner.startsWith('"') && inner.endsWith('"')) ||
            (inner.startsWith("'") && inner.endsWith("'"))
          ) {
            const bytes = unescapeLuaQuotedBytes(inner);
            normalized += String(bytes.length);
            i = closeP;
            continue;
          }
        }
      } else if (expr[j] === '{') {
        const closeB = findMatchingDelimiter(expr, j, '{', '}');
        if (closeB !== -1) {
          const inner = expr.slice(j + 1, closeB).trim();
          if (!inner) {
            normalized += '0';
          } else {
            const items = splitTopLevelItems(inner);
            let total = 0;
            for (let idx = 0; idx < items.length; idx++) {
              const isLast = idx === items.length - 1;
              if (isLast) {
                const rc = countClosureReturnValues(items[idx]);
                total += rc !== null ? rc : 1;
              } else {
                total += 1;
              }
            }
            normalized += String(total);
          }
          i = closeB;
          continue;
        }
      } else if (env && /[A-Za-z_]/.test(expr[j] ?? '')) {
        let endId = j;
        while (endId < expr.length && /[A-Za-z0-9_]/.test(expr[endId])) endId++;
        const idName = expr.slice(j, endId);
        const bound = env.get(idName);
        if (typeof bound === 'string') {
          normalized += String(new TextEncoder().encode(bound).length);
          i = endId - 1;
          continue;
        }
      }
    }
    normalized += expr[i];
  }

  // Substitute known scalar variable identifiers if env is provided
  if (env && env.size > 0) {
    const toks = tokenizeLua(normalized);
    const out: string[] = [];
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (t.type === 'identifier' && env.has(t.value)) {
        const prev = toks[i - 1]?.value;
        const next = toks[i + 1]?.value;
        if (prev !== '.' && prev !== ':' && next !== '(' && next !== '[') {
          const val = env.get(t.value);
          if (typeof val === 'number') {
            out.push(`(${val})`);
            continue;
          }
        }
      }
      out.push(t.value);
    }
    normalized = out.join('');
  }

  const mathVal = tryEvalLuaMathExpr(normalized);
  if (mathVal !== null) return mathVal;

  return null;
}

function makeTableKey(k: string | number): string {
  return typeof k === 'number' ? `n:${k}` : `s:${k}`;
}

/**
 * Extracts PSU's trailing `({ ... })` constant lookup table and evaluates its keys and values.
 */
export function extractPsuKeyTable(src: string): {
  paramName: string;
  tableMap: Map<string, string | number>;
  rawEntries: Array<{ key: string | number; value: string | number }>;
  tableStartIdx: number;
  tableEndIdx: number;
} | null {
  // Find parameter name of outer wrapper: (function(e,...) or (function(l,...)
  const wrapperParamMatch =
    src.match(/pairs\s*\(\s*\{\s*\(\s*function\s*\(\s*([A-Za-z_]\w*)\s*,/) ||
    src.match(/^\s*(?:return\s*)?\(\s*function\s*\(\s*([A-Za-z_]\w*)\s*,/) ||
    src.match(/\(\s*function\s*\(\s*([A-Za-z_]\w*)\s*,\s*\.\.\.\s*\)/);
  const paramName = wrapperParamMatch ? wrapperParamMatch[1] : 'e';

  // PSU passes the huge lookup table right at the end: `end)({ ... }, ...)`
  const endMarkerRegex = /end\s*\)\s*\(\s*\{/g;
  let lastTableOpen = -1;
  let m: RegExpExecArray | null;
  while ((m = endMarkerRegex.exec(src)) !== null) {
    lastTableOpen = m.index + m[0].length - 1;
  }

  // Fallback for unwrapped PSU 5.0 tail which begins with `local function o(...)` and ends with `})[(...)]` or `}),...])`
  if (lastTableOpen === -1) {
    const tailAnchor = src.lastIndexOf('({');
    if (tailAnchor !== -1 && tailAnchor > src.length * 0.45) {
      lastTableOpen = tailAnchor + 1;
    }
  }
  if (lastTableOpen === -1) return null;

  const closeBraceIdx = findMatchingDelimiter(src, lastTableOpen, '{', '}');
  if (closeBraceIdx === -1) return null;

  const tableContent = src.slice(lastTableOpen + 1, closeBraceIdx);
  const items = splitTopLevelItems(tableContent);
  const tableMap = new Map<string, string | number>();
  const rawEntries: Array<{ key: string | number; value: string | number }> = [];

  const parseAssignment = (entry: string) => {
    const t = entry.trim();
    if (!t) return;
    let rawKey: string | number | null = null;
    let rawValExpr = '';

    if (t.startsWith('[')) {
      const closeBracket = findMatchingDelimiter(t, 0, '[', ']');
      if (closeBracket === -1) return;
      const keyExpr = t.slice(1, closeBracket);
      const rest = t.slice(closeBracket + 1).trim();
      if (!rest.startsWith('=')) return;
      rawValExpr = rest.slice(1).trim();
      const evaluatedKey = evalPsuConstExpr(keyExpr);
      if (evaluatedKey === null) return;
      rawKey = evaluatedKey;
    } else {
      const eqIdx = t.indexOf('=');
      if (eqIdx === -1) return;
      const ident = t.slice(0, eqIdx).trim();
      if (!/^[A-Za-z_]\w*$/.test(ident)) return;
      rawKey = ident;
      rawValExpr = t.slice(eqIdx + 1).trim();
    }

    const evaluatedVal = evalPsuConstExpr(rawValExpr);
    if (evaluatedVal !== null && rawKey !== null) {
      tableMap.set(makeTableKey(rawKey), evaluatedVal);
      rawEntries.push({ key: rawKey, value: evaluatedVal });
    }
  };

  for (const item of items) {
    parseAssignment(item);
  }

  // Also parse post-table mutations in PSU 5.0: `[(576707054)]=((1810));` before `}),...`
  const afterClose = src.slice(closeBraceIdx + 1, Math.min(src.length, closeBraceIdx + 2500));
  const extraEnd = afterClose.search(/\}\s*\)\s*do\s+return|end\s*;?\s*$/);
  const extraSlice = extraEnd !== -1 ? afterClose.slice(0, extraEnd) : afterClose;
  if (extraSlice.includes('[') && extraSlice.includes('=')) {
    const extraItems = splitTopLevelItems(extraSlice.replace(/^\s*\)?\s*/, ''));
    for (const item of extraItems) {
      parseAssignment(item);
    }
  }

  if (tableMap.size < 10) return null;
  return {
    paramName,
    tableMap,
    rawEntries,
    tableStartIdx: lastTableOpen,
    tableEndIdx: closeBraceIdx + 1,
  };
}

/**
 * Cleans PSU 5.0's corrupted/decoy preamble (bytes before `_,(#P-...);local function ...`)
 * and unwraps `(function() <stmt> end){}` + `local a=(_135);` obfuscation wrappers.
 */
function unwrapPsu50Source(src: string): {
  cleaned: string;
  bannerText: string | null;
  strippedDecoyBytes: number;
  decoyStrings: string[];
  payloadWasStripped: boolean;
  unwrappedClosures: number;
} {
  let bannerText: string | null = null;
  const bannerMatch = src.slice(0, 6000).match(
    /(This\s+(?:file|script)\s+(?:was\s+|is\s+)?obfuscated[\s\S]{0,140}?psu\.dev[^\n'")]*)/i
  );
  if (bannerMatch) {
    bannerText = bannerMatch[1].trim();
  }

  const decoyStrings: string[] = [];
  let strippedDecoyBytes = 0;
  let working = src;
  let payloadWasStripped = false;

  // Detect PSU 5.0 corrupted/decoy header ending with `_,(#P-(90));` or `"BASH_..."` before VM tail
  const tailBoundaryMatch =
    working.match(/,\s*\(\s*#[A-Za-z_]\w*\s*-\s*\(\s*\d+\s*\)\s*\)\s*;\s*local\s+function\s+/) ||
    working.match(/end\s*\)\s*\(\s*["']\{\}["'][\s\S]{0,80}?,\s*\(\s*#/) ||
    working.match(/after\s+["'][^"']+["']\s*;\s*_\s*,/);

  if (tailBoundaryMatch && tailBoundaryMatch.index !== undefined && tailBoundaryMatch.index > 200) {
    const preamble = working.slice(0, tailBoundaryMatch.index);
    // Scan preamble for PSU| decoy string preview without holding massive 500KB allocations
    const psuHeadMatch = preamble.match(/"PSU\|([0-9A-Za-z]{8,64})/);
    if (psuHeadMatch) {
      decoyStrings.push(`PSU|${psuHeadMatch[1]}... (decoy/corrupted block)`);
    }
    if (working.slice(Math.max(0, tailBoundaryMatch.index - 80), tailBoundaryMatch.index + 80).includes('"{}"')) {
      payloadWasStripped = true;
    }

    const tailIdx = working.indexOf('local function', tailBoundaryMatch.index);
    if (tailIdx !== -1) {
      strippedDecoyBytes = tailIdx;
      const tailSlice = working.slice(tailIdx);
      const safeBanner = bannerText || 'This script is Obfuscated by PSU Obfuscator v5.0A | https://psu.dev';
      working =
        `local P = ${formatLuaStringLiteral(safeBanner)};\n` +
        `local __psu_payload = "{}"; -- [Stripped/corrupted ${Math.round(strippedDecoyBytes / 1024)} KB v5.0 decoy preamble removed]\n` +
        tailSlice;
    }
  }

  // Unwrap `(function() <inner> end){}` statement closures used in PSU 5.0 VM
  let unwrappedClosures = 0;
  let unwrapped = '';
  let i = 0;
  while (i < working.length) {
    const idx = working.indexOf('(function()', i);
    if (idx === -1) {
      unwrapped += working.slice(i);
      break;
    }
    // Check if matching `end){}` exists cleanly inside reasonable bounds (<= 2400 chars)
    const endToken = working.indexOf('end){}', idx);
    if (endToken !== -1 && endToken - idx < 2400) {
      const inner = working.slice(idx + '(function()'.length, endToken);
      // Ensure inner has balanced function/end or no nested `end){}`
      if (!inner.includes('(function()')) {
        unwrapped += working.slice(i, idx) + inner.trim() + '; ';
        i = endToken + 'end){}'.length;
        unwrappedClosures++;
        continue;
      }
    }
    unwrapped += working.slice(i, idx + 11);
    i = idx + 11;
  }

  // Strip PSU 5.0 anti-decompiler dead locals `local a=(_135);`
  unwrapped = unwrapped.replace(/\blocal\s+[A-Za-z_]\w*\s*=\s*\(_\d+\)\s*;?/g, '');

  // Strip unbalanced trailing `]),...` from recovered PSU 5.0 tail so luaparse/beautifier stays valid
  unwrapped = unwrapped.replace(/\}\s*\)\s*,\s*\.\.\.\s*\]\s*\)\s*\}\s*\)\s*do\s+return\s+[A-Za-z_]\w*\s+end\s*;?\s*$/, '})');

  return {
    cleaned: unwrapped,
    bannerText,
    strippedDecoyBytes,
    decoyStrings,
    payloadWasStripped,
    unwrappedClosures,
  };
}

/**
 * Resolves `tableParam[expr]` and `tableParam.ident` across PSU source, plus folds
 * literal string concatenations like `"".."b".."i".."t"` -> `"bit"`.
 */
export function resolvePsuTableReferences(
  src: string,
  paramName: string,
  tableMap: Map<string, string | number>,
  env: Map<string, string | number>
): {
  code: string;
  replacedCount: number;
  resolvedBindings: Map<string, string | number>;
  topLevelBindings: Map<string, string | number>;
  prePayloadBindings: Map<string, string | number>;
} {
  const tokens = tokenizeLua(src);
  const out: string[] = [];
  let replacedCount = 0;

  const SHADOW_KEY = '__PSU_PARAM_SHADOWED__';
  const scopeStack: Array<Map<string, string | number>> = [new Map(env)];
  const topLevelBindings = new Map<string, string | number>(env);
  let prePayloadBindings: Map<string, string | number> | null = null;
  const blockStack: Array<'func' | 'block' | 'repeat'> = [];
  let seenWrapperFunc = false;
  let wrapperFuncScopeIdx = 1;

  const lookupEnv = (): Map<string, string | number> => {
    const merged = new Map<string, string | number>();
    for (const frame of scopeStack) {
      for (const [k, v] of frame.entries()) merged.set(k, v);
    }
    return merged;
  };

  const isParamShadowed = (): boolean => {
    for (let s = scopeStack.length - 1; s >= 0; s--) {
      if (scopeStack[s].get(SHADOW_KEY) === 1) return true;
      if (scopeStack[s].get(SHADOW_KEY) === 0) return false;
    }
    return false;
  };

  const setScopedBinding = (name: string, val: string | number) => {
    scopeStack[scopeStack.length - 1].set(name, val);
    if (name === paramName && seenWrapperFunc) {
      scopeStack[scopeStack.length - 1].set(SHADOW_KEY, 1);
    }
    if (scopeStack.length <= wrapperFuncScopeIdx + 1) {
      topLevelBindings.set(name, val);
    }
  };

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (!prePayloadBindings && tok.type === 'string' && tok.value.includes('PSU|')) {
      prePayloadBindings = new Map(topLevelBindings);
    }

    // Maintain block/function stack for lexical scoping
    if (tok.type === 'keyword') {
      if (tok.value === 'function') {
        blockStack.push('func');
        const newFrame = new Map<string, string | number>();
        scopeStack.push(newFrame);
        // Inspect parameter list `function [name](p1, p2, ...)`
        let scan = i + 1;
        while (scan < tokens.length && tokens[scan].value !== '(') scan++;
        if (tokens[scan]?.value === '(') {
          scan++;
          const params: string[] = [];
          while (scan < tokens.length && tokens[scan].value !== ')') {
            if (tokens[scan].type === 'identifier') params.push(tokens[scan].value);
            scan++;
          }
          if (!seenWrapperFunc && params.includes(paramName)) {
            seenWrapperFunc = true;
            wrapperFuncScopeIdx = scopeStack.length - 1;
            newFrame.set(SHADOW_KEY, 0);
          } else if (seenWrapperFunc && params.includes(paramName)) {
            newFrame.set(SHADOW_KEY, 1);
          }
        }
      } else if (tok.value === 'if') {
        blockStack.push('block');
      } else if (tok.value === 'for') {
        blockStack.push('block');
        // Note: `for paramName = ...` shadows paramName only inside the loop body,
        // wait: simple check if `for l = ...` or `for e = ...` declares paramName
        let n1 = i + 1;
        while (n1 < tokens.length && (tokens[n1].type === 'whitespace' || tokens[n1].type === 'newline')) n1++;
        // Push scope frame for `for` loop vars if needed (handled conservatively via func scopes + local declarations)
      } else if (tok.value === 'while') {
        blockStack.push('block');
      } else if (tok.value === 'do') {
        let prevIdx = i - 1;
        while (prevIdx >= 0 && (tokens[prevIdx].type === 'whitespace' || tokens[prevIdx].type === 'newline')) prevIdx--;
        const prevWord = prevIdx >= 0 ? tokens[prevIdx].value : '';
        if (prevWord === 'end' || prevWord === ';' || prevWord === '' || prevWord === 'then' || prevWord === 'else') {
          blockStack.push('block');
        }
      } else if (tok.value === 'repeat') {
        blockStack.push('repeat');
      } else if (tok.value === 'until') {
        if (blockStack[blockStack.length - 1] === 'repeat') blockStack.pop();
      } else if (tok.value === 'end') {
        const popped = blockStack.pop();
        if (popped === 'func' && scopeStack.length > 1) {
          scopeStack.pop();
        }
      }
    }

    // Track `local VAR = EXPR;` (and `local v1, v2, ...`) left-to-right in current scope
    if (tok.type === 'keyword' && tok.value === 'local') {
      let n1 = i + 1;
      while (n1 < tokens.length && (tokens[n1].type === 'whitespace' || tokens[n1].type === 'newline')) n1++;
      const idTok = tokens[n1];
      let n2 = n1 + 1;
      while (n2 < tokens.length && (tokens[n2].type === 'whitespace' || tokens[n2].type === 'newline')) n2++;
      // Check multi-var declaration `local n, r, e = ...` or `local e = ...`
      if (idTok?.type === 'identifier') {
        let chk = n1;
        while (chk < tokens.length) {
          const ct = tokens[chk];
          if (ct.value === '=' || ct.value === ';' || ct.type === 'keyword') break;
          if (ct.type === 'identifier' && ct.value === paramName && seenWrapperFunc) {
            scopeStack[scopeStack.length - 1].set(SHADOW_KEY, 1);
          }
          chk++;
        }
      }
      if (idTok?.type === 'identifier' && tokens[n2]?.value === '=') {
        let scan = n2 + 1;
        let depth = 0;
        const rhsParts: string[] = [];
        while (scan < tokens.length) {
          const st = tokens[scan];
          if (st.value === '(' || st.value === '{' || st.value === '[') depth++;
          else if (st.value === ')' || st.value === '}' || st.value === ']') depth = Math.max(0, depth - 1);
          else if (
            depth === 0 &&
            (st.value === ';' ||
              (st.type === 'keyword' &&
                (st.value === 'local' ||
                  st.value === 'if' ||
                  st.value === 'for' ||
                  st.value === 'while' ||
                  st.value === 'repeat' ||
                  st.value === 'return' ||
                  st.value === 'end')))
          ) {
            break;
          }
          rhsParts.push(st.value);
          scan++;
        }
        const rhsRaw = rhsParts.join('').trim();
        const curEnv = lookupEnv();
        const directTableBracket = rhsRaw.match(new RegExp(`^\\(?\\s*${paramName}\\s*\\[([\\s\\S]+)\\]\\s*\\)?$`));
        const directTableDot = rhsRaw.match(new RegExp(`^\\(?\\s*${paramName}\\.([A-Za-z_]\\w*)\\s*\\)?$`));
        if (directTableDot && !isParamShadowed()) {
          const val = tableMap.get(makeTableKey(directTableDot[1]));
          if (val !== undefined) setScopedBinding(idTok.value, val);
        } else if (directTableBracket && !isParamShadowed()) {
          const kVal = evalPsuConstExpr(directTableBracket[1], curEnv);
          if (kVal !== null) {
            const val = tableMap.get(makeTableKey(kVal));
            if (val !== undefined) setScopedBinding(idTok.value, val);
          }
        } else if (rhsRaw && !rhsRaw.includes('function') && rhsRaw.length < 300) {
          const ev = evalPsuConstExpr(rhsRaw, curEnv);
          if (ev !== null) setScopedBinding(idTok.value, ev);
        }
      }
    }

    if (tok.type === 'identifier' && tok.value === paramName && !isParamShadowed()) {
      // Case 1: e.ident
      if (tokens[i + 1]?.value === '.' && tokens[i + 2]?.type === 'identifier') {
        const key = tokens[i + 2].value;
        const val = tableMap.get(makeTableKey(key));
        if (val !== undefined) {
          out.push(typeof val === 'number' ? String(val) : formatLuaStringLiteral(val));
          replacedCount++;
          i += 2;
          continue;
        }
      }
      // Case 2: e[expr]
      if (tokens[i + 1]?.value === '[') {
        let depth = 1;
        let scan = i + 2;
        const parts: string[] = [];
        while (scan < tokens.length && depth > 0) {
          const st = tokens[scan];
          if (st.value === '[') depth++;
          else if (st.value === ']') {
            depth--;
            if (depth === 0) break;
          }
          parts.push(st.value);
          scan++;
        }
        if (depth === 0) {
          const evalKey = evalPsuConstExpr(parts.join(''), lookupEnv());
          if (evalKey !== null) {
            const val = tableMap.get(makeTableKey(evalKey));
            if (val !== undefined) {
              out.push(typeof val === 'number' ? String(val) : formatLuaStringLiteral(val));
              replacedCount++;
              i = scan;
              continue;
            }
          }
        }
      }
    }
    out.push(tok.value);
  }

  let resolved = out.join('');

  // Iteratively concatenate adjacent Lua string literals (`"a" .. "b"` -> `"ab"`)
  for (let pass = 0; pass < 3; pass++) {
    const passToks = tokenizeLua(resolved);
    const merged: string[] = [];
    let didMerge = false;
    for (let i = 0; i < passToks.length; i++) {
      const t = passToks[i];
      if (t.type === 'string') {
        let acc = unescapeLuaQuotedLiteral(t.value);
        let j = i + 1;
        let consumed = false;
        while (j < passToks.length) {
          let k = j;
          while (k < passToks.length && (passToks[k].type === 'whitespace' || passToks[k].type === 'newline')) k++;
          if (passToks[k]?.value !== '..') break;
          let m = k + 1;
          while (m < passToks.length && (passToks[m].type === 'whitespace' || passToks[m].type === 'newline')) m++;
          if (passToks[m]?.type !== 'string') break;
          acc += unescapeLuaQuotedLiteral(passToks[m].value);
          j = m + 1;
          consumed = true;
          didMerge = true;
        }
        if (consumed) {
          merged.push(formatLuaStringLiteral(acc));
          i = j - 1;
          continue;
        }
      }
      merged.push(t.value);
    }
    resolved = merged.join('');
    if (!didMerge) break;
  }

  return {
    code: resolved,
    replacedCount,
    resolvedBindings: lookupEnv(),
    topLevelBindings,
    prePayloadBindings: prePayloadBindings ?? new Map(topLevelBindings),
  };
}

/**
 * Evaluates PSU 4.5 / 5.0's pure-arithmetic XOR seed closure inside Fengari
 * (`local e = ((-Y + (function() ... end)()));`).
 */
export function evalPsuSeedClosureInFengari(
  resolvedCode: string,
  prePayloadBindings: Map<string, string | number>
): number | null {
  const seedMatch = resolvedCode.match(
    /\blocal\s+([A-Za-z_]\w*)\s*=\s*\(\s*\(\s*-\s*([A-Za-z_]\w*|-?\d+)\s*\+\s*\(\s*function\s*\(\s*\)([\s\S]{10,1200}?)\bend\s*\)\s*\(\s*\)\s*\)\s*\)\s*;?/
  );
  if (!seedMatch || seedMatch.index === undefined) return null;

  // Apply only scalar locals declared between "PSU|..." and the seed closure (not later deserializer locals!)
  const seedEnv = new Map<string, string | number>(prePayloadBindings);
  const psuIdx = resolvedCode.indexOf('"PSU|');
  if (psuIdx !== -1 && psuIdx < seedMatch.index) {
    const between = resolvedCode.slice(psuIdx, seedMatch.index);
    const declRegex = /\blocal\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g;
    let dm: RegExpExecArray | null;
    while ((dm = declRegex.exec(between)) !== null) {
      if (dm[2].includes('function')) continue;
      const ev = evalPsuConstExpr(dm[2], seedEnv);
      if (ev !== null) seedEnv.set(dm[1], ev);
    }
  }

  const seedExpr = `((-${seedMatch[2]} + (function() ${seedMatch[3]} end)()))`;
  const decls: string[] = [];
  for (const [k, v] of seedEnv.entries()) {
    if (typeof v === 'number' && Number.isFinite(v)) {
      decls.push(`local ${k} = ${v}`);
    }
  }
  const script = `${decls.join('\n')}\nreturn ${seedExpr}\n`;

  try {
    const L = fengari.lauxlib.luaL_newstate();
    fengari.lualib.luaL_openlibs(L);
    let steps = 0;
    const hookFn = () => {
      steps += 1000;
      if (steps > 100000) {
        fengari.lauxlib.luaL_error(L, fengari.to_luastring('seed timeout'));
      }
    };
    fengari.lua.lua_sethook(L, hookFn, fengari.lua.LUA_MASKCOUNT, 1000);
    const status = fengari.lauxlib.luaL_dostring(L, fengari.to_luastring(script));
    if (status === fengari.lua.LUA_OK && fengari.lua.lua_isnumber(L, -1)) {
      const val = fengari.lua.lua_tonumber(L, -1);
      return Number.isFinite(val) ? Math.trunc(val) : null;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Decompresses PSU's base36 LZW `"PSU|..."` string into raw bytecode bytes.
 */
export function decompressPsuLzw(
  rawPayloadWithPrefix: string,
  startOffset1Based: number,
  initialDictSize: number,
  radixLen: number,
  radixVal: number
): Uint8Array | null {
  const n = rawPayloadWithPrefix.slice(Math.max(0, startOffset1Based - 1));
  if (n.length < 4) return null;

  const dict: string[] = new Array(Math.max(256, initialDictSize));
  for (let i = 0; i < initialDictSize; i++) {
    dict[i] = String.fromCharCode(i & 0xff);
  }

  let cursor = 0;
  let dictSize = initialDictSize;

  const readCode = (): number | null => {
    if (cursor >= n.length) return null;
    const lenDigit = parseInt(n[cursor], radixLen);
    cursor += 1;
    if (!Number.isFinite(lenDigit) || lenDigit <= 0 || cursor + lenDigit > n.length) {
      return null;
    }
    const code = parseInt(n.slice(cursor, cursor + lenDigit), radixVal);
    cursor += lenDigit;
    return Number.isFinite(code) ? code : null;
  };

  const firstCode = readCode();
  if (firstCode === null || firstCode < 0 || firstCode >= initialDictSize) {
    return null;
  }

  let w = dict[firstCode];
  const chunks: string[] = [w];

  while (cursor < n.length) {
    const k = readCode();
    if (k === null) return null;
    let entry: string;
    if (k < dict.length && dict[k] !== undefined) {
      entry = dict[k];
    } else if (k === dictSize) {
      entry = w + w[0];
    } else {
      return null;
    }
    dict[dictSize++] = w + entry[0];
    chunks.push(entry);
    w = entry;
  }

  const joined = chunks.join('');
  const out = new Uint8Array(joined.length);
  for (let i = 0; i < joined.length; i++) {
    out[i] = joined.charCodeAt(i) & 0xff;
  }
  return out;
}

type InstFieldSlot = 'A' | 'B' | 'C' | 'Op' | 'BRef' | 'PairsA' | 'PairsC';

interface InstReadStep {
  slot: InstFieldSlot;
  width: 1 | 2 | 4;
}

interface DeserializerSpec {
  protosFirst: boolean;
  boolTag: number | null;
  floatTag: number | null;
  xorStrTag: number | null;
  rawStrTag: number | null;
  strModulus: number | null;
  instCaseSteps: Map<number, InstReadStep[]>;
  flagNextBit: number;
  flagABit: number;
  flagBBit: number;
  flagCBit: number;
  flagExtraListBit: number;
}

export function extractDeserializerSpec(resolvedCode: string, bindings: Map<string, string | number>): DeserializerSpec {
  // Isolate deserializer function region (`local function S(...)` / `Q(...)` up to `return(A/b(...))`)
  const protoLoopIdx = resolvedCode.search(/if\s*\(?\s*[A-Za-z_]\w*(?:\s*%\s*\w+)?\s*==\s*[^t]+then[\s\S]{0,140}~=/);
  const slice =
    protoLoopIdx !== -1
      ? resolvedCode.slice(Math.max(0, protoLoopIdx - 3200), Math.min(resolvedCode.length, protoLoopIdx + 5000))
      : resolvedCode;

  // Detect helper function names: 1-byte reader, 2-byte reader, 4-byte reader
  let reader1 = 'r';
  let reader2 = 'i';
  let reader4 = 'c';
  const r2Match = slice.match(/\blocal\s+function\s+([A-Za-z_]\w*)\s*\(\s*\)\s*local\s+[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*=/);
  if (r2Match) reader2 = r2Match[1];
  const r4Match = slice.match(/\blocal\s+function\s+([A-Za-z_]\w*)\s*\(\s*\)\s*local\s+[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*=/);
  if (r4Match) reader4 = r4Match[1];
  const r1Match = slice.match(/\blocal\s+function\s+([A-Za-z_]\w*)\s*\(\s*\)\s*local\s+[A-Za-z_]\w*\s*=\s*\(?[A-Za-z_]\w*\([A-Za-z_]\w*\([^)]+\)/);
  if (r1Match) reader1 = r1Match[1];

  // Locate inner proto deserializer (`local function A(...) local e = ({}); ...` or `local function b(...)`)
  const innerProtoStart = slice.search(/\blocal\s+function\s+[A-Za-z_]\w*\s*\(\s*\.\.\.\s*\)\s*local\s+[A-Za-z_]\w*\s*=\s*\(\s*\{\s*\}\s*\)/);

  // Build scope-local bindings ONLY from sequential `local x = expr;` declarations BEFORE innerProtoStart
  // plus top-level constants inside the inner proto itself (skipping helper function bodies!)
  const localEnv = new Map<string, string | number>(bindings);
  const preInnerSlice = innerProtoStart !== -1 ? slice.slice(0, innerProtoStart) : slice.slice(0, Math.min(slice.length, 2600));
  const desugaredPre = desugarLuauSyntax(preInnerSlice).code;
  // Walk `local var = expr;` ignoring short helper reader bodies
  const cleanedPre = desugaredPre.replace(/\blocal\s+function\s+[A-Za-z_]\w*\s*\([^)]*\)[\s\S]{10,600}?\bend\s*;?/g, ' ');
  const localAssignRegex = /\blocal\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g;
  let lam: RegExpExecArray | null;
  while ((lam = localAssignRegex.exec(cleanedPre)) !== null) {
    if (lam[2].includes('function')) continue;
    const val = evalPsuConstExpr(lam[2], localEnv);
    if (val !== null) localEnv.set(lam[1], val);
  }

  const resolveExprNum = (s: string): number | null => {
    const v = evalPsuConstExpr(s, localEnv);
    return typeof v === 'number' ? Math.trunc(v) : null;
  };

  // Parse inner proto function with luaparse so nested `if/else/end` inside constant/inst branches are exact
  const rawInner = innerProtoStart !== -1 ? slice.slice(innerProtoStart) : slice;
  let desugaredInner = desugarLuauSyntax(rawInner).code;
  let innerAst: luaparse.Chunk | null = null;
  try {
    innerAst = luaparse.parse(desugaredInner, { luaVersion: '5.3', scope: false, ranges: true });
  } catch (err: unknown) {
    const parseErr = err as { index?: number };
    if (typeof parseErr.index === 'number' && parseErr.index > 40) {
      desugaredInner = desugaredInner.slice(0, parseErr.index);
      try {
        innerAst = luaparse.parse(desugaredInner, { luaVersion: '5.3', scope: false, ranges: true });
      } catch {
        innerAst = null;
      }
    }
  }

  const nodeSrc = (node: { range?: [number, number] }): string =>
    node.range ? desugaredInner.slice(node.range[0], node.range[1]) : '';

  const astExprNum = (expr: luaparse.Expression): number | null => resolveExprNum(nodeSrc(expr));

  let protosFirst = false;
  let boolTag: number | null = null;
  let floatTag: number | null = null;
  let xorStrTag: number | null = null;
  let rawStrTag: number | null = null;
  let strModulus: number | null = null;
  const instCaseSteps = new Map<number, InstReadStep[]>();

  let varA = 'f';
  let varB = 'd';
  let varC = 't';
  const varPairsCandidates = new Set<string>(['p', 'E']);

  let flagNextBit = 8;
  let flagABit = 5;
  let flagBBit = 6;
  let flagCBit = 7;
  let flagExtraListBit = 8;

  const funcDecl = innerAst?.body.find((s): s is luaparse.FunctionDeclaration => s.type === 'FunctionDeclaration');
  const stmts = funcDecl ? funcDecl.body : [];

  type LuaForNumericStatement = {
    type: 'ForNumericStatement';
    body: luaparse.Statement[];
    end: luaparse.Expression;
    range?: [number, number];
  };
  const isForNumericStatement = (node: { type: string }): node is LuaForNumericStatement =>
    node.type === 'ForNumericStatement';

  // Identify proto loop, constant loop, and instruction loop inside `funcDecl.body`
  let protoLoopPos = -1;
  let constLoopPos = -1;
  let constIfStmt: luaparse.IfStatement | null = null;
  let instForStmt: LuaForNumericStatement | null = null;

  for (let idx = 0; idx < stmts.length; idx++) {
    const st = stmts[idx];
    if (!isForNumericStatement(st)) continue;
    const text = nodeSrc(st);
    const hasTagIf = st.body.some((bs: luaparse.Statement) => {
      if (bs.type !== 'IfStatement') return false;
      return bs.clauses.length >= 4 && text.includes('~=');
    });
    const hasBitSlice = st.body.some((bs: luaparse.Statement) => bs.type === 'IfStatement' && nodeSrc(bs).includes('=='));
    const callsSelf =
      st.body.length === 1 &&
      st.body[0].type === 'AssignmentStatement' &&
      nodeSrc(st.body[0]).endsWith('()');

    if (callsSelf && protoLoopPos === -1) {
      protoLoopPos = idx;
    } else if (hasTagIf && constLoopPos === -1) {
      constLoopPos = idx;
      constIfStmt = st.body.find((bs): bs is luaparse.IfStatement => bs.type === 'IfStatement') ?? null;
    } else if (hasBitSlice && !hasTagIf && !callsSelf && st.body.some((bs: luaparse.Statement) => bs.type === 'IfStatement')) {
      instForStmt = st;
    }
  }

  protosFirst = protoLoopPos !== -1 && (constLoopPos === -1 || protoLoopPos < constLoopPos);
  varA = protosFirst ? 'f' : 'c';
  varB = protosFirst ? 'd' : 'r';
  varC = protosFirst ? 't' : 'h';

  // 1) Constant tag decoding from AST clauses (immune to nested if/else/end!)
  if (constIfStmt) {
    for (const cl of constIfStmt.clauses) {
      if (cl.type === 'ElseClause') continue;
      const cond = cl.condition;
      if (cond.type !== 'BinaryExpression' || cond.operator !== '==') continue;
      if (cond.left.type === 'BinaryExpression' && cond.left.operator === '%') {
        const modVal = astExprNum(cond.left.right);
        if (modVal !== null) strModulus = modVal;
      }
      const tagNum = astExprNum(cond.right);
      if (tagNum === null) continue;
      const clauseBodySrc = cl.body.map(nodeSrc).join(' ');
      if (clauseBodySrc.includes('^')) {
        floatTag = tagNum;
      } else if (clauseBodySrc.includes('~=')) {
        boolTag = tagNum;
      } else if (clauseBodySrc.includes('..') && clauseBodySrc.includes('%')) {
        xorStrTag = tagNum;
      } else {
        rawStrTag = tagNum;
      }
    }
  }

  // 2) Instruction shape switch + flag checks from AST inside `instForStmt`
  if (instForStmt) {
    const outerIf = instForStmt.body.find((bs): bs is luaparse.IfStatement => bs.type === 'IfStatement');
    const instBody = outerIf?.clauses[0]?.body ?? instForStmt.body;
    const ifStmts = instBody.filter((s): s is luaparse.IfStatement => s.type === 'IfStatement');

    // First `IfStatement` in instBody is the `u == CASE` / `x == CASE` shape switch!
    const shapeSwitchIf = ifStmts[0] ?? null;
    const flagIfs = ifStmts.slice(1);

    let seenConstIdx = 0;
    for (const fIf of flagIfs) {
      const firstClause = fIf.clauses[0];
      if (!firstClause || firstClause.type === 'ElseClause') continue;
      const cond = firstClause.condition;
      if (cond.type !== 'BinaryExpression' || cond.left.type !== 'CallExpression') continue;
      const args = Array.isArray(cond.left.arguments) ? (cond.left.arguments as luaparse.Expression[]) : [];
      if (args.length < 2) continue;
      const bitIdx = astExprNum(args[1]);
      if (bitIdx === null) continue;

      const hasElse = fIf.clauses.some((c) => c.type === 'ElseClause');
      const hasForLoop = firstClause.body.some((s) => isForNumericStatement(s));
      const bodyText = firstClause.body.map(nodeSrc).join(' ');

      if (hasElse) {
        flagNextBit = bitIdx;
      } else if (hasForLoop) {
        flagExtraListBit = bitIdx;
        const assignPairs = firstClause.body.find((s): s is luaparse.AssignmentStatement => s.type === 'AssignmentStatement');
        if (assignPairs && assignPairs.variables[0]?.type === 'Identifier') {
          varPairsCandidates.add(assignPairs.variables[0].name);
        }
      } else {
        const assignM = bodyText.match(/([A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*\[\s*\1\s*\]/);
        if (assignM) {
          seenConstIdx++;
          if (seenConstIdx === 1) {
            flagABit = bitIdx;
            varA = assignM[1];
          } else if (seenConstIdx === 2) {
            flagBBit = bitIdx;
            varB = assignM[1];
          } else if (seenConstIdx === 3) {
            flagCBit = bitIdx;
            varC = assignM[1];
          }
        }
      }
    }

    // Parse every case branch of `shapeSwitchIf` using exact AST statements!
    if (shapeSwitchIf) {
      for (const cl of shapeSwitchIf.clauses) {
        if (cl.type === 'ElseClause') continue;
        const cond = cl.condition;
        if (cond.type !== 'BinaryExpression' || cond.operator !== '==') continue;
        const caseNum = astExprNum(cond.right);
        if (caseNum === null) continue;

        const steps: InstReadStep[] = [];
        for (const st of cl.body) {
          if (st.type === 'AssignmentStatement' && st.variables.length >= 1 && st.init.length >= 1) {
            const v = st.variables[0];
            const initExpr = st.init[0];
            if (v.type !== 'Identifier') continue;
            const lhs = v.name;
            const rhsText = nodeSrc(initExpr);
            if (varPairsCandidates.has(lhs) || initExpr.type === 'TableConstructorExpression') {
              continue;
            }
            let width: 1 | 2 | 4 | null = null;
            if (rhsText.includes(`${reader4}(`)) width = 4;
            else if (rhsText.includes(`${reader2}(`)) width = 2;
            else if (rhsText.includes(`${reader1}(`)) width = 1;
            if (width === null) continue;

            let slot: InstFieldSlot = 'Op';
            if (lhs === varA) slot = 'A';
            else if (lhs === varB) slot = initExpr.type === 'IndexExpression' ? 'BRef' : 'B';
            else if (lhs === varC) slot = 'C';
            else slot = 'Op';

            steps.push({ slot, width });
          } else if (isForNumericStatement(st)) {
            const boundName = st.end.type === 'Identifier' ? st.end.name : varC;
            steps.push({ slot: boundName === varA ? 'PairsA' : 'PairsC', width: 2 });
          }
        }
        instCaseSteps.set(caseNum, steps);
      }
    }
  }

  return {
    protosFirst,
    boolTag,
    floatTag,
    xorStrTag,
    rawStrTag,
    strModulus,
    instCaseSteps,
    flagNextBit,
    flagABit,
    flagBBit,
    flagCBit,
    flagExtraListBit,
  };
}

function bitSlice(val: number, start1: number, end1?: number): number {
  if (end1 !== undefined) {
    const width = end1 - start1 + 1;
    return Math.floor(val / Math.pow(2, start1 - 1)) % Math.pow(2, width);
  }
  const bit = Math.pow(2, start1 - 1);
  return val % (bit + bit) >= bit ? 1 : 0;
}

/**
 * Parses PSU binary decompressed bytecode into structured prototypes, constants, and instructions.
 */
export function parsePsuBytecode(
  bytes: Uint8Array,
  initCursor0Based: number,
  initXorKey: number,
  spec: DeserializerSpec
): { root: PsuProto | null; decodedStrings: DecodedConstant[]; error?: string } {
  let pos = Math.max(0, initCursor0Based);
  let xorKey = initXorKey & 0xff;
  const decodedStrings: DecodedConstant[] = [];
  const strCounts = new Map<string, number>();

  const readByte = (): number => {
    if (pos >= bytes.length) throw new Error('Unexpected EOF in PSU bytecode stream');
    const b = (bytes[pos++] ^ xorKey) & 0xff;
    xorKey = b;
    return b;
  };

  const readInt16 = (): number => {
    const b0 = readByte();
    const b1 = readByte();
    return b0 + b1 * 256;
  };

  const readInt32 = (): number => {
    const b0 = readByte();
    const b1 = readByte();
    const b2 = readByte();
    const b3 = readByte();
    return b0 + b1 * 256 + b2 * 65536 + b3 * 16777216;
  };

  const readRawSlice = (len: number): Uint8Array => {
    if (len <= 0) return new Uint8Array(0);
    if (pos + len > bytes.length) throw new Error('Unexpected EOF reading raw slice');
    const slice = bytes.subarray(pos, pos + len);
    pos += len;
    return slice;
  };

  const decodeBytesToString = (arr: Uint8Array): { text: string; printable: boolean } => {
    const printable = Array.from(arr).every(
      (b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9
    );
    if (printable) {
      return {
        text: new TextDecoder('utf-8', { fatal: false }).decode(arr),
        printable: true,
      };
    }
    const hex = Array.from(arr.slice(0, 12))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ');
    return {
      text: `<binary ${arr.length}B: ${hex}${arr.length > 12 ? '...' : ''}>`,
      printable: false,
    };
  };

  let protoIdCounter = 0;

  const readProto = (): PsuProto => {
    const protoIndex = protoIdCounter++;
    let numParams = 0;
    const protos: PsuProto[] = [];
    const constants: Array<string | number | boolean | null> = [];

    if (spec.protosFirst) {
      numParams = readByte();
      const numProtos = readInt32();
      if (numProtos > 500) throw new Error(`Unreasonable sub-proto count (${numProtos})`);
      for (let i = 0; i < numProtos; i++) {
        protos.push(readProto());
      }
    }

    const numConsts = readInt32();
    if (numConsts > 20000) throw new Error(`Unreasonable constant count (${numConsts})`);

    for (let i = 0; i < numConsts; i++) {
      const rawTag = readByte();
      const tag = spec.strModulus ? rawTag % spec.strModulus : rawTag;

      if (tag === spec.boolTag) {
        const b = readByte();
        constants.push(b !== 0);
      } else if (tag === spec.floatTag) {
        const lo = readInt32();
        const hi = readInt32();
        const mantissa = bitSlice(hi, 1, 20) * Math.pow(2, 32) + lo;
        const exp = bitSlice(hi, 21, 31);
        const sign = Math.pow(-1, bitSlice(hi, 32));
        let numVal: number;
        if (exp === 0) {
          if (mantissa === 0) {
            numVal = sign * 0;
          } else {
            numVal = sign * Math.pow(2, -1022) * (mantissa / Math.pow(2, 52));
          }
        } else if (exp === 2047) {
          numVal = mantissa === 0 ? sign * Infinity : NaN;
        } else {
          numVal = sign * Math.pow(2, exp - 1023) * (1 + mantissa / Math.pow(2, 52));
        }
        constants.push(numVal);
      } else if (tag === spec.xorStrTag) {
        const len = readInt32();
        if (len === 0) {
          constants.push('');
        } else {
          const out = new Uint8Array(len);
          for (let j = 0; j < len; j++) {
            out[j] = readByte();
          }
          const dec = decodeBytesToString(out);
          constants.push(dec.text);
          strCounts.set(dec.text, (strCounts.get(dec.text) ?? 0) + 1);
          decodedStrings.push({
            index: decodedStrings.length + 1,
            rawEncoded: `const[${protoIndex}:${i}] (xor:${len}B)`,
            decodedValue: dec.text,
            encodingType: 'PSU-LZW',
            isPrintable: dec.printable,
            referenceCount: 1,
          });
        }
      } else if (tag === spec.rawStrTag) {
        const len = readInt32();
        const raw = readRawSlice(len);
        const dec = decodeBytesToString(raw);
        constants.push(dec.text);
        strCounts.set(dec.text, (strCounts.get(dec.text) ?? 0) + 1);
        decodedStrings.push({
          index: decodedStrings.length + 1,
          rawEncoded: `const[${protoIndex}:${i}] (raw:${len}B)`,
          decodedValue: dec.text,
          encodingType: 'PSU-LZW',
          isPrintable: dec.printable,
          referenceCount: 1,
        });
      } else {
        constants.push(null);
      }
    }

    const numInsts = readInt32();
    if (numInsts > 50000) throw new Error(`Unreasonable instruction count (${numInsts})`);
    const insts: PsuInstruction[] = [];
    for (let i = 0; i < numInsts; i++) {
      insts.push({
        index: i,
        op: 0,
        opName: 'NOP',
        subOps: [],
        a: 0,
        b: 0,
        c: 0,
        d: 0,
      });
    }

    for (let i = 0; i < numInsts; i++) {
      const hdr = readByte();
      if (hdr === 0) continue;
      const n = hdr - 1;
      const shapeTag = bitSlice(n, 1, 3);
      const steps = spec.instCaseSteps.get(shapeTag);

      let a = 0;
      let b: number | string | boolean | null = 0;
      let c = 0;
      let op = 0;
      const d = 0;
      let bIsInstRef = false;
      let extraPairs: Array<[number, number]> | undefined;

      const readWidth = (w: 1 | 2 | 4): number => {
        if (w === 1) return readByte();
        if (w === 2) return readInt16();
        return readInt32();
      };

      if (steps && steps.length > 0) {
        for (const step of steps) {
          if (step.slot === 'PairsA') {
            extraPairs = [];
            for (let k = 0; k < a; k++) extraPairs.push([readByte(), readInt16()]);
          } else if (step.slot === 'PairsC') {
            extraPairs = [];
            for (let k = 0; k < c; k++) extraPairs.push([readByte(), readInt16()]);
          } else {
            const val = readWidth(step.width);
            if (step.slot === 'A') a = val;
            else if (step.slot === 'B') b = val;
            else if (step.slot === 'BRef') {
              b = val;
              bIsInstRef = true;
            } else if (step.slot === 'C') c = val;
            else if (step.slot === 'Op') op = val;
          }
        }
      } else if (steps === undefined) {
        // Fallback when switch wasn't matched
        if (shapeTag === 0) {
          a = readInt16();
          b = readInt16();
          c = readInt16();
          op = readByte();
        } else if (shapeTag === 1) {
          b = readInt32();
          c = readInt16();
          op = readByte();
        } else if (shapeTag === 2) {
          b = readInt32();
          c = readInt16();
          op = readByte();
          bIsInstRef = true;
        }
      }

      let nextIndex = i + 1;
      if (bitSlice(n, spec.flagNextBit) === 1) {
        nextIndex = readInt32();
      }

      let resolvedA: number | string | boolean | null = a;
      let resolvedB: number | string | boolean | null = b;
      let resolvedC: number | string | boolean | null = c;
      let bResolvedByFlag = false;

      if (bitSlice(n, spec.flagABit) === 1 && typeof resolvedA === 'number') {
        resolvedA = resolvedA < constants.length ? constants[resolvedA] : `K[${resolvedA}]`;
      }
      if (!bIsInstRef && bitSlice(n, spec.flagBBit) === 1 && typeof resolvedB === 'number') {
        bResolvedByFlag = true;
        resolvedB = resolvedB < constants.length ? constants[resolvedB] : `K[${resolvedB}]`;
      }
      if (bitSlice(n, spec.flagCBit) === 1 && typeof resolvedC === 'number') {
        resolvedC = resolvedC < constants.length ? constants[resolvedC] : `K[${resolvedC}]`;
      }

      let extraList: number[] | undefined;
      if (bitSlice(n, spec.flagExtraListBit) === 1) {
        const cnt = readByte();
        extraList = [];
        for (let k = 0; k < cnt; k++) extraList.push(readInt32());
      }

      insts[i] = {
        index: i,
        op,
        opName: `OP_${op}`,
        subOps: [],
        a: resolvedA,
        b: resolvedB,
        c: resolvedC,
        d,
        bIsInstRef,
        bResolvedByFlag,
        nextIndex,
        extraPairs,
        extraList,
      };
    }

    if (!spec.protosFirst) {
      const numProtos = readInt32();
      if (numProtos > 500) throw new Error(`Unreasonable sub-proto count (${numProtos})`);
      for (let i = 0; i < numProtos; i++) {
        protos.push(readProto());
      }
    }

    const maxStack = readInt16();
    if (!spec.protosFirst) {
      numParams = readByte();
    }

    return {
      protoIndex,
      numParams,
      maxStack,
      constants,
      instructions: insts,
      protos,
    };
  };

  try {
    const root = readProto();
    // Deduplicate identical strings for clean Inspector table while summing ref counts
    const seen = new Map<string, DecodedConstant>();
    for (const item of decodedStrings) {
      const existing = seen.get(item.decodedValue);
      if (existing) {
        existing.referenceCount += 1;
      } else {
        seen.set(item.decodedValue, {
          ...item,
          index: seen.size + 1,
        });
      }
    }
    return { root, decodedStrings: Array.from(seen.values()) };
  } catch (err) {
    return {
      root: null,
      decodedStrings: [],
      error: err instanceof Error ? err.message : 'Bytecode deserialize error',
    };
  }
}

interface VmContext {
  regVar: string | null;
  envVar: string | null;
  constVar: string | null;
  protoVar: string | null;
  instVar: string | null;
}

interface OpcodeSemanticInfo {
  opId: number;
  summary: string;
  subOps: string[];
  rawSnippet: string;
}

function detectVmContext(resolvedCode: string, vmStart: number): VmContext {
  const prologue = resolvedCode.slice(Math.max(0, vmStart - 3600), vmStart + 120);
  // Wrapper signature: `local function B(l, u, f, ...)` -> 3rd param is _ENV
  const wrapMatches = Array.from(
    prologue.matchAll(/\blocal\s+function\s+[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*,\s*\.\.\.\s*\)/g)
  );
  const lastWrap = wrapMatches[wrapMatches.length - 1];
  const envVar = lastWrap ? lastWrap[3] : null;
  const protoObjVar = lastWrap ? lastWrap[1] : null;

  let constVar: string | null = null;
  let protoVar: string | null = null;
  if (protoObjVar) {
    // Look up proto return keys right before `local function B(...)`: `["ytB"] = l` (consts), `["wp3h"] = C` (protos)
    const retObjIdx = prologue.lastIndexOf('return({');
    const retObjIdxAlt = prologue.lastIndexOf('return ({');
    const rIdx = Math.max(retObjIdx, retObjIdxAlt);
    const bodyBeforeWrap = rIdx !== -1 ? prologue.slice(Math.max(0, rIdx - 600), rIdx + 450) : prologue;
    const protoLoopM = prologue.match(/for\s+[A-Za-z_]\w*\s*=[^;]+do\s+([A-Za-z_]\w*)\[[^\]]+\]\s*=\s*[A-Za-z_]\w*\(\s*\)/);
    const protoTableIdent = protoLoopM ? protoLoopM[1] : null;
    const constLoopM = prologue.match(/if\s*\(?\s*[A-Za-z_]\w*(?:\s*%\s*[A-Za-z_0-9]+)?\s*==\s*[^t]+then[\s\S]{0,120}?([A-Za-z_]\w*)\s*\[[^\]]+\]\s*=\s*\(?[A-Za-z_]\w*\s*~=\s*[A-Za-z_]\w*\)?/);
    const constTableIdent = constLoopM ? constLoopM[1] : null;

    // Identify constant table key and proto table key in wrapper prologue (`local c = l["ytB"]; local k = l["wp3h"];`)
    const retPairs = Array.from(bodyBeforeWrap.matchAll(/\[([^\]]+)\]\s*=\s*([A-Za-z_]\w*)/g));
    const constKey = constTableIdent
      ? retPairs.find((m) => m[2] === constTableIdent)?.[1]
      : retPairs.find((m) => m[2] === 's' || m[2] === 'l')?.[1];
    const protoKey = protoTableIdent ? retPairs.find((m) => m[2] === protoTableIdent)?.[1] : null;

    const assignRegex = new RegExp(`\\blocal\\s+([A-Za-z_]\\w*)\\s*=\\s*${protoObjVar}\\s*\\[([^\\]]+)\\]`, 'g');
    let am: RegExpExecArray | null;
    while ((am = assignRegex.exec(prologue)) !== null) {
      const k = am[2].trim();
      if (constKey && k === constKey.trim()) constVar = am[1];
      if (protoKey && k === protoKey.trim()) protoVar = am[1];
    }
  }

  // Register table `local l = {}` inside `return (function(...) ... local REG = {}` where `{}` is NOT `{...}`
  const innerWrapIdx = prologue.lastIndexOf('return (function(...)');
  const innerWrapIdxAlt = prologue.lastIndexOf('return(function(...)');
  const iStart = Math.max(innerWrapIdx, innerWrapIdxAlt);
  const innerPrologue = iStart !== -1 ? prologue.slice(iStart) : prologue;
  const regMatch = innerPrologue.match(/\blocal\s+([A-Za-z_]\w*)\s*=\s*\{\s*\}\s*;/);
  const regVar = regMatch ? regMatch[1] : null;
  const instMatch = innerPrologue.match(/\blocal\s+([A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*\s*;/);
  const instVar = instMatch ? instMatch[1] : 'l';

  return { regVar, envVar, constVar, protoVar, instVar };
}

/**
 * Classifies a single atomic VM micro-statement into a standard Lua opcode mnemonic.
 */
function classifyPsuMicroOp(stmt: string, ctx?: VmContext): string {
  const s = stmt.replace(/\s+/g, ' ').trim();
  if (!s) return 'NOP';
  if (/^local\s+[A-Za-z_]\w*\s*=\s*([A-Za-z_]\w*)\[\s*\1\s*\[/.test(s) || /^if\s*\(\s*[A-Za-z_]\w*\s*\[\s*[A-Za-z_]\w*\s*\[/.test(s)) {
    if (s.includes('~=0') || s.includes('~= 0')) return 'LOADBOOL';
  }
  if (/~=\s*0/.test(s) && /=[^;]*\b0\)/.test(s)) return 'LOADBOOL';
  if (/for\s+[A-Za-z_]\w*\s*=\s*[^,]+,\s*[^,]+\s*do\s+[A-Za-z_]\w*\[[^\]]+\]\s*=\s*nil/.test(s)) return 'LOADNIL';
  if (/=\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\s*\+\s*[A-Za-z_]\w*\[/.test(s)) return 'ADD';
  if (/=\s*[A-Za-z_]\w*\[[^\]]+\]\s*\+\s*[A-Za-z_]\w*\./.test(s)) return 'ADDK';
  if (/=\s*[^=]+\s*-\s*[^=]+/.test(s) && !s.includes('local ')) return 'SUB';
  if (/=\s*[^=]+\s*\*\s*[^=]+/.test(s) && !s.includes('local ')) return 'MUL';
  if (/=\s*[^=]+\s*\/\s*[^=]+/.test(s)) return 'DIV';
  if (/=\s*[^=]+\s*%\s*[^=]+/.test(s)) return 'MOD';
  if (/=\s*[^=]+\s*\^\s*[^=]+/.test(s)) return 'POW';
  if (/=\s*#[A-Za-z_]\w*\[/.test(s)) return 'LEN';
  if (/=\s*not\s+[A-Za-z_]\w*\[/.test(s)) return 'NOT';
  if (/=\s*-\s*[A-Za-z_]\w*\[/.test(s)) return 'UNM';
  if (/=\s*\{\s*\}/.test(s)) return 'NEWTABLE';
  if ((ctx?.protoVar && s.includes(`${ctx.protoVar}[`)) || /=\s*[A-Za-z_]\w*\s*\([^,]+,\s*\(?nil\)?\s*,/.test(s)) {
    return 'CLOSURE';
  }
  if (/\.?\.[A-Za-z_]\w*\[/.test(s) && s.includes('for ')) return 'CONCAT';
  if (s.includes('return(') || s.startsWith('return ')) return 'RETURN';
  if (/\[[A-Za-z_]\w*\+1\]\s*=\s*[A-Za-z_]\w*;/.test(s) || (s.includes('+1]') && s.includes('[') && !s.includes('for '))) {
    return 'SELF';
  }
  if (/^if\s*\(/.test(s)) {
    if (s.includes('==')) return 'EQ';
    if (s.includes('~=')) return 'NEQ';
    if (s.includes('<=')) return 'LE';
    if (s.includes('<')) return 'LT';
    if (s.includes('>=')) return 'GE';
    if (s.includes('>')) return 'GT';
    if (s.includes('else')) return 'TESTSET';
    return 'TEST';
  }
  if (/^[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\[\s*[A-Za-z_]\w*\s*\]/.test(s)) return 'JMP';
  if (s.includes('0+(') || (s.includes('+3]') && s.includes('+2]'))) return 'FORLOOP';
  if (s.includes('-=') || s.includes('FORPREP') || (s.includes('+2]') && s.includes('for '))) return 'FORPREP';

  // Distinguish table create call e[A] = tableCreate(B)
  if (/^[A-Za-z_]\w*\s*\[\s*[A-Za-z_]\w*\s*\[[^\]]+\]\s*\]\s*=\s*[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*\[[^\]]+\]\s*\)/.test(s)) {
    return 'NEWTABLE';
  }

  // Distinguish GETGLOBAL, SETGLOBAL, LOADK, MOVE, GETTABLE, SETTABLE using VmContext
  if (ctx?.envVar && new RegExp(`=\\s*${ctx.envVar}\\s*\\[`).test(s)) {
    return 'GETGLOBAL';
  }
  if (ctx?.envVar && new RegExp(`^${ctx.envVar}\\s*\\[`).test(s)) {
    return 'SETGLOBAL';
  }
  if (ctx?.constVar && new RegExp(`=\\s*${ctx.constVar}\\s*\\[`).test(s)) {
    return 'LOADK';
  }
  if (ctx?.regVar && new RegExp(`^${ctx.regVar}\\[[^\\]]+\\]\\s*=\\s*${ctx.regVar}\\[[^\\]]+\\]\\[`).test(s)) {
    return 'GETTABLE';
  }
  if (ctx?.regVar && new RegExp(`^${ctx.regVar}\\[[^\\]]+\\]\\s*=\\s*${ctx.regVar}\\[[^\\]]+\\]$`).test(s)) {
    return 'MOVE';
  }

  if (s.includes('getfenv') || /=\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]/.test(s)) {
    if (/^[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\s*=\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\[/.test(s)) {
      return 'GETTABLE';
    }
    if (/^[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\s*=\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]$/.test(s)) {
      return 'MOVE/GETGLOBAL';
    }
  }
  if (s.includes('function(') && s.includes('...')) return 'CLOSURE';
  if (s.includes('for ') && s.includes('](') && s.includes('nil')) return 'CALL';
  if (s.includes('for ') && s.includes('=') && s.includes('+')) return 'SETLIST';
  if (s.includes('(') && s.includes(')') && (s.includes('r(') || s.includes('d('))) return 'CALL';
  if (/^[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\[/.test(s)) return 'SETTABLE';
  if (/^[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\s*=\s*[A-Za-z_]\w*\[[^\]]+\]$/.test(s)) return 'LOADK';
  if (/^[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]\s*=\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\[[^\]]+\]\]/.test(s)) return 'GETUPVAL';
  return 'VM_OP';
}

/**
 * Inspects PSU's binary-search opcode dispatch tree in the VM loop to map every numeric opcode ID
 * to its semantic operation(s) and detect compound superoperators.
 */
export function extractPsuOpcodeMap(resolvedCode: string): Map<number, OpcodeSemanticInfo> {
  const opMap = new Map<number, OpcodeSemanticInfo>();

  // Locate VM dispatch loop
  const vmStart = resolvedCode.search(
    /while\s*\(?\s*true\s*\)?\s*do[\s\S]{0,200}?if\s*\(?[A-Za-z_]\w*\s*<=|repeat\s+local\s+[A-Za-z_]\w*\s*=[\s\S]{0,200}?if\s*\(?[A-Za-z_]\w*\s*<=/
  );
  if (vmStart === -1) return opMap;

  const vmCtx = detectVmContext(resolvedCode, vmStart);

  // Extract exact loop chunk: parse from vmStart and trim at luaparse's closing wrapper `end)` boundary if encountered!
  const vmSliceRaw = resolvedCode.slice(vmStart);
  let desugared = desugarLuauSyntax(vmSliceRaw).code;
  let astRange: luaparse.Chunk | null = null;
  try {
    astRange = luaparse.parse(desugared, { luaVersion: '5.3', scope: false, ranges: true });
  } catch (err: unknown) {
    const parseErr = err as { index?: number; message?: string };
    if (typeof parseErr.index === 'number' && parseErr.index > 40) {
      desugared = desugared.slice(0, parseErr.index);
      try {
        astRange = luaparse.parse(desugared, { luaVersion: '5.3', scope: false, ranges: true });
      } catch {
        return opMap;
      }
    } else {
      return opMap;
    }
  }

  // Deep recursive search for the first dispatch IfStatement inside WhileStatement / RepeatStatement
  let rootIf: luaparse.IfStatement | null = null;
  const visited = new Set<object>();
  const findIfDeep = (node: unknown, insideLoop: boolean): void => {
    if (!node || typeof node !== 'object' || rootIf) return;
    if (visited.has(node)) return;
    visited.add(node);

    if (Array.isArray(node)) {
      for (const item of node) {
        if (rootIf) break;
        findIfDeep(item, insideLoop);
      }
      return;
    }

    const obj = node as Record<string, unknown>;
    const t = obj.type as string | undefined;
    if (t === 'IfStatement' && insideLoop) {
      rootIf = node as luaparse.IfStatement;
      return;
    }
    const nextInside = insideLoop || t === 'WhileStatement' || t === 'RepeatStatement';
    for (const [k, v] of Object.entries(obj)) {
      if (k === 'range' || k === 'loc' || k === 'type') continue;
      if (v && typeof v === 'object') {
        findIfDeep(v, nextInside);
      }
    }
  };
  findIfDeep(astRange, false);
  if (!rootIf) return opMap;

  const evalCond = (cond: luaparse.Expression, opId: number): boolean | null => {
    if (cond.type === 'BinaryExpression') {
      const right = cond.right;
      let rhs: number | null = null;
      if (right.type === 'NumericLiteral') rhs = right.value;
      else if (right.type === 'UnaryExpression' && right.operator === '-') {
        const arg = right.argument as luaparse.Expression | undefined;
        if (arg && arg.type === 'NumericLiteral') rhs = -arg.value;
      }
      if (rhs === null) return null;
      if (cond.operator === '<=') return opId <= rhs;
      if (cond.operator === '<') return opId < rhs;
      if (cond.operator === '>=') return opId >= rhs;
      if (cond.operator === '>') return opId > rhs;
      if (cond.operator === '==') return opId === rhs;
    }
    return null;
  };

  // Discover upper opcode bound from all numeric literals in dispatch `if` conditions
  let maxOp = 0;
  const collectNums = (node: unknown): void => {
    if (!node || typeof node !== 'object') return;
    const n = node as { type?: string; clauses?: Array<{ condition?: unknown; body?: unknown[] }> };
    if (n.type === 'IfStatement' && Array.isArray(n.clauses)) {
      for (const cl of n.clauses) {
        if (cl.condition && typeof cl.condition === 'object') {
          const c = cl.condition as { right?: { type?: string; value?: number } };
          if (c.right?.type === 'NumericLiteral' && typeof c.right.value === 'number') {
            maxOp = Math.max(maxOp, c.right.value + 2);
          }
        }
        if (Array.isArray(cl.body)) cl.body.forEach(collectNums);
      }
    }
  };
  collectNums(rootIf);
  maxOp = Math.min(Math.max(maxOp, 32), 260);

  const traceLeafBody = (stmts: luaparse.Statement[], opId: number): luaparse.Statement[] | null => {
    if (stmts.length === 1 && stmts[0].type === 'IfStatement') {
      const ifStmt = stmts[0];
      for (const cl of ifStmt.clauses) {
        if (cl.type === 'ElseClause') {
          return traceLeafBody(cl.body, opId);
        }
        const match = evalCond(cl.condition, opId);
        if (match === true) {
          return traceLeafBody(cl.body, opId);
        }
      }
      return null;
    }
    return stmts;
  };

  for (let opId = 0; opId <= maxOp; opId++) {
    const leaf = traceLeafBody([rootIf], opId);
    if (!leaf) continue;
    if (leaf.length === 0) {
      opMap.set(opId, {
        opId,
        summary: 'NOP',
        subOps: ['NOP'],
        rawSnippet: '',
      });
      continue;
    }
    const firstRange = leaf[0].range;
    const lastRange = leaf[leaf.length - 1].range;
    if (!firstRange || !lastRange) continue;
    const snippet = desugared.slice(firstRange[0], lastRange[1]);
    const microParts = snippet
      .split(/\b[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\[[A-Za-z_]\w*\]\s*;?/)
      .map((p) => p.trim())
      .filter(Boolean);
    const subOps = microParts.map((part) => classifyPsuMicroOp(part, vmCtx));
    const summary =
      subOps.length > 1
        ? `SUPEROP(${subOps.slice(0, 4).join(' -> ')}${subOps.length > 4 ? ` +${subOps.length - 4}` : ''})`
        : subOps[0] || `OP_${opId}`;
    opMap.set(opId, {
      opId,
      summary,
      subOps,
      rawSnippet: snippet,
    });
  }

  return opMap;
}

function formatConstValue(val: string | number | boolean | null | undefined): string {
  if (val === null || val === undefined) return 'nil';
  if (typeof val === 'string') return formatLuaStringLiteral(val);
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  return String(val);
}

/**
 * Formats unpacked PSU bytecode (constants, prototypes, decoded opcodes, and pseudo-Lua lifting).
 */
function renderUnpackedPsuOutput(
  version: ResolvedPsuVersion,
  root: PsuProto,
  opMap: Map<number, OpcodeSemanticInfo>,
  banner: string | null
): string {
  const counts = countProtosAndInsts(root);
  const lines: string[] = [
    `-- PSU ${version === 'psu40' ? '4.0' : version === 'psu45' ? '4.5' : '5.0'} Bytecode Unpacked & Lifted`,
    ...(banner ? [`-- Banner: ${banner}`] : []),
    `-- Prototypes: ${counts.protos} | Instructions: ${counts.insts} | Dispatch Opcodes: ${opMap.size}`,
    '',
  ];

  const renderProto = (proto: PsuProto, indentLevel: number): void => {
    const pad = '  '.repeat(indentLevel);
    const params = Array.from({ length: proto.numParams }, (_, i) => `arg${i}`).join(', ');
    lines.push(
      `${pad}-- Proto #${proto.protoIndex} (params=${proto.numParams}, maxStack=${proto.maxStack}, consts=${proto.constants.length}, insts=${proto.instructions.length}, subProtos=${proto.protos.length})`
    );
    lines.push(
      proto.protoIndex === 0
        ? `${pad}local function __psu_main(${params || '...'})`
        : `${pad}local function __proto_${proto.protoIndex}(${params || '...'})`
    );

    const innerPad = '  '.repeat(indentLevel + 1);
    if (proto.constants.length > 0) {
      const printableConsts = proto.constants
        .map((c, idx) => (typeof c === 'string' && c.length > 0 ? `[${idx}]=${formatLuaStringLiteral(c)}` : null))
        .filter((x): x is string => x !== null)
        .slice(0, 24);
      if (printableConsts.length > 0) {
        lines.push(`${innerPad}-- Key strings: ${printableConsts.join(', ')}${proto.constants.length > 24 ? ', ...' : ''}`);
      }
    }

    const resolveK = (idxOrVal: number | string | boolean | null, alreadyResolved?: boolean): string => {
      if (alreadyResolved) return formatConstValue(idxOrVal);
      if (typeof idxOrVal === 'number' && idxOrVal >= 0 && idxOrVal < proto.constants.length) {
        return formatConstValue(proto.constants[idxOrVal]);
      }
      return typeof idxOrVal === 'number' ? formatConstValue(idxOrVal) : formatConstValue(idxOrVal);
    };

    // Lift instructions cleanly (handling PSU 4.0's C-as-dest vs PSU 4.5's A-as-dest)
    for (const inst of proto.instructions) {
      const info = opMap.get(inst.op);
      const opLabel = info ? info.summary : `OP_${inst.op}`;
      const dstReg =
        version === 'psu40' && inst.a === 0 && typeof inst.c === 'number' && inst.c !== 0
          ? `R${inst.c}`
          : typeof inst.a === 'number'
            ? `R${inst.a}`
            : formatConstValue(inst.a);
      const aStr = typeof inst.a === 'number' ? `R${inst.a}` : formatConstValue(inst.a);
      const bStr = inst.bIsInstRef
        ? `PC_${inst.b}`
        : typeof inst.b === 'number'
          ? `R${inst.b}`
          : formatConstValue(inst.b);
      const cStr = typeof inst.c === 'number' ? `R${inst.c}` : formatConstValue(inst.c);

      let liftedLine = '';
      if (opLabel === 'NOP') {
        liftedLine = `-- nop (PC=${inst.index})`;
      } else if (opLabel === 'LOADK') {
        liftedLine = `${dstReg} = ${resolveK(inst.b, inst.bResolvedByFlag)}`;
      } else if (opLabel === 'NEWTABLE') {
        liftedLine = `${dstReg} = {} -- table.create(${typeof inst.b === 'number' ? inst.b : 0})`;
      } else if (opLabel === 'GETGLOBAL') {
        liftedLine = `${dstReg} = _ENV[${resolveK(inst.b, inst.bResolvedByFlag)}]`;
      } else if (opLabel === 'SETGLOBAL') {
        liftedLine = `_ENV[${resolveK(inst.a, typeof inst.a !== 'number')}] = ${bStr}`;
      } else if (opLabel === 'MOVE') {
        liftedLine = `${dstReg} = ${bStr}`;
      } else if (opLabel === 'MOVE/GETGLOBAL' && typeof inst.b === 'string') {
        liftedLine = `${dstReg} = _ENV[${bStr}]`;
      } else if (opLabel === 'GETTABLE') {
        liftedLine = `${dstReg} = ${bStr}[${cStr}]`;
      } else if (opLabel === 'SETTABLE') {
        liftedLine = `${aStr}[${bStr}] = ${cStr}`;
      } else if (opLabel === 'RETURN') {
        liftedLine = `return ${aStr}`;
      } else if (opLabel === 'CLOSURE') {
        liftedLine = `${dstReg} = __proto_${typeof inst.b === 'number' ? inst.b : '?'}`;
      } else if (opLabel === 'JMP') {
        liftedLine = `goto PC_${inst.b}`;
      } else if (opLabel === 'CALL') {
        liftedLine = `${aStr}(...) -- B=${bStr}, C=${cStr}`;
      } else {
        liftedLine = `${opLabel.padEnd(14, ' ')} ${aStr}, ${bStr}, ${cStr}`;
      }

      const nextNote =
        inst.nextIndex !== undefined && inst.nextIndex !== inst.index + 1
          ? ` -> next PC_${inst.nextIndex}`
          : '';
      lines.push(
        `${innerPad}-- [${String(inst.index).padStart(3, '0')}] op=${inst.op} (${opLabel})${nextNote}`
      );
      lines.push(`${innerPad}${liftedLine}`);
    }

    for (const child of proto.protos) {
      lines.push('');
      renderProto(child, indentLevel + 1);
    }

    lines.push(`${pad}end`);
  };

  renderProto(root, 0);
  lines.push('');
  lines.push('return __psu_main(...)');

  if (opMap.size > 0) {
    lines.push('');
    lines.push(`-- ============================================================`);
    lines.push(`-- Recovered VM Dispatch Opcodes (${opMap.size} opcodes)`);
    lines.push(`-- ============================================================`);
    for (const info of Array.from(opMap.values()).slice(0, 128)) {
      lines.push(
        `--   op[${String(info.opId).padStart(3, ' ')}] -> ${info.summary}${
          info.subOps.length > 1 ? ` (${info.subOps.length} fused ops)` : ''
        }`
      );
    }
  }
  return lines.join('\n');
}

/**
 * Full PSU 4.0 / 4.5 / 5.0 4-stage static + bytecode decoder.
 */
export function decodePsuScript(
  inputCode: string,
  version: ResolvedPsuVersion
): PsuDecodeResult {
  const warnings: string[] = [];
  let working = inputCode;
  let bannerText: string | null = null;
  let strippedDecoyBytes = 0;
  let payloadWasStripped = false;
  let unwrappedClosures = 0;
  const decoyStrings: string[] = [];

  if (version === 'psu50' || (inputCode.includes('_local ') && inputCode.includes('_end else'))) {
    const unwrap = unwrapPsu50Source(inputCode);
    working = unwrap.cleaned;
    bannerText = unwrap.bannerText;
    strippedDecoyBytes = unwrap.strippedDecoyBytes;
    payloadWasStripped = unwrap.payloadWasStripped;
    unwrappedClosures = unwrap.unwrappedClosures;
    decoyStrings.push(...unwrap.decoyStrings);
    if (strippedDecoyBytes > 0) {
      warnings.push(`Quarantined ${Math.round(strippedDecoyBytes / 1024)} KB PSU 5.0 decoy/broken preamble.`);
    }
    if (payloadWasStripped) {
      warnings.push('PSU 5.0 embedded bytecode string was replaced with "{}" in the source wrapper; VM opcodes and key-table strings were still recovered.');
    }
  } else {
    const bm = inputCode.slice(0, 2000).match(/(This\s+file\s+was\s+obfuscated\s+using\s+PSU\s+Obfuscator[^\n"']*)/i);
    if (bm) bannerText = bm[1].trim();
  }

  // Stage 1: Beautified (size-safe after PSU 5.0 decoy quarantine)
  const desugared = desugarLuauSyntax(working);
  const stage1Beautified = beautifyLua(desugared.code).code;

  // Stage 2: Extract Key-Table + Inline References + Decode Strings
  const tableInfo = extractPsuKeyTable(working);
  const env = new Map<string, string | number>();
  if (bannerText) {
    // Bind any banner local like `local P = "This file was..."` or `local j = _a22...`
    const bannerVarMatch = working.match(/\blocal\s+([A-Za-z_]\w*)\s*=\s*(?:["']This |_[0-9a-f]+)/);
    if (bannerVarMatch) env.set(bannerVarMatch[1], bannerText);
    env.set('P', bannerText);
    env.set('j', bannerText);
  }

  let stage2Source = working;
  let replacedTableRefs = 0;
  const tableConstants: DecodedConstant[] = [];
  let topEnv = new Map<string, string | number>(env);
  let prePayloadEnv = new Map<string, string | number>(env);

  if (tableInfo) {
    const res = resolvePsuTableReferences(
      working.slice(0, tableInfo.tableStartIdx),
      tableInfo.paramName,
      tableInfo.tableMap,
      env
    );
    stage2Source = res.code;
    replacedTableRefs = res.replacedCount;
    topEnv = res.topLevelBindings;
    prePayloadEnv = res.prePayloadBindings;
    for (const [k, v] of res.topLevelBindings.entries()) env.set(k, v);

    for (const entry of tableInfo.rawEntries) {
      if (typeof entry.value === 'string' && entry.value.length > 0) {
        tableConstants.push({
          index: tableConstants.length + 1,
          rawEncoded: `table[${String(entry.key)}]`,
          decodedValue: entry.value,
          encodingType: 'PSU-Table',
          isPrintable: /^[\x20-\x7e\r\n\t]+$/.test(entry.value),
          referenceCount: 1,
        });
      }
    }
  } else {
    warnings.push('Could not locate trailing PSU constant key table; AST analysis proceeded directly.');
  }

  // Extract opcode dispatch semantics from VM AST
  const opMap = extractPsuOpcodeMap(stage2Source);

  // Locate intact `"PSU|<base36>"` bytecode literal and unpack LZW + Binary chunks
  let rootProto: PsuProto | null = null;
  let lzwConstants: DecodedConstant[] = [];
  let antiTamperBypassed = false;

  const psuMatch = stage2Source.match(/"PSU\|([0-9A-Za-z]{16,})"/);
  if (psuMatch && psuMatch.index !== undefined) {
    const fullStr = `PSU|${psuMatch[1]}`;
    const afterLiteral = stage2Source.slice(psuMatch.index + psuMatch[0].length, psuMatch.index + psuMatch[0].length + 220);

    // Cursor offset: `), (<cursorExpr>);` right after `"PSU|..."`
    let initCursor1Based = 1;
    const cursorMatch = afterLiteral.match(/^\s*\)\s*,\s*([^;]+)\s*;/);
    if (cursorMatch) {
      const cVal = evalPsuConstExpr(cursorMatch[1], prePayloadEnv);
      if (typeof cVal === 'number' && Number.isFinite(cVal) && cVal >= 1) {
        initCursor1Based = Math.trunc(cVal);
      }
    }

    // LZW parameters right before `"PSU|..."`
    const beforeLiteral = stage2Source.slice(Math.max(0, psuMatch.index - 1800), psuMatch.index);
    let initDictSize = 256;
    const dictMatch = beforeLiteral.match(/for\s+[A-Za-z_]\w*\s*=\s*0\s*,\s*([A-Za-z_]\w*)\s*-\s*1\s+do/);
    if (dictMatch) {
      const dictVar = dictMatch[1];
      const declRegex = new RegExp(`\\blocal\\s+${dictVar}\\s*=\\s*([^;]+);`);
      const declM = beforeLiteral.match(declRegex);
      if (declM) {
        const evaluated = evalPsuConstExpr(declM[1], prePayloadEnv);
        if (typeof evaluated === 'number' && evaluated >= 128 && evaluated <= 4096) {
          initDictSize = Math.trunc(evaluated);
        }
      }
    }

    let startSlice = 5;
    const sliceArgMatch = beforeLiteral.match(/\bn\s*=\s*[A-Za-z_]\w*\(\s*n\s*,/);
    if (sliceArgMatch && sliceArgMatch.index !== undefined) {
      const openP = beforeLiteral.indexOf('(', sliceArgMatch.index);
      const closeP = openP !== -1 ? findMatchingDelimiter(beforeLiteral, openP, '(', ')') : -1;
      if (closeP !== -1) {
        const args = splitTopLevelItems(beforeLiteral.slice(openP + 1, closeP));
        if (args.length >= 2) {
          const sv = evalPsuConstExpr(args[1], prePayloadEnv);
          if (typeof sv === 'number' && sv >= 1 && sv <= 16) startSlice = Math.trunc(sv);
        }
      }
    }

    // Decompress LZW
    const rawBytes = decompressPsuLzw(fullStr, startSlice, initDictSize, 36, 36);
    if (rawBytes) {
      // Determine initial XOR key using pristine prePayloadEnv (not post-seed deserializer locals!)
      let initXorKey: number | null = null;
      if (version === 'psu45' || beforeLiteral.includes('function()')) {
        initXorKey = evalPsuSeedClosureInFengari(stage2Source, prePayloadEnv);
        if (initXorKey !== null) antiTamperBypassed = true;
      }
      if (initXorKey === null) {
        const xorDecl = beforeLiteral.match(/\blocal\s+([A-Za-z_]\w*)\s*=\s*([^;]+);\s*local\s+[A-Za-z_]\w*\s*=\s*\(?\s*#/);
        if (xorDecl) {
          const val = evalPsuConstExpr(xorDecl[2], prePayloadEnv);
          if (typeof val === 'number') initXorKey = Math.trunc(val);
        }
      }
      if (initXorKey !== null) {
        const spec = extractDeserializerSpec(stage2Source, topEnv);
        const parsed = parsePsuBytecode(rawBytes, initCursor1Based - 1, initXorKey, spec);
        if (parsed.root) {
          rootProto = parsed.root;
          lzwConstants = parsed.decodedStrings;
        } else if (parsed.error) {
          warnings.push(`Bytecode parser note: ${parsed.error}`);
        }
      } else {
        warnings.push('Could not determine initial XOR seed for LZW bytecode stream.');
      }
    } else {
      warnings.push('Found PSU| literal, but LZW stream failed base-36 dictionary decompression (likely decoy or stripped).');
    }
  } else {
    warnings.push('No intact PSU| LZW bytecode literal found in script.');
  }

  // Merge decoded constants (LZW payload strings first, then printable PSU table strings)
  const mergedConstants: DecodedConstant[] = [];
  for (const lc of lzwConstants) {
    mergedConstants.push({ ...lc, index: mergedConstants.length + 1 });
  }
  const seenVals = new Set(mergedConstants.map((c) => c.decodedValue));
  for (const tc of tableConstants) {
    if (!seenVals.has(tc.decodedValue)) {
      seenVals.add(tc.decodedValue);
      mergedConstants.push({ ...tc, index: mergedConstants.length + 1 });
    }
  }

  const stage2Beautified = beautifyLua(desugarLuauSyntax(stage2Source).code).code;
  const stage2Header = [
    `-- PSU ${version === 'psu40' ? '4.0' : version === 'psu45' ? '4.5' : '5.0'} Constant Table & Strings Resolved`,
    `-- Inlined ${replacedTableRefs} lookup-table references · Extracted ${mergedConstants.length} constants`,
    ...(strippedDecoyBytes > 0 ? [`-- Stripped ${Math.round(strippedDecoyBytes / 1024)} KB v5.0 decoy wrapper`] : []),
    '',
  ].join('\n');

  // Stage 3: Folded AST (remove dead PSU arithmetic stubs, simplify expressions, annotate VM opcodes)
  let stage3Source = stage2Source;
  let foldedCount = replacedTableRefs + unwrappedClosures;

  // Fold arithmetic expressions in parentheses like `((123 + 45))`
  stage3Source = stage3Source.replace(/\(\s*(-?\d+(?:\s*[+\-*/%^]\s*-?\d+)+)\s*\)/g, (_m, expr) => {
    const v = tryEvalLuaMathExpr(expr);
    if (v !== null && Number.isFinite(v)) {
      foldedCount++;
      return String(v);
    }
    return _m;
  });

  // Remove unused PSU 4.5 / 5.0 dead `local function o(l,e,...) ... end;if _ENV` stub
  const deadStubMatch = stage3Source.match(
    /\blocal\s+function\s+[A-Za-z_]\w*\s*\(\s*[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*,\s*\.\.\.\s*\)\s*if\s*\([^)]*==\d{6,}[\s\S]{100,4500}?\belse\s+end\s*;?\s*(?=if\s+_ENV)/
  );
  if (deadStubMatch && deadStubMatch.index !== undefined) {
    stage3Source =
      stage3Source.slice(0, deadStubMatch.index) +
      '-- [Removed unused PSU anti-decompiler stub function]\n' +
      stage3Source.slice(deadStubMatch.index + deadStubMatch[0].length);
    foldedCount++;
  }

  const stage3Beautified = beautifyLua(desugarLuauSyntax(stage3Source).code).code;
  const stage3Header = [
    `-- PSU ${version === 'psu40' ? '4.0' : version === 'psu45' ? '4.5' : '5.0'} Constant-Folded VM`,
    `-- ${foldedCount} transforms applied · ${opMap.size} VM dispatch opcodes classified`,
    '',
  ].join('\n');

  // Stage 4: Unpacked Bytecode + Lifted Pseudo-Lua (or Disassembled VM Opcode Map if stripped)
  const counts = countProtosAndInsts(rootProto);
  let stage4Unpacked: string;
  if (rootProto) {
    stage4Unpacked = renderUnpackedPsuOutput(version, rootProto, opMap, bannerText);
  } else {
    const opSummaryLines = Array.from(opMap.values())
      .slice(0, 120)
      .map(
        (info) =>
          `--   op[${String(info.opId).padStart(3, ' ')}] -> ${info.summary}${
            info.subOps.length > 1 ? ` (${info.subOps.length} fused ops)` : ''
          }`
      );
    stage4Unpacked = [
      `-- PSU ${version === 'psu40' ? '4.0' : version === 'psu45' ? '4.5' : '5.0'} Static VM Analysis`,
      ...(bannerText ? [`-- Banner: ${bannerText}`] : []),
      ...warnings.map((w) => `-- Note: ${w}`),
      '',
      `-- Recovered Dispatch Table (${opMap.size} opcodes):`,
      ...(opSummaryLines.length > 0 ? opSummaryLines : ['--   (No dispatch opcodes found)']),
      '',
      '-- Cleaned & Folded VM Tail:',
      stage3Beautified,
    ].join('\n');
  }

  const versionLabel =
    version === 'psu40'
      ? 'PSU Obfuscator 4.0.A'
      : version === 'psu45'
        ? 'PSU Obfuscator 4.5.A'
        : 'PSU Obfuscator 5.0.A';

  return {
    version,
    detectedSignature: versionLabel,
    stage1Beautified: `-- PSU ${version === 'psu40' ? '4.0' : version === 'psu45' ? '4.5' : '5.0'} Formatted Source\n${stage1Beautified}`,
    stage2Strings: stage2Header + stage2Beautified,
    stage3Folded: stage3Header + stage3Beautified,
    stage4Unpacked,
    constants: mergedConstants,
    replacedTableRefs,
    foldedCount,
    rootProto,
    protoCount: counts.protos,
    instructionCount: counts.insts,
    opcodeCount: opMap.size,
    antiTamperBypassed,
    warnings,
  };
}
