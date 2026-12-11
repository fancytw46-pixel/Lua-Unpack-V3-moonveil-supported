import { DecodedConstant } from '../types/deobfuscator';
import { beautifyLua, LuaToken, tokenizeLua } from './luaLexer';

export interface ConstantDecodeReport {
  code: string;
  constants: DecodedConstant[];
  replacedCallsCount: number;
  detectedSignature: string;
  hasVM: boolean;
  hasControlFlowFlattening: boolean;
}

/**
 * Evaluates pure constant integer arithmetic expressions like `-712764-(-719300)` or `1570498440%14677494`.
 * Uses Lua's floor-modulo semantics for `%` on integers.
 */
export function tryEvalLuaMathExpr(expr: string): number | null {
  const cleaned = expr.trim();
  if (!cleaned) return null;
  // Security/sanity whitelist: only digits, whitespace, parentheses, +, -, *, /, %, ^, ., e, E
  if (!/^[0-9+\-*/%^().\s_eE]+$/.test(cleaned)) return null;

  const tokens = tokenizeLua(cleaned).filter((t) => t.type !== 'whitespace' && t.type !== 'newline');
  if (tokens.length === 0) return null;

  let pos = 0;
  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];

  function parseExpr(): number | null {
    return parseAddSub();
  }

  function parseAddSub(): number | null {
    let left = parseMulDiv();
    if (left === null) return null;
    while (peek() && (peek().value === '+' || peek().value === '-')) {
      const op = consume().value;
      const right = parseMulDiv();
      if (right === null) return null;
      left = op === '+' ? left + right : left - right;
    }
    return left;
  }

  function parseMulDiv(): number | null {
    let left = parseUnary();
    if (left === null) return null;
    while (
      peek() &&
      (peek().value === '*' || peek().value === '/' || peek().value === '//' || peek().value === '%')
    ) {
      const op = consume().value;
      const right = parseUnary();
      if (right === null) return null;
      if (op === '*') left = left * right;
      else if (op === '/') {
        if (right === 0) return null;
        left = left / right;
      } else if (op === '//') {
        if (right === 0) return null;
        left = Math.floor(left / right);
      } else {
        if (right === 0) return null;
        // Lua modulo: a - floor(a/b)*b
        left = left - Math.floor(left / right) * right;
      }
    }
    return left;
  }

  function parseUnary(): number | null {
    if (peek() && (peek().value === '-' || peek().value === '+')) {
      const op = consume().value;
      const val = parseUnary();
      if (val === null) return null;
      return op === '-' ? -val : val;
    }
    return parsePow();
  }

  function parsePow(): number | null {
    const base = parsePrimary();
    if (base === null) return null;
    if (peek() && peek().value === '^') {
      consume();
      const exp = parseUnary();
      if (exp === null) return null;
      return Math.pow(base, exp);
    }
    return base;
  }

  function parsePrimary(): number | null {
    const t = peek();
    if (!t) return null;
    if (t.value === '(') {
      consume();
      const inner = parseExpr();
      if (inner === null || peek()?.value !== ')') return null;
      consume();
      return inner;
    }
    if (t.type === 'number') {
      consume();
      const n = Number(t.value.replace(/_/g, ''));
      return Number.isFinite(n) ? n : null;
    }
    return null;
  }

  const result = parseExpr();
  if (result === null || pos !== tokens.length || !Number.isFinite(result)) return null;
  return result;
}

function unescapeLuaQuotedString(tokenValue: string): string {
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
    else if (esc === 'x' && i + 2 < inner.length) {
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

export function formatLuaStringLiteral(str: string, bytes?: Uint8Array): string {
  if (bytes) {
    const isAsciiPrintable = Array.from(bytes).every(
      (b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9
    );
    if (!isAsciiPrintable) {
      // Render readable hex escapes for raw binary strings
      let out = '"';
      for (const b of bytes) {
        if (b === 34) out += '\\"';
        else if (b === 92) out += '\\\\';
        else if (b >= 32 && b <= 126) out += String.fromCharCode(b);
        else out += '\\' + String(b).padStart(3, '0');
      }
      return out + '"';
    }
  }
  let escaped = '';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 34) escaped += '\\"';
    else if (code === 92) escaped += '\\\\';
    else if (code === 10) escaped += '\\n';
    else if (code === 13) escaped += '\\r';
    else if (code === 9) escaped += '\\t';
    else if (code >= 32 && code <= 126) escaped += str[i];
    else if (code < 256) escaped += '\\' + String(code).padStart(3, '0');
    else escaped += str[i];
  }
  return `"${escaped}"`;
}

function bytesToDisplayString(bytes: Uint8Array): { text: string; isPrintable: boolean } {
  const isPrintable = Array.from(bytes).every(
    (b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9
  );
  if (isPrintable) {
    return {
      text: new TextDecoder('utf-8', { fatal: false }).decode(bytes),
      isPrintable: true,
    };
  }
  const hexPreview = Array.from(bytes.slice(0, 16))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
  return {
    text: `<binary ${bytes.length}B: ${hexPreview}${bytes.length > 16 ? ' ...' : ''}>`,
    isPrintable: false,
  };
}

function parseAlphabetTable(tableContent: string): Record<string, number> | null {
  const map: Record<string, number> = {};
  const tokens = tokenizeLua(tableContent).filter((t) => t.type !== 'whitespace' && t.type !== 'newline');
  let i = 0;
  let count = 0;

  while (i < tokens.length) {
    const t = tokens[i];
    if (t.value === '{' || t.value === '}' || t.value === ',' || t.value === ';') {
      i++;
      continue;
    }

    let key: string | null = null;
    let valStart = -1;

    if (t.type === 'identifier' && tokens[i + 1]?.value === '=') {
      key = t.value;
      valStart = i + 2;
    } else if (t.value === '[' && tokens[i + 1]?.type === 'string' && tokens[i + 2]?.value === ']' && tokens[i + 3]?.value === '=') {
      key = unescapeLuaQuotedString(tokens[i + 1].value);
      valStart = i + 4;
    }

    if (key !== null && valStart !== -1) {
      let valEnd = valStart;
      let pDepth = 0;
      while (valEnd < tokens.length) {
        const vt = tokens[valEnd];
        if (vt.value === '(') pDepth++;
        else if (vt.value === ')') pDepth = Math.max(0, pDepth - 1);
        else if (pDepth === 0 && (vt.value === ',' || vt.value === ';' || vt.value === '}')) break;
        valEnd++;
      }
      const exprText = tokens
        .slice(valStart, valEnd)
        .map((x) => x.value)
        .join('');
      const evaled = tryEvalLuaMathExpr(exprText);
      if (evaled !== null) {
        map[key] = evaled;
        count++;
      }
      i = valEnd + 1;
      continue;
    }

    i++;
  }

  return count >= 32 ? map : null;
}

function decodePrometheusBase64(encoded: string, map: Record<string, number>): Uint8Array {
  const bytes: number[] = [];
  let acc = 0;
  let count = 0;
  for (let idx = 0; idx < encoded.length; idx++) {
    const ch = encoded[idx];
    const r = map[ch];
    if (r !== undefined) {
      acc += r * Math.pow(64, 3 - count);
      count++;
      if (count === 4) {
        count = 0;
        bytes.push(Math.floor(acc / 65536) & 0xff);
        bytes.push(Math.floor((acc % 65536) / 256) & 0xff);
        bytes.push(acc % 256);
        acc = 0;
      }
    } else if (ch === '=') {
      bytes.push(Math.floor(acc / 65536) & 0xff);
      if (idx + 1 >= encoded.length || encoded[idx + 1] !== '=') {
        bytes.push(Math.floor((acc % 65536) / 256) & 0xff);
      }
      break;
    }
  }
  return new Uint8Array(bytes);
}

function decodePrometheusAscii85(encoded: string, map: Record<string, number>): Uint8Array {
  const bytes: number[] = [];
  let c = 0;
  const len = encoded.length;
  while (c < len) {
    const remaining = len - c;
    const chunkLen = remaining >= 5 ? 5 : remaining;
    let u = 0;
    let valid = chunkLen > 1;
    for (let j = 0; j < 5; j++) {
      let digit: number;
      if (j < chunkLen) {
        const mapped = map[encoded[c + j]];
        if (mapped === undefined) {
          valid = false;
          break;
        }
        digit = mapped;
      } else {
        digit = 84;
      }
      u = u * 85 + digit;
    }
    if (valid) {
      const b1 = Math.floor(u / 16777216) % 256;
      const b2 = Math.floor(u / 65536) % 256;
      const b3 = Math.floor(u / 256) % 256;
      const b4 = u % 256;
      if (chunkLen === 5) bytes.push(b1, b2, b3, b4);
      else if (chunkLen === 4) bytes.push(b1, b2, b3);
      else if (chunkLen === 3) bytes.push(b1, b2);
      else if (chunkLen === 2) bytes.push(b1);
    }
    c += chunkLen;
  }
  return new Uint8Array(bytes);
}

function tryDecodeStandardBase64(str: string): string | null {
  if (str.length < 4 || str.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]+=*$/.test(str)) return null;
  try {
    const bin = atob(str);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const printable = Array.from(bytes).every((b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9);
    if (!printable) return null;
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export function detectObfuscatorSignature(src: string): {
  signature: string;
  hasVM: boolean;
  hasControlFlowFlattening: boolean;
} {
  const lower = src.slice(0, 1000).toLowerCase();
  const hasVM =
    /while\s+[a-zA-Z_][a-zA-Z0-9_]*\s+do\s+if\s+[a-zA-Z_][a-zA-Z0-9_]*\s*[<>]/.test(src) ||
    (src.includes('getfenv') && src.includes('newproxy') && src.includes('unpack'));
  const hasCFF = (src.match(/\belseif\b/g)?.length ?? 0) > 8 || (src.match(/\bif\s+[A-Za-z_]\w*\s*[<>]/g)?.length ?? 0) > 6;

  if (lower.includes('wearedevs.net/obfuscator')) {
    return { signature: 'WeAreDevs v1.0.0 (Prometheus)', hasVM, hasControlFlowFlattening: hasCFF };
  }
  if (src.includes('local d={') && /local\s+function\s+\w+\(\w+\)\s*return\s+d\[\w+/.test(src)) {
    return { signature: 'Prometheus Obfuscator', hasVM, hasControlFlowFlattening: hasCFF };
  }
  if (lower.includes('ironbrew') || lower.includes('psu')) {
    return { signature: 'IronBrew / PSU Variant', hasVM: true, hasControlFlowFlattening: hasCFF };
  }
  if (lower.includes('moonsec')) {
    return { signature: 'MoonSec Variant', hasVM: true, hasControlFlowFlattening: hasCFF };
  }
  return {
    signature: hasCFF || hasVM ? 'Custom / Flattened Lua' : 'Standard Lua / Minified',
    hasVM,
    hasControlFlowFlattening: hasCFF,
  };
}

/**
 * Stage 2: Resolve Prometheus / WeAreDevs string tables & generic obfuscated string literals.
 */
export function resolvePrometheusStrings(src: string): ConstantDecodeReport {
  const sig = detectObfuscatorSignature(src);
  const constants: DecodedConstant[] = [];
  let replacedCallsCount = 0;

  // Attempt Prometheus / WeAreDevs array extraction
  const tableMatch = src.match(/local\s+([A-Za-z_]\w*)\s*=\s*\{/);
  if (tableMatch && tableMatch.index !== undefined) {
    const arrayVar = tableMatch[1];
    const openBracePos = tableMatch.index + tableMatch[0].length - 1;
    const tokensAfterTableStart = tokenizeLua(src.slice(openBracePos));

    // Find matching closing '}' for the constant table
    let braceDepth = 0;
    let tableCloseOffset = -1;

    // Parse entries in the table literal
    let currentStrs: string[] = [];
    for (let i = 0; i < tokensAfterTableStart.length; i++) {
      const t = tokensAfterTableStart[i];
      if (t.value === '{') braceDepth++;
      else if (t.value === '}') {
        braceDepth--;
        if (braceDepth === 0) {
          tableCloseOffset = openBracePos + t.end;
          break;
        }
      } else if (braceDepth === 1 && t.type === 'string') {
        currentStrs.push(t.value);
      }
    }

    if (tableCloseOffset > openBracePos && currentStrs.length >= 4) {
      const afterTable = src.slice(tableCloseOffset, tableCloseOffset + 12000);
      const decodedArray: { raw: string; bytes?: Uint8Array; text: string; type: DecodedConstant['encodingType']; isPrintable: boolean }[] = currentStrs.map((raw) => {
        const val = unescapeLuaQuotedString(raw);
        return { raw, text: val, type: 'Literal', isPrintable: true };
      });

      // 1) Detect ipairs pair-reversal shuffle loop:
      // for r,W in ipairs({{a,b},{c,d}...}) do while W[1]<W[2] do ... end end
      const ipairsMatch = afterTable.match(/ipairs\s*\(\s*\{([\s\S]*?)\}\s*\)\s*do/);
      if (ipairsMatch) {
        const pairsBody = ipairsMatch[1];
        const pairRegex = /\{([^,};]+)[,;]([^}]+)\}/g;
        let pm: RegExpExecArray | null;
        while ((pm = pairRegex.exec(pairsBody)) !== null) {
          const left = tryEvalLuaMathExpr(pm[1]);
          const right = tryEvalLuaMathExpr(pm[2]);
          if (left !== null && right !== null) {
            let l = Math.trunc(left);
            let r = Math.trunc(right);
            while (l < r && l >= 1 && r <= decodedArray.length) {
              const tmp = decodedArray[l - 1];
              decodedArray[l - 1] = decodedArray[r - 1];
              decodedArray[r - 1] = tmp;
              l++;
              r--;
            }
          }
        }
      }

      // 2) Detect accessor offset: local function r(r) return d[r - (...)] end
      let accessorName = 'r';
      let accessorOffset = 0;
      const accessorMatch = afterTable.match(
        new RegExp(`local\\s+function\\s+([A-Za-z_]\\w*)\\s*\\(\\s*[A-Za-z_]\\w*\\s*\\)\\s*return\\s+${arrayVar}\\s*\\[\\s*[A-Za-z_]\\w*\\s*([+\\-])\\s*([^\\]]+)\\]\\s*end`)
      );
      if (accessorMatch) {
        accessorName = accessorMatch[1];
        const sign = accessorMatch[2];
        const offVal = tryEvalLuaMathExpr(accessorMatch[3]);
        if (offVal !== null) {
          accessorOffset = sign === '-' ? -offVal : offVal;
        }
      }

      // 3) Extract Base64 and ASCII85 alphabet tables (`local e={...}`, `local i={...}`)
      let b64Map: Record<string, number> | null = null;
      let a85Map: Record<string, number> | null = null;
      const alphaMatches = afterTable.matchAll(/local\s+[A-Za-z_]\w*\s*=\s*\{([^}]{120,8000})\}/g);
      for (const am of alphaMatches) {
        const parsed = parseAlphabetTable(am[1]);
        if (parsed) {
          const keyCount = Object.keys(parsed).length;
          if (keyCount >= 80 && !a85Map) a85Map = parsed;
          else if (keyCount >= 60 && keyCount < 80 && !b64Map) b64Map = parsed;
        }
      }

      // 4) Decode each entry in decodedArray
      for (let idx = 0; idx < decodedArray.length; idx++) {
        const item = decodedArray[idx];
        const unescaped = unescapeLuaQuotedString(item.raw);
        if (unescaped.startsWith('I') && b64Map) {
          const bytes = decodePrometheusBase64(unescaped.slice(1), b64Map);
          const disp = bytesToDisplayString(bytes);
          item.bytes = bytes;
          item.text = disp.text;
          item.isPrintable = disp.isPrintable;
          item.type = 'Base64';
        } else if (unescaped.startsWith('|') && a85Map) {
          const bytes = decodePrometheusAscii85(unescaped.slice(1), a85Map);
          const disp = bytesToDisplayString(bytes);
          item.bytes = bytes;
          item.text = disp.text;
          item.isPrintable = disp.isPrintable;
          item.type = 'ASCII85';
        } else {
          const std = tryDecodeStandardBase64(unescaped);
          if (std !== null) {
            item.text = std;
            item.type = 'Base64';
            item.isPrintable = true;
          }
        }
      }

      // 5) Locate body start (skip preamble up to `return(function(` or end of decoder block) and substitute accessor calls `r(expr)`
      const refCounts = new Array<number>(decodedArray.length).fill(0);
      const bodyStartIdx = src.indexOf('return(function(', tableCloseOffset);
      const rewriteRegionStart = bodyStartIdx !== -1 ? bodyStartIdx : tableCloseOffset;
      const bodySlice = src.slice(rewriteRegionStart);

      // Token-level replacement of accessorName(mathExpr)
      const bodyTokens = tokenizeLua(bodySlice);
      const rebuilt: string[] = [];

      for (let ti = 0; ti < bodyTokens.length; ti++) {
        const tok = bodyTokens[ti];
        if (
          tok.type === 'identifier' &&
          tok.value === accessorName &&
          bodyTokens[ti + 1]?.value === '('
        ) {
          // Find matching ')'
          let pDepth = 1;
          let scan = ti + 2;
          let exprParts: string[] = [];
          let validSimpleExpr = true;
          while (scan < bodyTokens.length && pDepth > 0) {
            const st = bodyTokens[scan];
            if (st.value === '(') pDepth++;
            else if (st.value === ')') {
              pDepth--;
              if (pDepth === 0) break;
            }
            if (st.type !== 'whitespace' && st.type !== 'newline') {
              if (st.type !== 'number' && st.type !== 'operator' && st.value !== '(' && st.value !== ')') {
                validSimpleExpr = false;
              }
              exprParts.push(st.value);
            }
            scan++;
          }

          if (pDepth === 0 && validSimpleExpr && exprParts.length > 0) {
            const argVal = tryEvalLuaMathExpr(exprParts.join(''));
            if (argVal !== null) {
              const tableIdx = Math.trunc(argVal + accessorOffset);
              if (tableIdx >= 1 && tableIdx <= decodedArray.length) {
                const entry = decodedArray[tableIdx - 1];
                refCounts[tableIdx - 1]++;
                replacedCallsCount++;
                rebuilt.push(formatLuaStringLiteral(entry.text, entry.bytes));
                ti = scan;
                continue;
              }
            }
          }
        }
        rebuilt.push(tok.value);
      }

      for (let idx = 0; idx < decodedArray.length; idx++) {
        const item = decodedArray[idx];
        constants.push({
          index: idx + 1,
          rawEncoded: unescapeLuaQuotedString(item.raw),
          decodedValue: item.text,
          encodingType: item.type,
          isPrintable: item.isPrintable,
          referenceCount: refCounts[idx],
        });
      }

      const headerComment = [
        `-- Resolved ${constants.length} string-table entries (${replacedCallsCount} call sites substituted)`,
        `-- Detected: ${sig.signature}`,
        '',
      ].join('\n');

      const outerPrefix =
        bodyStartIdx !== -1 && tableMatch.index !== undefined
          ? `${src.slice(0, tableMatch.index)}\n-- [String decoder table & unshuffler removed; ${constants.length} entries inlined]\n`
          : '';
      const beautifiedBody = beautifyLua(outerPrefix + rebuilt.join('')).code;
      return {
        code: headerComment + beautifiedBody,
        constants,
        replacedCallsCount,
        detectedSignature: sig.signature,
        hasVM: sig.hasVM,
        hasControlFlowFlattening: sig.hasControlFlowFlattening,
      };
    }
  }

  // Fallback for standard/non-Prometheus Lua scripts: decode any Base64/hex string literals & \ddd escapes
  const allTokens = tokenizeLua(src);
  const rewritten: string[] = [];
  let idxCounter = 1;

  for (const tok of allTokens) {
    if (tok.type === 'string') {
      const unescaped = unescapeLuaQuotedString(tok.value);
      const b64 = tryDecodeStandardBase64(unescaped);
      if (b64 !== null) {
        constants.push({
          index: idxCounter++,
          rawEncoded: unescaped,
          decodedValue: b64,
          encodingType: 'Base64',
          isPrintable: true,
          referenceCount: 1,
        });
        replacedCallsCount++;
        rewritten.push(formatLuaStringLiteral(b64));
        continue;
      } else if (/\\[0-9]{1,3}|\\x[0-9a-fA-F]{2}/.test(tok.value)) {
        constants.push({
          index: idxCounter++,
          rawEncoded: tok.value,
          decodedValue: unescaped,
          encodingType: 'Literal',
          isPrintable: true,
          referenceCount: 1,
        });
        replacedCallsCount++;
        rewritten.push(formatLuaStringLiteral(unescaped));
        continue;
      }
    }
    rewritten.push(tok.value);
  }

  const beautified = beautifyLua(rewritten.join('')).code;
  return {
    code: beautified,
    constants,
    replacedCallsCount,
    detectedSignature: sig.signature,
    hasVM: sig.hasVM,
    hasControlFlowFlattening: sig.hasControlFlowFlattening,
  };
}
