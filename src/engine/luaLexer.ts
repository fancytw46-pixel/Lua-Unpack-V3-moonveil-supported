export type LuaTokenType =
  | 'whitespace'
  | 'newline'
  | 'comment'
  | 'string'
  | 'number'
  | 'keyword'
  | 'identifier'
  | 'operator'
  | 'punctuation';

export interface LuaToken {
  type: LuaTokenType;
  value: string;
  start: number;
  end: number;
}

const LUA_KEYWORDS = new Set([
  'and',
  'break',
  'do',
  'else',
  'elseif',
  'end',
  'false',
  'for',
  'function',
  'goto',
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
]);

const COMPOUND_OPS: Record<string, string> = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '//=': '//',
  '%=': '%',
  '^=': '^',
  '..=': '..',
};

function matchLongBracket(src: string, pos: number): { end: number; contentStart: number } | null {
  if (src[pos] !== '[') return null;
  let eqCount = 0;
  let i = pos + 1;
  while (src[i] === '=') {
    eqCount++;
    i++;
  }
  if (src[i] !== '[') return null;
  const contentStart = i + 1;
  const closePattern = ']' + '='.repeat(eqCount) + ']';
  const closeIdx = src.indexOf(closePattern, contentStart);
  if (closeIdx === -1) {
    return { end: src.length, contentStart };
  }
  return { end: closeIdx + closePattern.length, contentStart };
}

export function tokenizeLua(src: string): LuaToken[] {
  const tokens: LuaToken[] = [];
  const len = src.length;
  let i = 0;

  while (i < len) {
    const ch = src[i];

    // Newlines
    if (ch === '\r' || ch === '\n') {
      const start = i;
      if (ch === '\r' && src[i + 1] === '\n') i += 2;
      else i += 1;
      tokens.push({ type: 'newline', value: src.slice(start, i), start, end: i });
      continue;
    }

    // Horizontal whitespace
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      const start = i;
      while (i < len && (src[i] === ' ' || src[i] === '\t' || src[i] === '\f' || src[i] === '\v')) {
        i++;
      }
      tokens.push({ type: 'whitespace', value: src.slice(start, i), start, end: i });
      continue;
    }

    // Comments
    if (ch === '-' && src[i + 1] === '-') {
      const start = i;
      i += 2;
      const longBracket = matchLongBracket(src, i);
      if (longBracket) {
        i = longBracket.end;
      } else {
        while (i < len && src[i] !== '\n' && src[i] !== '\r') i++;
      }
      tokens.push({ type: 'comment', value: src.slice(start, i), start, end: i });
      continue;
    }

    // Quoted strings
    if (ch === '"' || ch === "'") {
      const start = i;
      const quote = ch;
      i++;
      while (i < len) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === quote) {
          i++;
          break;
        }
        if (src[i] === '\n' || src[i] === '\r') break;
        i++;
      }
      tokens.push({ type: 'string', value: src.slice(start, i), start, end: i });
      continue;
    }

    // Long strings [[...]] or [=[...]=]
    if (ch === '[' && (src[i + 1] === '[' || src[i + 1] === '=')) {
      const longBracket = matchLongBracket(src, i);
      if (longBracket) {
        tokens.push({
          type: 'string',
          value: src.slice(i, longBracket.end),
          start: i,
          end: longBracket.end,
        });
        i = longBracket.end;
        continue;
      }
    }

    // Numbers (decimal, hex, binary, float, scientific, Luau underscores)
    if (
      (ch >= '0' && ch <= '9') ||
      (ch === '.' && src[i + 1] >= '0' && src[i + 1] <= '9')
    ) {
      const start = i;
      if (ch === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X')) {
        i += 2;
        while (i < len && /[0-9a-fA-F_]/.test(src[i])) i++;
        if (src[i] === '.') {
          i++;
          while (i < len && /[0-9a-fA-F_]/.test(src[i])) i++;
        }
        if (src[i] === 'p' || src[i] === 'P') {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          while (i < len && /[0-9_]/.test(src[i])) i++;
        }
      } else if (ch === '0' && (src[i + 1] === 'b' || src[i + 1] === 'B')) {
        i += 2;
        while (i < len && /[01_]/.test(src[i])) i++;
      } else {
        while (i < len && /[0-9_]/.test(src[i])) i++;
        if (src[i] === '.' && src[i + 1] !== '.') {
          i++;
          while (i < len && /[0-9_]/.test(src[i])) i++;
        }
        if (src[i] === 'e' || src[i] === 'E') {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          while (i < len && /[0-9_]/.test(src[i])) i++;
        }
      }
      tokens.push({ type: 'number', value: src.slice(start, i), start, end: i });
      continue;
    }

    // Identifiers and keywords
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_') {
      const start = i;
      i++;
      while (
        i < len &&
        ((src[i] >= 'a' && src[i] <= 'z') ||
          (src[i] >= 'A' && src[i] <= 'Z') ||
          (src[i] >= '0' && src[i] <= '9') ||
          src[i] === '_')
      ) {
        i++;
      }
      const val = src.slice(start, i);
      tokens.push({
        type: LUA_KEYWORDS.has(val) ? 'keyword' : 'identifier',
        value: val,
        start,
        end: i,
      });
      continue;
    }

    // 3-char operators
    const three = src.slice(i, i + 3);
    if (three === '...' || three === '..=' || three === '//=') {
      tokens.push({
        type: three === '...' ? 'punctuation' : 'operator',
        value: three,
        start: i,
        end: i + 3,
      });
      i += 3;
      continue;
    }

    // 2-char operators
    const two = src.slice(i, i + 2);
    if (
      two === '==' ||
      two === '~=' ||
      two === '<=' ||
      two === '>=' ||
      two === '..' ||
      two === '//' ||
      two === '::' ||
      two === '->' ||
      two === '+=' ||
      two === '-=' ||
      two === '*=' ||
      two === '/=' ||
      two === '%=' ||
      two === '^='
    ) {
      tokens.push({ type: 'operator', value: two, start: i, end: i + 2 });
      i += 2;
      continue;
    }

    // Single-char operators & punctuation
    if ('+-*/%^#<>='.includes(ch)) {
      tokens.push({ type: 'operator', value: ch, start: i, end: i + 1 });
      i++;
      continue;
    }

    tokens.push({ type: 'punctuation', value: ch, start: i, end: i + 1 });
    i++;
  }

  return tokens;
}

function normalizeLuauNumbers(src: string): { code: string; count: number } {
  const tokens = tokenizeLua(src);
  let count = 0;
  let hasNumSugar = false;
  for (const t of tokens) {
    if (t.type === 'number' && (t.value.includes('_') || /^0[bB]/.test(t.value))) {
      hasNumSugar = true;
      break;
    }
  }
  if (!hasNumSugar) return { code: src, count: 0 };

  const out = tokens.map((t) => {
    if (t.type !== 'number') return t.value;
    let cleaned = t.value.replace(/_/g, '');
    if (/^0[bB][01]+$/.test(cleaned)) {
      cleaned = String(parseInt(cleaned.slice(2), 2));
      count++;
    } else if (cleaned !== t.value) {
      count++;
    }
    return cleaned;
  });
  return { code: out.join(''), count };
}

function desugarCompoundAssignments(src: string): { code: string; count: number } {
  const tokens = tokenizeLua(src);
  const sigIndices: number[] = [];
  let hasCompound = false;
  for (let idx = 0; idx < tokens.length; idx++) {
    const t = tokens[idx];
    if (t.type !== 'whitespace' && t.type !== 'newline' && t.type !== 'comment') {
      sigIndices.push(idx);
      if (t.type === 'operator' && t.value in COMPOUND_OPS) {
        hasCompound = true;
      }
    }
  }
  if (!hasCompound) return { code: src, count: 0 };

  let count = 0;
  const outTokens = tokens.map((t) => t.value);

  for (let sIdx = 0; sIdx < sigIndices.length; sIdx++) {
    const tokIdx = sigIndices[sIdx];
    const tok = tokens[tokIdx];

    if (tok.type === 'operator' && tok.value in COMPOUND_OPS) {
      const binOp = COMPOUND_OPS[tok.value];
      let lhsStartSig = sIdx - 1;
      let bracketDepth = 0;
      let parenDepth = 0;

      while (lhsStartSig >= 0) {
        const cur = tokens[sigIndices[lhsStartSig]];
        if (cur.value === ']') bracketDepth++;
        else if (cur.value === '[') {
          if (bracketDepth > 0) bracketDepth--;
          else break;
        } else if (cur.value === ')') parenDepth++;
        else if (cur.value === '(') {
          if (parenDepth > 0) parenDepth--;
          else break;
        } else if (bracketDepth === 0 && parenDepth === 0) {
          if (cur.type === 'identifier') {
            if (lhsStartSig > 0) {
              const prev = tokens[sigIndices[lhsStartSig - 1]];
              if (prev.value === '.' || prev.value === ':') {
                lhsStartSig--;
                continue;
              }
            }
            break;
          } else if (cur.value === '.' || cur.value === ':') {
            lhsStartSig--;
            continue;
          } else {
            break;
          }
        }
        lhsStartSig--;
      }

      if (lhsStartSig >= 0 && lhsStartSig < sIdx) {
        const lhsFirstTok = sigIndices[lhsStartSig];
        const lhsLastTok = sigIndices[sIdx - 1];
        const lhsText = tokens
          .slice(lhsFirstTok, lhsLastTok + 1)
          .map((t) => t.value)
          .join('');

        let rhsEndSig = sIdx + 1;
        let dParen = 0;
        let dBracket = 0;
        let dBrace = 0;
        while (rhsEndSig < sigIndices.length) {
          const cur = tokens[sigIndices[rhsEndSig]];
          if (cur.value === '(') dParen++;
          else if (cur.value === ')') {
            if (dParen > 0) dParen--;
            else break;
          } else if (cur.value === '[') dBracket++;
          else if (cur.value === ']') {
            if (dBracket > 0) dBracket--;
            else break;
          } else if (cur.value === '{') dBrace++;
          else if (cur.value === '}') {
            if (dBrace > 0) dBrace--;
            else break;
          } else if (dParen === 0 && dBracket === 0 && dBrace === 0) {
            if (cur.value === ';' || cur.value === ',' || cur.value === 'continue') {
              break;
            }
            if (cur.type === 'keyword') {
              if (
                cur.value !== 'and' &&
                cur.value !== 'or' &&
                cur.value !== 'not' &&
                cur.value !== 'true' &&
                cur.value !== 'false' &&
                cur.value !== 'nil' &&
                cur.value !== 'function'
              ) {
                break;
              }
            }
            if (rhsEndSig > sIdx + 1) {
              const prev = tokens[sigIndices[rhsEndSig - 1]];
              const isPrevExprEnd =
                prev.type === 'identifier' ||
                prev.type === 'number' ||
                prev.type === 'string' ||
                prev.value === ')' ||
                prev.value === ']' ||
                prev.value === '}' ||
                prev.value === 'true' ||
                prev.value === 'false' ||
                prev.value === 'nil';
              const isCurNewStmt = cur.type === 'identifier' || cur.type === 'keyword';
              if (isPrevExprEnd && isCurNewStmt && cur.value !== 'and' && cur.value !== 'or') {
                break;
              }
            }
          }
          rhsEndSig++;
        }

        if (rhsEndSig > sIdx + 1) {
          const rhsFirstTok = sigIndices[sIdx + 1];
          const rhsLastTok = sigIndices[rhsEndSig - 1];
          const rhsText = tokens
            .slice(rhsFirstTok, rhsLastTok + 1)
            .map((t) => t.value)
            .join('');

          if (rhsText.trim().length > 0) {
            outTokens[tokIdx] = `=${lhsText}${binOp}(`;
            outTokens[rhsLastTok] = `${outTokens[rhsLastTok]})`;
            count++;
          }
        }
      }
    }
  }

  return { code: outTokens.join(''), count };
}

const EXPR_PREFIX_VALUES = new Set([
  '=',
  '+=',
  '-=',
  '*=',
  '/=',
  '//=',
  '%=',
  '^=',
  '..=',
  '(',
  '[',
  '{',
  ',',
  'return',
  'and',
  'or',
  'not',
  '+',
  '-',
  '*',
  '/',
  '//',
  '%',
  '^',
  '..',
  '==',
  '~=',
  '<',
  '<=',
  '>',
  '>=',
]);

function desugarInlineIfExpressions(src: string): { code: string; count: number } {
  let working = src;
  let total = 0;

  for (let pass = 0; pass < 64; pass++) {
    const tokens = tokenizeLua(working);
    const sigIndices: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tp = tokens[i].type;
      if (tp !== 'whitespace' && tp !== 'newline' && tp !== 'comment') {
        sigIndices.push(i);
      }
    }

    let rewrote = false;
    for (let sIdx = 0; sIdx < sigIndices.length; sIdx++) {
      const ifTok = tokens[sigIndices[sIdx]];
      if (ifTok.type !== 'keyword' || ifTok.value !== 'if') continue;

      const prevSig = sIdx > 0 ? tokens[sigIndices[sIdx - 1]] : null;
      if (!prevSig || !EXPR_PREFIX_VALUES.has(prevSig.value)) continue;

      // Find matching `then`, `else`, and end of `else` expression at depth 0
      let dP = 0;
      let dB = 0;
      let dK = 0;
      let nestedBlock = 0;
      let thenSig = -1;
      let elseSig = -1;
      let aborted = false;

      let j = sIdx + 1;
      while (j < sigIndices.length) {
        const cur = tokens[sigIndices[j]];
        if (cur.value === '(') dP++;
        else if (cur.value === ')') {
          if (dP > 0) dP--;
          else break;
        } else if (cur.value === '[') dK++;
        else if (cur.value === ']') {
          if (dK > 0) dK--;
          else break;
        } else if (cur.value === '{') dB++;
        else if (cur.value === '}') {
          if (dB > 0) dB--;
          else break;
        } else if (dP === 0 && dB === 0 && dK === 0) {
          if (cur.value === 'function') {
            nestedBlock++;
          } else if (cur.value === 'end') {
            if (nestedBlock > 0) nestedBlock--;
            else {
              aborted = true;
              break;
            }
          } else if (nestedBlock === 0) {
            if (cur.value === 'then' && thenSig === -1) {
              thenSig = j;
            } else if (cur.value === 'elseif') {
              aborted = true;
              break;
            } else if (cur.value === 'else' && thenSig !== -1 && elseSig === -1) {
              elseSig = j;
              break;
            } else if (cur.value === ';' || cur.value === ',') {
              aborted = true;
              break;
            }
          }
        }
        j++;
      }

      if (aborted || thenSig === -1 || elseSig === -1) continue;

      // Find end of else expression
      let elseEndSig = elseSig + 1;
      dP = 0;
      dB = 0;
      dK = 0;
      while (elseEndSig < sigIndices.length) {
        const cur = tokens[sigIndices[elseEndSig]];
        if (cur.value === '(') dP++;
        else if (cur.value === ')') {
          if (dP > 0) dP--;
          else break;
        } else if (cur.value === '[') dK++;
        else if (cur.value === ']') {
          if (dK > 0) dK--;
          else break;
        } else if (cur.value === '{') dB++;
        else if (cur.value === '}') {
          if (dB > 0) dB--;
          else break;
        } else if (dP === 0 && dB === 0 && dK === 0) {
          if (cur.value === ';' || cur.value === ',' || cur.value === 'continue') break;
          if (cur.type === 'keyword') {
            if (
              cur.value !== 'and' &&
              cur.value !== 'or' &&
              cur.value !== 'not' &&
              cur.value !== 'true' &&
              cur.value !== 'false' &&
              cur.value !== 'nil' &&
              cur.value !== 'function'
            ) {
              break;
            }
          }
          if (elseEndSig > elseSig + 1) {
            const prev = tokens[sigIndices[elseEndSig - 1]];
            const isPrevExprEnd =
              prev.type === 'identifier' ||
              prev.type === 'number' ||
              prev.type === 'string' ||
              prev.value === ')' ||
              prev.value === ']' ||
              prev.value === '}' ||
              prev.value === 'true' ||
              prev.value === 'false' ||
              prev.value === 'nil';
            const isCurNewStmt = cur.type === 'identifier' || cur.type === 'keyword';
            if (isPrevExprEnd && isCurNewStmt && cur.value !== 'and' && cur.value !== 'or') {
              break;
            }
          }
        }
        elseEndSig++;
      }

      if (elseEndSig <= elseSig + 1) continue;

      const condText = tokens
        .slice(sigIndices[sIdx + 1], sigIndices[thenSig])
        .map((t) => t.value)
        .join('')
        .trim();
      const thenText = tokens
        .slice(sigIndices[thenSig + 1], sigIndices[elseSig])
        .map((t) => t.value)
        .join('')
        .trim();
      const elseText = tokens
        .slice(sigIndices[elseSig + 1], sigIndices[elseEndSig - 1] + 1)
        .map((t) => t.value)
        .join('')
        .trim();

      if (!condText || !thenText || !elseText) continue;

      const replacement = `((function() if (${condText}) then return (${thenText}) else return (${elseText}) end end)())`;
      const startByte = tokens[sigIndices[sIdx]].start;
      const endByte = tokens[sigIndices[elseEndSig - 1]].end;
      working = working.slice(0, startByte) + replacement + working.slice(endByte);
      total++;
      rewrote = true;
      break;
    }

    if (!rewrote) break;
  }

  return { code: working, count: total };
}

function desugarLuauContinue(src: string): { code: string; count: number } {
  if (!/\bcontinue\b/.test(src)) return { code: src, count: 0 };

  const tokens = tokenizeLua(src);
  const sigIndices: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tp = tokens[i].type;
    if (tp !== 'whitespace' && tp !== 'newline' && tp !== 'comment') {
      sigIndices.push(i);
    }
  }

  type BlockFrame =
    | { kind: 'other' }
    | { kind: 'repeat'; labelId: number; used: boolean }
    | { kind: 'loop'; doTokIdx: number; labelId: number; used: boolean };

  const blockStack: BlockFrame[] = [];
  const loopStack: Array<Extract<BlockFrame, { kind: 'repeat' | 'loop' }>> = [];
  const outTokens = tokens.map((t) => t.value);
  let labelCounter = 0;
  let count = 0;
  let expectLoopDo = false;

  for (let sIdx = 0; sIdx < sigIndices.length; sIdx++) {
    const tokIdx = sigIndices[sIdx];
    const tok = tokens[tokIdx];
    const prevSig = sIdx > 0 ? tokens[sigIndices[sIdx - 1]] : undefined;
    const nextSig = sIdx + 1 < sigIndices.length ? tokens[sigIndices[sIdx + 1]] : undefined;

    if (tok.type === 'keyword') {
      if (tok.value === 'for' || tok.value === 'while') {
        expectLoopDo = true;
      } else if (tok.value === 'do') {
        if (expectLoopDo) {
          expectLoopDo = false;
          const frame: BlockFrame = {
            kind: 'loop',
            doTokIdx: tokIdx,
            labelId: ++labelCounter,
            used: false,
          };
          blockStack.push(frame);
          loopStack.push(frame);
        } else {
          blockStack.push({ kind: 'other' });
        }
      } else if (tok.value === 'if' || tok.value === 'function') {
        blockStack.push({ kind: 'other' });
      } else if (tok.value === 'repeat') {
        const frame: BlockFrame = {
          kind: 'repeat',
          labelId: ++labelCounter,
          used: false,
        };
        blockStack.push(frame);
        loopStack.push(frame);
      } else if (tok.value === 'until') {
        const popped = blockStack.pop();
        if (popped && popped.kind === 'repeat') {
          loopStack.pop();
          if (popped.used) {
            outTokens[tokIdx] = ` ::__mvc_${popped.labelId}:: ${outTokens[tokIdx]}`;
          }
        }
      } else if (tok.value === 'end') {
        const popped = blockStack.pop();
        if (popped && popped.kind === 'loop') {
          loopStack.pop();
          if (popped.used) {
            outTokens[popped.doTokIdx] = `${outTokens[popped.doTokIdx]} do `;
            outTokens[tokIdx] = ` end ::__mvc_${popped.labelId}:: ${outTokens[tokIdx]}`;
          }
        }
      }
      continue;
    }

    if (tok.type === 'identifier' && tok.value === 'continue') {
      const isField = prevSig?.value === '.' || prevSig?.value === ':';
      const isLhsOrCall =
        nextSig?.value === '=' ||
        nextSig?.value === '(' ||
        nextSig?.value === ',' ||
        nextSig?.value === '.' ||
        nextSig?.value === ':' ||
        nextSig?.value === '[';
      if (!isField && !isLhsOrCall && loopStack.length > 0) {
        const activeLoop = loopStack[loopStack.length - 1];
        activeLoop.used = true;
        outTokens[tokIdx] = ` goto __mvc_${activeLoop.labelId} `;
        count++;
      }
    }
  }

  return { code: count > 0 ? outTokens.join('') : src, count };
}

/**
 * Desugars Luau numeric underscores / binary literals, compound assignments
 * (lhs += rhs -> lhs = lhs + (rhs)), inline if-then-else expressions, and
 * Luau `continue` statements so standard Lua 5.3 parsers & VMs run cleanly.
 */
export function desugarLuauSyntax(src: string): { code: string; desugaredCount: number } {
  const numPass = normalizeLuauNumbers(src);
  const compPass = desugarCompoundAssignments(numPass.code);
  const ifPass = desugarInlineIfExpressions(compPass.code);
  const contPass = desugarLuauContinue(ifPass.code);

  const desugaredCount = numPass.count + compPass.count + ifPass.count + contPass.count;
  return {
    code: desugaredCount > 0 ? contPass.code : src,
    desugaredCount,
  };
}

/**
 * Stage 1: Beautify & format minified/single-line Lua into clean, readable indented code.
 */
export function beautifyLua(src: string, indentUnit = '  '): { code: string; lineCount: number } {
  const rawTokens = tokenizeLua(src);
  const tokens = rawTokens.filter((t) => t.type !== 'whitespace' && t.type !== 'newline');

  const lines: string[] = [];
  let currentLine = '';
  let indent = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let expectDoAfterForWhile = false;
  let pendingFunctionHeader = false;

  const flushLine = () => {
    const trimmed = currentLine.trimEnd();
    if (trimmed.length > 0) {
      lines.push(indentUnit.repeat(Math.max(0, indent)) + trimmed.trimStart());
    }
    currentLine = '';
  };

  const startsNewStatement = (prev: LuaToken | undefined, curr: LuaToken, next: LuaToken | undefined): boolean => {
    if (!prev) return false;
    if (parenDepth > 0 || bracketDepth > 0) return false;

    if (prev.value === ';') return true;
    if (prev.type === 'comment') return true;

    const prevEndsExpr =
      prev.type === 'identifier' ||
      prev.type === 'number' ||
      prev.type === 'string' ||
      prev.value === ')' ||
      prev.value === ']' ||
      prev.value === '}' ||
      prev.value === 'true' ||
      prev.value === 'false' ||
      prev.value === 'nil' ||
      prev.value === '...';

    // Statements that always start a new line when outside parens/brackets
    if (
      curr.value === 'local' ||
      curr.value === 'return' ||
      curr.value === 'if' ||
      curr.value === 'for' ||
      curr.value === 'while' ||
      curr.value === 'repeat' ||
      curr.value === 'break' ||
      curr.value === 'continue' ||
      curr.value === 'elseif' ||
      curr.value === 'else' ||
      curr.value === 'end' ||
      curr.value === 'until'
    ) {
      // Don't break inside `{ local... }` isn't valid, and `return` after `then`/`do` should break
      if (prev.value === 'then' || prev.value === 'do' || prev.value === 'else' || prev.value === 'repeat') {
        return true;
      }
      if (prevEndsExpr || prev.value === 'end') return true;
    }

    if (curr.value === 'do' && !expectDoAfterForWhile) {
      if (prev.value === 'then' || prev.value === 'else' || prev.value === 'end' || prevEndsExpr) {
        return true;
      }
    }

    if (curr.value === 'function' && prev.value !== 'local' && prev.value !== '=' && prev.value !== ',' && prev.value !== '(' && prev.value !== '{' && prev.value !== 'return') {
      if (prev.value === 'then' || prev.value === 'do' || prev.value === 'else' || prev.value === 'end' || prevEndsExpr) {
        return true;
      }
    }

    // Identifier starting an assignment or call after previous statement ended (no comma/operator)
    if (curr.type === 'identifier' && braceDepth === 0) {
      if (prev.value === 'then' || prev.value === 'do' || prev.value === 'else' || prev.value === 'end' || prev.value === 'repeat') {
        return true;
      }
      if (prevEndsExpr) {
        // Check if curr is part of `return ...` or multi-var LHS `a, b = ...` (handled via `,`)
        if (next && (next.value === '=' || next.value === ',' || next.value === '.' || next.value === '[' || next.value === '(' || next.value === ':' || next.value in COMPOUND_OPS)) {
          return true;
        }
      }
    }

    return false;
  };

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const next = tokens[i + 1];

    // Comments
    if (tok.type === 'comment') {
      if (currentLine.trim().length > 0) flushLine();
      lines.push(indentUnit.repeat(Math.max(0, indent)) + tok.value);
      continue;
    }

    // Skip raw semicolons at statement end outside tables
    if (tok.value === ';' && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      flushLine();
      continue;
    }

    if (startsNewStatement(prev, tok, next)) {
      flushLine();
    }

    // Dedent BEFORE placing closing keywords
    if (tok.value === 'end' || tok.value === 'elseif' || tok.value === 'else' || tok.value === 'until') {
      if (currentLine.trim().length > 0) flushLine();
      indent = Math.max(0, indent - 1);
    }

    // Track delimiters
    if (tok.value === '(') parenDepth++;
    else if (tok.value === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      if (pendingFunctionHeader && parenDepth === 0) {
        pendingFunctionHeader = false;
        currentLine += ')';
        flushLine();
        indent++;
        continue;
      }
    } else if (tok.value === '[') bracketDepth++;
    else if (tok.value === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (tok.value === '{') {
      braceDepth++;
    } else if (tok.value === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
    }

    // Spacing rules
    const needsSpace = (() => {
      if (!currentLine) return false;
      const lastChar = currentLine[currentLine.length - 1];
      if (lastChar === ' ' || lastChar === '(' || lastChar === '[' || lastChar === '{' || lastChar === '.' || lastChar === ':') {
        return false;
      }
      if (tok.value === ',' || tok.value === ';' || tok.value === ')' || tok.value === ']' || tok.value === '}' || tok.value === '.' || tok.value === ':') {
        return false;
      }
      if (tok.value === '(' || tok.value === '[') {
        // Space before `(` only after keywords like `if`, `elseif`, `and`, `or`, `not`, `return`, `while`, `until`
        return prev?.type === 'keyword' && prev.value !== 'function';
      }
      if (lastChar === '-' && prev?.value === '-' && (prev?.type === 'operator')) {
        // Unary minus right after another operator or `(` or `[`
        return false;
      }
      if (tok.value === '#' || tok.value === '-' || tok.value === '~') {
        // Avoid space right after unary `-` if preceded by operator
        return true;
      }
      if (prev?.type === 'operator' && (prev.value === '-' || prev.value === '#')) {
        const beforePrev = tokens[i - 2];
        const isUnary =
          !beforePrev ||
          beforePrev.type === 'operator' ||
          beforePrev.type === 'keyword' ||
          beforePrev.value === '(' ||
          beforePrev.value === '[' ||
          beforePrev.value === '{' ||
          beforePrev.value === ',' ||
          beforePrev.value === ';';
        if (isUnary && prev.value === '#') return false;
        if (isUnary && prev.value === '-') return false;
      }
      return true;
    })();

    // Pretty-format large table literals (> 6 items) over multiple lines
    if (tok.value === '{' && next && next.value !== '}') {
      // Peek ahead to see if this table has many items (> 6 commas) or > 100 chars
      let scanIdx = i + 1;
      let depth = 1;
      let charBudget = 0;
      let commaCount = 0;
      while (scanIdx < tokens.length && depth > 0 && charBudget < 160) {
        const st = tokens[scanIdx];
        if (st.value === '{') depth++;
        else if (st.value === '}') depth--;
        if (depth === 1 && (st.value === ',' || st.value === ';')) commaCount++;
        charBudget += st.value.length + 1;
        scanIdx++;
      }
      const expandTable = charBudget >= 140 || commaCount >= 6;
      if (expandTable) {
        currentLine += (needsSpace ? ' ' : '') + '{';
        flushLine();
        indent++;
        continue;
      }
    }

    if (tok.value === '}' && currentLine.trim().length === 0 && indent > 0) {
      indent = Math.max(0, indent - 1);
      currentLine = '}';
      continue;
    }

    if ((tok.value === ',' || tok.value === ';') && braceDepth > 0 && parenDepth === 0 && bracketDepth === 0 && lines.length > 0 && currentLine.length > 76) {
      currentLine += ',';
      flushLine();
      continue;
    }

    currentLine += (needsSpace ? ' ' : '') + tok.value;

    // Block openers
    if (tok.value === 'for' || tok.value === 'while') {
      expectDoAfterForWhile = true;
    } else if (tok.value === 'function') {
      pendingFunctionHeader = true;
    } else if (tok.value === 'then' || tok.value === 'else' || tok.value === 'repeat') {
      flushLine();
      indent++;
    } else if (tok.value === 'do') {
      expectDoAfterForWhile = false;
      flushLine();
      indent++;
    }
  }

  if (currentLine.trim().length > 0) {
    flushLine();
  }

  const code = lines.join('\n');
  return { code, lineCount: lines.length };
}
