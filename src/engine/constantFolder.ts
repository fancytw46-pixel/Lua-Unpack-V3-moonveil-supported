import { beautifyLua, LuaToken, tokenizeLua } from './luaLexer';
import { formatLuaStringLiteral, tryEvalLuaMathExpr } from './prometheusDecoder';

export interface ConstantFoldReport {
  code: string;
  foldedCount: number;
}

const VALID_LUA_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const LUA_RESERVED = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'goto', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return',
  'then', 'true', 'until', 'while',
]);

function isNumericExprToken(t: LuaToken): boolean {
  return (
    t.type === 'number' ||
    (t.type === 'operator' && ['+', '-', '*', '/', '//', '%', '^'].includes(t.value)) ||
    t.value === '(' ||
    t.value === ')'
  );
}

function unquoteSimple(tok: string): string | null {
  if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) {
    const inner = tok.slice(1, -1);
    if (!inner.includes('\\')) return inner;
    // Basic unescape for safe folding
    return inner
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\'/g, "'")
      .replace(/\\\\/g, '\\');
  }
  return null;
}

function formatNum(n: number): string {
  if (Object.is(n, -0)) return '0';
  if (Number.isInteger(n) && Math.abs(n) <= Number.MAX_SAFE_INTEGER) {
    return String(n);
  }
  return String(n);
}

/**
 * Stage 3: Constant folding & dead-code simplification.
 * - Folds arithmetic expressions (`-712764-(-719300)` -> `6536`, `1570498440%14677494` -> `126`)
 * - Folds static string concatenations (`"Get" .. "Service"` -> `"GetService"`)
 * - Simplifies bracket property access (`obj["Players"]` -> `obj.Players`)
 * - Evaluates constant relational & boolean predicates (`10 > 5` -> `true`, `not false` -> `true`)
 */
export function foldLuaConstants(src: string): ConstantFoldReport {
  let current = src;
  let totalFolded = 0;

  // Preserve leading header comments (including multi-line --[[ ... ]]-- blocks)
  const leadingTokens = tokenizeLua(current);
  const headerComments: string[] = [];
  let bodyStartOffset = 0;
  for (const tok of leadingTokens) {
    if (tok.type === 'comment') {
      headerComments.push(tok.value);
      bodyStartOffset = tok.end;
    } else if (tok.type === 'whitespace' || tok.type === 'newline') {
      bodyStartOffset = tok.end;
    } else {
      break;
    }
  }
  current = current.slice(bodyStartOffset);

  // Pass 1 & 2: Iterative arithmetic & string concat folding
  for (let pass = 0; pass < 3; pass++) {
    const rawTokens = tokenizeLua(current).filter(
      (t) => t.type !== 'whitespace' && t.type !== 'newline'
    );
    const out: string[] = [];
    let passFolds = 0;

    for (let i = 0; i < rawTokens.length; i++) {
      const tok = rawTokens[i];
      const prev = rawTokens[i - 1];

      // 1) Convert `tbl["validIdent"]` -> `tbl.validIdent`
      if (
        tok.value === '[' &&
        rawTokens[i + 1]?.type === 'string' &&
        rawTokens[i + 2]?.value === ']' &&
        prev &&
        (prev.type === 'identifier' || prev.value === ')' || prev.value === ']')
      ) {
        const key = unquoteSimple(rawTokens[i + 1].value);
        if (key && VALID_LUA_IDENT.test(key) && !LUA_RESERVED.has(key)) {
          out.push(`.${key}`);
          i += 2;
          passFolds++;
          continue;
        }
      }

      // 2) Fold `"abc" .. "def"` -> `"abcdef"`
      if (
        tok.type === 'string' &&
        rawTokens[i + 1]?.value === '..' &&
        rawTokens[i + 2]?.type === 'string'
      ) {
        const s1 = unquoteSimple(tok.value);
        const s2 = unquoteSimple(rawTokens[i + 2].value);
        if (s1 !== null && s2 !== null) {
          out.push(formatLuaStringLiteral(s1 + s2));
          i += 2;
          passFolds++;
          continue;
        }
      }

      // 3) Fold pure numeric arithmetic expressions
      // Only start when current token can begin a standalone math subexpression
      const prevIsCallable =
        Boolean(prev && (prev.type === 'identifier' || prev.value === ')' || prev.value === ']'));
      const canStartMath =
        (tok.type === 'number' ||
          (tok.value === '(' && !prevIsCallable) ||
          ((tok.value === '-' || tok.value === '+') &&
            (!prev ||
              prev.type === 'operator' ||
              prev.type === 'keyword' ||
              prev.value === '(' ||
              prev.value === '[' ||
              prev.value === '{' ||
              prev.value === ',' ||
              prev.value === ';'))) &&
        !(prev && (prev.value === '.' || prev.value === ':'));

      if (canStartMath) {
        // Scan maximal contiguous numeric expression
        let j = i;
        let pDepth = 0;
        let opCount = 0;
        let numCount = 0;
        let valid = true;

        while (j < rawTokens.length) {
          const ct = rawTokens[j];
          if (!isNumericExprToken(ct)) break;
          if (ct.value === '(') pDepth++;
          else if (ct.value === ')') {
            if (pDepth === 0) break;
            pDepth--;
          } else if (ct.type === 'number') {
            numCount++;
          } else if (ct.type === 'operator') {
            opCount++;
          }
          j++;
        }

        // Check next token isn't higher-precedence binding like `^` or `.` or identifier call
        const afterEnd = rawTokens[j];
        const beforeStart = rawTokens[i - 1];
        const unsafeLeft = beforeStart?.value === '^';
        const unsafeRight = afterEnd?.value === '^';

        if (
          pDepth === 0 &&
          opCount > 0 &&
          numCount >= 1 &&
          j - i >= 2 &&
          !unsafeLeft &&
          !unsafeRight &&
          valid
        ) {
          // Ensure we didn't capture trailing binary operator
          let endIdx = j;
          while (
            endIdx > i &&
            rawTokens[endIdx - 1].type === 'operator'
          ) {
            endIdx--;
          }
          if (endIdx - i >= 2) {
            const sliceTokens = rawTokens.slice(i, endIdx);
            const hasBinaryOp = sliceTokens.some((t, idx) => idx > 0 && t.type === 'operator');
            if (hasBinaryOp || (sliceTokens[0].value === '(' && sliceTokens[sliceTokens.length - 1].value === ')')) {
              const exprStr = sliceTokens.map((t) => t.value).join('');
              const evalVal = tryEvalLuaMathExpr(exprStr);
              if (evalVal !== null && Number.isFinite(evalVal)) {
                out.push(formatNum(evalVal));
                i = endIdx - 1;
                passFolds++;
                continue;
              }
            }
          }
        }
      }

      // 4) Fold constant numeric comparisons: `10142170 >= 6787038` -> `true`
      if (
        tok.type === 'number' &&
        rawTokens[i + 1]?.type === 'operator' &&
        ['<', '<=', '>', '>=', '==', '~='].includes(rawTokens[i + 1].value) &&
        rawTokens[i + 2]?.type === 'number' &&
        (!prev || (prev.value !== '*' && prev.value !== '/' && prev.value !== '%' && prev.value !== '+' && prev.value !== '-' && prev.value !== '^')) &&
        (!rawTokens[i + 3] || !['*', '/', '%', '+', '-', '^'].includes(rawTokens[i + 3].value))
      ) {
        const a = Number(tok.value.replace(/_/g, ''));
        const op = rawTokens[i + 1].value;
        const b = Number(rawTokens[i + 2].value.replace(/_/g, ''));
        if (Number.isFinite(a) && Number.isFinite(b)) {
          let res: boolean | null = null;
          if (op === '<') res = a < b;
          else if (op === '<=') res = a <= b;
          else if (op === '>') res = a > b;
          else if (op === '>=') res = a >= b;
          else if (op === '==') res = a === b;
          else if (op === '~=') res = a !== b;
          if (res !== null) {
            out.push(res ? 'true' : 'false');
            i += 2;
            passFolds++;
            continue;
          }
        }
      }

      // 5) Fold `not true` / `not false` / `not nil`
      if (
        tok.value === 'not' &&
        (rawTokens[i + 1]?.value === 'true' ||
          rawTokens[i + 1]?.value === 'false' ||
          rawTokens[i + 1]?.value === 'nil')
      ) {
        const nextVal = rawTokens[i + 1].value;
        out.push(nextVal === 'true' ? 'false' : 'true');
        i += 1;
        passFolds++;
        continue;
      }

      if (tok.type === 'comment' && !tok.value.startsWith('--[[')) {
        out.push(`${tok.value}\n`);
      } else {
        out.push(tok.value);
      }
    }

    totalFolded += passFolds;
    current = out.join(' ');
    if (passFolds === 0) break;
  }

  // Pass 3: Fold trivial `true and X` / `false or X` boolean idioms
  current = current.replace(/\btrue\s+and\s+([^\s;]+)\s+or\s+([^\s;]+)/g, '$1');
  current = current.replace(/\bfalse\s+and\s+([^\s;]+)\s+or\s+([^\s;]+)/g, '$2');

  const beautified = beautifyLua(current).code;
  const preservedBanner = headerComments.filter((c) => c !== '--').join('\n');
  const prefixLines: string[] = [];
  if (preservedBanner) prefixLines.push(preservedBanner);
  prefixLines.push(`-- Constant folding pass: ${totalFolded} expressions & lookups simplified`);
  prefixLines.push('');

  return {
    code: prefixLines.join('\n') + '\n' + beautified,
    foldedCount: totalFolded,
  };
}
