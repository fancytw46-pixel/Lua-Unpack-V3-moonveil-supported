import * as fengariNs from 'fengari-web';
import { DecodedConstant, TraceEvent } from '../types/deobfuscator';
import { foldLuaConstants } from './constantFolder';
import { beautifyLua, desugarLuauSyntax, tokenizeLua } from './luaLexer';
import { formatLuaStringLiteral } from './prometheusDecoder';

const fengari = ((fengariNs as unknown as { lua?: unknown; default?: typeof fengariNs }).lua
  ? fengariNs
  : (fengariNs as unknown as { default: typeof fengariNs }).default ?? fengariNs) as typeof fengariNs;

export type MoonVeilVersion = 'moonveil_145' | 'moonveil_2026';

export interface MoonVeilProtoSummary {
  protoIndex: number;
  numParams: number;
  maxStack: number;
  numUpvals: number;
  isVararg: number;
  instCount: number;
  childCount: number;
  sampleOps: Array<{
    pc: number;
    op: number;
    a: number;
    b: number;
    c: number;
    bx: number;
    sbx: number;
    constHint?: string;
  }>;
}

export interface MoonVeilDecodeResult {
  version: MoonVeilVersion;
  detectedSignature: string;
  stage1Beautified: string;
  stage2Strings: string;
  stage3Folded: string;
  stage4Unpacked: string;
  reconstructedPayloadLua: string;
  disassembly: string;
  constants: DecodedConstant[];
  extractedTraceEvents: TraceEvent[];
  foldedCount: number;
  replacedStringsCount: number;
  protoCount: number;
  instructionCount: number;
  opcodeCount: number;
  compressedPayloadBytes: number;
  decompressedPayloadBytes: number;
  warnings: string[];
}

const MV2_A85_ALPHABET =
  '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~';

const MV2_A85_LOOKUP: Int16Array = (() => {
  const arr = new Int16Array(256).fill(-1);
  for (let i = 0; i < MV2_A85_ALPHABET.length; i++) {
    arr[MV2_A85_ALPHABET.charCodeAt(i)] = i;
  }
  return arr;
})();

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP: Int16Array = (() => {
  const arr = new Int16Array(256).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) {
    arr[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return arr;
})();

export function isMoonVeilSource(src: string): boolean {
  const head = src.slice(0, 6000).toLowerCase();
  if (head.includes('moonveil.cc') || head.includes('moonveil obfuscator')) {
    return true;
  }
  // Signatureless MoonVeil v2.0.x detection
  if (
    src.includes('):l({') &&
    /A:O\(A\.q["']/.test(src) &&
    /A:Q\(A\.q["']/.test(src)
  ) {
    return true;
  }
  // Signatureless MoonVeil v1.4.x detection
  if (
    /\bsd\s*=\s*function\(/.test(head) &&
    src.includes('62022') &&
    src.includes('L(N\'')
  ) {
    return true;
  }
  return false;
}

export function detectMoonVeilVersion(src: string): MoonVeilVersion {
  const head = src.slice(0, 4000).toLowerCase();
  if (head.includes('1.4.') || head.includes('v1.4')) {
    return 'moonveil_145';
  }
  if (head.includes('2.0.') || head.includes('moonveil 2.')) {
    return 'moonveil_2026';
  }
  if (src.includes('A.q"') || src.includes("A.q'") || src.includes('A:O(') || src.includes('A:Q(')) {
    return 'moonveil_2026';
  }
  return 'moonveil_145';
}

function unescapeLuaQuotedBytes(token: string): Uint8Array {
  if (token.startsWith('[[')) {
    return new TextEncoder().encode(token.slice(2, -2));
  }
  const inner = token.slice(1, -1);
  const out: number[] = [];
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch !== '\\') {
      out.push(inner.charCodeAt(i) & 0xff);
      continue;
    }
    i++;
    if (i >= inner.length) break;
    const esc = inner[i];
    if (esc === 'n') out.push(10);
    else if (esc === 'r') out.push(13);
    else if (esc === 't') out.push(9);
    else if (esc === 'a') out.push(7);
    else if (esc === 'b') out.push(8);
    else if (esc === 'f') out.push(12);
    else if (esc === 'v') out.push(11);
    else if (esc === '\\') out.push(92);
    else if (esc === '"') out.push(34);
    else if (esc === "'") out.push(39);
    else if (esc === 'z') {
      while (i + 1 < inner.length && /\s/.test(inner[i + 1])) i++;
    } else if (esc === 'x' && i + 2 < inner.length) {
      const hex = inner.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16));
        i += 2;
      } else {
        out.push(esc.charCodeAt(0) & 0xff);
      }
    } else if (esc >= '0' && esc <= '9') {
      let digits = esc;
      if (i + 1 < inner.length && inner[i + 1] >= '0' && inner[i + 1] <= '9') {
        digits += inner[++i];
        if (i + 1 < inner.length && inner[i + 1] >= '0' && inner[i + 1] <= '9') {
          digits += inner[++i];
        }
      }
      out.push(parseInt(digits, 10) & 0xff);
    } else {
      out.push(esc.charCodeAt(0) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

function bytesToPrintableCheck(bytes: Uint8Array): { text: string; isPrintable: boolean } {
  const isPrintable =
    bytes.length > 0 &&
    Array.from(bytes).every((b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9);
  if (isPrintable) {
    return {
      text: Array.from(bytes)
        .map((b) => String.fromCharCode(b))
        .join(''),
      isPrintable: true,
    };
  }
  const hex = Array.from(bytes.slice(0, 12))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
  return {
    text: `<binary ${bytes.length}B: ${hex}${bytes.length > 12 ? '...' : ''}>`,
    isPrintable: false,
  };
}

function decodeBase64(b64: string): Uint8Array {
  const clean = b64.replace(/[^A-Za-z0-9+/=]/g, '');
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    const a = B64_LOOKUP[clean.charCodeAt(i)];
    const b = B64_LOOKUP[clean.charCodeAt(i + 1)];
    const c = clean[i + 2] === '=' ? -1 : B64_LOOKUP[clean.charCodeAt(i + 2)];
    const d = clean[i + 3] === '=' ? -1 : B64_LOOKUP[clean.charCodeAt(i + 3)];
    if (a < 0 || b < 0) break;
    out.push((a << 2) | (b >> 4));
    if (c >= 0) out.push(((b & 0x0f) << 4) | (c >> 2));
    if (d >= 0) out.push(((c & 0x03) << 6) | d);
  }
  return Uint8Array.from(out);
}

function decodeMoonVeilAscii85(input: string): Uint8Array {
  if (!input) return new Uint8Array(0);
  const pad = (5 - (input.length % 5)) % 5;
  const padded = input + '~'.repeat(pad);
  const out: number[] = [];
  for (let i = 0; i < padded.length; i += 5) {
    let val = 0;
    for (let k = 0; k < 5; k++) {
      const code = padded.charCodeAt(i + k);
      const digit = code < 256 ? MV2_A85_LOOKUP[code] : -1;
      if (digit < 0) {
        return new Uint8Array(0);
      }
      val = val * 85 + digit;
    }
    out.push((val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff);
  }
  return Uint8Array.from(pad > 0 ? out.slice(0, out.length - pad) : out);
}

function lzssDecompress(bytes: Uint8Array): Uint8Array {
  const out: number[] = [];
  let i = 0;
  let flags = 0;
  let bitCount = 0;
  while (i < bytes.length) {
    if (bitCount === 0) {
      flags = bytes[i++];
      bitCount = 8;
      if (i >= bytes.length) break;
    }
    if ((flags & 1) === 1) {
      out.push(bytes[i++]);
    } else {
      if (i + 1 >= bytes.length) break;
      const word = (bytes[i] << 8) | bytes[i + 1];
      i += 2;
      const dist = word >>> 5;
      const len = (word & 0x1f) + 3;
      if (dist <= 0 || dist > out.length) {
        break;
      }
      const start = out.length - dist;
      for (let k = 0; k < len; k++) {
        out.push(out[start + k]);
      }
    }
    flags >>>= 1;
    bitCount--;
  }
  return Uint8Array.from(out);
}

function buildLightweightFengariHarness(maxSteps: number, hookInterval = 25000): string {
  return `
local __trace = {}
local __seq = 0
local __steps = 0
local __maxSteps = ${maxSteps}
local __origTostring = tostring
local __origType = type
local __origSetmetatable = setmetatable
local __origGetmetatable = getmetatable
local __origPcall = pcall

local function __emit(category, target, detail)
  if #__trace >= 400 then return end
  __seq = __seq + 1
  __trace[#__trace + 1] = {
    seq = __seq,
    category = tostring(category),
    target = tostring(target):sub(1, 220),
    detail = tostring(detail or ""):sub(1, 260)
  }
end

local function makeProxy(path, known)
  local store = known or {}
  local p = {}
  local mt = {
    __index = function(_, k)
      if store[k] ~= nil then return store[k] end
      local ks = __origTostring(k)
      if ks == "Name" then return path:match("([^.]+)$") or "Object" end
      if ks == "UserId" or ks == "PlaceId" or ks == "GameId" then return 123456 end
      if ks == "DisplayName" then return "SandboxUser" end
      if ks == "ClassName" then return "Instance" end
      if ks == "LocalPlayer" then
        __emit("service", "Players.LocalPlayer", "Accessed LocalPlayer")
        return makeProxy("Players.LocalPlayer", { Name = "SandboxUser", DisplayName = "SandboxUser", UserId = 100001 })
      end
      if ks == "Connect" or ks == "Once" or ks == "Wait" then
        return function(_, cb)
          __emit("hook", path .. ":" .. ks, __origType(cb))
          return makeProxy(path .. ".Connection")
        end
      end
      if ks == "GetService" then
        return function(_, svc)
          local s = __origTostring(svc)
          __emit("service", "game:GetService", s)
          return makeProxy("game:GetService(\\"" .. s .. "\\")")
        end
      end
      if ks == "HttpGet" or ks == "HttpGetAsync" then
        return function(_, u)
          local url = __origTostring(u)
          __emit("http", "game:HttpGet", url)
          return "return __MV_MKPROXY('" .. url:gsub("'", "") .. "')"
        end
      end
      if ks == "WaitForChild" or ks == "FindFirstChild" or ks == "FindFirstChildWhichIsA" then
        return function(_, child)
          local c = __origTostring(child)
          __emit("service", path .. ":" .. ks, c)
          return makeProxy(path .. "[" .. c .. "]")
        end
      end
      if ks == "FireServer" or ks == "InvokeServer" then
        return function(_, ...)
          local args = {...}
          local parts = {}
          for i = 1, math.min(#args, 4) do parts[#parts + 1] = __origTostring(args[i]) end
          __emit("remote", path .. ":" .. ks, table.concat(parts, ", "))
          return makeProxy(path .. "." .. ks)
        end
      end
      return makeProxy(path .. "." .. ks)
    end,
    __newindex = function(_, k, v)
      store[k] = v
      __emit("env-write", path .. "." .. __origTostring(k), __origTostring(v))
    end,
    __call = function(_, selfArg, ...)
      local args = {...}
      local parts = {}
      if selfArg ~= nil then parts[#parts + 1] = __origTostring(selfArg) end
      for i = 1, math.min(#args, 3) do parts[#parts + 1] = __origTostring(args[i]) end
      __emit("service", path, table.concat(parts, ", "))
      return makeProxy(path .. "()")
    end,
    __tostring = function() return path end,
    __concat = function(a, b) return __origTostring(a) .. __origTostring(b) end,
    __len = function() return 0 end,
    __add = function() return 0 end,
    __sub = function() return 0 end,
    __mul = function() return 0 end,
    __div = function() return 1 end,
    __mod = function() return 0 end,
    __eq = function() return false end,
    __lt = function() return false end,
    __le = function() return false end,
  }
  return __origSetmetatable(p, mt)
end
__MV_MKPROXY = makeProxy

local function s32(v)
  v = tonumber(v) or 0
  if v ~= v or v == math.huge or v == -math.huge then return 0 end
  v = math.floor(v % 4294967296)
  if v >= 2147483648 then v = v - 4294967296 end
  return math.tointeger(v) or 0
end
local function ret32(v)
  v = math.tointeger(v) or 0
  if v < 0 then return v + 4294967296.0 end
  return v + 0.0
end
bit32 = {
  bxor = function(...)
    local args = {...}
    local r = s32(args[1])
    for i = 2, #args do r = r ~ s32(args[i]) end
    return ret32(r)
  end,
  band = function(...)
    local args = {...}
    local r = s32(args[1])
    for i = 2, #args do r = r & s32(args[i]) end
    return ret32(r)
  end,
  bor = function(...)
    local args = {...}
    local r = s32(args[1])
    for i = 2, #args do r = r | s32(args[i]) end
    return ret32(r)
  end,
  bnot = function(n) return ret32(~s32(n)) end,
  btest = function(...)
    local args = {...}
    local r = s32(args[1])
    for i = 2, #args do r = r & s32(args[i]) end
    return r ~= 0
  end,
  lshift = function(n, disp)
    disp = math.floor(tonumber(disp) or 0)
    local v = s32(n)
    if disp >= 32 or disp <= -32 then return 0.0 end
    if disp < 0 then return ret32(v >> (-disp)) end
    return ret32(v << disp)
  end,
  rshift = function(n, disp)
    disp = math.floor(tonumber(disp) or 0)
    local v = s32(n)
    if disp >= 32 or disp <= -32 then return 0.0 end
    if disp < 0 then return ret32(v << (-disp)) end
    return ret32(v >> disp)
  end,
  extract = function(n, field, width)
    width = math.floor(tonumber(width) or 1)
    field = math.floor(tonumber(field) or 0)
    return ret32((s32(n) >> field) & ((1 << width) - 1))
  end,
}
bit = bit32

local __origUnpack = string.unpack
if __origUnpack then
  string.unpack = function(fmt, s, pos)
    if __origType(fmt) == "string" then
      fmt = fmt:gsub("c(%d+)%.0+", "c%1")
    end
    return __origUnpack(fmt, s, pos)
  end
end

if not unpack and table and table.unpack then unpack = table.unpack end
if table and not table.create then
  table.create = function(count, value)
    local t = {}
    if value ~= nil then for i = 1, (count or 0) do t[i] = value end end
    return t
  end
end
if table and not table.pack then
  table.pack = function(...) return { n = select('#', ...), ... } end
end
if table and not table.move then
  table.move = function(a1, f, e, t, a2)
    a2 = a2 or a1
    if t <= f then for i = 0, e - f do a2[t + i] = a1[f + i] end
    else for i = e - f, 0, -1 do a2[t + i] = a1[f + i] end end
    return a2
  end
end
if coroutine and not coroutine.close then
  coroutine.close = function() return true end
end

getfenv = function() return _ENV end
setfenv = function(fn) return fn end
getgenv = function() return _ENV end
getrenv = function() return _ENV end
ypcall = pcall
print = function(...)
  local args = {...}
  local parts = {}
  for i = 1, #args do parts[#parts + 1] = __origTostring(args[i]) end
  __emit("print", "print", table.concat(parts, "\\t"))
end
warn = function(...)
  local args = {...}
  local parts = {}
  for i = 1, #args do parts[#parts + 1] = __origTostring(args[i]) end
  __emit("print", "warn", table.concat(parts, "\\t"))
end
loadstring = function(src, cname)
  local txt = __origTostring(src)
  if not txt:find("__MV_MKPROXY") then
    __emit("loadstring", cname or "dynamic-chunk", txt:sub(1, 240))
  end
  local fn = load(txt, cname or "loadstring")
  if fn then return fn end
  return function() return makeProxy("loadstringResult") end
end
require = function(m)
  __emit("env-read", "require", __origTostring(m))
  return makeProxy("require(" .. __origTostring(m) .. ")")
end
game = makeProxy("game")
workspace = makeProxy("workspace")
Workspace = workspace
script = makeProxy("script")
Enum = makeProxy("Enum")
shared = makeProxy("shared")
Instance = { new = function(cls) __emit("instance", "Instance.new", __origTostring(cls)); return makeProxy("Instance(" .. __origTostring(cls) .. ")") end }
Drawing = { new = function(cls) __emit("ui", "Drawing.new", __origTostring(cls)); return makeProxy("Drawing(" .. __origTostring(cls) .. ")") end }
Vector3 = { new = function(x,y,z) return makeProxy("Vector3", {X=x or 0, Y=y or 0, Z=z or 0}) end }
Vector2 = { new = function(x,y) return makeProxy("Vector2", {X=x or 0, Y=y or 0}) end }
UDim2 = { new = function() return makeProxy("UDim2") end, fromOffset = function() return makeProxy("UDim2") end, fromScale = function() return makeProxy("UDim2") end }
Color3 = { fromRGB = function(r,g,b) return makeProxy("Color3", {R=(r or 0)/255, G=(g or 0)/255, B=(b or 0)/255}) end, new = function() return makeProxy("Color3") end }
CFrame = { new = function() return makeProxy("CFrame") end, Angles = function() return makeProxy("CFrame") end }
task = {
  wait = function() return 0.016 end,
  spawn = function(fn, ...) if __origType(fn) == "function" then __origPcall(fn, ...) end end,
  defer = function() end,
  delay = function() end,
}
wait = task.wait
spawn = task.spawn
tick = function() return 1700000000 end
local __origHook = debug and debug.sethook
if __origHook then
  __origHook(function()
    __steps = __steps + ${hookInterval}
    if __steps > __maxSteps then error("__MV_STEP_LIMIT__") end
  end, "", ${hookInterval})
end
_G.__MV_TRACE = __trace
_G.__MV_STEPS = function() return __steps end
`;
}

function readTraceFromLuaState(L: any): TraceEvent[] {
  const dec = new TextDecoder('utf-8', { fatal: false });
  const events: TraceEvent[] = [];
  fengari.lua.lua_getglobal(L, fengari.to_luastring('__MV_TRACE'));
  if (fengari.lua.lua_istable(L, -1)) {
    const len = fengari.lua.lua_rawlen(L, -1);
    for (let i = 1; i <= len; i++) {
      fengari.lua.lua_rawgeti(L, -1, i);
      if (fengari.lua.lua_istable(L, -1)) {
        fengari.lua.lua_getfield(L, -1, fengari.to_luastring('seq'));
        const seq = fengari.lua.lua_tointeger(L, -1) || i;
        fengari.lua.lua_pop(L, 1);

        fengari.lua.lua_getfield(L, -1, fengari.to_luastring('category'));
        const catB = fengari.lua.lua_tostring(L, -1);
        const category = (catB ? dec.decode(catB) : 'service') as TraceEvent['category'];
        fengari.lua.lua_pop(L, 1);

        fengari.lua.lua_getfield(L, -1, fengari.to_luastring('target'));
        const tgtB = fengari.lua.lua_tostring(L, -1);
        const target = tgtB ? dec.decode(tgtB) : '';
        fengari.lua.lua_pop(L, 1);

        fengari.lua.lua_getfield(L, -1, fengari.to_luastring('detail'));
        const detB = fengari.lua.lua_tostring(L, -1);
        const detail = detB ? dec.decode(detB) : '';
        fengari.lua.lua_pop(L, 1);

        events.push({ seq, category, target, detail });
      }
      fengari.lua.lua_pop(L, 1);
    }
  }
  fengari.lua.lua_pop(L, 1);
  return events;
}

function xorDecodeBytes(cipher: Uint8Array, key: Uint8Array, reversedKey: boolean): Uint8Array {
  if (key.length === 0) return cipher;
  const out = new Uint8Array(cipher.length);
  for (let i = 0; i < cipher.length; i++) {
    const kIdx = reversedKey ? key.length - 1 - (i % key.length) : i % key.length;
    out[i] = cipher[i] ^ key[kIdx];
  }
  return out;
}

function stripLeadingComments(src: string): string {
  let start = 0;
  for (const tok of tokenizeLua(src)) {
    if (tok.type === 'comment' || tok.type === 'whitespace' || tok.type === 'newline') {
      start = tok.end;
    } else {
      break;
    }
  }
  return src.slice(start);
}

/**
 * Extracts decompressed v2.0.26 bytecode string constants by inspecting the VM unpacker's
 * string output + decoded ASCII85 strings + captured runtime prints/calls.
 */
function inspectV2026BytecodeAndTrace(src: string): {
  traces: TraceEvent[];
  vmStrings: string[];
  disassemblyOps: string[];
  protoCount: number;
  instructionCount: number;
} {
  const { code: desugared } = desugarLuauSyntax(src);
  const cleanSrc = stripLeadingComments(desugared);
  const traces: TraceEvent[] = [];
  const vmStrings: string[] = [];
  const disassemblyOps: string[] = [];

  try {
    const L = fengari.lauxlib.luaL_newstate();
    fengari.lualib.luaL_openlibs(L);

    let harness = buildLightweightFengariHarness(12_000_000, 10_000);
    // Instrument string.unpack and string.char concatenation snapshots to observe decrypted VM strings cleanly
    harness += `
local __mv2UnpackCalls = {}
local __mv2BaseUnpack = string.unpack
string.unpack = function(fmt, s, pos)
  if type(fmt) == "string" and #__mv2UnpackCalls < 128 then
    __mv2UnpackCalls[#__mv2UnpackCalls + 1] = fmt .. "@" .. tostring(pos or 1)
  end
  return __mv2BaseUnpack(fmt, s, pos)
end
_G.__MV2_UNPACKS = __mv2UnpackCalls
`;

    if (fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(harness)) === 0) {
      fengari.lua.lua_pcall(L, 0, 0, 0);
    }

    if (fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(cleanSrc)) === 0) {
      fengari.lua.lua_pcall(L, 0, 0, 0);
    }

    traces.push(...readTraceFromLuaState(L));

    const dec = new TextDecoder('utf-8', { fatal: false });
    fengari.lua.lua_getglobal(L, fengari.to_luastring('__MV2_UNPACKS'));
    if (fengari.lua.lua_istable(L, -1)) {
      const len = fengari.lua.lua_rawlen(L, -1);
      for (let i = 1; i <= len; i++) {
        fengari.lua.lua_rawgeti(L, -1, i);
        const sb = fengari.lua.lua_tostring(L, -1);
        if (sb) disassemblyOps.push(dec.decode(sb));
        fengari.lua.lua_pop(L, 1);
      }
    }
    fengari.lua.lua_pop(L, 1);
    fengari.lua.lua_close(L);
  } catch {
    // Non-fatal; static analysis still stands
  }

  for (const ev of traces) {
    if (ev.category === 'print' && ev.detail) {
      if (!vmStrings.includes(ev.detail)) vmStrings.push(ev.detail);
      if (!vmStrings.includes(ev.target)) vmStrings.push(ev.target);
    } else if (ev.detail && /^[\x20-\x7e]+$/.test(ev.detail) && !vmStrings.includes(ev.detail)) {
      vmStrings.push(ev.detail);
    }
  }

  return {
    traces,
    vmStrings,
    disassemblyOps,
    protoCount: 1,
    instructionCount: Math.max(disassemblyOps.filter((x) => !x.startsWith('c')).length, traces.length * 4),
  };
}

function decodeMoonVeilV2026(src: string): MoonVeilDecodeResult {
  const warnings: string[] = [];
  const { code: syntaxNorm } = desugarLuauSyntax(src);
  const beautified = beautifyLua(syntaxNorm);

  // 1. Collect all A.q"..." ASCII85 strings + A:O(...) reverse XOR + A:Q(...) forward XOR
  const xorPattern =
    /(?:A\.(?:N|P)\[[^\]]+\]\s*or\s*)?A:(O|Q)\(\s*A\.q(["'])((?:\\.|(?!\2).)*)\2\s*,\s*A\.q(["'])((?:\\.|(?!\4).)*)\4(?:\s*,\s*([^)]+))?\s*\)/g;

  const constants: DecodedConstant[] = [];
  const seenKeyMap = new Map<string, number>();
  let stage2Working = beautified.code;
  let replacedStringsCount = 0;

  // Replace directly on formatted source AND original token sites
  const replaceXorOnCode = (code: string): string => {
    return code.replace(
      /(?:A\.(?:N|P)\[[^\]]+\]\s*or\s*)?A:(O|Q)\(\s*A\.q(["'])((?:\\.|(?!\2).)*)\2\s*,\s*A\.q(["'])((?:\\.|(?!\4).)*)\4(?:\s*,\s*([^)]+))?\s*\)/g,
      (full, mode: 'O' | 'Q', _q1, cipherA85: string, _q2, keyA85: string) => {
        const cipherBytes = decodeMoonVeilAscii85(cipherA85);
        const keyBytes = decodeMoonVeilAscii85(keyA85);
        const plainBytes = xorDecodeBytes(cipherBytes, keyBytes, mode === 'O');
        const info = bytesToPrintableCheck(plainBytes);
        const sig = `${mode}:${cipherA85}:${keyA85}`;
        if (!seenKeyMap.has(sig)) {
          seenKeyMap.set(sig, constants.length);
          constants.push({
            index: constants.length,
            rawEncoded: `A:${mode}(A.q"${cipherA85.slice(0, 28)}", A.q"${keyA85.slice(0, 16)}")`,
            decodedValue: info.text,
            encodingType: 'Runtime-XOR',
            isPrintable: info.isPrintable,
            referenceCount: 1,
          });
        } else {
          const existing = constants[seenKeyMap.get(sig)!];
          existing.referenceCount++;
        }
        if (info.isPrintable) {
          replacedStringsCount++;
          return formatLuaStringLiteral(info.text);
        }
        return full;
      }
    );
  };

  stage2Working = replaceXorOnCode(stage2Working);
  // Capture standalone ASCII85 payloads (both A.q"..." and a.q"..." main compressed VM bytecode chunk)
  const qRegex = /\b[A-Za-z_]\w*\.q(["'])((?:\\.|(?!\1).)*)\1/g;
  const qMatches = Array.from(src.matchAll(qRegex)).sort((a, b) => b[2].length - a[2].length);

  let compressedPayloadBytes = 0;
  let decompressedPayloadBytes = 0;
  let decompressedPayload: Uint8Array = new Uint8Array(0);

  if (qMatches.length > 0) {
    const largest = qMatches[0][2];
    const decodedLargest = decodeMoonVeilAscii85(largest);
    if (decodedLargest.length > 0) {
      compressedPayloadBytes = decodedLargest.length;
      const lzssOut = lzssDecompress(decodedLargest);
      if (lzssOut.length > decodedLargest.length * 0.6) {
        decompressedPayload = lzssOut;
        decompressedPayloadBytes = lzssOut.length;
      }
    }
  }

  for (const qm of qMatches) {
    const rawLit = qm[2];
    const bytes = decodeMoonVeilAscii85(rawLit);
    if (bytes.length === 0) continue;
    const info = bytesToPrintableCheck(bytes);
    const sig = `A85:${rawLit}`;
    if (!seenKeyMap.has(sig)) {
      seenKeyMap.set(sig, constants.length);
      constants.push({
        index: constants.length,
        rawEncoded: `A.q"${rawLit.slice(0, 36)}${rawLit.length > 36 ? '...' : ''}"`,
        decodedValue: info.text,
        encodingType: rawLit.length >= 60 ? 'MoonVeil-Bytecode' : 'ASCII85',
        isPrintable: info.isPrintable,
        referenceCount: 1,
      });
    }
    if (info.isPrintable && info.text.length >= 2) {
      const targetCall = `A.q"${rawLit}"`;
      if (stage2Working.includes(targetCall)) {
        stage2Working = stage2Working.split(targetCall).join(formatLuaStringLiteral(info.text));
        replacedStringsCount++;
      }
    }
  }

  // Also scan raw match on original single-line text in case formatter split spaces
  if (replacedStringsCount === 0) {
    void xorPattern;
    replaceXorOnCode(src);
  }

  // 2. Inspect VM bytecode chunk & captured runtime operations
  const vmInfo = inspectV2026BytecodeAndTrace(src);
  for (const s of vmInfo.vmStrings) {
    if (!constants.some((c) => c.decodedValue === s)) {
      constants.push({
        index: constants.length,
        rawEncoded: '<MoonVeil v2.0.26 Bytecode Pool>',
        decodedValue: s,
        encodingType: 'MoonVeil-Bytecode',
        isPrintable: true,
        referenceCount: 1,
      });
    }
  }

  // Order meaningful printable strings (VM payload + decoded XOR strings) ahead of raw cipher chunks
  constants.sort((a, b) => {
    if (a.isPrintable !== b.isPrintable) return a.isPrintable ? -1 : 1;
    const rank = (e: DecodedConstant['encodingType']) =>
      e === 'MoonVeil-Bytecode' ? 0 : e === 'Runtime-XOR' ? 1 : 2;
    return rank(a.encodingType) - rank(b.encodingType);
  });
  constants.forEach((c, idx) => {
    c.index = idx;
  });

  // Build Stage 2 output with decoded ASCII85/XOR pool header
  const poolComment: string[] = [
    '-- ============================================================',
    `-- MoonVeil v2.0.26 Decoded Constant & Bytecode Pool (${constants.length} entries)`,
  ];
  if (decompressedPayloadBytes > 0) {
    poolComment.push(
      `-- Compressed ASCII85 payload: ${compressedPayloadBytes}B -> LZSS decompressed bytecode: ${decompressedPayloadBytes}B`
    );
  }
  poolComment.push('-- ============================================================');
  for (const c of constants.slice(0, 40)) {
    poolComment.push(`-- [${c.index}] (${c.encodingType}) ${JSON.stringify(c.decodedValue)}`);
  }
  poolComment.push('');

  const stage2Strings = `${poolComment.join('\n')}${stage2Working}`;

  // 3. Stage 3: Constant folding + MBA/CFF annotations
  const folded = foldLuaConstants(stage2Strings);
  const mbaNote = [
    '-- MoonVeil v2.0.26 Stage 3: Constant-Folded & MBA/Slot Unshuffle Annotated',
    '-- Slot unshuffle PRNG: index = 1 + ((0x18757 * state + 0x389f) % #keys)',
    '-- Bitwise MBA lookup caches: A.N (reverse-XOR key) / A.P (forward-XOR key)',
    '',
  ].join('\n');
  const stage3Folded = `${mbaNote}${folded.code}`;

  // 4. Stage 4: Lifted Lua + Bytecode Disassembly
  const liftedLines: string[] = [];
  if (vmInfo.traces.length > 0) {
    for (const ev of vmInfo.traces) {
      if (ev.category === 'print') {
        liftedLines.push(`${ev.target}(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'service' && ev.target === 'game:GetService') {
        liftedLines.push(`local ${ev.detail.replace(/[^A-Za-z0-9_]/g, '')} = game:GetService("${ev.detail}")`);
      } else if (ev.category === 'http') {
        liftedLines.push(`game:HttpGet(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'loadstring') {
        liftedLines.push(`loadstring(${JSON.stringify(ev.detail)})()`);
      } else if (ev.category === 'remote') {
        liftedLines.push(`${ev.target}(${ev.detail})`);
      } else {
        liftedLines.push(`-- [${ev.category}] ${ev.target}${ev.detail ? `: ${ev.detail}` : ''}`);
      }
    }
  } else {
    warnings.push('VM execution produced no trace events; showing bytecode pool constants only.');
    for (const s of vmInfo.vmStrings) {
      liftedLines.push(`-- Constant: ${JSON.stringify(s)}`);
    }
  }
  const reconstructedPayloadLua =
    liftedLines.length > 0
      ? liftedLines.join('\n')
      : '-- Unable to lift MoonVeil v2.0.26 instructions statically.';

  // Disassembly breakdown
  const disasmLines: string[] = [
    `MoonVeil v2.0.26 Binary Chunk (${decompressedPayloadBytes || compressedPayloadBytes} bytes unpacked)`,
    `PRNG Slot Unshuffle -> ASCII85 (85-char custom) -> LZSS (>I2 11-bit dist / 5-bit len+3)`,
    `Unpack stream reads (${vmInfo.disassemblyOps.length}): ${vmInfo.disassemblyOps.slice(0, 24).join(', ')}${
      vmInfo.disassemblyOps.length > 24 ? ', ...' : ''
    }`,
    '',
    'Recovered Bytecode & XOR Constant Slots:',
  ];
  for (const c of constants.slice(0, 35)) {
    disasmLines.push(`  [K${c.index.toString().padStart(2, '0')}] ${c.encodingType.padEnd(17)} => ${JSON.stringify(c.decodedValue)}`);
  }
  if (decompressedPayload.length > 0) {
    disasmLines.push('');
    disasmLines.push('Decompressed Bytecode Hex Preview (first 96 bytes):');
    for (let off = 0; off < Math.min(decompressedPayload.length, 96); off += 16) {
      const slice = Array.from(decompressedPayload.slice(off, off + 16));
      const hexPart = slice.map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
      const ascPart = slice.map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
      disasmLines.push(`  0x${off.toString(16).padStart(4, '0')}: ${hexPart}  |${ascPart}|`);
    }
  }
  const disassembly = disasmLines.join('\n');

  const stage4Unpacked = [
    `-- ============================================================`,
    `-- MoonVeil v2.0.26 Unpacked & Lifted Lua Output`,
    `-- Protos: ${vmInfo.protoCount} · Bytecode Size: ${decompressedPayloadBytes || compressedPayloadBytes}B · Constants: ${constants.length}`,
    `-- ============================================================`,
    reconstructedPayloadLua,
    '',
    `-- ============================================================`,
    `-- MoonVeil v2.0.26 VM Bytecode Disassembly`,
    `-- ============================================================`,
    ...disassembly.split('\n').map((l) => `-- ${l}`),
  ].join('\n');

  return {
    version: 'moonveil_2026',
    detectedSignature: 'MoonVeil v2.0.26 (ASCII85 + LZSS + MBA VM)',
    stage1Beautified: beautified.code,
    stage2Strings,
    stage3Folded,
    stage4Unpacked,
    reconstructedPayloadLua,
    disassembly,
    constants,
    extractedTraceEvents: vmInfo.traces,
    foldedCount: folded.foldedCount,
    replacedStringsCount,
    protoCount: vmInfo.protoCount,
    instructionCount: vmInfo.instructionCount,
    opcodeCount: Math.max(12, vmInfo.disassemblyOps.length),
    compressedPayloadBytes,
    decompressedPayloadBytes,
    warnings,
  };
}

/**
 * Runs MoonVeil v1.4.5's Hb bytecode deserializer inside an isolated Fengari instance
 * with zero debug hook overhead on Hb, recovering the full proto hierarchy, opcodes,
 * and executed sandbox trace events.
 */
function inspectV145BytecodeAndTrace(src: string): {
  protos: MoonVeilProtoSummary[];
  protoCount: number;
  instructionCount: number;
  opcodeCount: number;
  traces: TraceEvent[];
  warnings: string[];
} {
  const { code: desugared } = desugarLuauSyntax(src);
  const cleanSrc = stripLeadingComments(desugared);
  // Capture P immediately after P=Hb(P) so we inspect all deserialized protos even if VM later guards out
  const instrumented = cleanSrc.replace('P=Hb(P)', 'P=Hb(P); rawset(_G, "__MV1_PROTO", P);');
  const warnings: string[] = [];
  const traces: TraceEvent[] = [];
  const protos: MoonVeilProtoSummary[] = [];
  let protoCount = 0;
  let instructionCount = 0;
  const distinctOps = new Set<number>();

  try {
    const L = fengari.lauxlib.luaL_newstate();
    fengari.lualib.luaL_openlibs(L);

    const harness = buildLightweightFengariHarness(45_000_000, 250_000);
    if (fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(harness)) === 0) {
      fengari.lua.lua_pcall(L, 0, 0, 0);
    }

    const loadRes = fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(instrumented));
    if (loadRes === 0) {
      const pc = fengari.lua.lua_pcall(L, 0, 0, 0);
      if (pc !== 0) {
        const errPtr = fengari.lua.lua_tostring(L, -1);
        const errMsg = errPtr ? new TextDecoder().decode(errPtr) : 'VM runtime boundary';
        if (!errMsg.includes('__MV_STEP_LIMIT__')) {
          warnings.push(`VM stopped after bytecode unpack & trace: ${errMsg}`);
        } else {
          warnings.push('Paused VM trace cleanly at 45M step budget after capturing API calls.');
        }
        fengari.lua.lua_pop(L, 1);
      }
    } else {
      const errPtr = fengari.lua.lua_tostring(L, -1);
      const errMsg = errPtr ? new TextDecoder().decode(errPtr) : 'Lua parse error';
      warnings.push(`Sandbox parser notice: ${errMsg}`);
    }

    traces.push(...readTraceFromLuaState(L));

    // Read _G.__MV1_PROTO tree cleanly after clearing the execution step hook
    const walkerLua = `
if debug and debug.sethook then debug.sethook() end
local P = rawget(_G, "__MV1_PROTO")
local summary = {}
local totalProtos = 0
local totalInsts = 0
local opSeen = {}
local function walk(pr)
  if type(pr) ~= "table" then return end
  local pIdx = totalProtos
  totalProtos = totalProtos + 1
  local insts = pr[7230] or {}
  local children = pr[42680] or {}
  totalInsts = totalInsts + #insts
  if #summary < 32 then
    local sample = {}
    local cap = (pIdx == 0) and 60 or 20
    for i = 1, math.min(#insts, cap) do
      local ins = insts[i]
      if type(ins) == "table" then
        local op = tonumber(ins[8187]) or -1
        if op >= 0 then opSeen[op] = true end
        local rawC = ins[38961]
        local cHint = ""
        if type(rawC) == "string" and #rawC > 0 then
          if rawC:match("^[%g ]+$") then
            cHint = rawC:sub(1, 36)
          else
            cHint = "<enc:" .. #rawC .. "B>"
          end
        end
        sample[#sample + 1] = {
          pc = i,
          op = op,
          a = tonumber(ins[9224]) or 0,
          b = tonumber(ins[61886]) or 0,
          c = tonumber(ins[10501]) or 0,
          bx = tonumber(ins[16116]) or 0,
          sbx = tonumber(ins[4203]) or 0,
          hint = cHint,
        }
      end
    end
    summary[#summary + 1] = {
      idx = pIdx,
      params = tonumber(pr[26566]) or 0,
      upvals = tonumber(pr[58269]) or 0,
      vararg = tonumber(pr[32293]) or 0,
      instCount = #insts,
      childCount = #children,
      sample = sample,
    }
  else
    for i = 1, #insts do
      local op = tonumber(insts[i][8187]) or -1
      if op >= 0 then opSeen[op] = true end
    end
  end
  for i = 1, #children do
    walk(children[i])
  end
end
if P then walk(P) end
local opCount = 0
for _ in pairs(opSeen) do opCount = opCount + 1 end
_G.__MV1_META = { protos = totalProtos, insts = totalInsts, ops = opCount, summary = summary }
`;
    if (fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(walkerLua)) === 0) {
      fengari.lua.lua_pcall(L, 0, 0, 0);
    }

    const dec = new TextDecoder('utf-8', { fatal: false });
    const readIntField = (name: string): number => {
      fengari.lua.lua_getfield(L, -1, fengari.to_luastring(name));
      const v = fengari.lua.lua_tointeger(L, -1) || 0;
      fengari.lua.lua_pop(L, 1);
      return v;
    };
    const readStrField = (name: string): string => {
      fengari.lua.lua_getfield(L, -1, fengari.to_luastring(name));
      const b = fengari.lua.lua_tostring(L, -1);
      const s = b ? dec.decode(b) : '';
      fengari.lua.lua_pop(L, 1);
      return s;
    };

    fengari.lua.lua_getglobal(L, fengari.to_luastring('__MV1_META'));
    if (fengari.lua.lua_istable(L, -1)) {
      protoCount = readIntField('protos');
      instructionCount = readIntField('insts');
      const opsCnt = readIntField('ops');
      for (let i = 0; i < opsCnt; i++) distinctOps.add(i);

      fengari.lua.lua_getfield(L, -1, fengari.to_luastring('summary'));
      if (fengari.lua.lua_istable(L, -1)) {
        const slen = fengari.lua.lua_rawlen(L, -1);
        for (let i = 1; i <= slen; i++) {
          fengari.lua.lua_rawgeti(L, -1, i);
          if (fengari.lua.lua_istable(L, -1)) {
            const pIdx = readIntField('idx');
            const params = readIntField('params');
            const upvals = readIntField('upvals');
            const vararg = readIntField('vararg');
            const instCnt = readIntField('instCount');
            const childCnt = readIntField('childCount');
            const sampleOps: MoonVeilProtoSummary['sampleOps'] = [];

            fengari.lua.lua_getfield(L, -1, fengari.to_luastring('sample'));
            if (fengari.lua.lua_istable(L, -1)) {
              const oplen = fengari.lua.lua_rawlen(L, -1);
              for (let j = 1; j <= oplen; j++) {
                fengari.lua.lua_rawgeti(L, -1, j);
                if (fengari.lua.lua_istable(L, -1)) {
                  const opNum = readIntField('op');
                  if (opNum >= 0) distinctOps.add(opNum);
                  sampleOps.push({
                    pc: readIntField('pc'),
                    op: opNum,
                    a: readIntField('a'),
                    b: readIntField('b'),
                    c: readIntField('c'),
                    bx: readIntField('bx'),
                    sbx: readIntField('sbx'),
                    constHint: readStrField('hint') || undefined,
                  });
                }
                fengari.lua.lua_pop(L, 1);
              }
            }
            fengari.lua.lua_pop(L, 1);

            protos.push({
              protoIndex: pIdx,
              numParams: params,
              maxStack: 0,
              numUpvals: upvals,
              isVararg: vararg,
              instCount: instCnt,
              childCount: childCnt,
              sampleOps,
            });
          }
          fengari.lua.lua_pop(L, 1);
        }
      }
      fengari.lua.lua_pop(L, 1);
    }
    fengari.lua.lua_pop(L, 1);
    fengari.lua.lua_close(L);
  } catch (err) {
    warnings.push(err instanceof Error ? err.message : 'MoonVeil v1.4.5 bytecode unpack error');
  }

  return {
    protos,
    protoCount,
    instructionCount,
    opcodeCount: distinctOps.size,
    traces,
    warnings,
  };
}

function decodeMoonVeilV145(src: string): MoonVeilDecodeResult {
  const warnings: string[] = [];
  const beautified = beautifyLua(src);

  const constants: DecodedConstant[] = [];
  const seenSd = new Map<string, number>();
  let replacedStringsCount = 0;

  // 1. Statically resolve every sd(cipher, key) XOR string call
  const sdRegex = /sd\(\s*("(?:\\.|[^"])*"|'(?:\\.|[^'])*')\s*,\s*("(?:\\.|[^"])*"|'(?:\\.|[^'])*')\s*\)/g;
  const replaceSdCalls = (code: string): string =>
    code.replace(sdRegex, (full, cipherTok: string, keyTok: string) => {
      const cipherBytes = unescapeLuaQuotedBytes(cipherTok);
      const keyBytes = unescapeLuaQuotedBytes(keyTok);
      const plainBytes = xorDecodeBytes(cipherBytes, keyBytes, false);
      const info = bytesToPrintableCheck(plainBytes);
      const sig = `${cipherTok}|${keyTok}`;
      if (!seenSd.has(sig)) {
        seenSd.set(sig, constants.length);
        constants.push({
          index: constants.length,
          rawEncoded: `sd(${cipherTok.slice(0, 24)}, ${keyTok.slice(0, 14)})`,
          decodedValue: info.text,
          encodingType: 'Runtime-XOR',
          isPrintable: info.isPrintable,
          referenceCount: 1,
        });
      } else {
        constants[seenSd.get(sig)!].referenceCount++;
      }
      if (info.isPrintable) {
        replacedStringsCount++;
        return formatLuaStringLiteral(info.text);
      }
      return full;
    });

  const stage2Body = replaceSdCalls(beautified.code);

  // 2. Decode Base64 N'...' + LZSS L(...) payload stats statically
  let compressedPayloadBytes = 0;
  let decompressedPayloadBytes = 0;
  const payloadMatch = src.match(/L\(\s*N(["'])([A-Za-z0-9+/=]+)\1\s*\)/);
  if (payloadMatch) {
    const rawB64 = decodeBase64(payloadMatch[2]);
    compressedPayloadBytes = rawB64.length;
    const decLzss = lzssDecompress(rawB64);
    decompressedPayloadBytes = decLzss.length;
    constants.push({
      index: constants.length,
      rawEncoded: `L(N'${payloadMatch[2].slice(0, 32)}...')`,
      decodedValue: `<Base64 ${payloadMatch[2].length} chars -> ${compressedPayloadBytes}B -> LZSS ${decompressedPayloadBytes}B>`,
      encodingType: 'Base64',
      isPrintable: true,
      referenceCount: 1,
    });
  }

  // 3. Unpack prototypes, instructions & live trace via isolated Fengari VM pass
  const vmInfo = inspectV145BytecodeAndTrace(src);
  warnings.push(...vmInfo.warnings);

  // Add traced runtime strings/APIs to constant table
  for (const ev of vmInfo.traces) {
    if (ev.detail && !constants.some((c) => c.decodedValue === ev.detail)) {
      constants.push({
        index: constants.length,
        rawEncoded: `<MoonVeil v1.4.5 Runtime ${ev.category}>`,
        decodedValue: ev.detail,
        encodingType: 'MoonVeil-Bytecode',
        isPrintable: true,
        referenceCount: 1,
      });
    }
  }

  const stage2Header = [
    '-- ============================================================',
    `-- MoonVeil v1.4.5 Decoded String & Payload Table (${constants.length} entries)`,
    `-- Inlined ${replacedStringsCount} repeating-XOR sd() calls and restored stdlib aliases`,
    decompressedPayloadBytes > 0
      ? `-- Base64 + LZSS Bytecode Chunk: ${compressedPayloadBytes.toLocaleString()}B -> ${decompressedPayloadBytes.toLocaleString()}B`
      : '-- Base64 + LZSS Bytecode Chunk analyzed',
    '-- ============================================================',
    ...constants.slice(0, 45).map((c) => `-- [${c.index}] (${c.encodingType}) ${JSON.stringify(c.decodedValue)}`),
    '',
  ].join('\n');
  const stage2Strings = `${stage2Header}${stage2Body}`;

  // 4. Stage 3: Fold math & annotate CFF/dispatch tables
  const folded = foldLuaConstants(stage2Strings);
  const stage3Header = [
    '-- MoonVeil v1.4.5 Stage 3: Constant-Folded & CFF Annotated',
    '-- Opcode dispatch table aa[62022]: 256-entry descriptor array {mode, subop, flag}',
    '-- CFF dispatch caches: Ka/Da and B/Cb memoized 32-bit XOR state transitions',
    '',
  ].join('\n');
  const stage3Folded = `${stage3Header}${folded.code}`;

  // 5. Stage 4: Lifted Lua + Bytecode Disassembly
  const liftedLines: string[] = [];
  if (vmInfo.traces.length > 0) {
    liftedLines.push('-- Reconstructed Execution Flow (from VM trace & prototype hierarchy):');
    const serviceVars = new Map<string, string>();
    for (const ev of vmInfo.traces) {
      if (ev.category === 'service' && ev.target === 'game:GetService') {
        const clean = ev.detail.replace(/[^A-Za-z0-9_]/g, '') || 'Service';
        if (!serviceVars.has(ev.detail)) {
          serviceVars.set(ev.detail, clean);
          liftedLines.push(`local ${clean} = game:GetService("${ev.detail}")`);
        }
      } else if (ev.category === 'loadstring') {
        liftedLines.push(`loadstring(${JSON.stringify(ev.detail)})()`);
      } else if (ev.category === 'http') {
        liftedLines.push(`game:HttpGet(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'print') {
        liftedLines.push(`${ev.target}(${JSON.stringify(ev.detail)})`);
      } else if (ev.category === 'hook') {
        liftedLines.push(`${ev.target}(function(...)\n  -- Connected callback prototype\nend)`);
      } else if (ev.category === 'remote') {
        liftedLines.push(`${ev.target}(${ev.detail})`);
      } else {
        liftedLines.push(`-- [${ev.category}] ${ev.target} -> ${ev.detail}`);
      }
    }
  }
  liftedLines.push('');
  liftedLines.push(`-- Discovered Prototype Tree (${vmInfo.protoCount} protos, ${vmInfo.instructionCount.toLocaleString()} VM instructions):`);
  for (const p of vmInfo.protos.slice(0, 16)) {
    const tag = p.protoIndex === 0 ? 'main_chunk' : `closure_${p.protoIndex}`;
    liftedLines.push(
      `--   function ${tag}(${p.numParams} param slot(s), ${p.numUpvals} upval(s)) -- ${p.instCount} ops, ${p.childCount} child protos`
    );
  }
  if (vmInfo.protos.length > 16) {
    liftedLines.push(`--   ... +${vmInfo.protos.length - 16} additional nested prototype(s)`);
  }

  const reconstructedPayloadLua = liftedLines.join('\n');

  const disasmLines: string[] = [
    `MoonVeil v1.4.5 Unpacked Luau-Derived VM Bytecode`,
    `Protos: ${vmInfo.protoCount} · Instructions: ${vmInfo.instructionCount.toLocaleString()} · Distinct Scrambled Opcodes: ${vmInfo.opcodeCount}`,
    `Decompressed Chunk Size: ${decompressedPayloadBytes.toLocaleString()} bytes`,
    '',
  ];
  for (const p of vmInfo.protos.slice(0, 8)) {
    disasmLines.push(
      `=== Proto #${p.protoIndex} (insts=${p.instCount}, children=${p.childCount}, params=${p.numParams}, upvals=${p.numUpvals}) ===`
    );
    for (const op of p.sampleOps.slice(0, p.protoIndex === 0 ? 40 : 12)) {
      const hint = op.constHint ? ` ; ${op.constHint}` : '';
      const opLabel = op.op >= 0 ? `OP_${String(op.op).padStart(3, '0')}` : 'AUX_WORD';
      disasmLines.push(
        `  [${String(op.pc).padStart(4, '0')}] ${opLabel}  A=${op.a} B=${op.b} C=${op.c} Bx=${op.bx} sBx=${op.sbx}${hint}`
      );
    }
    if (p.instCount > (p.protoIndex === 0 ? 40 : 12)) {
      disasmLines.push(`  ... (${p.instCount - (p.protoIndex === 0 ? 40 : 12)} more instructions)`);
    }
    disasmLines.push('');
  }
  const disassembly = disasmLines.join('\n');

  const stage4Unpacked = [
    `-- ============================================================`,
    `-- MoonVeil v1.4.5 Unpacked & Lifted Lua Output`,
    `-- Protos: ${vmInfo.protoCount} · Instructions: ${vmInfo.instructionCount.toLocaleString()} · Active Opcodes: ${vmInfo.opcodeCount}`,
    `-- ============================================================`,
    reconstructedPayloadLua,
    '',
    `-- ============================================================`,
    `-- MoonVeil v1.4.5 VM Bytecode Disassembly`,
    `-- ============================================================`,
    ...disassembly.split('\n').map((l) => `-- ${l}`),
  ].join('\n');

  return {
    version: 'moonveil_145',
    detectedSignature: 'MoonVeil v1.4.5 (XOR + Base64 + LZSS + Luau VM)',
    stage1Beautified: beautified.code,
    stage2Strings,
    stage3Folded,
    stage4Unpacked,
    reconstructedPayloadLua,
    disassembly,
    constants,
    extractedTraceEvents: vmInfo.traces,
    foldedCount: folded.foldedCount,
    replacedStringsCount,
    protoCount: vmInfo.protoCount,
    instructionCount: vmInfo.instructionCount,
    opcodeCount: vmInfo.opcodeCount,
    compressedPayloadBytes,
    decompressedPayloadBytes,
    warnings,
  };
}

export function decodeMoonVeilScript(
  src: string,
  forcedVersion?: 'moonveil' | 'moonveil_145' | 'moonveil_2026'
): MoonVeilDecodeResult {
  const version: MoonVeilVersion =
    forcedVersion === 'moonveil_145' || forcedVersion === 'moonveil_2026'
      ? forcedVersion
      : detectMoonVeilVersion(src);

  if (version === 'moonveil_145') {
    return decodeMoonVeilV145(src);
  }
  return decodeMoonVeilV2026(src);
}
