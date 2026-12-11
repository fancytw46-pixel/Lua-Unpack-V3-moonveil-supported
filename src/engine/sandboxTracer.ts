import * as fengariNs from 'fengari-web';
import { DecodedConstant, TraceEvent } from '../types/deobfuscator';
import { beautifyLua, desugarLuauSyntax, tokenizeLua } from './luaLexer';

const fengari = ((fengariNs as unknown as { lua?: unknown; default?: typeof fengariNs }).lua
  ? fengariNs
  : (fengariNs as unknown as { default: typeof fengariNs }).default ?? fengariNs) as typeof fengariNs;

export interface SandboxExecutionReport {
  status: 'completed' | 'step-limit' | 'runtime-stopped' | 'skipped';
  note?: string;
  stepsExecuted: number;
  traceEvents: TraceEvent[];
  runtimeStrings: DecodedConstant[];
  reconstructedLua: string;
}

const MAX_SANDBOX_STEPS = 25_000_000;
const HOOK_STEP_INTERVAL = 15_000;

function decodeLuaBytes(bytes: Uint8Array): { text: string; isPrintable: boolean } {
  const isPrintable = Array.from(bytes).every(
    (b) => (b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9
  );
  if (isPrintable) {
    return {
      text: new TextDecoder('utf-8', { fatal: false }).decode(bytes),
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

function buildSandboxHarness(): string {
  return `
local __trace = {}
local __steps = 0
local __maxSteps = ${MAX_SANDBOX_STEPS}
local __seq = 0
local __origPcall = pcall
local __origType = type
local __origTostring = tostring
local __origSetmetatable = setmetatable
local __origGetmetatable = getmetatable
local __origString = string
local __origTable = table
local __origMath = math

local function __emit(category, target, detail)
  if #__trace >= 450 then return end
  __seq = __seq + 1
  __trace[#__trace + 1] = {
    seq = __seq,
    category = tostring(category),
    target = tostring(target):sub(1, 220),
    detail = tostring(detail or ""):sub(1, 260)
  }
end

local function makeProxy(path, knownFields)
  local store = knownFields or {}
  local p = {}
  local mt
  mt = {
    __index = function(_, k)
      if store[k] ~= nil then return store[k] end
      local keyStr = __origTostring(k)
      local nextPath = path .. "." .. keyStr
      if keyStr == "Name" then return path:match("([^.]+)$") or "Object" end
      if keyStr == "UserId" or keyStr == "PlaceId" or keyStr == "GameId" then return 123456 end
      if keyStr == "DisplayName" then return "SandboxUser" end
      if keyStr == "ClassName" then return "Instance" end
      if keyStr == "Parent" then return makeProxy(path .. ".Parent") end
      if keyStr == "LocalPlayer" then
        __emit("service", "Players.LocalPlayer", "Accessed LocalPlayer")
        return makeProxy("Players.LocalPlayer", {
          Name = "SandboxUser",
          DisplayName = "SandboxUser",
          UserId = 100001
        })
      end
      if keyStr == "Connect" or keyStr == "Once" or keyStr == "Wait" then
        return function(_, cb)
          __emit("hook", path .. ":" .. keyStr, __origType(cb))
          return makeProxy(path .. ".Connection")
        end
      end
      if keyStr == "GetService" then
        return function(_, svc)
          local svcName = __origTostring(svc)
          __emit("service", "game:GetService", svcName)
          return makeProxy("game:GetService(\\"" .. svcName .. "\\")")
        end
      end
      if (keyStr == "HttpGet" or keyStr == "HttpGetAsync") then
        return function(_, url)
          local u = __origTostring(url)
          __emit("http", "game:HttpGet", u)
          local safeUrl = u:gsub("\\\\", "\\\\\\\\"):gsub("'", "\\\\'")
          return "return __LUAUNPACK_MKPROXY('" .. safeUrl .. "')"
        end
      end
      if keyStr == "JSONDecode" then
        return function(_, payload)
          __emit("env-read", "HttpService:JSONDecode", __origTostring(payload):sub(1, 140))
          return {}
        end
      end
      if keyStr == "JSONEncode" then
        return function(_, tbl)
          return "{}"
        end
      end
      if keyStr == "FireServer" or keyStr == "InvokeServer" then
        return function(_, ...)
          local args = {...}
          local parts = {}
          for i = 1, math.min(#args, 4) do
            parts[#parts + 1] = __origTostring(args[i])
          end
          __emit("remote", path .. ":" .. keyStr, table.concat(parts, ", "))
          return makeProxy(path .. "." .. keyStr .. "Result")
        end
      end
      if keyStr == "WaitForChild" or keyStr == "FindFirstChild" or keyStr == "FindFirstChildWhichIsA" then
        return function(_, childName)
          local cname = __origTostring(childName)
          __emit("service", path .. ":" .. keyStr, cname)
          return makeProxy(path .. "[" .. cname .. "]")
        end
      end
      if keyStr == "GetPlayers" then
        return function()
          __emit("service", path .. ":GetPlayers", "1")
          return { makeProxy("Players.LocalPlayer", { Name = "SandboxUser", DisplayName = "SandboxUser", UserId = 100001 }) }
        end
      end
      if keyStr == "Window" or keyStr == "Page" or keyStr == "Section" or keyStr == "CreateWindow" or keyStr == "AddTab" or keyStr == "AddToggle" or keyStr == "AddSlider" or keyStr == "AddDropdown" or keyStr == "AddButton" or keyStr == "Toggle" or keyStr == "Slider" or keyStr == "Dropdown" or keyStr == "Button" or keyStr == "Notify" then
        return function(_, opts, ...)
          local label = ""
          if __origType(opts) == "table" then
            label = __origTostring(opts.Title or opts.Name or opts.Text or "")
          elseif opts ~= nil then
            label = __origTostring(opts)
          end
          __emit("ui", path .. ":" .. keyStr, label)
          return makeProxy(path .. "." .. keyStr)
        end
      end
      return makeProxy(nextPath)
    end,
    __newindex = function(_, k, v)
      store[k] = v
      __emit("env-write", path .. "." .. __origTostring(k), __origTostring(v))
    end,
    __call = function(_, selfOrArg, ...)
      local args = {...}
      local parts = {}
      if selfOrArg ~= nil then parts[#parts + 1] = __origTostring(selfOrArg) end
      for i = 1, math.min(#args, 3) do
        parts[#parts + 1] = __origTostring(args[i])
      end
      local lowerPath = path:lower()
      local cat = "service"
      if lowerPath:find("create") or lowerPath:find("window") or lowerPath:find("page") or lowerPath:find("section") or lowerPath:find("tab") or lowerPath:find("toggle") or lowerPath:find("slider") or lowerPath:find("dropdown") or lowerPath:find("button") then
        cat = "ui"
      end
      __emit(cat, path, table.concat(parts, ", "))
      return makeProxy(path .. "()")
    end,
    __pairs = function()
      return function() return nil end, {}, nil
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
__LUAUNPACK_MKPROXY = makeProxy

-- Safe environment shims
io = nil
package = nil
dofile = nil
loadfile = nil
os = {
  clock = os and os.clock or function() return 0 end,
  time = os and os.time or function() return 1700000000 end,
  difftime = function(a, b) return (a or 0) - (b or 0) end,
}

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

getfenv = function() return _ENV end
setfenv = function(fn, env) return fn end
getgenv = function() return _ENV end
getrenv = function() return _ENV end
ypcall = pcall
cloneref = function(x) return x end
checkcaller = function() return true end
identifyexecutor = function() return "LuaUnpackSandbox", "1.0" end
getexecutorname = function() return "LuaUnpackSandbox" end
getreg = function() return {} end
getgc = function() return {} end
getnilinstances = function() return {} end
getinstances = function() return {} end
getconnections = function() return {} end
getcallingscript = function() return script end
getnamecallmethod = function() return "FireServer" end
newcclosure = function(fn) return fn end
islclosure = function() return true end
iscclosure = function() return false end
gethiddenproperty = function() return nil end
sethiddenproperty = function() end
setreadonly = function() end
isreadonly = function() return false end
make_writeable = function() end
make_readonly = function() end
protect_gui = function() end
unprotect_gui = function() end
queue_on_teleport = function() end
gethui = function() return makeProxy("CoreGui") end
shared = makeProxy("shared")
setclipboard = function(s) __emit("env-write", "setclipboard", __origTostring(s)) end
write_clipboard = setclipboard
fireclickdetector = function(cd) __emit("remote", "fireclickdetector", __origTostring(cd)) end
firetouchinterest = function(p1, p2) __emit("remote", "firetouchinterest", __origTostring(p1)) end
fireproximityprompt = function(pp) __emit("remote", "fireproximityprompt", __origTostring(pp)) end

newproxy = function(withMt)
  local t = {}
  if withMt then __origSetmetatable(t, {}) end
  return t
end

getrawmetatable = function(t) return __origGetmetatable(t) end
setrawmetatable = function(t, mt) return __origSetmetatable(t, mt) end
hookmetamethod = function(obj, method, fn)
  __emit("hook", "hookmetamethod:" .. __origTostring(method), __origType(fn))
  return function() end
end
hookfunction = function(orig, rep)
  __emit("hook", "hookfunction", __origTostring(orig))
  return orig
end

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

local __origUnpack = __origString.unpack
if __origUnpack then
  string.unpack = function(fmt, s, pos)
    local fixedFmt = __origTostring(fmt):gsub("([c])(%d+)%.0+", "%1%2")
    return __origUnpack(fixedFmt, s, pos)
  end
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
  bnot = function(a) return ret32(~s32(a)) end,
  lshift = function(a, b)
    local n = math.floor(tonumber(b) or 0)
    local v = s32(a)
    if n >= 32 or n <= -32 then return 0.0 end
    if n < 0 then return ret32(v >> (-n)) end
    return ret32(v << n)
  end,
  rshift = function(a, b)
    local n = math.floor(tonumber(b) or 0)
    local v = s32(a)
    if n >= 32 or n <= -32 then return 0.0 end
    if n < 0 then return ret32(v << (-n)) end
    return ret32(v >> n)
  end,
  btest = function(...)
    local args = {...}
    local r = s32(args[1])
    for i = 2, #args do r = r & s32(args[i]) end
    return r ~= 0
  end,
  extract = function(n, field, width)
    width = math.floor(tonumber(width) or 1)
    field = math.floor(tonumber(field) or 0)
    return ret32((s32(n) >> field) & ((1 << width) - 1))
  end,
}
bit = bit32
NaN = 0 / 0
if not unpack and table and table.unpack then unpack = table.unpack end
if table and not table.create then
  table.create = function(count, value)
    local t = {}
    if value ~= nil then
      for i = 1, (count or 0) do t[i] = value end
    end
    return t
  end
end
if table and not table.getn then
  table.getn = function(t) return #t end
end
if table and not table.find then
  table.find = function(t, val, init)
    if __origType(t) ~= "table" then return nil end
    for i = (init or 1), #t do
      if t[i] == val then return i end
    end
    return nil
  end
end
if table and not table.clear then
  table.clear = function(t)
    if __origType(t) ~= "table" then return end
    for k in pairs(t) do t[k] = nil end
  end
end
if table and not table.move then
  table.move = function(a1, f, e, t, a2)
    a2 = a2 or a1
    if t <= f then
      for i = 0, e - f do a2[t + i] = a1[f + i] end
    else
      for i = e - f, 0, -1 do a2[t + i] = a1[f + i] end
    end
    return a2
  end
end
if table and not table.pack then
  table.pack = function(...)
    return { n = select('#', ...), ... }
  end
end
if coroutine and not coroutine.close then
  coroutine.close = function() return true end
end
if math and not math.ldexp then
  math.ldexp = function(m, e)
    return m * (2 ^ e)
  end
end

local __waitCalls = 0
task = {
  wait = function()
    __waitCalls = __waitCalls + 1
    if __waitCalls > 250 then
      __emit("hook", "wait-loop-guard", "Stopped repetitive task.wait loop after 250 ticks")
      error("__SANDBOX_WAIT_GUARD__")
    end
    return 0.016
  end,
  spawn = function(fn, ...)
    __emit("hook", "task.spawn", __origType(fn))
    if __origType(fn) == "function" then __origPcall(fn, ...) end
  end,
  defer = function(fn, ...)
    __emit("hook", "task.defer", __origType(fn))
  end,
  delay = function(sec, fn)
    __emit("hook", "task.delay", __origTostring(sec) .. "s")
  end,
}
wait = task.wait
spawn = task.spawn
delay = task.delay
tick = function() return 1700000000 end

require = function(mod)
  local modName = __origTostring(mod)
  __emit("env-read", "require", modName)
  return makeProxy("require(" .. modName .. ")")
end
game = makeProxy("game")
workspace = makeProxy("workspace")
Workspace = workspace
script = makeProxy("script")
Enum = makeProxy("Enum")

Instance = {
  new = function(cls, parent)
    __emit("instance", "Instance.new", __origTostring(cls))
    return makeProxy("Instance(" .. __origTostring(cls) .. ")")
  end
}
Drawing = {
  new = function(cls)
    __emit("ui", "Drawing.new", __origTostring(cls))
    return makeProxy("Drawing(" .. __origTostring(cls) .. ")")
  end
}
Vector3 = {
  new = function(x,y,z) return makeProxy("Vector3", {X=x or 0, Y=y or 0, Z=z or 0}) end,
  zero = makeProxy("Vector3.zero", {X=0, Y=0, Z=0}),
}
Vector2 = {
  new = function(x,y) return makeProxy("Vector2", {X=x or 0, Y=y or 0}) end,
  zero = makeProxy("Vector2.zero", {X=0, Y=0}),
}
UDim2 = {
  new = function(...) return makeProxy("UDim2") end,
  fromOffset = function(...) return makeProxy("UDim2.fromOffset") end,
  fromScale = function(...) return makeProxy("UDim2.fromScale") end,
}
Color3 = {
  fromRGB = function(r,g,b) return makeProxy("Color3", {R=(r or 0)/255, G=(g or 0)/255, B=(b or 0)/255}) end,
  new = function(r,g,b) return makeProxy("Color3", {R=r or 0, G=g or 0, B=b or 0}) end,
  fromHSV = function(h,s,v) return makeProxy("Color3", {R=h or 0, G=s or 0, B=v or 0}) end,
  fromHex = function(...) return makeProxy("Color3", {R=1, G=1, B=1}) end,
}
TweenInfo = { new = function(...) return makeProxy("TweenInfo") end }
CFrame = {
  new = function(...) return makeProxy("CFrame") end,
  Angles = function(...) return makeProxy("CFrame.Angles") end,
  lookAt = function(...) return makeProxy("CFrame.lookAt") end,
}
Ray = { new = function(...) return makeProxy("Ray") end }
NumberSequence = { new = function(...) return makeProxy("NumberSequence") end }
ColorSequence = { new = function(...) return makeProxy("ColorSequence") end }
NumberSequenceKeypoint = { new = function(...) return makeProxy("NumberSequenceKeypoint") end }
ColorSequenceKeypoint = { new = function(...) return makeProxy("ColorSequenceKeypoint") end }

syn = makeProxy("syn")
crypt = makeProxy("crypt")
crypto = makeProxy("crypto")
http = makeProxy("http")
request = function(opts)
  local url = ""
  if __origType(opts) == "table" then url = __origTostring(opts.Url or opts.url or "") end
  __emit("http", "request", url)
  return { StatusCode = 200, Success = true, Body = "{}" }
end
http_request = request
isfolder = function(p) __emit("env-read", "isfolder", __origTostring(p)); return false end
makefolder = function(p) __emit("env-write", "makefolder", __origTostring(p)) end
isfile = function(p) __emit("env-read", "isfile", __origTostring(p)); return false end
writefile = function(p, c) __emit("env-write", "writefile:" .. __origTostring(p), __origTostring(c):sub(1, 140)) end
readfile = function(p) __emit("env-read", "readfile", __origTostring(p)); return "{}" end
HttpGet = function(url)
  local u = __origTostring(url)
  __emit("http", "HttpGet", u)
  local safeUrl = u:gsub("\\\\", "\\\\\\\\"):gsub("'", "\\\\'")
  return "return __LUAUNPACK_MKPROXY('" .. safeUrl .. "')"
end

loadstring = function(src, chunkname)
  local preview = __origTostring(src)
  if not preview:find("__LUAUNPACK_MKPROXY") then
    __emit("loadstring", chunkname or "dynamic-chunk", preview:sub(1, 240))
  else
    __emit("loadstring", "proxied-http-module", "Loaded external script returned from HttpGet")
  end
  local fn, err = load(preview, chunkname or "loadstring")
  if fn then return fn end
  return function() return makeProxy("loadstringResult") end
end

local __origDebugHook = debug and debug.sethook
if __origDebugHook then
  __origDebugHook(function()
    __steps = __steps + ${HOOK_STEP_INTERVAL}
    if __steps > __maxSteps then
      error("__SANDBOX_STEP_LIMIT__")
    end
  end, "", ${HOOK_STEP_INTERVAL})
end
debug = {
  getinfo = function() return { what = "Lua", short_src = "sandbox", currentline = 1, source = "=sandbox" } end,
  getupvalue = function() return nil, nil end,
  setupvalue = function() return nil end,
  getupvalues = function() return {} end,
  getconstants = function() return {} end,
  getconstant = function() return nil end,
  setconstant = function() end,
  getprotos = function() return {} end,
  getproto = function() return function() end end,
  getstack = function() return {} end,
  setstack = function() end,
  traceback = function() return "" end,
  setmetatable = function(t, mt) return __origSetmetatable(t, mt) end,
  getmetatable = function(t) return __origGetmetatable(t) end,
}

_G.__LUAUNPACK_TRACE = __trace
_G.__LUAUNPACK_STEPS = function() return __steps end
`;
}

function reconstructFromTrace(
  events: TraceEvent[],
  detectedSignature: string,
  hasVM: boolean,
  foldedFallbackCode: string
): string {
  if (!hasVM && events.length === 0) {
    // Strip leading header comments from foldedFallback and normalize obvious trivial identifiers
    return [
      `-- Unpacked & Normalized Output (${detectedSignature})`,
      `-- No virtual machine wrapper detected; showing simplified folded output`,
      '',
      foldedFallbackCode.replace(/^--.*\n/gm, '').trim(),
    ].join('\n');
  }

  const lines: string[] = [
    `-- Unpacked & Sandbox-Traced Reconstruction (${detectedSignature})`,
    `-- Captured ${events.length} runtime operations in isolated Lua VM sandbox`,
    '',
  ];

  const seenServices = new Map<string, string>();
  const serviceVar = (svcName: string) => {
    const clean = svcName.replace(/[^A-Za-z0-9_]/g, '');
    if (!seenServices.has(svcName)) {
      const varName = clean || `Service${seenServices.size + 1}`;
      seenServices.set(svcName, varName);
      lines.push(`local ${varName} = game:GetService("${svcName}")`);
    }
    return seenServices.get(svcName)!;
  };

  const bodyLines: string[] = [];
  let emittedHeaderSpacer = false;

  for (const ev of events) {
    if (ev.category === 'service' && ev.target === 'game:GetService') {
      serviceVar(ev.detail);
      continue;
    }

    if (!emittedHeaderSpacer && seenServices.size > 0) {
      emittedHeaderSpacer = true;
    }

    if (ev.category === 'http') {
      bodyLines.push(`local fetchedScript = ${ev.target}("${ev.detail}")`);
    } else if (ev.category === 'loadstring') {
      if (ev.target === 'proxied-http-module') {
        bodyLines.push(`local loadedModule = loadstring(fetchedScript)()`);
      } else {
        bodyLines.push(`-- Captured loadstring payload:`);
        bodyLines.push(`loadstring(${JSON.stringify(ev.detail)})()`);
      }
    } else if (ev.category === 'instance') {
      bodyLines.push(`local obj = Instance.new("${ev.detail}")`);
    } else if (ev.category === 'remote') {
      bodyLines.push(`${ev.target}(${ev.detail})`);
    } else if (ev.category === 'hook') {
      bodyLines.push(`-- Hook / async dispatch: ${ev.target} (${ev.detail})`);
    } else if (ev.category === 'ui') {
      bodyLines.push(`${ev.target}(${ev.detail ? JSON.stringify(ev.detail) : ''})`);
    } else if (ev.category === 'print') {
      bodyLines.push(`${ev.target}(${JSON.stringify(ev.detail)})`);
    } else if (ev.category === 'env-write') {
      bodyLines.push(`${ev.target} = ${JSON.stringify(ev.detail)}`);
    } else if (ev.category === 'env-read') {
      bodyLines.push(`-- Read ${ev.target}: ${ev.detail}`);
    } else if (ev.category === 'service') {
      bodyLines.push(`-- Access ${ev.target} -> ${ev.detail}`);
    }
  }

  if (seenServices.size > 0) {
    lines.push('');
  }
  lines.push(...bodyLines);

  if (!hasVM && foldedFallbackCode.trim().length > 0) {
    lines.push('');
    lines.push('-- Static Normalized Body:');
    lines.push(beautifyLua(foldedFallbackCode.replace(/^--.*\n/gm, '')).code);
  }

  return lines.join('\n');
}

/**
 * Stage 4: Execute script safely in Fengari Lua VM sandbox and capture runtime behavior + unpacked reconstruction.
 */
export function runSandboxTracer(
  rawSource: string,
  foldedCode: string,
  detectedSignature: string,
  hasVM: boolean
): SandboxExecutionReport {
  const { code: desugaredCode } = desugarLuauSyntax(rawSource);
  // Strip leading comments/whitespace so payloads compiled for line-1 execution preserve line 1 in sandbox
  let codeStartOffset = 0;
  for (const tok of tokenizeLua(desugaredCode)) {
    if (tok.type === 'comment' || tok.type === 'whitespace' || tok.type === 'newline') {
      codeStartOffset = tok.end;
    } else {
      break;
    }
  }
  const luaCompatible = desugaredCode.slice(codeStartOffset);
  const dec = new TextDecoder('utf-8', { fatal: false });

  const traceEvents: TraceEvent[] = [];
  const runtimeStrings: DecodedConstant[] = [];
  let status: SandboxExecutionReport['status'] = 'completed';
  let note: string | undefined;
  let stepsExecuted = 0;

  try {
    const L = fengari.lauxlib.luaL_newstate();
    fengari.lualib.luaL_openlibs(L);

    // 1) Install sandbox harness
    const harness = buildSandboxHarness();
    const hLoad = fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(harness));
    if (hLoad !== 0) {
      return {
        status: 'runtime-stopped',
        note: 'Sandbox harness initialization failed',
        stepsExecuted: 0,
        traceEvents,
        runtimeStrings,
        reconstructedLua: reconstructFromTrace([], detectedSignature, hasVM, foldedCode),
      };
    }
    fengari.lua.lua_pcall(L, 0, 0, 0);

    // 2) Load user script (in Lua 5.3 via fengari)
    const uLoad = fengari.lauxlib.luaL_loadstring(L, fengari.to_luastring(luaCompatible));
    if (uLoad !== 0) {
      const errBytes = fengari.lua.lua_tostring(L, -1);
      const errMsg = errBytes ? decodeLuaBytes(errBytes).text : 'Syntax error in Lua VM';
      return {
        status: 'runtime-stopped',
        note: `Lua VM syntax notice: ${errMsg}`,
        stepsExecuted: 0,
        traceEvents,
        runtimeStrings,
        reconstructedLua: reconstructFromTrace([], detectedSignature, hasVM, foldedCode),
      };
    }

    // 3) Run script inside protected pcall
    const execRes = fengari.lua.lua_pcall(L, 0, 0, 0);
    if (execRes !== 0) {
      const errBytes = fengari.lua.lua_tostring(L, -1);
      const errMsg = errBytes ? decodeLuaBytes(errBytes).text : 'Runtime error';
      if (errMsg.includes('__SANDBOX_WAIT_GUARD__')) {
        status = 'completed';
        note = 'Stopped infinite wait loop after capturing 250 iterations';
      } else if (errMsg.includes('__SANDBOX_STEP_LIMIT__')) {
        status = 'step-limit';
        note = `Paused safely after ${MAX_SANDBOX_STEPS.toLocaleString()} VM instructions`;
      } else {
        status = 'runtime-stopped';
        note = `Stopped at runtime boundary: ${errMsg}`;
      }
      fengari.lua.lua_pop(L, 1);
    }

    // 4) Read captured trace events
    fengari.lua.lua_getglobal(L, fengari.to_luastring('__LUAUNPACK_TRACE'));
    if (fengari.lua.lua_istable(L, -1)) {
      const len = fengari.lua.lua_rawlen(L, -1);
      for (let i = 1; i <= len; i++) {
        fengari.lua.lua_rawgeti(L, -1, i);
        if (fengari.lua.lua_istable(L, -1)) {
          fengari.lua.lua_getfield(L, -1, fengari.to_luastring('seq'));
          const seq = fengari.lua.lua_tointeger(L, -1) || i;
          fengari.lua.lua_pop(L, 1);

          fengari.lua.lua_getfield(L, -1, fengari.to_luastring('category'));
          const catBytes = fengari.lua.lua_tostring(L, -1);
          const category = (catBytes ? dec.decode(catBytes) : 'service') as TraceEvent['category'];
          fengari.lua.lua_pop(L, 1);

          fengari.lua.lua_getfield(L, -1, fengari.to_luastring('target'));
          const tgtBytes = fengari.lua.lua_tostring(L, -1);
          const target = tgtBytes ? decodeLuaBytes(tgtBytes).text : '';
          fengari.lua.lua_pop(L, 1);

          fengari.lua.lua_getfield(L, -1, fengari.to_luastring('detail'));
          const detBytes = fengari.lua.lua_tostring(L, -1);
          const detail = detBytes ? decodeLuaBytes(detBytes).text : '';
          fengari.lua.lua_pop(L, 1);

          traceEvents.push({ seq, category, target, detail });
        }
        fengari.lua.lua_pop(L, 1);
      }
    }
    fengari.lua.lua_pop(L, 1);

    // 5) Read executed instruction counter
    fengari.lua.lua_getglobal(L, fengari.to_luastring('__LUAUNPACK_STEPS'));
    if (fengari.lua.lua_isfunction(L, -1) && fengari.lua.lua_pcall(L, 0, 1, 0) === 0) {
      stepsExecuted = fengari.lua.lua_tointeger(L, -1) || 0;
      fengari.lua.lua_pop(L, 1);
    } else {
      fengari.lua.lua_pop(L, 1);
    }

    fengari.lua.lua_close(L);
  } catch (err) {
    status = 'runtime-stopped';
    note = err instanceof Error ? err.message : 'Unexpected sandbox exception';
  }

  const reconstructedLua = reconstructFromTrace(
    traceEvents,
    detectedSignature,
    hasVM,
    foldedCode
  );

  return {
    status,
    note,
    stepsExecuted,
    traceEvents,
    runtimeStrings,
    reconstructedLua,
  };
}
