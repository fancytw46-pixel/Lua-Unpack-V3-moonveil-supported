import { SampleScript } from '../types/deobfuscator';

export const SAMPLE_SCRIPTS: SampleScript[] = [
  {
    id: 'moonveil-2.0.26',
    name: 'MoonVeil v2.0.26 · Fox VM Payload',
    badge: '60 KB · MoonVeil 2.0.26',
    profileId: 'moonveil_2026',
    description: 'Attached MoonVeil 2.0.26 script with PRNG slot unshuffle, ASCII85 + forward/reverse XOR strings, LZSS bytecode, and Fox VM prints.',
    url: '/assets/aistudio/Moonveil__2.0.26___ba4422b7.txt',
  },
  {
    id: 'moonveil-1.4.5',
    name: 'MoonVeil v1.4.5 · Character & Core Loader',
    badge: '101 KB · MoonVeil 1.4.5',
    profileId: 'moonveil_145',
    description: 'Attached MoonVeil v1.4.5 script with repeating-XOR sd() strings, 46 KB Base64+LZSS bytecode, 64 protos, and Luau CFF VM.',
    url: '/assets/aistudio/Moonveil__1.4.5__dbc84d3c.txt',
  },
  {
    id: 'hercules-min',
    name: 'Hercules v1.6.2 (Minimum) · Weapon & ESP Loader',
    badge: '249 KB · Hercules Min',
    profileId: 'hercules_min',
    description: 'Attached Hercules v1.6.2 Minimum script with base-94 bytecode, 33 protos, 1,013 instructions, and Roblox Pastebin/ESP payload.',
    url: '/assets/aistudio/Hercules__minimum__6cad66e8.txt',
  },
  {
    id: 'hercules-med',
    name: 'Hercules v1.6.2 (Medium) · NameTag ESP Script',
    badge: '609 KB · Hercules Med',
    profileId: 'hercules_med',
    description: 'Attached Hercules v1.6.2 Medium script with base-94 bytecode, 91 protos, 2,398 instructions, and Box/NameTag ESP payload.',
    url: '/assets/aistudio/Hercules__medium__84ed619c.txt',
  },
  {
    id: 'hercules-max',
    name: 'Hercules v1.6.2 (Maximum) · Fly GUI Script',
    badge: '407 KB · Hercules Max',
    profileId: 'hercules_max',
    description: 'Attached Hercules v1.6.2 Maximum script with base-94 bytecode, 44 protos, 1,812 instructions, anti-tamper guards, and Fly GUI payload.',
    url: '/assets/aistudio/Hercules__maximum__6256bd71.txt',
  },
  {
    id: 'psu-4.0',
    name: 'PSU 4.0 Utility Script (Attached)',
    badge: '34 KB · PSU 4.0',
    profileId: 'psu40',
    description: 'Uploaded PSU Obfuscator 4.0.A script with constant lookup table, LZW base36 bytecode stream, and 38-opcode VM.',
    url: '/assets/aistudio/psu_4.0__175c0ee4.txt',
  },
  {
    id: 'psu-4.5',
    name: 'PSU 4.5 ESP & Aimbot Script (Attached)',
    badge: '83 KB · PSU 4.5',
    profileId: 'psu45',
    description: 'Uploaded PSU Obfuscator 4.5.A Luau script with anti-tamper seed closure, 36 protos, 1,716 instructions, and superoperators.',
    url: '/assets/aistudio/psu_4.5__0819425b.txt',
  },
  {
    id: 'psu-5.0',
    name: 'PSU 5.0 Wrapped Script (Attached)',
    badge: '1.0 MB · PSU 5.0',
    profileId: 'psu50',
    description: 'Uploaded PSU Obfuscator 5.0.A sample with 977 KB corrupted decoy preamble, closure wrappers, and 56-opcode VM tail.',
    url: '/assets/aistudio/psu_5.0__4b2057eb.txt',
  },
  {
    id: 'attached-wearedevs',
    name: 'Attached WeAreDevs v1.0.0 Script',
    badge: '506 KB · Attached',
    profileId: 'wearedevs',
    description: 'Uploaded WeAreDevs / Prometheus v1.0.0 obfuscated Luau script with Base64/ASCII85 pool and VM wrapper.',
    url: '/assets/aistudio/obfuscated_script-1796904340613.lua_e2c1f8da.txt',
  },
  {
    id: 'prometheus-mini',
    name: 'Prometheus Constant & Arithmetic Sample',
    badge: '1.4 KB · Sample',
    profileId: 'wearedevs',
    description: 'Compact Prometheus-style script with shuffled string table, modulo arithmetic, and Roblox RemoteEvent tracing.',
    code: `--[[ v1.0.0 https://wearedevs.net/obfuscator ]]
local d = {"UGxheWVycw==", "R2V0U2VydmljZQ==", "UmVwbGljYXRlZFN0b3JhZ2U=", "RmlyZVNlcnZlcg==", "U2hvb3Q=", "TG9jYWxQbGF5ZXI="}
for r, W in ipairs({{1, 6}}) do
  while W[-100+101] < W[204%101] do
    d[W[1]], d[W[2]], W[1], W[2] = d[W[2]], d[W[1]], W[1]+1, W[2]-1
  end
end
local b64='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
local function dec(data)
  data = string.gsub(data, '[^'..b64..'=]', '')
  return (data:gsub('.', function(x)
    if x == '=' then return '' end
    local r,f='',(b64:find(x)-1)
    for i=6,1,-1 do r=r..(f%2^i-f%2^(i-1)>0 and '1' or '0') end
    return r
  end):gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x)
    if #x ~= 8 then return '' end
    local c=0
    for i=1,8 do c=c+(x:sub(i,i)=='1' and 2^(8-i) or 0) end
    return string.char(c)
  end))
end
for i=1,#d do d[i] = dec(d[i]) end
local function r(x) return d[x - (912400 - 912399)] end
local state = 100450 - 100440
while state do
  if state == 5 + 5 then
    local Players = game[r(5340-5333)](game, r(2000%1993))
    local lp = Players[r(1002-1000)]
    state = 200 - 180
  elseif state == 4 * 5 then
    local Replicated = game[r(5340-5333)](game, r(1234-1229))
    local remote = Replicated:WaitForChild("Remotes"):WaitForChild(r(303-300))
    remote[r(810-806)](remote, "Init", 40 + 2)
    print("Initialized for", game.Players.LocalPlayer.Name)
    state = nil
  end
end`,
  },
  {
    id: 'luau-http-loader',
    name: 'Minified Luau Loader + HttpGet Sample',
    badge: '0.8 KB · Sample',
    profileId: 'generic',
    description: 'Single-line Luau script with compound assignments, obfuscated math, and external HttpGet loadstring payload.',
    code: `local a=1042-1041;local b=9982%100;a+=b;local s=game:GetService("Players");local h="aHR0cHM6Ly9leGFtcGxlLmNvbS9zY3JpcHQubHVh";local u=game:HttpGet("https://raw.githubusercontent.com/example/ui/main/library.lua");local lib=loadstring(u)();local win=lib:CreateWindow({Title="Inspector Demo"});local tab=win:AddTab("Main");tab:AddToggle({Title="Auto Sync",Default=false});if 120>45 then print("Loaded "..s.LocalPlayer.Name.." count="..tostring(a)) end`,
  },
];
