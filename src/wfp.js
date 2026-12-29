'use strict';
// Второй замок: фильтры прямо в сетевом ядре Windows (WFP), независимые от брандмауэра Windows.
// Если брандмауэр выключили или сбросили, мимо туннеля всё равно ничего не выйдет.
// Фильтры живут в «динамическом» сеансе: закрылся помощник или S Tunnel — Windows убирает их сама,
// навсегда они остаться не могут. Первый замок (правила брандмауэра) при этом остаётся на месте.
const { spawn } = require('child_process');
const { EventEmitter } = require('events');
const { TUN_V4, TUN_V6 } = require('./core-config');

const CS = String.raw`
using System; using System.Net; using System.Runtime.InteropServices; using System.Collections.Generic;
public static class StWfp {
  [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] static extern uint FwpmEngineOpen0(string srv, uint auth, IntPtr id, IntPtr session, out IntPtr engine);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr e, IntPtr sub, IntPtr sd);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr e, IntPtr filter, IntPtr sd, out ulong id);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr e, uint flags);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr e);
  [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
  static readonly Guid V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
  static readonly Guid APP = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971"), LOCAL = new Guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957"),
    REMOTE = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045"), PROTO = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"),
    PORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b"), FLAGS = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
  static IntPtr engine; static readonly Guid sub = Guid.NewGuid();
  static IntPtr Z(int n) { IntPtr p = Marshal.AllocHGlobal(n); for (int i = 0; i < n; i++) Marshal.WriteByte(p, i, 0); return p; }
  static void G(IntPtr p, int o, Guid g) { Marshal.Copy(g.ToByteArray(), 0, new IntPtr(p.ToInt64() + o), 16); }
  static void Ok(uint r, string what) { if (r != 0) throw new Exception(what + ": 0x" + r.ToString("X8")); }
  class C { public Guid Key; public int Match, Type; public long Val; }
  static C Num(Guid k, int type, long v, int match) { return new C { Key = k, Type = type, Val = v, Match = match }; }
  static C Net(Guid k, string cidr, out bool v6) {
    string[] a = cidr.Split('/'); byte[] b = IPAddress.Parse(a[0]).GetAddressBytes(); v6 = b.Length == 16; int bits = a.Length > 1 ? int.Parse(a[1]) : b.Length * 8;
    if (v6) { IntPtr p = Z(20); Marshal.Copy(b, 0, p, 16); Marshal.WriteByte(p, 16, (byte)bits); return new C { Key = k, Type = 0x101, Val = p.ToInt64() }; }
    uint ip = (uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3], m = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
    IntPtr q = Z(8); Marshal.WriteInt32(q, 0, unchecked((int)(ip & m))); Marshal.WriteInt32(q, 4, unchecked((int)m)); return new C { Key = k, Type = 0x100, Val = q.ToInt64() };
  }
  static void Add(Guid layer, bool permit, byte weight, params C[] cs) {
    IntPtr f = Z(200), c = Z(40 * Math.Max(1, cs.Length));
    for (int i = 0; i < cs.Length; i++) { int o = i * 40; G(c, o, cs[i].Key); Marshal.WriteInt32(c, o + 16, cs[i].Match); Marshal.WriteInt32(c, o + 24, cs[i].Type); Marshal.WriteInt64(c, o + 32, cs[i].Val); }
    Marshal.WriteIntPtr(f, 16, Marshal.StringToHGlobalUni("S Tunnel")); G(f, 64, layer); G(f, 80, sub);
    Marshal.WriteInt32(f, 96, 1); Marshal.WriteByte(f, 104, weight);
    Marshal.WriteInt32(f, 112, cs.Length); Marshal.WriteIntPtr(f, 120, cs.Length > 0 ? c : IntPtr.Zero);
    Marshal.WriteInt32(f, 128, permit ? 0x1002 : 0x1001);
    ulong id; Ok(FwpmFilterAdd0(engine, f, IntPtr.Zero, out id), "FilterAdd");
  }
  // only: для проверки в сборке — запрещать лишь этот адрес, а не весь интернет
  public static void Lock(string core, string[] tun, string[] lan, bool allowLan, string only) {
    IntPtr s = Z(72); Marshal.WriteIntPtr(s, 16, Marshal.StringToHGlobalUni("S Tunnel")); Marshal.WriteInt32(s, 32, 1);
    Ok(FwpmEngineOpen0(null, 10, IntPtr.Zero, s, out engine), "EngineOpen");
    Ok(FwpmTransactionBegin0(engine, 0), "Begin");
    IntPtr l = Z(72); G(l, 0, sub); Marshal.WriteIntPtr(l, 16, Marshal.StringToHGlobalUni("S Tunnel")); Marshal.WriteInt16(l, 64, unchecked((short)0xFFF0));
    Ok(FwpmSubLayerAdd0(engine, l, IntPtr.Zero), "SubLayerAdd");
    IntPtr blob; Ok(FwpmGetAppIdFromFileName0(core, out blob), "AppId");
    bool v6;
    foreach (Guid layer in new[] { V4, V6 }) {
      Add(layer, true, 14, Num(FLAGS, 3, 1, 6));                 // внутри компьютера
      Add(layer, true, 14, Num(APP, 12, blob.ToInt64(), 0));     // ядро
      if (only == null) Add(layer, false, 1);                    // всё остальное
    }
    if (only != null) { C o = Net(REMOTE, only, out v6); Add(v6 ? V6 : V4, false, 1, o); }
    foreach (string t in tun) { C c = Net(LOCAL, t, out v6); Add(v6 ? V6 : V4, true, 13, c); }
    foreach (string n in lan) {
      C c = Net(REMOTE, n, out v6); Guid layer = v6 ? V6 : V4;
      // DHCP — всегда, иначе компьютер потеряет адрес; остальная локальная сеть — если разрешена в настройках
      Add(layer, true, 12, c, Num(PROTO, 1, 17, 0), Num(PORT, 2, v6 ? 547 : 67, 0));
      if (allowLan) {
        Add(layer, true, 5, c);
        foreach (int port in new[] { 53, 853, 1900, 5351 }) Add(layer, false, 11, c, Num(PORT, 2, port, 0)); // DNS роутера и UPnP выдают ваш IP
      }
    }
    Ok(FwpmTransactionCommit0(engine), "Commit");
  }
}`;

const LAN = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/4', '255.255.255.255', 'fe80::/10', 'ff00::/8', 'fc00::/7'];
const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
const list = (a) => `@(${a.map(q).join(',')})`;

/** Команда помощника: ставит фильтры, пишет READY и ждёт, пока S Tunnel не закроет ввод. */
function script({ corePath, allowLan, only }) {
  return `[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
try {
Add-Type -TypeDefinition @'${CS}
'@
[StWfp]::Lock(${q(corePath)}, [string[]]${list([TUN_V4, TUN_V6])}, [string[]]${list(LAN)}, ${allowLan ? '$true' : '$false'}, ${only ? q(only) : '[NullString]::Value'})
[Console]::Out.WriteLine('READY')
while ($null -ne [Console]::In.ReadLine()) { }
} catch { [Console]::Out.WriteLine('ERR:' + $_.Exception.Message); exit 1 }`;
}

class NetLock extends EventEmitter {
  constructor(log = () => {}) { super(); this.log = log; this.proc = null; this.ready = false; this.want = null; this.fails = 0; }

  /** Поставить фильтры. Не бросает ошибок: без второго замка остаётся первый. */
  async on(opts) {
    if (process.platform !== 'win32' && !this.spawn) return false;
    const key = JSON.stringify(opts);
    if (this.want === key && this.proc) return this.waiting;
    // новый помощник ставит фильтры раньше, чем уходит старый: щели между ними нет
    const old = this.proc; this.want = key; this.ready = false;
    this.waiting = this.start(opts, key);
    const ok = await this.waiting;
    if (old) this.stop(old);
    return ok;
  }

  start(opts, key) {
    return new Promise((resolve) => {
      const args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script(opts), 'utf16le').toString('base64')];
      const p = this.proc = (this.spawn || spawn)('powershell.exe', args, { windowsHide: true });
      let out = '';
      const t = setTimeout(() => { this.log('Второй замок: Windows не ответила вовремя, работает только брандмауэр'); this.stop(p); }, 40000);
      p.stdout.setEncoding('utf8');
      p.stdout.on('data', (d) => {
        out += d;
        if (/READY/.test(out) && !p.ok) { p.ok = true; clearTimeout(t); if (this.proc === p) { this.ready = true; this.fails = 0; } resolve(true); }
      });
      p.stderr?.resume?.(); p.stdin?.on?.('error', () => {});
      p.on('error', () => {});
      p.on('close', () => {
        clearTimeout(t); resolve(false);
        if (this.proc !== p) return;
        this.proc = null; this.ready = false;
        const e = out.match(/ERR:(.*)/); if (e) this.log(`Второй замок не встал: ${e[1].trim()}`);
        // помощника закрыли, а защита ещё нужна
        if (this.want === key && ++this.fails <= 5) setTimeout(() => { if (this.want === key && !this.proc) this.on(opts); }, 1000 * this.fails);
      });
    });
  }

  stop(p) { try { p.stdin.end(); } catch {} const t = setTimeout(() => { try { p.kill(); } catch {} }, 1500); t.unref?.(); p.once('close', () => clearTimeout(t)); return new Promise((r) => (p.exitCode !== null && p.exitCode !== undefined ? r() : p.once('close', r))); }

  /** Снять фильтры и дождаться этого. */
  async off() {
    this.want = null; this.ready = false; this.fails = 0;
    const p = this.proc; this.proc = null;
    if (p) await this.stop(p);
  }
}

module.exports = { NetLock, script };
