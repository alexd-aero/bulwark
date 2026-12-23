// Paths only attackers ask for, learned from this machine's own traffic. A
// scanner's wordlist changes faster than anybody's signatures; what doesn't
// change is that many scanners share one. So a path that several banned
// addresses from different networks asked for, and that never was anything
// here, is a probe by itself: whoever asks for it next is known by it.
//
//   attackers   an address counts only if it is being turned away (banned,
//               blocked, dropped) AND sent something the engine has a name for.
//               ADDRS of them, from NETS networks
//   not here    a path you opened yourself, or that OPENED ordinary addresses
//               were served, is a page of yours: never learned, and forgotten
//               at once if it was
//   not a word  /admin, /login, /backup say too little: a file or a deeper path
//               only, and never what every browser and crawler asks for
//
// The guard gets the list (huntedKey() is how both spell a path). Such a hit is a
// probe: it counts only when the answer is "not here".

import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { netOf } from "./net.mjs";

export const ADDRS = 4, NETS = 3, OPENED = 3;
const KEEP = 45 * 86400e3, MAX = 10000, MAX_LIST = 4000;
// what browsers, crawlers and well-behaved clients ask every site for
const USUAL = /^\/(?:\.well-known\/.*|__gate\/.*|(?:robots|humans|ads|app-ads|security|llms(?:-full)?)\.txt|favicon[\w-]*\.\w+|apple-touch-icon.*|android-chrome.*|mstile.*|browserconfig\.xml|sitemap[\w-]*\.xml(?:\.gz)?|(?:manifest|site|app)\.(?:json|webmanifest)|(?:sw|service-?worker|main|app|index|bundle|script)\.js|index\.html?|(?:rss|atom|feed|index)\.xml)$/;
const STATIC = /\.(?:png|jpe?g|gif|ico|svg|webp|avif|css|woff2?|ttf|otf|mp[34]|webm|map)$/;

export function huntedKey(path) {
  let p = String(path || "");
  const q = p.indexOf("?");
  if (q >= 0) p = p.slice(0, q);
  if (p.length < 4 || p.length > 100 || p.charCodeAt(0) !== 47) return null;
  p = p.toLowerCase().replace(/\/{2,}/g, "/").replace(/(.)\/$/, "$1");
  const last = p.lastIndexOf("/");
  if (last === 0 && p.indexOf(".") < 0) return null;
  if (USUAL.test(p) || STATIC.test(p)) return null;
  return p;
}

export class Hunted {
  // onChange({add, del}): the list the guards hold changed
  constructor({ file, onChange } = {}) {
    this.file = file; this.onChange = onChange || (() => {});
    this.map = new Map();               // path -> {a: addresses, n: networks, ok: ordinary addresses served, own, on, t}
    this.fresh = true; this.dirty = false;
    try { this.map = new Map(JSON.parse(readFileSync(file, "utf8")).paths); this.fresh = false; } catch { /* first run */ }
  }
  list() { const out = []; for (const [p, r] of this.map) if (r.on) out.push(p); return out.slice(-MAX_LIST); }
  // one log line: hostile (the address is an attacker being turned away), mine (yours)
  feed(e, { hostile = false, mine = false } = {}) {
    const served = e.st >= 200 && e.st < 400 && e.st !== 302 && e.st !== 303 && e.st !== 307;
    if (!hostile && !served) return;
    const p = huntedKey(e.path);
    if (!p) return;
    let r = this.map.get(p);
    if (!r) {
      if (!hostile) return;             // only what attackers asked for is worth remembering
      r = { a: [], n: [], ok: [], t: 0 };
      this.map.set(p, r);
      if (this.map.size > MAX) this.trim();
    }
    this.dirty = true;
    if (hostile) {
      if (r.own || r.ok.length >= OPENED) return;
      r.t = Math.max(r.t, e.t || Date.now());
      if (r.a.length < ADDRS && !r.a.includes(e.ip)) r.a.push(e.ip);
      const net = netOf(e.ip, true);
      if (r.n.length < NETS && !r.n.includes(net)) r.n.push(net);
      if (!r.on && r.a.length >= ADDRS && r.n.length >= NETS) { r.on = 1; this.onChange({ add: [p], del: [] }); }
      return;
    }
    if (mine) r.own = 1;
    else if (r.ok.length < OPENED && !r.ok.includes(e.ip) && !e.sig) r.ok.push(e.ip);
    if (r.on && (r.own || r.ok.length >= OPENED)) { delete r.on; this.onChange({ add: [], del: [p] }); }
  }
  trim(now = Date.now()) {
    const del = [];
    const drop = (p, r) => { this.map.delete(p); if (r.on) del.push(p); };
    for (const [p, r] of this.map) if (now - r.t > KEEP) drop(p, r);
    if (this.map.size > MAX) {          // the ones fewest attackers asked for go first, then the oldest
      const order = [...this.map].filter(([, r]) => !r.own).sort((x, y) => (x[1].on ? 1 : 0) - (y[1].on ? 1 : 0) || x[1].a.length - y[1].a.length || x[1].t - y[1].t);
      for (const [p, r] of order.slice(0, Math.ceil(MAX * 0.1))) drop(p, r);
    }
    if (del.length) this.onChange({ add: [], del });
  }
  save() {
    if (!this.dirty || !this.file) return;
    this.trim();
    try { writeFileSync(this.file + ".tmp", JSON.stringify({ paths: [...this.map] })); renameSync(this.file + ".tmp", this.file); this.dirty = false; this.fresh = false; } catch { /* next time */ }
  }
}
