// What each source answered about an address: a few lines each, and one line for the overview.
import { h, fmtN } from "./ui.js?v=3.1.0";
import { cveLink } from "./state.js?v=3.1.0";

const yes = (b) => (b ? '<span class="tone-bad">yes</span>' : "no");
const mailto = (m) => `<a class="lnk" href="mailto:${h(m)}">${h(m)}</a>`;
export const mapLink = (lat, lon) => (lat != null && lon != null ? ` <a class="lnk faint" href="https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=8/${lat}/${lon}" target="_blank" rel="noopener noreferrer">on a map</a>` : "");
// one source's answer, in a few lines
export function srcSummary(id, d) {
  if (!d) return '<span class="faint">nothing on record</span>';
  const kv = (rows) => `<dl class="kv tight">${rows.filter((r) => r && r[1] !== null && r[1] !== undefined && r[1] !== "").map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>`;
  switch (id) {
    case "ptr": return d.names.length ? d.names.map((n) => `<div class="mono">${h(n.name)} ${n.confirmed ? '<span class="tag ok">confirmed</span>' : '<span class="tag warn" title="the name does not lead back to this address">not confirmed</span>'}</div>`).join("") : '<span class="faint">no PTR record</span>';
    case "cymru": return kv([["Origin", d.asn ? `AS${d.asn} ${h(d.name || "")}` : "–"], ["Prefix", h(d.prefix)], ["Registry", h(`${d.registry || ""} ${d.cc ? `(${d.cc})` : ""}`)], ["Allocated", h(d.allocated)]]);
    case "rdap": return kv([["Network", h(`${d.name || ""} ${d.handle && d.handle !== d.name ? `(${d.handle})` : ""}`)], ["Owner", h(d.registrant?.name)], ["Range", h(d.cidr?.join(", ") || (d.start ? `${d.start} – ${d.end}` : ""))],
      ["Abuse", d.abuse ? `${h(d.abuse.name || "")} ${d.abuse.email ? d.abuse.email.split(", ").map(mailto).join(", ") : ""}${d.abuse.phone ? ` · ${h(d.abuse.phone)}` : ""}` : null], ["Type", h(d.type)], ["Country", h(d.country)],
      ["Registered", d.registered ? h(d.registered.slice(0, 10)) : null], ["Changed", d.changed ? h(d.changed.slice(0, 10)) : null], ["Source", d.source ? `<a href="${h(d.source)}" target="_blank" rel="noopener noreferrer" class="faint">${h(d.source.replace(/^https?:\/\//, "").slice(0, 60))}</a>` : null]]);
    case "ripestat": return kv([["Prefix", `${h(d.prefix)}${d.announced ? ' <span class="tag ok">announced</span>' : ""}`], ["Holder", h(d.holder ? `AS${d.asn} ${d.holder}` : null)], ["Seen by", d.visibility ? h(`${d.visibility.v4 || d.visibility.v6} RIS peers`) : null],
      ["First routed", d.firstSeen ? h(d.firstSeen.slice(0, 10)) : null], ["RPKI", d.rpki ? `<span class="tag ${d.rpki === "valid" ? "ok" : d.rpki === "invalid" ? "bad" : ""}">${h(d.rpki)}</span>` : null], ["Location", d.geo ? `${h([d.geo.city, d.geo.country].filter(Boolean).join(", "))}${mapLink(d.geo.lat, d.geo.lon)}` : null],
      ["Abuse", d.abuse?.length ? d.abuse.map(mailto).join(", ") : null], ["Blocklists", d.blocklists?.length ? d.blocklists.map((b) => `<span class="tag bad">${h(b.list)}</span>`).join(" ") : "none"],
      ["AS prefixes", d.asPrefixes?.count ? `${fmtN(d.asPrefixes.count)} <span class="faint mono">${h(d.asPrefixes.sample.slice(0, 4).join(" "))}${d.asPrefixes.count > 4 ? " …" : ""}</span>` : null], ["Block", h(d.block)]]);
    case "internetdb": return !d.seen ? '<span class="faint">nothing indexed: no open service found</span>' : kv([["Ports", d.ports.map((p) => `<span class="tag">${p}</span>`).join(" ") || "–"], ["Vulnerabilities", d.vulns.length ? d.vulns.slice(0, 8).map(cveLink).join(" ") + (d.vulns.length > 8 ? ` <span class="faint">+${d.vulns.length - 8}</span>` : "") : "none known"],
      ["Software", d.cpes.length ? `<span class="mono">${h(d.cpes.slice(0, 5).join(" · "))}</span>` : null], ["Tags", d.tags.length ? d.tags.map((t) => `<span class="tag ${/compromised|malware|c2/.test(t) ? "bad" : ""}">${h(t)}</span>`).join(" ") : null], ["Names", d.hostnames.length ? `<span class="mono">${h(d.hostnames.slice(0, 4).join(", "))}</span>` : null]]);
    case "greynoise": return !d.seen ? '<span class="faint">never seen scanning the internet, not a known service</span>' : kv([["Verdict", `<span class="tag ${d.classification === "malicious" ? "bad" : d.benign ? "ok" : "warn"}">${h(d.classification || (d.benign ? "benign" : "unknown"))}</span>`], ["Scanner", yes(d.scanner)], ["Known service", d.benign ? `<span class="tone-ok">yes${d.name ? `: ${h(d.name)}` : ""}</span>` : "no"], ["Last seen", h(d.lastSeen)]]);
    case "otx": return kv([["Pulses", d.pulses ? `<b class="tone-bad">${d.pulses}</b>` : "none"], ["Latest", d.list?.length ? d.list.slice(0, 4).map((p) => `<div class="small"><a href="https://otx.alienvault.com/pulse/${h(p.id)}" target="_blank" rel="noopener noreferrer">${h(p.name)}</a> <span class="faint">${h((p.created || "").slice(0, 10))}</span></div>`).join("") : null],
      ["Malware", d.families?.length ? d.families.map((x) => `<span class="tag bad">${h(x)}</span>`).join(" ") : null], ["Whitelisted", d.whitelisted?.length ? `<span class="tone-ok">${h(d.whitelisted.join(", "))}</span>` : null]]);
    case "abuseipdb": return kv([["Confidence", `<b class="${d.score >= 50 ? "tone-bad" : d.score ? "tone-warn" : "tone-ok"}">${d.score}%</b>${d.whitelisted ? ' <span class="tag ok">whitelisted</span>' : ""}`], ["Reports", `${fmtN(d.reports)} by ${fmtN(d.users)} users${d.last ? ` · last ${h(d.last.slice(0, 10))}` : ""}`],
      ["Usage", h(d.usage)], ["ISP", h(`${d.isp || ""}${d.domain ? ` (${d.domain})` : ""}`)], ["For", d.categories?.length ? d.categories.slice(0, 6).map((c) => `<span class="tag">${h(c.name)} ×${c.n}</span>`).join(" ") : null],
      ["Recent", d.comments?.length ? d.comments.slice(0, 3).map((c) => `<div class="small"><span class="faint">${h((c.at || "").slice(0, 10))}${c.cc ? ` · ${h(c.cc)}` : ""}</span> ${h(c.comment || "(no comment)")}</div>`).join("") : null]]);
    case "dnsbl": { const all = Object.values(d), listed = all.filter((x) => x.listed), err = all.filter((x) => x.error);
      return `${listed.length ? listed.map((x) => `<div><span class="tag bad">${h(x.name)}</span> <span class="small">${h(x.why.join(", "))}</span></div>`).join("") : '<div class="tone-ok">on none of them</div>'}
        <div class="faint small" style="margin-top:6px">${all.filter((x) => !x.listed && !x.error).map((x) => h(x.name)).join(" · ")}${err.length ? ` · couldn't ask: ${err.map((x) => `${h(x.name)} (${h(x.error)})`).join(", ")}` : ""}</div>`; }
    case "tor": return kv([["Exit", yes(d.exit)], ["Relay", d.relay ? `<span class="mono">${h(d.relay.nickname)}</span> ${d.relay.flags.map((f) => `<span class="tag">${h(f)}</span>`).join(" ")}` : "not a relay"], ["Contact", d.relay?.contact ? h(d.relay.contact.slice(0, 120)) : null], ["Last seen", d.relay ? h(d.relay.lastSeen) : null]]);
    case "sfs": return d.reports ? `<b class="tone-warn">${d.reports}</b> report${d.reports === 1 ? "" : "s"}${d.lastSeen ? `, last ${h(d.lastSeen)}` : ""}${d.confidence ? ` · confidence ${d.confidence}%` : ""}` : '<span class="tone-ok">no reports</span>';
    case "ipinfo": return kv([["Where", `${h([d.city, d.region, d.country].filter(Boolean).join(", "))}${mapLink(d.lat, d.lon)}`], ["Network", h(d.org)], ["Host name", d.hostname ? `<span class="mono">${h(d.hostname)}</span>` : null], ["Time zone", h(d.timezone)], ["Anycast", d.anycast ? "yes" : null]]);
    case "ipwhois": return kv([["Where", `${h([d.city, d.region, d.country].filter(Boolean).join(", "))}${mapLink(d.lat, d.lon)}`], ["ISP", h(d.isp)], ["Org", h(d.org)], ["AS", d.asn ? `AS${d.asn}` : null], ["Domain", h(d.domain)], ["Time zone", h(d.timezone)]]);
  }
  return `<div class="code">${h(JSON.stringify(d, null, 2))}</div>`;
}
// one line per source, for the "who says what" strip: tone bad | warn | ok | info | off
export function srcVerdict(x) {
  if (x.state === "pending") return ["wait", "asking…"];
  if (x.state === "error") return ["off", "couldn't ask"];
  if (x.state === "skipped") return ["off", x.why && /key/i.test(x.why) ? "needs a key" : "skipped"];
  const d = x.data;
  if (!d) return ["info", "nothing on record"];
  switch (x.id) {
    case "ptr": return ["info", d.names?.length ? d.names[0].name : "no reverse DNS"];
    case "cymru": return ["info", d.asn ? `AS${d.asn} ${d.name || ""}`.trim() : "unrouted"];
    case "rdap": return ["info", d.registrant?.name || d.name || "registered"];
    case "ripestat": return d.blocklists?.length ? ["bad", `on ${d.blocklists.length} blocklist${d.blocklists.length === 1 ? "" : "s"}`] : d.rpki === "invalid" ? ["warn", "RPKI invalid"] : ["info", d.announced ? `announced${d.rpki ? `, RPKI ${d.rpki}` : ""}` : "not announced"];
    case "internetdb": return !d.seen ? ["ok", "no open services"] : d.tags?.some((t) => /compromised|malware|c2/.test(t)) ? ["bad", d.tags.join(", ")] : d.vulns?.length ? ["warn", `${d.vulns.length} known vuln${d.vulns.length === 1 ? "" : "s"}`] : ["info", `port${d.ports.length === 1 ? "" : "s"} ${d.ports.slice(0, 4).join(", ")}${d.tags?.length ? ` · ${d.tags.slice(0, 2).join(", ")}` : ""}`];
    case "greynoise": return !d.seen ? ["ok", "not seen scanning"] : d.classification === "malicious" ? ["bad", "malicious scanner"] : d.benign ? ["ok", `known service${d.name ? `: ${d.name}` : ""}`] : ["warn", "scans the internet"];
    case "otx": return d.pulses ? ["bad", `${d.pulses} threat pulse${d.pulses === 1 ? "" : "s"}`] : ["ok", "no pulses"];
    case "abuseipdb": return d.score >= 50 ? ["bad", `${d.score}% · ${fmtN(d.reports)} reports`] : d.score > 0 || d.reports > 0 ? ["warn", `${d.score}% · ${fmtN(d.reports)} reports`] : ["ok", "0% · no reports"];
    case "dnsbl": { const l = Object.values(d).filter((y) => y.listed); return l.length ? ["bad", l.map((y) => y.name).join(", ")] : ["ok", "on none"]; }
    case "tor": return d.exit ? ["warn", "a Tor exit"] : d.relay ? ["info", "a Tor relay"] : ["ok", "not Tor"];
    case "sfs": return d.reports ? ["warn", `${d.reports} spam report${d.reports === 1 ? "" : "s"}`] : ["ok", "no reports"];
    case "ipinfo": case "ipwhois": return ["info", [d.city, d.country].filter(Boolean).join(", ") || d.org || "located"];
  }
  return ["info", "answered"];
}
