<p align="center">
  <img src="docs/assets/banner.svg" alt="Bulwark: a request shield for self-hosted gateways" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-e8eaed?style=flat-square&labelColor=101113"></a>
  <img alt="Node 18+, zero dependencies" src="https://img.shields.io/badge/runtime-Node%2018%2B%2C%20zero%20deps-e8eaed?style=flat-square&labelColor=101113">
  <img alt="About 3 microseconds a decision" src="https://img.shields.io/badge/guard-~3%20%C2%B5s%20a%20decision-ff6a3d?style=flat-square&labelColor=101113">
  <img alt="23 attack categories, 98 CVEs" src="https://img.shields.io/badge/engine-23%20categories%20%C2%B7%2098%20CVEs-e5384f?style=flat-square&labelColor=101113">
  <img alt="Aegis × Burrow addon" src="https://img.shields.io/badge/Aegis%20%C3%97%20Burrow-on%20by%20default-3ddc97?style=flat-square&labelColor=101113">
  <img alt="Selkies Forge addon" src="https://img.shields.io/badge/Selkies%20Forge-addon-5aa6ff?style=flat-square&labelColor=101113">
</p>

<p align="center">
  <b><a href="#-what-it-does">What it does</a></b> ·
  <b><a href="#-the-engine">The engine</a></b> ·
  <b><a href="#-shared-addresses">Shared addresses</a></b> ·
  <b><a href="#-attack-categories">Categories</a></b> ·
  <b><a href="#-the-ip-inspector">IP Inspector</a></b> ·
  <b><a href="#-the-dashboard">Dashboard</a></b> ·
  <b><a href="#-email-alerts-with-selfmail">Email alerts</a></b> ·
  <b><a href="#-install">Install</a></b>
</p>

---

**Bulwark** guards what you publish from home. It runs *inside* your gateway and judges every request before your app sees it, in microseconds: who is asking (bans, 250 000+ blocklisted addresses, threat lookups), what they are asking for (an attack engine with 23 categories and 98 known CVE exploits that reads the request line and every header, seeing through encodings) and how they behave (wordlist scanning, brute force, credential-stuffing campaigns, floods). Attackers are banned on every tunnel at once; behind an address that many people share (a school, a home, a carrier's NAT), the attacker is banned and not the people next to them. Its own dashboard shows every request in full, warns about waves before they peak, graphs the patterns, keeps your blocklist, reports attackers to the vendors that missed them, and inspects any address down to its registry record.

It installs as an addon in **Aegis × Burrow** (on by default there) and in **Selkies Forge**, and runs as an app of its own. Node.js 18+, no dependencies.

## ✦ What it does

<table>
<tr>
<td width="33%" valign="top">

**🛡 Judged on the spot**<br>
The guard answers inside the gateway, synchronously: banned, blocklisted, a payload, or through. About 3 µs for a request it has seen the shape of, under 30 µs for one it hasn't. It never waits on the network.

</td>
<td width="33%" valign="top">

**🔬 Sees through encodings**<br>
`%252e%252e%252f`, `%c0%af`, `%u2215`, fullwidth `．．／`, `&lt;script&gt;`, `${${::-j}ndi:…}`: decoded the way your app will see them, then matched. Hiding a payload makes it count more, not less.

</td>
<td width="33%" valign="top">

**🧭 Named, not just blocked**<br>
Every hit has a category (SQLi, SSRF, RCE, web shells, IoT botnets…), a severity, its MITRE ATT&CK and OWASP references, and its CVE when it is a known exploit.

</td>
</tr>
<tr>
<td valign="top">

**📈 Behaviour, per client**<br>
Wordlist scanning (a burst of not-founds across many paths), login hammering, floods, method fuzzing: counted per minute in bounded memory and scored with everything else. Per address, or per client where an address is shared. Stuffing campaigns spread over many addresses are seen per sign-in page.

</td>
<td valign="top">

**🌊 Waves, seen coming**<br>
Surges against a learned baseline, campaigns (many addresses, one playbook), clusters from one network, names suddenly found by scanners, each with a forecast. A critical wave turns on strict mode.

</td>
<td valign="top">

**🔎 Inspect any address**<br>
Reverse DNS, RDAP, RIPEstat, Team Cymru, Shodan InternetDB, GreyNoise, OTX, AbuseIPDB, eight DNS blocklists, Tor and two geolocation services, plus everything Bulwark saw: one report with a scored verdict.

</td>
</tr>
</table>

**Names for programs.** On a tunnel that judges requests only (no address check), a scanner's name turns a request away, and so does a bare HTTP library (`aiohttp`, `python-httpx`, `Go-http-client`…). If programs are who you publish it for (an API, webhooks, a chatbot's connector), put its host name under Settings → *Names for programs*: libraries are let in there, and only there. Payloads, attack tools, floods and bans count as everywhere.

**Never you.** Private addresses (carrier-grade NAT's 100.64.0.0/10 too), addresses you signed in from in the last 30 days, any request carrying your session or one of your device keys, and your allow list are never banned, and your own requests carry no attack labels. Signing in lifts a ban on your address. On a shared address your sign-in vouches for your browser there, not for everyone else behind it. Known business services (GreyNoise "benign": search engines, research scanners) are never banned for probes or behaviour. The machine's *own* public address is neither trusted nor banned, because proxyware sends other people's traffic out through it.

## ✦ The engine

Every request goes through four steps in the guard (`sensor/guard.mjs`, `core/payloads.mjs`). It reads the request line and, from Aegis × Burrow 2.43.2 on, every header (cookies, `X-Forwarded-For`, `Content-Type`, `Transfer-Encoding`…); it never sees bodies.

1. **Normalize** (`core/normalize.mjs`). The path and every query value are decoded the way the app behind will decode them: URL decoding up to three passes, IIS `%uXXXX`, overlong UTF-8 (`%c0%af` → `/`), invalid bytes kept as Latin-1, look-alike and "best-fit" characters folded (fullwidth `．／＼`, `∕`, the soft hyphen behind CVE-2024-4577), HTML entities, null bytes, backslashes, `+` as a space, and dot segments resolved (`/a/./b/../../c`, Tomcat's `..;/`). What had to be undone is remembered.
2. **Match.** 100+ signatures run on the path, the query and the User-Agent / Referer where each belongs. Their regexes are read once at start for the literals they cannot match without, and all those literals go into one Aho-Corasick automaton: a request that contains none of them (nearly all traffic) costs one pass over its characters, and only the regexes whose literal is present are asked. Results are cached per path and per User-Agent (bounded).
3. **Lexers and detectors** (`core/lexers.mjs`, `core/detect.mjs`). SQL injection and XSS are judged by shape, libinjection-style: each value is tokenized as SQL as it is and as if inside `'…'` and `"…"`, folded into a fingerprint (`s&sos` is `' OR '1'='1`) and compared with the shapes injections take: tautologies, `UNION SELECT`, stacked queries, comments that cut the query short, time- and error-based functions, `ORDER BY` probing. XSS looks for tags the way a browser's tokenizer does, event handlers, `javascript:` URLs, and attribute or string breakouts with a script sink. Plus SSRF (cloud metadata, loopback, `gopher://`, `file://`), Log4Shell lookups even when nested (`${${lower:j}ndi:…}`), serialized Java, PHP and .NET objects, and protocol anomalies (unknown methods, `TRACE`, `CONNECT` and absolute-URI proxy probes, CRLF header injection, oversized URLs, parameter floods). Each value is also judged by what it means: SSRF to every spelling of `127.0.0.1` or `169.254.169.254` (octal, hex, one big number, IPv6-mapped, `nip.io`, `①②⑦.⓪.⓪.①`, `evil#@169.254.169.254`) and internal names, open redirects (`//evil`, `/\evil`, `https:evil`), NoSQL operators (`[$ne]`, `$where`), LDAP and XPath filters, PHP / Node / Java / Python / Ruby code, shell commands however they're spelled (`c'a't`, `${IFS}`, `/???/c?t`, `{cat,/etc/passwd}`), YAML / pickle / node-serialize / base64 PHP gadgets, template injection past `{{7*7}}`, remote file inclusion (also over `\\share`), Text4Shell lookups, and out-of-band callback domains (Burp Collaborator, interactsh). Headers add request smuggling (both lengths, an obfuscated `Transfer-Encoding`, a chunked body on a `GET`, `Transfer-Encoding` on HTTP/1.0, a body on a `GET` for a static file (CL.0), `Connection: Content-Length` and other hop-by-hop abuse, a line break folded into a header), forged tokens (JWTs with `"alg": "none"`, a `kid` that is a path, SQL or a command, keys fetched from an address or another site with `jku` / `x5u`, a key carried inside with `jwk`, ECDSA signatures of zeros: CVE-2022-21449), host-header injection and cache poisoning (a `Host` or `X-Forwarded-Host` that isn't a host name, `X-Forwarded-Proto: nothttps`, `X-Forwarded-Prefix: //evil`), Next.js's own headers from outside (the middleware bypass CVE-2025-29927, `x-now-route-matches` cache poisoning CVE-2024-46982, React2Shell probes with a `Next-Action` that isn't an action id CVE-2025-55182, a `Location` in a request CVE-2025-57822), prototype pollution in JSON values, OGNL in `Content-Type`, MS15-034 ranges, default credentials in Basic auth, forged client addresses and payloads in cookies (percent-encoded ones too). In the URL, newer families: GraphQL built to exhaust a server (nested past 15 or 25 levels, introspection cycled into itself, one field asked 20 times under aliases to get past rate limits, 100 aliases, 50 directives), prototype pollution as JSON keys and as route segments (`/api/__proto__/isAdmin`), path tricks that get past a front end's rules (`/;/admin`, `/%2e/admin`, `/.;/`), nginx alias traversal (`/static../`), web cache deception (`/account;x.css`, `/me%3fx.js`) and Vite's newer file reads (`?.svg?.wasm?init`, CVE-2025-31486).
4. **Score**, Core Rule Set style. Each distinct hit adds its severity's points (critical 5, high 4, medium 3, low 2, info 0). **5 or more is a payload**: dropped with a 404, it never reaches the app. Evasion that hid a hit adds 2, so `<iframe>` alone is suspicious but `%253Ciframe…` is an attack.

Then the address (on a shared one, the client: see below): a payload adds 5 to its score, other hits their points. **10 bans it** (two payloads), and so does any hit from an address with a mark against it (a blocklist, a bad lookup), the first payload during a critical wave, or credential stuffing (25 sign-in attempts in a minute). Probes for software that isn't here (`/wp-login.php` on a site without WordPress) count **only when the app answers "not here"** (4xx): if your app serves it, it was a visitor, not a scanner. Behind a login every stranger hears 401 or is sent to the sign-in whatever they ask for: that counts as "not here" too, once per path, so somebody reloading a page before signing in is safe. Behaviour is counted per minute: 25 not-founds across 15+ top-level paths is content discovery (30 within an hour for a patient scanner; paths under something that is here don't count), 8 different probes is a sweep (even when an app answers 200 to everything), 4 kinds of attack is one scanner, 10 failed sign-ins is brute force, 1 200 requests is a flood.

**Learned paths** (`core/hunted.mjs`). Wordlists change faster than signatures, but many scanners share one. A path that at least four attackers from three networks asked for, and that never was anything here, becomes a probe by itself, so the next one to ask is known by it. Only a file or a deeper path is learned, never what browsers and crawlers ask every site for, and a page you open is forgotten at once. The first run reads the last 14 days of the log; replaying three weeks of real traffic it learned 582 paths, none of them a page that was here.

False positives are worse than misses, so the engine is tested both ways (`test/engine.test.mjs`): encoded attacks of every category are caught, and SPA assets, OAuth callbacks with nested encoded URLs, JWTs and signed links, Termix and Selkies websockets, WebDAV methods, Prometheus and GraphQL queries, searches like *"how to select from table where id = 1"* or *O'Reilly*, and file managers' odd file names (`Résumé (2024) [draft].docx`, `100% done.txt`, Latin-1 bytes) are left alone, as are 20 000 random tokens and links in a fuzz test.

**Measured, not guessed** (`test/corpus`, `npm test`). 1 582 attack requests the engine was built with are 99.9 % caught; a **held-out** set of 800 written separately, without seeing the engine, is 90.6 % dropped and 92.8 % flagged (the misses are mostly attacks that live only in a POST body, which nothing in front of an app can see). Ordinary traffic in both sets (665 requests chosen to look dangerous: tokens of every kind, deep GraphQL, `;jsessionid=`, GitLab's `%2F`, gRPC's `Connection: TE`) is never dropped. The newer families' lines were written before their rules, every other one set aside in the held-out set. Replaying a week of real traffic (156 000 requests): no request that passed before is dropped now. Version 1.9 caught 67 % of either set.

**Speed.** 3.9 µs a request on average on a Raspberry Pi 5, replaying a real day (1.9 took 7.0): numbers, hex and ids in a query (cache busters, timestamps) no longer defeat the cache. With every header a browser sends, the shared-address bookkeeping and the log line, about 16 µs on a busy Pi 5 (`node test/bench.mjs`: homes, a school and a carrier behind one address each, scanners; 2.0.5 took about 14 on the same traffic). URLs never seen before stay well under 100 µs. Every map is bounded.

**Why, in plain words.** Every decision carries a sentence the dashboard shows with the request (`expl` on the log line): *banned this client for 1 hour, not the whole address (37 others use it): sent 2 payloads (/.env, /.git/config)*, *dropped a payload (.env files, 5 points): it never reached the app; this address has 5 of 10 points*, *refused a sign-in, nobody banned: /login is under a credential-stuffing campaign, and this address is on IPsum*. A plain pass has none: nothing was against it.

## ✦ Shared addresses

A school, an office, a home with a few people in it and every mobile carrier put many people behind one public address. Banning that address for what one of them did locks out all the others, so Bulwark tells them apart:

- **Who is behind it.** Each request's client is fingerprinted by what it says the same way every time: its User-Agent, its Accept-Language, the shape of its headers (a browser sends `Sec-Fetch-*`, a script posing as one rarely does), TLS details and a session id when the host passes them (`info.tls`, `info.session`), and a long-lived id cookie, so a school's identical laptops are still told apart. An address is **shared** when two or more fingerprints each made more than one ordinary request the app served within an hour (a scanner that changes its User-Agent on every request never adds up to a crowd), and stays so at its peak for a week; the app remembers it for a month. Networks you name in Settings (*Shared networks*) and mobile carriers' addresses (by their network's name) are shared from the first request.
- **Judged client by client.** On a shared address, scores, behaviour and bans belong to the client: two payloads ban *that client* for an hour (15 minutes for a score alone, twice as long each time it comes back, a day at most). Everyone else behind the address goes on. A strong blocklist doesn't ban a shared address on sight (one infected laptop lists a whole school): the listing counts against each of its clients instead. The app never bans one by what its log or the host's history shows from before, and a client's ban (or the address's brief one, below) is never reported to the vendors.
- **The address only for overwhelming evidence, briefly.** Many different clients attacking within ten minutes (at least four, and half of those it carries, up to 64: a scanner changing its User-Agent on every payload gets there, one student never does), or a flood that hurts the host (2 400 requests a minute, more for a bigger crowd): the address is banned for 15 minutes.
- **You.** On a shared address your sign-in vouches for your browser, not for the address: the browser you signed in with is recognized there for 30 days (even on a tunnel where it has no session), and is never banned for the others. The guard asks the host once every ten minutes per browser whether it is signed in.
- **Bounded.** 20 000 addresses, 128 fingerprints each, 5 000 client bans, 2 000 recognized browsers: about 200 bytes an address.

**Credential stuffing, spread out.** Many addresses each trying a few passwords against one sign-in page (20 failures within ten minutes, from 8 addresses or more, 6 or fewer each) is a campaign: the app shows it as a wave, and for half an hour after the last failure that page asks for a clean reputation. A sign-in from an address on any list, flagged by the lookups, on a hosting network, with anything scored here today or with three failures this minute is refused with a 429, and nobody is banned for it; one nothing is known about is scanned first (a few seconds); everyone else signs in as ever.

## ✦ Attack categories

| Category | What it catches | MITRE ATT&CK | OWASP | AbuseIPDB |
|---|---|---|---|---|
| Recon & scanning | probes for software that isn't here, wordlist scanning, attack tools (`sqlmap`, `nuclei`…) | T1595 | – | 14, 21 |
| Secret & config hunting | `.env` in every spelling, `.git/`, cloud keys (AWS, GCP service accounts, Firebase), AI coding-agent configs (`.claude/`, `.cursor/mcp.json`…), private keys, CI pipelines, backups and editor swaps, logs, debug pages, Spring actuators | T1552.001 | A05 | 15, 21 |
| Path traversal / LFI | `../`, encoded or folded, `/etc/passwd`, `php://filter` | T1190 | A01 | 15, 21 |
| Remote code / command injection | shell commands, `${IFS}`, PHP code, OGNL, prototype pollution (keys, JSON keys, route segments) | T1059 | A03 | 15, 21 |
| SQL & query injection | tautologies, `UNION SELECT`, stacked, blind, subqueries; MongoDB operators, LDAP and XPath filters | T1190 | A03 | 16, 21 |
| Cross-site scripting | tags, handlers, `javascript:`, breakouts | T1189 | A03 | 21 |
| SSRF | cloud metadata, loopback, internal hosts, odd schemes | T1552.005 | A10 | 15, 21 |
| XXE | `DOCTYPE` / `ENTITY` declarations, XInclude | T1190 | A05 | 15, 21 |
| Template injection | `{{7*7}}`, Jinja / Twig / Freemarker / Velocity / SpEL gadgets | T1190 | A03 | 15, 21 |
| Insecure deserialization | Java (`rO0AB`, `aced0005`), PHP objects, .NET gadgets, fastjson | T1190 | A08 | 15, 21 |
| Log4Shell / JNDI | `${jndi:…}`, obfuscated, in the URL, User-Agent or Referer | T1190 | A06 | 15, 21 |
| Known CVE exploits | 98 tagged, 2014–2025: PHPUnit, Spring4Shell, Struts, Confluence, Fortinet, F5, Citrix, Ivanti, Exchange ProxyShell, Apache 2.4.49, Ignition, PHP-CGI, WebLogic, TeamCity, ScreenConnect, Citrix Bleed, PAN-OS, Vite, Jenkins, CrushFTP, SharePoint ToolShell, SAP NetWeaver, Next.js (middleware bypass, cache poisoning, React2Shell, middleware SSRF), Shellshock… | T1190 | A06 | 15, 21 |
| Open redirects | `?next=//evil`, `/\evil`, `https:evil`, hidden hosts after `@` | T1566.002 | A01 | 7, 21 |
| Web shells & backdoors | alfa, wso, c99, b374k…, PHP in `.well-known` or uploads | T1505.003 | A08 | 15, 20, 21 |
| Forged tokens & auth bypass | JWTs with `alg: none`, `kid` paths, SQL or commands, `jku` / `x5u` keys from elsewhere, embedded `jwk`, psychic signatures | T1606, T1550.001 | A07 | 15, 21 |
| Brute force & credential stuffing | admin panels and CMS logins asked for, sign-in hammering | T1110 | A07 | 18, 21 |
| Protocol abuse & smuggling | CRLF injection, request smuggling, host-header injection and cache poisoning, path tricks (`/;/`, `/%2e/`), web cache deception, proxy probes, `TRACE`, unknown methods, encoding evasion | T1190 | A05 | 15, 21 |
| Phishing kits | kits looked for (or planted) | T1583.001 | – | 21 |
| Cloud & container APIs | Docker, Kubernetes, Elasticsearch, metadata, pprof | T1552.005, T1610 | A05 | 15, 21 |
| IoT & botnets | router, camera and DVR exploits; Mirai / Mozi droppers | T1584.005 | – | 15, 23 |
| Crypto-miner droppers | xmrig, kinsing, `stratum+tcp://` | T1496 | – | 15, 21 |
| Bots & scrapers | scanners and scraping libraries by name (a label, never a ban) | T1595 | – | 19 |
| DoS & floods | request floods, oversized URLs, parameter bombs, GraphQL nesting, alias and directive overload | T1498, T1499 | – | 4 |

Categories are shown everywhere an attack is: the live log (filter by category), each address, the Overview ("what they're after"), Patterns (by category, then the workflow) and the Lists page, which has the full taxonomy with every signature. Reports to AbuseIPDB use the categories' numbers and name them in the comment.

## ✦ The IP Inspector

Type or paste any address (or open it from the log, the blocklist or the Patterns graph and choose **Full inspection**). The app asks, in parallel and on demand only:

| Source | What it gives |
|---|---|
| Reverse DNS | PTR names, each confirmed forward (does the name lead back here?) |
| Team Cymru (DNS) | origin AS, prefix, registry, allocation date |
| RDAP (rdap.org → the RIR) | owner, abuse contact, range, registration and change dates |
| RIPEstat | prefix and holder, routing visibility, first seen, geolocation, abuse contact, its blocklist widget, the AS's announced prefixes, RPKI |
| Shodan InternetDB | open ports, software (CPEs), known vulnerabilities, tags |
| GreyNoise community | internet-wide scanner, malicious, or a known service |
| AlienVault OTX | threat-intelligence pulses and malware families |
| AbuseIPDB (your free key) | confidence, reports, categories and recent comments |
| DNS blocklists | Spamhaus ZEN, DroneBL, SpamCop, blocklist.de, PSBL, UCEPROTECT, Mailspike, s5h |
| Tor | the exit list, and Onionoo for relay details |
| StopForumSpam, IPinfo, ipwho.is | spam reports, geolocation, ISP |

…and Bulwark's own knowledge: its requests here (with a timeline), categories and CVEs it tried, the ban and why, the lists it is on, the waves and campaigns it joined, your devices, and its neighbours seen here (same /24, same network).

The report opens with a **risk score from 0 to 100 and every reason with its weight** (`+50 AbuseIPDB confidence 100%`, `−30 a known service (GreyNoise)`…), then the facts, each source as a card with its raw JSON one click away, the neighbours, deep links to AbuseIPDB, GreyNoise, Shodan, Censys, VirusTotal, OTX, ThreatFox, URLhaus, Talos, CrowdSec, X-Force, Spamhaus, IPinfo, bgp.he.net, RIPEstat and more (opened without a referrer), and a list of exactly what left the machine. **Export JSON** saves the whole report.

Every lookup has a timeout, every answer is cached per source (one to 24 hours), each host is asked politely (one request at a time, spaced), and nothing is sent but the address being inspected (and, for routing, its network).

## ✦ The dashboard

- **Overview:** how things stand in one line, traffic by what happened to it, what they're after, attacks over time, the busiest strangers and where they come from
- **Live log:** every request, live, by decision, category or pattern. Click one for the whole story: what happened in plain words, what Bulwark saw in it, its trace ID, and who sent it
- **Waves:** what's going on now and what was, with the addresses in each and a forecast, strict mode, and what's usual here. A crowd that shows up as a /24, a /16 and a network is one wave, not three
- **Patterns:** from networks to what they tried to what Bulwark did, every pattern ranked, the campaigns
- **Look up:** the IP Inspector
- **Banned** (exportable as text, CIDR, nginx, iptables, CSV, JSON), **Your devices**, **Blocklists** (the feeds and everything the engine recognises), **Reporting** and **Settings**

`/` or Ctrl K opens the search from anywhere: an address, a page, a pattern, or anything in the log. Dark, light or whatever your system uses; made for a phone too.

Inside Aegis × Burrow it lives at `https://<dashboard>/__gate/bulwark/`, behind the gateway's login. Standalone, it's at `http://127.0.0.1:4370/?k=<key>` (`bulwark url`). It runs under a strict Content-Security-Policy, with no inline scripts and nothing loaded from elsewhere.

## ✦ Email alerts (with selfmail)

When the **selfmail** addon (a mail server for your own domain) is installed and running, Settings gets an **Email alerts** section; without it, nothing about email shows anywhere. It is off until you turn it on.

- **What you get:** waves and surges; new campaigns and strict mode; critical events (no guard connected for 5 minutes, the app restarting after a crash or failing again and again); and, if you ask, a daily digest at 8:00. Each can be turned off, and the recipient changed (it defaults to selfmail's own address). **Send a test email** shows it works.
- **What's in one:** requests a minute against the hour before, attacks a minute, how many of the wave's addresses are banned, the top networks (with their AS) and patterns, strict mode, the forecast, and a link to the dashboard when Bulwark knows it (Aegis tells it; or set `"dashboard"` in `bulwark.json`). HTML that every mail client shows the same (tables, inline styles, no images or web fonts), with a plain-text twin.
- **How often:** a wave goes out within seconds, then at most one email every 15 minutes: everything in between is summed up in the next one (a wave turning critical waits only a minute). Critical events at most every 30 minutes, and never more than 12 emails an hour in all. If selfmail says to slow down, Bulwark waits 15 minutes and keeps what it had.

**How it finds selfmail:** selfmail announces itself in the Weft mesh (`~/.config/weft/mesh/selfmail.json`, or `$MESH`), refreshed every 30 s; an entry older than 90 s means it isn't running. Bulwark posts to the `notify.url` it gives, with the key from its `notify.keyFile` (plain http only to this machine), and selfmail sends it from `"Bulwark" <bulwark@your domain>`. Ntfy, the webhook and Aegis's bell work as before, with or without email.

## ✦ How it fits together

**The guard** runs inside the gateway (Burrow loads `sensor/burrow.mjs` as an extension): the engine, bans, about 250 000 blocklisted addresses held as sorted ranges (a binary search per list), behaviour, the clients behind each address (`sensor/clients.mjs`) and credential-stuffing campaigns. When the response is done, the host's `observe` hook tells it what the app answered (the 4xx-aware signals) and sends one log line to the app.

**The app** (`bulwark.service`) does everything slow, behind the request: lookups of new addresses (Spamhaus, DroneBL, StopForumSpam, GreyNoise for probes), list updates every 5 s, waves and forecasts, the full log (the last 50 000 in memory, every one on disk for 30 days), vendor coverage and AbuseIPDB reports, the Inspector, and the dashboard.

The guard never waits on the network; if the app is down it keeps enforcing on the last state it saw.

> **For hosts:** the guard reads `method`, `path` (with the query), `ua`, `referer`, `lang`, `proto`, `host` and `access` from the request info, and the status from `observe`. Header-level checks (request smuggling with `Content-Length` + `Transfer-Encoding`, a body on a `GET`, `Transfer-Encoding` on HTTP/1.0, `Host` header abuse, forged JWTs, `x-middleware-subrequest` for CVE-2025-29927, cookies such as GlobalProtect's `SESSID` for CVE-2024-3400) and the client fingerprints behind shared addresses need the host to pass those headers too (`headers`, as Node has them). Two more help it tell people apart, when a host has them: `session` (a stable id for the visitor's session, never the secret itself) and `tls` (a TLS fingerprint such as JA4). The guard emits `ban`, `trust` and `scan` as before, and now `clientban` (a client behind a shared address: no kick, the address isn't banned), `clientunban`, `shared` (an address found shared) and `stuffing` (a campaign on a sign-in page); a host that only knows the old ones can ignore the new.

## ✦ Install

- **Aegis × Burrow 2.15+** installs it by itself. Otherwise go to Burrow → Addons and add `https://github.com/alexd-aero/bulwark`.
- **Selkies Forge:** Addons → add the same link.
- **By hand:** `git clone https://github.com/alexd-aero/bulwark && bash bulwark/forge/install.sh`

It needs Node.js 18+ and nothing else. It runs as a systemd user service when there is one.

```
bulwark status            what it guards, bans, waves
bulwark url               the dashboard, with its key
bulwark check IP          everything about an address
bulwark ban IP [why]      bulwark unban IP · bulwark allow IP
bulwark log [-f]          the latest requests (follow)
```

`~/.config/bulwark/bulwark.json` holds the port and key (and, optionally, `dashboard`: the dashboard's URL for links in emails). `~/.local/share/bulwark/` holds `feeds/` (the lists), `asn/` (the network database, from iptoasn.com), `logs/` (every request), `state/` (bans, settings, alerts, profiles, emails) and `run/sensor.sock` (guard ↔ app).

MIT licensed.
