# interceptor

**Stop malicious AI before it hits your server, scans it and generates an attack vector.**

A gatekeeper for your website that lets people and honest search engines in and keeps AI agents, vibe-coding tools,
scrapers and bot swarms out. One small program sits in front of your web server and checks **every single request**
(about 5 microseconds each) before your site even sees it. It follows one rule: *only known machines get in*.
Everything else has to prove it is a human, or it stays outside.

![How the interceptor works: people and verified crawlers get in, suspicious browsers get a short challenge, AI agents, fake bots, swarms and scanners are blocked](docs/how-it-works.svg)

> 🌐 **Project page:** [natureahead.com/en/interceptor](https://natureahead.com/en/interceptor) · [Deutsch](https://natureahead.com/interceptor)
>
> 🇩🇪 [Kurz auf Deutsch](#auf-deutsch) · 🧭 [Why this exists](#why-this-exists) · 🛡️ [Proven in daily use](#proven-in-daily-use) · 🚪 [How it works](#how-it-works-in-plain-words) · ⚙️ [Install](#install) · 🤝 [Contributing](#contributing)

---

## Why this exists

An AI agent needs only a few minutes to map a server: which software, which version, which forgotten file, which
open endpoint. Then it builds the attack from what it found. The interceptor's job is to make sure it never gets that map.

In September 2026 attackers broke into the ticket system of DIVD, a Dutch organisation of security researchers.
They had root rights **19 minutes after the first access**. From then on the AI attack framework ARTEX decided every next step.
The monitoring raised the alarm after 15 minutes. The team reacted 19 hours later.
The same report says a single skilled attacker with such agent swarms "compromises 60 companies in six weeks".
Incident responders are so overloaded that they turn people away.
(c't / heise online, 18.12.2026: *Angriffe durch KI-Agenten: Wie Sie sich schützen*, https://heise.de/-11537962)

The same article gives the way out. The agents come in through **the old, well-known doors**: things exposed to the internet, unpatched software,
secrets lying around. And they are *"fast like a herd of elephants, but rumble through the china shop like pachyderms
and fall for honeypots."* Defenders can use exactly that.

Website owners see the everyday version of this:

- **Vibe coders** point Claude Code, Cursor, Grok or a hand-written script at a site and let it copy the content,
  the data and the features overnight.
- **AI crawlers that hide.** Some announce themselves honestly; others use normal browser names from rented cloud machines,
  load nothing but the HTML and are gone after seconds.
- **Fake search engines.** "Googlebot" that does not come from Google, because many sites wave Googlebot through.
- **Swarms.** Thousands of residential proxy addresses, each fetching one or two pages, so no single address looks suspicious.
- **Probes.** Within minutes of a page being found, somebody asks for `/.env`, `/.git/config`, `swagger.json`, `wp-login.php` …
  This is the reconnaissance an agent uses to generate its attack.
- **Challenge farms.** Services that solve CAPTCHAs for about 2 dollars per thousand.

The interceptor is built against exactly these patterns, and it is built to react **by itself**, day and night.

## Proven in daily use

The interceptor is not a lab project. Our own websites have been fending off these attacks successfully for months: rate limits since
October 2026, a browser-consistency checker since early December, honeypots, decoys and a probe trap since then. The
interceptor bundles that experience into one standalone gate in front of the server, and we keep building it.

### What our own sites kept out

Two weeks of real traffic (12–26 Dec 2026, one site, its edge proxy and its application server), before the standalone gate:

| | |
|---|---:|
| requests at the edge | **12.4 million** |
| answered with 403 / 429 / 410 / 503 (blocked or slowed down) | **2.04 million** (about one in six) |
| distinct addresses blocked at the application server | **726,938** |
| challenge pages shown to suspicious "browsers" since 7 Dec | **1,316,458** to **427,276** addresses |
| … of those actually solved | **35,286** (2.7 %), the rest were machines |
| networks dropped at the firewall (countries the site does not serve) | 14,226 IPv4 + 4,194 IPv6 |
| rate-limit pauses since 1 Nov | 12,900 |
| disguised Chrome without browser headers caught since 16 Nov | 654,608 |

Of the blocked requests at the application server, **1.29 million came from clients disguised as normal browsers**. Only
0.44 million said honestly that they were a bot or a script. Hiding is the norm. That is why the interceptor does not
trust names, only networks, headers and behaviour.

One real day as an example (26 Dec 2026, one of our sites, replayed through the gate):

| | requests | addresses |
|---|---:|---:|
| let in (people, verified crawlers, own app) | 570,070 | 28,365 |
| challenge | 18,373 | 7,880 |
| denied | 104,378 | 17,008 |

Among those denied: AI agents arriving through other companies' networks, fake crawlers, headless browsers, HTTP scripts,
SEO scrapers, a distributed swarm fetching one page each from dozens of networks, and the usual `/.env` and `wp-admin` probes.
All verified search engines and AI search crawlers got through. The whole day took about 3 seconds of CPU.

## How it works, in plain words

Think of a doorman at a club with a guest list.

1. **The guest list is public.** Google, Bing, OpenAI, Anthropic, Perplexity, Apple, DuckDuckGo and Mistral publish the
   addresses their crawlers come from. The doorman downloads these lists every day. Someone who *says* "I am Googlebot"
   but comes from somewhere else is not just turned away: he is noted for lying.
2. **No name, no entry.** A client that calls itself `python-requests`, `curl`, `HeadlessChrome`, `claude-code`, `Grok`
   or "SomethingBot" without a public guest list is a machine without a pass, so it does not get in.
3. **Browsers must act like browsers.** A real Chrome sends certain details with every request (Client Hints, Sec-Fetch headers,
   modern TLS). A script that only *pretends* to be Chrome usually forgets one of them, and then it gets a challenge.
4. **Behaviour counts.** Fifteen pages in ten seconds, pages without ever loading an image or a stylesheet, the same
   browser fingerprint suddenly arriving from forty networks at once: people do not browse like that.
5. **Scanning is the end of the visit.** The first knock on `/.env`, `/.git/` or a hidden trap link means a ban. Scanners do not
   get a second look around.
6. **Lies and break-in attempts are remembered.** Every strike makes the ban longer (1 h, 2 h, 4 h … up to 30 days).
   From the second strike the address is blocked directly in the server's firewall and never reaches the web server again.
7. **Emergency brake.** If far more anonymous visitors arrive than normal, the doorman shuts the door step by step:
   first for cloud networks, then a challenge for every new guest, and finally a short "come back later" for everyone without a pass.
   Verified search engines and people who already passed a challenge keep their access. When it calms down, the brake releases by itself.
8. **A guard walks around every two minutes.** A small agent checks whether the doorman is still awake, restarts what is
   down, bans addresses that cause error storms, marks networks from which many denied addresses come as "hot" for six hours,
   and sends a mail when something big is going on.

People who are stopped by mistake see a short challenge (e.g. Cloudflare Turnstile). After solving it they get a signed
pass cookie and are not bothered again for days. **The principle is zero trust: when in doubt, ask. We would rather
have a human click once than let one bad bot through.**

## What it decides

| Check | Examples | Result |
|---|---|---|
| Manual allow list | your addresses, networks, ASNs, user agents (`allow.list`) | **ok**, before every other check |
| Manual deny list | same format (`deny.list`), optional expiry date | **deny** |
| Observe list | visitors you watch on purpose (`observe.list`) | **ok**, logged as `observe`, never challenged or banned – they should not notice anything |
| Active ban | earlier strikes | **deny**; from 2nd strike also dropped in the kernel firewall (ipset) |
| Crawler claim | `Googlebot`, `GPTBot`, `ClaudeBot` from outside the published ranges | **deny** + strike |
| Attack in the query | `?id=1' UNION SELECT …`, `EXTRACTVALUE(`, `<script`, `../../`, `${jndi:` | **deny** + double strike |
| Probe / honeypot | `/.env`, `/.git/`, `wp-login.php`, `/swagger.json`, a hidden trap link | **deny** + double strike |
| Named agents | Grok/xAI, Bytespider, scrapers without published networks | **deny** |
| Scripts & automation | HTTP libraries, headless browsers, Puppeteer/Playwright/Selenium, coding agents | **deny** |
| Unknown bots | anything with `bot/`, `crawler`, `spider`, `+http://…` that is not on a list | **deny** |
| Link previews | WhatsApp, Telegram, Slack, Discord, Mastodon … | allowed on pages, rate limited |
| Browser consistency | Chrome without Client Hints, browser without Sec-Fetch, impossible UA, old TLS | **challenge** |
| Data-centre networks | browsers from AWS, Azure, Alibaba, Tencent, Hetzner, OVH, DigitalOcean … | **challenge** |
| Speed | page views per 10 s / 60 s | **challenge**, with pass **slow (429)**, extreme **ban** |
| No assets | many pages, no CSS/JS/images, no cookies | **challenge** |
| Watchers ("Taktscanner") | a program that requests the start page or the changelog every 60 min for days, never loading an image – often scouting for new features to copy, or for the next attack | **challenge** for 7 days, also for the whole network |
| Behaviour (Isolation Forest) | an address that behaves unlike everybody else in the last hour | **challenge** for 6 h |
| Swarm | one fingerprint from ≥ 12 networks in 5 min, no cookies, no assets | **challenge**, if it continues **deny** |
| Emergency brake | guest page views ≫ normal | level 1 cloud out · level 2 challenge all new guests · level 3 503 for guests without pass |
| Too many challenges | 6 unsolved challenges in 10 min | ban |

Exceptions you configure: your own addresses (`always_allow`, `allow_dns` for a dynamic home/office IP),
paths where machines are expected (`open_paths_re`: your app API, `robots.txt`, `.well-known/`, an MCP endpoint),
and paths that must never show a challenge (`no_challenge_re`: embedded widgets, map tiles, login).

## Architecture

```
               internet
                  │
        ┌─────────▼──────────┐   kernel drop (ipset aii4/aii6)  ◄── ai-interceptor enforce (root)
        │   Apache 2.4       │                                          ▲
        │   RewriteMap prg ──┼──► ai-interceptor gate  ── kernel.queue ─┘
        │   ok|chal|deny|    │        │  in-memory state: visitors, fingerprints, bans, brake
        │   slow|shed        │        ├─► status.json (every 5 s), bans.json, events.log
        └─────────┬──────────┘        ▲
                  │ (only "ok")       │ commands.queue (ban/unban/hot)
            your application          │
                                ai-interceptor watch   (systemd timer, every 2 min)
                                ai-interceptor lists   (daily: crawler ranges + ASN table)
```

- **gate**: started by Apache as a `RewriteMap prg:` program. One line in (address, request line, User-Agent, cookies,
  a few headers, HTTP/2 and TLS version), one word out. Keeps all state in memory.
  **Fail-open:** if the program is not running, Apache gets an empty answer and lets the request through. The watcher notices
  within two minutes, reloads Apache and alerts. (A gatekeeper that takes the site down is worse than none.)
- **enforce**: root service. Turns repeat offenders into `ipset` entries with a timeout plus one `iptables`/`ip6tables` DROP rule.
- **watch**: the guard agent (see above). Writes `report.json`, can POST it to an admin page, mails via `sendmail`.
- **lists**: downloads the published ranges (Google, Bing, OpenAI, Anthropic, Perplexity, Apple, DuckDuckGo, Mistral) and
  the DB-IP ASN Lite table (CC BY 4.0). A list is only replaced if the new one parses and is not suspiciously small.
- **replay**: runs a real access log through the engine and prints what *would* have happened. Use it before enforcing.

No external Rust crates except `serde`, `serde_json` and `regex`. SHA-256/HMAC are implemented in `src/crypto.rs`.
The binary is statically linked (musl) and runs on any x86_64 Linux.

## Try it in two minutes

No web server needed. Fetch the published crawler networks and replay a small sample log in shadow mode:

```sh
git clone https://github.com/axeljerabek/interceptor && cd interceptor
./examples/demo/run.sh
```

The sample has people loading pages with images, a real Googlebot, a fake one, a scanner, scripts, a headless browser and a swarm.
Then run it against your own log: `AII_CONFIG=examples/demo/config.json ./target/release/ai-interceptor replay /var/log/apache2/access.log`.
Nothing is blocked, it only tells you what it would have done.

## Install

Requirements: Linux, Apache 2.4 with `mod_rewrite` and `mod_headers`, `ipset`, `iptables`, `curl`, `gzip`.

```sh
# build (Rust ≥ 1.80)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl

# install: either the script …
sudo ./install.sh
# … or a Debian package
./build-deb.sh && sudo apt install ./dist/ai-interceptor_*_amd64.deb
```

Then:

1. Edit `/etc/ai-interceptor/config.json`. At least: `always_allow` (your own addresses!), `open_paths_re`, `no_challenge_re`.
   `mode` stays `"shadow"` for now.
2. Provide a challenge page at `/challenge.html` that verifies a human and sets the pass cookie
   `<unix-expiry>.<hex hmac_sha256(expiry, key)>`, and put the same key into the file named in `pass_cookie.key_file`.
3. Add to your `<VirtualHost *:443>` after `RewriteEngine On` and before proxy rules:
   ```apache
   Include /etc/ai-interceptor/apache-vhost.conf
   ```
   `apachectl configtest && systemctl reload apache2`
4. Look at it for a while: `ai-interceptor status`, `tail -f /var/log/ai-interceptor/events.log`,
   `ai-interceptor replay /var/log/apache2/access.log`.
5. When it looks right: set `"mode": "enforce"`. Picked up within 10 seconds, no restart needed.

## Commands

```
ai-interceptor status                      state of the running gate (brake, bans, swarms, counters)
ai-interceptor replay LOG [--ip ADDR]      what would have happened with this log
ai-interceptor check 'KEY'                 decide one request key (debugging)
ai-interceptor ban 203.0.113.7 [reason]    strike an address
ai-interceptor unban 203.0.113.7/32        lift a ban (also in the firewall)
ai-interceptor hot 64512 [hours]           treat an ASN like a data-centre network
ai-interceptor allow add 198.51.100.0/24 [until=2027-01-31] [note]   manual allow list (beats every rule)
ai-interceptor deny add asn:64500 [until=…] [note]                    manual deny list (address, network, asn:N, ua:REGEX)
ai-interceptor allow|deny rm ENTRY · allow|deny ls
ai-interceptor observe add 198.51.100.0/24 [note]                     observe list: logged, never acted on
ai-interceptor watchers [LOG]              programs that watch pages over days (reads the rotated logs)
ai-interceptor forest LOG                  behaviour analysis of an access log: the most unusual addresses
ai-interceptor lists                       refresh crawler ranges and ASN table now
ai-interceptor watch                       one guard round, prints the report
ai-interceptor enforce --flush             clear all kernel bans
```

Files: `/etc/ai-interceptor/` (config, key), `/var/lib/ai-interceptor/` (lists, ASN table, bans, status, report),
`/var/log/ai-interceptor/` (`events.log`, `watch.log`), `/run/ai-interceptor/` (firewall queue).

## Configuration reference

All fields are optional; see [`config/example.json`](config/example.json).

| Field | Meaning |
|---|---|
| `mode` | `shadow` (decide + log, always let through) or `enforce` |
| `always_allow` | CIDRs that are never checked (your servers, office, monitoring) |
| `allow_dns` | host names resolved by the watcher and allowed (dynamic home/office IP) |
| `pass_cookie` | `{name, key_file}` of the signed pass cookie set by your challenge page |
| `bots[]` | `{name, ua, lists[], asns[], cidrs[], soft}`: a UA claim is accepted only from these networks; `soft` = preview fetchers, rate limited instead of banned |
| `lists` | name → URL of a published range list (`{"prefixes":[{"ipv4Prefix":…}]}` or one CIDR per line) |
| `preview_ua`, `generic_bot_ua`, `script_ua`, `deny_ua` | regexes (case-insensitive) for the UA classes |
| `probe_re`, `trap_re` | exploit probes and honeypot paths → ban |
| `open_paths_re` | machine clients expected: UA rules skipped, limits and bans still apply |
| `no_challenge_re` | never show the challenge here (embeds, tiles, login, the challenge itself) |
| `asset_re` | static assets (used for "pages without assets" and swarm detection) |
| `cloud_asns` | hosting/cloud ASNs: browsers from there need a pass |
| `shared_asns` | shared egress (iCloud Private Relay, CDNs, corporate proxies): requests may be denied, addresses are never banned |
| `asn_csv`, `asn_csv_url` | ASN table and its download URL (`{YYYY-MM}` is replaced) |
| `header_checks` | browser consistency checks on/off |
| `limits` | `nav_10s`, `nav_60s`, `pass_factor`, `no_asset_navs`, `chal_ban`, `ban_secs`, `ban_max_secs`, `kernel_strikes`, `preview_60s` |
| `swarm` | `window_secs`, `min_nets`, `min_navs`, `max_pass_share`, `max_asset_share`, `flag_secs` |
| `brake` | `floor_per_min`, `factors` (levels 1–3 × baseline), `hold_min` |
| `alert` | `mail_to`, `mail_from`, `min_interval_min`, `digest_times` (e.g. `["07:30","18:30"]`: one combined report at those local times instead of single alerts), `report_url`, `report_token_file`, `report_resolve` |
| `access_log`, `err_storm`, `hot_asn_ips`, `kernel_ports` | watcher inputs and thresholds |
| `allow_file`, `deny_file` | manual lists, default `/etc/ai-interceptor/allow.list` and `deny.list`; picked up within 10 s, entries with `until=` expire by themselves |
| `attack_query_re` | attacks in the decoded query string (SQL injection, XSS, traversal, JNDI) → ban like a probe; a sensible default is built in |
| `observe_file` | observe list, default `/etc/ai-interceptor/observe.list` |
| `observe_url`, `observe_token_file` | optional second observe list pulled from your admin system every 10 min (first line `# ai-interceptor observe …`, token as `X-AII-Token`); a failed fetch keeps the old list |
| `takt` | watchers: `watch_paths_re` (default start page), `days` (14), `every_hours` (6), `min_runs`, `min_gap_min` (30), `min_regular` (0.7), `tolerance` (0.25), `jitter_min` (20), `min_days` (3), `still_days`, `still_hits`, `still_share`, `still_followed`, `hold_hours` (168), `act` |
| `forest` | behaviour tracking: `enabled`, `act`, `window_min` (60), `min_requests` (15), `threshold` (0.62), `max_share` (0.02), `hold_hours` (6), `trees`, `sample` |

### Behaviour tracking (Isolation Forest)

Every round the watcher builds one behaviour profile per address from the last hour of the access log – tempo,
regularity of the gaps, share of images/styles, errors, variety of pages, query strings, user agents, methods, depth –
and lets an [Isolation Forest](https://en.wikipedia.org/wiki/Isolation_forest) find the ones that behave unlike everybody else.
A flagged address is not banned: it only has to pass the challenge on its next page (people click once, machines stay out).
Allow-listed addresses, verified crawlers, shared egress networks and app/API traffic on the open paths are never flagged.
See the most unusual addresses of any log with `ai-interceptor forest LOG`; the live result is in `state/forest.json`.

### Watchers ("Taktscanner")

Before an agent copies features or attacks, it watches: the start page, the changelog, the technology page – every hour,
for days, from changing addresses, with an ordinary browser name. Nothing about a single request looks wrong. Every
few hours the watcher reads the last 14 days of access log and looks for two traces that survive a change of address,
user agent and timing: a **beat** (visits to the watched pages at regular intervals, to the minute, on several days, per address and per network)
and **stillness** (comes back on many days, requests only the watched pages, never loads anything afterwards).
Found watchers must pass the challenge for 7 days – a person clicks once, a monitor script cannot. 12.5 million log lines take about 30 seconds.

On its first evening in shadow mode it picked out a distributed SQL-injection run from ten residential addresses
before any rule named it – which is how the query-string attack check came about.

## What it deliberately does not do

- **No browser fingerprinting by script.** It only looks at what every client sends anyway (headers, TLS, timing).
- **No secret blocklists from third parties.** Allowed crawlers come from the operators' own published lists.
- **No blocking of honest, verifiable crawlers.** Search engines and AI search that publish their networks get in, fast.
  Whether you want AI *training* crawlers is your decision: put them in `deny_ua`.
- **It does not replace patching.** It keeps the herd away from your doors; the doors should still be locked.

## Roadmap / help wanted

- [ ] nginx (`auth_request`/njs) and Caddy front-ends besides Apache
- [ ] reverse-DNS verification for crawlers without published lists (Yandex, Seznam, Naver …)
- [ ] optional local challenge (proof-of-work) as an alternative to third-party CAPTCHAs
- [ ] JA3/JA4 TLS fingerprints when the front-end provides them
- [ ] small web dashboard for `report.json`
- [ ] Prometheus metrics endpoint
- [ ] more published crawler lists as operators release them
- [ ] packaging for RPM/Alpine, aarch64 builds

## Contributing

**We run this every day and it works for us. To keep it going, we are looking for co-maintainers:**

- **nginx and Caddy** – a front-end beside Apache (`auth_request`/njs, Caddy module or forward_auth). The biggest lever.
- **Packaging** – RPM, Alpine, aarch64/ARM builds, a container image.
- **Local challenge** – a small proof-of-work page so nobody needs a third-party CAPTCHA.
- **Your logs** – run `replay` on your own access log and report what looks wrong. False positives are the most valuable bug reports.

Pick a box from the roadmap above, open an issue saying you are on it, and we will help you get started.

Contributions are very welcome, especially new detections, front-ends, lists and real-world false-positive reports.
Please read [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md), please not as a public issue.

---

## Auf Deutsch

![So arbeitet der Interceptor](docs/how-it-works-de.svg)

Projektseite: **[natureahead.com/interceptor](https://natureahead.com/interceptor)**

**Stoppt bösartige KI, bevor sie deinen Server erreicht, ihn abtastet und daraus einen Angriff baut.**

Ein Türsteher für deine Website. Er lässt Menschen und ehrliche Suchmaschinen rein und hält KI-Agenten, Vibe-Coding-Werkzeuge,
Abgreifer und Bot-Schwärme draußen. Ein kleines Programm prüft **jede einzelne Anfrage**, bevor sie die Seite erreicht.

- **Gästeliste:** Google, Bing, OpenAI, Anthropic, Perplexity, Apple, DuckDuckGo und Mistral veröffentlichen, aus welchen Netzen ihre Crawler kommen.
  Nur von dort wird ein Bot-Name geglaubt. Wer sich als Googlebot ausgibt und woanders herkommt, fliegt raus und wird vermerkt.
- **Ohne Namen kein Einlass:** Skripte, Headless-Browser, Coding-Agenten und unbekannte Bots ohne veröffentlichte Netze kommen nicht rein.
- **Browser müssen sich wie Browser benehmen**, sonst kommt eine kurze Prüfung. Danach hat der Mensch tagelang Ruhe.
- **Verhalten zählt:** zu schnell, Seiten ohne Bilder und Stylesheets, derselbe Fingerabdruck aus vielen Netzen gleichzeitig.
- **Wer abtastet, ist raus:** Der erste Griff nach `/.env`, `/.git/` oder einem versteckten Köder-Link führt zur Sperre.
- **Lügen und Einbruchsversuche** verlängern die Sperre jedes Mal. Ab dem zweiten Mal sperrt die Firewall des Servers direkt.
- **Notbremse:** Bei einem Ansturm schließt sich die Tür stufenweise und öffnet sich danach von selbst wieder.
- **Ein Wächter** schaut alle zwei Minuten nach dem Rechten, repariert, sperrt nach und schickt bei Großlagen eine Mail.

Unsere eigenen Webseiten wehren viele dieser Angriffe schon seit Monaten erfolgreich ab: Tempo-Bremse seit Oktober 2026,
Browser-Prüfung, Köder und Probier-Falle seit Dezember. Der Interceptor fasst diese Erfahrung in einem eigenständigen Baustein vor dem
Server zusammen, und wir bauen ihn weiter. An einem echten Tag (26.12.2026) hätte er von 692.821 Anfragen 104.378 abgewiesen und 18.373 geprüft.
Alle echten Suchmaschinen und KI-Suchen kamen durch.

**Was unsere Seiten allein schon abgehalten haben** (12.–26.12.2026, eine Seite): von 12,4 Mio. Anfragen wurden 2,04 Mio. abgewiesen
oder gebremst, also etwa jede sechste. Das waren 726.938 verschiedene Adressen. 1,32 Mio. Prüfseiten gingen an 427.276 verdächtige „Browser“,
gelöst haben sie nur 35.286 (2,7 %). Der Rest waren Maschinen. 1,29 Mio. der abgewiesenen Anfragen kamen von Programmen,
die sich als normaler Browser getarnt hatten. Nur 0,44 Mio. gaben ehrlich zu, ein Bot zu sein.

Grundsatz: **Zero Trust.** Lieber klickt ein Mensch einmal, als dass ein einziger dieser Bots durchkommt.
Anlass ist der Bericht von c't/heise vom 18.12.2026 über KI-Agentenschwärme (https://heise.de/-11537962). Darin werden Agenten so beschrieben:
„schnell wie eine Elefantenherde“, aber sie „fallen auf Honigtöpfe herein“. Genau darauf baut der Interceptor.
