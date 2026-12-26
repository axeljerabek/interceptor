//! Decision engine: one call per HTTP request, keeps all state in memory.
//! Zero trust: a request is let through only if it is a verified crawler, an expected machine
//! client on an open path, or a browser that behaves like one. Everything else is challenged or denied.

use crate::config::Config;
use crate::crypto;
use crate::nets::{ban_cidr, ip_key, net_key, AsnTable, NetSet};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Ok,
    Chal,
    Deny,
    Slow,
    Shed,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Ok => "ok",
            Verdict::Chal => "chal",
            Verdict::Deny => "deny",
            Verdict::Slow => "slow",
            Verdict::Shed => "shed",
        }
    }
}

/// One request as handed over by Apache.
#[derive(Default, Debug)]
#[allow(dead_code)] // query/referer: parsed for future rules and debugging
pub struct Req {
    pub ip: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub ua: String,
    pub cookie: String,
    pub lang: String,
    pub sec_fetch_mode: String,
    pub sec_ch_ua: String,
    pub referer: String,
    pub http2: String,
    pub tls: String,
    /// false when the source (e.g. a replayed log) has no header information
    pub has_headers: bool,
}

pub const SEP: &str = "^~^";

impl Req {
    /// Parses the RewriteMap key: ip^~^THE_REQUEST^~^UA^~^Cookie^~^Accept-Language^~^Sec-Fetch-Mode^~^Sec-CH-UA^~^Referer^~^HTTP2^~^SSL_PROTOCOL ("|" is reserved by RewriteMap)
    pub fn parse_key(line: &str) -> Req {
        let f: Vec<&str> = line.split(SEP).collect();
        let g = |i: usize| f.get(i).map(|s| s.trim()).unwrap_or("").to_string();
        let the_request = g(1);
        let mut parts = the_request.split(' ');
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("/").to_string();
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (target, String::new()),
        };
        Req {
            ip: g(0),
            method,
            path,
            query,
            ua: g(2),
            cookie: g(3),
            lang: g(4),
            sec_fetch_mode: g(5),
            sec_ch_ua: g(6),
            referer: g(7),
            http2: g(8),
            tls: g(9),
            has_headers: f.len() >= 10,
        }
    }
}

struct Rx {
    preview: Option<Regex>,
    generic_bot: Option<Regex>,
    script: Option<Regex>,
    deny: Option<Regex>,
    probe: Option<Regex>,
    attack: Option<Regex>,
    trap: Option<Regex>,
    open: Option<Regex>,
    nochal: Option<Regex>,
    asset: Option<Regex>,
    bots: Vec<(String, Regex, NetSet, HashSet<u32>, bool)>,
    chrome_ver: Regex,
    firefox_ver: Regex,
    safari_ver: Regex,
}

fn rx(s: &str) -> Option<Regex> {
    if s.trim().is_empty() {
        None
    } else {
        Regex::new(&format!("(?i){s}")).map_err(|e| eprintln!("ai-interceptor: bad regex {s}: {e}")).ok()
    }
}

fn m(r: &Option<Regex>, s: &str) -> bool {
    r.as_ref().map(|x| x.is_match(s)).unwrap_or(false)
}

#[derive(Default)]
struct Visitor {
    last: u64,
    navs: VecDeque<u64>,
    assets5m: VecDeque<u64>,
    chals: VecDeque<u64>,
    denies: VecDeque<u64>,
    previews: VecDeque<u64>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Ban {
    pub cidr: String,
    pub until: u64,
    pub strikes: u32,
    pub reason: String,
    pub since: u64,
}

#[derive(Default)]
struct Fp {
    win_start: u64,
    nets: HashSet<u128>,
    navs: usize,
    total: usize,
    with_cookie: usize,
    assets: usize,
    flagged_until: u64,
    level: u8,
    sample_ua: String,
    windows_hit: u32,
}

pub struct Engine {
    pub cfg: Config,
    rx: Rx,
    allow: NetSet,
    allow_m: crate::manual::ManualList,
    deny_m: crate::manual::ManualList,
    observe_m: crate::manual::ManualList,
    suspects: HashMap<u128, u64>,
    suspect_nets: HashMap<u128, u64>,
    cloud: HashSet<u32>,
    shared: HashSet<u32>,
    no_strike: bool,
    pub asn: Option<AsnTable>,
    pass_key: Vec<u8>,
    visitors: HashMap<u128, Visitor>,
    pub bans: HashMap<u128, Ban>,
    strikes: HashMap<u128, (u32, u64)>,
    fps: HashMap<u64, Fp>,
    hot_asns: HashMap<u32, u64>,
    // global brake
    sec_ring: [u32; 120],
    ring_sec: u64,
    pub baseline: f64,
    pub level: u8,
    level_since: u64,
    last_minute_eval: u64,
    pub guest_rate: f64,
    // statistics
    pub started: u64,
    pub total: BTreeMap<String, u64>,
    pub minute: BTreeMap<String, u64>,
    pub reasons10: HashMap<String, u64>,
    reasons_reset: u64,
    pub last_minute: BTreeMap<String, u64>,
    seen_event: HashMap<(u128, String), u64>,
    events: Option<std::fs::File>,
    pub kernel_queue: Vec<String>,
    pub list_counts: BTreeMap<String, usize>,
    pub dirty_bans: bool,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn prune(q: &mut VecDeque<u64>, older: u64) {
    while let Some(&f) = q.front() {
        if f < older {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn count_since(q: &VecDeque<u64>, since: u64) -> usize {
    q.iter().rev().take_while(|&&t| t >= since).count()
}

fn ver(r: &Regex, ua: &str) -> f64 {
    r.captures(ua).and_then(|c| c.get(1)).and_then(|x| x.as_str().parse::<f64>().ok()).unwrap_or(0.0)
}

impl Engine {
    pub fn new(cfg: Config) -> Engine {
        let mut list_counts = BTreeMap::new();
        let mut bots = Vec::new();
        for b in &cfg.bots {
            let mut set = NetSet::default();
            for l in &b.lists {
                let p = format!("{}/lists/{}.json", cfg.state_dir, l);
                let n = std::fs::read_to_string(&p).map(|t| set.load_list_text(&t)).unwrap_or(0);
                list_counts.insert(l.clone(), n);
            }
            for c in &b.cidrs {
                set.add_cidr(c);
            }
            set.finish();
            if let Some(r) = rx(&b.ua) {
                bots.push((b.name.clone(), r, set, b.asns.iter().copied().collect(), b.soft));
            }
        }
        let mut allow = NetSet::default();
        for c in &cfg.always_allow {
            allow.add_cidr(c);
        }
        // addresses resolved by the watcher (allow_dns)
        if let Ok(t) = std::fs::read_to_string(format!("{}/allow_dynamic.txt", cfg.state_dir)) {
            for l in t.lines() {
                allow.add_cidr(l);
            }
        }
        allow.finish();
        let asn = if cfg.asn_csv.is_empty() { None } else { AsnTable::load_csv(&cfg.asn_csv) };
        let pass_key = cfg
            .pass_cookie
            .as_ref()
            .and_then(|p| std::fs::read_to_string(&p.key_file).ok())
            .map(|s| s.trim().as_bytes().to_vec())
            .unwrap_or_default();
        let rxs = Rx {
            preview: rx(&cfg.preview_ua),
            generic_bot: rx(&cfg.generic_bot_ua),
            script: rx(&cfg.script_ua),
            deny: rx(&cfg.deny_ua),
            probe: rx(&cfg.probe_re),
            attack: rx(&cfg.attack_query_re),
            trap: rx(&cfg.trap_re),
            open: rx(&cfg.open_paths_re),
            nochal: rx(&cfg.no_challenge_re),
            asset: rx(&cfg.asset_re),
            bots,
            chrome_ver: Regex::new(r"Chrome/(\d+)").unwrap(),
            firefox_ver: Regex::new(r"Firefox/(\d+)").unwrap(),
            safari_ver: Regex::new(r"Version/(\d+\.\d+).*Safari/").unwrap(),
        };
        let events = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/events.log", cfg.log_dir)).ok();
        let t = now();
        let (cfg_allow, cfg_deny, cfg_obs) = (cfg.allow_file.clone(), cfg.deny_file.clone(), cfg.observe_file.clone());
        let cfg_obs_remote = format!("{}/observe_remote.list", cfg.state_dir);
        let mut e = Engine {
            cloud: cfg.cloud_asns.iter().copied().collect(),
            shared: cfg.shared_asns.iter().copied().collect(),
            no_strike: false,
            baseline: cfg.brake.floor_per_min,
            cfg,
            rx: rxs,
            allow,
            allow_m: crate::manual::ManualList::load(&cfg_allow, t),
            deny_m: crate::manual::ManualList::load(&cfg_deny, t),
            observe_m: crate::manual::ManualList::load_many(&[&cfg_obs, &cfg_obs_remote], t),
            suspects: HashMap::new(),
            suspect_nets: HashMap::new(),
            asn,
            pass_key,
            visitors: HashMap::new(),
            bans: HashMap::new(),
            strikes: HashMap::new(),
            fps: HashMap::new(),
            hot_asns: HashMap::new(),
            sec_ring: [0; 120],
            ring_sec: t,
            level: 0,
            level_since: t,
            last_minute_eval: t,
            guest_rate: 0.0,
            started: t,
            total: BTreeMap::new(),
            minute: BTreeMap::new(),
            reasons10: HashMap::new(),
            reasons_reset: t,
            last_minute: BTreeMap::new(),
            seen_event: HashMap::new(),
            events,
            kernel_queue: Vec::new(),
            list_counts,
            dirty_bans: false,
        };
        e.load_bans();
        e
    }

    pub fn bans_path(&self) -> String {
        format!("{}/bans.json", self.cfg.state_dir)
    }

    fn load_bans(&mut self) {
        let t = now();
        if let Ok(text) = std::fs::read_to_string(self.bans_path()) {
            if let Ok(list) = serde_json::from_str::<Vec<Ban>>(&text) {
                for b in list {
                    if b.until > t {
                        if let Some(ip) = b.cidr.split('/').next().and_then(|s| s.parse::<IpAddr>().ok()) {
                            self.strikes.insert(ip_key(&ip), (b.strikes, t));
                            self.bans.insert(ip_key(&ip), b);
                        }
                    }
                }
            }
        }
    }

    pub fn save_bans(&mut self) {
        let t = now();
        self.bans.retain(|_, b| b.until > t);
        let list: Vec<&Ban> = self.bans.values().collect();
        let p = self.bans_path();
        let tmp = format!("{p}.tmp");
        if std::fs::write(&tmp, serde_json::to_vec(&list).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
        self.dirty_bans = false;
    }

    fn event(&mut self, key: u128, kind: &str, ip: &str, r: &Req, reason: &str, verdict: Verdict, extra: Value) {
        let t = now();
        let k = (key, reason.to_string());
        if let Some(&last) = self.seen_event.get(&k) {
            if t - last < 600 && kind == "verdict" {
                return;
            }
        }
        self.seen_event.insert(k, t);
        if let Some(f) = self.events.as_mut() {
            let line = json!({
                "t": t, "kind": kind, "ip": ip, "v": verdict.as_str(), "why": reason,
                "m": r.method, "p": r.path.chars().take(160).collect::<String>(),
                "ua": r.ua.chars().take(200).collect::<String>(), "x": extra,
                "shadow": !self.cfg.enforce(),
            });
            let _ = writeln!(f, "{line}");
        }
    }

    fn pass_valid(&self, cookie: &str) -> bool {
        let pc = match &self.cfg.pass_cookie {
            Some(p) => p,
            None => return false,
        };
        if self.pass_key.is_empty() {
            return false;
        }
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix(&format!("{}=", pc.name)) {
                if let Some((exp, mac)) = v.split_once('.') {
                    if exp.len() == 10 && exp.bytes().all(|b| b.is_ascii_digit()) && mac.len() == 64 {
                        let e: u64 = exp.parse().unwrap_or(0);
                        if e > now() {
                            let want = crypto::hex(&crypto::hmac_sha256(&self.pass_key, exp.as_bytes()));
                            if crypto::ct_eq(want.as_bytes(), mac.as_bytes()) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Records a strike: ban grows with every strike; from `kernel_strikes` on it also goes to the firewall.
    pub fn strike(&mut self, ip: &IpAddr, reason: &str, weight: u32, t: u64) {
        if self.no_strike {
            return;
        }
        let key = ip_key(ip);
        let s = self.strikes.entry(key).or_insert((0, t));
        if t - s.1 > 30 * 86400 {
            s.0 = 0;
        }
        s.0 += weight;
        s.1 = t;
        let strikes = s.0;
        let secs = (self.cfg.limits.ban_secs.saturating_mul(1u64 << (strikes.saturating_sub(1)).min(20))).min(self.cfg.limits.ban_max_secs);
        let cidr = ban_cidr(ip);
        self.bans.insert(key, Ban { cidr: cidr.clone(), until: t + secs, strikes, reason: reason.into(), since: t });
        self.dirty_bans = true;
        if strikes >= self.cfg.limits.kernel_strikes && self.cfg.enforce() {
            self.kernel_queue.push(format!("add {cidr} {secs}"));
        }
        if let Some(f) = self.events.as_mut() {
            let _ = writeln!(f, "{}", json!({"t": t, "kind": "ban", "ip": ip.to_string(), "cidr": cidr, "secs": secs, "strikes": strikes, "why": reason, "shadow": !self.cfg.enforce()}));
        }
    }

    pub fn unban(&mut self, cidr: &str) -> bool {
        if let Some(ip) = cidr.split('/').next().and_then(|s| s.parse::<IpAddr>().ok()) {
            let k = ip_key(&ip);
            self.strikes.remove(&k);
            if self.bans.remove(&k).is_some() {
                self.dirty_bans = true;
                self.kernel_queue.push(format!("del {}", ban_cidr(&ip)));
                return true;
            }
        }
        false
    }

    pub fn set_suspect(&mut self, ip: &IpAddr, until: u64) {
        self.suspects.insert(ip_key(ip), until);
    }
    pub fn set_suspect_net(&mut self, ip: &IpAddr, until: u64) {
        self.suspect_nets.insert(crate::nets::net_key(ip), until);
    }

    /// trusted = never flagged by behaviour: allow lists or a verified crawler from its own network
    pub fn trusted(&self, ip: &IpAddr, ua: &str) -> bool {
        let asn = self.asn.as_ref().map(|a| a.lookup(ip)).unwrap_or(0);
        if self.allow.contains(ip) || self.allow_m.matches(ip, asn, ua) || self.observe_m.matches(ip, asn, ua) {
            return true;
        }
        self.rx.bots.iter().any(|(_, re, set, asns, _)| re.is_match(ua) && (set.contains(ip) || (asn != 0 && asns.contains(&asn))))
    }

    /// shared egress network (Private Relay, CDN): many people behind one address
    pub fn shared_net(&self, ip: &IpAddr) -> bool {
        let asn = self.asn.as_ref().map(|a| a.lookup(ip)).unwrap_or(0);
        asn != 0 && self.shared.contains(&asn)
    }

    /// manual lists changed on disk or an entry expired → reload them (keeps all other state)
    pub fn reload_manual(&mut self, t: u64) {
        self.allow_m = crate::manual::ManualList::load(&self.cfg.allow_file, t);
        self.deny_m = crate::manual::ManualList::load(&self.cfg.deny_file, t);
        self.observe_m = crate::manual::ManualList::load_many(&[&self.cfg.observe_file, &format!("{}/observe_remote.list", self.cfg.state_dir)], t);
    }
    pub fn manual_next_expiry(&self) -> u64 {
        [self.allow_m.next_expiry, self.deny_m.next_expiry, self.observe_m.next_expiry].into_iter().filter(|&x| x > 0).min().unwrap_or(0)
    }

    pub fn set_hot_asn(&mut self, asn: u32, until: u64) {
        self.hot_asns.insert(asn, until);
    }

    fn count(&mut self, v: Verdict, reason: &str) {
        *self.total.entry(v.as_str().into()).or_default() += 1;
        *self.minute.entry(v.as_str().into()).or_default() += 1;
        *self.reasons10.entry(format!("{}:{}", v.as_str(), reason)).or_default() += 1;
    }

    fn tick(&mut self, t: u64) {
        // second ring for the brake
        if t > self.ring_sec {
            let steps = (t - self.ring_sec).min(120);
            for i in 1..=steps {
                self.sec_ring[((self.ring_sec + i) % 120) as usize] = 0;
            }
            self.ring_sec = t;
        }
        if t - self.last_minute_eval >= 60 {
            self.last_minute_eval = t;
            let mut sum = 0u64;
            for i in 0..60 {
                sum += self.sec_ring[((t + 120 - i) % 120) as usize] as u64;
            }
            self.guest_rate = sum as f64;
            let base = self.baseline.max(self.cfg.brake.floor_per_min);
            let mut target = 0u8;
            for (i, f) in self.cfg.brake.factors.iter().enumerate() {
                if self.guest_rate > base * f {
                    target = (i + 1) as u8;
                }
            }
            if target > self.level {
                if let Some(f) = self.events.as_mut() {
                    let _ = writeln!(f, "{}", json!({"t": t, "kind": "brake", "from": self.level, "to": target, "rate": self.guest_rate, "base": base}));
                }
                self.level = target;
                self.level_since = t;
            } else if target < self.level && t - self.level_since >= self.cfg.brake.hold_min * 60 {
                if let Some(f) = self.events.as_mut() {
                    let _ = writeln!(f, "{}", json!({"t": t, "kind": "brake", "from": self.level, "to": self.level - 1, "rate": self.guest_rate, "base": base}));
                }
                self.level -= 1;
                self.level_since = t;
            }
            if self.level == 0 {
                self.baseline = 0.95 * self.baseline + 0.05 * self.guest_rate.min(base * 2.0);
            }
            self.last_minute = std::mem::take(&mut self.minute);
            // housekeeping
            let old = t.saturating_sub(900);
            self.visitors.retain(|_, v| v.last >= old);
            if self.visitors.len() > 300_000 {
                let old2 = t.saturating_sub(120);
                self.visitors.retain(|_, v| v.last >= old2);
            }
            self.seen_event.retain(|_, &mut s| t - s < 600);
            self.hot_asns.retain(|_, &mut u| u > t);
            self.suspects.retain(|_, &mut u| u > t);
            self.suspect_nets.retain(|_, &mut u| u > t);
            let before = self.bans.len();
            self.bans.retain(|_, b| b.until > t);
            if self.bans.len() != before {
                self.dirty_bans = true;
            }
            let sw = self.cfg.swarm.window_secs;
            self.fps.retain(|_, f| f.flagged_until > t || t - f.win_start < sw * 2);
            if t - self.reasons_reset >= 600 {
                self.reasons10.clear();
                self.reasons_reset = t;
            }
        }
    }

    pub fn decide(&mut self, r: &Req, t: u64) -> (Verdict, String) {
        self.tick(t);
        let (v, why) = self.decide_inner(r, t);
        self.count(v, &why);
        (v, why)
    }

    fn decide_inner(&mut self, r: &Req, t: u64) -> (Verdict, String) {
        let ip: IpAddr = match r.ip.parse() {
            Ok(i) => i,
            Err(_) => return (Verdict::Ok, "no-ip".into()),
        };
        if self.allow.contains(&ip) {
            return (Verdict::Ok, "allow".into());
        }
        let key = ip_key(&ip);
        let path = r.path.as_str();
        let asset = m(&self.rx.asset, path);
        let nav = !asset && (r.method == "GET" || r.method == "HEAD") && (r.sec_fetch_mode.is_empty() || r.sec_fetch_mode == "navigate");
        let asn = self.asn.as_ref().map(|a| a.lookup(&ip)).unwrap_or(0);
        // manual lists: allow beats everything, deny comes right after
        if self.allow_m.matches(&ip, asn, &r.ua) {
            return (Verdict::Ok, "allow:manual".into());
        }
        if self.deny_m.matches(&ip, asn, &r.ua) {
            return (Verdict::Deny, "deny:manual".into());
        }
        if self.observe_m.matches(&ip, asn, &r.ua) {
            self.event(key, "verdict", &r.ip, r, "observe", Verdict::Ok, json!({"asn": asn, "path": r.path}));
            return (Verdict::Ok, "observe".into());
        }
        self.no_strike = asn != 0 && self.shared.contains(&asn);

        // 1. active ban
        if let Some(b) = self.bans.get(&key) {
            if b.until > t {
                return (Verdict::Deny, "ban".into());
            }
        }

        // 2. verified crawler?
        let mut claimed: Option<String> = None;
        let mut soft_claim = false;
        for (name, re, set, asns, soft) in &self.rx.bots {
            if re.is_match(&r.ua) {
                if set.contains(&ip) || (asn != 0 && asns.contains(&asn)) {
                    return (Verdict::Ok, format!("bot:{name}"));
                }
                if *soft {
                    soft_claim = true;
                } else {
                    claimed = Some(name.clone());
                }
                break;
            }
        }

        // 3. probes and traps: an attacker, whatever he claims to be
        if m(&self.rx.probe, path) {
            self.strike(&ip, "probe", 2, t);
            self.event(key, "verdict", &r.ip, r, "probe", Verdict::Deny, json!({"asn": asn}));
            return (Verdict::Deny, "probe".into());
        }
        if !r.query.is_empty() && self.rx.attack.as_ref().map(|re| re.is_match(&decode(&decode(&r.query)))).unwrap_or(false) {
            self.strike(&ip, "attack", 2, t);
            self.event(key, "verdict", &r.ip, r, "attack", Verdict::Deny, json!({"asn": asn}));
            return (Verdict::Deny, "attack".into());
        }
        if m(&self.rx.trap, path) {
            self.strike(&ip, "trap", 2, t);
            self.event(key, "verdict", &r.ip, r, "trap", Verdict::Deny, json!({"asn": asn}));
            return (Verdict::Deny, "trap".into());
        }
        if let Some(name) = claimed {
            // claims to be a known crawler but comes from elsewhere
            self.strike(&ip, &format!("fake-bot:{name}"), 1, t);
            let why = format!("fake-bot:{name}");
            self.event(key, "verdict", &r.ip, r, &why, Verdict::Deny, json!({"asn": asn}));
            return (Verdict::Deny, why);
        }

        let open = m(&self.rx.open, path);
        let pass = self.pass_valid(&r.cookie);
        let has_cookie = !r.cookie.is_empty();

        // visitor state
        let lim = self.cfg.limits.clone();
        let vis = self.visitors.entry(key).or_default();
        vis.last = t;
        prune(&mut vis.navs, t.saturating_sub(300));
        prune(&mut vis.assets5m, t.saturating_sub(300));
        prune(&mut vis.chals, t.saturating_sub(600));
        prune(&mut vis.denies, t.saturating_sub(600));
        prune(&mut vis.previews, t.saturating_sub(60));
        if asset {
            vis.assets5m.push_back(t);
        } else if nav && vis.navs.len() < 2000 {
            vis.navs.push_back(t);
        }
        let navs10 = count_since(&vis.navs, t.saturating_sub(10));
        let navs60 = count_since(&vis.navs, t.saturating_sub(60));
        let navs300 = vis.navs.len();
        let assets300 = vis.assets5m.len();

        // 4. named agents without published networks, scripts, unknown bots
        if m(&self.rx.deny, &r.ua) {
            vis.denies.push_back(t);
            let d = vis.denies.len();
            if d >= 10 {
                self.strike(&ip, "deny-ua", 1, t);
            }
            self.event(key, "verdict", &r.ip, r, "deny-ua", Verdict::Deny, json!({"asn": asn}));
            return (Verdict::Deny, "deny-ua".into());
        }
        if soft_claim || m(&self.rx.preview, &r.ua) {
            vis.previews.push_back(t);
            let cap = if soft_claim { (lim.preview_60s / 4).max(2) } else { lim.preview_60s };
            if !asset && vis.previews.len() > cap {
                return (Verdict::Slow, "preview-rate".into());
            }
            return (Verdict::Ok, "preview".into());
        }
        if r.ua.trim().is_empty() && !open {
            vis.denies.push_back(t);
            return (Verdict::Deny, "empty-ua".into());
        }
        if open {
            // expected machine clients: only volume limits
            if navs10 > lim.nav_10s * lim.pass_factor * 2 {
                return (Verdict::Slow, "open-rate".into());
            }
            return (Verdict::Ok, "open".into());
        }
        if m(&self.rx.script, &r.ua) || m(&self.rx.generic_bot, &r.ua) {
            let why = if m(&self.rx.script, &r.ua) { "script" } else { "unknown-bot" };
            vis.denies.push_back(t);
            if vis.denies.len() >= 20 {
                self.strike(&ip, why, 1, t);
            }
            self.event(key, "verdict", &r.ip, r, why, Verdict::Deny, json!({"asn": asn}));
            return (Verdict::Deny, why.into());
        }

        // 5. browsers
        let nochal = m(&self.rx.nochal, path);
        let mut verdict = Verdict::Ok;
        let mut why = String::from(if pass { "pass" } else { "browser" });
        let mut hard = false;

        // header consistency (only with real header data)
        if r.has_headers && self.cfg.header_checks && nav {
            let ua = r.ua.as_str();
            let ios = ua.contains("iPhone") || ua.contains("iPad") || ua.contains("CriOS") || ua.contains("FxiOS");
            let chrome = if ios { 0.0 } else { ver(&self.rx.chrome_ver, ua) };
            let firefox = if ios { 0.0 } else { ver(&self.rx.firefox_ver, ua) };
            let safari = if chrome == 0.0 { ver(&self.rx.safari_ver, ua) } else { 0.0 };
            let modern = chrome >= 90.0 || firefox >= 90.0 || safari >= 16.4;
            if chrome >= 110.0 && ua.contains("WOW64") {
                verdict = Verdict::Deny;
                why = "impossible-ua".into();
                hard = true;
            } else if chrome >= 90.0 && !r.sec_fetch_mode.is_empty() && r.sec_ch_ua.is_empty() && !ua.contains("Firefox") {
                verdict = Verdict::Chal;
                why = "no-client-hints".into();
            } else if modern && r.sec_fetch_mode.is_empty() {
                verdict = Verdict::Chal;
                why = "no-sec-fetch".into();
            } else if modern && !r.tls.is_empty() && !(r.tls == "TLSv1.2" || r.tls == "TLSv1.3") {
                verdict = Verdict::Chal;
                why = "old-tls".into();
            }
        }

        // cloud networks: browsers from data centres must hold a pass
        if verdict == Verdict::Ok && asn != 0 && (self.cloud.contains(&asn) || self.hot_asns.get(&asn).map(|&u| u > t).unwrap_or(false)) {
            verdict = Verdict::Chal;
            why = format!("cloud:AS{asn}");
        }

        // behaviour: the Isolation Forest of the watcher found this address unlike everybody else
        if verdict == Verdict::Ok && !pass && nav && !open && !m(&self.rx.nochal, path) && (self.suspects.get(&key).map(|&u| u > t).unwrap_or(false) || self.suspect_nets.get(&crate::nets::net_key(&ip)).map(|&u| u > t).unwrap_or(false)) {
            verdict = Verdict::Chal;
            why = "forest".into();
        }

        // speed
        let f = if pass { lim.pass_factor } else { 1 };
        if nav && (navs10 > lim.nav_10s * f || navs60 > lim.nav_60s * f) {
            if navs10 > lim.nav_10s * f * 3 {
                self.strike(&ip, "flood", 1, t);
                verdict = Verdict::Deny;
                why = "flood".into();
                hard = true;
            } else if pass {
                verdict = Verdict::Slow;
                why = "rate".into();
            } else if verdict != Verdict::Deny {
                verdict = Verdict::Chal;
                why = "rate".into();
            }
        }

        // pages without ever loading an asset, no cookie jar
        if verdict == Verdict::Ok && !pass && !has_cookie && nav && navs300 >= lim.no_asset_navs && assets300 == 0 {
            verdict = Verdict::Chal;
            why = "no-assets".into();
        }

        // swarm: one fingerprint from many networks, without cookies and without assets
        if !pass {
            let fpk = crypto::fnv(&[&r.ua, &r.lang, if r.sec_ch_ua.is_empty() { "0" } else { "1" }, &r.http2, &r.tls]);
            let sw = self.cfg.swarm.clone();
            let fp = self.fps.entry(fpk).or_default();
            if t - fp.win_start > sw.window_secs {
                let hit = fp.nets.len() >= sw.min_nets && fp.navs >= sw.min_navs;
                if !hit {
                    fp.windows_hit = 0;
                }
                fp.win_start = t;
                fp.nets.clear();
                fp.navs = 0;
                fp.total = 0;
                fp.with_cookie = 0;
                fp.assets = 0;
            }
            fp.total += 1;
            if has_cookie {
                fp.with_cookie += 1;
            }
            if asset {
                fp.assets += 1;
            }
            if nav {
                fp.navs += 1;
                if fp.nets.len() < 5000 {
                    fp.nets.insert(net_key(&ip));
                }
                if fp.sample_ua.is_empty() {
                    fp.sample_ua = r.ua.chars().take(160).collect();
                }
            }
            let tot = fp.total.max(1) as f64;
            let is_swarm = fp.nets.len() >= sw.min_nets
                && fp.navs >= sw.min_navs
                && (fp.with_cookie as f64 / tot) < sw.max_pass_share
                && (fp.assets as f64 / tot) < sw.max_asset_share;
            let mut new_flag = None;
            if is_swarm && fp.flagged_until <= t {
                fp.windows_hit += 1;
                fp.level = if fp.windows_hit >= 2 { 2 } else { 1 };
                fp.flagged_until = t + sw.flag_secs;
                new_flag = Some((fp.level, fp.nets.len(), fp.navs, fp.sample_ua.clone()));
            } else if is_swarm && fp.level == 1 && fp.windows_hit >= 1 && t - fp.win_start > sw.window_secs / 2 {
                fp.level = 2;
            }
            let flagged = fp.flagged_until > t;
            let lvl = fp.level;
            if let Some((l, nets, navs, ua)) = new_flag {
                if let Some(f) = self.events.as_mut() {
                    let _ = writeln!(f, "{}", json!({"t": t, "kind": "swarm", "level": l, "nets": nets, "navs": navs, "ua": ua, "fp": format!("{fpk:016x}"), "shadow": !self.cfg.enforce()}));
                }
            }
            if flagged && verdict != Verdict::Deny {
                if lvl >= 2 {
                    verdict = Verdict::Deny;
                    why = "swarm".into();
                } else {
                    verdict = Verdict::Chal;
                    why = "swarm".into();
                }
            }
            if nav {
                let idx = (t % 120) as usize;
                self.sec_ring[idx] = self.sec_ring[idx].saturating_add(1);
            }
        }

        // emergency brake (guests without pass)
        if !pass && self.level > 0 && verdict != Verdict::Deny {
            let cloudy = asn != 0 && self.cloud.contains(&asn);
            if cloudy {
                verdict = Verdict::Deny;
                why = format!("brake{}:cloud", self.level);
            } else if self.level >= 3 {
                verdict = if nav { Verdict::Shed } else { Verdict::Deny };
                why = "brake3".into();
            } else if self.level >= 2 && nav {
                verdict = Verdict::Chal;
                why = "brake2".into();
            }
        }

        // a challenge only works for page views and where the page can show it
        if verdict == Verdict::Chal {
            let vis = self.visitors.entry(key).or_default();
            if nochal {
                if why == "rate" || why == "swarm" || why.starts_with("brake") {
                    verdict = Verdict::Deny;
                } else {
                    verdict = Verdict::Ok;
                    why = format!("{why}(nochal)");
                }
            } else if !nav {
                verdict = Verdict::Deny;
            } else {
                vis.chals.push_back(t);
                if vis.chals.len() >= lim.chal_ban {
                    self.strike(&ip, "chal-flood", 1, t);
                    verdict = Verdict::Deny;
                    why = "chal-flood".into();
                }
            }
        }
        if verdict != Verdict::Ok {
            self.event(key, "verdict", &r.ip, r, &why, verdict, json!({"asn": asn, "navs10": navs10, "navs60": navs60, "pass": pass, "hard": hard}));
        }
        (verdict, why)
    }

    pub fn status(&self) -> Value {
        let t = now();
        let mut reasons: Vec<(&String, &u64)> = self.reasons10.iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(a.1));
        let swarms: Vec<Value> = self
            .fps
            .iter()
            .filter(|(_, f)| f.flagged_until > t)
            .map(|(k, f)| json!({"fp": format!("{k:016x}"), "level": f.level, "nets": f.nets.len(), "navs": f.navs, "ua": f.sample_ua, "until": f.flagged_until}))
            .collect();
        let mut bans: Vec<&Ban> = self.bans.values().filter(|b| b.until > t).collect();
        bans.sort_by(|a, b| b.since.cmp(&a.since));
        json!({
            "ts": t, "pid": std::process::id(), "version": env!("CARGO_PKG_VERSION"),
            "mode": self.cfg.mode, "uptime": t - self.started,
            "brake": {"level": self.level, "since": self.level_since, "guest_per_min": self.guest_rate, "baseline": self.baseline},
            "total": self.total, "last_minute": self.last_minute,
            "reasons_10min": reasons.iter().take(30).map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "bans_active": bans.len(),
            "bans_recent": bans.iter().take(30).map(|b| json!({"cidr": b.cidr, "until": b.until, "strikes": b.strikes, "why": b.reason})).collect::<Vec<_>>(),
            "swarms": swarms,
            "hot_asns": self.hot_asns,
            "suspects": self.suspects.values().filter(|&&u| u > now()).count(),
            "suspect_nets": self.suspect_nets.values().filter(|&&u| u > now()).count(),
            "manual": {"allow": self.allow_m.entries, "deny": self.deny_m.entries, "observe": self.observe_m.entries},
            "visitors": self.visitors.len(),
            "lists": self.list_counts,
            "asn_ranges": self.asn.as_ref().map(|a| a.ranges()).unwrap_or(0),
            "pass_key": !self.pass_key.is_empty(),
        })
    }

    pub fn pass_key_bytes(&self) -> Vec<u8> {
        self.pass_key.clone()
    }

    pub fn reopen_events(&mut self) {
        self.events = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/events.log", self.cfg.log_dir)).ok();
    }

}

/// percent-decoding (+ as space), lossy – only used to look for attack patterns
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = |c: u8| (c as char).to_digit(16);
                match (h(b[i + 1]), h(b[i + 2])) {
                    (Some(x), Some(y)) => {
                        out.push((x * 16 + y) as u8);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
