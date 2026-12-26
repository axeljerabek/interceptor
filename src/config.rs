//! Configuration (JSON, default /etc/ai-interceptor/config.json). Every field has a safe default.

use serde::{Deserialize, Serialize};

fn d_state() -> String { "/var/lib/ai-interceptor".into() }
fn d_log() -> String { "/var/log/ai-interceptor".into() }
fn d_run() -> String { "/run/ai-interceptor".into() }
fn d_mode() -> String { "shadow".into() }
fn d_true() -> bool { true }

#[derive(Deserialize, Serialize, Clone)]
pub struct Bot {
    pub name: String,
    /// regex on the User-Agent that identifies this operator's crawlers
    pub ua: String,
    /// names of entries in `lists` (published IP ranges)
    #[serde(default)]
    pub lists: Vec<String>,
    /// optional: networks by ASN (for operators that publish their AS instead of a list)
    #[serde(default)]
    pub asns: Vec<u32>,
    /// optional fixed CIDRs
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// soft = link-preview fetchers: outside their networks they are rate limited instead of banned
    #[serde(default)]
    pub soft: bool,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct PassCookie {
    pub name: String,
    /// file with the HMAC key; cookie format "<unix expiry>.<hex hmac_sha256(expiry, key)>"
    pub key_file: String,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct Limits {
    /// navigations (page views) per 10 s for one visitor before a challenge
    pub nav_10s: usize,
    /// navigations per minute for one visitor before a challenge
    pub nav_60s: usize,
    /// a visitor WITH a valid pass may do this many times more
    pub pass_factor: usize,
    /// navigations in 5 min without loading a single asset → challenge
    pub no_asset_navs: usize,
    /// challenges shown in 10 min without solving → ban
    pub chal_ban: usize,
    /// first ban length in seconds; doubles with every strike
    pub ban_secs: u64,
    pub ban_max_secs: u64,
    /// strikes from which a ban is also pushed into the kernel firewall
    pub kernel_strikes: u32,
    /// link previews per minute and address
    pub preview_60s: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { nav_10s: 15, nav_60s: 60, pass_factor: 4, no_asset_navs: 12, chal_ban: 6, ban_secs: 3600, ban_max_secs: 30 * 86400, kernel_strikes: 2, preview_60s: 20 }
    }
}

#[derive(Deserialize, Serialize, Clone)]
pub struct Swarm {
    pub window_secs: u64,
    /// distinct networks (/24, /48) using one fingerprint inside the window
    pub min_nets: usize,
    pub min_navs: usize,
    /// a fingerprint only counts as swarm if fewer than this share holds a valid pass …
    pub max_pass_share: f64,
    /// … and fewer than this share of its requests are assets
    pub max_asset_share: f64,
    pub flag_secs: u64,
}

impl Default for Swarm {
    fn default() -> Self {
        Swarm { window_secs: 300, min_nets: 12, min_navs: 40, max_pass_share: 0.15, max_asset_share: 0.25, flag_secs: 3600 }
    }
}

#[derive(Deserialize, Serialize, Clone)]
pub struct Brake {
    /// guest page views per minute that are always considered normal
    pub floor_per_min: f64,
    /// level 1/2/3 when guest views exceed baseline × factor
    pub factors: [f64; 3],
    /// minutes a level holds at least
    pub hold_min: u64,
}

impl Default for Brake {
    fn default() -> Self {
        Brake { floor_per_min: 120.0, factors: [3.0, 5.0, 8.0], hold_min: 10 }
    }
}

#[derive(Deserialize, Serialize, Clone, Default)]
pub struct Alert {
    #[serde(default)]
    pub mail_to: String,
    #[serde(default)]
    pub mail_from: String,
    #[serde(default)]
    pub min_interval_min: u64,
    /// local times for one combined mail (e.g. ["07:30", "18:30"]); empty = one mail per alert (min_interval_min apart)
    #[serde(default)]
    pub digest_times: Vec<String>,
    /// optional URL the watcher POSTs its report to (JSON); token header X-AII-Token
    #[serde(default)]
    pub report_url: String,
    #[serde(default)]
    pub report_token_file: String,
    #[serde(default)]
    pub report_resolve: String,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct Config {
    #[serde(default = "d_state")]
    pub state_dir: String,
    #[serde(default = "d_log")]
    pub log_dir: String,
    #[serde(default = "d_run")]
    pub run_dir: String,
    /// "shadow" = decide and log, but always answer ok · "enforce" = act
    #[serde(default = "d_mode")]
    pub mode: String,
    /// addresses that are never checked (own servers, office, home)
    #[serde(default)]
    pub always_allow: Vec<String>,
    /// host names (e.g. a dynamic-DNS name of the office/home) resolved by the watcher and allowed like always_allow
    #[serde(default)]
    pub allow_dns: Vec<String>,
    #[serde(default)]
    pub pass_cookie: Option<PassCookie>,
    /// known crawler operators – a bot claim is only accepted from their networks
    #[serde(default)]
    pub bots: Vec<Bot>,
    /// name → URL of a published range list
    #[serde(default)]
    pub lists: std::collections::BTreeMap<String, String>,
    /// link-preview fetchers (messengers, social networks): allowed on pages, rate limited
    #[serde(default)]
    pub preview_ua: String,
    /// any other bot-like User-Agent (no known operator) → deny
    #[serde(default)]
    pub generic_bot_ua: String,
    /// scripts, HTTP libraries, headless browsers, coding agents → deny
    #[serde(default)]
    pub script_ua: String,
    /// always deny (named agents without published networks, e.g. Grok)
    #[serde(default)]
    pub deny_ua: String,
    /// exploit probes (.env, .git …): ban immediately
    #[serde(default)]
    pub probe_re: String,
    /// attacks in the query string (SQL injection, XSS, path traversal) – checked on the decoded query, ban like a probe
    #[serde(default = "d_attack")]
    pub attack_query_re: String,
    /// honeypot paths that no human reaches: ban immediately
    #[serde(default)]
    pub trap_re: String,
    /// paths where machine clients are expected (own app, public API, MCP, robots.txt): UA rules skipped, bans/limits still apply
    #[serde(default)]
    pub open_paths_re: String,
    /// paths that never get the challenge page (embedded widgets, tiles, login, the challenge itself)
    #[serde(default)]
    pub no_challenge_re: String,
    /// static assets (css/js/images/fonts)
    #[serde(default)]
    pub asset_re: String,
    /// hosting/cloud ASNs: browsers from there must hold a pass
    #[serde(default)]
    pub cloud_asns: Vec<u32>,
    /// shared egress networks (iCloud Private Relay, CDNs, corporate proxies): requests can be denied,
    /// but addresses there are never banned – one ban would hit many people
    #[serde(default)]
    pub shared_asns: Vec<u32>,
    /// ASN CSV (start,end,asn,name)
    #[serde(default)]
    pub asn_csv: String,
    #[serde(default)]
    pub asn_csv_url: String,
    /// modern-browser header checks (needs Sec-Fetch / Client Hints passed by Apache)
    #[serde(default = "d_true")]
    pub header_checks: bool,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub swarm: Swarm,
    #[serde(default)]
    pub brake: Brake,
    #[serde(default)]
    pub alert: Alert,
    /// Apache access log of the protected site (the watcher reads it for error storms)
    #[serde(default)]
    pub access_log: String,
    /// ipset/iptables: TCP ports a kernel ban applies to
    #[serde(default = "d_ports")]
    pub kernel_ports: String,
    /// watcher: one address with this many 4xx answers in one round (and ≥ 50 % 4xx) gets a strike
    #[serde(default = "d_err")]
    pub err_storm: usize,
    /// watcher: an ASN whose addresses were denied this often (distinct addresses, one round) is treated as cloud for 6 h
    #[serde(default = "d_hot")]
    pub hot_asn_ips: usize,
    /// manual allow list (addresses, networks, asn:N, ua:REGEX, until=YYYY-MM-DD) – beats every rule
    #[serde(default = "d_allow_file")]
    pub allow_file: String,
    /// manual deny list, same format – checked right after the allow lists
    #[serde(default = "d_deny_file")]
    pub deny_file: String,
    /// manual observe list, same format: logged like everybody else, but never challenged, slowed or banned –
    /// for visitors you are watching on purpose (they should not notice anything)
    #[serde(default = "d_observe_file")]
    pub observe_file: String,
    /// optional: fetch a second observe list from your admin system (plain text, same format, first line must start with
    /// "# ai-interceptor observe"); the watcher pulls it every 10 minutes into state/observe_remote.list, a failed fetch keeps the old one
    #[serde(default)]
    pub observe_url: String,
    /// file with the token sent as X-AII-Token
    #[serde(default)]
    pub observe_token_file: String,
    /// behaviour tracking with an Isolation Forest (watcher)
    #[serde(default)]
    pub forest: ForestCfg,
    /// watchers ("Taktscanner"): programs observing pages over days
    #[serde(default)]
    pub takt: TaktCfg,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct TaktCfg {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// false = only report (state/takt.json), true = flagged addresses/networks must pass the challenge
    #[serde(default = "d_true")]
    pub act: bool,
    /// pages that are watched (default: the start page)
    #[serde(default = "d_t_watch")]
    pub watch_paths_re: String,
    /// days of access log (rotated files .N / .N.gz)
    #[serde(default = "d_t_days")]
    pub days: usize,
    /// run every … hours (the scan reads all those days)
    #[serde(default = "d_t_every")]
    pub every_hours: u64,
    #[serde(default = "d_t_runs")]
    pub min_runs: usize,
    #[serde(default = "d_t_gap")]
    pub min_gap_min: f64,
    #[serde(default = "d_t_reg")]
    pub min_regular: f64,
    #[serde(default = "d_t_tol")]
    pub tolerance: f64,
    /// … but never more than this many minutes off the beat
    #[serde(default = "d_t_jit")]
    pub jitter_min: f64,
    #[serde(default = "d_t_mdays")]
    pub min_days: usize,
    #[serde(default = "d_t_sdays")]
    pub still_days: usize,
    #[serde(default = "d_t_shits")]
    pub still_hits: usize,
    #[serde(default = "d_t_sshare")]
    pub still_share: f64,
    #[serde(default = "d_t_sfol")]
    pub still_followed: f64,
    #[serde(default = "d_t_hold")]
    pub hold_hours: u64,
}
impl Default for TaktCfg {
    fn default() -> Self {
        serde_json::from_str("{}").unwrap()
    }
}
fn d_t_watch() -> String { r"^/(?:index\.php)?$".into() }
fn d_t_days() -> usize { 14 }
fn d_t_every() -> u64 { 6 }
fn d_t_runs() -> usize { 6 }
fn d_t_gap() -> f64 { 30.0 }
fn d_t_reg() -> f64 { 0.7 }
fn d_t_tol() -> f64 { 0.25 }
fn d_t_jit() -> f64 { 20.0 }
fn d_t_mdays() -> usize { 3 }
fn d_t_sdays() -> usize { 6 }
fn d_t_shits() -> usize { 12 }
fn d_t_sshare() -> f64 { 0.9 }
fn d_t_sfol() -> f64 { 0.1 }
fn d_t_hold() -> u64 { 168 }
fn d_attack() -> String {
    r"(?i)union(?:\s|/\*.*?\*/|\+|\(|%)+(?:all(?:\s|/\*.*?\*/|\+)+)?select\b|extractvalue\s*\(|updatexml\s*\(|\bsleep\s*\(\s*\d|benchmark\s*\(\s*\d|information_schema|load_file\s*\(|waitfor\s+delay|\b(?:and|or)\s+\d+\s*=\s*\d+\s*(?:--|#|$)|['\x22)]\s*(?:and|or)\s+['\x22(]?\w+['\x22]?\s*=|order\s+by\s+\d+\s*--|<script|javascript:|\bon(?:error|load)\s*=|\.\./\.\./|/etc/passwd|\$\{jndi:".into()
}
fn d_allow_file() -> String { "/etc/ai-interceptor/allow.list".into() }
fn d_deny_file() -> String { "/etc/ai-interceptor/deny.list".into() }
fn d_observe_file() -> String { "/etc/ai-interceptor/observe.list".into() }

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct ForestCfg {
    /// false = only report (report.json / forest.json), true = flagged addresses must pass the challenge
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_true")]
    pub act: bool,
    /// minutes of access log looked at
    #[serde(default = "d_f_win")]
    pub window_min: u64,
    /// addresses with fewer requests in the window are not scored
    #[serde(default = "d_f_min")]
    pub min_requests: usize,
    /// anomaly score from which an address is flagged (0.5 = average, 1 = extremely isolated)
    #[serde(default = "d_f_thr")]
    pub threshold: f64,
    /// never flag more than this share of the scored addresses in one round
    #[serde(default = "d_f_share")]
    pub max_share: f64,
    /// how long a flagged address has to pass the challenge
    #[serde(default = "d_f_hold")]
    pub hold_hours: u64,
    #[serde(default = "d_f_trees")]
    pub trees: usize,
    #[serde(default = "d_f_sample")]
    pub sample: usize,
}
impl Default for ForestCfg {
    fn default() -> Self {
        ForestCfg { enabled: true, act: true, window_min: d_f_win(), min_requests: d_f_min(), threshold: d_f_thr(), max_share: d_f_share(), hold_hours: d_f_hold(), trees: d_f_trees(), sample: d_f_sample() }
    }
}
fn d_f_win() -> u64 { 60 }
fn d_f_min() -> usize { 15 }
fn d_f_thr() -> f64 { 0.62 }
fn d_f_share() -> f64 { 0.02 }
fn d_f_hold() -> u64 { 6 }
fn d_f_trees() -> usize { 100 }
fn d_f_sample() -> usize { 256 }
fn d_ports() -> String { "80,443".into() }
fn d_err() -> usize { 40 }
fn d_hot() -> usize { 15 }

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
    }
    pub fn enforce(&self) -> bool {
        self.mode == "enforce"
    }
}
