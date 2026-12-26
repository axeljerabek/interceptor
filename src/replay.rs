//! `ai-interceptor replay <access.log>`: runs a combined-format log through the engine (shadow)
//! and prints what would have happened. Use it before switching to enforce.

use crate::config::Config;
use crate::engine::{Engine, Req, Verdict};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::BufRead;

fn month(m: &str) -> u32 {
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| *x == m).map(|p| p as u32 + 1).unwrap_or(1)
}

/// "26/Dec/2026:21:00:19 +0100" → unix
fn parse_time(s: &str) -> u64 {
    let (dt, tz) = s.split_once(' ').unwrap_or((s, "+0000"));
    let p: Vec<&str> = dt.split(['/', ':']).collect();
    if p.len() < 6 {
        return 0;
    }
    let (d, mo, y): (i64, u32, i64) = (p[0].parse().unwrap_or(1), month(p[1]), p[2].parse().unwrap_or(1970));
    let (h, mi, se): (i64, i64, i64) = (p[3].parse().unwrap_or(0), p[4].parse().unwrap_or(0), p[5].parse().unwrap_or(0));
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let off = {
        let sign = if tz.starts_with('-') { -1 } else { 1 };
        let n: i64 = tz.trim_start_matches(['+', '-']).parse().unwrap_or(0);
        sign * ((n / 100) * 3600 + (n % 100) * 60)
    };
    (days * 86400 + h * 3600 + mi * 60 + se - off).max(0) as u64
}

pub fn run(mut cfg: Config, path: &str, assume_cookie: bool, debug_ip: Option<String>) {
    cfg.mode = "shadow".into();
    cfg.log_dir = format!("{}/replay", cfg.state_dir);
    let _ = std::fs::create_dir_all(&cfg.log_dir);
    let _ = std::fs::remove_file(format!("{}/events.log", cfg.log_dir));
    let mut eng = Engine::new(cfg);
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{path}: {e}");
            return;
        }
    };
    let mut verdicts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut reasons: HashMap<String, u64> = HashMap::new();
    let mut ips: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let mut ua_denied: HashMap<String, u64> = HashMap::new();
    let mut bot_ok: HashMap<String, u64> = HashMap::new();
    let mut n = 0u64;
    let mut asset_seen: HashSet<String> = HashSet::new();
    let mut solved: HashSet<String> = HashSet::new();
    let pass_cookie = make_pass(&eng);
    let page_like = regex::Regex::new(r"^/[^.]*$|^/[^/]+\.php$").unwrap();
    let xhr_like = regex::Regex::new(r"(_api|_wx|_ping|_track|_tile|_data|_json|vg_api|hw_ping|sx)\.php$|^/api/|^/sw\.js$").unwrap();
    for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
        let q: Vec<&str> = line.split('"').collect();
        if q.len() < 6 {
            continue;
        }
        let head = q[0];
        let ip = head.split(' ').next().unwrap_or("").to_string();
        let ts = head.split('[').nth(1).and_then(|s| s.split(']').next()).map(parse_time).unwrap_or(0);
        let mut it = q[1].split(' ');
        let method = it.next().unwrap_or("").to_string();
        let target = it.next().unwrap_or("/");
        let (p, qs) = target.split_once('?').unwrap_or((target, ""));
        let path_s = p.to_string();
        let is_xhr = xhr_like.is_match(&path_s) || (!page_like.is_match(&path_s));
        let cookie = if solved.contains(&ip) { pass_cookie.clone() } else if assume_cookie { "replay=1".into() } else { String::new() };
        let r = Req {
            sec_fetch_mode: if is_xhr { "cors".into() } else { String::new() },
            ip: ip.clone(),
            method,
            path: p.to_string(),
            query: qs.to_string(),
            ua: q[5].to_string(),
            cookie,
            referer: q[3].to_string(),
            has_headers: false,
            ..Default::default()
        };
        let (v, why) = eng.decide(&r, ts);
        n += 1;
        if xhr_like.is_match(&path_s) || path_s.starts_with("/assets/") || path_s.ends_with(".css") || path_s.ends_with(".js") {
            asset_seen.insert(ip.clone());
        }
        // a human solves the challenge: whoever also loads assets/scripts counts as human
        if v == Verdict::Chal && asset_seen.contains(&ip) && !pass_cookie.is_empty() {
            solved.insert(ip.clone());
        }
        if let Some(dbg) = &debug_ip {
            if dbg == &ip {
                println!("DBG {} {} {} {}", v.as_str(), why, r.method, r.path);
            }
        }
        *verdicts.entry(v.as_str()).or_default() += 1;
        *reasons.entry(format!("{}:{}", v.as_str(), why)).or_default() += 1;
        ips.entry(v.as_str()).or_default().insert(ip);
        if v != Verdict::Ok {
            *ua_denied.entry(r.ua.chars().take(110).collect()).or_default() += 1;
        } else if let Some(b) = why.strip_prefix("bot:") {
            *bot_ok.entry(b.to_string()).or_default() += 1;
        }
    }
    println!("requests: {n}");
    for (v, c) in &verdicts {
        println!("  {v:5} {c:8}  ({} addresses)", ips.get(v).map(|s| s.len()).unwrap_or(0));
    }
    let mut r: Vec<_> = reasons.into_iter().collect();
    r.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\nreasons:");
    for (k, c) in r.iter().take(40) {
        println!("  {c:8}  {k}");
    }
    let mut b: Vec<_> = bot_ok.into_iter().collect();
    b.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\nverified crawlers let in:");
    for (k, c) in &b {
        println!("  {c:8}  {k}");
    }
    let mut u: Vec<_> = ua_denied.into_iter().collect();
    u.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\ntop User-Agents not let through:");
    for (k, c) in u.iter().take(40) {
        println!("  {c:8}  {k}");
    }
    println!("\nbans: {}", eng.bans.len());
    println!("simulated humans who solved a challenge: {}", solved.len());
}

fn make_pass(e: &Engine) -> String {
    let (name, key) = match (&e.cfg.pass_cookie, e.pass_key_bytes()) {
        (Some(p), k) if !k.is_empty() => (p.name.clone(), k),
        _ => return String::new(),
    };
    let exp = (crate::engine::now() + 7 * 86400).to_string();
    format!("{name}={exp}.{}", crate::crypto::hex(&crate::crypto::hmac_sha256(&key, exp.as_bytes())))
}
