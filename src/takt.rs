//! Watchers ("Taktscanner"): programs that observe pages of a site over days – a competitor's monitor,
//! a change tracker, an agent waiting for new features. They rarely look like a scan: a few requests per visit,
//! a real browser name, changing addresses. Two traces that do not depend on the address or the user agent:
//!
//!   takt  – visits to the watched pages at regular intervals (e.g. every 60 min ± 25 %), on several days,
//!           per address and per network (IPv4 /24, IPv6 /48 → address rotation does not help)
//!   still – comes back on many days, requests (almost) only the watched pages and never loads anything
//!           afterwards (no CSS/JS/images within 2 minutes) – random timing does not help either
//!
//! Runs in the watcher every few hours over the rotated access logs (.gz via zcat). Flagged addresses and
//! networks must pass the challenge (people click once); trusted addresses and verified crawlers are skipped.

use crate::config::Config;
use crate::engine::Engine;
use crate::nets::{ip_key, net_key};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;

#[derive(Default)]
struct Series {
    hits: Vec<(i64, bool)>, // time, followed by an asset load
    navs: u32,              // page views since the first watched hit
    ips: HashSet<u128>,
    ua: String,
    sample_ip: String,
}

pub struct Cand {
    pub key: String,
    pub net: bool,
    pub trace: &'static str,
    pub runs: usize,
    pub gap_min: f64,
    pub regular: f64,
    pub days: usize,
    pub watched_share: f64,
    pub followed_share: f64,
    pub ips: usize,
    pub ua: String,
    pub sample_ip: String,
}

fn files(base: &str, days: usize) -> Vec<String> {
    let mut v = Vec::new();
    for i in (1..=days).rev() {
        for f in [format!("{base}.{i}.gz"), format!("{base}.{i}")] {
            if std::path::Path::new(&f).exists() {
                v.push(f);
                break;
            }
        }
    }
    v.push(base.to_string());
    v
}

fn open(path: &str) -> Option<Box<dyn BufRead>> {
    if path.ends_with(".gz") {
        let child = std::process::Command::new("zcat").arg(path).stdout(std::process::Stdio::piped()).spawn().ok()?;
        Some(Box::new(BufReader::with_capacity(1 << 20, child.stdout?)))
    } else {
        Some(Box::new(BufReader::with_capacity(1 << 20, std::fs::File::open(path).ok()?)))
    }
}

fn stamp(s: &str) -> Option<i64> {
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let d: i64 = s.get(0..2)?.parse().ok()?;
    let mo = m.iter().position(|x| Some(*x) == s.get(3..6))? as i64;
    let y: i64 = s.get(7..11)?.parse().ok()?;
    let h: i64 = s.get(12..14)?.parse().ok()?;
    let mi: i64 = s.get(15..17)?.parse().ok()?;
    let se: i64 = s.get(18..20)?.parse().ok()?;
    // days from civil (proleptic Gregorian) – real calendar, gaps across month ends must be right
    let (yy, mm) = if mo < 2 { (y - 1, mo + 13) } else { (y, mo + 1) };
    let days = 365 * yy + yy / 4 - yy / 100 + yy / 400 + (153 * (mm - 3) + 2) / 5 + d;
    Some(((days * 24 + h) * 60 + mi) * 60 + se)
}

/// regular rhythm: (runs, median gap minutes, share of gaps within tolerance, distinct days)
fn rhythm(hits: &[(i64, bool)], tol: f64, jitter_min: f64) -> (usize, f64, f64, usize) {
    let mut runs: Vec<i64> = Vec::new();
    for &(t, _) in hits {
        if runs.last().map(|&l| t - l > 120).unwrap_or(true) {
            runs.push(t);
        }
    }
    let days: HashSet<i64> = runs.iter().map(|t| t / 86400).collect();
    if runs.len() < 3 {
        return (runs.len(), 0.0, 0.0, days.len());
    }
    let mut gaps: Vec<f64> = runs.windows(2).map(|w| (w[1] - w[0]) as f64 / 60.0).collect();
    let mut s = gaps.clone();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = s[s.len() / 2];
    // night pauses and missed beats: a gap that is a whole multiple of the beat still fits
    gaps.retain(|g| *g > 0.0);
    // a program keeps its beat to the minute, a person who comes back daily varies by hours:
    // allowed jitter is tol × beat, but never more than jitter_min minutes; at least half the gaps must be one beat
    let jit = (med * tol).min(jitter_min);
    let mut single = 0usize;
    let fit = gaps.iter().filter(|&&g| {
        let k = (g / med).round().max(1.0);
        let ok = k <= 3.0 && (g - k * med).abs() <= jit * k;
        if ok && k == 1.0 { single += 1; }
        ok
    }).count();
    let n = gaps.len().max(1) as f64;
    let reg = if (single as f64) < n * 0.5 { 0.0 } else { fit as f64 / n };
    (runs.len(), med, reg, days.len())
}

pub fn scan(cfg: &Config, eng: &Engine) -> (u64, Vec<Cand>) {
    let tc = &cfg.takt;
    let watch = match regex::Regex::new(&tc.watch_paths_re) { Ok(r) => r, Err(_) => return (0, Vec::new()) };
    let asset = regex::Regex::new(&cfg.asset_re).ok();
    let mut by_ip: HashMap<u128, Series> = HashMap::new();
    let mut by_net: HashMap<u128, Series> = HashMap::new();
    let mut last_watch: HashMap<u128, i64> = HashMap::new();
    let mut trusted_cache: HashMap<u128, bool> = HashMap::new();
    let mut lines = 0u64;
    for f in files(&cfg.access_log, tc.days) {
        let Some(mut r) = open(&f) else { continue };
        let mut buf = String::new();
        loop {
            buf.clear();
            match r.read_line(&mut buf) { Ok(0) | Err(_) => break, Ok(_) => {} }
            lines += 1;
            let l = buf.as_str();
            let q: Vec<&str> = l.splitn(7, '"').collect();
            if q.len() < 6 {
                continue;
            }
            let Some(ip) = l.split(' ').next().and_then(|s| s.parse::<IpAddr>().ok()) else { continue };
            let Some(ts) = l.split('[').nth(1).and_then(stamp) else { continue };
            let mut rq = q[1].split(' ');
            let method = rq.next().unwrap_or("");
            let path = rq.next().unwrap_or("").split('?').next().unwrap_or("");
            let k = ip_key(&ip);
            let is_asset = asset.as_ref().map(|a| a.is_match(path)).unwrap_or(false);
            if is_asset {
                if let Some(&w) = last_watch.get(&k) {
                    if ts - w <= 120 {
                        for s in [by_ip.get_mut(&k), by_net.get_mut(&net_key(&ip))].into_iter().flatten() {
                            if let Some(h) = s.hits.last_mut() {
                                h.1 = true;
                            }
                        }
                    }
                }
                continue;
            }
            if method != "GET" && method != "HEAD" {
                continue;
            }
            let watched = watch.is_match(path);
            if !watched && !by_ip.contains_key(&k) {
                continue;
            }
            let ua = q[5];
            if watched {
                let tr = *trusted_cache.entry(k).or_insert_with(|| eng.trusted(&ip, ua) || eng.shared_net(&ip));
                if tr {
                    continue;
                }
                last_watch.insert(k, ts);
            }
            for (map, key) in [(&mut by_ip, k), (&mut by_net, net_key(&ip))] {
                if !watched && !map.contains_key(&key) {
                    continue;
                }
                let s = map.entry(key).or_default();
                s.navs += 1;
                if watched {
                    s.hits.push((ts, false));
                    s.ips.insert(k);
                    if s.ua.is_empty() {
                        s.ua = ua.chars().take(160).collect();
                        s.sample_ip = ip.to_string();
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (net, map) in [(false, &by_ip), (true, &by_net)] {
        for s in map.values() {
            if s.hits.len() < tc.min_runs {
                continue;
            }
            if net && s.ips.len() < 2 {
                continue; // a network trace only matters when the addresses rotate
            }
            let mut hits = s.hits.clone();
            hits.sort_by_key(|h| h.0);
            let (runs, gap, reg, days) = rhythm(&hits, tc.tolerance, tc.jitter_min);
            let watched_share = hits.len() as f64 / s.navs.max(1) as f64;
            let followed = hits.iter().filter(|h| h.1).count() as f64 / hits.len() as f64;
            let trace = if runs >= tc.min_runs && gap >= tc.min_gap_min && reg >= tc.min_regular && days >= tc.min_days {
                "takt"
            } else if days >= tc.still_days && hits.len() >= tc.still_hits && watched_share >= tc.still_share && followed <= tc.still_followed {
                "still"
            } else {
                continue;
            };
            out.push(Cand {
                key: if net { format!("net:{}", s.sample_ip) } else { s.sample_ip.clone() },
                net, trace, runs, gap_min: gap, regular: reg, days, watched_share, followed_share: followed,
                ips: s.ips.len(), ua: s.ua.clone(), sample_ip: s.sample_ip.clone(),
            });
        }
    }
    out.sort_by(|a, b| b.days.cmp(&a.days).then(b.runs.cmp(&a.runs)));
    (lines, out)
}

pub fn to_json(c: &Cand) -> Value {
    json!({"key": c.key, "net": c.net, "trace": c.trace, "runs": c.runs, "gap_min": (c.gap_min * 10.0).round() / 10.0,
           "regular": (c.regular * 100.0).round() / 100.0, "days": c.days, "watched_share": (c.watched_share * 100.0).round() / 100.0,
           "followed_share": (c.followed_share * 100.0).round() / 100.0, "addresses": c.ips, "ua": c.ua, "sample_ip": c.sample_ip})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn beat() {
        // every 60 min for 4 days, one missed beat and a night pause
        let mut h = Vec::new();
        let mut t = 0i64;
        for i in 0..96 {
            if i % 24 >= 20 || i == 30 { t += 3600; continue; }
            h.push((t, false));
            t += 3600 + (i % 3) as i64 * 60;
        }
        let (runs, gap, reg, days) = rhythm(&h, 0.25, 20.0);
        assert!(runs > 60 && (55.0..70.0).contains(&gap) && reg > 0.9 && days >= 4, "{runs} {gap} {reg} {days}");
    }
    #[test]
    fn stamps() {
        let a = stamp("31/Dec/2026:23:00:00 +0100").unwrap();
        let b = stamp("01/Jan/2027:00:00:00 +0100").unwrap();
        assert_eq!(b - a, 3600);
    }
}
