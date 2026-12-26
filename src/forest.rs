//! Behaviour tracking with an Isolation Forest (Liu, Ting & Zhou 2008).
//!
//! The watcher reads the last hour of the access log, builds one behaviour vector per address
//! (tempo, regularity, assets, errors, variety of pages …) and lets an Isolation Forest find the
//! addresses that behave unlike everybody else. Nobody is banned for that alone: a flagged address
//! only has to pass the challenge (people click once, machines stay out). Trusted addresses
//! (allow lists, verified crawlers) and shared egress networks are never flagged.

use crate::config::Config;
use crate::engine::Engine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const FEATURES: [&str; 11] = [
    "log_requests", "asset_share", "page_variety", "error_share", "no_referer_share",
    "log_median_gap", "gap_irregularity", "query_share", "user_agents", "non_get_share", "path_depth",
];
const D: usize = FEATURES.len();

// ---------- the forest ----------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

enum Node {
    Split { f: usize, v: f64, l: usize, r: usize },
    Leaf { size: usize },
}

/// average path length of an unsuccessful search in a binary search tree of n points
fn c(n: usize) -> f64 {
    match n {
        0 | 1 => 0.0,
        2 => 1.0,
        _ => {
            let n = n as f64;
            2.0 * ((n - 1.0).ln() + 0.577_215_664_9) - 2.0 * (n - 1.0) / n
        }
    }
}

pub struct Forest {
    trees: Vec<Vec<Node>>,
    psi: usize,
}

impl Forest {
    pub fn fit(x: &[[f64; D]], trees: usize, psi: usize, seed: u64) -> Forest {
        let mut rng = Rng(seed | 1);
        let psi = psi.min(x.len()).max(2);
        let limit = (psi as f64).log2().ceil() as usize;
        let mut out = Vec::with_capacity(trees);
        for _ in 0..trees {
            // sample without replacement (partial Fisher–Yates)
            let mut idx: Vec<usize> = (0..x.len()).collect();
            for i in 0..psi {
                let j = i + rng.below(idx.len() - i);
                idx.swap(i, j);
            }
            idx.truncate(psi);
            let mut nodes = Vec::new();
            build(x, idx, 0, limit, &mut rng, &mut nodes);
            out.push(nodes);
        }
        Forest { trees: out, psi }
    }

    /// anomaly score 0..1 – above ~0.6 is unusual, near 0.5 or below is normal
    pub fn score(&self, p: &[f64; D]) -> f64 {
        let mut sum = 0.0;
        for t in &self.trees {
            let mut i = 0;
            let mut depth = 0.0;
            loop {
                match t[i] {
                    Node::Leaf { size } => {
                        sum += depth + c(size);
                        break;
                    }
                    Node::Split { f, v, l, r } => {
                        depth += 1.0;
                        i = if p[f] < v { l } else { r };
                    }
                }
            }
        }
        let e = sum / self.trees.len() as f64;
        2f64.powf(-e / c(self.psi))
    }
}

fn build(x: &[[f64; D]], idx: Vec<usize>, depth: usize, limit: usize, rng: &mut Rng, nodes: &mut Vec<Node>) -> usize {
    let me = nodes.len();
    nodes.push(Node::Leaf { size: idx.len() });
    if idx.len() <= 1 || depth >= limit {
        return me;
    }
    // pick a feature that still varies among these points
    let mut tries = 0;
    let (f, lo, hi) = loop {
        let f = rng.below(D);
        let (mut lo, mut hi) = (f64::MAX, f64::MIN);
        for &i in &idx {
            lo = lo.min(x[i][f]);
            hi = hi.max(x[i][f]);
        }
        if hi > lo {
            break (f, lo, hi);
        }
        tries += 1;
        if tries > 2 * D {
            return me; // all points identical
        }
    };
    let v = lo + rng.unit() * (hi - lo);
    let (li, ri): (Vec<usize>, Vec<usize>) = idx.into_iter().partition(|&i| x[i][f] < v);
    let l = build(x, li, depth + 1, limit, rng, nodes);
    let r = build(x, ri, depth + 1, limit, rng, nodes);
    nodes[me] = Node::Split { f, v, l, r };
    me
}

// ---------- behaviour from the access log ----------

#[derive(Default)]
struct Prof {
    times: Vec<i64>,
    req: usize,
    assets: usize,
    paths: HashSet<u64>,
    err: usize,
    nav: usize,
    nav_noref: usize,
    query: usize,
    uas: HashSet<u64>,
    non_get: usize,
    depth: usize,
    open: usize,
    ua: String,
}

fn month(m: &str) -> i64 {
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| *x == m).map(|p| p as i64 + 1).unwrap_or(1)
}

/// [26/Dec/2026:22:32:45 +0100] → seconds (only used for gaps and the window, so a rough calendar is fine)
fn stamp(s: &str) -> Option<i64> {
    let s = s.get(0..20)?;
    let d: i64 = s.get(0..2)?.parse().ok()?;
    let mo = month(s.get(3..6)?);
    let y: i64 = s.get(7..11)?.parse().ok()?;
    let h: i64 = s.get(12..14)?.parse().ok()?;
    let mi: i64 = s.get(15..17)?.parse().ok()?;
    let se: i64 = s.get(18..20)?.parse().ok()?;
    Some((((y * 372 + mo * 31 + d) * 24 + h) * 60 + mi) * 60 + se)
}

fn h64(s: &str) -> u64 {
    crate::crypto::fnv(&[s])
}

pub struct Scored {
    pub ip: String,
    pub score: f64,
    pub requests: usize,
    pub x: [f64; D],
    pub ua: String,
}

/// combined log format: ip - - [time] "METHOD path PROTO" status bytes "referer" "ua"
pub fn analyse(cfg: &Config, eng: &Engine, text: &str, window_secs: i64) -> (usize, Vec<Scored>) {
    let asset_re = regex::Regex::new(&cfg.asset_re).ok();
    let open_re = if cfg.open_paths_re.is_empty() { None } else { regex::Regex::new(&cfg.open_paths_re).ok() };
    let mut rows: Vec<(String, i64, &str, &str, &str, &str, &str)> = Vec::new();
    let mut newest = i64::MIN;
    for l in text.lines() {
        let q: Vec<&str> = l.split('"').collect();
        if q.len() < 6 {
            continue;
        }
        let ip = l.split(' ').next().unwrap_or("");
        let ts = l.split('[').nth(1).and_then(stamp).unwrap_or(0);
        let mut rq = q[1].split(' ');
        let method = rq.next().unwrap_or("");
        let path = rq.next().unwrap_or("");
        let status = q[2].split_whitespace().next().unwrap_or("");
        newest = newest.max(ts);
        rows.push((ip.to_string(), ts, method, path, status, q[3], q[5]));
    }
    let from = newest - window_secs;
    let mut prof: HashMap<String, Prof> = HashMap::new();
    for (ip, ts, method, path, status, referer, ua) in rows {
        if ts < from {
            continue;
        }
        let p = prof.entry(ip).or_default();
        p.req += 1;
        p.times.push(ts);
        let (pp, qs) = path.split_once('?').unwrap_or((path, ""));
        let asset = asset_re.as_ref().map(|r| r.is_match(pp)).unwrap_or(false);
        if asset {
            p.assets += 1;
        } else {
            p.nav += 1;
            if referer == "-" || referer.is_empty() {
                p.nav_noref += 1;
            }
        }
        if p.paths.len() < 4096 {
            p.paths.insert(h64(pp));
        }
        if status.starts_with('4') {
            p.err += 1;
        }
        if !qs.is_empty() {
            p.query += 1;
        }
        if p.uas.len() < 64 {
            p.uas.insert(h64(ua));
        }
        if method != "GET" && method != "HEAD" {
            p.non_get += 1;
        }
        p.depth += pp.matches('/').count().min(12);
        if open_re.as_ref().map(|r| r.is_match(pp)).unwrap_or(false) {
            p.open += 1;
        }
        if p.ua.is_empty() {
            p.ua = ua.to_string(); // full: the crawler check needs it
        }
    }
    let min = cfg.forest.min_requests.max(2);
    let mut keys = Vec::new();
    let mut x = Vec::new();
    let mut flaggable = Vec::new();
    for (ip, p) in prof.iter_mut() {
        if p.req < min {
            continue;
        }
        let parsed: Option<IpAddr> = ip.parse().ok();
        // app and API clients live on the open paths: never flagged, the gate would not challenge them there anyway
        let can_flag = p.open * 2 < p.req && parsed.map(|a| !eng.trusted(&a, &p.ua) && !eng.shared_net(&a)).unwrap_or(false);
        p.times.sort_unstable();
        let mut gaps: Vec<f64> = p.times.windows(2).map(|w| (w[1] - w[0]) as f64).collect();
        gaps.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = if gaps.is_empty() { 0.0 } else { gaps[gaps.len() / 2] };
        let mean = if gaps.is_empty() { 0.0 } else { gaps.iter().sum::<f64>() / gaps.len() as f64 };
        let sd = if gaps.len() < 2 { 0.0 } else { (gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64).sqrt() };
        let n = p.req as f64;
        let nav = p.nav.max(1) as f64;
        x.push([
            n.ln(),
            p.assets as f64 / n,
            p.paths.len() as f64 / n,
            p.err as f64 / n,
            p.nav_noref as f64 / nav,
            (med + 1.0).ln(),
            if mean > 0.0 { (sd / mean).min(5.0) } else { 0.0 },
            p.query as f64 / n,
            p.uas.len() as f64,
            p.non_get as f64 / n,
            p.depth as f64 / n,
        ]);
        keys.push(ip.clone());
        flaggable.push(can_flag);
    }
    let profiles = x.len();
    if profiles < 50 {
        return (profiles, Vec::new()); // too few to know what normal looks like
    }
    let forest = Forest::fit(&x, cfg.forest.trees.max(10), cfg.forest.sample.max(32), 0x9e37_79b9_7f4a_7c15 ^ newest as u64);
    let mut out: Vec<Scored> = x
        .iter()
        .zip(keys)
        .zip(flaggable)
        .filter(|(_, f)| *f)
        .map(|((v, ip), _)| {
            let p = &prof[&ip];
            Scored { score: forest.score(v), requests: p.req, x: *v, ua: p.ua.chars().take(200).collect(), ip }
        })
        .collect();
    out.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap());
    (profiles, out)
}

/// pick the addresses to challenge: above the threshold and within the top share
pub fn pick<'a>(cfg: &Config, profiles: usize, scored: &'a [Scored]) -> Vec<&'a Scored> {
    let cap = ((profiles as f64 * cfg.forest.max_share).ceil() as usize).max(1);
    scored.iter().filter(|s| s.score >= cfg.forest.threshold).take(cap).collect()
}

pub fn to_json(s: &Scored, flagged: bool) -> Value {
    let feats: serde_json::Map<String, Value> = FEATURES.iter().zip(s.x.iter()).map(|(k, v)| (k.to_string(), json!((v * 1000.0).round() / 1000.0))).collect();
    json!({"ip": s.ip, "score": (s.score * 1000.0).round() / 1000.0, "requests": s.requests, "flagged": flagged, "ua": s.ua, "features": feats})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_the_odd_one() {
        let mut rng = Rng(42);
        let mut x: Vec<[f64; D]> = (0..500).map(|_| {
            let mut v = [0.0; D];
            for f in v.iter_mut() { *f = 0.5 + rng.unit() * 0.1; }
            v
        }).collect();
        let mut odd = [0.5; D];
        odd[1] = 0.0; odd[3] = 0.9; odd[6] = 0.0;
        x.push(odd);
        let f = Forest::fit(&x, 100, 256, 7);
        let s_odd = f.score(&odd);
        let s_norm = f.score(&x[0]);
        assert!(s_odd > 0.65, "odd {s_odd}");
        assert!(s_norm < 0.55, "normal {s_norm}");
    }
}
