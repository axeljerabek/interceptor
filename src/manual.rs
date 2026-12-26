//! Manual allow and deny lists, edited by the operator (or with `ai-interceptor allow|deny add …`).
//!
//! One entry per line, the gate picks changes up within 10 seconds:
//!   203.0.113.7                       single address
//!   198.51.100.0/24                   network
//!   asn:64500                         a whole network operator
//!   ua:SomeAgent/\d                   User-Agent regex
//!   … until=2027-01-31                optional expiry (UTC day, inclusive)
//!   # comment                         anything after # is a note
//!
//! allow beats everything (bans, rules, brakes). deny comes right after allow and is never undone by a crawler claim.

use crate::nets::NetSet;
use regex::Regex;
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Default)]
pub struct ManualList {
    nets: NetSet,
    asns: HashSet<u32>,
    uas: Vec<Regex>,
    pub entries: usize,
    /// earliest future expiry – the gate reloads then
    pub next_expiry: u64,
}

/// days since 1970 for YYYY-MM-DD (civil-from-days inverse, no time crate)
fn day_number(s: &str) -> Option<u64> {
    let p: Vec<i64> = s.split('-').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 3 || !(1..=12).contains(&p[1]) || !(1..=31).contains(&p[2]) {
        return None;
    }
    let (y, m, d) = (if p[1] <= 2 { p[0] - 1 } else { p[0] }, p[1], p[2]);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    if days < 0 { None } else { Some(days as u64) }
}

/// parse one line → (entry, expiry second or 0). None for comments / empty lines.
pub fn parse_line(line: &str) -> Option<(String, u64)> {
    let l = line.split('#').next().unwrap_or("").trim();
    if l.is_empty() {
        return None;
    }
    let mut entry = String::new();
    let mut until = 0u64;
    for tok in l.split_whitespace() {
        if let Some(d) = tok.strip_prefix("until=") {
            until = day_number(d).map(|n| (n + 1) * 86400).unwrap_or(0);
        } else if entry.is_empty() {
            entry = tok.to_string();
        }
    }
    if entry.is_empty() { None } else { Some((entry, until)) }
}

impl ManualList {
    pub fn load(path: &str, t: u64) -> ManualList {
        Self::load_many(&[path], t)
    }

    pub fn load_many(paths: &[&str], t: u64) -> ManualList {
        let mut m = ManualList::default();
        let text: String = paths.iter().map(|p| std::fs::read_to_string(p).unwrap_or_default() + "\n").collect();
        for line in text.lines() {
            let Some((e, until)) = parse_line(line) else { continue };
            if until != 0 && until <= t {
                continue; // expired
            }
            let ok = if let Some(a) = e.strip_prefix("asn:").or_else(|| e.strip_prefix("AS")) {
                a.parse().map(|n| m.asns.insert(n)).is_ok()
            } else if let Some(r) = e.strip_prefix("ua:") {
                Regex::new(r).map(|r| m.uas.push(r)).is_ok()
            } else {
                m.nets.add_cidr(&e)
            };
            if ok {
                m.entries += 1;
                if until != 0 && (m.next_expiry == 0 || until < m.next_expiry) {
                    m.next_expiry = until;
                }
            }
        }
        m.nets.finish();
        m
    }

    pub fn matches(&self, ip: &IpAddr, asn: u32, ua: &str) -> bool {
        self.entries > 0 && (self.nets.contains(ip) || (asn != 0 && self.asns.contains(&asn)) || self.uas.iter().any(|r| r.is_match(ua)))
    }
}

/// CLI: ai-interceptor allow|deny add ENTRY [until=YYYY-MM-DD] [note …] · rm ENTRY · ls
pub fn cli(path: &str, args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("ls");
    let text = std::fs::read_to_string(path).unwrap_or_default();
    match sub {
        "add" => {
            let Some(entry) = args.get(1) else { eprintln!("add needs an entry"); return };
            let check = format!("{entry}");
            let valid = if let Some(r) = check.strip_prefix("ua:") { Regex::new(r).is_ok() }
                else if let Some(a) = check.strip_prefix("asn:") { a.parse::<u32>().is_ok() }
                else { NetSet::default().add_cidr(&check) };
            if !valid {
                eprintln!("not an address, network, asn:N or ua:REGEX: {entry}");
                std::process::exit(2);
            }
            let mut until = String::new();
            let mut note = Vec::new();
            for a in &args[2..] {
                if a.starts_with("until=") { until = format!(" {a}"); } else { note.push(a.as_str()); }
            }
            let day = crate::engine::now() / 86400;
            let mut line = format!("{entry}{until}  # {}", civil(day));
            if !note.is_empty() {
                line.push_str(&format!(" {}", note.join(" ")));
            }
            let mut out = text.clone();
            if !out.is_empty() && !out.ends_with('\n') { out.push('\n'); }
            out.push_str(&line);
            out.push('\n');
            write(path, &out);
            println!("added: {line}");
        }
        "rm" => {
            let Some(entry) = args.get(1) else { eprintln!("rm needs an entry"); return };
            let mut n = 0;
            let kept: Vec<&str> = text.lines().filter(|l| {
                let hit = parse_line(l).map(|(e, _)| &e == entry).unwrap_or(false);
                if hit { n += 1; }
                !hit
            }).collect();
            write(path, &(kept.join("\n") + "\n"));
            println!("removed {n} line(s)");
        }
        _ => {
            let t = crate::engine::now();
            for l in text.lines() {
                if let Some((_, u)) = parse_line(l) {
                    println!("{}{l}", if u != 0 && u <= t { "(expired) " } else { "" });
                }
            }
        }
    }
}

fn write(path: &str, s: &str) {
    if let Err(e) = crate::util::write_atomic(path, s.as_bytes()) {
        eprintln!("{path}: {e}");
        std::process::exit(1);
    }
}

/// YYYY-MM-DD for a day number
pub fn civil(z: u64) -> String {
    let z = z as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates() {
        assert_eq!(civil(day_number("2027-01-31").unwrap()), "2027-01-31");
        assert_eq!(civil(day_number("2024-02-29").unwrap()), "2024-02-29");
    }
    #[test]
    fn lines() {
        assert_eq!(parse_line("  # x"), None);
        assert_eq!(parse_line("1.2.3.4 until=1970-01-01 # n").unwrap().1, 86400);
        let dir = std::env::temp_dir().join(format!("aii-ml-{}", std::process::id()));
        std::fs::write(&dir, "198.51.100.0/24\nasn:64500\nua:EvilBot\n203.0.113.1 until=2000-01-01\n").unwrap();
        let m = ManualList::load(dir.to_str().unwrap(), 2_000_000_000);
        assert_eq!(m.entries, 3);
        assert!(m.matches(&"198.51.100.9".parse().unwrap(), 0, ""));
        assert!(m.matches(&"192.0.2.1".parse().unwrap(), 64500, ""));
        assert!(m.matches(&"192.0.2.1".parse().unwrap(), 0, "x EvilBot y"));
        assert!(!m.matches(&"203.0.113.1".parse().unwrap(), 0, ""));
        let _ = std::fs::remove_file(dir);
    }
}
