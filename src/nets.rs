//! IP networks: CIDR sets (published crawler ranges, allow lists) and an IP→ASN table.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Default, Clone)]
pub struct NetSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

pub fn ip_u128(ip: &IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(a) => (true, u32::from(*a) as u128),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                (true, u32::from(v4) as u128)
            } else {
                (false, u128::from(*a))
            }
        }
    }
}

impl NetSet {
    pub fn add_cidr(&mut self, s: &str) -> bool {
        let s = s.trim();
        if s.is_empty() {
            return false;
        }
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, l.parse::<u32>().ok()),
            None => (s, None),
        };
        let ip: IpAddr = match addr.parse() {
            Ok(i) => i,
            Err(_) => return false,
        };
        match ip {
            IpAddr::V4(a) => {
                let l = len.unwrap_or(32).min(32);
                let base = u32::from(a);
                let mask: u32 = if l == 0 { 0 } else { u32::MAX << (32 - l) };
                let start = base & mask;
                self.v4.push((start, start | !mask));
            }
            IpAddr::V6(a) => {
                let l = len.unwrap_or(128).min(128);
                let base = u128::from(a);
                let mask: u128 = if l == 0 { 0 } else { u128::MAX << (128 - l) };
                let start = base & mask;
                self.v6.push((start, start | !mask));
            }
        }
        true
    }

    pub fn finish(&mut self) {
        fn merge<T: Ord + Copy>(v: &mut Vec<(T, T)>, next: impl Fn(T) -> Option<T>) {
            v.sort();
            let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
            for &(s, e) in v.iter() {
                if let Some(last) = out.last_mut() {
                    let adj = next(last.1).map(|n| s <= n).unwrap_or(true);
                    if s <= last.1 || adj {
                        if e > last.1 {
                            last.1 = e;
                        }
                        continue;
                    }
                }
                out.push((s, e));
            }
            *v = out;
        }
        merge(&mut self.v4, |x: u32| x.checked_add(1));
        merge(&mut self.v6, |x: u128| x.checked_add(1));
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let (is4, n) = ip_u128(ip);
        if is4 {
            let n = n as u32;
            let i = self.v4.partition_point(|r| r.0 <= n);
            i > 0 && self.v4[i - 1].1 >= n
        } else {
            let i = self.v6.partition_point(|r| r.0 <= n);
            i > 0 && self.v6[i - 1].1 >= n
        }
    }

    /// Reads a published range list. Understands the common JSON format
    /// {"prefixes":[{"ipv4Prefix":"…"},{"ipv6Prefix":"…"}]} and plain text (one CIDR per line).
    pub fn load_list_text(&mut self, text: &str) -> usize {
        let mut n = 0;
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            if let Some(arr) = v.get("prefixes").and_then(|p| p.as_array()) {
                for p in arr {
                    for k in ["ipv4Prefix", "ipv6Prefix", "ip_prefix", "ipv6_prefix", "prefix"] {
                        if let Some(s) = p.get(k).and_then(|x| x.as_str()) {
                            if self.add_cidr(s) {
                                n += 1;
                            }
                        }
                    }
                }
                return n;
            }
        }
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if !l.is_empty() && self.add_cidr(l) {
                n += 1;
            }
        }
        n
    }
}

/// IP → ASN from a CSV with lines "start,end,asn[,name]" (DB-IP ASN Lite format, CC BY 4.0).
#[derive(Default)]
pub struct AsnTable {
    v4: Vec<(u32, u32, u32)>,
    v6: Vec<(u128, u128, u32)>,
    pub names: HashMap<u32, String>,
}

impl AsnTable {
    pub fn load_csv(path: &str) -> Option<AsnTable> {
        let text = std::fs::read_to_string(path).ok()?;
        let mut t = AsnTable::default();
        for line in text.lines() {
            let mut it = line.splitn(4, ',');
            let (a, b, c) = match (it.next(), it.next(), it.next()) {
                (Some(a), Some(b), Some(c)) => (a, b, c),
                _ => continue,
            };
            let asn: u32 = match c.trim().parse() {
                Ok(x) => x,
                Err(_) => continue,
            };
            let (sa, sb): (IpAddr, IpAddr) = match (a.parse(), b.parse()) {
                (Ok(x), Ok(y)) => (x, y),
                _ => continue,
            };
            match (sa, sb) {
                (IpAddr::V4(x), IpAddr::V4(y)) => t.v4.push((u32::from(x), u32::from(y), asn)),
                (IpAddr::V6(x), IpAddr::V6(y)) => t.v6.push((u128::from(x), u128::from(y), asn)),
                _ => {}
            }
            if let Some(name) = it.next() {
                if !t.names.contains_key(&asn) {
                    t.names.insert(asn, name.trim().trim_matches('"').chars().take(60).collect());
                }
            }
        }
        t.v4.sort();
        t.v6.sort();
        if t.v4.is_empty() {
            return None;
        }
        Some(t)
    }

    pub fn lookup(&self, ip: &IpAddr) -> u32 {
        let (is4, n) = ip_u128(ip);
        if is4 {
            let n = n as u32;
            let i = self.v4.partition_point(|r| r.0 <= n);
            if i > 0 && self.v4[i - 1].1 >= n {
                return self.v4[i - 1].2;
            }
        } else {
            let i = self.v6.partition_point(|r| r.0 <= n);
            if i > 0 && self.v6[i - 1].1 >= n {
                return self.v6[i - 1].2;
            }
        }
        0
    }

    pub fn ranges(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

/// Key for one visitor network: IPv4 /32, IPv6 /64.
pub fn ip_key(ip: &IpAddr) -> u128 {
    let (is4, n) = ip_u128(ip);
    if is4 {
        n | (1u128 << 127)
    } else {
        n & (u128::MAX << 64)
    }
}

/// Wider key for swarm counting: IPv4 /24, IPv6 /48.
pub fn net_key(ip: &IpAddr) -> u128 {
    let (is4, n) = ip_u128(ip);
    if is4 {
        (n & 0xffff_ff00) | (1u128 << 127)
    } else {
        n & (u128::MAX << 80)
    }
}

/// CIDR string for a ban of this visitor key.
pub fn ban_cidr(ip: &IpAddr) -> String {
    let (is4, n) = ip_u128(ip);
    if is4 {
        format!("{}/32", std::net::Ipv4Addr::from(n as u32))
    } else {
        format!("{}/64", std::net::Ipv6Addr::from(n & (u128::MAX << 64)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sets() {
        let mut s = NetSet::default();
        s.add_cidr("66.249.64.0/19");
        s.add_cidr("2001:4860::/32");
        s.add_cidr("10.0.0.1");
        s.finish();
        assert!(s.contains(&"66.249.79.1".parse().unwrap()));
        assert!(!s.contains(&"66.249.96.1".parse().unwrap()));
        assert!(s.contains(&"2001:4860:4801:10::5".parse().unwrap()));
        assert!(s.contains(&"10.0.0.1".parse().unwrap()));
        assert!(!s.contains(&"10.0.0.2".parse().unwrap()));
    }
}
