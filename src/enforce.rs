//! `ai-interceptor enforce`: root service. Turns hard bans into kernel firewall drops (ipset + iptables),
//! so repeat offenders do not even reach Apache. Bans expire by themselves (ipset timeout).

use crate::config::Config;
use crate::engine::{now, Ban};
use crate::util::{run, take_queue};

const SET4: &str = "aii4";
const SET6: &str = "aii6";

fn ensure(cfg: &Config) {
    let _ = run("ipset", &["create", SET4, "hash:net", "family", "inet", "timeout", "0", "maxelem", "262144", "-exist"]);
    let _ = run("ipset", &["create", SET6, "hash:net", "family", "inet6", "timeout", "0", "maxelem", "262144", "-exist"]);
    for (bin, set) in [("iptables", SET4), ("ip6tables", SET6)] {
        let rule = ["INPUT", "-p", "tcp", "-m", "multiport", "--dports", cfg.kernel_ports.as_str(), "-m", "set", "--match-set", set, "src", "-j", "DROP"];
        let mut check = vec!["-C"];
        check.extend_from_slice(&rule);
        if !run(bin, &check).0 {
            let mut ins = vec!["-I"];
            ins.push(rule[0]);
            ins.push("1");
            ins.extend_from_slice(&rule[1..]);
            let (ok, msg) = run(bin, &ins);
            if !ok {
                eprintln!("ai-interceptor enforce: {bin}: {msg}");
            }
        }
    }
}

fn apply(line: &str) {
    let p: Vec<&str> = line.split_whitespace().collect();
    match p.as_slice() {
        ["add", cidr, secs] => {
            let set = if cidr.contains(':') { SET6 } else { SET4 };
            let secs = secs.parse::<u64>().unwrap_or(3600).clamp(60, 2_000_000).to_string();
            let (ok, msg) = run("ipset", &["add", set, cidr, "timeout", &secs, "-exist"]);
            if !ok {
                eprintln!("ai-interceptor enforce: add {cidr}: {msg}");
            }
        }
        ["del", cidr] => {
            let set = if cidr.contains(':') { SET6 } else { SET4 };
            let _ = run("ipset", &["del", set, cidr, "-exist"]);
        }
        _ => {}
    }
}

pub fn run_service(cfg_path: &str, flush: bool) {
    let cfg = match Config::load(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    if flush {
        let _ = run("ipset", &["flush", SET4]);
        let _ = run("ipset", &["flush", SET6]);
        println!("kernel bans flushed");
        return;
    }
    ensure(&cfg);
    // restore active hard bans after a reboot
    if cfg.enforce() {
        if let Ok(text) = std::fs::read_to_string(format!("{}/bans.json", cfg.state_dir)) {
            if let Ok(list) = serde_json::from_str::<Vec<Ban>>(&text) {
                let t = now();
                for b in list.iter().filter(|b| b.until > t && b.strikes >= cfg.limits.kernel_strikes) {
                    apply(&format!("add {} {}", b.cidr, b.until - t));
                }
            }
        }
    }
    let q = format!("{}/kernel.queue", cfg.run_dir);
    let mut last_ensure = now();
    loop {
        for l in take_queue(&q) {
            apply(&l);
        }
        if now() - last_ensure > 300 {
            ensure(&cfg);
            last_ensure = now();
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
}
