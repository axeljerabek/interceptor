//! `ai-interceptor gate`: Apache RewriteMap program. One line in (request key), one word out.
//! Fail-open by design on internal errors (Apache answers empty when the program is gone) –
//! the watcher restores it within minutes and alerts.

use crate::config::Config;
use crate::engine::{now, Engine, Req, Verdict};
use crate::util::{append_line, mtime, rotate_if_big, take_queue, write_atomic};
use std::io::{BufRead, Write};

pub fn handle_commands(e: &mut Engine, cmds: Vec<String>) {
    let t = now();
    for c in cmds {
        let p: Vec<&str> = c.split_whitespace().collect();
        match p.as_slice() {
            ["ban", ip, w, reason @ ..] => {
                if let Ok(ip) = ip.split('/').next().unwrap_or("").parse() {
                    e.strike(&ip, &format!("watch:{}", reason.join(" ")), w.parse().unwrap_or(1), t);
                }
            }
            ["unban", cidr] => {
                e.unban(cidr);
            }
            ["suspect", ip, secs] => {
                if let (Ok(ip), Ok(s)) = (ip.parse(), secs.parse::<u64>()) {
                    e.set_suspect(&ip, t + s);
                }
            }
            ["suspect_net", ip, secs] => {
                if let (Ok(ip), Ok(s)) = (ip.parse(), secs.parse::<u64>()) {
                    e.set_suspect_net(&ip, t + s);
                }
            }
            ["hot", asn, secs] => {
                if let (Ok(a), Ok(s)) = (asn.parse(), secs.parse::<u64>()) {
                    e.set_hot_asn(a, t + s);
                }
            }
            _ => {}
        }
    }
}

pub fn run(cfg_path: &str) {
    let cfg = match Config::load(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ai-interceptor gate: {e} – answering ok to everything");
            passthrough();
            return;
        }
    };
    let state = cfg.state_dir.clone();
    let run_dir = cfg.run_dir.clone();
    let log_dir = cfg.log_dir.clone();
    let mut eng = Engine::new(cfg);
    let status_path = format!("{state}/status.json");
    let cmd_path = format!("{state}/commands.queue");
    let reload_flag = format!("{state}/reload");
    let kq = format!("{run_dir}/kernel.queue");
    let mut cfg_mtime = mtime(cfg_path);
    let mut reload_mtime = mtime(&reload_flag);
    let list_mtime = |e: &Engine| mtime(&e.cfg.allow_file) ^ (mtime(&e.cfg.deny_file) << 1) ^ (mtime(&e.cfg.observe_file) << 2) ^ (mtime(&format!("{}/observe_remote.list", e.cfg.state_dir)) << 3);
    let mut lists_mt = list_mtime(&eng);
    let mut last_status = 0u64;
    let mut last_save = now();
    let mut last_check = 0u64;
    let _ = write_atomic(&status_path, eng.status().to_string().as_bytes());

    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    let mut line = String::new();
    let mut input = stdin.lock();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let t = now();
        let key = line.trim_end_matches(['\n', '\r']);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let r = Req::parse_key(key);
            eng.decide(&r, t)
        }));
        let word = match res {
            Ok((v, _)) => {
                if eng.cfg.enforce() {
                    v.as_str()
                } else {
                    Verdict::Ok.as_str()
                }
            }
            Err(_) => "ok",
        };
        let _ = out.write_all(word.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();

        // housekeeping between requests (cheap checks only)
        if !eng.kernel_queue.is_empty() {
            for l in eng.kernel_queue.drain(..) {
                append_line(&kq, &l);
            }
        }
        if t - last_status >= 5 {
            last_status = t;
            let _ = write_atomic(&status_path, eng.status().to_string().as_bytes());
        }
        if t - last_check >= 10 {
            last_check = t;
            let cmds = take_queue(&cmd_path);
            if !cmds.is_empty() {
                handle_commands(&mut eng, cmds);
            }
            let cm = mtime(cfg_path);
            let rm = mtime(&reload_flag);
            if cm != cfg_mtime || rm != reload_mtime {
                cfg_mtime = cm;
                reload_mtime = rm;
                if let Ok(c) = Config::load(cfg_path) {
                    eng.save_bans();
                    eng = Engine::new(c);
                    lists_mt = list_mtime(&eng);
                    append_line(&format!("{log_dir}/events.log"), &format!("{{\"t\":{t},\"kind\":\"reload\"}}"));
                }
            }
            let lm = list_mtime(&eng);
            let exp = eng.manual_next_expiry();
            if lm != lists_mt || (exp > 0 && t >= exp) {
                lists_mt = lm;
                eng.reload_manual(t);
                append_line(&format!("{log_dir}/events.log"), &format!("{{\"t\":{t},\"kind\":\"reload\",\"what\":\"manual lists\"}}"));
            }
            let ev = format!("{log_dir}/events.log");
            if std::fs::metadata(&ev).map(|m| m.len() > 200 * 1024 * 1024).unwrap_or(false) {
                rotate_if_big(&ev, 200 * 1024 * 1024);
                eng.reopen_events();
            }
        }
        if eng.dirty_bans && t - last_save >= 30 {
            last_save = t;
            eng.save_bans();
        }
    }
    eng.save_bans();
}

/// Fallback when the configuration cannot be read: never block the site because of a typo.
fn passthrough() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for _ in stdin.lock().lines() {
        let _ = out.write_all(b"ok\n");
        let _ = out.flush();
    }
}
