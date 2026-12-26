//! `ai-interceptor watch`: the guard agent. Runs every 2 minutes (systemd timer):
//!  - is the gate alive? if not: graceful Apache reload (restarts the RewriteMap program) + alert
//!  - is the firewall service running? if not: restart
//!  - reads the access log since the last round: error storms → strike
//!  - reads the gate events: networks (ASN) with many denied addresses → treated as cloud for 6 h
//!  - brake level, swarms, ban waves → mail (rate limited) and report (JSON, optionally pushed)

use crate::config::Config;
use crate::engine::now;
use crate::util::{append_line, mtime, run, write_atomic};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

fn load_state(p: &str) -> Value {
    std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(json!({}))
}

fn read_from(path: &str, off: u64, max: u64) -> (String, u64) {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return (String::new(), off),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = if off > len { 0 } else { off }; // rotated → from the start
    let start = if len - start > max { len - max } else { start };
    let _ = f.seek(SeekFrom::Start(start));
    let mut buf = Vec::new();
    let _ = f.take(max).read_to_end(&mut buf);
    (String::from_utf8_lossy(&buf).into_owned(), start + buf.len() as u64)
}

fn mail(cfg: &Config, subject: &str, body: &str) {
    if cfg.alert.mail_to.is_empty() {
        return;
    }
    let from = if cfg.alert.mail_from.is_empty() { "ai-interceptor@localhost".to_string() } else { cfg.alert.mail_from.clone() };
    let msg = format!("From: {from}\nTo: {}\nSubject: {subject}\nContent-Type: text/plain; charset=utf-8\n\n{body}\n", cfg.alert.mail_to);
    if let Ok(mut child) = std::process::Command::new("/usr/sbin/sendmail").args(["-t", "-oi"]).stdin(std::process::Stdio::piped()).spawn() {
        use std::io::Write;
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(msg.as_bytes());
        }
        let _ = child.wait();
    }
}

pub fn run_once(cfg: &Config, cfg_path: &str, quiet: bool) -> Value {
    let t = now();
    let st_path = format!("{}/watch_state.json", cfg.state_dir);
    let mut st = load_state(&st_path);
    let mut actions: Vec<String> = Vec::new();
    let mut alerts: Vec<(String, String)> = Vec::new();
    let cmd_q = format!("{}/commands.queue", cfg.state_dir);

    // 1. gate alive?
    let status = load_state(&format!("{}/status.json", cfg.state_dir));
    let age = t.saturating_sub(status.get("ts").and_then(|x| x.as_u64()).unwrap_or(0));
    let gate_ok = age < 180;
    if !gate_ok {
        let last_heal = st.get("last_heal").and_then(|x| x.as_u64()).unwrap_or(0);
        if t - last_heal > 900 {
            let (ok, msg) = run("systemctl", &["reload", "apache2"]);
            actions.push(format!("gate silent for {age}s → apache reload ({})", if ok { "ok" } else { msg.trim() }));
            st["last_heal"] = json!(t);
        }
        alerts.push(("gate".into(), format!("Prüfstelle seit {age} s ohne Lebenszeichen. Apache neu geladen.")));
    }

    // 2. firewall service
    let (active, _) = run("systemctl", &["is-active", "--quiet", "ai-interceptor-enforce"]);
    if !active && cfg.enforce() {
        let _ = run("systemctl", &["restart", "ai-interceptor-enforce"]);
        actions.push("firewall service restarted".into());
        alerts.push(("enforce".into(), "Firewall-Dienst lief nicht und wurde neu gestartet.".into()));
    }

    // 2b. dynamic allow list (office/home behind a dynamic-DNS name)
    if !cfg.allow_dns.is_empty() {
        use std::net::ToSocketAddrs;
        let mut nets: Vec<String> = Vec::new();
        for h in &cfg.allow_dns {
            if let Ok(addrs) = format!("{h}:443").to_socket_addrs() {
                for a in addrs {
                    let ip = a.ip();
                    nets.push(match ip {
                        std::net::IpAddr::V4(v) => format!("{v}/32"),
                        std::net::IpAddr::V6(v) => {
                            let n = u128::from(v) & (u128::MAX << 72);
                            format!("{}/56", std::net::Ipv6Addr::from(n))
                        }
                    });
                }
            }
        }
        nets.sort();
        nets.dedup();
        let p = format!("{}/allow_dynamic.txt", cfg.state_dir);
        let new = nets.join("\n");
        if !nets.is_empty() && std::fs::read_to_string(&p).unwrap_or_default().trim() != new.trim() {
            let _ = write_atomic(&p, new.as_bytes());
            let _ = write_atomic(&format!("{}/reload", cfg.state_dir), t.to_string().as_bytes());
            actions.push(format!("allow list updated: {}", nets.join(", ")));
        }
    }

    // 3. lists fresh?
    let newest = cfg.lists.keys().map(|n| mtime(&format!("{}/lists/{n}.json", cfg.state_dir))).max().unwrap_or(0);
    if !cfg.lists.is_empty() && t.saturating_sub(newest) > 2 * 86400 {
        let rep = crate::lists::update(cfg);
        actions.push(format!("lists refreshed: {}", rep.join("; ")));
    }

    // 4. access log: error storms
    let mut storms = Vec::new();
    if !cfg.access_log.is_empty() {
        let off = st.get("log_off").and_then(|x| x.as_u64()).unwrap_or(u64::MAX);
        let (text, new_off) = read_from(&cfg.access_log, if off == u64::MAX { u64::MAX } else { off }, 64 * 1024 * 1024);
        if off != u64::MAX {
            let mut per: HashMap<&str, (usize, usize)> = HashMap::new();
            for l in text.lines() {
                let ip = l.split(' ').next().unwrap_or("");
                // combined: ... "REQ" STATUS SIZE ...
                let status = l.split('"').nth(2).and_then(|s| s.split_whitespace().next()).unwrap_or("");
                let e = per.entry(ip).or_default();
                e.0 += 1;
                if status.starts_with('4') {
                    e.1 += 1;
                }
            }
            for (ip, (n, e4)) in per {
                if e4 >= cfg.err_storm && e4 * 2 >= n {
                    storms.push(json!({"ip": ip, "requests": n, "errors": e4}));
                    append_line(&cmd_q, &format!("ban {ip} 1 err-storm {e4}/{n}"));
                }
            }
            if !storms.is_empty() {
                actions.push(format!("{} error storm(s) → strike", storms.len()));
            }
        }
        st["log_off"] = json!(new_off);
    }

    // 5. gate events since last round
    // observe list from the admin system
    let last_obs = st.get("last_observe").and_then(|x| x.as_u64()).unwrap_or(0);
    if !cfg.observe_url.is_empty() && t.saturating_sub(last_obs) >= 600 {
        st["last_observe"] = json!(t);
        let tok = std::fs::read_to_string(&cfg.observe_token_file).unwrap_or_default();
        let hdr = format!("X-AII-Token: {}", tok.trim());
        let (ok, body) = run("curl", &["-fsS", "--max-time", "20", "-A", "ai-interceptor-watch", "-H", hdr.as_str(), cfg.observe_url.as_str()]);
        if ok && body.starts_with("# ai-interceptor observe") {
            let clean: Vec<String> = body.lines().filter(|l| l.starts_with('#') || crate::manual::parse_line(l).is_some()).map(|l| l.to_string()).collect();
            let entries = clean.iter().filter(|l| !l.starts_with('#')).count();
            let p = format!("{}/observe_remote.list", cfg.state_dir);
            let old: Vec<String> = std::fs::read_to_string(&p).unwrap_or_default().lines().filter(|l| !l.starts_with('#')).map(|l| l.to_string()).collect();
            let new: Vec<String> = clean.iter().filter(|l| !l.starts_with('#')).cloned().collect();
            if old != new {
                let _ = write_atomic(&p, (clean.join("\n") + "\n").as_bytes());
                actions.push(format!("observe list from admin: {entries} entries"));
            }
        } else {
            alerts.push(("observe".into(), "Beobachtungsliste aus dem Admin nicht abrufbar – die alte bleibt in Kraft.".into()));
        }
    }

    // behaviour: Isolation Forest over the last hour of the access log
    let mut forest_rep = json!(null);
    if cfg.forest.enabled && !cfg.access_log.is_empty() {
        let (text, _) = read_from(&cfg.access_log, u64::MAX, 48 * 1024 * 1024);
        let eng = crate::engine::Engine::new(cfg.clone());
        let (profiles, scored) = crate::forest::analyse(cfg, &eng, &text, cfg.forest.window_min as i64 * 60);
        let picked = crate::forest::pick(cfg, profiles, &scored);
        let flagged: HashSet<&str> = picked.iter().map(|s| s.ip.as_str()).collect();
        if cfg.forest.act {
            for s in &picked {
                append_line(&cmd_q, &format!("suspect {} {}", s.ip, cfg.forest.hold_hours * 3600));
            }
        }
        if !picked.is_empty() {
            actions.push(format!("forest: {} of {} addresses unusual → {}", picked.len(), profiles, if cfg.forest.act { "challenge" } else { "report only" }));
        }
        let top: Vec<Value> = scored.iter().take(30).map(|s| crate::forest::to_json(s, flagged.contains(s.ip.as_str()))).collect();
        forest_rep = json!({"profiles": profiles, "flagged": picked.len(), "act": cfg.forest.act, "threshold": cfg.forest.threshold, "top": top});
        let _ = write_atomic(&format!("{}/forest.json", cfg.state_dir), serde_json::to_vec_pretty(&forest_rep).unwrap_or_default().as_slice());
    }

    // watchers ("Taktscanner"): every few hours over the rotated logs
    let mut takt_rep = json!(null);
    let last_takt = st.get("last_takt").and_then(|x| x.as_u64()).unwrap_or(0);
    if cfg.takt.enabled && !cfg.access_log.is_empty() && t.saturating_sub(last_takt) >= cfg.takt.every_hours.max(1) * 3600 {
        st["last_takt"] = json!(t);
        let eng = crate::engine::Engine::new(cfg.clone());
        let t0 = std::time::Instant::now();
        let (lines, cands) = crate::takt::scan(cfg, &eng);
        if cfg.takt.act {
            for c in &cands {
                let cmd = if c.net { "suspect_net" } else { "suspect" };
                append_line(&cmd_q, &format!("{cmd} {} {}", c.sample_ip, cfg.takt.hold_hours * 3600));
            }
        }
        if !cands.is_empty() {
            actions.push(format!("watchers: {} found → {}", cands.len(), if cfg.takt.act { "challenge" } else { "report only" }));
        }
        takt_rep = json!({"ts": t, "lines": lines, "secs": t0.elapsed().as_secs(), "act": cfg.takt.act, "found": cands.iter().map(crate::takt::to_json).collect::<Vec<_>>()});
        let _ = write_atomic(&format!("{}/takt.json", cfg.state_dir), serde_json::to_vec_pretty(&takt_rep).unwrap_or_default().as_slice());
    }

    let ev_path = format!("{}/events.log", cfg.log_dir);
    let eoff = st.get("ev_off").and_then(|x| x.as_u64()).unwrap_or(0);
    let (etext, enew) = read_from(&ev_path, eoff, 64 * 1024 * 1024);
    st["ev_off"] = json!(enew);
    let mut by_asn: HashMap<u64, HashSet<String>> = HashMap::new();
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut whys: BTreeMap<String, u64> = BTreeMap::new();
    let mut swarms = Vec::new();
    let mut brakes = Vec::new();
    let mut bans = 0u64;
    for l in etext.lines() {
        let v: Value = match serde_json::from_str(l) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("").to_string();
        *kinds.entry(kind.clone()).or_default() += 1;
        match kind.as_str() {
            "verdict" => {
                let why = v.get("why").and_then(|x| x.as_str()).unwrap_or("");
                *whys.entry(why.split(':').next().unwrap_or("").to_string()).or_default() += 1;
                if v.get("v").and_then(|x| x.as_str()) == Some("deny") {
                    if let Some(a) = v.pointer("/x/asn").and_then(|x| x.as_u64()) {
                        if a > 0 {
                            by_asn.entry(a).or_default().insert(v.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string());
                        }
                    }
                }
            }
            "swarm" => swarms.push(v),
            "brake" => brakes.push(v),
            "ban" => bans += 1,
            _ => {}
        }
    }
    let mut hot = Vec::new();
    for (asn, ips) in &by_asn {
        if ips.len() >= cfg.hot_asn_ips {
            append_line(&cmd_q, &format!("hot {asn} 21600"));
            hot.push(json!({"asn": asn, "ips": ips.len()}));
        }
    }
    if !hot.is_empty() {
        actions.push(format!("{} network(s) marked hot for 6 h", hot.len()));
    }

    // 6. alerts
    let level = status.pointer("/brake/level").and_then(|x| x.as_u64()).unwrap_or(0);
    if level > 0 || !brakes.is_empty() {
        alerts.push(("brake".into(), format!(
            "Notbremse Stufe {level}. Gäste-Seiten/Min: {:.0}, normal: {:.0}.",
            status.pointer("/brake/guest_per_min").and_then(|x| x.as_f64()).unwrap_or(0.0),
            status.pointer("/brake/baseline").and_then(|x| x.as_f64()).unwrap_or(0.0))));
    }
    if !swarms.is_empty() {
        let s: Vec<String> = swarms.iter().map(|v| format!("{} Netze, {} Seiten: {}", v["nets"], v["navs"], v["ua"].as_str().unwrap_or(""))).collect();
        alerts.push(("swarm".into(), format!("Verteilter Zugriff erkannt:\n{}", s.join("\n"))));
    }
    if bans >= 20 {
        alerts.push(("bans".into(), format!("{bans} Sperren in dieser Runde.")));
    }
    let mut sent = Vec::new();
    if cfg.alert.digest_times.is_empty() {
        let min_iv = if cfg.alert.min_interval_min == 0 { 30 } else { cfg.alert.min_interval_min } * 60;
        for (cat, text) in &alerts {
            let last = st.pointer(&format!("/last_mail/{cat}")).and_then(|x| x.as_u64()).unwrap_or(0);
            if t - last >= min_iv {
                if !st.get("last_mail").map(|x| x.is_object()).unwrap_or(false) {
                    st["last_mail"] = json!({});
                }
                st["last_mail"][cat] = json!(t);
                sent.push(cat.clone());
                let body = format!("{text}\n\nModus: {}\nStatus: {}\n", cfg.mode, serde_json::to_string_pretty(&status).unwrap_or_default());
                mail(cfg, &format!("[ai-interceptor] {cat}: {}", text.lines().next().unwrap_or("")), &body);
            }
        }
    } else {
        // digest: collect everything, send one mail at the given local times
        if !st.get("digest").map(|x| x.is_object()).unwrap_or(false) {
            st["digest"] = json!({"since": t, "rounds": 0, "bans": 0, "swarms": 0, "hot": 0, "storms": 0, "forest": 0, "alerts": {}, "actions": []});
        }
        let d = &mut st["digest"];
        let inc = |d: &mut Value, k: &str, n: u64| { d[k] = json!(d[k].as_u64().unwrap_or(0) + n); };
        inc(d, "rounds", 1);
        inc(d, "bans", bans);
        inc(d, "swarms", swarms.len() as u64);
        inc(d, "hot", hot.len() as u64);
        inc(d, "storms", storms.len() as u64);
        let ff = forest_rep.get("flagged").and_then(|x| x.as_u64()).unwrap_or(0);
        if ff > d["forest"].as_u64().unwrap_or(0) { d["forest"] = json!(ff); }   // most in one round, not a sum
        for (cat, text) in &alerts {
            let n = d["alerts"][cat]["count"].as_u64().unwrap_or(0) + 1;
            d["alerts"][cat] = json!({"count": n, "last": text});
        }
        if let Some(arr) = d["actions"].as_array_mut() {
            for a in &actions {
                if !arr.iter().any(|x| x.as_str() == Some(a)) { arr.push(json!(a)); }
            }
            let n = arr.len();
            if n > 40 { arr.drain(0..n - 40); }
        }
        // local wall clock via date(1) – no time-zone crate needed
        let (_, clock) = run("date", &["+%H %M %S"]);
        let hms: Vec<u64> = clock.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if hms.len() == 3 {
            let midnight = t - (hms[0] * 3600 + hms[1] * 60 + hms[2]);
            let last = st.get("last_digest").and_then(|x| x.as_u64()).unwrap_or(0);
            let due = cfg.alert.digest_times.iter().filter_map(|s| {
                let (h, m) = s.split_once(':')?;
                Some(midnight + h.parse::<u64>().ok()? * 3600 + m.parse::<u64>().ok()? * 60)
            }).filter(|&slot| slot <= t && slot > last).max();
            if let Some(slot) = due {
                let d = st["digest"].clone();
                let since = d["since"].as_u64().unwrap_or(t);
                let mut body = format!("Lagebericht seit {} Stunden ({} Wächter-Runden), Modus: {}\n\n",
                    (t - since) / 3600, d["rounds"], cfg.mode);
                body += &format!("Sperren: {} · Schwärme: {} · heiße Netze: {} · Fehlerstürme: {} · Verhalten auffällig (höchstens je Runde): {}\n",
                    d["bans"], d["swarms"], d["hot"], d["storms"], d["forest"]);
                if let Some(tot) = status.get("total") { body += &format!("Entscheidungen seit Start der Prüfstelle: {tot}\n"); }
                if let Some(w) = st.get("last_takt") { body += &format!("Taktscanner-Suche zuletzt: vor {} min\n", (t - w.as_u64().unwrap_or(t)) / 60); }
                let al = d["alerts"].as_object().cloned().unwrap_or_default();
                if al.is_empty() {
                    body += "\nKeine Meldungen. Alles ruhig.\n";
                } else {
                    body += "\nMeldungen:\n";
                    for (cat, v) in &al {
                        body += &format!("- {cat} ({}×): {}\n", v["count"], v["last"].as_str().unwrap_or(""));
                    }
                }
                if let Some(arr) = d["actions"].as_array() {
                    if !arr.is_empty() {
                        body += "\nWas der Wächter getan hat:\n";
                        for a in arr { body += &format!("- {}\n", a.as_str().unwrap_or("")); }
                    }
                }
                body += &format!("\nAktueller Status:\n{}\n", serde_json::to_string_pretty(&status).unwrap_or_default());
                let subj = if al.is_empty() { "[ai-interceptor] Lagebericht: ruhig".to_string() } else { format!("[ai-interceptor] Lagebericht: {} Meldung(en)", al.len()) };
                mail(cfg, &subj, &body);
                sent.push("digest".into());
                st["last_digest"] = json!(slot);
                st["digest"] = json!({"since": t, "rounds": 0, "bans": 0, "swarms": 0, "hot": 0, "storms": 0, "forest": 0, "alerts": {}, "actions": []});
            }
        }
    }

    let report = json!({
        "ts": t, "mode": cfg.mode, "gate_ok": gate_ok, "gate_age": age,
        "status": status, "round": {"events": kinds, "reasons": whys, "bans": bans, "swarms": swarms, "brakes": brakes,
        "hot_asns": hot, "error_storms": storms, "forest": forest_rep, "watchers": takt_rep}, "actions": actions, "alerts": alerts.iter().map(|a| json!([a.0, a.1])).collect::<Vec<_>>(),
        "mailed": sent, "config": cfg_path,
    });
    let _ = write_atomic(&format!("{}/report.json", cfg.state_dir), serde_json::to_vec_pretty(&report).unwrap_or_default().as_slice());
    let _ = write_atomic(&st_path, st.to_string().as_bytes());
    append_line(&format!("{}/watch.log", cfg.log_dir), &json!({"t": t, "gate_ok": gate_ok, "level": level, "bans": bans, "swarms": swarms.len(), "hot": hot.len(), "storms": storms.len(), "actions": actions}).to_string());

    // optional push of the report (e.g. into an admin page)
    if !cfg.alert.report_url.is_empty() {
        let tok = std::fs::read_to_string(&cfg.alert.report_token_file).unwrap_or_default();
        let tmp = format!("{}/report.push.json", cfg.state_dir);
        let _ = std::fs::write(&tmp, report.to_string());
        let hdr = format!("X-AII-Token: {}", tok.trim());
        let data = format!("@{tmp}");
        let mut args = vec!["-fsS", "--max-time", "15", "-X", "POST", "-H", "Content-Type: application/json", "-H", hdr.as_str(), "--data-binary", data.as_str()];
        if !cfg.alert.report_resolve.is_empty() {
            args.push("--resolve");
            args.push(cfg.alert.report_resolve.as_str());
            args.push("-k");
        }
        args.push(cfg.alert.report_url.as_str());
        let _ = run("curl", &args);
    }
    if !quiet {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    }
    report
}
