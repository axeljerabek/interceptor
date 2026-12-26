//! `ai-interceptor lists`: downloads the published crawler ranges and the ASN table.
//! A list is only replaced when the new download parses and is not suspiciously small.

use crate::config::Config;
use crate::nets::NetSet;
use crate::util::{run, write_atomic};

pub fn update(cfg: &Config) -> Vec<String> {
    let mut report = Vec::new();
    let dir = format!("{}/lists", cfg.state_dir);
    let _ = std::fs::create_dir_all(&dir);
    for (name, url) in &cfg.lists {
        let tmp = format!("{dir}/{name}.download");
        let (ok, msg) = run("curl", &["-fsSL", "--max-time", "40", "-A", "ai-interceptor-lists/1.0", "-o", &tmp, url]);
        if !ok {
            report.push(format!("{name}: download failed ({})", msg.trim()));
            let _ = std::fs::remove_file(&tmp);
            continue;
        }
        let text = std::fs::read_to_string(&tmp).unwrap_or_default();
        let mut set = NetSet::default();
        let n = set.load_list_text(&text);
        let old = std::fs::read_to_string(format!("{dir}/{name}.json")).map(|t| NetSet::default().load_list_text(&t)).unwrap_or(0);
        if n == 0 || (old > 20 && n * 3 < old) {
            report.push(format!("{name}: rejected ({n} ranges, before {old})"));
            let _ = std::fs::remove_file(&tmp);
            continue;
        }
        let _ = std::fs::rename(&tmp, format!("{dir}/{name}.json"));
        report.push(format!("{name}: {n} ranges"));
    }
    if !cfg.asn_csv_url.is_empty() && !cfg.asn_csv.is_empty() {
        // URL may contain {YYYY-MM}; try this month and the previous one
        let t = crate::engine::now();
        let (y, mo) = ym(t);
        let (py, pmo) = if mo == 1 { (y - 1, 12) } else { (y, mo - 1) };
        let mut done = false;
        for (yy, mm) in [(y, mo), (py, pmo)] {
            let url = cfg.asn_csv_url.replace("{YYYY-MM}", &format!("{yy:04}-{mm:02}"));
            let gz = format!("{}.download.gz", cfg.asn_csv);
            let (ok, _) = run("curl", &["-fsSL", "--max-time", "300", "-A", "ai-interceptor-lists/1.0", "-o", &gz, &url]);
            if !ok {
                let _ = std::fs::remove_file(&gz);
                continue;
            }
            let (ok, data) = match std::process::Command::new("gzip").args(["-dc", &gz]).output() {
                Ok(o) => (o.status.success(), o.stdout),
                Err(_) => (false, Vec::new()),
            };
            let _ = std::fs::remove_file(&gz);
            if ok && data.len() > 1_000_000 {
                let _ = write_atomic(&cfg.asn_csv, &data);
                report.push(format!("asn: {} bytes from {yy:04}-{mm:02}", data.len()));
                done = true;
                break;
            }
        }
        if !done {
            report.push("asn: download failed".into());
        }
    }
    let _ = write_atomic(&format!("{}/reload", cfg.state_dir), crate::engine::now().to_string().as_bytes());
    report
}

/// year and month (UTC) of a unix time
pub fn ym(t: u64) -> (i64, u32) {
    let days = (t / 86400) as i64;
    // civil from days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m)
}
