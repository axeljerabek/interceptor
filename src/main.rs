//! ai-interceptor – zero-trust request gate for Apache.
//!
//!   ai-interceptor gate              RewriteMap program (started by Apache)
//!   ai-interceptor enforce [--flush] firewall service (root): hard bans → ipset/iptables
//!   ai-interceptor watch [--quiet]   guard agent, one round (systemd timer every 2 min)
//!   ai-interceptor lists             download published crawler ranges + ASN table
//!   ai-interceptor replay LOG [--cookies]  what would happen with this access log (shadow)
//!   ai-interceptor check 'KEY'       decide one request key (debug)
//!   ai-interceptor status            current status of the running gate
//!   ai-interceptor ban IP [reason] | unban CIDR | hot ASN [hours]
//!   ai-interceptor allow|deny add ENTRY [until=YYYY-MM-DD] [note] | rm ENTRY | ls   manual lists
//!   ai-interceptor watchers [LOG]    find programs that watch pages over days (\"Taktscanner\")
//!   ai-interceptor forest LOG         behaviour analysis (Isolation Forest) of an access log, top addresses
//!
//! Config: -c FILE or AII_CONFIG, default /etc/ai-interceptor/config.json

mod config;
mod crypto;
mod enforce;
mod engine;
mod forest;
mod gate;
mod lists;
mod manual;
mod nets;
mod replay;
mod takt;
mod util;
mod watch;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg_path = std::env::var("AII_CONFIG").unwrap_or_else(|_| "/etc/ai-interceptor/config.json".into());
    if let Some(i) = args.iter().position(|a| a == "-c") {
        if i + 1 < args.len() {
            cfg_path = args.remove(i + 1);
            args.remove(i);
        }
    }
    let cmd = args.first().cloned().unwrap_or_default();
    let flag = |f: &str| args.iter().any(|a| a == f);
    let load = || match config::Config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    match cmd.as_str() {
        "gate" => gate::run(&cfg_path),
        "enforce" => enforce::run_service(&cfg_path, flag("--flush")),
        "watch" => {
            let c = load();
            watch::run_once(&c, &cfg_path, flag("--quiet"));
        }
        "lists" => {
            let c = load();
            for l in lists::update(&c) {
                println!("{l}");
            }
        }
        "replay" => {
            let c = load();
            match args.get(1) {
                Some(p) => {
                    let dbg = args.iter().position(|a| a == "--ip").and_then(|i| args.get(i + 1)).cloned();
                    replay::run(c, p, flag("--cookies"), dbg)
                }
                None => eprintln!("replay needs a log file"),
            }
        }
        "check" => {
            let c = load();
            let mut e = engine::Engine::new(c);
            let key = args.get(1).cloned().unwrap_or_default();
            let r = engine::Req::parse_key(&key);
            let (v, why) = e.decide(&r, engine::now());
            println!("{} {}", v.as_str(), why);
        }
        "status" => {
            let c = load();
            match std::fs::read_to_string(format!("{}/status.json", c.state_dir)) {
                Ok(t) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
                    println!("{}", serde_json::to_string_pretty(&v).unwrap_or(t));
                }
                Err(e) => eprintln!("no status yet: {e}"),
            }
        }
        "ban" | "unban" | "hot" => {
            let c = load();
            let q = format!("{}/commands.queue", c.state_dir);
            let line = match cmd.as_str() {
                "ban" => format!("ban {} 2 {}", args.get(1).cloned().unwrap_or_default(), args.get(2).cloned().unwrap_or_else(|| "manual".into())),
                "unban" => format!("unban {}", args.get(1).cloned().unwrap_or_default()),
                _ => format!("hot {} {}", args.get(1).cloned().unwrap_or_default(), args.get(2).and_then(|h| h.parse::<u64>().ok()).unwrap_or(6) * 3600),
            };
            util::append_line(&q, &line);
            println!("queued: {line} (applied by the gate within 10 s)");
        }
        "allow" | "deny" | "observe" => {
            let c = load();
            let path = match cmd.as_str() { "allow" => c.allow_file.clone(), "deny" => c.deny_file.clone(), _ => c.observe_file.clone() };
            manual::cli(&path, &args[1..]);
        }
        "forest" => {
            let c = load();
            match args.get(1) {
                Some(p) => {
                    let text = std::fs::read_to_string(p).unwrap_or_default();
                    let eng = engine::Engine::new(c.clone());
                    let (profiles, scored) = forest::analyse(&c, &eng, &text, i64::MAX / 4);
                    let picked = forest::pick(&c, profiles, &scored);
                    println!("addresses with ≥ {} requests: {profiles}, unusual (score ≥ {}): {}", c.forest.min_requests, c.forest.threshold, picked.len());
                    for s in scored.iter().take(25) {
                        println!("{:.3} {:>6} {:<40} {}", s.score, s.requests, s.ip, s.ua.chars().take(70).collect::<String>());
                    }
                }
                None => eprintln!("forest needs a log file"),
            }
        }
        "watchers" => {
            let mut c = load();
            if let Some(p) = args.get(1) { c.access_log = p.clone(); }
            let eng = engine::Engine::new(c.clone());
            let (lines, cands) = takt::scan(&c, &eng);
            println!("lines read: {lines}, watchers found: {}", cands.len());
            for x in &cands {
                println!("{:<5} {:<42} runs {:>4} every {:>6.1} min regular {:>3.0} % days {:>2} only-watched {:>3.0} % loads-assets {:>3.0} % addrs {:>3}  {}",
                    x.trace, x.key, x.runs, x.gap_min, x.regular * 100.0, x.days, x.watched_share * 100.0, x.followed_share * 100.0, x.ips, x.ua.chars().take(60).collect::<String>());
            }
        }
        "version" | "--version" => println!("ai-interceptor {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("usage: ai-interceptor [-c config.json] gate|enforce|watch|lists|replay|check|status|ban|unban|hot|version");
            std::process::exit(1);
        }
    }
}
