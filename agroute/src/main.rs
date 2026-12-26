mod candidate;
mod fake;
mod i18n;
mod pin;
mod probe;
mod tunnel;
mod verdict;

#[cfg(test)]
mod tests;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use candidate::{parse_routes, Candidate};
use i18n::Lang;
use pin::parse_pin;
use probe::{probe_candidate, ProbeResult};
use verdict::{default_allow, default_deny, parse_country_list, RegionPolicy};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Config {
    config_dir: PathBuf,
    routes_path: Option<PathBuf>,
    allow: Option<String>,
    deny: Option<String>,
    timeout_secs: u64,
    lang: Lang,
    json: bool,
    run_cmd: Vec<String>,
    show_help: bool,
    show_version: bool,
}

fn default_config_dir() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("agroute");
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".config").join("agroute");
    }
    if let Some(appdata) = env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("agroute");
    }
    PathBuf::from(".agroute")
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        config_dir: default_config_dir(),
        routes_path: None,
        allow: None,
        deny: None,
        timeout_secs: 3,
        lang: Lang::detect(),
        json: false,
        run_cmd: Vec::new(),
        show_help: false,
        show_version: false,
    };

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => cfg.show_help = true,
            "-V" | "--version" => cfg.show_version = true,
            "--check" => {}
            "--json" => cfg.json = true,
            "--config-dir" => {
                let v = args.next().ok_or("missing value for --config-dir")?;
                cfg.config_dir = PathBuf::from(v);
            }
            "--routes" => {
                let v = args.next().ok_or("missing value for --routes")?;
                cfg.routes_path = Some(PathBuf::from(v));
            }
            "--allow" => {
                let v = args.next().ok_or("missing value for --allow")?;
                cfg.allow = Some(v);
            }
            "--deny" => {
                let v = args.next().ok_or("missing value for --deny")?;
                cfg.deny = Some(v);
            }
            "--timeout" => {
                let v = args.next().ok_or("missing value for --timeout")?;
                cfg.timeout_secs = v.parse().map_err(|_| format!("invalid --timeout: {v}"))?;
            }
            "--lang" => {
                let v = args.next().ok_or("missing value for --lang")?;
                cfg.lang = Lang::from_tag(&v)
                    .ok_or_else(|| format!("unsupported --lang: {v} (use en, ru, or zh)"))?;
            }
            "--run" => {
                if let Some(next) = args.next() {
                    if next != "--" {
                        cfg.run_cmd.push(next);
                    }
                }
                cfg.run_cmd.extend(args);
                break;
            }
            "--" => {
                cfg.run_cmd.extend(args);
                break;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(cfg)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn print_json(selected: Option<&ProbeResult>, attempts: &[ProbeResult]) {
    let selected_json = match selected {
        Some(r) => format!(
            "{{\"route\":\"{}\",\"verdict\":\"{}\",\"loc\":\"{}\",\"colo\":\"{}\",\"ip\":\"{}\",\"latency_ms\":{}}}",
            json_escape(&r.candidate.id()),
            r.verdict.as_str(),
            json_escape(&r.loc),
            json_escape(&r.colo),
            json_escape(&r.ip),
            r.latency_ms,
        ),
        None => "null".to_string(),
    };
    let attempts_json: Vec<String> = attempts
        .iter()
        .map(|r| {
            format!(
                "{{\"route\":\"{}\",\"verdict\":\"{}\",\"loc\":\"{}\",\"colo\":\"{}\",\"latency_ms\":{},\"detail\":\"{}\"}}",
                json_escape(&r.candidate.id()),
                r.verdict.as_str(),
                json_escape(&r.loc),
                json_escape(&r.colo),
                r.latency_ms,
                json_escape(&r.detail),
            )
        })
        .collect();
    println!(
        "{{\"ok\":{},\"selected\":{},\"attempts\":[{}]}}",
        selected.is_some(),
        selected_json,
        attempts_json.join(","),
    );
}

fn load_candidates(cfg: &Config) -> Vec<Candidate> {
    let path = cfg
        .routes_path
        .clone()
        .unwrap_or_else(|| cfg.config_dir.join("routes.txt"));
    let mut list = match fs::read_to_string(&path) {
        Ok(text) => parse_routes(&text),
        Err(_) => Vec::new(),
    };
    if list.is_empty() {
        list.push(Candidate::Direct);
    }
    list
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agroute: {e}");
            return ExitCode::from(2);
        }
    };

    if cfg.show_help {
        println!("{}", i18n::help_text(cfg.lang, VERSION));
        return ExitCode::SUCCESS;
    }
    if cfg.show_version {
        println!("agroute {VERSION}");
        return ExitCode::SUCCESS;
    }

    let allow = match cfg.allow.as_deref() {
        Some(raw) => parse_country_list(raw),
        None => default_allow(),
    };
    let deny = match cfg.deny.as_deref() {
        Some(raw) => parse_country_list(raw),
        None => default_deny(),
    };
    let policy = RegionPolicy::new(allow, deny);
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));

    let pin_path = cfg.config_dir.join("pin.txt");
    let mut candidates = load_candidates(&cfg);
    let pinned = fs::read_to_string(&pin_path).ok().and_then(|t| parse_pin(&t));
    if let Some(ref p) = pinned {
        candidates.retain(|c| c != p);
        candidates.insert(0, p.clone());
    }

    let mut attempts = Vec::new();
    let mut selected: Option<ProbeResult> = None;

    for candidate in &candidates {
        let id = candidate.id();
        let res = probe_candidate(candidate, &policy, timeout);

        if res.is_ok() {
            attempts.push(res.clone());
            selected = Some(res);
            break;
        } else {
            if !cfg.json {
                let loc = if res.loc.is_empty() {
                    String::new()
                } else {
                    format!(", {}", i18n::country_label(cfg.lang, &res.loc))
                };
                eprintln!(
                    "{}",
                    i18n::msg_retry(cfg.lang, &id, i18n::verdict_label(cfg.lang, res.verdict), &loc)
                );
            }
            attempts.push(res);
        }
    }

    if cfg.run_cmd.is_empty() {
        if cfg.json {
            print_json(selected.as_ref(), &attempts);
        } else if let Some(ref res) = selected {
            let colo = if res.colo.is_empty() {
                String::new()
            } else {
                format!(", {}", res.colo)
            };
            println!(
                "{}",
                i18n::msg_found(
                    cfg.lang,
                    &res.candidate.id(),
                    &i18n::country_label(cfg.lang, &res.loc),
                    &colo,
                    res.latency_ms,
                )
            );
        } else {
            println!("{}", i18n::msg_no_route_header(cfg.lang));
            for a in &attempts {
                let loc = if a.loc.is_empty() {
                    String::new()
                } else {
                    format!(", {}", i18n::country_label(cfg.lang, &a.loc))
                };
                println!(
                    "  • {} — {}{} ({} {})",
                    a.candidate.id(),
                    i18n::verdict_label(cfg.lang, a.verdict),
                    loc,
                    a.latency_ms,
                    i18n::msg_ms_unit(cfg.lang),
                );
            }
            let rpath = cfg
                .routes_path
                .clone()
                .unwrap_or_else(|| cfg.config_dir.join("routes.txt"));
            println!("{}", i18n::msg_no_route_hint(cfg.lang, &rpath.display().to_string()));
        }
        return if selected.is_some() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let Some(ref res) = selected else {
        eprintln!("{}", i18n::msg_run_aborted(cfg.lang));
        return ExitCode::from(1);
    };

    let mut cmd = Command::new(&cfg.run_cmd[0]);
    cmd.args(&cfg.run_cmd[1..]);
    let _local_proxy = if let Some(proxy) = res.candidate.proxy_url() {
        cmd.env("HTTPS_PROXY", proxy)
            .env("HTTP_PROXY", proxy)
            .env("ALL_PROXY", proxy)
            .env("https_proxy", proxy)
            .env("http_proxy", proxy)
            .env("all_proxy", proxy);
        None
    } else if matches!(res.candidate, Candidate::WorkerRelay(_)) {
        let token = env::var("AGROUTE_RELAY_TOKEN").unwrap_or_default();
        if token.is_empty() {
            eprintln!("{}", i18n::msg_missing_token(cfg.lang));
            return ExitCode::from(1);
        }
        let Some(target) = tunnel::WorkerTarget::from_candidate(&res.candidate, token) else {
            eprintln!("agroute: invalid worker URL '{}'.", res.candidate.id());
            return ExitCode::from(1);
        };
        let proxy = match tunnel::start_local_proxy(target) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("agroute: failed to start local tunnel: {e}");
                return ExitCode::from(1);
            }
        };
        let url = proxy.url();
        eprintln!(
            "{}",
            i18n::msg_tunnel_up(
                cfg.lang,
                &url,
                &res.candidate.id(),
                &i18n::country_label(cfg.lang, &res.loc),
            )
        );
        cmd.env("HTTPS_PROXY", &url)
            .env("HTTP_PROXY", &url)
            .env("ALL_PROXY", &url)
            .env("https_proxy", &url)
            .env("http_proxy", &url)
            .env("all_proxy", &url);
        Some(proxy)
    } else {
        None
    };

    match cmd.status() {
        Ok(status) => match status.code() {
            Some(code) => ExitCode::from(code.clamp(0, 255) as u8),
            None => ExitCode::from(1),
        },
        Err(e) => {
            eprintln!("agroute: failed to launch '{}': {e}", cfg.run_cmd[0]);
            ExitCode::from(1)
        }
    }
}
