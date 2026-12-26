//! Проверка маршрута через Cloudflare `cdn-cgi/trace` с жёстким таймаутом.
//!
//! Использует системный `curl` (есть из коробки на Linux, macOS и Windows 10/11),
//! благодаря чему сам крейт остаётся без внешних зависимостей и собирается
//! за долю секунды.

use std::process::Command;
use std::time::{Duration, Instant};

use crate::candidate::Candidate;
use crate::verdict::{RegionPolicy, TraceInfo, Verdict};

pub const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub candidate: Candidate,
    pub verdict: Verdict,
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub latency_ms: u64,
    pub detail: String,
}

impl ProbeResult {
    pub fn is_ok(&self) -> bool {
        self.verdict.is_ok()
    }
}

/// Переводит код выхода `curl` в [`Verdict`].
pub fn classify_curl_exit(code: Option<i32>) -> Verdict {
    match code {
        Some(28) => Verdict::Timeout,
        Some(35 | 51 | 53 | 54 | 58 | 59 | 60 | 64 | 66 | 77 | 83 | 90 | 91) => Verdict::TlsFail,
        _ => Verdict::ConnectFail,
    }
}

/// Проверяет кандидата: если страна не разрешена политикой — сразу
/// возвращает [`Verdict::UnsupportedRegion`].
pub fn probe_candidate(
    candidate: &Candidate,
    policy: &RegionPolicy,
    timeout: Duration,
) -> ProbeResult {
    let secs = timeout.as_secs().max(1);
    let secs_str = secs.to_string();

    let mut cmd = Command::new("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--connect-timeout",
        &secs_str,
        "--max-time",
        &secs_str,
        "--noproxy",
        "",
    ]);
    let target_url = match candidate {
        Candidate::Direct => TRACE_URL.to_string(),
        Candidate::Proxy(proxy) => {
            cmd.args(["--proxy", proxy]);
            TRACE_URL.to_string()
        }
        Candidate::WorkerRelay(_) => {
            let Some(url) = candidate.worker_trace_url() else {
                return ProbeResult {
                    candidate: candidate.clone(),
                    verdict: Verdict::InvalidTrace,
                    ip: String::new(),
                    loc: String::new(),
                    colo: String::new(),
                    latency_ms: 0,
                    detail: "invalid worker relay URL".to_string(),
                };
            };
            cmd.arg("--http1.1");
            if let Some(resolve) = candidate.worker_resolve_arg() {
                cmd.args(["--resolve", &resolve]);
            } else {
                cmd.args(["--doh-url", "https://cloudflare-dns.com/dns-query"]);
            }
            if let Ok(token) = std::env::var("AGROUTE_RELAY_TOKEN") {
                if !token.is_empty() {
                    cmd.args(["--header", &format!("X-Relay-Token: {token}")]);
                }
            }
            url
        }
    };
    cmd.arg(&target_url);

    let start = Instant::now();
    let output = match cmd.output() {
        Ok(out) => out,
        Err(e) => {
            return ProbeResult {
                candidate: candidate.clone(),
                verdict: Verdict::ConnectFail,
                ip: String::new(),
                loc: String::new(),
                colo: String::new(),
                latency_ms: start.elapsed().as_millis() as u64,
                detail: format!("failed to run curl: {e}"),
            };
        }
    };
    let latency_ms = start.elapsed().as_millis() as u64;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return ProbeResult {
            candidate: candidate.clone(),
            verdict: classify_curl_exit(output.status.code()),
            ip: String::new(),
            loc: String::new(),
            colo: String::new(),
            latency_ms,
            detail: stderr,
        };
    }

    let body = String::from_utf8_lossy(&output.stdout);
    let Some(trace) = TraceInfo::parse(&body) else {
        return ProbeResult {
            candidate: candidate.clone(),
            verdict: Verdict::InvalidTrace,
            ip: String::new(),
            loc: String::new(),
            colo: String::new(),
            latency_ms,
            detail: "unexpected trace response".to_string(),
        };
    };

    if !policy.is_allowed(&trace.loc) {
        return ProbeResult {
            candidate: candidate.clone(),
            verdict: Verdict::UnsupportedRegion,
            ip: trace.ip,
            loc: trace.loc,
            colo: trace.colo,
            latency_ms,
            detail: "country rejected by policy".to_string(),
        };
    }

    ProbeResult {
        candidate: candidate.clone(),
        verdict: Verdict::Ok,
        ip: trace.ip,
        loc: trace.loc,
        colo: trace.colo,
        latency_ms,
        detail: String::new(),
    }
}
