//! Кандидаты маршрутов: прямое соединение или HTTP/HTTPS/SOCKS5 прокси.
//!
//! Задел под Cloudflare Worker (`wss://...`) можно добавить сюда отдельным
//! вариантом `Candidate::WorkerRelay`, не меняя остальной конвейер выбора.

use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Candidate {
    /// Прямое соединение (использует текущий системный маршрут / VPN).
    Direct,
    /// HTTP/HTTPS/SOCKS5 прокси (например `http://127.0.0.1:7890` или `socks5h://127.0.0.1:1080`).
    Proxy(String),
    /// Cloudflare Worker ретранслятор (`wss://<worker>.workers.dev[/path][@edge_ip]`).
    /// Если задан `@edge_ip`, проверка идёт напрямую через этот Anycast IP (`--resolve`).
    WorkerRelay(String),
}

impl Candidate {
    pub fn id(&self) -> String {
        match self {
            Candidate::Direct => "direct".to_string(),
            Candidate::Proxy(url) => url.clone(),
            Candidate::WorkerRelay(url) => url.clone(),
        }
    }

    pub fn proxy_url(&self) -> Option<&str> {
        match self {
            Candidate::Proxy(url) => Some(url.as_str()),
            Candidate::Direct | Candidate::WorkerRelay(_) => None,
        }
    }

    /// Разделяет URL воркера на базовый URL и опциональный `@edge_ip`.
    fn split_worker(&self) -> Option<(&str, Option<&str>)> {
        let Candidate::WorkerRelay(raw) = self else {
            return None;
        };
        if let Some((base, ip)) = raw.rsplit_once('@') {
            let ip = ip.trim();
            if !ip.is_empty() && !base.is_empty() {
                return Some((base, Some(ip)));
            }
        }
        Some((raw.as_str(), None))
    }

    /// Разделяет URL воркера на `(host, port, path, edge_ip)`.
    pub fn worker_endpoint(&self) -> Option<(String, u16, String, Option<String>)> {
        let (url, edge_ip) = self.split_worker()?;
        let (default_port, rest) = if let Some(r) = url.strip_prefix("wss://") {
            (443u16, r)
        } else {
            return None;
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/apiws".to_string()),
        };
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().ok()?)
        } else {
            (authority.to_string(), default_port)
        };
        if host.is_empty() {
            return None;
        }
        let path = if path.is_empty() || path == "/" {
            "/apiws".to_string()
        } else {
            path
        };
        Some((host, port, path, edge_ip.map(|s| s.to_string())))
    }

    /// Преобразует URL воркера `wss://host/path[@edge_ip]` в `https://host/trace`
    /// (наш эндпоинт в `worker/worker.js`, который возвращает реальный `ext_loc` и `worker_colo`).
    pub fn worker_trace_url(&self) -> Option<String> {
        let (url, _) = self.split_worker()?;
        let (scheme, rest) = if let Some(r) = url.strip_prefix("wss://") {
            ("https", r)
        } else if let Some(r) = url.strip_prefix("ws://") {
            ("http", r)
        } else {
            return None;
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.is_empty() {
            return None;
        }
        Some(format!("{scheme}://{authority}/trace"))
    }

    /// Возвращает аргумент `--resolve host:port:edge_ip` для `curl`, если задан `@edge_ip`.
    pub fn worker_resolve_arg(&self) -> Option<String> {
        let (url, edge_ip) = self.split_worker()?;
        let ip = edge_ip?;
        let (default_port, rest) = if let Some(r) = url.strip_prefix("wss://") {
            ("443", r)
        } else if let Some(r) = url.strip_prefix("ws://") {
            ("80", r)
        } else {
            return None;
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            (h, p)
        } else {
            (authority, default_port)
        };
        if host.is_empty() || port.is_empty() {
            return None;
        }
        Some(format!("{host}:{port}:{ip}"))
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if s.eq_ignore_ascii_case("direct") {
            return Some(Candidate::Direct);
        }
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("wss://") || lower.starts_with("ws://") {
            return Some(Candidate::WorkerRelay(s.to_string()));
        }
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("socks5://")
            || lower.starts_with("socks5h://")
            || lower.starts_with("socks4://")
            || lower.starts_with("socks4a://")
        {
            return Some(Candidate::Proxy(s.to_string()));
        }
        None
    }
}

/// Разбирает содержимое `routes.txt`: пропускает пустые строки, `#`-комментарии
/// и дубликаты. Сохраняет порядок кандидатов.
pub fn parse_routes(text: &str) -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for line in text.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if let Some(c) = Candidate::parse(clean) {
            let id = c.id();
            if seen.insert(id) {
                out.push(c);
            }
        }
    }

    out
}
