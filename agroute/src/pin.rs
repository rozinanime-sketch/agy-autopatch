//! Ручное закрепление маршрута (адаптировано из `net_surgeon/src/engine/pin.rs`).
//!
//! Если в `pin.txt` указан конкретный маршрут (например, `socks5://127.0.0.1:1080`
//! или `direct`), он проверяется первым и используется в обход кеша.

use crate::candidate::Candidate;

/// Возвращает первый корректный закреплённый маршрут из текста `pin.txt`.
pub fn parse_pin(text: &str) -> Option<Candidate> {
    for line in text.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        if let Some(candidate) = Candidate::parse(clean) {
            return Some(candidate);
        }
    }
    None
}
