//! Минимальная локализация вывода `agroute` без внешних зависимостей (EN / RU / ZH).
//!
//! Автоопределение: `AGROUTE_LANG` → `LC_ALL` → `LC_MESSAGES` → `LANG` → EN.

use crate::verdict::Verdict;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ru,
    Zh,
}

impl Lang {
    pub fn from_tag(tag: &str) -> Option<Self> {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.starts_with("ru") {
            Some(Lang::Ru)
        } else if lower.starts_with("zh") {
            Some(Lang::Zh)
        } else if lower.starts_with("en") {
            Some(Lang::En)
        } else {
            None
        }
    }

    pub fn detect() -> Self {
        for var in ["AGROUTE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                if let Some(lang) = Self::from_tag(&val) {
                    return lang;
                }
            }
        }
        Lang::En
    }
}

pub fn country_label(lang: Lang, code: &str) -> String {
    let name = match (lang, code) {
        (Lang::Ru, "NL") => Some("Нидерланды"),
        (Lang::Ru, "DE") => Some("Германия"),
        (Lang::Ru, "FI") => Some("Финляндия"),
        (Lang::Ru, "SE") => Some("Швеция"),
        (Lang::Ru, "NO") => Some("Норвегия"),
        (Lang::Ru, "PL") => Some("Польша"),
        (Lang::Ru, "FR") => Some("Франция"),
        (Lang::Ru, "GB" | "UK") => Some("Великобритания"),
        (Lang::Ru, "US") => Some("США"),
        (Lang::Ru, "CA") => Some("Канада"),
        (Lang::Ru, "CH") => Some("Швейцария"),
        (Lang::Ru, "AT") => Some("Австрия"),
        (Lang::Ru, "ES") => Some("Испания"),
        (Lang::Ru, "IT") => Some("Италия"),
        (Lang::Ru, "JP") => Some("Япония"),
        (Lang::Ru, "SG") => Some("Сингапур"),
        (Lang::Ru, "KR") => Some("Южная Корея"),
        (Lang::Ru, "KZ") => Some("Казахстан"),
        (Lang::Ru, "TR") => Some("Турция"),
        (Lang::Ru, "RU") => Some("Россия"),
        (Lang::Ru, "BY") => Some("Беларусь"),
        (Lang::Ru, "CN") => Some("Китай"),
        (Lang::Ru, "HK") => Some("Гонконг"),
        (Lang::Ru, "MO") => Some("Макао"),
        (Lang::Ru, "IR") => Some("Иран"),
        (Lang::Ru, "KP") => Some("КНДР"),
        (Lang::Ru, "SY") => Some("Сирия"),
        (Lang::Ru, "CU") => Some("Куба"),

        (Lang::Zh, "NL") => Some("荷兰"),
        (Lang::Zh, "DE") => Some("德国"),
        (Lang::Zh, "FI") => Some("芬兰"),
        (Lang::Zh, "SE") => Some("瑞典"),
        (Lang::Zh, "NO") => Some("挪威"),
        (Lang::Zh, "PL") => Some("波兰"),
        (Lang::Zh, "FR") => Some("法国"),
        (Lang::Zh, "GB" | "UK") => Some("英国"),
        (Lang::Zh, "US") => Some("美国"),
        (Lang::Zh, "CA") => Some("加拿大"),
        (Lang::Zh, "CH") => Some("瑞士"),
        (Lang::Zh, "AT") => Some("奥地利"),
        (Lang::Zh, "ES") => Some("西班牙"),
        (Lang::Zh, "IT") => Some("意大利"),
        (Lang::Zh, "JP") => Some("日本"),
        (Lang::Zh, "SG") => Some("新加坡"),
        (Lang::Zh, "KR") => Some("韩国"),
        (Lang::Zh, "KZ") => Some("哈萨克斯坦"),
        (Lang::Zh, "TR") => Some("土耳其"),
        (Lang::Zh, "RU") => Some("俄罗斯"),
        (Lang::Zh, "BY") => Some("白俄罗斯"),
        (Lang::Zh, "CN") => Some("中国"),
        (Lang::Zh, "HK") => Some("香港"),
        (Lang::Zh, "MO") => Some("澳门"),
        (Lang::Zh, "IR") => Some("伊朗"),
        (Lang::Zh, "KP") => Some("朝鲜"),
        (Lang::Zh, "SY") => Some("叙利亚"),
        (Lang::Zh, "CU") => Some("古巴"),

        (Lang::En, "NL") => Some("Netherlands"),
        (Lang::En, "DE") => Some("Germany"),
        (Lang::En, "FI") => Some("Finland"),
        (Lang::En, "SE") => Some("Sweden"),
        (Lang::En, "NO") => Some("Norway"),
        (Lang::En, "PL") => Some("Poland"),
        (Lang::En, "FR") => Some("France"),
        (Lang::En, "GB" | "UK") => Some("United Kingdom"),
        (Lang::En, "US") => Some("United States"),
        (Lang::En, "CA") => Some("Canada"),
        (Lang::En, "CH") => Some("Switzerland"),
        (Lang::En, "AT") => Some("Austria"),
        (Lang::En, "ES") => Some("Spain"),
        (Lang::En, "IT") => Some("Italy"),
        (Lang::En, "JP") => Some("Japan"),
        (Lang::En, "SG") => Some("Singapore"),
        (Lang::En, "KR") => Some("South Korea"),
        (Lang::En, "KZ") => Some("Kazakhstan"),
        (Lang::En, "TR") => Some("Turkey"),
        (Lang::En, "RU") => Some("Russia"),
        (Lang::En, "BY") => Some("Belarus"),
        (Lang::En, "CN") => Some("China"),
        (Lang::En, "HK") => Some("Hong Kong"),
        (Lang::En, "MO") => Some("Macau"),
        (Lang::En, "IR") => Some("Iran"),
        (Lang::En, "KP") => Some("North Korea"),
        (Lang::En, "SY") => Some("Syria"),
        (Lang::En, "CU") => Some("Cuba"),
        _ => None,
    };
    match name {
        Some(n) => format!("{n} ({code})"),
        None if code.is_empty() => match lang {
            Lang::Ru => "неизвестно".to_string(),
            Lang::Zh => "未知".to_string(),
            Lang::En => "unknown".to_string(),
        },
        None => code.to_string(),
    }
}

pub fn verdict_label(lang: Lang, v: Verdict) -> &'static str {
    match (lang, v) {
        (Lang::Ru, Verdict::Ok) => "доступен",
        (Lang::Ru, Verdict::UnsupportedRegion) => "страна не подходит",
        (Lang::Ru, Verdict::Timeout) => "не ответил вовремя",
        (Lang::Ru, Verdict::ConnectFail) => "не удалось подключиться",
        (Lang::Ru, Verdict::TlsFail) => "ошибка защищённого соединения (TLS)",
        (Lang::Ru, Verdict::InvalidTrace) => "непонятный ответ сервера",

        (Lang::Zh, Verdict::Ok) => "可用",
        (Lang::Zh, Verdict::UnsupportedRegion) => "地区不支持",
        (Lang::Zh, Verdict::Timeout) => "响应超时",
        (Lang::Zh, Verdict::ConnectFail) => "连接失败",
        (Lang::Zh, Verdict::TlsFail) => "TLS 连接错误",
        (Lang::Zh, Verdict::InvalidTrace) => "服务器响应无效",

        (Lang::En, Verdict::Ok) => "available",
        (Lang::En, Verdict::UnsupportedRegion) => "unsupported region",
        (Lang::En, Verdict::Timeout) => "timed out",
        (Lang::En, Verdict::ConnectFail) => "connection failed",
        (Lang::En, Verdict::TlsFail) => "TLS connection error",
        (Lang::En, Verdict::InvalidTrace) => "unexpected server response",
    }
}

pub fn help_text(lang: Lang, version: &str) -> String {
    match lang {
        Lang::Ru => format!(
            "agroute {version} — подбор маршрута по стране для agy

Использование:
    agroute [ПАРАМЕТРЫ]             проверить и выбрать лучший маршрут
    agroute [ПАРАМЕТРЫ] --run -- …  выбрать маршрут и запустить команду

Параметры:
    --routes <путь>       список маршрутов (по умолчанию: <папка>/routes.txt)
    --config-dir <путь>   папка настроек (по умолчанию: ~/.config/agroute)
    --allow <CC,CC>       разрешить только эти страны (по умолчанию: официальный список Google, 222 кода)
    --deny <CC,CC>        дополнительно исключить страны (по умолчанию: RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM)
    --timeout <сек>       сколько ждать ответ от маршрута (по умолчанию: 3)
    --lang <en|ru|zh>     язык вывода (по умолчанию: автоопределение)
    --json                вывести результат в JSON (для скриптов)
    -V, --version         показать версию
    -h, --help            показать эту справку"
        ),
        Lang::Zh => format!(
            "agroute {version} — 为 agy 自动检测可用地区的路由选择器

用法:
    agroute [选项]             检测并选择最佳路由
    agroute [选项] --run -- …  选择路由并运行命令

选项:
    --routes <路径>       路由列表路径 (默认: <配置目录>/routes.txt)
    --config-dir <路径>   配置目录 (默认: ~/.config/agroute)
    --allow <CC,CC>       仅允许这些国家代码 (默认: Google 官方列表，222 个代码)
    --deny <CC,CC>        额外排除的国家代码 (默认: RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM)
    --timeout <秒>        单个路由检测超时 (默认: 3)
    --lang <en|ru|zh>     输出语言 (默认: 自动检测)
    --json                输出 JSON 格式 (适合脚本)
    -V, --version         显示版本
    -h, --help            显示此帮助"
        ),
        Lang::En => format!(
            "agroute {version} — region-checking route selector for agy

Usage:
    agroute [OPTIONS]             probe and select the best route
    agroute [OPTIONS] --run -- …  select a route and run a command

Options:
    --routes <path>       path to routes.txt (default: <config-dir>/routes.txt)
    --config-dir <path>   config directory (default: ~/.config/agroute)
    --allow <CC,CC>       allow only these country codes (default: official Google list, 222 codes)
    --deny <CC,CC>        additionally exclude country codes (default: RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM)
    --timeout <secs>      per-route probe timeout in seconds (default: 3)
    --lang <en|ru|zh>     output language (default: auto-detect)
    --json                print machine-readable JSON output
    -V, --version         show version
    -h, --help            show this help"
        ),
    }
}

pub fn msg_retry(lang: Lang, id: &str, verdict: &str, loc: &str) -> String {
    match lang {
        Lang::Ru => format!("↻ {id} — {verdict}{loc}, обрываю и ищу другой маршрут…"),
        Lang::Zh => format!("↻ {id} — {verdict}{loc}，正在断开并尝试下一个路由…"),
        Lang::En => format!("↻ {id} — {verdict}{loc}, dropping and trying another route…"),
    }
}

pub fn msg_found(lang: Lang, id: &str, country: &str, colo: &str, ms: u64) -> String {
    match lang {
        Lang::Ru => format!("✓ Маршрут найден: {id} — {country}{colo}, {ms} мс"),
        Lang::Zh => format!("✓ 已找到可用路由: {id} — {country}{colo}，{ms} 毫秒"),
        Lang::En => format!("✓ Route selected: {id} — {country}{colo}, {ms} ms"),
    }
}

pub fn msg_no_route_header(lang: Lang) -> &'static str {
    match lang {
        Lang::Ru => "✗ Подходящий маршрут не найден.\n\nЧто проверили:",
        Lang::Zh => "✗ 未找到符合地区要求的路由。\n\n已检测:",
        Lang::En => "✗ No matching route found.\n\nTried:",
    }
}

pub fn msg_no_route_hint(lang: Lang, routes_path: &str) -> String {
    match lang {
        Lang::Ru => format!(
            "\nПодсказка: добавь другой прокси или воркер в {routes_path}\nили измени фильтр стран (--allow / --deny)."
        ),
        Lang::Zh => format!(
            "\n提示: 请在 {routes_path} 中添加其他代理或 Worker，\n或调整地区过滤 (--allow / --deny)。"
        ),
        Lang::En => format!(
            "\nHint: add another proxy or Worker to {routes_path}\nor adjust the region filter (--allow / --deny)."
        ),
    }
}

pub fn msg_run_aborted(lang: Lang) -> &'static str {
    match lang {
        Lang::Ru => "agroute: подходящий маршрут не найден, запуск отменён.",
        Lang::Zh => "agroute: 未找到可用路由，已取消启动。",
        Lang::En => "agroute: no matching route found, launch cancelled.",
    }
}

pub fn msg_tunnel_up(lang: Lang, url: &str, id: &str, country: &str) -> String {
    match lang {
        Lang::Ru => format!("✓ Туннель поднят: {url} → {id} ({country})"),
        Lang::Zh => format!("✓ 隧道已建立: {url} → {id} ({country})"),
        Lang::En => format!("✓ Tunnel up: {url} → {id} ({country})"),
    }
}

pub fn msg_missing_token(lang: Lang) -> &'static str {
    match lang {
        Lang::Ru => "agroute: для запуска через воркер задай AGROUTE_RELAY_TOKEN.",
        Lang::Zh => "agroute: 通过 Worker 启动前请设置 AGROUTE_RELAY_TOKEN。",
        Lang::En => "agroute: set AGROUTE_RELAY_TOKEN before running via a Worker relay.",
    }
}

pub fn msg_ms_unit(lang: Lang) -> &'static str {
    match lang {
        Lang::Ru => "мс",
        Lang::Zh => "毫秒",
        Lang::En => "ms",
    }
}
