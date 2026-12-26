//! Вердикт проверки маршрута и разбор ответа Cloudflare `cdn-cgi/trace`.
//!
//! Идея классификации исхода взята из `net_surgeon/src/proxy/verdict.rs`,
//! но без DPI-специфики: для `agroute` ключевой отказ — `UnsupportedRegion`.

use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    UnsupportedRegion,
    Timeout,
    ConnectFail,
    TlsFail,
    InvalidTrace,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Ok => "OK",
            Verdict::UnsupportedRegion => "UNSUPPORTED_REGION",
            Verdict::Timeout => "TIMEOUT",
            Verdict::ConnectFail => "CONNECT_FAIL",
            Verdict::TlsFail => "TLS_FAIL",
            Verdict::InvalidTrace => "INVALID_TRACE",
        }
    }

    pub fn is_ok(self) -> bool {
        self == Verdict::Ok
    }
}

/// Минимальные поля из `https://www.cloudflare.com/cdn-cgi/trace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceInfo {
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp: String,
}

impl TraceInfo {
    /// Разбирает key=value строки ответа `cdn-cgi/trace`.
    pub fn parse(body: &str) -> Option<Self> {
        let mut ip = None;
        let mut loc = None;
        let mut colo = None;
        let mut warp = None;

        for line in body.lines() {
            let line = line.trim();
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "ip" => ip = Some(v.to_string()),
                    "loc" => loc = Some(v.to_ascii_uppercase()),
                    "colo" => colo = Some(v.to_ascii_uppercase()),
                    "warp" => warp = Some(v.to_ascii_lowercase()),
                    _ => {}
                }
            }
        }

        Some(TraceInfo {
            ip: ip?,
            loc: loc?,
            colo: colo.unwrap_or_default(),
            warp: warp.unwrap_or_else(|| "off".to_string()),
        })
    }
}

/// Правила фильтрации стран.
#[derive(Debug, Clone)]
pub struct RegionPolicy {
    /// Если не пусто — разрешены только эти ISO-коды.
    pub allow: HashSet<String>,
    /// Эти ISO-коды всегда отклоняются (приоритетнее `allow`, если пересекаются).
    pub deny: HashSet<String>,
}

impl RegionPolicy {
    pub fn new(allow: HashSet<String>, deny: HashSet<String>) -> Self {
        Self { allow, deny }
    }

    pub fn is_allowed(&self, loc: &str) -> bool {
        let code = loc.trim().to_ascii_uppercase();
        if code.is_empty() || self.deny.contains(&code) {
            return false;
        }
        if !self.allow.is_empty() {
            return self.allow.contains(&code);
        }
        true
    }
}

/// Парсит список стран вида `"NL,DE, fi"` в нормализованный `HashSet`.
pub fn parse_country_list(raw: &str) -> HashSet<String> {
    raw.split(',')
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Официальный белый список стран и территорий (222 кода ISO 3166-1 alpha-2),
/// одновременно поддерживаемых в `antigravity.google/docs/faq` и
/// `ai.google.dev/gemini-api/docs/available-regions` (проверено 2026-12-26).
///
/// Любая страна вне этого списка (включая RU, BY, CN, HK, MO, IR, KP, SY, CU,
/// AF, MM и т.д.) отклоняется автоматически.
pub const OFFICIAL_ALLOW_LIST: &str = "\
AE,AG,AI,AL,AM,AO,AQ,AR,AS,AT,AU,AW,AZ,BA,BB,BD,BE,BF,BG,BH,BI,BJ,BL,BM,BN,BO,BQ,BR,BS,BT,BW,BZ,\
CA,CC,CD,CF,CG,CH,CI,CK,CL,CM,CO,CR,CV,CW,CX,CY,CZ,DE,DJ,DK,DM,DO,DZ,EC,EE,EG,EH,ER,ES,ET,FI,FJ,\
FK,FM,FO,FR,GA,GB,GD,GE,GG,GH,GI,GL,GM,GN,GQ,GR,GS,GT,GU,GW,GY,HM,HN,HR,HT,HU,ID,IE,IL,IM,IN,IO,\
IQ,IS,IT,JE,JM,JO,JP,KE,KG,KH,KI,KM,KN,KR,KW,KY,KZ,LA,LB,LC,LI,LK,LR,LS,LT,LU,LV,LY,MA,ME,MG,MH,\
MK,ML,MN,MP,MR,MS,MT,MU,MV,MW,MX,MY,MZ,NA,NC,NE,NF,NG,NI,NL,NO,NP,NR,NU,NZ,OM,PA,PE,PG,PH,PK,PL,\
PM,PN,PR,PS,PT,PW,PY,QA,RO,RS,RW,SA,SB,SC,SD,SE,SG,SH,SI,SK,SL,SN,SO,SR,SS,ST,SV,SZ,TC,TD,TG,TH,\
TJ,TK,TL,TM,TN,TO,TR,TT,TV,TW,TZ,UA,UG,UM,US,UY,UZ,VC,VE,VG,VI,VN,VU,WF,WS,XK,YE,ZA,ZM,ZW";

pub fn default_allow() -> HashSet<String> {
    parse_country_list(OFFICIAL_ALLOW_LIST)
}

/// Дополнительный чёрный список по умолчанию (применяется поверх `default_allow`).
pub fn default_deny() -> HashSet<String> {
    parse_country_list("RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM")
}
