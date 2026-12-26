use crate::candidate::{parse_routes, Candidate};
use crate::pin::parse_pin;
use crate::probe::classify_curl_exit;
use crate::i18n::{country_label, Lang};
use crate::verdict::{default_allow, default_deny, parse_country_list, RegionPolicy, TraceInfo, Verdict};

#[test]
fn trace_parse_valid_and_invalid() {
    let body = "fl=555f165\nip=89.105.206.180\ncolo=ams\nloc=nl\nwarp=OFF\n";
    let info = TraceInfo::parse(body).expect("should parse valid trace");
    assert_eq!(info.ip, "89.105.206.180");
    assert_eq!(info.loc, "NL");
    assert_eq!(info.colo, "AMS");
    assert_eq!(info.warp, "off");

    assert!(TraceInfo::parse("ip=1.2.3.4\n").is_none());
    assert!(TraceInfo::parse("loc=NL\n").is_none());
}

#[test]
fn region_policy_allow_and_deny() {
    let policy = RegionPolicy::new(default_allow(), default_deny());
    assert!(policy.is_allowed("NL"));
    assert!(policy.is_allowed("de"));
    assert!(policy.is_allowed("US"));
    assert!(policy.is_allowed("JP"));
    assert!(!policy.is_allowed("RU"));
    assert!(!policy.is_allowed("BY"));
    assert!(!policy.is_allowed("CN"));
    assert!(!policy.is_allowed("HK"));
    assert!(!policy.is_allowed("MO"));
    assert!(!policy.is_allowed("AF"));
    assert!(!policy.is_allowed("MM"));
    assert!(!policy.is_allowed("SY"));
    assert!(!policy.is_allowed("ZZ"), "unknown country must be rejected by default allowlist");
    assert!(!policy.is_allowed(""));

    let strict = RegionPolicy::new(parse_country_list("NL, DE"), parse_country_list("DE"));
    assert!(strict.is_allowed("NL"));
    assert!(!strict.is_allowed("DE"), "deny must override allow");
    assert!(!strict.is_allowed("US"));
}

#[test]
fn routes_parse_dedups_and_ignores_invalid() {
    let text = "\
# comment
direct
  # indented
http://127.0.0.1:7890
direct
socks5h://127.0.0.1:1080 # inline comment
wss://my-relay.example.workers.dev/apiws
wss://my-relay.example.workers.dev/apiws@104.17.3.1
ftp://bad.example:21
";
    let routes = parse_routes(text);
    assert_eq!(
        routes,
        vec![
            Candidate::Direct,
            Candidate::Proxy("http://127.0.0.1:7890".to_string()),
            Candidate::Proxy("socks5h://127.0.0.1:1080".to_string()),
            Candidate::WorkerRelay("wss://my-relay.example.workers.dev/apiws".to_string()),
            Candidate::WorkerRelay("wss://my-relay.example.workers.dev/apiws@104.17.3.1".to_string()),
        ]
    );
    assert_eq!(
        routes[3].worker_trace_url().as_deref(),
        Some("https://my-relay.example.workers.dev/trace")
    );
    assert_eq!(routes[3].worker_resolve_arg(), None);
    assert_eq!(
        routes[4].worker_trace_url().as_deref(),
        Some("https://my-relay.example.workers.dev/trace")
    );
    assert_eq!(
        routes[4].worker_resolve_arg().as_deref(),
        Some("my-relay.example.workers.dev:443:104.17.3.1")
    );
    let custom_port = Candidate::WorkerRelay(
        "wss://my-relay.example.workers.dev:8443/apiws@104.17.3.1".to_string(),
    );
    assert_eq!(
        custom_port.worker_trace_url().as_deref(),
        Some("https://my-relay.example.workers.dev:8443/trace")
    );
    assert_eq!(
        custom_port.worker_resolve_arg().as_deref(),
        Some("my-relay.example.workers.dev:8443:104.17.3.1")
    );
    assert_eq!(routes[0].worker_trace_url(), None);
}

#[test]
fn pin_picks_first_valid_candidate() {
    let text = "\
# bad line first
invalid://foo
socks5://127.0.0.1:1080
direct
";
    assert_eq!(
        parse_pin(text),
        Some(Candidate::Proxy("socks5://127.0.0.1:1080".to_string()))
    );
    assert_eq!(parse_pin("# only comments\n"), None);
}

#[test]
fn i18n_detect_and_labels() {
    assert_eq!(Lang::from_tag("ru_RU.UTF-8"), Some(Lang::Ru));
    assert_eq!(Lang::from_tag("zh_CN.UTF-8"), Some(Lang::Zh));
    assert_eq!(Lang::from_tag("en_US.UTF-8"), Some(Lang::En));
    assert_eq!(Lang::from_tag("fr_FR"), None);
    assert_eq!(country_label(Lang::En, "DE"), "Germany (DE)");
    assert_eq!(country_label(Lang::Ru, "DE"), "Германия (DE)");
    assert_eq!(country_label(Lang::Zh, "DE"), "德国 (DE)");
}

#[test]
fn curl_exit_classification() {
    assert_eq!(classify_curl_exit(Some(28)), Verdict::Timeout);
    assert_eq!(classify_curl_exit(Some(35)), Verdict::TlsFail);
    assert_eq!(classify_curl_exit(Some(60)), Verdict::TlsFail);
    assert_eq!(classify_curl_exit(Some(7)), Verdict::ConnectFail);
    assert_eq!(classify_curl_exit(None), Verdict::ConnectFail);
}
