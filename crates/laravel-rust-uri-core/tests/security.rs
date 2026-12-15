//! Regression tests for URI security policies and parser bounds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use laravel_rust_uri_core::{
    BaseUri, Builder, HostRecord, Http, MatchMode, PatternError, TemplateError, Uri, UriError, UriTemplate,
    UrlPattern, Variables, host,
    query_string::{Converter, QueryExtractMode},
    security::{RedirectPolicy, SsrfPolicy, TargetError, canonical_ip},
    uri_string,
};

#[test]
fn password_debug_and_errors_are_redacted() -> Result<(), UriError> {
    let password = "test-password-marker";
    let input = "https://u:test-password-marker@example.org/a";
    let uri = Uri::new(input)?;
    let http = Http::new(input)?;
    let base = BaseUri::from(input)?;
    let builder = Builder::new().authority(Some("u:test-password-marker@example.org"))?;
    let components = uri.to_components();
    for debug in [
        format!("{uri:?}"),
        format!("{http:?}"),
        format!("{base:?}"),
        format!("{builder:?}"),
        format!("{components:?}"),
        format!("{:?}", components.authority),
    ] {
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(password));
    }
    let invalid = "wss://u:test-password-marker@example.org/#invalid";
    let Err(error) = Uri::new(invalid) else {
        panic!("unexpected URI acceptance");
    };
    assert!(!format!("{error} {error:?}").contains(password));
    assert_eq!(uri.password(), Some(password));
    assert_eq!(uri.as_str(), input);
    Ok(())
}

#[test]
fn canonical_ip_recognizes_alternate_spellings() {
    let expected = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    for host in [
        "127.0.0.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.1",
        "127.0.0.1.",
        "[::ffff:127.0.0.1]",
        "[2002:7f00:0001::]",
        "[::ffff:7f00:1]",
    ] {
        assert_eq!(canonical_ip(host), expected, "{host}");
    }
    assert_eq!(canonical_ip("[::1]"), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert_eq!(canonical_ip("[fe80::1%25eth0]"), canonical_ip("fe80::1"));
}

#[test]
fn redirect_requires_a_local_reference_or_exact_allowed_host() -> Result<(), TargetError> {
    let policy = RedirectPolicy::new()
        .allow_host("example.org")?
        .allow_host("127.0.0.1")?;
    for target in [
        "/orders",
        "orders",
        "#details",
        "https://EXAMPLE.ORG/path",
        "https://127.0.0.1/",
    ] {
        assert!(policy.is_safe_redirect(target), "{target}");
    }
    for target in [
        "//example.org",
        "//remote.example",
        "/\\remote.example",
        "/%5cremote.example",
        "/%2fremote.example",
        "https://example.org\\@remote.example/",
        "https://@example.org/",
        "https://u@example.org/",
        "http://example.org/",
        "https://example.org.remote.example/",
        "javascript:alert(1)",
        "data:,value",
        "https://0177.0.0.1/",
        "https://0x7f000001/",
        "https://2130706433/",
        "https://127.1/",
        "https://[::ffff:127.0.0.1]/",
        "https://[2002:7f00:0001::]/",
        "https://１２７.０.０.１/",
        "https://127.0.0.1./",
        "https://%31%32%37.0.0.1/",
    ] {
        assert!(!policy.is_safe_redirect(target), "{target}");
    }
    Ok(())
}

#[test]
fn ssrf_rejects_nonpublic_ip_targets_and_dns_answers() -> Result<(), TargetError> {
    for host in [
        "127.0.0.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.1",
        "[::ffff:127.0.0.1]",
        "[2002:7f00:0001::]",
        "[::1]",
        "[fe80::1%25eth0]",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "[::]",
        "[ff02::1]",
        "[fc00::1]",
    ] {
        let target = format!("http://{host}/");
        assert!(
            SsrfPolicy
                .check_ssrf_target(&target, |_| panic!("numeric host reached DNS"))
                .is_err(),
            "{target}"
        );
    }
    for target in [
        "//example.org",
        "ftp://example.org",
        "https://u@example.org/",
        "https://example.org:65536/",
    ] {
        assert!(
            SsrfPolicy
                .check_ssrf_target(target, |_| panic!("forbidden target reached DNS"))
                .is_err(),
            "{target}"
        );
    }
    let public = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert_eq!(
        SsrfPolicy.check_ssrf_target("https://example.org/", |_| vec![public, local]),
        Err(TargetError::Forbidden)
    );
    assert_eq!(
        SsrfPolicy.check_ssrf_target("https://example.org/", |_| vec![]),
        Err(TargetError::AddressSet)
    );
    assert_eq!(
        SsrfPolicy.check_ssrf_target("https://example.org/", |domain| {
            assert_eq!(domain, "example.org");
            vec![public]
        })?,
        vec![public]
    );
    Ok(())
}

#[test]
fn template_pattern_and_query_work_is_bounded() -> Result<(), TemplateError> {
    assert!(matches!(
        UriTemplate::new(&"a".repeat(8193)),
        Err(TemplateError::Limit)
    ));
    let template = UriTemplate::new("https://example.org/{value}{?key}")?;
    let variables: Variables = [("value".into(), "x".repeat(65537).into())].into();
    assert!(matches!(
        template.expand(&variables, None),
        Err(TemplateError::Limit)
    ));
    assert!(template.extract_or_fail(&"a".repeat(65537)).is_err());

    let invalid_pattern = format!("https://example.org/{}", ":a".repeat(8193));
    assert!(matches!(
        UrlPattern::from(&invalid_pattern, None, MatchMode::CaseSensitive),
        Err(PatternError::Limit)
    ));
    assert!(matches!(
        UrlPattern::from(
            r"https://example.org/:a((?=secret)\w+)",
            None,
            MatchMode::CaseSensitive
        ),
        Err(PatternError::Regex)
    ));

    let query = format!("a{}=x", "[b]".repeat(33));
    assert!(matches!(
        Converter::default().extract(Some(&query), QueryExtractMode::Lossless),
        Err(UriError::Limit)
    ));
    let authority = uri_string::parse_authority(Some("u:p@one.example@two.example"));
    assert!(matches!(authority, Err(UriError::Host)));
    Ok(())
}

#[test]
fn ipv4_final_part_width_and_ipv6_origin_isolation() -> Result<(), UriError> {
    // Reject final IPv4 parts exceeding remaining byte width instead of carrying into earlier octets.
    for invalid in ["127.0.0.256", "127.0.65536", "127.16777216", "4294967296"] {
        assert_eq!(host::ipv4_decimal(invalid), None, "{invalid}");
    }

    // Link-local zone check must reject IPv4-mapped 169.254.x.x.
    assert!(HostRecord::from(Some("[::ffff:169.254.169.254%25eth0]")).is_err());

    // Origin and BaseUri keep compressed IPv6 instead of collapsing mapped/6to4 IPv6 into IPv4.
    let mapped = Uri::new("http://[::ffff:127.0.0.1]/")?;
    assert_eq!(mapped.origin().as_deref(), Some("http://[::ffff:127.0.0.1]"));
    assert!(mapped.is_cross_origin("http://127.0.0.1/"));

    let six_to_four = Uri::new("http://[2002:7f00:0001::]/")?;
    assert_eq!(six_to_four.origin().as_deref(), Some("http://[2002:7f00:1::]"));
    assert!(six_to_four.is_cross_origin("http://127.0.0.1/"));

    let base_mapped = BaseUri::from("http://[2002:7f00:0001::]/a")?;
    assert_eq!(base_mapped.as_str(), "http://[2002:7f00:1::]/a");
    Ok(())
}
