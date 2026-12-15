//! Regression tests for URI security policies and parser bounds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use laravel_rust_uri_core::{
    BaseUri, Builder, ExtractionErrorReason, HostRecord, Http, MatchMode, PatternError, TemplateError, Uri,
    UriError, UriTemplate, UrlPattern, Variables, host,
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
    assert!(matches!(
        template.extract_or_fail(&"a".repeat(65537)),
        Err(TemplateError::Extraction(ExtractionErrorReason::Limit))
    ));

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

    // Zero-padded 8-digit hexadecimal output round-trips through ipv4_decimal.
    assert_eq!(host::ipv4_hexadecimal("127.0.0.1").as_deref(), Some("0x7f000001"));
    assert_eq!(host::ipv4_decimal("0x7f000001"), Some(Ipv4Addr::LOCALHOST));
    assert_eq!(host::ipv4_hexadecimal("192.0.2.1").as_deref(), Some("0xc0000201"));
    assert_eq!(
        host::ipv4_decimal("0xc0000201"),
        Some(Ipv4Addr::new(192, 0, 2, 1))
    );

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

#[test]
fn query_pair_count_is_bounded_even_for_empty_pairs() {
    let converter = Converter::default();
    let separators = "&".repeat(20_000);
    assert!(matches!(converter.parse(Some(&separators)), Err(UriError::Limit)));
    assert!(matches!(
        converter.to_pairs(Some(&separators)),
        Err(UriError::Limit)
    ));
    assert!(matches!(
        converter.extract(Some(&separators), QueryExtractMode::Lossless),
        Err(UriError::Limit)
    ));
    assert_eq!(
        converter
            .parse(Some(&separators[..9_999]))
            .map(|pairs| pairs.len())
            .ok(),
        Some(10_000)
    );
}

#[test]
fn data_uri_encoded_and_decoded_payload_limits() -> Result<(), UriError> {
    const DECODED_LIMIT: usize = 16 * 1024 * 1024;
    const ENCODED_LIMIT: usize = 24 * 1024 * 1024;

    let text = format!("data:,%61{}", "a".repeat(DECODED_LIMIT));
    assert!(matches!(Uri::new(&text), Err(UriError::Limit)));
    drop(text);

    let base64 = format!("data:;base64,{}", "AAAA".repeat((DECODED_LIMIT + 1).div_ceil(3)));
    assert!(matches!(Uri::new(&base64), Err(UriError::Limit)));
    drop(base64);

    let escapes = "%61".repeat(ENCODED_LIMIT / 3);
    assert!(matches!(
        Uri::new(&format!("data:,{escapes}")),
        Err(UriError::Limit)
    ));
    drop(escapes);

    assert!(matches!(
        Uri::from_data(&vec![0; ENCODED_LIMIT / 3], None, None),
        Err(UriError::Limit)
    ));
    assert!(matches!(
        Uri::from_data(&vec![b'a'; DECODED_LIMIT + 1], None, None),
        Err(UriError::Limit)
    ));

    for uri in [Uri::new("data:,%41%42%43")?, Uri::new("data:;base64,QUJD")?] {
        let mut data = Vec::new();
        assert_eq!(uri.to_file_contents(&mut data)?, Some(3));
        assert_eq!(data, b"ABC");
    }
    Ok(())
}

#[test]
fn ssrf_blocks_relay_anycast_and_the_exact_ipv6_documentation_prefix() {
    let relay = Ipv4Addr::new(192, 88, 99, 2).into();
    assert_eq!(
        SsrfPolicy.check_ssrf_target("http://192.88.99.2/", |_| panic!("literal reached DNS")),
        Err(TargetError::Forbidden)
    );
    assert_eq!(
        SsrfPolicy.check_ssrf_target("http://example.test/", |_| vec![relay]),
        Err(TargetError::Forbidden)
    );
    assert_eq!(
        SsrfPolicy.check_ssrf_target("http://[3fff:0fff::1]/", |_| panic!("literal reached DNS")),
        Err(TargetError::Forbidden)
    );
    for ip in [
        Ipv6Addr::new(0x3ff0, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x3fff, 0x1000, 0, 0, 0, 0, 0, 1),
    ] {
        assert_eq!(
            SsrfPolicy.check_ssrf_target(&format!("http://[{ip}]/"), |_| panic!("literal reached DNS")),
            Ok(vec![ip.into()])
        );
    }
}

#[test]
fn raw_backslashes_are_cross_origin() -> Result<(), UriError> {
    let url = Uri::new("https://example.org/")?;
    let base = BaseUri::from(url.as_str())?;
    for candidate in [
        r"https://example.org\@evil.test/",
        r"https://evil.test\@example.org/",
        r"https://example.org/\path",
    ] {
        assert!(url.is_cross_origin(candidate));
        assert!(!url.is_same_origin(candidate));
        assert!(base.is_cross_origin(candidate));
    }
    assert!(url.is_same_origin("https://example.org/other"));
    assert!(!base.is_cross_origin("https://example.org/other"));
    Ok(())
}

#[test]
fn errors_redact_io_details_and_strict_authority_rejects_ambiguous_syntax() {
    let error = UriError::from(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "private path",
    ));
    assert_eq!(format!("{error:?}"), "Io(PermissionDenied)");
    assert!(!format!("{error}").contains("private path"));
    assert!(matches!(Uri::new("http://example.org:+80/"), Err(UriError::Port)));
    for host in [
        "[fe80::1%eth0]",
        "[fe80::1%25]",
        "[fe80::1%25eth%7F]",
        "[fe80::1%25eth\x7f]",
    ] {
        assert!(matches!(HostRecord::from(Some(host)), Err(UriError::Host)));
    }
    assert!(HostRecord::from(Some("[fe80::1%25eth0]")).is_ok());
}

#[test]
fn idna_rejects_edge_hyphens_in_unicode_labels() {
    for name in ["-bücher.example", "bücher-.example"] {
        let ascii = host::idna_to_ascii(name, host::IdnaOption::Idna2008);
        assert!(ascii.errors.contains(&host::IdnaError::Disallowed));
    }
}

#[test]
fn data_uri_preflight_blocks_oversized_references_before_resolution() -> Result<(), UriError> {
    let base = Uri::new("https://example.org/docs/index")?;
    let oversized = format!("data:,{}", "a".repeat(24 * 1024 * 1024 + 1));
    assert!(matches!(base.resolve(&oversized), Err(UriError::Limit)));
    assert!(matches!(
        uri_string::resolve(&oversized, Some(base.as_str())),
        Err(UriError::Limit)
    ));
    Ok(())
}

#[test]
fn query_extraction_bounds_nested_map_node_allocations() {
    // 600 keys x 30 nested levels (~55 KiB input, well under 1 MiB and 10,000 pairs) exceeds the 16,384 node cap.
    let suffix = "[a]".repeat(30);
    let query = (0..600)
        .map(|i| format!("k{i}{suffix}=1"))
        .collect::<Vec<_>>()
        .join("&");
    assert!(query.len() < 1024 * 1024);
    assert!(matches!(
        Converter::default().extract(Some(&query), QueryExtractMode::Unmangled),
        Err(UriError::Limit)
    ));
}
