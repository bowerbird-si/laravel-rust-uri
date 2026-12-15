//! Compile- and behaviour-checks for the examples published in docs/ and docs/home.toml.

use std::{
    io::Cursor,
    net::{IpAddr, Ipv4Addr},
};

use laravel::{
    Application,
    validation::{Rule, Rules},
};
use laravel_rust_uri::{
    Builder, HostRecord, MatchMode, PatternError, PatternType, TemplateError, Uri, UriComparisonMode,
    UriConfig, UriError, UriRule, UriServiceProvider, UriTemplate, UrlPattern, UrlPatternBuilder, Urn,
    Variable, Variables, host,
    security::{RedirectPolicy, SsrfPolicy, TargetError},
};
use serde_json::{Map, json};

#[test]
fn docs_uri_and_resolution_examples() -> Result<(), UriError> {
    let uri = Uri::new("HTTPS://Example.TEST:443/a/b/../%7Euser#intro")?;
    let normalized = uri.normalize()?;
    assert_eq!(normalized.as_str(), "https://example.test/a/~user#intro");
    assert!(normalized.equals(
        "https://example.test/a/~user#other",
        UriComparisonMode::ExcludeFragment,
    ));
    assert!(!normalized.equals(
        "https://example.test/a/~user#other",
        UriComparisonMode::IncludeFragment,
    ));

    let built = Builder::new()
        .scheme(Some("https"))
        .host(Some("api.example.test"))
        .port(Some(8443))
        .path("/v1/orders")
        .query(Some("status=open"))
        .build(None)?;
    assert_eq!(
        built.as_str(),
        "https://api.example.test:8443/v1/orders?status=open"
    );

    let base = Uri::new("https://example.test/docs/v1/guide")?;
    let resolved = base.resolve("../v2/reference")?;
    assert_eq!(resolved.as_str(), "https://example.test/docs/v2/reference");
    assert_eq!(base.relativize(resolved.as_str())?.as_str(), "../v2/reference");

    let record = HostRecord::from(Some("café.example.test"))?;
    assert_eq!(record.to_ascii().as_deref(), Some("xn--caf-dma.example.test"));
    assert_eq!(record.to_unicode().as_deref(), Some("café.example.test"));
    assert_eq!(
        host::ipv4_decimal("0x7f000001")
            .map(|ip| ip.to_string())
            .as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(
        host::compress_ipv6("[2001:0db8:0000:0000:0000:0000:0000:0001]"),
        "[2001:db8::1]"
    );

    let data = Uri::from_data(b"Hello, world!", Some("text/plain"), Some("charset=utf-8"))?;
    assert_eq!(data.as_str(), "data:text/plain;charset=utf-8,Hello%2C%20world%21");

    let file = Uri::from_unix_path("/var/data/report 1.txt")?;
    assert_eq!(file.as_str(), "file:///var/data/report%201.txt");
    assert_eq!(file.to_unix_path().as_deref(), Some("/var/data/report 1.txt"));

    let urn = Urn::new("URN:EXAMPLE:doc%2f1?+r1?=q1#f1")?.normalize()?;
    assert_eq!(urn.nid(), "example");
    Ok(())
}

#[test]
fn docs_templates_and_patterns_examples() -> Result<(), Box<dyn std::error::Error>> {
    let template = UriTemplate::new("/v{version}/items/{id}{?tags*}")?
        .with_default_variables(Variables::from([("version".into(), Variable::from("2"))]));
    let vars = Variables::from([
        ("id".into(), Variable::from("42")),
        (
            "tags".into(),
            Variable::List(vec!["rust".to_owned(), "uri".to_owned()]),
        ),
    ]);
    let uri = template.expand(&vars, Some("https://api.example.test"))?;
    assert_eq!(
        uri.as_str(),
        "https://api.example.test/v2/items/42?tags=rust&tags=uri"
    );

    let extract_tpl = UriTemplate::new("https://api.example.test/items/{id}{?page,active}")?;
    let extracted = extract_tpl.extract_or_fail("https://api.example.test/items/42?page=3&active=true")?;
    assert_eq!(extracted.integer("id", None), Some(42));
    assert_eq!(extracted.integer("page", None), Some(3));
    assert_eq!(extracted.boolean("active", None), Some(true));

    let pattern = UrlPattern::from(
        r"https://*.example.test/orders/:id(\d+)/:tab?",
        None,
        MatchMode::CaseSensitive,
    )?;
    assert!(pattern.matches("https://shop.example.test/orders/777"));
    let matched = pattern
        .extract("https://shop.example.test/orders/777/history")?
        .ok_or(PatternError::Syntax)?;
    let path = matched.component("path").ok_or(PatternError::Syntax)?;
    assert_eq!(path.integer("id", None), Some(777));
    assert_eq!(path.string("tab", None).as_deref(), Some("history"));

    let built_pattern = UrlPatternBuilder::new()
        .scheme(Some("https"))
        .host(Some(":tenant.example.test"))
        .path(Some(r"/orders/:id(\d+)"))
        .build(MatchMode::CaseSensitive, Some(PatternType::Absolute))?;
    assert!(built_pattern.matches("https://acme.example.test/orders/42"));
    Ok(())
}

#[test]
fn docs_cookbook_sync_recipes() -> Result<(), Box<dyn std::error::Error>> {
    let resolved: Result<Vec<IpAddr>, TargetError> =
        SsrfPolicy.check_ssrf_target("https://hooks.example.test/events", |ascii_domain| {
            if ascii_domain == "hooks.example.test" {
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
            } else {
                vec![]
            }
        });
    assert_eq!(resolved?, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);

    let template = UriTemplate::new("/v{ver}/orders{?page,status*}")?
        .with_default_variables(Variables::from([("ver".into(), Variable::from("2"))]));
    let vars = Variables::from([
        ("page".into(), Variable::from("2")),
        (
            "status".into(),
            Variable::List(vec!["open".to_owned(), "pending".to_owned()]),
        ),
    ]);
    let page_uri: Result<Uri, TemplateError> = template.expand(&vars, Some("https://api.example.test"));
    assert_eq!(
        page_uri?.as_str(),
        "https://api.example.test/v2/orders?page=2&status=open&status=pending"
    );

    let payload = b"sample-bytes";
    let data_uri = Uri::from_file_contents(Cursor::new(payload), Some("application/octet-stream"))?;
    let mut decoded = Vec::new();
    let written = data_uri.to_file_contents(&mut decoded)?;
    assert_eq!(written, Some(payload.len()));
    assert_eq!(decoded, payload);

    let policy = RedirectPolicy::new().allow_host("app.example.test")?;
    assert!(policy.is_safe_redirect("https://app.example.test/dashboard"));
    assert!(!policy.is_safe_redirect("//external.test/dashboard"));
    Ok(())
}

#[tokio::test]
async fn docs_cookbook_laravel_redirect_recipe() -> laravel::Result<()> {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(UriServiceProvider::new());
        })
        .with_config(|config, _| {
            let uri = config.section_mut::<UriConfig>();
            uri.allowed_redirect_hosts = "app.example.test,docs.example.test".into();
        })
        .create();
    app.boot().await?;

    let rules = Rules::new().field("next", [Rule::required(), UriRule::new().safe_redirect().into()]);
    let ok_data = Map::from_iter([("next".into(), json!("https://app.example.test/welcome"))]);
    let ok = app.scope(|| async { rules.validate(&ok_data).await }).await;
    assert!(ok.is_ok());

    let bad_data = Map::from_iter([("next".into(), json!("//external.test/phish"))]);
    let bad = app.scope(|| async { rules.validate(&bad_data).await }).await;
    assert!(bad.is_err());
    Ok(())
}
