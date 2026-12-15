//! Laravel configuration, provider lifecycle, URI operations and validation.

use std::net::{IpAddr, Ipv4Addr};

use laravel::{
    Application,
    config::Env,
    validation::{Rule, Rules, ValidationError},
};
use laravel_rust_uri::{
    ConfigError, DEFAULT_VALIDATION_MESSAGE, Uri, UriConfig, UriError, UriRule, UriService,
    UriServiceProvider, Variables,
    security::{RedirectPolicy, TargetError},
};
use serde_json::{Map, Value, json};

const BASE: &str = "https://example.test/docs/index";

fn application(settings: &[(&str, &str)]) -> Application {
    Application::configure()
        .replace_env(settings.iter().copied().collect())
        .with_providers(|providers| {
            providers.add(UriServiceProvider::new());
        })
        .create()
}

fn input(value: Value) -> Map<String, Value> {
    Map::from_iter([("destination".into(), value)])
}

fn rules(rule: UriRule) -> Rules {
    Rules::new().field("destination", [Rule::from(rule)])
}

fn messages(result: Result<(), ValidationError>) -> Vec<String> {
    let Err(ValidationError::Invalid(errors)) = result else {
        panic!("expected Laravel validation errors, got {result:?}");
    };
    errors.errors()["destination"].clone()
}

#[test]
fn config_defaults_allow_only_local_references() -> Result<(), ConfigError> {
    for config in [UriConfig::default(), UriConfig::from_env(&Env::default())] {
        config.validate()?;
        assert!(config.parsed_base_uri()?.is_none());
        assert_eq!(config.validation_message, DEFAULT_VALIDATION_MESSAGE);
        let policy = config.to_redirect_policy()?;
        assert!(policy.is_safe_redirect("/next"));
        assert!(!policy.is_safe_redirect("https://example.test/next"));
        assert!(!policy.is_safe_redirect("http://example.test/next"));
    }
    Ok(())
}

#[test]
fn config_reads_every_setting_from_the_environment() -> Result<(), ConfigError> {
    let env = [
        ("URI_BASE_URI", BASE),
        ("URI_ALLOWED_REDIRECT_HOSTS", "Example.test, bücher.example"),
        ("URI_ALLOW_HTTP_REDIRECTS", "true"),
        ("URI_ALLOW_RELATIVE_REDIRECTS", "false"),
        ("URI_VALIDATION_MESSAGE", "Check :attribute."),
    ]
    .into_iter()
    .collect();
    let config = UriConfig::from_env(&env);
    config.validate()?;
    assert_eq!(config.parsed_base_uri()?.as_ref().map(Uri::as_str), Some(BASE));
    assert_eq!(config.validation_message, "Check :attribute.");
    let policy = config.to_redirect_policy()?;
    assert!(policy.is_safe_redirect("http://example.test/next"));
    assert!(policy.is_safe_redirect("https://xn--bcher-kva.example/next"));
    assert!(!policy.is_safe_redirect("https://sub.example.test/next"));
    assert!(!policy.is_safe_redirect("/next"));
    Ok(())
}

#[test]
fn config_rejects_bad_base_hosts_and_userinfo() {
    let mut config = UriConfig::default();
    for base in ["", "../index", "//example.test/path", "https://[broken"] {
        config.base_uri = Some(base.into());
        assert_eq!(config.validate(), Err(ConfigError::InvalidBaseUri), "{base}");
    }
    for base in [
        "https://account:sample-password@example.test",
        "https://account@example.test",
        "https://@example.test",
    ] {
        config.base_uri = Some(base.into());
        assert_eq!(config.validate(), Err(ConfigError::BaseUriUserInfo));
    }
    config.base_uri = Some("https://account:sample-password@[broken".into());
    config.allowed_redirect_hosts = "account:allowlist-password@example.test".into();
    let debug = format!("{config:?}");
    assert!(!debug.contains("sample-password"));
    assert!(!debug.contains("allowlist-password"));
    let Err(error) = UriService::from_config(&config) else {
        panic!("service unexpectedly accepted a malformed base");
    };
    assert!(!format!("{error:?} {error}").contains("sample-password"));

    config.base_uri = None;
    for hosts in [
        "*.example.test",
        "https://example.test",
        "example.test:443",
        "example.test,",
        "0177.0.1",
    ] {
        config.allowed_redirect_hosts = hosts.into();
        assert_eq!(
            config.validate(),
            Err(ConfigError::InvalidRedirectHost),
            "{hosts}"
        );
    }
}

#[tokio::test]
async fn provider_boots_a_shared_service() -> Result<(), Box<dyn std::error::Error>> {
    let app = application(&[
        ("URI_BASE_URI", BASE),
        ("URI_ALLOWED_REDIRECT_HOSTS", "example.test"),
    ]);
    app.boot().await.map_err(|error| format!("{error:#}"))?;
    let first = app.resolve::<UriService>().await;
    let second = app.resolve::<UriService>().await;
    assert!(std::ptr::eq(&*first, &*second));
    assert_eq!(first.base_uri().map(Uri::as_str), Some(BASE));
    assert_eq!(first.parse("guide")?.as_str(), "https://example.test/docs/guide");
    assert!(first.is_safe_redirect("https://example.test/next"));
    Ok(())
}

#[tokio::test]
async fn provider_fails_boot_for_invalid_settings() {
    for (key, value) in [
        ("URI_BASE_URI", "/relative"),
        ("URI_BASE_URI", "https://user:sample-password@example.test"),
        ("URI_ALLOWED_REDIRECT_HOSTS", "*.example.test"),
    ] {
        let Err(error) = application(&[(key, value)]).boot().await else {
            panic!("boot accepted invalid {key}");
        };
        assert_eq!(error.status().as_u16(), 500);
        let report = format!("{error:#}");
        assert!(report.contains(key), "{report}");
        assert!(!report.contains("sample-password"));
    }
}

#[test]
fn service_uses_its_base_and_policy() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = UriConfig::default();
    config.base_uri = Some(BASE.into());
    config.allowed_redirect_hosts = "example.test".into();
    config.allow_relative_redirects = false;
    let service = UriService::from_config(&config)?.clone();

    assert_eq!(service.base_uri().map(Uri::as_str), Some(BASE));
    assert_eq!(
        service.parse("?mode=print")?.as_str(),
        "https://example.test/docs/index?mode=print"
    );
    assert_eq!(service.resolve("../help")?.as_str(), "https://example.test/help");
    assert_eq!(
        service.relativize("https://example.test/docs/guide")?.as_str(),
        "guide"
    );
    assert_eq!(
        service.relativize("https://external.test/guide")?.as_str(),
        "https://external.test/guide"
    );
    let variables = Variables::from([("term".into(), "café au lait".into())]);
    assert_eq!(
        service.expand_template("search{?term}", &variables)?.as_str(),
        "https://example.test/docs/search?term=caf%C3%A9%20au%20lait"
    );
    assert!(service.expand_template("{broken", &variables).is_err());
    assert!(
        service
            .redirect_policy()
            .is_safe_redirect("https://example.test/next")
    );
    assert!(!service.is_safe_redirect("/next"));
    Ok(())
}

#[test]
fn service_without_base_parses_references_and_resolves_absolute_targets() -> Result<(), UriError> {
    let service = UriService::new();
    assert!(service.base_uri().is_none());
    assert_eq!(service.parse("../guide")?.as_str(), "../guide");
    assert!(service.parse("https://[broken").is_err());
    assert_eq!(
        service.resolve("https://example.test/a/../b")?.as_str(),
        "https://example.test/b"
    );
    assert!(matches!(service.resolve("../guide"), Err(UriError::Base)));
    assert!(matches!(service.relativize("/guide"), Err(UriError::Base)));
    Ok(())
}

#[test]
fn service_checks_all_resolved_addresses() -> Result<(), TargetError> {
    let service = UriService::new();
    let public = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let addresses = service.check_ssrf_target("https://bücher.example/next", |host| {
        assert_eq!(host, "xn--bcher-kva.example");
        vec![public]
    })?;
    assert_eq!(addresses, [public]);
    assert_eq!(
        service.check_ssrf_target("https://example.test/", |_| vec![public, loopback]),
        Err(TargetError::Forbidden)
    );
    assert_eq!(
        service.check_ssrf_target("http://127.0.0.1/", |_| panic!("IP literals bypass DNS")),
        Err(TargetError::Forbidden)
    );
    Ok(())
}

#[tokio::test]
async fn rule_validates_uri_syntax_and_value_type() {
    let rules = rules(UriRule::new());
    for valid in [
        "https://bücher.example/café",
        "urn:example:item",
        "../guide",
        "//example.test/",
    ] {
        assert!(rules.validate(&input(json!(valid))).await.is_ok(), "{valid}");
    }
    for invalid in [
        json!("https://[broken"),
        json!(":bad"),
        json!([]),
        json!(false),
        json!(42),
    ] {
        assert_eq!(
            messages(rules.validate(&input(invalid)).await),
            [DEFAULT_VALIDATION_MESSAGE.replace(":attribute", "destination")]
        );
    }
}

#[tokio::test]
async fn rule_applies_scheme_absolute_and_userinfo_constraints() {
    let schemes = rules(UriRule::new().schemes(["HTTPS", "http"]));
    for valid in ["https://example.test", "HTTP://example.test"] {
        assert!(schemes.validate(&input(json!(valid))).await.is_ok(), "{valid}");
    }
    for invalid in ["ftp://example.test", "//example.test", "/next"] {
        assert!(
            schemes.validate(&input(json!(invalid))).await.is_err(),
            "{invalid}"
        );
    }
    let absolute = rules(UriRule::new().absolute_only());
    assert!(absolute.validate(&input(json!("urn:example:item"))).await.is_ok());
    assert!(absolute.validate(&input(json!("//example.test"))).await.is_err());

    let no_userinfo = rules(UriRule::new().reject_userinfo());
    assert!(
        no_userinfo
            .validate(&input(json!("https://example.test")))
            .await
            .is_ok()
    );
    for invalid in [
        "https://name:sample-password@example.test",
        "https://@example.test",
    ] {
        assert!(no_userinfo.validate(&input(json!(invalid))).await.is_err());
    }
}

#[tokio::test]
async fn rule_checks_redirects_using_the_original_input() -> Result<(), TargetError> {
    let default = rules(UriRule::new().safe_redirect());
    assert!(default.validate(&input(json!("/next"))).await.is_ok());
    assert!(
        default
            .validate(&input(json!("https://example.test")))
            .await
            .is_err()
    );

    let policy = RedirectPolicy::new().allow_host("example.test")?;
    let explicit = rules(UriRule::new().with_redirect_policy(policy));
    assert!(
        explicit
            .validate(&input(json!("https://example.test/next")))
            .await
            .is_ok()
    );
    for invalid in [
        "//external.test/next",
        "/%2Fexternal.test/next",
        "https://example.test.external.test/",
        "https://example.test@external.test/",
        "https://external.test@example.test/",
        "http://example.test/next",
    ] {
        assert!(
            explicit.validate(&input(json!(invalid))).await.is_err(),
            "{invalid}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn rule_uses_the_service_policy_and_configured_or_custom_message()
-> Result<(), Box<dyn std::error::Error>> {
    let app = application(&[
        ("URI_ALLOWED_REDIRECT_HOSTS", "example.test"),
        ("URI_ALLOW_RELATIVE_REDIRECTS", "false"),
        ("URI_VALIDATION_MESSAGE", "Check :attribute."),
    ]);
    app.boot().await.map_err(|error| format!("{error:#}"))?;
    app.scope(async || {
        let shared = rules(UriRule::new().safe_redirect());
        assert!(
            shared
                .validate(&input(json!("https://example.test")))
                .await
                .is_ok()
        );
        assert_eq!(
            messages(shared.validate(&input(json!("/next"))).await),
            ["Check destination."]
        );

        let local = rules(UriRule::new().with_redirect_policy(RedirectPolicy::new()));
        assert!(local.validate(&input(json!("/next"))).await.is_ok());
        assert!(
            local
                .validate(&input(json!("https://example.test")))
                .await
                .is_err()
        );

        for custom in [
            UriRule::new().with_message("Enter :attribute.").into(),
            UriRule::new()
                .with_message("Previous.")
                .message("Enter :attribute."),
        ] {
            let rules = Rules::new().field("destination", [custom]);
            assert_eq!(
                messages(rules.validate(&input(json!("https://[broken"))).await),
                ["Enter destination."]
            );
        }
    })
    .await;
    Ok(())
}

#[tokio::test]
async fn rule_leaves_missing_null_and_empty_values_to_required() {
    let optional = UriRule::new().safe_redirect().absolute_only();
    let required = Rules::new().field("destination", [Rule::required(), optional.clone().into()]);
    let optional = rules(optional);
    for value in [Map::new(), input(Value::Null), input(json!(""))] {
        assert!(optional.validate(&value).await.is_ok());
        assert_eq!(
            messages(required.validate(&value).await),
            ["The destination field is required."]
        );
    }
}

#[tokio::test]
async fn rule_uses_the_default_policy_in_an_app_without_the_provider() {
    let app = Application::configure().replace_env(Env::default()).create();
    app.scope(async || {
        let rules = rules(UriRule::new().safe_redirect());
        assert!(rules.validate(&input(json!("/next"))).await.is_ok());
        assert_eq!(
            messages(rules.validate(&input(json!("https://example.test"))).await),
            [DEFAULT_VALIDATION_MESSAGE.replace(":attribute", "destination")]
        );
    })
    .await;
}

#[tokio::test]
async fn rule_rejects_redirects_over_the_input_limit() {
    let rules = rules(UriRule::new().safe_redirect());
    let local = format!("/{}", "x".repeat(16_383));
    assert!(rules.validate(&input(json!(local))).await.is_ok());
    for target in [format!("{local}x"), format!("data:,{}", "x".repeat(16_384))] {
        assert_eq!(
            messages(rules.validate(&input(json!(target))).await),
            [DEFAULT_VALIDATION_MESSAGE.replace(":attribute", "destination")]
        );
    }
}

#[tokio::test]
async fn rule_fails_closed_when_the_registered_service_factory_fails() {
    struct FailingProvider;

    impl laravel::foundation::ServiceProvider for FailingProvider {
        fn register(&self, app: &mut laravel::container::Registrar) {
            app.singleton(|_| async {
                Err::<UriService, _>(laravel::abort_with(500, "URI service factory failed"))
            });
        }
    }

    let app = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(FailingProvider);
        })
        .create();
    app.scope(async || {
        let rules = rules(UriRule::new().safe_redirect());
        assert!(rules.validate(&input(json!("/next"))).await.is_err());
    })
    .await;
}

#[test]
fn service_parse_with_base_rejects_oversized_data_uri_preflight() -> Result<(), ConfigError> {
    let mut config = UriConfig::default();
    config.base_uri = Some(BASE.into());
    let service = UriService::from_config(&config)?;
    let oversized = format!("data:,{}", "a".repeat(24 * 1024 * 1024 + 1));
    assert!(matches!(service.parse(&oversized), Err(UriError::Limit)));
    Ok(())
}
