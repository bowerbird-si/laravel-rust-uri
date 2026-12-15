# Cookbook

End-to-end recipes for validating redirects, guarding outbound webhooks against SSRF, generating RFC 6570 API links, and matching tenant URLs.

## 1. Validate a login redirect in Laravel

**Goal:** accept a `next` redirect parameter that stays on your app or an explicit allowlist of hosts, rejecting open-redirect bypasses before issuing a redirect response.

**Setup:** register `UriServiceProvider` and configure `URI_ALLOWED_REDIRECT_HOSTS` (or set `UriConfig::allowed_redirect_hosts`).

```rust
use laravel::{
    Application,
    validation::{Rule, Rules},
};
use laravel_rust_uri::{UriConfig, UriRule, UriServiceProvider};
use serde_json::{Map, json};

async fn validate_next_redirect(next: &str) -> laravel::Result<bool> {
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

    let rules = Rules::new().field(
        "next",
        [Rule::required(), UriRule::new().safe_redirect().into()],
    );
    let data = Map::from_iter([("next".into(), json!(next))]);
    let outcome = app.scope(|| async { rules.validate(&data).await }).await;
    Ok(outcome.is_ok())
}
```

**How it works and pitfalls:** `UriRule::safe_redirect()` checks the raw string against the `RedirectPolicy` owned by `UriService`, rejecting `//external.test`, `/\external.test`, `/%2fexternal.test`, authority userinfo smuggling (embedded `@` before the host), and non-canonical IP spellings. Always validate the original request parameter before any URL rewriting.

## 2. Guard an outbound webhook URL against SSRF

**Goal:** validate a customer-provided webhook URL and resolve it to safe public IP addresses before making an outbound HTTP request.

```rust
use std::net::{IpAddr, Ipv4Addr};
use laravel_rust_uri::security::{SsrfPolicy, TargetError};

fn resolve_webhook(url: &str) -> Result<Vec<IpAddr>, TargetError> {
    SsrfPolicy.check_ssrf_target(url, |ascii_domain| {
        // Replace with your async DNS resolver lookup for `ascii_domain`.
        if ascii_domain == "hooks.example.test" {
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        } else {
            vec![]
        }
    })
}
```

**How it works and pitfalls:** `check_ssrf_target` rejects non-HTTP(S) schemes, userinfo, IPv6 zone IDs, and private/loopback/link-local/metadata addresses across octal, hex, decimal, short, IPv4-mapped IPv6, and 6to4 encodings. Connect your HTTP client directly to one of the returned `IpAddr` values, keep the original host for the `Host` header and TLS SNI, and re-run `check_ssrf_target` on every redirect hop.

## 3. Generate RFC 6570 paginated API links

**Goal:** expand a single URI template with shared defaults and per-page variables against your API base URI.

```rust
use laravel_rust_uri::{TemplateError, UriTemplate, Variable, Variables};

fn page_link(page: u32, filters: &[&str]) -> Result<String, TemplateError> {
    let template = UriTemplate::new("/v{ver}/orders{?page,status*}")?
        .with_default_variables(Variables::from([("ver".into(), Variable::from("2"))]));

    let variables = Variables::from([
        ("page".into(), Variable::from(page.to_string())),
        (
            "status".into(),
            Variable::List(filters.iter().map(|s| (*s).to_owned()).collect()),
        ),
    ]);
    let uri = template.expand(&variables, Some("https://api.example.test"))?;
    Ok(uri.to_string())
}
```

**How it works and pitfalls:** use `expand_or_fail` if omitting a variable should fail loudly instead of dropping the undefined parameter.

## 4. Convert bytes to a `data:` URI and back

**Goal:** serialize in-memory bytes as an RFC 2397 base64 `data:` URI and decode it back to a writer without temporary files.

```rust
use std::io::Cursor;
use laravel_rust_uri::{Uri, UriError};

fn roundtrip_data_uri(payload: &[u8]) -> Result<(String, Vec<u8>), UriError> {
    let uri = Uri::from_file_contents(Cursor::new(payload), Some("application/octet-stream"))?;
    let mut decoded = Vec::new();
    let _written = uri.to_file_contents(&mut decoded)?;
    Ok((uri.to_string(), decoded))
}
```

**How it works and pitfalls:** pass an explicit media type (`Some("image/png")`, `Some("text/csv")`) whenever exact MIME preservation matters. Passing `None` uses bounded built-in text/binary detection rather than `libmagic`.

## 5. Dispatch tenant webhook URLs with `UrlPattern`

**Goal:** match a multi-tenant HTTPS endpoint and extract strongly typed path parameters.

```rust
use laravel_rust_uri::{MatchMode, PatternError, PatternType, UrlPatternBuilder};

fn parse_tenant_order(url: &str) -> Result<Option<(String, i64)>, PatternError> {
    let pattern = UrlPatternBuilder::new()
        .scheme(Some("https"))
        .host(Some(":tenant.example.test"))
        .path(Some(r"/orders/:id(\d+)"))
        .build(MatchMode::CaseSensitive, Some(PatternType::Absolute))?;

    let Some(result) = pattern.extract(url)? else {
        return Ok(None);
    };
    let tenant = result
        .component("host")
        .and_then(|c| c.string("tenant", None));
    let id = result
        .component("path")
        .and_then(|c| c.integer("id", None));
    Ok(tenant.zip(id))
}
```

**How it works and pitfalls:** `UrlPatternBuilder` compiles each component separately with Rust's linear-time regex engine. Avoid PCRE-only lookaround assertions, which return `PatternError::Regex`.
