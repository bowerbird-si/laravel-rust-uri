# Getting started

Install `laravel-rust-uri`, parse and normalize your first URI, and wire `UriServiceProvider` and `UriRule` into a Laravel for Rust application.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- `laravel-rust` 0.3 for the Laravel adapter (`laravel-rust-uri-core` has no framework dependency)

## Installation

Add the Laravel adapter to your application:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-uri laravel-rust-uri
```

Or add only the framework-free core crate:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-uri laravel-rust-uri-core
```

## Minimal example

This matches `crates/laravel-rust-uri/examples/quickstart.rs`, which compiles and runs in CI:

```rust
use laravel_rust_uri::{Uri, UriTemplate, Variables, security::RedirectPolicy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uri = Uri::new("HTTPS://EXAMPLE.TEST:443/docs/./%7Eguide")?;
    let base = uri.normalize()?;
    assert_eq!(base.as_str(), "https://example.test/docs/~guide");
    assert_eq!(base.resolve("../help")?.as_str(), "https://example.test/help");

    let template = UriTemplate::new("/search{?q}")?;
    let variables = Variables::from([("q".into(), "uri templates".into())]);
    let target = template.expand(&variables, None)?;
    assert_eq!(target.as_str(), "/search?q=uri%20templates");

    let policy = RedirectPolicy::new().allow_host("example.test")?;
    assert!(policy.is_safe_redirect(target.as_str()));
    assert!(!policy.is_safe_redirect("https://external.test/search"));
    Ok(())
}
```

## Register the Laravel service provider

Register `UriServiceProvider` when you want a shared `UriService` configured from environment variables:

```rust
use laravel::Application;
use laravel_rust_uri::{UriConfig, UriServiceProvider};

fn configure_app() {
    let _builder = Application::configure()
        .with_providers(|providers| {
            providers.add(UriServiceProvider::new());
        })
        .with_config(|config, _| {
            let uri = config.section_mut::<UriConfig>();
            uri.base_uri = Some("https://app.example.test/v1/".into());
            uri.allowed_redirect_hosts = "app.example.test,docs.example.test".into();
        });
}
```

### Configuration keys

| Field on `UriConfig` | Environment variable | Default | Purpose |
| --- | --- | --- | --- |
| `base_uri` | `URI_BASE_URI` | `None` | Optional absolute base URI for `UriService::parse`, `resolve`, and `relativize` (userinfo is rejected) |
| `allowed_redirect_hosts` | `URI_ALLOWED_REDIRECT_HOSTS` | `""` | Comma-separated exact host allowlist for `RedirectPolicy` |
| `allow_http_redirects` | `URI_ALLOW_HTTP_REDIRECTS` | `false` | Allow `http://` in addition to `https://` for allowed hosts |
| `allow_relative_redirects` | `URI_ALLOW_RELATIVE_REDIRECTS` | `true` | Allow local relative references in `RedirectPolicy` |
| `validation_message` | `URI_VALIDATION_MESSAGE` | `"The :attribute must be a valid URI."` | Default Laravel validation failure template for `UriRule` |

Invalid settings fail fast during application boot.

## Next

- Read [URIs, hosts, and resolution](uri-and-resolution.md) for parsing, normalization, IDN, IPv4/IPv6, `data:`, `file:`, and `urn:` APIs.
- Read [Templates and URL patterns](templates-and-patterns.md) for RFC 6570 templates and WHATWG URL patterns.
- Read [Security](security.md) before accepting untrusted redirects or outbound request targets.
