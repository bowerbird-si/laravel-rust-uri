# Troubleshooting

Diagnose common parsing, scheme validation, template, URL pattern, redirect, and configuration errors in `laravel-rust-uri`.

## `UriError::Scheme` when parsing `http:`, `ws:`, `ftp:`, or `mailto:`

- **Symptom:** `Uri::new("http:///path")`, `Uri::new("wss://example.test/#frag")`, or `Uri::new("ftp://example.test/file?a=1")` returns `Err(UriError::Scheme)`.
- **Cause:** `Uri` enforces scheme-specific rules matching `league/uri` (`http`/`https` require a non-empty host; `ws`/`wss` forbid fragments; `ftp` forbids queries and fragments; `about`/`data`/`javascript` forbid authorities, queries, and fragments).
- **Fix:** fix the input URI, or use `uri_string::parse` when you need raw RFC 3986 component splitting without scheme-specific validation.

## `UriError::Port` on `Http::new` or `Builder::port`

- **Symptom:** `Http::new("http://example.test:70000/")` returns `Err(UriError::Port)`.
- **Cause:** `Http` enforces PSR-7 TCP/UDP port bounds (`0..=65535`), whereas `Uri::new` accepts any non-negative RFC 3986 port integer.
- **Fix:** validate ports are within `0..=65535` (or `1..=65535` for `RedirectPolicy` / `SsrfPolicy`).

## `UriError::Base` from `UriService::relativize` or `uri_string::resolve`

- **Symptom:** calling `UriService::relativize` or `uri_string::resolve("../a", None)` fails with `Err(UriError::Base)`.
- **Cause:** resolving a relative reference or relativizing a target requires an absolute base URI with a scheme.
- **Fix:** configure `URI_BASE_URI` (or `UriConfig::base_uri`), or pass an explicit absolute base URI to `Uri::new(base)?.resolve(target)`.

## `ConfigError::BaseUriUserInfo` at application boot

- **Symptom:** `Application::boot()` fails when `URI_BASE_URI` contains `user:pass@`.
- **Cause:** `UriConfig::validate` rejects embedded credentials in `URI_BASE_URI` to avoid leaking secrets in resolved links or configuration dumps.
- **Fix:** remove userinfo from `URI_BASE_URI` and supply authentication separately via request headers.

## `PatternError::Regex` in `UrlPattern`

- **Symptom:** `UrlPattern::from` rejects a custom regex group containing lookahead (`(?=...)`), lookbehind (`(?<=...)`), or backreferences (`\1`).
- **Cause:** `UrlPattern` uses Rust's linear-time `regex` engine to prevent ReDoS on untrusted URLs.
- **Fix:** rewrite the component pattern without lookaround or backreferences, or inspect extracted values in Rust after matching.

## `TemplateError::Limit` or `UriError::Limit`

- **Symptom:** expanding/extracting a large template or deeply nested bracketed query returns `Limit`.
- **Cause:** built-in safety caps protect workers from memory and CPU exhaustion (8,192 bytes for templates/patterns, 65,536 bytes for template expansion/extraction, 32 levels for bracketed query nesting).
- **Fix:** reject or split oversized untrusted inputs before passing them to the parser.

## `RedirectPolicy::is_safe_redirect` rejects an allowed IP or domain

- **Symptom:** a redirect to `https://0177.0.0.1/`, `https://example.test./`, an authority containing userinfo (`@`), or `http://app.example.test/` returns `false`.
- **Cause:** `RedirectPolicy` requires HTTPS by default (`allow_http(false)`), rejects userinfo, trailing numeric labels, and non-canonical IP spellings, and checks exact lowercase ASCII host matches.
- **Fix:** allow the canonical host via `RedirectPolicy::allow_host("app.example.test")` (or `URI_ALLOWED_REDIRECT_HOSTS`) and opt into HTTP only when required (`allow_http(true)` / `URI_ALLOW_HTTP_REDIRECTS=true`).

## `Uri::from_file_contents` uses `application/octet-stream` instead of a specific MIME type

- **Symptom:** building a `data:` URI from a byte stream with `media_type = None` does not match PHP `ext-fileinfo` MIME detection for specialised formats.
- **Cause:** `laravel-rust-uri-core` does not depend on `libmagic`; automatic detection distinguishes UTF-8 text (`text/plain`) from binary (`application/octet-stream`).
- **Fix:** pass an explicit media type such as `Some("image/png")` or `Some("application/pdf")` to `Uri::from_file_contents`.
