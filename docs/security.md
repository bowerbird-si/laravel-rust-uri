# Security

Review how `laravel-rust-uri` handles untrusted URIs, host normalization, open redirects, SSRF targets, parser work bounds, and embedded credentials.

## Trust boundaries

URIs supplied by users, headers, redirects, or webhooks are untrusted input. Core parsers such as `Uri::new` and `UriString::parse` enforce RFC 3986/3987 and scheme syntax for compatibility with `league/uri`, which means they accept schemes like `javascript:` or `data:` and legacy numeric registered names. Plain `UriRule` validates URI syntax only. Apply explicit policies before redirecting a browser or making an outbound network request.

The full threat model lives in [design/threat-model.md](../design/threat-model.md). Report vulnerabilities through GitHub private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).

## Open-redirect protection

Use `security::RedirectPolicy` (or `UriRule::new().safe_redirect()`) on the exact string sent in the `Location` header. Send that string without further decoding or rewriting.

```rust
use laravel_rust_uri::security::RedirectPolicy;

fn check_redirect(next: &str) -> Result<bool, laravel_rust_uri::security::TargetError> {
    let policy = RedirectPolicy::new().allow_host("app.example.test")?;
    Ok(policy.is_safe_redirect(next))
}
```

`RedirectPolicy::is_safe_redirect` enforces:

- A 16,384-byte input limit.
- Exact host allowlisting in lowercase ASCII (no implicit subdomains, no non-canonical IP spellings, no trailing numeric/hex labels).
- `https` only by default (opt into `http` via `allow_http(true)`).
- Rejection of network-path references (`//external.test`), backslashes (`/\external.test`), whitespace/control characters, single-percent-decoded `//` or `\`, authority userinfo (`@`), percent-encoded host delimiters, and invalid ports.

## SSRF protection

Use `security::SsrfPolicy` for outbound HTTP(S) targets such as webhooks or remote fetches:

```rust
use std::net::{IpAddr, Ipv4Addr};
use laravel_rust_uri::security::{SsrfPolicy, TargetError};

fn resolve_target(url: &str) -> Result<Vec<IpAddr>, TargetError> {
    SsrfPolicy.check_ssrf_target(url, |_ascii_host| {
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    })
}
```

`SsrfPolicy::check_ssrf_target`:

- Allows only `http` and `https` without userinfo, backslashes, or IPv6 zone identifiers.
- Canonicalizes legacy IPv4 spellings (`0177.0.0.1`, `0x7f000001`, `2130706433`, `127.1`, `127.0.0.1.`), fullwidth IDNA digits, IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`), and 6to4 (`[2002:7f00:0001::]`) via `security::canonical_ip`.
- Blocks loopback, private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`, `fe80::/10`), CGNAT (`100.64/10`), unspecified, multicast, documentation, and reserved addresses for both IP literals and every DNS answer (1 to 64 answers). This includes `192.88.99.0/24` and `3fff::/20`. [IANA IPv4 registry](https://www.iana.org/assignments/iana-ipv4-special-registry) [IANA IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry)

What your application must still do:

1. Connect directly to one of the `IpAddr` values returned by `check_ssrf_target` instead of letting the HTTP client perform a second DNS lookup (prevents DNS rebinding).
2. Keep the original URI host for the HTTP `Host` header and TLS SNI/certificate verification.
3. Re-run `check_ssrf_target` on every HTTP redirect hop before connecting.
4. If your deployment uses network-specific NAT64, filter its translation prefix before connecting. [RFC 6052 §2.2](https://www.rfc-editor.org/rfc/rfc6052.html#section-2.2)

## Host, IPv4, IPv6, and origin isolation

- `host::ipv4_decimal` enforces WHATWG remaining-byte widths on the final part without carry into earlier octets (`127.0.0.256` and `127.0.65536` return `None`).
- `Uri::origin` and `BaseUri::from` preserve compressed IPv6 for bracketed IPv6 hosts (`http://[::ffff:127.0.0.1]` and `http://[2002:7f00:1::]`) as distinct origins. Raw comparison candidates containing a backslash are cross-origin.
- A scoped IPv6 literal requires the `%25` delimiter, a nonempty printable ASCII scope without authority delimiters, and a first segment of `fe80`. `SsrfPolicy` rejects all scoped IPv6 targets.

## Credentials and work bounds

- `Debug` output on `Uri`, `Http`, `BaseUri`, `Builder`, `UriComponents`, and `AuthorityComponents` replaces passwords with `[REDACTED]`.
- `UriError`, `TemplateError`, and `PatternError` use static messages that never echo raw input or credentials.
- `UriError::Io` debug output shows only the I/O error kind. `UriConfig` debug output redacts the base URI and redirect allowlist. `UriConfig::validate` rejects userinfo in `URI_BASE_URI`.
- Query operations cap data at 1 MiB and 10,000 pairs, including empty pairs. Extraction and composition cap nesting at 32 levels.
- Data URIs cap decoded payloads at 16 MiB and encoded paths at 24 MiB. Both query and data URI limit violations return `UriError::Limit`.
- URI templates and URL patterns bound input, expansions, captures, and matching work.
- Both crates enforce `#![forbid(unsafe_code)]`, deny `unwrap`/`expect` in library code, and ship four `cargo-fuzz` targets with 36 committed seed files replayed in CI.
