# Threat model

`laravel-rust-uri` parses, normalizes, resolves, expands, and matches URIs, hosts, query strings, URNs, RFC 6570 URI templates, and WHATWG URL patterns from untrusted input.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`UriConfig`, `RedirectPolicy` allowlists, `URI_BASE_URI`, route templates, and pattern definitions) | Incoming URI strings, redirect query parameters, webhook URLs, `Host` / server headers, template variable values, query strings, `data:` payloads, and `file:` paths |
| Caller-supplied DNS resolver callback and HTTP client connection layer | DNS answers returned for external hostnames (checked by `SsrfPolicy` before connecting) |

Adversaries:

- A remote caller supplying crafted redirect targets (`//external.test`, `/\external.test`, `/%2fexternal.test`, `https://allowed.test\@external.test/`, `https://allowed.test@external.test/`, `javascript:...`, `data:...`, control characters, or alternate IPv4/IPv6 spellings) to trigger open redirects or XSS.
- A remote caller supplying outbound fetch or webhook URLs targeting loopback, private, link-local, metadata (`169.254.169.254`), CGNAT, multicast, or reserved networks via octal (`0177.0.0.1`), hexadecimal (`0x7f000001`), integer (`2130706433`), shorthand (`127.1`), trailing-dot, percent-encoded, fullwidth IDNA, IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`), 6to4 (`[2002:7f00:0001::]`), or link-local zoned IPv6 (`[fe80::1%25eth0]`) forms.
- A remote caller submitting deeply nested bracketed query strings, oversized templates, adversarial `UriTemplate` extraction inputs, or pathological `UrlPattern` regex inputs to exhaust CPU or memory (ReDoS / allocation DoS).
- Log aggregators or error handlers inspecting debug or error output of URIs that carry userinfo passwords.

## Assets

- Integrity of host, scheme, and origin decisions for redirects and outbound requests.
- Confidentiality of embedded URI credentials in debug logs and error messages.
- Worker CPU and memory availability when parsing untrusted URIs, queries, templates, and URL patterns.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Open-redirect bypass via network-path references, backslashes, userinfo, percent-encoded delimiters, or non-canonical IP spellings | `security::RedirectPolicy::is_safe_redirect` inspects the raw target before rewriting. It rejects inputs over 16,384 bytes, leading `//`, backslashes, whitespace/controls, single-percent-decoded `//` or `\` or controls, userinfo, out-of-range ports, percent-encoded host delimiters, non-canonical IP spellings, trailing numeric/hex labels, and schemes/hosts outside the exact allowlist. `UriRule::safe_redirect` wires this check into Laravel validation. | `crates/laravel-rust-uri-core/src/security.rs`, `crates/laravel-rust-uri/src/rule.rs` |
| SSRF bypass via non-canonical IPv4, IPv4-mapped IPv6, 6to4, zone IDs, or private DNS answers | `security::canonical_ip` resolves legacy IPv4 forms (octal, hex, decimal, shorthand, trailing dot), percent-decoded/IDNA hostnames, IPv4-mapped IPv6, and 6to4 addresses to their embedded IPv4 address. `security::SsrfPolicy::check_ssrf_target` restricts schemes to `http`/`https`, rejects userinfo and IPv6 zone IDs, blocks loopback/private/link-local/unspecified/multicast/CGNAT/documentation/reserved IPv4 and non-global-unicast IPv6, validates every returned DNS address (1..=64 answers), and returns the checked `Vec<IpAddr>` so callers connect directly without re-resolving. | `crates/laravel-rust-uri-core/src/security.rs`, `crates/laravel-rust-uri-core/src/host.rs` |
| Origin confusion between IPv6 literals and IPv4 hosts | `Uri::origin` and `BaseUri::from` preserve compressed IPv6 for bracketed IPv6 hosts (`[::ffff:127.0.0.1]`, `[2002:7f00:1::]`) rather than collapsing them to IPv4 origins. Embedded IPv4 extraction stays scoped to `host::ipv4_decimal`, `host::is_ipv4`, and `security::canonical_ip`. | `crates/laravel-rust-uri-core/src/uri.rs`, `crates/laravel-rust-uri-core/src/http.rs` |
| IPv4 octet-overflow carry confusion | `host::ipv4_decimal` enforces the WHATWG remaining-byte width for the final part (`count == 1..=4`) without carry or wrapping into earlier octets, rejecting forms like `127.0.0.256` and `127.0.65536`. | `crates/laravel-rust-uri-core/src/host.rs` |
| Link-local IPv6 zone ID smuggling on non-link-local addresses | `HostRecord` and `IPv6` validation accept `%25` zone identifiers only for `fe80::` link-local IPv6 addresses with ASCII non-delimiter scope IDs, rejecting `[2001:db8::1%25eth0]`, `[::1%25lo]`, and `[::ffff:169.254.169.254%25eth0]`. | `crates/laravel-rust-uri-core/src/host.rs` |
| Authority `@` smuggling | `uri_string::parse_authority` splits on the first `@`, and `HostRecord` rejects any `@` in the host component, so `u@a.example@b.example` fails with `UriError::Host`. | `crates/laravel-rust-uri-core/src/uri_string.rs`, `crates/laravel-rust-uri-core/src/host.rs` |
| Credential leakage in logs, errors, and configuration | `Debug` implementations on `Uri`, `Http`, `BaseUri`, `Builder`, `UriComponents`, and `AuthorityComponents` replace passwords with `[REDACTED]`. `UriError`, `TemplateError`, and `PatternError` carry static, credential-free messages. `UriConfig::validate` rejects userinfo in `URI_BASE_URI`. | `crates/laravel-rust-uri-core/src/{uri,http,uri_string,error}.rs`, `crates/laravel-rust-uri/src/config.rs` |
| ReDoS and allocation DoS in templates, patterns, and queries | `UrlPattern` compiles expressions with Rust's linear-time `regex` crate (no lookaround or backreferences) with bounded pattern length and regex size limits. `UriTemplate` bounds template length, expansion length, expression count, and extraction search budget. `QueryString` bounds input size, bracket nesting depth, and composed output size. | `crates/laravel-rust-uri-core/src/{url_pattern,template,query_string}.rs` |
| Parser panics or undefined behaviour on hostile input | `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"` across both crates. Four `cargo-fuzz` targets (`parse_uri`, `parse_host`, `parse_template`, `parse_url_pattern`) with 32 committed seeds are replayed on every CI test run. | `Cargo.toml`, `fuzz/`, `crates/laravel-rust-uri-core/tests/fuzz_corpus.rs` |

## Assumptions

- Outbound HTTP clients using `SsrfPolicy::check_ssrf_target` connect directly to one of the returned `IpAddr` values, preserve the original URI host for the HTTP `Host` header and TLS SNI/certificate verification, and re-run `check_ssrf_target` on every HTTP redirect hop to prevent DNS rebinding and redirect-to-internal bypasses.
- Applications using `Uri::to_unix_path`, `Uri::to_windows_path`, or `Uri::from_file_contents` enforce their own filesystem directory allowlists before reading or writing local files.
- `Uri::new` and `UriString::parse` implement RFC 3986/3987 compatibility with `league/uri` 7.10.1 and therefore accept schemes such as `javascript:` or `data:` and legacy IPv4 registered names when called directly. Untrusted redirects and outbound HTTP requests must go through `RedirectPolicy`, `SsrfPolicy`, or `UriRule`.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent `gpt-6.2-astra` security review at `xhigh`, all 323 PHP parity fixtures, all security and adapter tests, and all four fuzz targets over their committed corpora.
