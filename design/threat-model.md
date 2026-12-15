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
| Open-redirect bypass via network-path references, backslashes, userinfo, percent-encoded delimiters, or non-canonical IP spellings | `security::RedirectPolicy::is_safe_redirect` inspects the exact string sent in the `Location` header. It rejects inputs over 16,384 bytes, leading `//`, backslashes, whitespace/controls, single-percent-decoded `//` or `\` or controls, userinfo, out-of-range ports, percent-encoded host delimiters, non-canonical IP spellings, trailing numeric/hex labels, and schemes/hosts outside the exact allowlist. `UriRule::safe_redirect` wires this check into Laravel validation. | `crates/laravel-rust-uri-core/src/security.rs`, `crates/laravel-rust-uri/src/rule.rs` |
| SSRF bypass via non-canonical IPv4, IPv4-mapped IPv6, 6to4, zone IDs, or private DNS answers | `security::canonical_ip` resolves legacy IPv4 forms (octal, hex, decimal, shorthand, trailing dot), percent-decoded/IDNA hostnames, IPv4-mapped IPv6, and 6to4 addresses to their embedded IPv4 address. `security::SsrfPolicy::check_ssrf_target` restricts schemes to `http`/`https`, rejects userinfo and IPv6 zone IDs, blocks loopback, private, link-local, unspecified, multicast, CGNAT and special-use ranges, including IPv4 relay anycast `192.88.99.0/24` and IPv6 documentation `3fff::/20`, validates every returned DNS address (1..=64 answers), and returns the checked `Vec<IpAddr>` so callers connect directly without re-resolving. | `crates/laravel-rust-uri-core/src/security.rs`, `crates/laravel-rust-uri-core/src/host.rs` |
| Origin confusion between IPv6 literals and IPv4 hosts | `Uri::origin` and `BaseUri::from` preserve compressed IPv6 for bracketed IPv6 hosts (`[::ffff:127.0.0.1]`, `[2002:7f00:1::]`) as distinct origins. A raw comparison candidate containing a backslash is cross-origin. | `crates/laravel-rust-uri-core/src/uri.rs`, `crates/laravel-rust-uri-core/src/http.rs` |
| IPv4 octet-overflow carry confusion | `host::ipv4_decimal` enforces the WHATWG remaining-byte width for the final part (`count == 1..=4`) without carry or wrapping into earlier octets, rejecting forms like `127.0.0.256` and `127.0.65536`. | `crates/laravel-rust-uri-core/src/host.rs` |
| Link-local IPv6 zone ID smuggling on non-link-local addresses | `HostRecord` and `IPv6` validation accept `%25` zone identifiers only for `fe80::` link-local IPv6 addresses with nonempty printable ASCII scope IDs free of authority delimiters, rejecting `[2001:db8::1%25eth0]`, `[::1%25lo]`, and `[::ffff:169.254.169.254%25eth0]`. | `crates/laravel-rust-uri-core/src/host.rs` |
| Authority `@` smuggling | `uri_string::parse_authority` splits on the first `@`, and `HostRecord` rejects any `@` in the host component, so `u@a.example@b.example` fails with `UriError::Host`. Nonempty ports require ASCII digits and a leading plus returns `UriError::Port`. | `crates/laravel-rust-uri-core/src/uri_string.rs`, `crates/laravel-rust-uri-core/src/host.rs` |
| Credential leakage in logs, errors, and configuration | `Debug` implementations on `Uri`, `Http`, `BaseUri`, `Builder`, `UriComponents`, and `AuthorityComponents` replace passwords with `[REDACTED]`. `UriError`, `TemplateError`, and `PatternError` carry static, credential-free messages. `UriError::Io` debug output shows the error kind. `UriConfig` debug output redacts the base URI and redirect allowlist, and config validation rejects base userinfo. | `crates/laravel-rust-uri-core/src/{uri,http,uri_string,error}.rs`, `crates/laravel-rust-uri/src/config.rs` |
| ReDoS and allocation DoS in templates, patterns, queries, and data URIs | `UrlPattern` compiles expressions with Rust's linear-time `regex` crate (no lookaround or backreferences) with bounded pattern length and regex size limits. `UriTemplate` bounds template length, expansion length, expression count, and extraction search budget. Query operations cap data at 1 MiB and 10,000 pairs, including empty pairs. Extraction and composition cap nesting at 32 levels. Data URI paths are limited to 24 MiB encoded and 16 MiB decoded. Query and data limits return `UriError::Limit`. | `crates/laravel-rust-uri-core/src/{url_pattern,template,query_string}.rs` |
| Parser panics or undefined behaviour on hostile input | `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"` across both crates. Four `cargo-fuzz` targets (`parse_uri`, `parse_host`, `parse_template`, `parse_url_pattern`) with 36 committed seeds are replayed on every CI test run. | `Cargo.toml`, `fuzz/`, `crates/laravel-rust-uri-core/tests/fuzz_corpus.rs` |

## Assumptions

- Plain `UriRule` validates URI syntax only. `Uri::new` and `UriString::parse` accept valid schemes such as `javascript:` and `data:`.
- Untrusted redirects require `RedirectPolicy::is_safe_redirect` or `UriRule::new().safe_redirect()` on the exact string emitted in the `Location` header. Send that string without subsequent decoding or rewriting.
- Outbound HTTP requests require `SsrfPolicy::check_ssrf_target`. Connect directly to one of the returned `IpAddr` values, preserve the original host for the HTTP `Host` header and TLS SNI and certificate verification, and revalidate each redirect hop before connecting.
- Deployments using network-specific NAT64 must filter their own translation prefix before connecting. The prefix is defined by the deployment. [RFC 6052 §2.2](https://www.rfc-editor.org/rfc/rfc6052.html#section-2.2)
- Applications using `Uri::to_unix_path`, `Uri::to_windows_path`, `Uri::from_file_contents`, or `Uri::to_file_contents` enforce their own filesystem directory allowlists before opening local files.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent `gpt-6.2-astra` security review at `xhigh`, all 323 PHP parity fixtures, all security and adapter tests, and all four fuzz targets over their committed corpora.
