# Migrating from PHP

This page lists each league/uri call and its Rust equivalent, for code moving from PHP.

| PHP | Rust |
| --- | --- |

| `UriString::parse`, `build`, `normalize`, `resolve` | `uri_string::{parse, build, normalize, resolve}` |
| `Encoder` component methods | `encoder::Component` and the decoding functions in `encoder` |
| `HostRecord`, `Idna\Converter`, `IPv4\Converter`, `IPv6\Converter` | `host` |
| `QueryString`, `KeyValuePair\Converter` | `query_string::Converter` |
| `Uri::new`, `Uri::fromComponents` | `Uri::new`, `Uri::from_components` |
| `Uri::resolve`, `Uri::relativize`, `Uri::normalize` | `Uri::resolve`, `Uri::relativize`, `Uri::normalize` |
| `Uri::fromFileContents`, `Uri::toFileContents` | `Uri::from_file_contents`, `Uri::to_file_contents` |
| `Http`, `HttpFactory`, `Builder` | `Http`, `HttpFactory`, `Builder` |
| `BaseUri`, `UriInfo`, `UriResolver` | `BaseUri` |
| `UriTemplate`, `Urn`, `UrlPattern`, `UrlPatternBuilder` | `UriTemplate`, `Urn`, `UrlPattern`, `UrlPatternBuilder` |

### Differences from PHP

- URI errors carry typed, credential-free messages. URI debug output redacts passwords. Explicit URI serialization preserves user information.
- The Rust IDNA implementation exposes a general validation diagnostic for errors that PHP's ICU binding identifies with individual flags.
- File conversion takes Rust readers and writers. Pass an explicit media type when the result depends on PHP fileinfo's type detection.
- Query processing bounds input size and nesting depth. URI template extraction bounds input length and candidate search work. URL pattern compilation bounds regex size and supports the Rust regex syntax.

### Untrusted HTTP targets

Use `security::RedirectPolicy` to validate the original redirect string against an exact host allowlist.
Use `security::SsrfPolicy` with your application's DNS resolver to validate outbound HTTP targets.
Connect to a returned address directly, preserve the original URI host for HTTP authority and TLS,
and repeat the check on each redirect.
