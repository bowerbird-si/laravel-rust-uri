# Migrating from PHP

Map calls from `league/uri` 7.10.1 and `league/uri-interfaces` 7.10.1 to `laravel-rust-uri`, and review every deliberate difference from PHP.

## Before and after

PHP (`league/uri`):

```php
use League\Uri\Uri;
use League\Uri\UriTemplate;

$base = Uri::new('HTTPS://Example.TEST:443/docs/./%7Eguide')->normalize();
$resolved = $base->resolve('../help');

$template = new UriTemplate('/search{?q}');
$target = $template->expand(['q' => 'uri templates']);
```

Rust (`laravel-rust-uri`):

```rust
use laravel_rust_uri::{Uri, UriTemplate, Variables};

fn migrate_example() -> Result<(), Box<dyn std::error::Error>> {
    let base = Uri::new("HTTPS://Example.TEST:443/docs/./%7Eguide")?.normalize()?;
    let resolved = base.resolve("../help")?;
    assert_eq!(resolved.as_str(), "https://example.test/help");

    let template = UriTemplate::new("/search{?q}")?;
    let vars = Variables::from([("q".into(), "uri templates".into())]);
    let target = template.expand(&vars, None)?;
    assert_eq!(target.as_str(), "/search?q=uri%20templates");
    Ok(())
}
```

## API mapping

| PHP (`league/uri` & `league/uri-interfaces` 7.10.1) | Rust (`laravel-rust-uri` / `laravel-rust-uri-core`) |
| --- | --- |
| `UriString::parse`, `parseNormalized`, `parseAuthority` | `uri_string::{parse, parse_normalized, parse_authority}` |
| `UriString::build`, `buildUri`, `buildAuthority` | `uri_string::{build, build_uri, build_authority}` |
| `UriString::normalize`, `normalizeAuthority`, `resolve`, `removeDotSegments`, `toIriString` | `uri_string::{normalize, normalize_authority, resolve, remove_dot_segments, to_iri_string}` |
| `UriString::containsRfc3986Chars`, `containsRfc3987Chars`, `isValidScheme` | `uri_string::{contains_rfc3986_chars, contains_rfc3987_chars, is_valid_scheme}` |
| `Encoder` component methods (`encode*`, `decode*`, `normalize*`, `is*Encoded`) | `encoder::Component` methods and `encoder::{decode_all, decode_necessary, decode_unreserved_characters}` |
| `HostRecord`, `HostType`, `HostFormat` | `HostRecord`, `host::{HostType, HostFormat}` |
| `Idna\Converter`, `Idna\Option`, `Idna\Result`, `Idna\Error` | `host::{idna_to_ascii, idna_to_unicode, is_idn, IdnaOption, IdnaResult, IdnaError}` |
| `IPv4\Converter`, `IPv6\Converter` | `host::{is_ipv4, ipv4_decimal, ipv4_octal, ipv4_hexadecimal, ipv4_to_6to4, ipv4_to_mapped, is_ipv6, compress_ipv6, expand_ipv6, normalize_ipv6, compress_ipv6_ip, expand_ipv6_ip}` |
| `QueryString`, `KeyValuePair\Converter` | `query_string::{Converter, QueryExtractMode, QueryComposeMode, StringCoercionMode}` |
| `Uri::new`, `tryNew`, `parse`, `fromComponents`, `fromServer`, `fromTemplate` | `Uri::{new, try_new, parse, from_components, from_server, from_template}` |
| `Uri::fromData`, `fromFileContents`, `toFileContents` | `Uri::{from_data, from_file_contents, to_file_contents}` |
| `Uri::fromUnixPath`, `toUnixPath`, `fromWindowsPath`, `toWindowsPath`, `fromRfc8089`, `toRfc8089` | `Uri::{from_unix_path, to_unix_path, from_windows_path, to_windows_path, from_rfc8089, to_rfc8089}` |
| `Uri::normalize`, `resolve`, `relativize`, `equals`, `isSameDocument`, `getOrigin` | `Uri::{normalize, resolve, relativize, equals, is_same_document, origin, is_same_origin, is_cross_origin}` |
| `Http`, `HttpFactory`, `Builder`, `BaseUri`, `UriInfo`, `UriResolver` | `Http`, `HttpFactory`, `Builder`, `BaseUri` |
| `UriScheme`, `SchemeType` | `UriScheme`, `SchemeType` |
| `UriTemplate`, `ExtractionResult`, `ExtractionErrorReason` | `UriTemplate`, `ExtractionResult`, `ExtractionErrorReason`, `Variable`, `Variables` |
| `Urn`, `UrnComparisonMode` | `Urn`, `UrnComparisonMode`, `UrnComponents` |
| `UrlPattern`, `UrlPatternBuilder`, `MatchMode`, `PatternType` | `UrlPattern`, `UrlPatternBuilder`, `MatchMode`, `PatternType`, `UrlPatternResult`, `ComponentResult` |

## Deliberate differences from PHP

Every `diverged` row in `parity.toml` is listed below:

1. **IDNA error diagnostics (`idna.to_ascii`, `idna.to_unicode`):** Rust's UTS #46 converter reports `IdnaError::Disallowed` (alongside `EmptyLabel`, `LabelTooLong`, and `DomainNameTooLong`) where PHP's ICU binding exposes granular ICU bitmask flags. Valid ASCII/Unicode domain outputs match PHP.
2. **Data URI file I/O (`uri.data`):** `Uri::from_file_contents` and `Uri::to_file_contents` take Rust `Read` / `Write` streams rather than PHP stream wrappers or `ext-fileinfo`. Pass an explicit `media_type` when exact MIME preservation matters; passing `None` uses bounded built-in text/binary detection.
3. **Bounded query extraction and composition (`query_string.extract`, `query_string.compose`):** caps input byte size, bracket nesting depth (32 levels), and composed output size, returning `UriError::Limit` on adversarial inputs.
4. **Bounded URI template expansion and extraction (`template.expand`, `template.extract`):** caps template length (8,192 bytes), expansion length (65,536 bytes), expression count, and extraction search work, returning `TemplateError::Limit` on adversarial inputs.
5. **Linear-time URL pattern regexes (`url_pattern.parse_and_builder`):** custom expressions compile with Rust's `regex` engine instead of PCRE, rejecting lookaround and backreferences with `PatternError::Regex`.
6. **Credential-free errors and redacted `Debug`:** error messages are static and never echo raw URIs; `Debug` replaces passwords with `[REDACTED]`. Explicit serialization (`to_string`, `as_str`) preserves userinfo.
7. **Strict WHATWG IPv4 final-part width and IPv6 origin isolation:** `host::ipv4_decimal` rejects overflowing final parts (such as `127.0.0.256`) rather than carrying into earlier octets, and `Uri::origin` / `BaseUri::from` preserve compressed IPv6 for `[::ffff:...]` and `[2002:...]` hosts instead of collapsing them into IPv4 origins.

## Scope and planned follow-up

`league/uri-components` (fluent query, path, host, and fragment modifiers) is out of scope for v0.1.0 and planned as a follow-up.
