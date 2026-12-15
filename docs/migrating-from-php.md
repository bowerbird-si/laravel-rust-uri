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
| `Converter::toPairs`, `toValue`, `withEncodingMap` | `Converter::{to_pairs, to_value, with_encoding_map}` |
| `Uri::new`, `tryNew`, `parse`, `fromComponents`, `fromServer`, `fromTemplate` | `Uri::{new, try_new, parse, from_components, from_server, from_template}` |
| `Uri::fromData`, `fromFileContents`, `toFileContents` | `Uri::{from_data, from_file_contents, to_file_contents}` |
| `Uri::fromUnixPath`, `toUnixPath`, `fromWindowsPath`, `toWindowsPath`, `fromRfc8089`, `toRfc8089` | `Uri::{from_unix_path, to_unix_path, from_windows_path, to_windows_path, from_rfc8089, to_rfc8089}` |
| `Uri::normalize`, `resolve`, `relativize`, `equals`, `isSameDocument`, `getOrigin` | `Uri::{normalize, resolve, relativize, equals, is_same_document, origin, is_same_origin, is_cross_origin}` |
| `Http`, `HttpFactory`, `Builder`, `BaseUri`, `UriInfo`, `UriResolver` | `Http`, `HttpFactory`, `Builder`, `BaseUri` |
| `UriScheme`, `SchemeType` | `UriScheme`, `SchemeType` |
| `UriTemplate`, `ExtractionResult`, `ExtractionErrorReason` | `UriTemplate`, `ExtractionResult`, `ExtractionErrorReason`, `Variable`, `Variables` |
| `UriTemplate::expandToPsr7Uri`, `expandToPsr7UriOrFail`, `ExtractionResult::reconcile` | `UriTemplate::{expand_to_http, expand_to_http_or_fail}`, `ExtractionResult::reconcile` |
| `UrlPatternBuilder::reset`, `IPv6\Converter::build` | `UrlPatternBuilder::reset`, `host::build_ipv6` |
| `Urn`, `UrnComparisonMode` | `Urn`, `UrnComparisonMode`, `UrnComponents` |
| `UrlPattern`, `UrlPatternBuilder`, `MatchMode`, `PatternType` | `UrlPattern`, `UrlPatternBuilder`, `MatchMode`, `PatternType`, `UrlPatternResult`, `ComponentResult` |

## Deliberate differences from PHP

- **IDNA.** ASCII conversion retains the registered-name fast path, which accepts all-ASCII edge hyphens. Unicode labels use UTS #46 with STD3, Bidi, ContextJ and first/last hyphen checks. `Idna2008` and `Std3` use the same non-transitional conversion. `Transitional` maps sharp s to `ss`, final sigma to sigma, and removes joiners before conversion. Unicode conversion folds names, returns names without `xn--` directly, and otherwise uses non-transitional UTS #46 with STD3, Bidi and ContextJ checks and permissive hyphens. Rust exposes no combinable ICU flags. Diagnostics include `IdnaError::Disallowed` and `EmptyLabel`, with `LabelTooLong` and `DomainNameTooLong` on ASCII conversion. `into_domain()` returns `UriError::Host` when diagnostics are present.
- **Authority and addresses.** Nonempty ports require ASCII digits only; signed or non-digit forms return `UriError::Port`. `host::ipv4_hexadecimal` formats a zero-padded 8-digit hexadecimal integer (`0x%08x`) so hex output round-trips via `host::ipv4_decimal`, and `host::ipv4_decimal` enforces WHATWG remaining-byte bounds on the final part without carry (`127.0.0.256` returns `None`). Scoped IPv6 requires `%25` and a nonempty printable ASCII scope without authority delimiters, with a first segment of `fe80`. `HostRecord` returns `UriError::Host` for invalid literals and direct IPv6 string converters preserve invalid input. `build_ipv6` formats an optional typed address, encodes the supplied decoded scope, and validates the result.
- **Origin.** `Uri::origin` and `BaseUri` preserve compressed IPv6 for mapped and 6to4 literals. These origins are distinct from their embedded IPv4 origins. A raw comparison candidate containing a backslash is cross-origin.
- **Data URIs.** File conversion uses Rust `Read` and `Write` streams. Supply a media type to preserve it exactly. Automatic detection distinguishes empty input, ASCII or UTF-8 text, and binary data. Both base64 and percent-encoded data paths have a 24 MiB encoded limit and 16 MiB decoded payload limit. Excess returns `UriError::Limit`.
- **Queries.** Parse and raw pair conversion limit queries to 1 MiB and 10,000 pairs, counting empty pairs. Build and compose cap output at 1 MiB and 10,000 pairs. Extraction caps nesting at 32 levels, structural nodes at 16,384, and work at 1 MiB; composition caps nesting at 32 levels and output at 1 MiB. Excess returns `UriError::Limit`. Native extraction retains percent-decoded NUL bytes in keys.
- **Templates.** Template length is limited to 8,192 bytes, with 64 parts and 128 variable references. Expansion caps output and the base URI at 65,536 bytes and budgets per-value encoding work. Excess returns `TemplateError::Limit`. Extraction caps input at 65,536 bytes and matching at 4 MiB of charged work. It records `ExtractionErrorReason::Limit`, and strict extraction returns `TemplateError::Extraction(ExtractionErrorReason::Limit)`.
- **Template output and captures.** Use `expand` / `expand_or_fail` for RFC-style `Uri` and `expand_to_http` / `expand_to_http_or_fail` for the built-in `Http` adapter. WHATWG URL parsing expansion (`expandToUrl` / `expandToUrlOrFail`, which applies WHATWG host normalization such as `0x7f000001` to `127.0.0.1`) and PHP 8.5 `ext-uri` native wrappers are not provided as separate return types. Template and pattern results provide `parse_value::<T>()` for a scalar via `FromStr` in place of PHP's `UnitEnum`, `BackedEnum`, and `DateTimeImmutable` getters (and template list variants). Missing or unparseable scalars return `None`.
- **URL patterns.** Custom expressions use Rust's linear-time regex syntax. Lookaround and backreferences return `PatternError::Regex`. Pattern and base lengths are capped at 8,192 bytes, captures at 64, and match input at 65,536 bytes. Excess returns `PatternError::Limit` from fallible APIs. `matches` returns `false` on errors and `UrlPattern::parse` returns `None` when compilation fails.
- **Errors and debug output.** URI errors use typed, credential-free messages. Debug output redacts URI passwords, the configured base URI and redirect allowlist. For `UriError::Io`, debug output shows the error kind. Explicit URI serialization preserves user information.

## Scope and planned follow-up

`league/uri-components` (fluent query, path, host, and fragment modifiers) is out of scope for v0.1.0 and planned as a follow-up.
