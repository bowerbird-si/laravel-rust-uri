# URIs, hosts, and resolution

Parse, normalize, resolve, and relativize RFC 3986/3987 URIs, inspect IDN and IP hosts, and convert `data:`, `file:`, and `urn:` URIs.

## Parsing and modifying `Uri`

`Uri` mirrors `League\Uri\Uri`: it strips default ports for known schemes, lowercases schemes, percent-encodes components, and validates scheme-specific rules (`http`, `https`, `ws`, `wss`, `ftp`, `data`, `file`, `blob`, `mailto`, `urn`, `about`, `javascript`, `ldap`, `telnet`, `vnc`).

```rust
use laravel_rust_uri::{Uri, UriComparisonMode, UriError};

fn normalize_and_compare() -> Result<(), UriError> {
    let uri = Uri::new("HTTPS://Example.TEST:443/a/b/../%7Euser#intro")?;
    let normalized = uri.normalize()?;
    assert_eq!(normalized.as_str(), "https://example.test/a/~user#intro");

    assert!(normalized.equals(
        "https://example.test/a/~user#other",
        UriComparisonMode::ExcludeFragment,
    ));
    assert!(!normalized.equals(
        "https://example.test/a/~user#other",
        UriComparisonMode::IncludeFragment,
    ));
    Ok(())
}
```

Use immutable `with_*` methods (`with_scheme`, `with_user_info`, `with_username`, `with_password`, `with_host`, `with_port`, `with_path`, `with_query`, `with_fragment`) or `Builder` to construct URIs step by step:

```rust
use laravel_rust_uri::{Builder, UriError};

fn build_uri() -> Result<String, UriError> {
    let uri = Builder::new()
        .scheme(Some("https"))
        .host(Some("api.example.test"))
        .port(Some(8443))
        .path("/v1/orders")
        .query(Some("status=open"))
        .build(None)?;
    Ok(uri.to_string())
}
```

## Resolution, relativization, and `BaseUri`

`Uri::resolve` and `uri_string::resolve` implement RFC 3986 §5.2 reference resolution (tested against all 42 RFC 3986 §5.4 examples). `Uri::relativize` computes a relative reference against a base URI when scheme and authority match.

```rust
use laravel_rust_uri::{Uri, UriError};

fn resolve_and_relativize() -> Result<(), UriError> {
    let base = Uri::new("https://example.test/docs/v1/guide")?;
    let resolved = base.resolve("../v2/reference")?;
    assert_eq!(resolved.as_str(), "https://example.test/docs/v2/reference");

    let relative = base.relativize(resolved.as_str())?;
    assert_eq!(relative.as_str(), "../v2/reference");
    Ok(())
}
```

`Http` enforces PSR-7 semantics: empty-string getters instead of `Option<&str>`, port range `0..=65535`, rejection of scheme-less empty hosts (`///path`), and leading `//` path collapsing. `BaseUri` wraps a `Uri` with WHATWG-style query-sorted `is_same_document`, `origin`, `has_idn`, and `has_ipv4`.

## Hosts, IDNA, IPv4, and IPv6

`HostRecord` classifies a host as a registered name, IPv4, IPv6 (with RFC 6874 link-local `%25` zone support), or IPvFuture, and converts between ASCII punycode (`to_ascii`), Unicode (`to_unicode`), and percent-encoded forms.

```rust
use laravel_rust_uri::{HostRecord, UriError, host};

fn inspect_hosts() -> Result<(), UriError> {
    let record = HostRecord::from(Some("café.example.test"))?;
    assert_eq!(record.to_ascii().as_deref(), Some("xn--caf-dma.example.test"));
    assert_eq!(record.to_unicode().as_deref(), Some("café.example.test"));

    assert_eq!(host::ipv4_decimal("0x7f000001").map(|ip| ip.to_string()).as_deref(), Some("127.0.0.1"));
    assert_eq!(host::compress_ipv6("[2001:0db8:0000:0000:0000:0000:0000:0001]"), "[2001:db8::1]");
    Ok(())
}
```

## `data:`, `file:`, and `urn:` URIs

- **Data URIs (RFC 2397):** build with `Uri::from_data(data, mimetype, parameters)` or `Uri::from_file_contents(reader, media_type)`, and decode to a writer with `Uri::to_file_contents(writer)`.
- **File URIs (RFC 8089):** convert between URIs and OS paths with `Uri::from_unix_path`, `to_unix_path`, `from_windows_path`, `to_windows_path`, `from_rfc8089`, `to_rfc8089`, and `is_local_file`.
- **URNs (RFC 8141 / RFC 2141):** parse and normalize NID, NSS, r-component, q-component, and f-component with `Urn::new`, `Urn::from_rfc2141`, `Urn::normalize`, `Urn::equals`, and `Urn::resolve`.

```rust
use laravel_rust_uri::{Uri, Urn, UriError};

fn special_schemes() -> Result<(), UriError> {
    let data = Uri::from_data(b"Hello, world!", Some("text/plain"), Some("charset=utf-8"))?;
    assert_eq!(data.as_str(), "data:text/plain;charset=utf-8,Hello%2C%20world%21");

    let file = Uri::from_unix_path("/var/data/report 1.txt")?;
    assert_eq!(file.as_str(), "file:///var/data/report%201.txt");
    assert_eq!(file.to_unix_path().as_deref(), Some("/var/data/report 1.txt"));

    let urn = Urn::new("URN:EXAMPLE:doc%2f1?+r1?=q1#f1")?.normalize()?;
    assert_eq!(urn.nid(), "example");
    Ok(())
}
```

## Query strings and `Encoder`

`query_string::Converter` parses, builds, extracts, and composes query strings under RFC 3986, RFC 1738, and form-data encodings (`QueryExtractMode::Native`, `Unmangled`, `Lossless`; `QueryComposeMode::Native`, `Compatible`, `Safe`). The `encoder` module provides component-specific percent-encoding, decoding, and normalization helpers.
