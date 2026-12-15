# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Added

- RFC 3986/3987 URI parsing, normalization, resolution, and origin comparison, plus URNs, IDNA, IPv4 and IPv6, query strings, and data and file URIs.
- RFC 6570 template expansion and extraction with HTTP URI output, capture reconciliation, and typed parsing. WHATWG URL pattern matching and capture extraction use Rust's linear-time regex engine.
- Laravel configuration, a URI service provider, and syntax or safe-redirect validation. The core also supplies redirect and SSRF policies.
- Work limits for query, template, pattern, and data URI processing, and redaction for credentials in debug output.
