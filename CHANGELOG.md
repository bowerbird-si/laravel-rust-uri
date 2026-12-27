# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-uri = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-uri = "0.4"
```

If you use only `laravel-rust-uri-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-22

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.
- `LICENSES/MIT.txt`, the MIT licence text that the package kit requires next to the `NOTICE` entry of `league/uri-interfaces`.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-uri = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-uri = "0.3"
```

If you use only `laravel-rust-uri-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-uri = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-uri = "0.2"
```

If you use only `laravel-rust-uri-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

### Added

- Framework-free core crate (`laravel-rust-uri-core`) implementing RFC 3986/3987 URI parsing, normalization, resolution, relativization, and origin comparison, plus URNs, UTS #46 IDNA, IPv4 and IPv6 converters, query strings, and `data:` and `file:` URIs.
- RFC 6570 URI template expansion and extraction (Levels 1 to 4) with `Http` URI output, capture reconciliation, and `FromStr` scalar parsing, plus WHATWG URL pattern matching and capture extraction backed by Rust's linear-time regex engine.
- Laravel 0.3 adapter crate (`laravel-rust-uri`) providing `UriConfig`, `UriService`, `UriServiceProvider`, `UriRule` (syntax and safe-redirect validation), and a runnable quickstart example.
- Security helpers (`RedirectPolicy`, `SsrfPolicy`, `canonical_ip`), work and size limits for query, template, pattern, and `data:` URI processing, and credential redaction in `Debug` output.
- PHP 8.5 conformance oracle with 323 parity fixtures (including RFC 3986 §5.4 and RFC 6570 examples), 70-ability parity matrix (`full` parity across `league/uri` 7.10.1 and `league/uri-interfaces` 7.10.1), four `cargo-fuzz` targets with committed seed corpora, threat model, and user documentation.
