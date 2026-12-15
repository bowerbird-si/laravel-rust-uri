# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every case in `cases/` through
`league/uri` 7.10.1 and `league/uri-interfaces` 7.10.1 and writes the results to `fixtures/`.
The Rust tests (and follower ports such as `laravel-go-uri`) compare their output against those
fixtures.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project that pins league/uri 7.10.1 and league/uri-interfaces 7.10.1
├── fixtures/    PHP's output, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

## Fixture count rule

`[fixtures] count` in `parity.toml` is the total number of entries in the `cases` array across all
`conformance/fixtures/*.json` files.

## Provenance of public standard vectors

- `conformance/cases/rfc3986_resolution.json` contains the 42 public reference resolution examples
  from [RFC 3986 Section 5.4](https://datatracker.ietf.org/doc/html/rfc3986#section-5.4) (IETF,
  January 2005), run against `league/uri` 7.10.1.
- `conformance/cases/uri_template.json` includes public Level 1–4 expansion examples from
  [RFC 6570 Section 3.2](https://datatracker.ietf.org/doc/html/rfc6570#section-3.2) (IETF,
  March 2012), alongside extraction and typed-getter cases, run against `league/uri` 7.10.1.

## Regenerating and verifying

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Never edit a fixture by hand. The `php-parity` skill describes cases, diffs and differences from PHP.
