# Templates and URL patterns

Expand and extract RFC 6570 Level 1–4 URI templates with `UriTemplate`, and match or extract URI components with WHATWG-style `UrlPattern`.

## RFC 6570 URI templates

`UriTemplate` supports all eight RFC 6570 operators (`""`, `+`, `#`, `.`, `/`, `;`, `?`, `&`), prefix modifiers (`:max-length`), explode modifiers (`*`), scalar/list/map variables, default variables, and optional base-URI resolution.

```rust
use laravel_rust_uri::{TemplateError, UriTemplate, Variable, Variables};

fn expand_template() -> Result<String, TemplateError> {
    let template = UriTemplate::new("/v{version}/items/{id}{?tags*}")?
        .with_default_variables(Variables::from([("version".into(), Variable::from("2"))]));

    let vars = Variables::from([
        ("id".into(), Variable::from("42")),
        (
            "tags".into(),
            Variable::List(vec!["rust".to_owned(), "uri".to_owned()]),
        ),
    ]);
    let uri = template.expand(&vars, Some("https://api.example.test"))?;
    assert_eq!(uri.as_str(), "https://api.example.test/v2/items/42?tags=rust&tags=uri");
    Ok(uri.to_string())
}
```

Use `expand_or_fail` when every variable referenced by the template must be present.

### Extracting variables from a URI

`UriTemplate::extract` (non-throwing `ExtractionResult`), `extract_or_fail`, and `matches` reverse-match a URI against a template and provide typed accessors (`string`, `strings`, `integer`, `integers`, `float`, `floats`, `boolean`, `booleans`, `host`, `hosts`):

```rust
use laravel_rust_uri::{TemplateError, UriTemplate};

fn extract_template() -> Result<(), TemplateError> {
    let template = UriTemplate::new("https://api.example.test/items/{id}{?page,active}")?;
    let result = template.extract_or_fail("https://api.example.test/items/42?page=3&active=true")?;

    assert_eq!(result.integer("id", None), Some(42));
    assert_eq!(result.integer("page", None), Some(3));
    assert_eq!(result.boolean("active", None), Some(true));
    Ok(())
}
```

## WHATWG URL patterns

`UrlPattern` and `UrlPatternBuilder` match URLs component-by-component with named parameters (`:name`), wildcards (`*`), optional/repeating modifiers (`?`, `*`, `+`), and inline regular expressions (`:id(\d+)`), in `MatchMode::CaseSensitive` or `MatchMode::CaseInsensitive` mode.

```rust
use laravel_rust_uri::{MatchMode, PatternError, UrlPattern};

fn match_url_pattern() -> Result<(), PatternError> {
    let pattern = UrlPattern::from(
        r"https://*.example.test/orders/:id(\d+)/:tab?",
        None,
        MatchMode::CaseSensitive,
    )?;

    assert!(pattern.matches("https://shop.example.test/orders/777"));
    let result = pattern
        .extract("https://shop.example.test/orders/777/history")?
        .ok_or(PatternError::Syntax)?;
    let path = result.component("path").ok_or(PatternError::Syntax)?;
    assert_eq!(path.integer("id", None), Some(777));
    assert_eq!(path.string("tab", None).as_deref(), Some("history"));
    Ok(())
}
```

Build patterns across individual components with `UrlPatternBuilder`:

```rust
use laravel_rust_uri::{MatchMode, PatternError, PatternType, UrlPatternBuilder};

fn build_pattern() -> Result<bool, PatternError> {
    let pattern = UrlPatternBuilder::new()
        .scheme(Some("https"))
        .host(Some(":tenant.example.test"))
        .path(Some(r"/orders/:id(\d+)"))
        .build(MatchMode::CaseSensitive, Some(PatternType::Absolute))?;
    Ok(pattern.matches("https://acme.example.test/orders/42"))
}
```

### Regex syntax and work limits

Custom expressions compile with Rust's linear-time `regex` engine. Lookaround (`(?=...)`) and backreferences (`\1`) are rejected with `PatternError::Regex`, and oversized patterns or templates fail with `PatternError::Limit` or `TemplateError::Limit`.
