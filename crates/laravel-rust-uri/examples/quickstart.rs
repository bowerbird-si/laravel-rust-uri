//! Parse, normalize, resolve and expand URIs, then check a redirect target.

use laravel_rust_uri::{Uri, UriTemplate, Variables, security::RedirectPolicy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uri = Uri::new("HTTPS://EXAMPLE.TEST:443/docs/./%7Eguide")?;
    let base = uri.normalize()?;
    assert_eq!(base.as_str(), "https://example.test/docs/~guide");
    assert_eq!(base.resolve("../help")?.as_str(), "https://example.test/help");

    let template = UriTemplate::new("/search{?q}")?;
    let variables = Variables::from([("q".into(), "uri templates".into())]);
    let target = template.expand(&variables, None)?;
    assert_eq!(target.as_str(), "/search?q=uri%20templates");

    let policy = RedirectPolicy::new().allow_host("example.test")?;
    assert!(policy.is_safe_redirect(target.as_str()));
    assert!(!policy.is_safe_redirect("https://external.test/search"));
    Ok(())
}
