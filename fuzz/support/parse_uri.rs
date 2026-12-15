use laravel_rust_uri_core::{
    Http, Uri,
    security::{RedirectPolicy, canonical_ip},
    uri_string,
};

pub(super) fn exercise(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    if let Ok(uri) = Uri::new(&input) {
        let _ = uri.normalize();
        if let Some(host) = uri.host() {
            let _ = canonical_ip(host);
        }
    }
    let _ = uri_string::parse(&input);
    let _ = uri_string::normalize(&input);
    let _ = Http::new(&input);
    let _ = canonical_ip(&input);
    if let Ok(policy) = RedirectPolicy::new().allow_host("example.test") {
        let _ = policy.is_safe_redirect(&input);
    }
}
