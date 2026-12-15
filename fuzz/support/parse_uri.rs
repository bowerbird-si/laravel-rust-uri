use std::{io, net::Ipv4Addr};

use laravel_rust_uri_core::{
    Http, Uri,
    encoder::decode_all,
    security::{RedirectPolicy, SsrfPolicy, canonical_ip},
    uri_string,
};

pub(super) fn exercise(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    if let Ok(uri) = Uri::new(&input) {
        let _ = uri.normalize();
        let _ = uri.to_file_contents(io::sink());
        if let Some(host) = uri.host() {
            let _ = canonical_ip(host);
        }
    }
    let _ = uri_string::parse(&input);
    let _ = uri_string::normalize(&input);
    let _ = Http::new(&input);
    let _ = Uri::from_unix_path(&input);
    let _ = Uri::from_windows_path(&input);
    let _ = Uri::from_rfc8089(&input);
    let _ = canonical_ip(&input);

    if let Ok(policy) = RedirectPolicy::new().allow_host("example.test")
        && policy.is_safe_redirect(&input)
    {
        let Ok(parsed) = uri_string::parse(&input) else {
            panic!("redirect accepted an unparseable input");
        };
        assert!(input.len() <= 16_384);
        assert!(!input.contains('\\'));
        assert!(parsed.authority.user.is_none());
        let path = decode_all(&parsed.path);
        assert!(!path.contains(&b'\\') && !path.iter().any(u8::is_ascii_control));
        if let Some(scheme) = parsed.scheme {
            assert!(scheme.eq_ignore_ascii_case("https"));
            assert_eq!(
                Uri::new(&input).ok().as_ref().and_then(Uri::host),
                Some("example.test")
            );
        } else {
            assert!(parsed.authority.host.is_none());
            assert!(!path.starts_with(b"//"));
        }
    }

    let public = Ipv4Addr::new(1, 1, 1, 1).into();
    let local = Ipv4Addr::LOCALHOST.into();
    if let Ok(addresses) = SsrfPolicy.check_ssrf_target(&input, |_| vec![public]) {
        assert!(!addresses.is_empty());
        assert!(!addresses.contains(&local));
    }
    let mut resolved = false;
    let mixed = SsrfPolicy.check_ssrf_target(&input, |_| {
        resolved = true;
        vec![public, local]
    });
    if resolved {
        assert!(mixed.is_err());
    }
}
