use laravel_rust_uri_core::{HostRecord, host};

pub(super) fn exercise(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    let _ = HostRecord::from(Some(&input));
    let _ = host::ipv4_decimal(&input);
    let _ = host::compress_ipv6(&input);
    let _ = host::expand_ipv6(&input);
    let _ = host::idna_to_ascii(&input, host::IdnaOption::default());
    let _ = host::idna_to_unicode(&input);
}
