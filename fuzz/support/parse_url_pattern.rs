use laravel_rust_uri_core::{
    MatchMode, UrlPattern, Urn,
    query_string::{Converter, QueryExtractMode},
};

pub(super) fn exercise(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    let (source, candidate) = input.split_once('\n').unwrap_or((&input, &input));
    if let Ok(pattern) = UrlPattern::from(source, None, MatchMode::default()) {
        let _ = pattern.matches(candidate);
        let _ = pattern.extract(candidate);
    }
    let _ = Urn::new(candidate);
    let query = Converter::default();
    let _ = query.parse(Some(candidate));
    let _ = query.extract(Some(candidate), QueryExtractMode::Lossless);
}
