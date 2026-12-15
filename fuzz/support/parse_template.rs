use laravel_rust_uri_core::{UriTemplate, Variable, Variables};

pub(super) fn exercise(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    let (source, candidate) = input.split_once('\n').unwrap_or((&input, &input));
    if let Ok(template) = UriTemplate::new(source) {
        let variables = Variables::from([
            ("value".into(), candidate.into()),
            (
                "list".into(),
                Variable::List(vec!["first".into(), candidate.into()]),
            ),
            (
                "keys".into(),
                Variable::Map(vec![("key".into(), candidate.into())]),
            ),
        ]);
        if let Ok(expanded) = template.expand(&variables, None) {
            let _ = template.extract(expanded.as_str());
        }
        let _ = template.extract(candidate);
    }
}
