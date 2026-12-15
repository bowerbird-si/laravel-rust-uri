// Compatibility target: league/uri 7.10.1 (MIT).

use std::collections::BTreeSet;

use regex::{Regex, RegexBuilder};

use crate::{
    HostRecord, Uri, encoder,
    template::{parse_boolean, parse_float, parse_integer},
    uri_string,
};

const MAX_PATTERN: usize = 8192;
const MAX_INPUT: usize = 65536;
const MAX_GROUPS: usize = 64;
const COMPONENTS: [&str; 8] = [
    "scheme", "username", "password", "host", "port", "path", "query", "fragment",
];

/// URL pattern parsing or matching error. PHP: `League\Uri\Exceptions\SyntaxError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PatternError {
    /// Invalid URL pattern or input URI.
    #[error("invalid URL pattern or URI")]
    Syntax,
    /// The pattern's scheme conflicts with the requested pattern type.
    #[error("URL pattern does not have the requested type")]
    Type,
    /// The pattern, input, or compiled regex exceeded a safety limit.
    #[error("URL pattern limit exceeded")]
    Limit,
    /// The custom regex cannot be compiled by the bounded Rust regex engine.
    #[error("unsupported or invalid URL pattern regex")]
    Regex,
}

/// URL pattern classification. PHP: `League\Uri\UrlPattern\PatternType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatternType {
    /// Pattern with a scheme. PHP: `PatternType::Absolute`.
    Absolute,
    /// Pattern without a scheme. PHP: `PatternType::Relative`.
    Relative,
}

/// Matching case sensitivity. PHP: `League\Uri\UrlPattern\MatchMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MatchMode {
    /// Case-sensitive matching. PHP: `MatchMode::CaseSensitive`.
    #[default]
    CaseSensitive,
    /// Case-insensitive matching. PHP: `MatchMode::CaseInsensitive`.
    CaseInsensitive,
}

/// Component-based URL pattern. PHP: `League\Uri\UrlPattern`.
#[derive(Clone)]
pub struct UrlPattern {
    patterns: [Compiled; 8],
    kind: PatternType,
    has_variable: bool,
}

#[derive(Clone)]
struct Compiled {
    regex: Regex,
    names: Vec<String>,
}

/// Builder for component-based patterns. PHP: `League\Uri\UrlPatternBuilder`.
#[derive(Clone, Default)]
pub struct UrlPatternBuilder {
    components: [Option<String>; 8],
    base: Option<Uri>,
}

/// Captures from one URL component. PHP: `League\Uri\UrlPattern\ComponentResult`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ComponentResult {
    groups: Vec<(String, Option<String>)>,
}

/// Captures from a URL pattern. PHP: `League\Uri\UrlPattern\Result`.
#[derive(Clone, PartialEq, Eq)]
pub struct UrlPatternResult {
    components: [ComponentResult; 8],
}

macro_rules! setters {
    ($(($method:ident, $index:literal)),+ $(,)?) => {$(
        #[doc = concat!("Sets this component pattern. PHP: `UrlPatternBuilder::", stringify!($method), "`.")]
        pub fn $method(mut self, pattern: Option<&str>) -> Self {
            self.components[$index] = pattern.map(str::to_owned);
            self
        }
    )+};
}

impl UrlPatternBuilder {
    /// Creates an empty builder. PHP: `UrlPatternBuilder::__construct`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Splits a URL pattern into components. PHP: `UrlPatternBuilder::from`.
    pub fn from(pattern: &str, base_url: Option<&str>) -> Result<Self, PatternError> {
        if pattern.len() > MAX_PATTERN {
            return Err(PatternError::Limit);
        }
        Self {
            components: parse_pattern(pattern)?,
            base: None,
        }
        .base_url(base_url)
    }

    setters![
        (scheme, 0),
        (username, 1),
        (password, 2),
        (host, 3),
        (port, 4),
        (path, 5),
        (query, 6),
        (fragment, 7)
    ];

    /// Sets the base URL for resolving relative patterns. PHP: `UrlPatternBuilder::baseUrl`.
    pub fn base_url(mut self, base: Option<&str>) -> Result<Self, PatternError> {
        if base.is_some_and(|base| base.len() > MAX_PATTERN) {
            return Err(PatternError::Limit);
        }
        self.base = base.map(Uri::new).transpose().map_err(|_| PatternError::Syntax)?;
        Ok(self)
    }

    /// Clears all components and the base URL. PHP: `UrlPatternBuilder::reset`.
    ///
    /// ```
    /// use laravel_rust_uri_core::UrlPatternBuilder;
    /// let mut builder = UrlPatternBuilder::new().path(Some("/old"));
    /// builder.reset();
    /// assert!(builder.validate(None));
    /// ```
    pub fn reset(&mut self) -> &mut Self {
        *self = Self::default();
        self
    }

    /// Checks whether the configured pattern can be compiled. PHP: `UrlPatternBuilder::validate`.
    pub fn validate(&self, kind: Option<PatternType>) -> bool {
        self.build(MatchMode::CaseSensitive, kind).is_ok()
    }

    /// Validates the pattern returning an error on failure. PHP: `UrlPatternBuilder::guard`.
    pub fn guard(&self, kind: Option<PatternType>) -> Result<(), PatternError> {
        self.build(MatchMode::CaseSensitive, kind).map(|_| ())
    }

    /// Compiles the pattern. PHP: `UrlPatternBuilder::build`.
    pub fn build(&self, mode: MatchMode, kind: Option<PatternType>) -> Result<UrlPattern, PatternError> {
        if self.components.iter().flatten().map(String::len).sum::<usize>() > MAX_PATTERN {
            return Err(PatternError::Limit);
        }
        let mut components = self.components.clone();
        if let Some(base) = &self.base {
            let has_scheme = components[0].is_some();
            let has_host = components[3].is_some();
            if !has_scheme {
                components[0] = Some(base.scheme().map_or_else(|| "*".into(), quote_pattern));
            }
            if !has_scheme && !has_host {
                components[3] = Some(base.host().map_or_else(|| "*".into(), quote_pattern));
                components[4].get_or_insert_with(|| base.port().map_or_else(String::new, |p| p.to_string()));
            }
            match &mut components[5] {
                None if !base.path().is_empty() => components[5] = Some(quote_pattern(base.path())),
                Some(path) if !path.starts_with('/') => {
                    if let Some((directory, _)) = base.path().rsplit_once('/') {
                        path.insert_str(0, &quote_pattern(&format!("{directory}/")));
                    }
                }
                _ => {}
            }
        }
        let actual_kind = if components[0].as_deref().is_none_or(|s| s == "*") {
            PatternType::Relative
        } else {
            PatternType::Absolute
        };
        if matches!(kind, Some(PatternType::Absolute)) && components[0].is_none()
            || matches!(kind, Some(PatternType::Relative)) && components[0].is_some()
        {
            return Err(PatternError::Type);
        }
        if components[3].is_some() && components[4].is_none() {
            components[4] = Some(String::new());
        }
        let mut any = false;
        let mut groups = 0;
        let mut compiled = Vec::new();
        for pattern in components {
            let regex = compile(pattern.as_deref().unwrap_or("*"), mode)?;
            any |= pattern.is_some() && !regex.names.is_empty();
            groups += regex.names.len();
            if groups > MAX_GROUPS {
                return Err(PatternError::Limit);
            }
            compiled.push(regex);
        }
        Ok(UrlPattern {
            patterns: compiled.try_into().map_err(|_| PatternError::Syntax)?,
            kind: actual_kind,
            has_variable: any,
        })
    }
}

impl UrlPattern {
    /// Parses an absolute pattern with an optional base URL. PHP: `UrlPattern::from`.
    ///
    /// ```
    /// use laravel_rust_uri_core::{UrlPattern, MatchMode};
    /// let pattern = UrlPattern::from("https://example.org/items/:id", None, MatchMode::CaseSensitive)?;
    /// assert!(pattern.matches("https://example.org/items/42"));
    /// # Ok::<_, laravel_rust_uri_core::PatternError>(())
    /// ```
    pub fn from(pattern: &str, base_url: Option<&str>, mode: MatchMode) -> Result<Self, PatternError> {
        UrlPatternBuilder::from(pattern, base_url)?.build(mode, Some(PatternType::Absolute))
    }

    /// Parses a pattern, returning absence on error. PHP: `UrlPattern::parse`.
    pub fn parse(pattern: &str, base_url: Option<&str>, mode: MatchMode) -> Option<Self> {
        Self::from(pattern, base_url, mode).ok()
    }

    /// Returns whether the pattern is absolute or relative. PHP: `UrlPattern::$type`.
    pub fn kind(&self) -> PatternType {
        self.kind
    }

    /// Reports whether the pattern explicitly declares captures. PHP: `UrlPattern::hasVariable`.
    pub fn has_variable(&self) -> bool {
        self.has_variable
    }

    /// Reports a complete component match. PHP: `UrlPattern::match`.
    pub fn matches(&self, input: &str) -> bool {
        self.extract(input).is_ok_and(|result| result.is_some())
    }

    /// Matches the URL and returns component captures. PHP: `UrlPattern::extract`.
    pub fn extract(&self, input: &str) -> Result<Option<UrlPatternResult>, PatternError> {
        if input.len() > MAX_INPUT {
            return Err(PatternError::Limit);
        }
        let c = uri_string::parse(input).map_err(|_| PatternError::Syntax)?;
        let port = c.authority.port.map(|p| p.to_string());
        let values = [
            c.scheme.as_deref(),
            c.authority.user.as_deref(),
            c.authority.pass.as_deref(),
            c.authority.host.as_deref(),
            port.as_deref(),
            Some(&c.path),
            c.query.as_deref(),
            c.fragment.as_deref(),
        ];
        let mut components: [ComponentResult; 8] = std::array::from_fn(|_| ComponentResult::default());
        for (index, ((value, pattern), result)) in values
            .into_iter()
            .zip(&self.patterns)
            .zip(&mut components)
            .enumerate()
        {
            let Some(captures) = pattern.regex.captures(value.unwrap_or_default()) else {
                return Ok(None);
            };
            for (offset, name) in pattern.names.iter().enumerate() {
                let capture = captures.get(offset + 1).map(|capture| capture.as_str());
                let capture = if index == 3 {
                    HostRecord::from(capture)
                        .map_err(|_| PatternError::Syntax)?
                        .to_unicode()
                } else {
                    capture.map(|value| encoder::decode_where(value, |_| true, false, false))
                };
                result.groups.push((name.clone(), capture));
            }
        }
        Ok(Some(UrlPatternResult { components }))
    }
}

impl UrlPatternResult {
    /// Looks up a component by name. PHP: `UrlPattern\Result` component properties.
    pub fn component(&self, name: &str) -> Option<&ComponentResult> {
        COMPONENTS
            .iter()
            .position(|&component| component == name)
            .map(|index| &self.components[index])
    }

    /// Reports whether any component yielded a value. PHP: `UrlPattern\Result::hasValue`.
    pub fn has_value(&self) -> bool {
        self.components.iter().any(ComponentResult::has_value)
    }
}

impl ComponentResult {
    /// Captures in pattern order, including unmatched optional groups. PHP: `ComponentResult::variables`.
    pub fn variables(&self) -> &[(String, Option<String>)] {
        &self.groups
    }

    /// Reports whether the component yielded a value. PHP: `ComponentResult::hasValue`.
    pub fn has_value(&self) -> bool {
        match self.groups.as_slice() {
            [] => false,
            [(name, Some(value))] if name == "0" && value.is_empty() => false,
            _ => true,
        }
    }

    fn scalar(&self, name: &str) -> Option<&str> {
        self.groups.iter().find(|(key, _)| key == name)?.1.as_deref()
    }

    /// Parses a scalar capture into a Rust type. PHP: `ComponentResult::enum` and `date`.
    ///
    /// ```
    /// use laravel_rust_uri_core::{MatchMode, UrlPattern};
    /// let pattern = UrlPattern::from("https://example.test/items/:id", None, MatchMode::CaseSensitive)?;
    /// let result = pattern.extract("https://example.test/items/42")?;
    /// assert_eq!(result.as_ref().and_then(|r| r.component("path")).and_then(|c| c.parse_value::<u32>("id")), Some(42));
    /// # Ok::<_, laravel_rust_uri_core::PatternError>(())
    /// ```
    pub fn parse_value<T: std::str::FromStr>(&self, name: &str) -> Option<T> {
        self.scalar(name)?.parse().ok()
    }

    /// Gets a string capture. PHP: `ComponentResult::string`.
    pub fn string(&self, name: &str, default: Option<&str>) -> Option<String> {
        self.scalar(name).or(default).map(str::to_owned)
    }

    /// Gets an integer capture. PHP: `ComponentResult::integer`.
    pub fn integer(&self, name: &str, default: Option<i64>) -> Option<i64> {
        self.scalar(name).and_then(parse_integer).or(default)
    }

    /// Gets a floating-point capture. PHP: `ComponentResult::float`.
    pub fn float(&self, name: &str, default: Option<f64>) -> Option<f64> {
        self.scalar(name).and_then(parse_float).or(default)
    }

    /// Gets a boolean capture. PHP: `ComponentResult::boolean`.
    pub fn boolean(&self, name: &str, default: Option<bool>) -> Option<bool> {
        self.scalar(name).and_then(parse_boolean).or(default)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Literal,
    Escaped,
    Name,
    Regex,
    Open,
    Close,
    Wildcard,
    Modifier,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    kind: TokenKind,
    value: &'a str,
    start: usize,
    end: usize,
}

fn name_start(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphabetic()
}
fn name_continue(ch: char) -> bool {
    name_start(ch) || ch.is_numeric() || matches!(ch, '\u{200c}' | '\u{200d}')
}

fn lex(input: &str) -> Result<Vec<Token<'_>>, PatternError> {
    let mut tokens = Vec::new();
    let mut cursor = 0;
    while let Some(ch) = input[cursor..].chars().next() {
        let start = cursor;
        cursor += ch.len_utf8();
        let kind = match ch {
            '\\' => {
                cursor += input[cursor..]
                    .chars()
                    .next()
                    .ok_or(PatternError::Syntax)?
                    .len_utf8();
                TokenKind::Escaped
            }
            ':' if input[cursor..].chars().next().is_some_and(name_start) => {
                cursor += input[cursor..]
                    .find(|ch: char| !name_continue(ch))
                    .unwrap_or(input.len() - cursor);
                TokenKind::Name
            }
            '(' => {
                cursor = regex_end(input, cursor)?;
                TokenKind::Regex
            }
            '{' => TokenKind::Open,
            '}' => TokenKind::Close,
            '*' => TokenKind::Wildcard,
            '?' | '+' => TokenKind::Modifier,
            _ => TokenKind::Literal,
        };
        let value = match kind {
            TokenKind::Name | TokenKind::Escaped => &input[start + 1..cursor],
            TokenKind::Regex => &input[start + 1..cursor - 1],
            _ => &input[start..cursor],
        };
        tokens.push(Token {
            kind,
            value,
            start,
            end: cursor,
        });
    }
    Ok(tokens)
}

fn regex_end(input: &str, mut cursor: usize) -> Result<usize, PatternError> {
    let mut depth = 1;
    let mut class = false;
    let mut escaped = false;
    while let Some(&byte) = input.as_bytes().get(cursor) {
        cursor += 1;
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' => escaped = true,
            b'[' => class = true,
            b']' => class = false,
            b'(' if !class => {
                // User groups must be noncapturing. Captures are allocated by the pattern itself.
                if !input.as_bytes()[cursor..].starts_with(b"?:") {
                    return Err(PatternError::Regex);
                }
                depth += 1;
                if depth > 16 {
                    return Err(PatternError::Limit);
                }
            }
            b')' if !class => {
                depth -= 1;
                if depth == 0 {
                    return Ok(cursor);
                }
            }
            _ => {}
        }
    }
    Err(PatternError::Syntax)
}

fn quote_pattern(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if matches!(ch, '\\' | ':' | '(' | ')' | '{' | '}' | '*' | '?' | '+') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn top_level(tokens: &[Token<'_>]) -> Result<Vec<usize>, PatternError> {
    let mut depth = 0usize;
    let mut positions = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        match token.kind {
            TokenKind::Open => {
                if depth > 0 {
                    return Err(PatternError::Syntax);
                }
                depth += 1;
            }
            TokenKind::Close => depth = depth.checked_sub(1).ok_or(PatternError::Syntax)?,
            _ if depth == 0 => positions.push(index),
            _ => {}
        }
    }
    if depth != 0 {
        return Err(PatternError::Syntax);
    }
    Ok(positions)
}

fn delimiter(token: Token<'_>, value: &str) -> bool {
    matches!(token.kind, TokenKind::Literal | TokenKind::Escaped) && token.value == value
}

fn query_delimiter(tokens: &[Token<'_>], index: usize) -> bool {
    let token = tokens[index];
    delimiter(token, "?")
        || (token.kind == TokenKind::Modifier
            && token.value == "?"
            && index.checked_sub(1).is_none_or(|prev| {
                !matches!(
                    tokens[prev].kind,
                    TokenKind::Name | TokenKind::Regex | TokenKind::Close | TokenKind::Wildcard
                )
            }))
}

fn parse_pattern(pattern: &str) -> Result<[Option<String>; 8], PatternError> {
    let tokens = lex(pattern)?;
    let positions = top_level(&tokens)?;
    let mut c = std::array::from_fn(|_| None);
    let scheme = positions
        .iter()
        .copied()
        .find(|&index| delimiter(tokens[index], ":"));
    let mut start = 0;
    if let Some(index) = scheme {
        let token = tokens[index];
        c[0] = Some(pattern[..token.start].into());
        start = token.end;
    }
    let authority_slashes = pattern[start..].starts_with("//") && scheme.is_some();
    let special = c[0]
        .as_deref()
        .map(|scheme| compile(scheme, MatchMode::CaseSensitive))
        .transpose()?
        .is_some_and(|pattern| {
            ["ftp", "file", "http", "https", "ws", "wss"]
                .iter()
                .any(|scheme| pattern.regex.is_match(scheme))
        });
    let authority = authority_slashes || special;
    if authority {
        if authority_slashes {
            start += 2;
        }
        let end = positions
            .iter()
            .copied()
            .find(|&i| {
                tokens[i].start >= start
                    && (delimiter(tokens[i], "/") || delimiter(tokens[i], "#") || query_delimiter(&tokens, i))
            })
            .map_or(pattern.len(), |i| tokens[i].start);
        let mut host_start = start;
        if let Some(at) = positions
            .iter()
            .copied()
            .map(|i| tokens[i])
            .find(|t| t.start >= start && t.start < end && delimiter(*t, "@"))
        {
            let colon = positions
                .iter()
                .copied()
                .map(|i| tokens[i])
                .find(|t| t.start >= start && t.start < at.start && delimiter(*t, ":"));
            if let Some(colon) = colon {
                c[1] = Some(pattern[start..colon.start].into());
                c[2] = Some(pattern[colon.end..at.start].into());
            } else {
                c[1] = Some(pattern[start..at.start].into());
            }
            host_start = at.end;
        }
        let mut bracket = false;
        let port = positions
            .iter()
            .copied()
            .map(|i| tokens[i])
            .filter(|t| t.start >= host_start && t.start < end)
            .find(|t| {
                if delimiter(*t, "[") {
                    bracket = true;
                }
                if delimiter(*t, "]") {
                    bracket = false;
                }
                !bracket && delimiter(*t, ":")
            });
        if let Some(port) = port {
            c[3] = Some(pattern[host_start..port.start].into());
            c[4] = Some(pattern[port.end..end].into());
        } else {
            c[3] = Some(pattern[host_start..end].into());
        }
        start = end;
    }
    let hash = positions
        .iter()
        .copied()
        .map(|i| tokens[i])
        .find(|t| t.start >= start && delimiter(*t, "#"));
    let end = hash.map_or(pattern.len(), |t| t.start);
    let query = positions
        .iter()
        .copied()
        .find(|&i| tokens[i].start >= start && tokens[i].start < end && query_delimiter(&tokens, i))
        .map(|i| tokens[i]);
    let path_end = query.map_or(end, |t| t.start);
    if path_end != start || !authority && query.is_none() && hash.is_none() {
        c[5] = Some(pattern[start..path_end].into());
    } else if authority && (query.is_some() || hash.is_some()) {
        c[5] = Some(if special { "/" } else { "" }.into());
    }
    if let Some(query) = query {
        c[6] = Some(pattern[query.end..end].into());
    } else if let Some(hash) = hash
        && hash.start != start
    {
        c[6] = Some(String::new());
    }
    if let Some(hash) = hash {
        c[7] = Some(pattern[hash.end..].into());
    }
    Ok(c)
}

fn take_text(tokens: &mut &[Token<'_>]) -> String {
    let mut out = String::new();
    while let Some((token, rest)) = tokens.split_first()
        && matches!(token.kind, TokenKind::Literal | TokenKind::Escaped)
    {
        out.push_str(token.value);
        *tokens = rest;
    }
    out
}

fn pop_kind<'a>(tokens: &mut &[Token<'a>], kind: TokenKind) -> Option<Token<'a>> {
    let (token, rest) = tokens.split_first()?;
    if token.kind != kind {
        return None;
    }
    *tokens = rest;
    Some(*token)
}

struct PatternPart {
    prefix: String,
    name: Option<String>,
    pattern: Option<String>,
    suffix: String,
    modifier: String,
}

fn capture_tokens(tokens: &mut &[Token<'_>], index: &mut usize) -> (Option<String>, Option<String>) {
    let name = pop_kind(tokens, TokenKind::Name).map(|token| token.value.to_owned());
    let regex = pop_kind(tokens, TokenKind::Regex)
        .map(|token| token.value.to_owned())
        .or_else(|| {
            if name.is_none() {
                pop_kind(tokens, TokenKind::Wildcard).map(|_| ".*".into())
            } else {
                None
            }
        });
    let name = name.or_else(|| {
        regex.as_ref().map(|_| {
            let name = index.to_string();
            *index += 1;
            name
        })
    });
    (name, regex)
}

fn compile(pattern: &str, mode: MatchMode) -> Result<Compiled, PatternError> {
    if pattern.len() > MAX_PATTERN {
        return Err(PatternError::Limit);
    }
    let tokens = lex(pattern)?;
    let mut remaining = tokens.as_slice();
    let mut names = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut anon = 0;
    let mut regex = String::from(r"\A");
    while !remaining.is_empty() {
        let prefix_in_group = pop_kind(&mut remaining, TokenKind::Open).is_some();
        let text_start = remaining;
        let mut text = take_text(&mut remaining);
        let literal_prefix = text_start
            .get(..text_start.len() - remaining.len())
            .and_then(|tokens| tokens.last())
            .is_some_and(|token| token.kind == TokenKind::Literal && matches!(token.value, "." | "/"));
        let (name, pattern) = capture_tokens(&mut remaining, &mut anon);
        let (prefix, suffix) = if prefix_in_group {
            let suffix = take_text(&mut remaining);
            pop_kind(&mut remaining, TokenKind::Close).ok_or(PatternError::Syntax)?;
            (text, suffix)
        } else if name.is_some() {
            let prefix = if literal_prefix {
                text.pop().map_or_else(String::new, |c| c.to_string())
            } else {
                String::new()
            };
            regex.push_str(&regex::escape(&text));
            (prefix, String::new())
        } else if !text.is_empty() {
            regex.push_str(&regex::escape(&text));
            continue;
        } else {
            return Err(PatternError::Syntax);
        };
        let modifier = pop_kind(&mut remaining, TokenKind::Modifier)
            .or_else(|| pop_kind(&mut remaining, TokenKind::Wildcard))
            .map_or("", |t| t.value)
            .into();
        let part = PatternPart {
            prefix,
            name,
            pattern,
            suffix,
            modifier,
        };
        if let Some(name) = &part.name {
            if !seen_names.insert(name.clone()) {
                return Err(PatternError::Syntax);
            }
            names.push(name.clone());
            if names.len() > MAX_GROUPS {
                return Err(PatternError::Limit);
            }
        }
        append_part(&mut regex, part);
    }
    regex.push_str(r"[/#?]?\z");
    let regex = RegexBuilder::new(&regex)
        .case_insensitive(mode == MatchMode::CaseInsensitive)
        .size_limit(512 * 1024)
        .dfa_size_limit(256 * 1024)
        .nest_limit(48)
        .build()
        .map_err(|_| PatternError::Regex)?;
    Ok(Compiled { regex, names })
}

fn append_part(out: &mut String, part: PatternPart) {
    use std::fmt::Write as _;
    let prefix = regex::escape(&part.prefix);
    let suffix = regex::escape(&part.suffix);
    let modifier = part.modifier;
    let pattern = part.pattern.as_deref().unwrap_or("[^/#?]+?");
    if part.name.is_none() {
        let _ = write!(out, "(?:{prefix}{suffix}){modifier}");
    } else if matches!(modifier.as_str(), "" | "?") {
        let _ = write!(out, "(?:{prefix}({pattern}){suffix}){modifier}");
    } else if prefix.is_empty() && suffix.is_empty() {
        let _ = write!(out, "((?:{pattern}){modifier})");
    } else {
        let optional = if modifier == "*" { "?" } else { "" };
        let _ = write!(
            out,
            "(?:{prefix}((?:{pattern})(?:{suffix}{prefix}(?:{pattern}))*){suffix}){optional}"
        );
    }
}
