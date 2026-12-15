// Compatibility target: league/uri-interfaces 7.10.1 (MIT).

use std::{borrow::Cow, collections::BTreeMap};

use crate::{UriError, encoder};

const MAX_QUERY: usize = 1024 * 1024;
const MAX_QUERY_PAIRS: usize = 10_000;
const MAX_DEPTH: usize = 32;

/// Query encoding convention. PHP: `League\Uri\KeyValuePair\Converter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Encoding {
    /// RFC 3986 percent encoding. PHP: `Converter::fromRFC3986`.
    #[default]
    Rfc3986,
    /// RFC 1738 form encoding. PHP: `Converter::fromRFC1738`.
    Rfc1738,
    /// Form submission encoding. PHP: `Converter::fromFormData`.
    FormData,
}

/// Query key/value pair. PHP: `QueryString::parseFromValue` pair.
pub type Pair = (String, Option<String>);

/// Scalar coercion convention. PHP: `League\Uri\StringCoercionMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum StringCoercionMode {
    /// Numeric booleans. PHP: `StringCoercionMode::Native`.
    #[default]
    Native,
    /// Textual booleans. PHP: `StringCoercionMode::Ecmascript`.
    Ecmascript,
}

/// Query extraction convention. PHP: `League\Uri\QueryExtractMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum QueryExtractMode {
    /// Normalize top-level PHP variable names. PHP: `QueryExtractMode::Native`.
    Native,
    /// Preserve names and turn valueless keys into empty strings. PHP: `QueryExtractMode::Unmangled`.
    #[default]
    Unmangled,
    /// Preserve names and valueless keys. PHP: `QueryExtractMode::LossLess`.
    Lossless,
}

/// Query composition convention. PHP: `League\Uri\QueryComposeMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum QueryComposeMode {
    /// Native PHP-style query composition. PHP: `QueryComposeMode::Native`.
    #[default]
    Native,
    /// Pre-PHP 8.4 composition. PHP: `QueryComposeMode::Compatible`.
    Compatible,
    /// Compose typed scalar and array values. PHP: `QueryComposeMode::EnumCompatible`.
    EnumCompatible,
    /// Compose typed scalar and array values. PHP: `QueryComposeMode::EnumLenient`.
    EnumLenient,
    /// Preserve null keys and use unindexed lists. PHP: `QueryComposeMode::Safe`.
    Safe,
}

/// Scalar query value. PHP: a scalar passed to `QueryString::buildFromPairs`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Scalar {
    /// Valueless key. PHP: `null`.
    Null,
    /// String value. PHP: `string`.
    String(String),
    /// Boolean value. PHP: `bool`.
    Boolean(bool),
    /// Integer value. PHP: `int`.
    Integer(i64),
    /// Floating point value. PHP: `float`.
    Float(f64),
}

impl Scalar {
    /// Coerces a scalar into an optional string. PHP: `StringCoercionMode::coerce`.
    pub fn coerce(&self, mode: StringCoercionMode) -> Option<String> {
        match self {
            Self::Null => None,
            Self::String(value) => Some(value.clone()),
            Self::Boolean(value) => Some(if mode == StringCoercionMode::Native {
                u8::from(*value).to_string()
            } else {
                value.to_string()
            }),
            Self::Integer(value) => Some(value.to_string()),
            Self::Float(value) => Some(value.to_string()),
        }
    }
}

/// Structured query data. PHP: array or scalar passed to `QueryString::compose`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum QueryValue {
    /// Scalar leaf. PHP: a scalar or null.
    Scalar(Scalar),
    /// Numerically indexed sequence. PHP: a list array.
    List(Vec<Self>),
    /// Ordered key/value sequence. PHP: an associative array.
    Map(Vec<(String, Self)>),
}

/// Query pair parser and serializer. PHP: `League\Uri\KeyValuePair\Converter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Converter {
    encoding: Encoding,
    separator: String,
    encoding_map: Option<Vec<(String, String)>>,
}

impl Default for Converter {
    fn default() -> Self {
        Self {
            encoding: Encoding::Rfc3986,
            separator: "&".into(),
            encoding_map: None,
        }
    }
}

impl Converter {
    /// Configures the encoding and a nonempty separator. PHP: `Converter::withSeparator`.
    pub fn new(encoding: Encoding, separator: &str) -> Result<Self, UriError> {
        if separator.is_empty() {
            return Err(UriError::Value);
        }
        Ok(Self {
            encoding,
            separator: separator.into(),
            encoding_map: None,
        })
    }

    fn decode(&self, value: &str) -> String {
        let value = if self.encoding_map.is_some() || self.encoding == Encoding::Rfc3986 {
            value.into()
        } else {
            value.replace('+', " ")
        };
        encoder::decode_where(&value, |_| true, false, false)
    }

    fn encode(&self, value: &str, native_compose: bool) -> String {
        let encoded = encoder::encode_bytes(
            value.as_bytes(),
            |byte| {
                if self.encoding_map.is_some() {
                    return encoder::unreserved(byte);
                }
                encoder::unreserved(byte)
                    && !(native_compose && self.encoding == Encoding::Rfc1738 && byte == b'~')
                    || self.encoding == Encoding::FormData && byte == b'*'
            },
            false,
        );
        if self.encoding_map.is_some() || self.encoding == Encoding::Rfc3986 {
            encoded
        } else {
            encoded.replace("%20", "+")
        }
    }

    /// Replaces the ordered RFC 3986-to-wire substitutions. PHP: `Converter::withEncodingMap`.
    ///
    /// ```
    /// use laravel_rust_uri_core::query_string::Converter;
    /// let converter = Converter::default().with_encoding_map([("%20", "+")]);
    /// assert_eq!(converter.to_pairs(Some("a+b"))?, vec![("a%20b".into(), None)]);
    /// # Ok::<_, laravel_rust_uri_core::UriError>(())
    /// ```
    #[must_use]
    pub fn with_encoding_map(
        mut self,
        map: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        self.encoding_map = Some(
            map.into_iter()
                .map(|(from, to)| (from.into(), to.into()))
                .collect(),
        );
        self
    }

    fn map_encoding<'a>(&self, input: &'a str, to_wire: bool) -> Result<Cow<'a, str>, UriError> {
        let defaults: &[(&str, &str)] = match self.encoding {
            Encoding::Rfc3986 => &[],
            Encoding::Rfc1738 => &[("%20", "+")],
            Encoding::FormData => &[("%20", "+"), ("%2A", "*")],
        };
        let custom = self
            .encoding_map
            .iter()
            .flatten()
            .map(|(from, to)| (from.as_str(), to.as_str()));
        let mut output = Cow::Borrowed(input);
        let defaults = defaults.iter().copied().filter(|_| self.encoding_map.is_none());
        for (from, to) in defaults.chain(custom) {
            let (needle, replacement) = if to_wire { (from, to) } else { (to, from) };
            if needle.is_empty() || needle == replacement {
                continue;
            }
            let count = output.matches(needle).count();
            if count > 0 {
                let retained_len = output.len() - count * needle.len();
                if count
                    .saturating_mul(replacement.len())
                    .saturating_add(retained_len)
                    > MAX_QUERY
                {
                    return Err(UriError::Limit);
                }
                output = Cow::Owned(output.replace(needle, replacement));
            }
        }
        Ok(output)
    }

    fn prepare_query<'a>(
        &self,
        query: Option<&'a str>,
        map_encoding: bool,
    ) -> Result<Option<Cow<'a, str>>, UriError> {
        query
            .map(|query| {
                if query.len() > MAX_QUERY {
                    return Err(UriError::Limit);
                }
                encoder::reject_controls(query)?;
                if map_encoding {
                    self.map_encoding(query, false)
                } else {
                    Ok(Cow::Borrowed(query))
                }
            })
            .transpose()
    }

    fn raw_pairs<'a>(
        &'a self,
        query: Option<&'a str>,
    ) -> impl Iterator<Item = Result<(&'a str, Option<&'a str>), UriError>> {
        query
            .into_iter()
            .flat_map(|query| query.split(&self.separator))
            .enumerate()
            .map(|(index, pair)| {
                if index >= MAX_QUERY_PAIRS {
                    return Err(UriError::Limit);
                }
                Ok(pair
                    .split_once('=')
                    .map_or((pair, None), |(key, value)| (key, Some(value))))
            })
    }

    fn decoded_pairs<'a>(&'a self, query: Option<&'a str>) -> impl Iterator<Item = Result<Pair, UriError>> {
        self.raw_pairs(query)
            .map(|pair| pair.map(|(key, value)| (self.decode(key), value.map(|value| self.decode(value)))))
    }

    /// Parses decoded pairs in input order. PHP: `QueryString::parse` and `parseFromValue`.
    ///
    /// ```
    /// use laravel_rust_uri_core::query_string::Converter;
    /// assert_eq!(Converter::default().parse(Some("a=1&flag"))?.len(), 2);
    /// # Ok::<_, laravel_rust_uri_core::UriError>(())
    /// ```
    pub fn parse(&self, query: Option<&str>) -> Result<Vec<Pair>, UriError> {
        let query = self.prepare_query(query, self.encoding_map.is_some())?;
        self.decoded_pairs(query.as_deref()).collect()
    }

    /// Parses pairs in RFC 3986 wire encoding without percent-decoding. PHP: `Converter::toPairs`.
    ///
    /// ```
    /// use laravel_rust_uri_core::query_string::Converter;
    /// assert_eq!(Converter::default().to_pairs(Some("a=%2f"))?, vec![("a".into(), Some("%2f".into()))]);
    /// # Ok::<_, laravel_rust_uri_core::UriError>(())
    /// ```
    pub fn to_pairs(&self, query: Option<&str>) -> Result<Vec<Pair>, UriError> {
        let query = self.prepare_query(query, true)?;
        self.raw_pairs(query.as_deref())
            .map(|pair| pair.map(|(key, value)| (key.to_owned(), value.map(str::to_owned))))
            .collect()
    }

    /// Serializes already-encoded pairs, applying the wire encoding map. PHP: `Converter::toValue`.
    ///
    /// ```
    /// use laravel_rust_uri_core::query_string::Converter;
    /// let pairs = [("a".into(), Some("%2f".into())), ("flag".into(), None)];
    /// assert_eq!(Converter::default().to_value(&pairs)?.as_deref(), Some("a=%2f&flag"));
    /// # Ok::<_, laravel_rust_uri_core::UriError>(())
    /// ```
    pub fn to_value(&self, pairs: &[Pair]) -> Result<Option<String>, UriError> {
        if pairs.len() > MAX_QUERY_PAIRS {
            return Err(UriError::Limit);
        }
        if pairs.is_empty() {
            return Ok(None);
        }
        let mut output = String::new();
        for (index, (key, value)) in pairs.iter().enumerate() {
            let separator = if index == 0 { "" } else { &self.separator };
            let pair_len = key
                .len()
                .saturating_add(value.as_ref().map_or(0, |value| value.len() + 1));
            if output
                .len()
                .saturating_add(separator.len())
                .saturating_add(pair_len)
                > MAX_QUERY
            {
                return Err(UriError::Limit);
            }
            output.push_str(separator);
            output.push_str(key);
            if let Some(value) = value {
                output.push('=');
                output.push_str(value);
            }
        }
        Ok(Some(match self.map_encoding(&output, true)? {
            Cow::Borrowed(_) => output,
            Cow::Owned(mapped) => mapped,
        }))
    }

    /// Serializes decoded ordered pairs. PHP: `QueryString::build` and `buildFromPairs`.
    pub fn build(
        &self,
        pairs: impl IntoIterator<Item = (impl AsRef<str>, Scalar)>,
        mode: StringCoercionMode,
    ) -> Result<Option<String>, UriError> {
        self.build_inner(pairs, mode, false)
    }

    fn build_inner(
        &self,
        pairs: impl IntoIterator<Item = (impl AsRef<str>, Scalar)>,
        mode: StringCoercionMode,
        native_compose: bool,
    ) -> Result<Option<String>, UriError> {
        let mut out = String::new();
        let mut any = false;
        for (index, (key, value)) in pairs.into_iter().enumerate() {
            let key = key.as_ref();
            let separator = if any { &self.separator } else { "" };
            if index >= MAX_QUERY_PAIRS
                || out
                    .len()
                    .saturating_add(separator.len())
                    .saturating_add(key.len())
                    > MAX_QUERY
                || matches!(&value, Scalar::String(value) if key.len().saturating_add(value.len()) > MAX_QUERY)
            {
                return Err(UriError::Limit);
            }
            let value = value.coerce(mode);
            out.push_str(separator);
            out.push_str(&self.encode(key, native_compose));
            if let Some(value) = value {
                out.push('=');
                out.push_str(&self.encode(&value, native_compose));
            }
            if out.len() > MAX_QUERY {
                return Err(UriError::Limit);
            }
            any = true;
        }
        if any
            && self.encoding_map.is_some()
            && let Cow::Owned(mapped) = self.map_encoding(&out, true)?
        {
            return Ok(Some(mapped));
        }
        Ok(any.then_some(out))
    }

    /// Parses a query into nested values. PHP: `QueryString::extract` and `extractFromValue`.
    pub fn extract(&self, query: Option<&str>, mode: QueryExtractMode) -> Result<QueryValue, UriError> {
        if mode == QueryExtractMode::Native
            && self.encoding_map.is_none()
            && self.encoding == Encoding::Rfc3986
        {
            return Self::new(Encoding::Rfc1738, &self.separator)?.extract(query, mode);
        }
        let query = self.prepare_query(query, self.encoding_map.is_some())?;
        convert_pairs(self.decoded_pairs(query.as_deref()), mode)
    }

    /// Composes a nested value into a query string. PHP: `QueryString::compose` and `composeFromValue`.
    pub fn compose(&self, value: &QueryValue, mode: QueryComposeMode) -> Result<Option<String>, UriError> {
        if matches!(value, QueryValue::Scalar(_)) {
            return Err(UriError::Value);
        }
        let mut pairs = Vec::new();
        let mut budget = MAX_QUERY;
        flatten(value, None, mode, &mut pairs, 0, &mut budget)?;
        Ok(self
            .build_inner(
                pairs,
                StringCoercionMode::Native,
                mode == QueryComposeMode::Native,
            )?
            .or_else(|| (mode != QueryComposeMode::Safe).then(String::new)))
    }
}

fn flatten(
    value: &QueryValue,
    key: Option<&str>,
    mode: QueryComposeMode,
    pairs: &mut Vec<(String, Scalar)>,
    depth: usize,
    budget: &mut usize,
) -> Result<(), UriError> {
    let len = key.map_or(0, str::len) + 1;
    *budget = budget.checked_sub(len).ok_or(UriError::Limit)?;
    if depth > MAX_DEPTH {
        return Err(UriError::Limit);
    }
    let mut visit = |name: &str, value: &QueryValue| {
        if name.len() > *budget {
            return Err(UriError::Limit);
        }
        let name = key.map_or_else(|| name.into(), |key| format!("{key}[{name}]"));
        flatten(value, Some(&name), mode, pairs, depth + 1, budget)
    };
    match value {
        QueryValue::Scalar(value) => {
            if let Scalar::String(value) = value {
                *budget = budget.checked_sub(value.len()).ok_or(UriError::Limit)?;
            }
            if mode == QueryComposeMode::Safe || *value != Scalar::Null {
                if pairs.len() >= MAX_QUERY_PAIRS {
                    return Err(UriError::Limit);
                }
                pairs.push((key.unwrap_or_default().into(), value.clone()));
            }
        }
        QueryValue::List(list) => {
            for (index, value) in list.iter().enumerate() {
                if mode == QueryComposeMode::Safe {
                    visit("", value)?;
                } else {
                    visit(&index.to_string(), value)?;
                }
            }
        }
        QueryValue::Map(map) => {
            for (key, value) in map {
                visit(key, value)?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct QueryMap {
    entries: Vec<(String, Node)>,
    indices: BTreeMap<String, usize>,
    next_index: Option<i64>,
}

enum Node {
    Map(QueryMap),
    Scalar(Scalar),
}

const MAX_EXTRACTION_NODES: usize = 16_384;

impl QueryMap {
    fn insert(&mut self, keys: &[&str], value: Scalar, node_budget: &mut usize) -> Result<(), UriError> {
        let Some((key, rest)) = keys.split_first() else {
            return Err(UriError::Value);
        };
        let key = if key.is_empty() {
            self.next_index.ok_or(UriError::Limit)?.to_string()
        } else {
            (*key).into()
        };
        if let Some(index) = numeric_key(&key)
            && self.next_index.is_some_and(|next| index >= next)
        {
            self.next_index = index.checked_add(1);
        }
        let index = if let Some(&index) = self.indices.get(&key) {
            index
        } else {
            *node_budget = node_budget.checked_sub(1).ok_or(UriError::Limit)?;
            let index = self.entries.len();
            self.entries.push((key.clone(), Node::Scalar(Scalar::Null)));
            self.indices.insert(key, index);
            index
        };
        let node = &mut self.entries[index].1;
        if rest.is_empty() {
            *node = Node::Scalar(value);
            return Ok(());
        }
        if !matches!(node, Node::Map(_)) {
            *node_budget = node_budget.checked_sub(1).ok_or(UriError::Limit)?;
            *node = Node::Map(Self {
                next_index: Some(0),
                ..Self::default()
            });
        }
        match node {
            Node::Map(map) => map.insert(rest, value, node_budget),
            Node::Scalar(_) => Err(UriError::Value),
        }
    }

    fn into_value(self) -> QueryValue {
        let is_list = self
            .entries
            .iter()
            .enumerate()
            .all(|(i, (key, _))| numeric_key(key) == i64::try_from(i).ok());
        let values = self.entries.into_iter().map(|(key, value)| {
            (
                key,
                match value {
                    Node::Map(map) => map.into_value(),
                    Node::Scalar(scalar) => QueryValue::Scalar(scalar),
                },
            )
        });
        if is_list {
            QueryValue::List(values.map(|(_, v)| v).collect())
        } else {
            QueryValue::Map(values.collect())
        }
    }
}

fn numeric_key(key: &str) -> Option<i64> {
    let n: i64 = key.parse().ok()?;
    (key == n.to_string()).then_some(n)
}

/// Converts decoded pairs into PHP-style query variables. PHP: `QueryString::convert`.
pub fn convert(
    pairs: impl IntoIterator<Item = Pair>,
    mode: QueryExtractMode,
) -> Result<QueryValue, UriError> {
    convert_pairs(pairs.into_iter().map(Ok), mode)
}

fn convert_pairs(
    pairs: impl IntoIterator<Item = Result<Pair, UriError>>,
    mode: QueryExtractMode,
) -> Result<QueryValue, UriError> {
    let mut root = QueryMap {
        next_index: Some(0),
        ..QueryMap::default()
    };
    let mut budget = MAX_QUERY;
    let mut node_budget = MAX_EXTRACTION_NODES;
    for (index, pair) in pairs.into_iter().enumerate() {
        if index >= MAX_QUERY_PAIRS {
            return Err(UriError::Limit);
        }
        let (name, value) = pair?;
        budget = budget
            .checked_sub(
                name.len()
                    .saturating_add(value.as_ref().map_or(0, String::len))
                    .saturating_add(1),
            )
            .ok_or(UriError::Limit)?;
        let name = if mode == QueryExtractMode::Native {
            name.trim_start_matches(' ')
        } else {
            &name
        };
        if name.is_empty() {
            continue;
        }
        let base_len = name
            .find('[')
            .filter(|at| name[*at..].contains(']'))
            .unwrap_or(name.len());
        let (base, mut suffix) = name.split_at(base_len);
        let base = if base.is_empty() {
            "0".into()
        } else if mode == QueryExtractMode::Native {
            base.replace(['.', ' ', '['], "_")
        } else {
            base.to_owned()
        };
        let mut keys = vec![base.as_str()];
        while let Some((key, next)) = suffix.strip_prefix('[').and_then(|s| s.split_once(']')) {
            if keys.len() > MAX_DEPTH {
                return Err(UriError::Limit);
            }
            keys.push(key);
            suffix = next;
        }
        let value = match value {
            Some(value) => Scalar::String(value),
            None if mode == QueryExtractMode::Lossless => Scalar::Null,
            None => Scalar::String(String::new()),
        };
        root.insert(&keys, value, &mut node_budget)?;
    }
    Ok(root.into_value())
}
