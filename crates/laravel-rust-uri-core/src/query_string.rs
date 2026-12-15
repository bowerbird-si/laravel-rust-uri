// Compatibility target: league/uri-interfaces 7.10.1 (MIT).

use std::collections::BTreeMap;

use crate::{UriError, encoder};

const MAX_QUERY: usize = 1024 * 1024;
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
}

impl Default for Converter {
    fn default() -> Self {
        Self {
            encoding: Encoding::Rfc3986,
            separator: "&".into(),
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
        })
    }

    fn decode(&self, value: &str) -> String {
        let value = if self.encoding == Encoding::Rfc3986 {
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
                encoder::unreserved(byte)
                    && !(native_compose && self.encoding == Encoding::Rfc1738 && byte == b'~')
                    || self.encoding == Encoding::FormData && byte == b'*'
            },
            false,
        );
        if self.encoding == Encoding::Rfc3986 {
            encoded
        } else {
            encoded.replace("%20", "+")
        }
    }

    /// Parses pairs in input order. PHP: `QueryString::parse`, `parseFromValue`, `Converter::toPairs`.
    ///
    /// ```
    /// use laravel_rust_uri_core::query_string::Converter;
    /// assert_eq!(Converter::default().parse(Some("a=1&flag"))?.len(), 2);
    /// # Ok::<_, laravel_rust_uri_core::UriError>(())
    /// ```
    pub fn parse(&self, query: Option<&str>) -> Result<Vec<Pair>, UriError> {
        let Some(query) = query else {
            return Ok(Vec::new());
        };
        if query.len() > MAX_QUERY {
            return Err(UriError::Limit);
        }
        encoder::reject_controls(query)?;
        Ok(query
            .split(&self.separator)
            .map(|pair| {
                pair.split_once('=').map_or_else(
                    || (self.decode(pair), None),
                    |(key, value)| (self.decode(key), Some(self.decode(value))),
                )
            })
            .collect())
    }

    /// Serializes ordered pairs. PHP: `QueryString::build`, `buildFromPairs`, `Converter::toValue`.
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
        for (key, value) in pairs {
            let key = key.as_ref();
            let value = value.coerce(mode);
            if key.len().saturating_add(value.as_ref().map_or(0, String::len)) > MAX_QUERY {
                return Err(UriError::Limit);
            }
            if any {
                out.push_str(&self.separator);
            }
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
        Ok(any.then_some(out))
    }

    /// Parses a query into nested values. PHP: `QueryString::extract` and `extractFromValue`.
    pub fn extract(&self, query: Option<&str>, mode: QueryExtractMode) -> Result<QueryValue, UriError> {
        if mode == QueryExtractMode::Native && self.encoding == Encoding::Rfc3986 {
            return Self::new(Encoding::Rfc1738, &self.separator)?.extract(query, mode);
        }
        convert(self.parse(query)?, mode)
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

impl QueryMap {
    fn insert(&mut self, keys: &[&str], value: Scalar) -> Result<(), UriError> {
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
        let index = *self.indices.entry(key.clone()).or_insert_with(|| {
            self.entries.push((key, Node::Scalar(Scalar::Null)));
            self.entries.len() - 1
        });
        let node = &mut self.entries[index].1;
        if rest.is_empty() {
            *node = Node::Scalar(value);
            return Ok(());
        }
        if !matches!(node, Node::Map(_)) {
            *node = Node::Map(Self {
                next_index: Some(0),
                ..Self::default()
            });
        }
        match node {
            Node::Map(map) => map.insert(rest, value),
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
    let mut root = QueryMap {
        next_index: Some(0),
        ..QueryMap::default()
    };
    let mut budget = MAX_QUERY;
    for (name, value) in pairs {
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
        root.insert(&keys, value)?;
    }
    Ok(root.into_value())
}
