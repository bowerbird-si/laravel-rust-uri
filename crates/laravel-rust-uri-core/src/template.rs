// Compatibility target: league/uri 7.10.1 (MIT).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    HostRecord, Http, Uri,
    encoder::{self, RESERVED, hex_at, unreserved},
    uri_string,
};

const MAX_TEMPLATE: usize = 8192;
const MAX_PARTS: usize = 64;
const MAX_VARIABLES: usize = 128;
const MAX_OUTPUT: usize = 64 * 1024;
const MATCH_WORK: usize = 4 * 1024 * 1024;

/// URI-template failure. PHP: `League\Uri\UriTemplate` exceptions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TemplateError {
    /// Invalid template syntax. PHP: `SyntaxError`.
    #[error("invalid URI template")]
    Syntax,
    /// Strict expansion required a missing variable. PHP: `TemplateCanNotBeExpanded`.
    #[error("required template variables are missing")]
    MissingVariables,
    /// An array was used with a prefix modifier. PHP: `TemplateCanNotBeExpanded`.
    #[error("a prefix modifier requires a scalar variable")]
    PrefixOnCollection,
    /// The expansion could not be represented as a URI. PHP: `SyntaxError`.
    #[error("template expansion is not a valid URI")]
    InvalidUri,
    /// Extraction failed. PHP: `VariableCanNotBeExtracted`.
    #[error("template extraction failed: {0:?}")]
    Extraction(ExtractionErrorReason),
    /// A template, expansion, or match exceeded the configured safety limit.
    #[error("URI template processing limit exceeded")]
    Limit,
}

/// An RFC 6570 variable value. PHP: `League\Uri\UriTemplate\VariableBag`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Variable {
    /// Absent variable. PHP: an undefined or null variable.
    Undefined,
    /// Scalar value. PHP: a string variable.
    String(String),
    /// List of values. PHP: a list array variable.
    List(Vec<String>),
    /// Ordered sequence of named values. PHP: an associative array variable.
    Map(Vec<(String, String)>),
}

impl From<&str> for Variable {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for Variable {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

/// Variables keyed by template variable name. PHP: `UriTemplate\VariableBag`.
pub type Variables = BTreeMap<String, Variable>;

/// Template extraction failure reason. PHP: `League\Uri\UriTemplate\ExtractionErrorReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractionErrorReason {
    /// A literal did not match. PHP: `ExtractionErrorReason::LiteralMismatch`.
    LiteralMismatch,
    /// An operator prefix did not match. PHP: `ExtractionErrorReason::PrefixMismatch`.
    PrefixMismatch,
    /// A captured value could not be interpreted. PHP: `ExtractionErrorReason::MalformedValue`.
    MalformedValue,
    /// A capture exceeded the specified prefix length. PHP: `ExtractionErrorReason::PrefixLengthExceeded`.
    PrefixLengthExceeded,
    /// The input contains unmatched content. PHP: `ExtractionErrorReason::UnmatchedContent`.
    UnmatchedContent,
    /// Adjacent expressions lack a separating delimiter. PHP: `ExtractionErrorReason::UndeterminedDelimiter`.
    UndeterminedDelimiter,
    /// Repeated string values conflict. PHP: `ExtractionErrorReason::StringMismatch`.
    StringMismatch,
    /// Repeated collection values conflict. PHP: `ExtractionErrorReason::ListMismatch`.
    ListMismatch,
    /// Repeated captures have incompatible value types. PHP: `ExtractionErrorReason::TypeMismatch`.
    TypeMismatch,
    /// Repeated captures conflict. PHP: `ExtractionErrorReason::ReconciliationFailed`.
    ReconciliationFailed,
    /// An exploded collection consumed a separately declared variable. PHP: `ExtractionErrorReason::VariableMismatch`.
    VariableMismatch,
    /// Strict extraction requires all variables. PHP: `ExtractionErrorReason::MissingVariables`.
    MissingVariables,
    /// Extraction exceeded the work limit.
    Limit,
}

/// Compiled RFC 6570 URI template. PHP: `League\Uri\UriTemplate`.
#[derive(Clone)]
pub struct UriTemplate {
    parts: Vec<Part>,
    names: Vec<String>,
    defaults: Variables,
}

#[derive(Clone)]
enum Part {
    Literal(String),
    Expression(Operator, Vec<Spec>),
}

#[derive(Clone)]
struct Spec {
    name: String,
    prefix: Option<usize>,
    explode: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operator {
    Simple,
    Reserved,
    Fragment,
    Label,
    Path,
    Matrix,
    Query,
    Continuation,
}

impl Operator {
    fn parse(expression: &str) -> (Self, &str) {
        let operator = match expression.as_bytes().first() {
            Some(b'+') => Self::Reserved,
            Some(b'#') => Self::Fragment,
            Some(b'.') => Self::Label,
            Some(b'/') => Self::Path,
            Some(b';') => Self::Matrix,
            Some(b'?') => Self::Query,
            Some(b'&') => Self::Continuation,
            _ => return (Self::Simple, expression),
        };
        (operator, &expression[1..])
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Simple | Self::Reserved => "",
            Self::Fragment => "#",
            Self::Label => ".",
            Self::Path => "/",
            Self::Matrix => ";",
            Self::Query => "?",
            Self::Continuation => "&",
        }
    }

    fn separator(self) -> &'static str {
        match self {
            Self::Simple | Self::Reserved | Self::Fragment => ",",
            Self::Query | Self::Continuation => "&",
            _ => self.prefix(),
        }
    }

    fn named(self) -> bool {
        matches!(self, Self::Query | Self::Continuation | Self::Matrix)
    }

    fn encode(self, value: &str) -> String {
        let reserved = matches!(self, Self::Reserved | Self::Fragment);
        encoder::encode_bytes(
            value.as_bytes(),
            |byte| unreserved(byte) || reserved && RESERVED.contains(&byte),
            reserved,
        )
    }

    fn named_value(self, key: &str, value: &str) -> String {
        if self == Self::Matrix && value.is_empty() {
            key.into()
        } else {
            format!("{key}={value}")
        }
    }

    fn component_delimiters(self) -> &'static [char] {
        match self {
            Self::Fragment => &[],
            Self::Query | Self::Continuation | Self::Reserved => &['#'],
            _ => &['?', '#'],
        }
    }

    fn decode(self, value: &str) -> Result<String, ExtractionErrorReason> {
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if hex_at(bytes, i).is_none() {
                    return Err(ExtractionErrorReason::MalformedValue);
                }
                i += 3;
            } else {
                if bytes[i].is_ascii_control() || bytes[i] == b' ' {
                    return Err(ExtractionErrorReason::MalformedValue);
                }
                i += 1;
            }
        }
        let preserve = matches!(self, Self::Reserved | Self::Fragment);
        Ok(encoder::decode_where(
            value,
            |byte| !preserve || !matches!(byte, b' ' | b'/'),
            false,
            false,
        ))
    }
}

impl UriTemplate {
    /// Parses a template with bounded size, part count, and variable count. PHP: `UriTemplate::__construct`.
    ///
    /// ```
    /// use laravel_rust_uri_core::{UriTemplate, Variable};
    /// let template = UriTemplate::new("/items/{id}")?;
    /// let values = [("id".into(), Variable::from("a b"))].into();
    /// assert_eq!(template.expand(&values, None)?.as_str(), "/items/a%20b");
    /// # Ok::<_, laravel_rust_uri_core::TemplateError>(())
    /// ```
    pub fn new(mut template: &str) -> Result<Self, TemplateError> {
        if template.len() > MAX_TEMPLATE {
            return Err(TemplateError::Limit);
        }
        let mut parts = Vec::new();
        let mut names = Vec::new();
        let mut variables = 0;
        while let Some((literal, rest)) = template.split_once('{') {
            push_literal(literal, &mut parts)?;
            let (expression, rest) = rest.split_once('}').ok_or(TemplateError::Syntax)?;
            let (operator, expression) = Operator::parse(expression);
            let mut specs = Vec::new();
            for var in expression.split(',') {
                let spec = Spec::parse(var)?;
                if !names.contains(&spec.name) {
                    names.push(spec.name.clone());
                }
                specs.push(spec);
                variables += 1;
            }
            parts.push(Part::Expression(operator, specs));
            if parts.len() > MAX_PARTS || variables > MAX_VARIABLES {
                return Err(TemplateError::Limit);
            }
            template = rest;
        }
        push_literal(template, &mut parts)?;
        if parts.len() > MAX_PARTS {
            return Err(TemplateError::Limit);
        }
        Ok(Self {
            parts,
            names,
            defaults: Variables::new(),
        })
    }

    /// Returns a template with defaults for declared variables. PHP: `UriTemplate::withDefaultVariables`.
    pub fn with_default_variables(mut self, mut defaults: Variables) -> Self {
        defaults.retain(|name, _| self.names.contains(name));
        self.defaults = defaults;
        self
    }

    /// Returns the default variables. PHP: `UriTemplate::getDefaultVariables`.
    pub fn default_variables(&self) -> &Variables {
        &self.defaults
    }

    /// Returns unique variable names in template order. PHP: `UriTemplate::getVariableNames`.
    pub fn variable_names(&self) -> &[String] {
        &self.names
    }

    /// Checks whether the template declares variables. PHP: `UriTemplate::hasVariable`.
    pub fn has_variable(&self) -> bool {
        !self.names.is_empty()
    }

    /// Expands the template, skipping missing variables. PHP: `UriTemplate::expand`.
    pub fn expand(&self, variables: &Variables, base: Option<&str>) -> Result<Uri, TemplateError> {
        Uri::new(&self.expand_string(variables, base, false)?).map_err(|_| TemplateError::InvalidUri)
    }

    /// Expands the template and requires all declared variables. PHP: `UriTemplate::expandOrFail`.
    pub fn expand_or_fail(&self, variables: &Variables, base: Option<&str>) -> Result<Uri, TemplateError> {
        Uri::new(&self.expand_string(variables, base, true)?).map_err(|_| TemplateError::InvalidUri)
    }

    /// Expands to an HTTP URI, skipping missing variables. PHP: `UriTemplate::expandToPsr7Uri`.
    ///
    /// ```
    /// use laravel_rust_uri_core::{UriTemplate, Variables};
    /// let uri = UriTemplate::new("guide{?draft}")?
    ///     .expand_to_http(&Variables::new(), Some("https://example.test/docs/"))?;
    /// assert_eq!(uri.to_string(), "https://example.test/docs/guide");
    /// # Ok::<_, laravel_rust_uri_core::TemplateError>(())
    /// ```
    pub fn expand_to_http(
        &self,
        variables: &Variables,
        base_uri: Option<&str>,
    ) -> Result<Http, TemplateError> {
        Http::new(&self.expand_string(variables, base_uri, false)?).map_err(|_| TemplateError::InvalidUri)
    }

    /// Expands to an HTTP URI and requires all variables. PHP: `UriTemplate::expandToPsr7UriOrFail`.
    ///
    /// ```
    /// use laravel_rust_uri_core::{TemplateError, UriTemplate, Variables};
    /// let result = UriTemplate::new("/items/{id}")?.expand_to_http_or_fail(&Variables::new(), None);
    /// assert!(matches!(result, Err(TemplateError::MissingVariables)));
    /// # Ok::<_, TemplateError>(())
    /// ```
    pub fn expand_to_http_or_fail(
        &self,
        variables: &Variables,
        base_uri: Option<&str>,
    ) -> Result<Http, TemplateError> {
        Http::new(&self.expand_string(variables, base_uri, true)?).map_err(|_| TemplateError::InvalidUri)
    }

    fn expand_string(
        &self,
        vars: &Variables,
        base: Option<&str>,
        strict: bool,
    ) -> Result<String, TemplateError> {
        let mut output = String::new();
        for part in &self.parts {
            match part {
                Part::Literal(literal) => output.push_str(literal),
                Part::Expression(op, specs) => {
                    let mut first = true;
                    for spec in specs {
                        let Some(value) = vars
                            .get(&spec.name)
                            .or_else(|| self.defaults.get(&spec.name))
                            .filter(|value| !matches!(value, Variable::Undefined))
                        else {
                            if strict {
                                return Err(TemplateError::MissingVariables);
                            }
                            continue;
                        };
                        let value = expand_value(*op, spec, value)?;
                        if value.is_empty() {
                            continue;
                        }
                        output.push_str(if first { op.prefix() } else { op.separator() });
                        output.push_str(&value);
                        first = false;
                        if output.len() > MAX_OUTPUT {
                            return Err(TemplateError::Limit);
                        }
                    }
                }
            }
            if output.len() > MAX_OUTPUT {
                return Err(TemplateError::Limit);
            }
        }
        if let Some(base) = base {
            if base.len() > MAX_OUTPUT {
                return Err(TemplateError::Limit);
            }
            output = uri_string::resolve(&output, Some(base)).map_err(|_| TemplateError::InvalidUri)?;
        }
        if output.len() > MAX_OUTPUT {
            return Err(TemplateError::Limit);
        }
        Ok(output)
    }

    /// Extracts variables using a bounded search. PHP: `UriTemplate::extract`.
    pub fn extract(&self, input: &str) -> ExtractionResult {
        let mut work = MATCH_WORK;
        let result = if input.len() > MAX_OUTPUT {
            Err(ExtractionErrorReason::Limit)
        } else {
            extract_parts(&self.parts, input, Captures::new(), &mut work)
        };
        match result {
            Ok(captures) => ExtractionResult {
                missing: self
                    .names
                    .iter()
                    .filter(|name| {
                        captures
                            .get(*name)
                            .is_some_and(|capture| capture.value == Variable::Undefined)
                    })
                    .cloned()
                    .collect(),
                captures,
                names: self.names.clone(),
                reasons: Vec::new(),
            },
            Err(reason) => ExtractionResult {
                captures: Captures::new(),
                names: self.names.clone(),
                missing: Vec::new(),
                reasons: vec![reason],
            },
        }
    }

    /// Extracts variables and requires all declared names. PHP: `UriTemplate::extractOrFail`.
    pub fn extract_or_fail(&self, input: &str) -> Result<ExtractionResult, TemplateError> {
        let result = self.extract(input);
        if let Some(reason) = result.reasons.first() {
            return Err(TemplateError::Extraction(*reason));
        }
        if !result.missing.is_empty() {
            return Err(TemplateError::Extraction(ExtractionErrorReason::MissingVariables));
        }
        Ok(result)
    }

    /// Tests whether a value matches the template. PHP: `UriTemplate::match`.
    pub fn matches(&self, input: &str) -> bool {
        self.extract(input).is_successful()
    }
}

fn push_literal(literal: &str, parts: &mut Vec<Part>) -> Result<(), TemplateError> {
    if literal.contains('}') {
        return Err(TemplateError::Syntax);
    }
    if !literal.is_empty() {
        parts.push(Part::Literal(encoder::encode_bytes(
            literal.as_bytes(),
            |b| unreserved(b) || RESERVED.contains(&b),
            true,
        )));
    }
    Ok(())
}

impl Spec {
    fn parse(input: &str) -> Result<Self, TemplateError> {
        let (name, explode) = input
            .strip_suffix('*')
            .map_or((input, false), |name| (name, true));
        let (name, prefix) = if let Some((name, prefix)) = name.split_once(':') {
            if explode
                || prefix.starts_with('0')
                || prefix.len() > 4
                || !prefix.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(TemplateError::Syntax);
            }
            (name, Some(prefix.parse().map_err(|_| TemplateError::Syntax)?))
        } else {
            (name, None)
        };
        if !name.split('.').all(|segment| {
            let bytes = segment.as_bytes();
            if bytes.is_empty() {
                return false;
            }
            let mut i = 0;
            while i < bytes.len() {
                if hex_at(bytes, i).is_some() {
                    i += 3;
                } else if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
                    i += 1;
                } else {
                    return false;
                }
            }
            true
        }) {
            return Err(TemplateError::Syntax);
        }
        Ok(Self {
            name: name.into(),
            prefix,
            explode,
        })
    }
}

fn expand_value(op: Operator, spec: &Spec, value: &Variable) -> Result<String, TemplateError> {
    let mut budget = MAX_OUTPUT;
    let mut check = |value: &str| {
        budget = budget
            .checked_sub(value.len().saturating_mul(3).saturating_add(spec.name.len() + 2))
            .ok_or(TemplateError::Limit)?;
        Ok(())
    };
    let (value, named) = match value {
        Variable::Undefined => return Ok(String::new()),
        Variable::String(value) => {
            let prefix = spec
                .prefix
                .and_then(|len| value.char_indices().nth(len))
                .map_or(value.as_str(), |(end, _)| &value[..end]);
            check(prefix)?;
            (op.encode(prefix), op.named())
        }
        Variable::List(values) => {
            if spec.prefix.is_some() {
                return Err(TemplateError::PrefixOnCollection);
            }
            if values.is_empty() {
                return Ok(String::new());
            }
            let values = values
                .iter()
                .enumerate()
                .map(|(i, value)| {
                    check(value)?;
                    let encoded = op.encode(value);
                    Ok(if i > 0 && spec.explode && op.named() {
                        format!("{}={encoded}", spec.name)
                    } else {
                        encoded
                    })
                })
                .collect::<Result<Vec<_>, TemplateError>>()?;
            (
                values.join(if spec.explode { op.separator() } else { "," }),
                op.named(),
            )
        }
        Variable::Map(values) => {
            if spec.prefix.is_some() {
                return Err(TemplateError::PrefixOnCollection);
            }
            if values.is_empty() {
                return Ok(String::new());
            }
            let separator = if spec.explode { "=" } else { "," };
            let values = values
                .iter()
                .map(|(key, value)| {
                    check(key)?;
                    check(value)?;
                    let key = encoder::encode_bytes(key.as_bytes(), unreserved, false);
                    Ok(format!("{key}{separator}{}", op.encode(value)))
                })
                .collect::<Result<Vec<_>, TemplateError>>()?;
            (
                values.join(if spec.explode { op.separator() } else { "," }),
                op.named() && !spec.explode,
            )
        }
    };
    Ok(if named {
        op.named_value(&spec.name, &value)
    } else {
        value
    })
}

fn charge(work: &mut usize, amount: usize) -> Result<(), ExtractionErrorReason> {
    *work = work
        .checked_sub(amount.saturating_add(1))
        .ok_or(ExtractionErrorReason::Limit)?;
    Ok(())
}

#[derive(Clone)]
struct Capture {
    value: Variable,
    prefix: Option<usize>,
    list: Vec<String>,
}

impl Capture {
    fn new(value: Variable) -> Self {
        Self {
            value,
            prefix: None,
            list: Vec::new(),
        }
    }

    fn reconcile(&self, other: &Self) -> Result<Self, ExtractionErrorReason> {
        use ExtractionErrorReason::{ListMismatch, StringMismatch, TypeMismatch};

        let selected = match (&self.value, &other.value) {
            (Variable::List(a), _) if *a == other.list => self,
            (_, Variable::List(b)) if *b == self.list => other,
            (Variable::String(a), Variable::String(b)) => {
                match self
                    .prefix
                    .unwrap_or(usize::MAX)
                    .cmp(&other.prefix.unwrap_or(usize::MAX))
                {
                    std::cmp::Ordering::Greater if a.starts_with(b) => self,
                    std::cmp::Ordering::Less if b.starts_with(a) => other,
                    std::cmp::Ordering::Equal if a == b => {
                        if self.list.is_empty() {
                            other
                        } else {
                            self
                        }
                    }
                    _ => return Err(StringMismatch),
                }
            }
            (a, b) if a == b => self,
            (Variable::List(_) | Variable::Map(_), Variable::List(_) | Variable::Map(_)) => {
                return Err(ListMismatch);
            }
            _ => return Err(TypeMismatch),
        };
        if selected.list.len() > 1 {
            Ok(Self::new(Variable::List(selected.list.clone())))
        } else {
            Ok(selected.clone())
        }
    }

    fn cost(&self) -> usize {
        let value = match &self.value {
            Variable::Undefined => 0,
            Variable::String(value) => value.len(),
            Variable::List(values) => values.iter().map(|value| value.len() + 1).sum(),
            Variable::Map(pairs) => pairs.iter().map(|(key, value)| key.len() + value.len() + 2).sum(),
        };
        value + self.list.iter().map(|value| value.len() + 1).sum::<usize>()
    }

    fn as_list(&self) -> Vec<&str> {
        if !self.list.is_empty() {
            return self.list.iter().map(String::as_str).collect();
        }
        match &self.value {
            Variable::List(values) => values.iter().map(String::as_str).collect(),
            Variable::Map(pairs) => pairs.iter().map(|(_, value)| value.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

type Captures = BTreeMap<String, Capture>;

fn extract_parts(
    parts: &[Part],
    input: &str,
    captures: Captures,
    work: &mut usize,
) -> Result<Captures, ExtractionErrorReason> {
    charge(work, input.len())?;
    let Some((part, tail)) = parts.split_first() else {
        return if input.is_empty() {
            Ok(captures)
        } else {
            Err(ExtractionErrorReason::UnmatchedContent)
        };
    };
    let (op, specs) = match part {
        Part::Literal(literal) => {
            let rest = input
                .strip_prefix(literal)
                .ok_or(ExtractionErrorReason::LiteralMismatch)?;
            return extract_parts(tail, rest, captures, work);
        }
        Part::Expression(op, specs) => (*op, specs),
    };
    let Some(input_after_prefix) = input.strip_prefix(op.prefix()) else {
        let found = extract_expression(op, specs, "", work)?;
        return extract_parts(tail, input, merge(captures, found)?, work);
    };
    let input = input_after_prefix;
    let next = tail.first();
    let delimiter = match next {
        Some(Part::Literal(literal)) => literal,
        Some(Part::Expression(op, _)) => op.prefix(),
        None => {
            let end = input.find(op.component_delimiters()).unwrap_or(input.len());
            let found = extract_expression(op, specs, &input[..end], work)?;
            return extract_parts(tail, &input[end..], merge(captures, found)?, work);
        }
    };
    if delimiter.is_empty() {
        return Err(ExtractionErrorReason::UndeterminedDelimiter);
    }
    let mut positions = input
        .match_indices(delimiter)
        .map(|(offset, _)| offset)
        .collect::<Vec<_>>();
    if positions.is_empty() {
        if matches!(next, Some(Part::Expression(_, _))) {
            positions.push(input.len());
        } else {
            return Err(ExtractionErrorReason::LiteralMismatch);
        }
    }
    if delimiter == op.prefix() && specs.iter().any(|spec| spec.explode) {
        positions.reverse();
    }
    let clone_cost: usize = captures
        .iter()
        .map(|(name, capture)| name.len() + capture.cost())
        .sum();
    let mut reason = ExtractionErrorReason::MalformedValue;
    for position in positions {
        charge(work, input.len() + clone_cost)?;
        match extract_expression(op, specs, &input[..position], work)
            .and_then(|found| merge(captures.clone(), found))
            .and_then(|found| extract_parts(tail, &input[position..], found, work))
        {
            Ok(found) => return Ok(found),
            Err(ExtractionErrorReason::Limit) => return Err(ExtractionErrorReason::Limit),
            Err(error) => reason = error,
        }
    }
    Err(reason)
}

fn merge(mut previous: Captures, found: Captures) -> Result<Captures, ExtractionErrorReason> {
    for (name, value) in found {
        if let Some(existing) = previous.get(&name) {
            if value.value == Variable::Undefined {
                continue;
            }
            if existing.value == value.value && (value.list.is_empty() || !existing.list.is_empty()) {
                continue;
            }
            if existing.value != Variable::Undefined && existing.value != value.value {
                match (&existing.value, &value.value) {
                    (Variable::String(a), Variable::String(b)) => {
                        let old = existing.prefix.unwrap_or(usize::MAX);
                        let new = value.prefix.unwrap_or(usize::MAX);
                        if old > new && a.starts_with(b) {
                            continue;
                        }
                        if !(new > old && b.starts_with(a)) {
                            return Err(ExtractionErrorReason::StringMismatch);
                        }
                    }
                    (Variable::List(_) | Variable::Map(_), Variable::List(_) | Variable::Map(_)) => {
                        return Err(ExtractionErrorReason::ListMismatch);
                    }
                    _ => return Err(ExtractionErrorReason::TypeMismatch),
                }
            }
        }
        previous.insert(name, value);
    }
    Ok(previous)
}

fn extract_expression(
    op: Operator,
    specs: &[Spec],
    input: &str,
    work: &mut usize,
) -> Result<Captures, ExtractionErrorReason> {
    charge(work, input.len())?;
    if !op.named() {
        return extract_positional(op, specs, input, work);
    }
    let mut pairs = BTreeMap::<&str, Vec<&str>>::new();
    let mut key_order = Vec::new();
    for pair in input.split(op.separator()).filter(|_| !input.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs
            .entry(key)
            .or_insert_with(|| {
                key_order.push(key);
                Vec::new()
            })
            .push(value);
    }
    let mut captures = Captures::new();
    for spec in specs {
        let capture = match pairs.remove(spec.name.as_str()) {
            Some(values) if spec.explode => {
                let list = values
                    .into_iter()
                    .map(|value| op.decode(value))
                    .collect::<Result<_, _>>()?;
                Capture::new(Variable::List(list))
            }
            Some(values) if values.len() == 1 => decode_variable(op, spec, values[0])?,
            Some(_) => return Err(ExtractionErrorReason::MalformedValue),
            None => Capture::new(Variable::Undefined),
        };
        captures.insert(spec.name.clone(), capture);
    }
    if !pairs.is_empty() {
        let mut exploded = specs.iter().filter(|spec| spec.explode);
        let spec = exploded.next().ok_or(ExtractionErrorReason::MalformedValue)?;
        if exploded.next().is_some() {
            return Err(ExtractionErrorReason::MalformedValue);
        }
        let mut named = Vec::new();
        let mut seen = BTreeSet::new();
        for key in key_order {
            let Some(values) = pairs.remove(key) else {
                continue;
            };
            let key = op.decode(key)?;
            if values.len() != 1 || !seen.insert(key.clone()) {
                return Err(ExtractionErrorReason::ReconciliationFailed);
            }
            named.push((key, op.decode(values[0])?));
        }
        captures.insert(spec.name.clone(), Capture::new(Variable::Map(named)));
    }
    Ok(captures)
}

fn extract_positional(
    op: Operator,
    specs: &[Spec],
    input: &str,
    work: &mut usize,
) -> Result<Captures, ExtractionErrorReason> {
    charge(work, input.len())?;
    let Some((spec, rest)) = specs.split_first() else {
        return Ok(Captures::new());
    };
    if rest.is_empty() {
        return Ok([(spec.name.clone(), decode_variable(op, spec, input)?)].into());
    }
    let mut offsets = input
        .match_indices(op.separator())
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    if offsets.is_empty() {
        return Ok(Captures::new());
    }
    if spec.explode {
        offsets.reverse();
    }
    let mut reason = ExtractionErrorReason::MalformedValue;
    for at in offsets {
        charge(work, input.len())?;
        match decode_variable(op, spec, &input[..at]).and_then(|value| {
            merge(
                [(spec.name.clone(), value)].into(),
                extract_positional(op, rest, &input[at + op.separator().len()..], work)?,
            )
        }) {
            Ok(vars) => return Ok(vars),
            Err(ExtractionErrorReason::Limit) => return Err(ExtractionErrorReason::Limit),
            Err(error) => reason = error,
        }
    }
    Err(reason)
}

fn decode_variable(op: Operator, spec: &Spec, input: &str) -> Result<Capture, ExtractionErrorReason> {
    let value = if (op == Operator::Matrix && input.contains(','))
        || (op == Operator::Fragment && input.contains(','))
        || (matches!(op, Operator::Reserved | Operator::Fragment) && spec.explode)
    {
        let mut parts = input.split(',').peekable();
        let mut map = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = parts.next() {
            let value = match parts.next() {
                Some("") if op != Operator::Matrix => {
                    if parts.next() != Some("") {
                        return Err(ExtractionErrorReason::MalformedValue);
                    }
                    ","
                }
                Some(value) => value,
                None if op == Operator::Matrix => "",
                None => return Err(ExtractionErrorReason::MalformedValue),
            };
            let key = op.decode(key)?;
            if !seen.insert(key.clone()) {
                return Err(ExtractionErrorReason::ReconciliationFailed);
            }
            map.push((key, op.decode(value)?));
        }
        Variable::Map(map)
    } else if spec.explode {
        decode_exploded(op, input)?
    } else {
        let value = op.decode(input)?;
        if spec.prefix.is_some_and(|max| value.chars().count() > max) {
            return Err(ExtractionErrorReason::PrefixLengthExceeded);
        }
        let list = if matches!(
            op,
            Operator::Simple | Operator::Path | Operator::Matrix | Operator::Query | Operator::Continuation
        ) && !input.is_empty()
        {
            input
                .split(',')
                .map(|value| op.decode(value))
                .collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        return Ok(Capture {
            value: Variable::String(value),
            prefix: spec.prefix,
            list,
        });
    };
    Ok(Capture::new(value))
}

fn decode_exploded(op: Operator, input: &str) -> Result<Variable, ExtractionErrorReason> {
    let parts = input.split(op.separator());
    if parts.clone().all(|part| part.contains('=')) {
        let mut values = Vec::<(String, String)>::new();
        let mut indices = BTreeMap::<String, usize>::new();
        for (key, value) in parts.filter_map(|part| part.split_once('=')) {
            let (key, value) = (op.decode(key)?, op.decode(value)?);
            if let Some(&index) = indices.get(&key) {
                values[index].1 = value;
            } else {
                indices.insert(key.clone(), values.len());
                values.push((key, value));
            }
        }
        Ok(Variable::Map(values))
    } else if parts.clone().any(|part| part.contains('=')) {
        Err(ExtractionErrorReason::MalformedValue)
    } else if input.contains(op.separator()) {
        Ok(Variable::List(
            parts.map(|v| op.decode(v)).collect::<Result<_, _>>()?,
        ))
    } else {
        Ok(Variable::String(op.decode(input)?))
    }
}

/// Extracted template variables and their match diagnostics. PHP: `UriTemplate\ExtractionResult`.
#[derive(Clone)]
pub struct ExtractionResult {
    captures: Captures,
    names: Vec<String>,
    missing: Vec<String>,
    reasons: Vec<ExtractionErrorReason>,
}

macro_rules! getters {
    ($(($single:ident, $plural:ident, $type:ty, $parse:expr)),+ $(,)?) => {$(
        #[doc = concat!("Gets a converted scalar. PHP: `ExtractionResult::", stringify!($single), "`.")]
        pub fn $single(&self, name: &str, default: Option<$type>) -> Option<$type> {
            self.scalar(name).and_then($parse).or(default)
        }

        #[doc = concat!("Gets converted list or map values. PHP: `ExtractionResult::", stringify!($plural), "`.")]
        pub fn $plural(&self, name: &str, default: Option<$type>) -> Vec<$type> {
            self.array(name)
                .into_iter()
                .map(|value| ($parse)(value).or_else(|| default.clone()))
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default()
        }
    )+};
}

pub(crate) fn parse_integer(value: &str) -> Option<i64> {
    let value = value.trim();
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    value.parse().ok()
}

pub(crate) fn parse_float(value: &str) -> Option<f64> {
    value.trim().parse::<f64>().ok().filter(|value| value.is_finite())
}

pub(crate) fn parse_boolean(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "" | "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn parse_host(value: &str) -> Option<String> {
    HostRecord::parse(Some(value))?.to_unicode()
}
fn parse_string(value: &str) -> Option<String> {
    Some(value.to_owned())
}

impl ExtractionResult {
    /// Reports whether extraction succeeded. PHP: `ExtractionResult::isSuccessful`.
    pub fn is_successful(&self) -> bool {
        self.reasons.is_empty()
    }

    /// Returns the extracted variables. PHP: `ExtractionResult::variables`.
    pub fn variables(&self) -> Variables {
        self.captures
            .iter()
            .map(|(name, capture)| {
                let value = if capture.list.len() > 1 {
                    Variable::List(capture.list.clone())
                } else {
                    capture.value.clone()
                };
                (name.clone(), value)
            })
            .collect()
    }

    /// Returns the variable names. PHP: `ExtractionResult::names`.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Returns the names with no extracted value. PHP: `ExtractionResult::missingNames`.
    pub fn missing_names(&self) -> &[String] {
        &self.missing
    }

    /// Returns the extraction diagnostics. PHP: `ExtractionResult::reasons`.
    pub fn reasons(&self) -> &[ExtractionErrorReason] {
        &self.reasons
    }

    /// Reports whether a value was captured. PHP: `ExtractionResult::hasValue`.
    pub fn has_value(&self) -> bool {
        !self.captures.is_empty()
    }

    /// Combines compatible captures from two results. PHP: `ExtractionResult::reconcile`.
    ///
    /// ```
    /// use laravel_rust_uri_core::UriTemplate;
    /// let prefix = UriTemplate::new("{id:2}")?.extract("ab");
    /// let full = UriTemplate::new("{id}")?.extract("abcd");
    /// assert_eq!(prefix.reconcile(&full)?.string("id", None).as_deref(), Some("abcd"));
    /// # Ok::<_, laravel_rust_uri_core::TemplateError>(())
    /// ```
    pub fn reconcile(&self, other: &Self) -> Result<Self, TemplateError> {
        let mut captures = self.captures.clone();
        let mut names: Vec<_> = self
            .names
            .iter()
            .filter(|name| captures.contains_key(*name))
            .cloned()
            .collect();
        for name in &other.names {
            let Some(value) = other.captures.get(name) else {
                continue;
            };
            if let Some(existing) = captures.get_mut(name) {
                *existing = existing.reconcile(value).map_err(TemplateError::Extraction)?;
            } else {
                names.push(name.clone());
                captures.insert(name.clone(), value.clone());
            }
        }
        let missing: BTreeSet<_> = self
            .missing
            .iter()
            .chain(&other.missing)
            .map(String::as_str)
            .collect();
        for capture in captures.values() {
            let consumed = match &capture.value {
                Variable::Map(pairs) => pairs.iter().any(|(key, _)| missing.contains(key.as_str())),
                Variable::List(values) => missing.iter().any(|name| {
                    name.parse::<usize>()
                        .is_ok_and(|index| index < values.len() && index.to_string() == *name)
                }),
                _ => false,
            };
            if consumed {
                return Err(TemplateError::Extraction(ExtractionErrorReason::VariableMismatch));
            }
        }
        let missing = names
            .iter()
            .filter(|name| {
                captures
                    .get(*name)
                    .is_some_and(|capture| capture.value == Variable::Undefined)
            })
            .cloned()
            .collect();
        Ok(Self {
            captures,
            names,
            missing,
            reasons: Vec::new(),
        })
    }

    /// Parses a scalar into a Rust type. PHP: `ExtractionResult::enum` and `date`.
    ///
    /// ```
    /// use laravel_rust_uri_core::UriTemplate;
    /// let result = UriTemplate::new("{id}")?.extract("42");
    /// assert_eq!(result.parse_value::<u32>("id"), Some(42));
    /// # Ok::<_, laravel_rust_uri_core::TemplateError>(())
    /// ```
    pub fn parse_value<T: std::str::FromStr>(&self, name: &str) -> Option<T> {
        self.scalar(name)?.parse().ok()
    }

    fn scalar(&self, name: &str) -> Option<&str> {
        match &self.captures.get(name)?.value {
            Variable::String(s) => Some(s),
            _ => None,
        }
    }

    fn array(&self, name: &str) -> Vec<&str> {
        self.captures.get(name).map_or_else(Vec::new, Capture::as_list)
    }

    getters![
        (string, strings, String, parse_string),
        (host, hosts, String, parse_host),
        (integer, integers, i64, parse_integer),
        (float, floats, f64, parse_float),
        (boolean, booleans, bool, parse_boolean),
    ];
}
