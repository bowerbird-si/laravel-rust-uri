// Compatibility target: league/uri 7.10.1 and league/uri-interfaces 7.10.1 (MIT).

use crate::{Uri, UriComponents, UriError, Variable, encoder::Component, uri_string};
use std::fmt;

/// URN comparison mode. PHP: `League\Uri\UrnComparisonMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UrnComparisonMode {
    /// Compares the namespace identifier and namespace-specific string. PHP: `UrnComparisonMode::ExcludeComponents`.
    #[default]
    ExcludeComponents,
    /// Includes the optional components in comparison. PHP: `UrnComparisonMode::IncludeComponents`.
    IncludeComponents,
}

/// URN component map. PHP: `League\Uri\Urn::toComponents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrnComponents {
    /// Namespace identifier. PHP: `Urn::getNid`.
    pub nid: String,
    /// Namespace-specific string. PHP: `Urn::getNss`.
    pub nss: String,
    /// Resolution component. PHP: `Urn::getRComponent`.
    pub r_component: Option<String>,
    /// Query component. PHP: `Urn::getQComponent`.
    pub q_component: Option<String>,
    /// Fragment component. PHP: `Urn::getFComponent`.
    pub f_component: Option<String>,
}

/// Uniform Resource Name. PHP: `League\Uri\Urn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Urn(UrnComponents);

impl fmt::Display for Urn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "urn:{}:{}", self.nid(), self.nss())?;
        for (prefix, value) in [
            ("?+", self.r_component()),
            ("?=", self.q_component()),
            ("#", self.f_component()),
        ] {
            if let Some(value) = value {
                write!(f, "{prefix}{value}")?;
            }
        }
        Ok(())
    }
}

macro_rules! urn_components {
    ($(($getter:ident, $setter:ident, $field:ident, $kind:ident, $get_php:literal, $set_php:literal)),+ $(,)?) => {$(
        #[doc = concat!("Returns the component. PHP: `Urn::", $get_php, "`.")]
        pub fn $getter(&self) -> Option<&str> { self.0.$field.as_deref() }

        #[doc = concat!("Replaces the component. PHP: `Urn::", $set_php, "`.")]
        pub fn $setter(&self, value: Option<&str>) -> Result<Self, UriError> {
            let mut c = self.0.clone();
            c.$field = value.map(|v| Component::$kind.encode(v).replace('?', "%3F"));
            Self::from_urn_components(c)
        }
    )+};
}

impl Urn {
    /// Parses an encoded RFC 8141 URN. PHP: `Urn::new`, `Urn::fromString`.
    pub fn new(input: &str) -> Result<Self, UriError> {
        if !uri_string::contains_rfc3986_chars(input) {
            return Err(UriError::Syntax);
        }
        let (scheme, urn) = input.split_once(':').ok_or(UriError::Syntax)?;
        if !scheme.eq_ignore_ascii_case("urn") {
            return Err(UriError::Scheme);
        }
        let (nid, rest) = urn.split_once(':').ok_or(UriError::Syntax)?;
        let (rest, fragment) = rest.split_once('#').map_or((rest, None), |(a, b)| (a, Some(b)));
        let (rest, query) = rest.split_once("?=").map_or((rest, None), |(a, b)| (a, Some(b)));
        let (nss, resolution) = rest.split_once("?+").map_or((rest, None), |(a, b)| (a, Some(b)));
        Self::from_urn_components(UrnComponents {
            nid: nid.into(),
            nss: nss.into(),
            r_component: resolution.map(str::to_owned),
            q_component: query.map(str::to_owned),
            f_component: fragment.map(str::to_owned),
        })
    }

    /// Parses a URN and returns absence on error. PHP: `Urn::parse`.
    pub fn parse(input: &str) -> Option<Self> {
        Self::new(input).ok()
    }

    /// Constructs a URN from URI components. PHP: `Urn::fromComponents`.
    pub fn from_components(components: &UriComponents) -> Result<Self, UriError> {
        Self::new(&uri_string::build(components)?)
    }

    /// Constructs a URN from validated URN fields. PHP: `Urn::__construct`.
    pub fn from_urn_components(c: UrnComponents) -> Result<Self, UriError> {
        let nid = c.nid.as_bytes();
        if !(2..=32).contains(&nid.len())
            || !nid.first().is_some_and(u8::is_ascii_alphanumeric)
            || !nid.last().is_some_and(u8::is_ascii_alphanumeric)
            || !nid.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(UriError::Syntax);
        }
        if c.nss.is_empty() || !Component::Path.is_encoded(&c.nss) {
            return Err(UriError::Path);
        }
        for (component, value) in [
            (Component::Path, &c.r_component),
            (Component::Query, &c.q_component),
            (Component::Fragment, &c.f_component),
        ] {
            if value
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.contains(['#', '?']) || !component.is_encoded(v))
            {
                return Err(UriError::Syntax);
            }
        }
        Ok(Self(c))
    }

    /// Constructs an RFC 2141 URN. PHP: `Urn::fromRfc2141`.
    pub fn from_rfc2141(nid: &str, nss: &str) -> Result<Self, UriError> {
        Self::from_urn_components(UrnComponents {
            nid: nid.into(),
            nss: nss.into(),
            r_component: None,
            q_component: None,
            f_component: None,
        })
    }

    /// Returns the namespace identifier. PHP: `Urn::getNid`.
    pub fn nid(&self) -> &str {
        &self.0.nid
    }

    /// Returns the namespace-specific string. PHP: `Urn::getNss`.
    pub fn nss(&self) -> &str {
        &self.0.nss
    }

    /// Replaces the namespace identifier. PHP: `Urn::withNid`.
    pub fn with_nid(&self, nid: &str) -> Result<Self, UriError> {
        Self::from_urn_components(UrnComponents {
            nid: nid.into(),
            ..self.to_components()
        })
    }

    /// Replaces and encodes the namespace-specific string. PHP: `Urn::withNss`.
    pub fn with_nss(&self, nss: &str) -> Result<Self, UriError> {
        Self::from_urn_components(UrnComponents {
            nss: Component::Path.encode(nss),
            ..self.to_components()
        })
    }

    urn_components![
        (
            r_component,
            with_r_component,
            r_component,
            Path,
            "getRComponent",
            "withRComponent"
        ),
        (
            q_component,
            with_q_component,
            q_component,
            Query,
            "getQComponent",
            "withQComponent"
        ),
        (
            f_component,
            with_f_component,
            f_component,
            Fragment,
            "getFComponent",
            "withFComponent"
        ),
    ];

    /// Checks for a resolution component. PHP: `Urn::hasRComponent`.
    pub fn has_r_component(&self) -> bool {
        self.r_component().is_some()
    }

    /// Checks for a query component. PHP: `Urn::hasQComponent`.
    pub fn has_q_component(&self) -> bool {
        self.q_component().is_some()
    }

    /// Checks for a fragment component. PHP: `Urn::hasFComponent`.
    pub fn has_f_component(&self) -> bool {
        self.f_component().is_some()
    }

    /// Checks for any optional component. PHP: `Urn::hasOptionalComponent`.
    pub fn has_optional_component(&self) -> bool {
        self.has_r_component() || self.has_q_component() || self.has_f_component()
    }

    /// Serializes without optional components. PHP: `Urn::toRfc2141`.
    pub fn to_rfc2141(&self) -> String {
        format!("urn:{}:{}", self.nid(), self.nss())
    }

    /// Serializes for display. PHP: `Urn::toDisplayString`.
    pub fn to_display_string(&self) -> String {
        let urn = self.to_string();
        uri_string::to_iri_string(&urn).unwrap_or(urn)
    }

    /// Returns the URN fields. PHP: `Urn::toComponents`.
    pub fn to_components(&self) -> UrnComponents {
        self.0.clone()
    }

    /// Normalizes namespace case and percent escapes. PHP: `Urn::normalize`.
    pub fn normalize(&self) -> Result<Self, UriError> {
        Self::from_urn_components(UrnComponents {
            nid: self.nid().to_ascii_lowercase(),
            nss: Component::Path.normalize(self.nss())?,
            r_component: self
                .r_component()
                .map(|v| Component::Path.normalize(v))
                .transpose()?,
            q_component: self
                .q_component()
                .map(|v| Component::Query.normalize(v))
                .transpose()?,
            f_component: self
                .f_component()
                .map(|v| Component::Fragment.normalize(v))
                .transpose()?,
        })
    }

    /// Tests URN equivalence. PHP: `Urn::equals`.
    pub fn equals(&self, other: &str, mode: UrnComparisonMode) -> bool {
        match (self.normalize(), Self::new(other).and_then(|urn| urn.normalize())) {
            (Ok(a), Ok(b)) if mode == UrnComparisonMode::ExcludeComponents => {
                a.nid() == b.nid() && a.nss() == b.nss()
            }
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    /// Builds a URI using this URN's fields and an optional URI template. PHP: `Urn::resolve`.
    pub fn resolve(&self, template: Option<&str>) -> Result<Uri, UriError> {
        let Some(template) = template else {
            return Uri::new(&self.to_string());
        };
        let variables = [
            ("scheme", Some("urn")),
            ("nid", Some(self.nid())),
            ("nss", Some(self.nss())),
            ("r_component", self.r_component()),
            ("q_component", self.q_component()),
            ("f_component", self.f_component()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name.into(), Variable::from(value?))))
        .collect();
        Uri::from_template(template, &variables)
    }
}
