// Compatibility target: league/uri 7.10.1 (MIT).

/// Scheme classification. PHP: `League\Uri\SchemeType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemeType {
    /// Opaque URI scheme. PHP: `SchemeType::Opaque`.
    Opaque,
    /// Hierarchical URI scheme. PHP: `SchemeType::Hierarchical`.
    Hierarchical,
    /// Scheme without a fixed classification. PHP: `SchemeType::Unknown`.
    Unknown,
}

/// A known URI scheme. PHP: `League\Uri\UriScheme`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriScheme(&'static SchemeRecord);

#[derive(Debug, PartialEq, Eq)]
struct SchemeRecord {
    name: &'static str,
    port: Option<u16>,
    kind: SchemeType,
}

macro_rules! schemes {
    ($(($name:literal, $port:expr, $kind:ident)),+ $(,)?) => {
        static SCHEMES: &[SchemeRecord] = &[
            $(SchemeRecord { name: $name, port: $port, kind: SchemeType::$kind }),+
        ];
    };
}

schemes![
    ("about", None, Opaque),
    ("acap", Some(674), Hierarchical),
    ("bitcoin", None, Opaque),
    ("geo", None, Opaque),
    ("blob", None, Opaque),
    ("afp", Some(548), Hierarchical),
    ("data", None, Opaque),
    ("dict", Some(2628), Hierarchical),
    ("dns", Some(53), Hierarchical),
    ("file", None, Hierarchical),
    ("ftp", Some(21), Hierarchical),
    ("git", Some(9418), Hierarchical),
    ("gopher", Some(70), Hierarchical),
    ("http", Some(80), Hierarchical),
    ("https", Some(443), Hierarchical),
    ("imap", Some(143), Hierarchical),
    ("imaps", Some(993), Hierarchical),
    ("ipp", Some(631), Hierarchical),
    ("ipps", Some(631), Hierarchical),
    ("irc", Some(194), Hierarchical),
    ("ircs", Some(6697), Hierarchical),
    ("javascript", None, Opaque),
    ("ldap", Some(389), Hierarchical),
    ("ldaps", Some(636), Hierarchical),
    ("magnet", None, Opaque),
    ("mailto", None, Opaque),
    ("mms", Some(1755), Hierarchical),
    ("msrp", Some(2855), Hierarchical),
    ("msrps", Some(2855), Hierarchical),
    ("mtqp", Some(1038), Hierarchical),
    ("news", None, Unknown),
    ("nfs", Some(111), Hierarchical),
    ("nntp", Some(119), Hierarchical),
    ("nntps", Some(563), Hierarchical),
    ("pkcs11", None, Opaque),
    ("pop", Some(110), Hierarchical),
    ("prospero", Some(1525), Hierarchical),
    ("redis", Some(6379), Hierarchical),
    ("rsync", Some(873), Hierarchical),
    ("rtsp", Some(554), Hierarchical),
    ("rtsps", Some(322), Hierarchical),
    ("rtspu", Some(5005), Hierarchical),
    ("sftp", Some(22), Hierarchical),
    ("wss", Some(443), Hierarchical),
    ("ws", Some(80), Hierarchical),
    ("sip", None, Opaque),
    ("sips", None, Opaque),
    ("smb", Some(445), Hierarchical),
    ("smtp", Some(25), Hierarchical),
    ("snmp", Some(161), Hierarchical),
    ("ssh", Some(22), Hierarchical),
    ("steam", None, Unknown),
    ("svn", Some(3690), Hierarchical),
    ("tel", None, Opaque),
    ("telnet", Some(23), Hierarchical),
    ("tn3270", Some(23), Hierarchical),
    ("urn", None, Opaque),
    ("ventrilo", Some(3784), Hierarchical),
    ("vnc", Some(5900), Hierarchical),
    ("wais", Some(210), Hierarchical),
    ("xmpp", Some(80), Hierarchical),
];

impl UriScheme {
    /// Looks up a registered scheme by exact name. PHP: `UriScheme::tryFrom`.
    pub fn from_name(name: &str) -> Option<Self> {
        SCHEMES.iter().find(|record| record.name == name).map(Self)
    }

    /// Returns the registered scheme name. PHP: `UriScheme::$value`.
    pub fn as_str(self) -> &'static str {
        self.0.name
    }

    /// Returns the default port. PHP: `UriScheme::port`.
    pub fn port(self) -> Option<u16> {
        self.0.port
    }

    /// Returns the scheme type. PHP: `UriScheme::type`.
    pub fn kind(self) -> SchemeType {
        self.0.kind
    }

    /// Checks the special schemes used for origin calculation. PHP: `UriScheme::isWhatWgSpecial`.
    pub fn is_whatwg_special(self) -> bool {
        matches!(self.as_str(), "ftp" | "http" | "https" | "ws" | "wss")
    }

    /// Finds schemes sharing a default port, in registry order. PHP: `UriScheme::fromPort`.
    pub fn from_port(port: Option<i64>) -> Result<Vec<Self>, crate::UriError> {
        let Some(port) = port else {
            return Ok(Vec::new());
        };
        if port < 0 {
            return Err(crate::UriError::Value);
        }
        Ok(SCHEMES
            .iter()
            .filter(|record| record.port.map(i64::from) == Some(port))
            .map(Self)
            .collect())
    }

    /// Starts a builder with this scheme. PHP: `UriScheme::builder`.
    pub fn builder(self) -> crate::Builder {
        crate::Builder::new().scheme(Some(self.as_str()))
    }
}
