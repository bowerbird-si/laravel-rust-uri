// Compatibility target: league/uri 7.10.1 (MIT).

use std::io::{Read, Write};

use crate::{AuthorityComponents, Uri, UriComponents, UriError, encoder, uri::raw_encode};
use base64::{Engine as _, engine::general_purpose::STANDARD};

const MAX_DATA_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_DATA_ENCODED_BYTES: usize = 24 * 1024 * 1024;

pub(crate) fn guard_data_uri_preflight(input: &str) -> Result<(), UriError> {
    if input
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data:"))
    {
        guard_encoded_len(input.len() - 5)?;
    }
    Ok(())
}

fn guard_encoded_len(len: usize) -> Result<(), UriError> {
    if len > MAX_DATA_ENCODED_BYTES {
        return Err(UriError::Limit);
    }
    Ok(())
}

fn guard_payload(data: &str, binary: bool) -> Result<(), UriError> {
    if binary {
        let padding = if data.ends_with("==") {
            2
        } else {
            usize::from(data.ends_with('='))
        };
        let decoded_len = (data.len() / 4 * 3 + data.len() % 4 * 3 / 4).saturating_sub(padding);
        if decoded_len > MAX_DATA_BYTES {
            return Err(UriError::Limit);
        }
    } else if data.len() > MAX_DATA_BYTES {
        let bytes = data.as_bytes();
        let mut decoded_len = 0;
        let mut offset = 0;
        while offset < bytes.len() {
            offset += if encoder::hex_at(bytes, offset).is_some() {
                3
            } else {
                1
            };
            decoded_len += 1;
            if decoded_len > MAX_DATA_BYTES {
                return Err(UriError::Limit);
            }
        }
    }
    Ok(())
}

fn valid_mime(mime: &str) -> bool {
    mime.split_once('/').is_some_and(|(class, subtype)| {
        !class.is_empty()
            && !subtype.is_empty()
            && class.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && subtype
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
    })
}

fn valid_parameter(parameter: &str) -> bool {
    parameter
        .split_once('=')
        .is_some_and(|(key, value)| !key.eq_ignore_ascii_case("base64") && !value.contains('='))
}

pub(crate) fn format_data_path(path: &str) -> Result<String, UriError> {
    guard_encoded_len(path.len())?;
    if path.is_empty() {
        return Ok("text/plain;charset=us-ascii,".into());
    }
    if !path.is_ascii() {
        return Err(UriError::Path);
    }
    let (meta, data) = path.split_once(',').ok_or(UriError::Path)?;
    let (mime, parameters) = meta.split_once(';').unwrap_or((meta, ""));
    let mime = if mime.is_empty() { "text/plain" } else { mime };
    let parameters = if parameters.is_empty() {
        "charset=us-ascii"
    } else {
        parameters
    };
    let (parameters_only, binary) = if parameters == "base64" {
        ("", true)
    } else if let Some(parameters) = parameters.strip_suffix(";base64") {
        (parameters, true)
    } else {
        (parameters, false)
    };
    if !valid_mime(mime)
        || !parameters_only
            .split(';')
            .filter(|v| !v.is_empty())
            .all(valid_parameter)
    {
        return Err(UriError::Path);
    }
    guard_encoded_len(
        mime.len()
            + encoder::Component::path_encoded_len(parameters)
            + encoder::Component::path_encoded_len(data)
            + 2,
    )?;
    guard_payload(data, binary)?;
    // STANDARD requires canonical padding and rejects nonzero unused bits.
    if binary && STANDARD.decode(data).is_err() {
        return Err(UriError::Path);
    }
    Ok(format!("{mime};{parameters},{data}"))
}

fn drive_prefix(path: &str) -> Option<(&str, &str)> {
    if path.as_bytes().first().is_none_or(|b| !b.is_ascii_alphabetic()) {
        return None;
    }
    let (drive, rest) = path.split_at(1);
    let rest = rest
        .strip_prefix([':', '|'])
        .or_else(|| rest.strip_prefix("%7C"))?;
    Some((drive, rest))
}

pub(crate) fn file_path(path: &str) -> String {
    let (prefix, rest) = path.strip_prefix('/').map_or(("", path), |rest| ("/", rest));
    drive_prefix(rest).map_or_else(|| path.into(), |(drive, path)| format!("{prefix}{drive}:{path}"))
}

fn encode_path(path: &str) -> String {
    path.split('/')
        .map(|segment| raw_encode(segment.as_bytes()))
        .collect::<Vec<_>>()
        .join("/")
}

fn path_uri(scheme: Option<&str>, host: Option<&str>, path: String) -> Result<Uri, UriError> {
    Uri::from_components(UriComponents {
        scheme: scheme.map(str::to_owned),
        path,
        authority: AuthorityComponents {
            host: host.map(str::to_owned),
            ..AuthorityComponents::default()
        },
        ..UriComponents::default()
    })
}

impl Uri {
    /// Embeds bytes in a percent-encoded data URI. PHP: `Uri::fromData`.
    pub fn from_data(data: &[u8], mime: Option<&str>, parameters: Option<&str>) -> Result<Self, UriError> {
        if data.len() > MAX_DATA_BYTES {
            return Err(UriError::Limit);
        }
        let mime = mime.filter(|m| !m.is_empty()).unwrap_or("text/plain");
        guard_encoded_len(mime.len())?;
        if !valid_mime(mime) {
            return Err(UriError::Path);
        }
        let parameters = parameters.filter(|p| !p.is_empty()).unwrap_or("charset=us-ascii");
        let parameters = parameters.strip_prefix(';').unwrap_or(parameters);
        guard_encoded_len(parameters.len())?;
        if !parameters.split(';').all(valid_parameter) {
            return Err(UriError::Path);
        }
        let encoded_len: usize = data
            .iter()
            .map(|&byte| if encoder::unreserved(byte) { 1 } else { 3 })
            .sum();
        guard_encoded_len(mime.len() + encoder::Component::path_encoded_len(parameters) + encoded_len + 2)?;
        path_uri(
            Some("data"),
            None,
            format!("{mime};{parameters},{}", raw_encode(data)),
        )
    }

    /// Reads up to 16 MiB from a local stream and embeds the contents. PHP: `Uri::fromFileContents`.
    ///
    /// Supply the media type explicitly for content whose type must be preserved. Without a type,
    /// UTF-8 text is recognized and other content uses `application/octet-stream`.
    pub fn from_file_contents(reader: impl Read, media_type: Option<&str>) -> Result<Self, UriError> {
        let mut data = Vec::new();
        reader.take(MAX_DATA_BYTES as u64 + 1).read_to_end(&mut data)?;
        if data.len() > MAX_DATA_BYTES {
            return Err(UriError::Limit);
        }
        let mime = media_type.unwrap_or_else(|| {
            if data.is_empty() {
                "application/x-empty;charset=binary"
            } else if !data.contains(&0) && std::str::from_utf8(&data).is_ok() {
                if data.is_ascii() {
                    "text/plain;charset=us-ascii"
                } else {
                    "text/plain;charset=utf-8"
                }
            } else {
                "application/octet-stream;charset=binary"
            }
        });
        guard_encoded_len(mime.len())?;
        guard_encoded_len(encoder::Component::path_encoded_len(mime) + 8 + data.len().div_ceil(3) * 4)?;
        path_uri(
            Some("data"),
            None,
            format!("{mime};base64,{}", STANDARD.encode(data)),
        )
    }

    /// Decodes the data URI payload. PHP: `Uri::toFileContents` (decoding step).
    pub fn data_bytes(&self) -> Result<Option<Vec<u8>>, UriError> {
        if self.scheme() != Some("data") {
            return Ok(None);
        }
        guard_encoded_len(self.path().len())?;
        let (meta, data) = self.path().split_once(',').ok_or(UriError::Path)?;
        let binary = meta.ends_with(";base64");
        guard_payload(data, binary)?;
        let bytes = if binary {
            STANDARD.decode(data).map_err(|_| UriError::Path)?
        } else {
            encoder::decode_all(data)
        };
        Ok(Some(bytes))
    }

    /// Writes the decoded data URI payload to a local stream. PHP: `Uri::toFileContents`.
    pub fn to_file_contents(&self, mut writer: impl Write) -> Result<Option<usize>, UriError> {
        let Some(data) = self.data_bytes()? else {
            return Ok(None);
        };
        writer.write_all(&data)?;
        Ok(Some(data.len()))
    }

    /// Constructs a URI from a Unix path. PHP: `Uri::fromUnixPath`.
    pub fn from_unix_path(path: &str) -> Result<Self, UriError> {
        if path.starts_with('/') {
            path_uri(Some("file"), Some(""), encode_path(path))
        } else {
            path_uri(None, None, encode_path(path))
        }
    }

    /// Constructs a URI from a Windows path. PHP: `Uri::fromWindowsPath`.
    pub fn from_windows_path(path: &str) -> Result<Self, UriError> {
        let path = path.replace('\\', "/");
        if let Some((drive, rest)) = drive_prefix(&path) {
            return path_uri(Some("file"), Some(""), format!("/{drive}:{}", encode_path(rest)));
        }
        if let Some(unc) = path.strip_prefix("//") {
            let (host, path) = unc.split_once('/').unwrap_or((unc, ""));
            return path_uri(
                Some("file"),
                Some(&raw_encode(host.as_bytes())),
                format!("/{}", encode_path(path)),
            );
        }
        path_uri(None, None, encode_path(&path))
    }

    /// Parses an RFC 8089 file URI. PHP: `Uri::fromRfc8089`.
    pub fn from_rfc8089(input: &str) -> Result<Self, UriError> {
        let uri = if input
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:/"))
            && let Some(rest) = input.get(6..).filter(|r| !r.is_empty() && !r.starts_with('/'))
        {
            Self::new(&format!("file:///{rest}"))?
        } else {
            Self::new(input)?
        };
        if uri.scheme() != Some("file") {
            return Err(UriError::Scheme);
        }
        if uri.host() == Some("localhost") {
            uri.with_host(Some(""))
        } else {
            Ok(uri)
        }
    }

    /// Returns a Unix path for a file or schemeless URI. PHP: `Uri::toUnixPath`.
    pub fn to_unix_path(&self) -> Option<String> {
        matches!(self.scheme(), None | Some("file"))
            .then(|| String::from_utf8_lossy(&encoder::decode_bytes(self.path())).into_owned())
    }

    /// Returns a Windows path for a file or schemeless URI. PHP: `Uri::toWindowsPath`.
    pub fn to_windows_path(&self) -> Option<String> {
        if !matches!(self.scheme(), None | Some("file")) {
            return None;
        }
        let path = self.path();
        let rest = path.strip_prefix('/').unwrap_or(path);
        let decode = |value| String::from_utf8_lossy(&encoder::decode_bytes(value)).replace('/', "\\");
        if rest.as_bytes().get(1) == Some(&b':') && rest.as_bytes()[0].is_ascii_alphabetic() {
            return Some(decode(rest));
        }
        Some(match self.host() {
            Some(host) => format!("\\\\{host}\\{}", decode(rest)),
            None => decode(path),
        })
    }

    /// Identifies a local file URI. PHP: `Uri::isLocalFile`.
    pub fn is_local_file(&self) -> bool {
        self.scheme() == Some("file") && matches!(self.authority(), None | Some("" | "localhost"))
    }

    /// Serializes a file URI in RFC 8089 form. PHP: `Uri::toRfc8089`.
    pub fn to_rfc8089(&self) -> Option<String> {
        if self.scheme() != Some("file") {
            return None;
        }
        if self.is_local_file() {
            Some(format!(
                "file:{}{}",
                if self.path().is_empty() || self.path().starts_with('/') {
                    ""
                } else {
                    "/"
                },
                self.path()
            ))
        } else {
            Some(self.to_string())
        }
    }
}
