//! Conformance with the pinned league/uri 7.10.1 PHP fixtures.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use laravel_rust_uri_core::{
    AuthorityComponents, BaseUri, Builder, ComponentResult, ExtractionResult, HostRecord, Http, HttpFactory,
    MatchMode, PatternError, PatternType, TemplateError, Uri, UriComparisonMode, UriComponents, UriError,
    UriScheme, UriTemplate, UrlPattern, UrlPatternBuilder, Urn, UrnComparisonMode, Variable, Variables,
    encoder::{self, Component},
    host::{self, IdnaOption},
    query_string::{self as qs, QueryValue, Scalar},
    uri_string,
};
use serde_json::{Value, json};

type CaseResult = Result<Value, OracleError>;

#[derive(Debug)]
enum OracleError {
    Uri(UriError),
    Template(TemplateError),
    Pattern(PatternError),
}

impl From<UriError> for OracleError {
    fn from(error: UriError) -> Self {
        Self::Uri(error)
    }
}
impl From<TemplateError> for OracleError {
    fn from(error: TemplateError) -> Self {
        Self::Template(error)
    }
}
impl From<PatternError> for OracleError {
    fn from(error: PatternError) -> Self {
        Self::Pattern(error)
    }
}

impl OracleError {
    fn class(&self) -> &'static str {
        match self {
            Self::Uri(UriError::Value) => "ValueError",
            Self::Uri(UriError::Template(error)) | Self::Template(error) => match error {
                TemplateError::Extraction(_) => "VariableCanNotBeExtracted",
                TemplateError::MissingVariables | TemplateError::PrefixOnCollection => {
                    "TemplateCanNotBeExpanded"
                }
                _ => "SyntaxError",
            },
            Self::Uri(UriError::Io(_)) => "RuntimeException",
            Self::Uri(_) | Self::Pattern(_) => "SyntaxError",
        }
    }
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn array(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn object(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

fn authority_args(value: &Value) -> AuthorityComponents {
    AuthorityComponents {
        user: value["user"].as_str().map(str::to_owned),
        pass: value["pass"].as_str().map(str::to_owned),
        host: value["host"].as_str().map(str::to_owned),
        port: value["port"].as_i64(),
    }
}

fn components_args(value: &Value) -> UriComponents {
    UriComponents {
        scheme: value["scheme"].as_str().map(str::to_owned),
        authority: authority_args(value),
        path: field(value, "path").into(),
        query: value["query"].as_str().map(str::to_owned),
        fragment: value["fragment"].as_str().map(str::to_owned),
    }
}

fn authority_value(c: AuthorityComponents) -> Value {
    json!({ "user": c.user, "pass": c.pass, "host": c.host, "port": c.port })
}

fn components_value(c: UriComponents) -> Value {
    json!({ "scheme": c.scheme, "user": c.authority.user, "pass": c.authority.pass,
        "host": c.authority.host, "port": c.authority.port, "path": c.path, "query": c.query, "fragment": c.fragment })
}

fn uri_value(uri: &Uri) -> Value {
    json!({
        "string": uri.to_string(), "ascii": uri.to_ascii_string(), "unicode": uri.to_unicode_string(),
        "display": uri.to_display_string(), "scheme": uri.scheme(), "authority": uri.authority(),
        "userinfo": uri.user_info(), "username": uri.username(), "password": uri.password(),
        "host": uri.host(), "unicode_host": uri.unicode_host(), "port": uri.port(),
        "path": uri.path(), "query": uri.query(), "fragment": uri.fragment(), "origin": uri.origin(),
        "components": components_value(uri.to_components())
    })
}

fn http_value(uri: &Http) -> Value {
    json!({ "string": uri.to_string(), "scheme": uri.scheme(), "authority": uri.authority(),
        "userinfo": uri.user_info(), "host": uri.host(), "port": uri.port(), "path": uri.path(),
        "query": uri.query(), "fragment": uri.fragment() })
}

fn urn_value(urn: &Urn) -> Value {
    let c = urn.to_components();
    json!({ "string": urn.to_string(), "rfc2141": urn.to_rfc2141(), "display": urn.to_display_string(),
        "nid": urn.nid(), "nss": urn.nss(), "r_component": urn.r_component(), "q_component": urn.q_component(),
        "f_component": urn.f_component(), "has_r": urn.has_r_component(), "has_q": urn.has_q_component(),
        "has_f": urn.has_f_component(), "has_optional": urn.has_optional_component(),
        "components": { "scheme": "urn", "nid": c.nid, "nss": c.nss, "r_component": c.r_component,
            "q_component": c.q_component, "f_component": c.f_component } })
}

fn variable_args(value: &Value) -> Variables {
    object(value)
        .filter_map(|(name, value)| {
            let v = match value {
                Value::String(value) => Variable::String(value.clone()),
                Value::Array(values) => Variable::List(
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                ),
                Value::Object(values) => Variable::Map(
                    values
                        .iter()
                        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.into())))
                        .collect(),
                ),
                _ => return None,
            };
            Some((name.clone(), v))
        })
        .collect()
}

fn variables_value(vars: &Variables) -> Value {
    if vars.is_empty() {
        return json!([]);
    }
    Value::Object(
        vars.iter()
            .map(|(key, value)| {
                let value = match value {
                    Variable::Undefined => Value::Null,
                    Variable::String(v) => json!(v),
                    Variable::List(v) => json!(v),
                    Variable::Map(v) => Value::Object(v.iter().map(|(k, v)| (k.clone(), json!(v))).collect()),
                    _ => panic!("unexpected variable type"),
                };
                (key.clone(), value)
            })
            .collect(),
    )
}

fn scalar(value: &Value) -> Scalar {
    match value {
        Value::Null => Scalar::Null,
        Value::String(value) => Scalar::String(value.clone()),
        Value::Bool(value) => Scalar::Boolean(*value),
        Value::Number(value) => value.as_i64().map_or_else(
            || Scalar::Float(value.as_f64().unwrap_or_default()),
            Scalar::Integer,
        ),
        _ => panic!("unexpected query scalar"),
    }
}

fn query_args(value: &Value) -> QueryValue {
    match value {
        Value::Object(values) => {
            QueryValue::Map(values.iter().map(|(k, v)| (k.clone(), query_args(v))).collect())
        }
        Value::Array(values) => QueryValue::List(values.iter().map(query_args).collect()),
        _ => QueryValue::Scalar(scalar(value)),
    }
}

fn query_value(value: QueryValue) -> Value {
    match value {
        QueryValue::Map(values) => {
            Value::Object(values.into_iter().map(|(k, v)| (k, query_value(v))).collect())
        }
        QueryValue::List(values) => Value::Array(values.into_iter().map(query_value).collect()),
        QueryValue::Scalar(scalar) => match scalar {
            Scalar::Null => Value::Null,
            Scalar::String(value) => json!(value),
            Scalar::Boolean(value) => json!(value),
            Scalar::Integer(value) => json!(value),
            Scalar::Float(value) => json!(value),
            _ => panic!("unexpected scalar"),
        },
        _ => panic!("unexpected query node"),
    }
}

fn uri_string_case(op: &str, a: &Value) -> CaseResult {
    let uri = field(a, "uri");
    let authority = a["authority"].as_str();
    let path = field(a, "path");
    let value = match op {
        "parse" => components_value(uri_string::parse(uri)?),
        "parse_normalized" => components_value(uri_string::parse_normalized(uri)?),
        "parse_authority" => authority_value(uri_string::parse_authority(authority)?),
        "build" => json!(uri_string::build(&components_args(&a["components"]))?),
        "build_uri" => json!(uri_string::build_uri(
            a["scheme"].as_str(),
            authority,
            path,
            a["query"].as_str(),
            a["fragment"].as_str()
        )?),
        "build_authority" => json!(uri_string::build_authority(&authority_args(&a["components"]))?),
        "normalize" => json!(uri_string::normalize(uri)?),
        "normalize_authority" => json!(uri_string::normalize_authority(authority)?),
        "resolve" => json!(uri_string::resolve(uri, a["base_uri"].as_str())?),
        "remove_dot_segments" => json!(uri_string::remove_dot_segments(path)),
        "to_iri_string" => json!(uri_string::to_iri_string(uri)?),
        "contains_rfc3986_chars" => json!(uri_string::contains_rfc3986_chars(uri)),
        "contains_rfc3987_chars" => json!(uri_string::contains_rfc3987_chars(uri)),
        "is_valid_scheme" => json!(uri_string::is_valid_scheme(a["scheme"].as_str())),
        _ => panic!("unknown UriString fixture operation {op}"),
    };
    Ok(value)
}

fn encoder_case(op: &str, a: &Value) -> CaseResult {
    let value = field(a, "value");
    match op {
        "normalize_host" => return Ok(json!(encoder::normalize_host(value))),
        "decode_all" => return Ok(json!(String::from_utf8_lossy(&encoder::decode_all(value)))),
        "decode_necessary" => return Ok(json!(encoder::decode_necessary(value)?)),
        "decode_unreserved" => return Ok(json!(encoder::decode_unreserved_characters(value))),
        _ => {}
    }
    let component = if op.ends_with("userinfo") {
        Component::UserInfo
    } else if op.ends_with("user") || op.contains("user_encoded") {
        Component::User
    } else if op.ends_with("password") {
        Component::Password
    } else if op.contains("path") {
        Component::Path
    } else if op == "encode_query_key_value" {
        Component::QueryKeyValue
    } else if op.ends_with("fragment") || op.contains("fragment_encoded") {
        Component::Fragment
    } else {
        Component::Query
    };
    if op.starts_with("encode_") {
        Ok(json!(component.encode(value)))
    } else if op.starts_with("normalize_") {
        Ok(json!(component.normalize(value)?))
    } else if op.starts_with("decode_") {
        Ok(json!(component.decode(value)?))
    } else if op.starts_with("is_") {
        Ok(json!(component.is_encoded(value)))
    } else {
        panic!("unknown Encoder fixture operation {op}")
    }
}

fn host_case(op: &str, a: &Value) -> CaseResult {
    let input = a["host"].as_str();
    let host = input.unwrap_or_default();
    let domain = field(a, "domain");
    let value = match op {
        "host.inspect" => {
            let record = HostRecord::from(input)?;
            json!({ "value": record.value(), "type": format!("{:?}", record.kind()), "format": format!("{:?}", record.format()),
                "ascii": record.to_ascii(), "unicode": record.to_unicode(), "percent_encoded": record.percent_encoded(),
                "is_domain": record.is_domain(), "is_ipv4": record.is_ipv4(), "is_ipv6": record.is_ipv6(),
                "is_ipvfuture": record.is_ipvfuture(), "is_ip": record.is_ip(), "is_registered_name": record.is_registered_name(),
                "has_zone_id": record.has_zone_identifier(), "ip_version": record.ip_version(), "ip_value": record.ip_value() })
        }
        "host.is_valid" => json!(HostRecord::is_valid(input)),
        "idna.to_ascii" => {
            let converted = host::idna_to_ascii(
                domain,
                match field(a, "option") {
                    "transitional" => IdnaOption::Transitional,
                    "std3" => IdnaOption::Std3,
                    _ => IdnaOption::Idna2008,
                },
            );
            json!({ "domain": converted.domain, "has_errors": converted.has_errors(),
                "errors": idna_errors(&converted.errors), "transitional_different": converted.transitional_different })
        }
        "idna.to_unicode" => {
            let converted = host::idna_to_unicode(domain);
            json!({ "domain": converted.domain, "has_errors": converted.has_errors(),
                "errors": idna_errors(&converted.errors), "is_idn": host::is_idn(domain) })
        }
        "ipv4.convert" => {
            json!({ "is_ipv4": host::is_ipv4(host), "decimal": host::ipv4_decimal(host).map(|ip| ip.to_string()),
            "octal": host::ipv4_octal(host), "hexadecimal": host::ipv4_hexadecimal(host), "ipv6_6to4": host::ipv4_to_6to4(host), "ipv6_mapped": host::ipv4_to_mapped(host) })
        }
        "ipv6.convert" => json!({ "is_ipv6": host::is_ipv6(host), "compress": host::compress_ipv6(host),
            "expand": host::expand_ipv6(host), "normalize": host::normalize_ipv6(host) }),
        "ipv6.compress_ip" => json!(host::compress_ipv6_ip(field(a, "ip"))?),
        "ipv6.expand_ip" => json!(host::expand_ipv6_ip(field(a, "ip"))?),
        _ => panic!("unknown host operation {op}"),
    };
    Ok(value)
}

fn idna_errors(errors: &[host::IdnaError]) -> Vec<&'static str> {
    errors
        .iter()
        .map(|error| match error {
            host::IdnaError::EmptyLabel => "EMPTY_LABEL",
            host::IdnaError::LabelTooLong => "LABEL_TOO_LONG",
            host::IdnaError::DomainNameTooLong => "DOMAIN_NAME_TOO_LONG",
            host::IdnaError::Disallowed => "DISALLOWED",
            _ => panic!("unexpected IDNA error"),
        })
        .collect()
}

fn query_case(op: &str, a: &Value) -> CaseResult {
    let encoding = match field(a, "encoding") {
        "rfc1738" => qs::Encoding::Rfc1738,
        "form_data" => qs::Encoding::FormData,
        _ => qs::Encoding::Rfc3986,
    };
    let converter = qs::Converter::new(encoding, a["separator"].as_str().unwrap_or("&"))?;
    let query = a["query"].as_str();
    Ok(match op {
        "parse" => json!(converter.parse(query)?),
        "build" => {
            let pairs = array(&a["pairs"])
                .iter()
                .map(|pair| (pair[0].as_str().unwrap_or_default(), scalar(&pair[1])));
            let mode = if field(a, "coercion") == "ecmascript" {
                qs::StringCoercionMode::Ecmascript
            } else {
                qs::StringCoercionMode::Native
            };
            json!(converter.build(pairs, mode)?)
        }
        "extract" => query_value(converter.extract(
            query,
            match field(a, "mode") {
                "native" => qs::QueryExtractMode::Native,
                "lossless" => qs::QueryExtractMode::Lossless,
                _ => qs::QueryExtractMode::Unmangled,
            },
        )?),
        "compose" => json!(converter.compose(
            &query_args(&a["data"]),
            match field(a, "mode") {
                "compatible" => qs::QueryComposeMode::Compatible,
                "safe" => qs::QueryComposeMode::Safe,
                _ => qs::QueryComposeMode::Native,
            }
        )?),
        _ => panic!("unknown query operation {op}"),
    })
}

fn modify_uri(mut uri: Uri, ops: &Value) -> Result<Uri, UriError> {
    for op in array(ops) {
        let value = op["value"].as_str();
        uri = match field(op, "op") {
            "scheme" => uri.with_scheme(value),
            "userinfo" => uri.with_user_info(op["user"].as_str(), op["pass"].as_str()),
            "username" => uri.with_username(value),
            "password" => uri.with_password(value),
            "host" => uri.with_host(value),
            "port" => uri.with_port(op["value"].as_i64()),
            "path" => uri.with_path(value.unwrap_or_default()),
            "query" => uri.with_query(value),
            "fragment" => uri.with_fragment(value),
            op => panic!("unknown URI modifier {op}"),
        }?;
    }
    Ok(uri)
}

fn server_args(value: &Value) -> std::collections::BTreeMap<String, String> {
    object(value)
        .map(|(key, value)| {
            (
                key.clone(),
                value.as_str().map_or_else(|| value.to_string(), str::to_owned),
            )
        })
        .collect()
}

fn uri_case(op: &str, a: &Value) -> CaseResult {
    let input = field(a, "uri");
    let path = field(a, "path");
    let target = field(a, "target");
    let other = field(a, "other");
    let uri = match op {
        "new" => Uri::new(input)?,
        "parse" => {
            return Ok(json!(
                Uri::parse(input, a["base_uri"].as_str()).as_ref().map(uri_value)
            ));
        }
        "from_components" => Uri::from_components(components_args(&a["components"]))?,
        "from_server" => Uri::from_server(&server_args(&a["server"]))?,
        "from_template" => Uri::from_template(field(a, "template"), &variable_args(&a["variables"]))?,
        "modify" => modify_uri(Uri::new(input)?, &a["ops"])?,
        "normalize" => Uri::new(input)?.normalize()?,
        "resolve" => Uri::new(field(a, "base"))?.resolve(target)?,
        "relativize" => Uri::new(field(a, "base"))?.relativize(target)?,
        "equals" => {
            let uri = Uri::new(input)?;
            return Ok(
                json!({ "exclude_fragment": uri.equals(other, UriComparisonMode::ExcludeFragment),
                "include_fragment": uri.equals(other, UriComparisonMode::IncludeFragment), "same_document": uri.is_same_document(other) }),
            );
        }
        "origin_check" => {
            let uri = Uri::new(input)?;
            return Ok(
                json!({ "origin": uri.origin(), "same_origin": uri.is_same_origin(other), "cross_origin": uri.is_cross_origin(other) }),
            );
        }
        "classify" => {
            let uri = Uri::new(input)?;
            return Ok(
                json!({ "is_absolute": uri.is_absolute(), "is_opaque": uri.is_opaque(), "is_network_path": uri.is_network_path(),
                "is_absolute_path": uri.is_absolute_path(), "is_relative_path": uri.is_relative_path(), "is_local_file": uri.is_local_file(),
                "is_ipv4_host": uri.is_ipv4_host(), "is_ipv6_host": uri.is_ipv6_host(), "is_ipvfuture_host": uri.is_ipvfuture_host(),
                "is_ip_host": uri.is_ip_host(), "is_registered_name_host": uri.is_registered_name_host(), "is_domain_host": uri.is_domain_host() }),
            );
        }
        "from_data" => Uri::from_data(
            field(a, "data").as_bytes(),
            a["mimetype"].as_str(),
            a["parameters"].as_str(),
        )?,
        "data_roundtrip_file" => {
            let bytes = STANDARD
                .decode(field(a, "bytes_base64"))
                .map_err(|_| UriError::Value)?;
            let uri = Uri::from_file_contents(bytes.as_slice(), None)?;
            let mut out = Vec::new();
            let written = uri.to_file_contents(&mut out)?;
            return Ok(json!({ "uri": uri.to_string(), "written_bytes": written,
                "roundtrip_exact": out == bytes, "decoded_base64": STANDARD.encode(out) }));
        }
        "from_unix_path" => {
            let uri = Uri::from_unix_path(path)?;
            return Ok(
                json!({ "uri": uri.to_string(), "unix_path": uri.to_unix_path(), "rfc8089": uri.to_rfc8089(), "is_local_file": uri.is_local_file() }),
            );
        }
        "from_windows_path" => {
            let uri = Uri::from_windows_path(path)?;
            return Ok(
                json!({ "uri": uri.to_string(), "windows_path": uri.to_windows_path(), "rfc8089": uri.to_rfc8089(), "is_local_file": uri.is_local_file() }),
            );
        }
        "from_rfc8089" => {
            let uri = Uri::from_rfc8089(input)?;
            return Ok(
                json!({ "uri": uri.to_string(), "windows_path": uri.to_windows_path(), "unix_path": uri.to_unix_path(),
                "rfc8089": uri.to_rfc8089(), "is_local_file": uri.is_local_file() }),
            );
        }
        _ => panic!("unknown URI operation {op}"),
    };
    Ok(uri_value(&uri))
}

fn http_case(op: &str, a: &Value) -> CaseResult {
    let input = field(a, "uri");
    let http = match op {
        "new" => Http::new(input)?,
        "factory" => HttpFactory.create_uri(input)?,
        "parse" => {
            return Ok(json!(
                Http::parse(input, a["base_uri"].as_str())
                    .as_ref()
                    .map(http_value)
            ));
        }
        "from_components" => Http::from_components(components_args(&a["components"]))?,
        "from_server" => Http::from_server(&server_args(&a["server"]))?,
        "modify" => {
            let mut http = Http::new(input)?;
            for op in array(&a["ops"]) {
                let value = field(op, "value");
                http = match field(op, "op") {
                    "scheme" => http.with_scheme(value),
                    "userinfo" => http.with_user_info(field(op, "user"), op["pass"].as_str()),
                    "host" => http.with_host(value),
                    "port" => http.with_port(op["value"].as_i64()),
                    "path" => http.with_path(value),
                    "query" => http.with_query(value),
                    "fragment" => http.with_fragment(value),
                    op => panic!("unknown HTTP modifier {op}"),
                }?;
            }
            http
        }
        _ => panic!("unknown HTTP operation {op}"),
    };
    Ok(http_value(&http))
}

fn wrappers_case(op: &str, a: &Value) -> CaseResult {
    Ok(match op {
        "builder.build" => {
            let mut builder = Builder::new().scheme(a["scheme"].as_str());
            if a.get("authority").is_some() {
                builder = builder.authority(a["authority"].as_str())?;
            }
            if a.get("user").is_some() || a.get("pass").is_some() {
                builder = builder.user_info(a["user"].as_str(), a["pass"].as_str());
            }
            if a.get("host").is_some() {
                builder = builder.host(a["host"].as_str());
            }
            if a.get("port").is_some() {
                builder = builder.port(a["port"].as_i64());
            }
            builder = builder
                .path(field(a, "path"))
                .query(a["query"].as_str())
                .fragment(a["fragment"].as_str());
            if a["reset"] == true {
                builder.reset();
            }
            let base = a["base_uri"].as_str();
            let valid = builder.validate(base);
            json!({ "valid": valid, "uri": builder.build(base)?.to_string() })
        }
        "base_uri.ops" => {
            let base = BaseUri::from(field(a, "base"))?;
            let mut output = json!({ "string": base.as_str(), "origin": base.origin().map(|b| b.to_string()),
                "is_absolute": base.is_absolute(), "is_opaque": base.is_opaque(), "is_network_path": base.is_network_path(),
                "is_absolute_path": base.is_absolute_path(), "is_relative_path": base.is_relative_path(), "is_local_file": base.is_local_file(),
                "has_idn": base.has_idn(), "has_ipv4": base.has_ipv4(), "unix_path": base.unix_path(),
                "windows_path": base.windows_path(), "rfc8089": base.to_rfc8089() });
            if let Some(target) = a["target"].as_str() {
                output["resolved"] = json!(base.resolve(target)?.as_str());
                output["relativized"] = json!(base.relativize(target)?.as_str());
                output["is_cross_origin"] = json!(base.is_cross_origin(target));
                output["is_same_document"] = json!(base.is_same_document(target));
            }
            output
        }
        "scheme.inspect" => match UriScheme::from_name(field(a, "scheme")) {
            Some(scheme) => json!({ "known": true, "value": scheme.as_str(), "port": scheme.port(),
                "type": format!("{:?}",scheme.kind()), "whatwg_special": scheme.is_whatwg_special() }),
            None => json!({ "known": false }),
        },
        "scheme.from_port" => json!(
            UriScheme::from_port(a["port"].as_i64())?
                .into_iter()
                .map(UriScheme::as_str)
                .collect::<Vec<_>>()
        ),
        _ => panic!("unknown wrapper operation {op}"),
    })
}

fn template_getter(result: &ExtractionResult, a: &Value) -> Value {
    let name = field(a, "name");
    let default = &a["default"];
    match field(a, "type") {
        "string" => json!(result.string(name, default.as_str().map(str::to_owned))),
        "strings" => json!(result.strings(name, default.as_str().map(str::to_owned))),
        "integer" => json!(result.integer(name, default.as_i64())),
        "integers" => json!(result.integers(name, default.as_i64())),
        "float" => json!(result.float(name, default.as_f64())),
        "floats" => json!(result.floats(name, default.as_f64())),
        "boolean" => json!(result.boolean(name, default.as_bool())),
        "booleans" => json!(result.booleans(name, default.as_bool())),
        "host" => json!(result.host(name, default.as_str().map(str::to_owned))),
        "hosts" => json!(result.hosts(name, default.as_str().map(str::to_owned))),
        op => panic!("unknown template getter {op}"),
    }
}

fn template_case(op: &str, a: &Value) -> CaseResult {
    let template =
        UriTemplate::new(field(a, "template"))?.with_default_variables(variable_args(&a["defaults"]));
    let input = field(a, "uri");
    Ok(match op {
        "expand" => {
            let vars = variable_args(&a["variables"]);
            let base = a["base_uri"].as_str();
            let expanded = if a["strict"] == true {
                template.expand_or_fail(&vars, base)?
            } else {
                template.expand(&vars, base)?
            };
            json!({ "expanded": expanded.to_string(), "variable_names": template.variable_names(), "has_variable": template.has_variable() })
        }
        "extract" => {
            let result = if a["strict"] == true {
                template.extract_or_fail(input)?
            } else {
                template.extract(input)
            };
            json!({ "matched": template.matches(input), "successful": result.is_successful(), "variables": variables_value(&result.variables()),
                "names": result.names(), "missing_names": result.missing_names(), "reasons": result.reasons().iter().map(|r| format!("{r:?}")).collect::<Vec<_>>() })
        }
        "extract_typed" => {
            let result = template.extract(input);
            Value::Object(
                array(&a["getters"])
                    .iter()
                    .map(|getter| (field(getter, "name").into(), template_getter(&result, getter)))
                    .collect(),
            )
        }
        _ => panic!("unknown template operation {op}"),
    })
}

fn urn_case(op: &str, a: &Value) -> CaseResult {
    let input = field(a, "urn");
    let urn = match op {
        "new" => Urn::new(input)?,
        "parse" => return Ok(json!(Urn::parse(input).as_ref().map(urn_value))),
        "from_rfc2141" => Urn::from_rfc2141(field(a, "nid"), field(a, "nss"))?,
        "from_components" => Urn::from_components(&components_args(&a["components"]))?,
        "modify" => {
            let mut urn = Urn::new(input)?;
            for op in array(&a["ops"]) {
                let value = op["value"].as_str();
                urn = match field(op, "op") {
                    "nid" => urn.with_nid(value.unwrap_or_default()),
                    "nss" => urn.with_nss(value.unwrap_or_default()),
                    "r" => urn.with_r_component(value),
                    "q" => urn.with_q_component(value),
                    "f" => urn.with_f_component(value),
                    op => panic!("unknown URN modifier {op}"),
                }?;
            }
            urn
        }
        "normalize" => Urn::new(input)?.normalize()?,
        "equals" => {
            let urn = Urn::new(input)?;
            let other = field(a, "other");
            return Ok(
                json!({ "exclude_components": urn.equals(other, UrnComparisonMode::ExcludeComponents),
                "include_components": urn.equals(other, UrnComparisonMode::IncludeComponents) }),
            );
        }
        "resolve" => {
            return Ok(json!(
                Urn::new(input)?.resolve(a["template"].as_str())?.to_string()
            ));
        }
        _ => panic!("unknown URN operation {op}"),
    };
    Ok(urn_value(&urn))
}

const PATTERN_COMPONENTS: &[&str] = &[
    "scheme", "username", "password", "host", "port", "path", "query", "fragment",
];

fn captures_value(result: Option<&ComponentResult>) -> Value {
    let Some(result) = result else {
        return Value::Null;
    };
    let groups = result.variables();
    if groups
        .iter()
        .enumerate()
        .all(|(i, (key, _))| key == &i.to_string())
    {
        Value::Array(groups.iter().map(|(_, value)| json!(value)).collect())
    } else {
        Value::Object(
            groups
                .iter()
                .map(|(key, value)| (key.clone(), json!(value)))
                .collect(),
        )
    }
}

fn pattern_case(op: &str, a: &Value) -> CaseResult {
    let mode = if a["case_insensitive"] == true {
        MatchMode::CaseInsensitive
    } else {
        MatchMode::CaseSensitive
    };
    let input = field(a, "input");
    let base = a["base_url"].as_str();
    if op == "builder" {
        let mut builder = match a["from"].as_str() {
            Some(from) => UrlPatternBuilder::from(from, base)?,
            None => UrlPatternBuilder::new(),
        };
        for component in PATTERN_COMPONENTS {
            if let Some(value) = a.get(component) {
                let value = value.as_str();
                builder = match *component {
                    "scheme" => builder.scheme(value),
                    "username" => builder.username(value),
                    "password" => builder.password(value),
                    "host" => builder.host(value),
                    "port" => builder.port(value),
                    "path" => builder.path(value),
                    "query" => builder.query(value),
                    "fragment" => builder.fragment(value),
                    _ => panic!("unknown pattern component {component}"),
                };
            }
        }
        if let Some(base) = a.get("set_base_url") {
            builder = builder.base_url(base.as_str())?;
        }
        let kind = match field(a, "type") {
            "absolute" => Some(PatternType::Absolute),
            "relative" => Some(PatternType::Relative),
            _ => None,
        };
        let valid = builder.validate(kind);
        let pattern = builder.build(mode, kind)?;
        let result = pattern.extract(input)?;
        return Ok(
            json!({ "valid": valid, "type": format!("{:?}",pattern.kind()), "has_variable": pattern.has_variable(),
            "matched": pattern.matches(input), "path_vars": captures_value(result.as_ref().and_then(|r| r.component("path"))),
            "host_vars": captures_value(result.as_ref().and_then(|r| r.component("host"))),
            "query_vars": captures_value(result.as_ref().and_then(|r| r.component("query"))) }),
        );
    }
    let pattern = UrlPattern::from(field(a, "pattern"), base, mode)?;
    let result = pattern.extract(input)?;
    match op {
        "match_extract" => {
            let matched = pattern.matches(input);
            let mut value =
                json!({ "has_variable": pattern.has_variable(), "matched": matched, "extracted": null });
            if let Some(result) = result {
                value["has_value"] = json!(result.has_value());
                value["extracted"] = Value::Object(
                    PATTERN_COMPONENTS
                        .iter()
                        .map(|key| ((*key).into(), captures_value(result.component(key))))
                        .collect(),
                );
            }
            Ok(value)
        }
        "typed" => {
            let mut value = json!({ "matched": result.is_some() });
            if let Some(result) = result {
                for getter in array(&a["getters"]) {
                    let component = field(getter, "component");
                    let name = field(getter, "name");
                    let default = &getter["default"];
                    let r = result.component(component).ok_or(PatternError::Syntax)?;
                    value[format!("{component}.{name}")] = match field(getter, "type") {
                        "string" => json!(r.string(name, default.as_str())),
                        "integer" => json!(r.integer(name, default.as_i64())),
                        "float" => json!(r.float(name, default.as_f64())),
                        "boolean" => json!(r.boolean(name, default.as_bool())),
                        op => panic!("unknown pattern getter {op}"),
                    };
                }
            }
            Ok(value)
        }
        _ => panic!("unknown pattern operation {op}"),
    }
}

fn oracle_result(result: CaseResult) -> Value {
    match result {
        Ok(value) => json!({ "ok": true, "value": value }),
        Err(error) => {
            if let OracleError::Pattern(error) = &error {
                assert_ne!(*error, PatternError::Limit, "fixture exceeded pattern limits");
            }
            json!({ "ok": false, "error": error.class() })
        }
    }
}

fn dispatch(operation: &str, a: &Value) -> CaseResult {
    let (group, op) = operation.split_once('.').unwrap_or_default();
    match group {
        "uri_string" => uri_string_case(op, a),
        "encoder" => encoder_case(op, a),
        "host" | "idna" | "ipv4" | "ipv6" => host_case(operation, a),
        "query_string" => query_case(op, a),
        "uri" => uri_case(op, a),
        "http" => http_case(op, a),
        "builder" | "base_uri" | "scheme" => wrappers_case(operation, a),
        "template" => template_case(op, a),
        "urn" => urn_case(op, a),
        "url_pattern" => pattern_case(op, a),
        "rfc3986" => {
            let base = field(a, "base");
            let reference = field(a, "reference");
            let uri_string = uri_string::resolve(reference, Some(base))?;
            let uri = oracle_result(
                Uri::new(base)
                    .and_then(|uri| uri.resolve(reference))
                    .map(|uri| json!(uri.to_string()))
                    .map_err(OracleError::from),
            );
            Ok(json!({ "uri_string": uri_string, "uri": uri }))
        }
        _ => panic!("unknown fixture operation {operation}"),
    }
}

fn check_fixture(raw: &str, expected_count: usize) {
    let fixture: Value =
        serde_json::from_str(raw).unwrap_or_else(|error| panic!("invalid fixture JSON: {error}"));
    let cases = array(&fixture["cases"]);
    assert_eq!(cases.len(), expected_count, "{}", field(&fixture, "group"));
    let mut failures = Vec::new();
    for case in cases {
        let id = field(case, "id");
        let failure = std::panic::catch_unwind(|| {
            let expected = &case["out"];
            let result = dispatch(field(case, "fn"), &case["args"]);
            let mut expected = expected.clone();
            // The PHP error text can contain the raw URI and its credentials.
            if let Some(error) = expected.as_object_mut() {
                error.shift_remove("message");
            }
            if field(case, "fn") == "rfc3986.resolve"
                && let Some(nested) = expected["value"]["uri"].as_object_mut()
            {
                nested.shift_remove("message");
            }
            // Deliberate divergence (`ipv4.convert`): Rust formats 8-digit zero-padded hex (`0x%08x`)
            // so hex values round-trip via `ipv4_decimal`.
            if field(case, "fn") == "ipv4.convert"
                && let Some(dec) = expected["value"]["decimal"].as_str()
                && let Ok(ip) = dec.parse::<std::net::Ipv4Addr>()
            {
                let [a, b, c, d] = ip.octets();
                expected["value"]["hexadecimal"] = json!(format!("0x{a:02x}{b:02x}{c:02x}{d:02x}"));
            }
            let actual = oracle_result(result);
            if actual == expected {
                None
            } else {
                // Print the field paths without exposing fixture credentials in failure messages.
                let mut differences = Vec::new();
                diff_paths(&actual, &expected, "", &mut differences);
                Some(format!("{id}: {}", differences.join(", ")))
            }
        });
        match failure {
            Ok(Some(failure)) => failures.push(failure),
            Ok(None) => {}
            Err(_) => failures.push(format!("{id}: fixture panicked")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn diff_paths(actual: &Value, expected: &Value, path: &str, diff: &mut Vec<String>) {
    if actual == expected {
        return;
    }
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => {
            let keys: std::collections::BTreeSet<_> = a.keys().chain(e.keys()).collect();
            for key in keys {
                let field = format!("{path}.{key}");
                match (a.get(key), e.get(key)) {
                    (Some(a), Some(e)) => diff_paths(a, e, &field, diff),
                    _ => diff.push(field),
                }
            }
        }
        _ => diff.push(path.into()),
    }
}

#[test]
fn uri_string_operations() {
    check_fixture(include_str!("../../../conformance/fixtures/uri_string.json"), 38);
}

#[test]
fn encoder_operations() {
    check_fixture(include_str!("../../../conformance/fixtures/encoder.json"), 27);
}

#[test]
fn host_and_ip_conversions() {
    check_fixture(include_str!("../../../conformance/fixtures/host_and_ip.json"), 38);
}

#[test]
fn query_string_operations() {
    check_fixture(
        include_str!("../../../conformance/fixtures/query_string.json"),
        17,
    );
}

#[test]
fn uri_operations() {
    check_fixture(include_str!("../../../conformance/fixtures/uri.json"), 48);
}

#[test]
fn rfc3986_resolution() {
    check_fixture(
        include_str!("../../../conformance/fixtures/rfc3986_resolution.json"),
        42,
    );
}

#[test]
fn data_and_file_uris() {
    check_fixture(
        include_str!("../../../conformance/fixtures/data_and_file.json"),
        20,
    );
}

#[test]
fn http_builder_base_and_scheme() {
    check_fixture(
        include_str!("../../../conformance/fixtures/http_builder_base.json"),
        29,
    );
}

#[test]
fn uri_template_operations() {
    check_fixture(
        include_str!("../../../conformance/fixtures/uri_template.json"),
        43,
    );
}

#[test]
fn urn_operations() {
    check_fixture(include_str!("../../../conformance/fixtures/urn.json"), 11);
}

#[test]
fn url_pattern_operations() {
    check_fixture(include_str!("../../../conformance/fixtures/url_pattern.json"), 10);
}
#[test]
fn template_defaults_and_capture_shapes() -> Result<(), TemplateError> {
    let template = UriTemplate::new("/{id}{?page,tags*}")?.with_default_variables(
        [
            ("page".into(), Variable::from("1")),
            ("unused".into(), Variable::from("omit")),
        ]
        .into(),
    );
    assert_eq!(
        template.default_variables(),
        &[("page".into(), Variable::from("1"))].into()
    );
    let capture = template.extract("/42?tags=a%2Cb&tags=c");
    assert_eq!(capture.missing_names(), ["page"]);
    assert_eq!(capture.variables()["page"], Variable::Undefined);
    assert_eq!(capture.strings("tags", None), ["a,b", "c"]);

    let template = UriTemplate::new("{item:1},{item}")?;
    assert_eq!(
        template.extract_or_fail("a,abc")?.string("item", None).as_deref(),
        Some("abc")
    );
    assert!(!UriTemplate::new("{item},{item}")?.matches("a,abc"));
    Ok(())
}

#[test]
fn url_pattern_typed_values() -> Result<(), PatternError> {
    let pattern = UrlPattern::from(
        r"https://example.org/items/:id(\d+)/:price\?active=:active",
        None,
        MatchMode::CaseSensitive,
    )?;
    let result = pattern
        .extract("https://example.org/items/42/19.5?active=true")?
        .ok_or(PatternError::Syntax)?;
    let path = result.component("path").ok_or(PatternError::Syntax)?;
    let query = result.component("query").ok_or(PatternError::Syntax)?;
    assert_eq!(path.integer("id", None), Some(42));
    assert_eq!(path.float("price", None), Some(19.5));
    assert_eq!(query.boolean("active", None), Some(true));
    assert_eq!(
        path.string("missing", Some("fallback")).as_deref(),
        Some("fallback")
    );
    Ok(())
}

#[test]
fn psr7_template_constructor() -> Result<(), UriError> {
    let variables = [("id".into(), Variable::from("42"))].into();
    let http = Http::from_template("https://example.org/items/{id}{?missing}", &variables)?;
    assert_eq!(http.to_string(), "https://example.org/items/42");
    assert_eq!(http.query(), "");
    Ok(())
}

#[test]
fn uri_and_http_component_modifiers() -> Result<(), UriError> {
    let uri = Uri::new("https://example.test/item")?;
    assert_eq!(
        uri.with_host(Some("bücher.example"))?.host(),
        Some("xn--bcher-kva.example")
    );
    assert!(matches!(uri.with_host(Some("[broken")), Err(UriError::Host)));

    let http = Http::new(uri.as_str())?;
    assert_eq!(
        http.with_host("other.test")?.to_string(),
        "https://other.test/item"
    );
    assert_eq!(
        http.with_user_info("user", Some("p@ss"))?.to_string(),
        "https://user:p%40ss@example.test/item"
    );
    assert_eq!(http.with_port(Some(443))?.to_string(), uri.as_str());
    assert_eq!(
        http.with_port(Some(8443))?.to_string(),
        "https://example.test:8443/item"
    );
    assert!(matches!(http.with_port(Some(-1)), Err(UriError::Port)));
    Ok(())
}

#[test]
fn normalized_components_and_optional_parsers() -> Result<(), UriError> {
    let components = uri_string::parse_normalized("HTTPS://EXAMPLE.TEST/a/../%7eguide")?;
    assert_eq!(components.scheme.as_deref(), Some("https"));
    assert_eq!(components.authority.host.as_deref(), Some("example.test"));
    assert_eq!(components.path, "/~guide");
    assert!(Uri::try_new("https://[broken").is_none());
    assert!(Http::try_new("https://[broken").is_none());
    assert!(UrlPattern::parse("/relative/:id", None, MatchMode::CaseSensitive).is_none());
    Ok(())
}

#[test]
fn builder_validate_accepts_valid_and_rejects_invalid() {
    assert!(
        Builder::new()
            .scheme(Some("https"))
            .host(Some("example.test"))
            .validate(None)
    );
    assert!(!Builder::new().scheme(Some("https")).validate(None));
}

#[test]
fn builder_guard_returns_the_validation_result() {
    assert!(
        Builder::new()
            .scheme(Some("https"))
            .host(Some("example.test"))
            .guard(None)
            .is_ok()
    );
    assert!(matches!(
        Builder::new().scheme(Some("https")).guard(None),
        Err(UriError::Scheme)
    ));
}

#[test]
fn http_template_expansion_and_typed_extraction() -> Result<(), TemplateError> {
    let template = UriTemplate::new("items/{id}{?debug}")?;
    let vars = Variables::from([("id".into(), "42".into())]);
    let base = Some("https://example.test/docs/");
    let target = template.expand_to_http(&vars, base)?;
    assert_eq!(target.to_string(), "https://example.test/docs/items/42");
    assert!(matches!(
        template.expand_to_http_or_fail(&vars, base),
        Err(TemplateError::MissingVariables)
    ));
    let mut vars = vars;
    vars.insert("debug".into(), "true".into());
    let target = template.expand_to_http_or_fail(&vars, base)?;
    assert_eq!(
        target.to_string(),
        "https://example.test/docs/items/42?debug=true"
    );
    let values = template.extract_or_fail("items/42?debug=true")?;
    assert_eq!(values.parse_value::<u16>("id"), Some(42));
    assert_eq!(values.parse_value::<bool>("id"), None);
    assert_eq!(values.parse_value::<u16>("missing"), None);
    Ok(())
}

#[test]
fn reconciles_template_results() -> Result<(), TemplateError> {
    use laravel_rust_uri_core::ExtractionErrorReason;

    let first = UriTemplate::new("/items/{id:2}{?missing}")?.extract("/items/12");
    let second = UriTemplate::new("/{id}{?page}")?.extract("/123?page=2");
    let merged = first.reconcile(&second)?;
    assert_eq!(merged.names(), ["id", "missing", "page"]);
    assert_eq!(merged.missing_names(), ["missing"]);
    assert_eq!(merged.parse_value::<u32>("id"), Some(123));
    assert_eq!(merged.parse_value::<u8>("page"), Some(2));

    // Reconciling a prefix capture with a comma-containing capture preserves both scalar and list getters.
    let prefix = UriTemplate::new("{x:1}")?.extract("a");
    let full = UriTemplate::new("{x}")?.extract("a,b");
    let reconciled = prefix.reconcile(&full)?;
    assert_eq!(reconciled.string("x", None).as_deref(), Some("a,b"));
    assert_eq!(reconciled.strings("x", None), ["a", "b"]);

    let conflict = UriTemplate::new("/{id}")?.extract("/999");
    assert!(matches!(
        first.reconcile(&conflict),
        Err(TemplateError::Extraction(ExtractionErrorReason::StringMismatch))
    ));
    let exploded = UriTemplate::new("{?options*}")?.extract("?missing=42");
    assert!(matches!(
        first.reconcile(&exploded),
        Err(TemplateError::Extraction(ExtractionErrorReason::VariableMismatch))
    ));
    Ok(())
}

#[test]
fn raw_query_pairs_preserve_escapes_and_use_ordered_encoding_maps() -> Result<(), UriError> {
    let plain = qs::Converter::default();
    let form = qs::Converter::new(qs::Encoding::FormData, "&")?;
    let input = "a%2fb=+*&a%2fb=&flag&";
    let pairs = form.to_pairs(Some(input))?;
    assert_eq!(
        pairs,
        [
            ("a%2fb".into(), Some("%20%2A".into())),
            ("a%2fb".into(), Some(String::new())),
            ("flag".into(), None),
            (String::new(), None),
        ]
    );
    assert_eq!(form.to_value(&pairs)?.as_deref(), Some(input));
    assert_eq!(plain.to_pairs(None)?, []);
    assert_eq!(plain.to_value(&[])?, None);
    let custom = form.with_encoding_map([("%20", "~"), ("%2A", "!")]);
    assert_eq!(custom.to_pairs(Some("a%2fb=~!&a%2fb=&flag&"))?, pairs);
    assert_eq!(custom.to_value(&pairs)?.as_deref(), Some("a%2fb=~!&a%2fb=&flag&"));
    Ok(())
}

#[test]
fn reset_pattern_builder_and_parse_capture() -> Result<(), PatternError> {
    let mut builder = UrlPatternBuilder::new()
        .base_url(Some("https://example.test/"))?
        .path(Some("/old/:id"));
    builder.reset();
    let pattern = builder
        .path(Some("/new/:id"))
        .build(MatchMode::CaseSensitive, Some(PatternType::Relative))?;
    assert!(!pattern.matches("/old/42"));
    let result = pattern
        .extract("/new/42")?
        .unwrap_or_else(|| panic!("expected matching result"));
    let path = result.component("path").unwrap_or_else(|| panic!("missing path"));
    assert_eq!(path.parse_value::<u8>("id"), Some(42));
    assert_eq!(path.parse_value::<bool>("id"), None);
    Ok(())
}

#[test]
fn builds_ipv6_authority_hosts() -> Result<(), UriError> {
    use std::net::Ipv6Addr;

    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    assert_eq!(host::build_ipv6(Some(ip), Some("eth0"))?, "[fe80::1%25eth0]");
    assert_eq!(host::build_ipv6(None, None)?, "");
    assert!(matches!(
        host::build_ipv6(Some(Ipv6Addr::LOCALHOST), Some("lo")),
        Err(UriError::Host)
    ));
    Ok(())
}

#[test]
fn native_query_extraction_retains_nul_in_keys() -> Result<(), UriError> {
    let extracted = qs::Converter::default().extract(Some("a%00b=value"), qs::QueryExtractMode::Native)?;
    assert_eq!(
        extracted,
        QueryValue::Map(vec![(
            "a\0b".into(),
            QueryValue::Scalar(Scalar::String("value".into()))
        )])
    );
    Ok(())
}
