<?php

// Runs every synthetic and public-standard case in ../cases/*.json through
// league/uri 7.10.1 and league/uri-interfaces 7.10.1, writing deterministic
// fixture files to ../fixtures/<group>.json with provenance headers.

declare(strict_types=1);

date_default_timezone_set('UTC');

require __DIR__ . '/vendor/autoload.php';

use League\Uri\BaseUri;
use League\Uri\Builder;
use League\Uri\Encoder;
use League\Uri\HostRecord;
use League\Uri\Http;
use League\Uri\HttpFactory;
use League\Uri\Idna\Converter as IdnaConverter;
use League\Uri\Idna\Option as IdnaOption;
use League\Uri\IPv4\Converter as IPv4Converter;
use League\Uri\IPv6\Converter as IPv6Converter;
use League\Uri\KeyValuePair\Converter as KeyValuePairConverter;
use League\Uri\QueryComposeMode;
use League\Uri\QueryExtractMode;
use League\Uri\QueryString;
use League\Uri\StringCoercionMode;
use League\Uri\Uri;
use League\Uri\UriComparisonMode;
use League\Uri\UriInfo;
use League\Uri\UriResolver;
use League\Uri\UriScheme;
use League\Uri\UriString;
use League\Uri\UriTemplate;
use League\Uri\UrlPattern;
use League\Uri\UrlPattern\MatchMode;
use League\Uri\UrlPattern\PatternType;
use League\Uri\UrlPatternBuilder;
use League\Uri\Urn;
use League\Uri\UrnComparisonMode;

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true, flags: JSON_THROW_ON_ERROR);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$caseFiles = glob($casesDir . '/*.json') ?: [];
sort($caseFiles);

foreach ($caseFiles as $file) {
    $group = basename($file, '.json');
    $doc = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($doc['cases'] as $case) {
        $entry = [
            'id' => $case['id'],
            'fn' => $case['fn'],
            'args' => $case['args'] ?? [],
            'out' => runCase($case),
        ];
        if (isset($case['source'])) {
            $entry['source'] = $case['source'];
        }
        $out[] = $entry;
    }

    $generatedBy = [
        'generator' => 'conformance/php/generate.php',
        'php' => PHP_VERSION,
        'packages' => $versions,
    ];
    if (isset($doc['provenance'])) {
        $generatedBy['provenance'] = $doc['provenance'];
    }

    $fixture = [
        'generated_by' => $generatedBy,
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents(
        "$outDir/$group.json",
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}

/**
 * @param array<string, mixed> $case
 * @return array<string, mixed>
 */
function runCase(array $case): array
{
    try {
        return ['ok' => true, 'value' => dispatch($case)];
    } catch (Throwable $e) {
        return [
            'ok' => false,
            'error' => shortClass($e::class),
            'message' => $e->getMessage(),
        ];
    }
}

function shortClass(string $fqcn): string
{
    $pos = strrpos($fqcn, '\\');
    return false === $pos ? $fqcn : substr($fqcn, $pos + 1);
}

function serializeUri(Uri $uri): array
{
    return [
        'string' => $uri->toString(),
        'ascii' => $uri->toAsciiString(),
        'unicode' => $uri->toUnicodeString(),
        'display' => $uri->toDisplayString(),
        'scheme' => $uri->getScheme(),
        'authority' => $uri->getAuthority(),
        'userinfo' => $uri->getUserInfo(),
        'username' => $uri->getUsername(),
        'password' => $uri->getPassword(),
        'host' => $uri->getHost(),
        'unicode_host' => $uri->getUnicodeHost(),
        'port' => $uri->getPort(),
        'path' => $uri->getPath(),
        'query' => $uri->getQuery(),
        'fragment' => $uri->getFragment(),
        'origin' => $uri->getOrigin(),
        'components' => $uri->toComponents(),
    ];
}

function serializeHttp(Http $http): array
{
    return [
        'string' => (string) $http,
        'scheme' => $http->getScheme(),
        'authority' => $http->getAuthority(),
        'userinfo' => $http->getUserInfo(),
        'host' => $http->getHost(),
        'port' => $http->getPort(),
        'path' => $http->getPath(),
        'query' => $http->getQuery(),
        'fragment' => $http->getFragment(),
    ];
}

function serializeUrn(Urn $urn): array
{
    return [
        'string' => $urn->toString(),
        'rfc2141' => $urn->toRfc2141(),
        'display' => $urn->toDisplayString(),
        'nid' => $urn->getNid(),
        'nss' => $urn->getNss(),
        'r_component' => $urn->getRComponent(),
        'q_component' => $urn->getQComponent(),
        'f_component' => $urn->getFComponent(),
        'has_r' => $urn->hasRComponent(),
        'has_q' => $urn->hasQComponent(),
        'has_f' => $urn->hasFComponent(),
        'has_optional' => $urn->hasOptionalComponent(),
        'components' => $urn->toComponents(),
    ];
}

function parseKvpConverter(?string $mode, string $separator = '&'): KeyValuePairConverter
{
    $converter = match ($mode) {
        'rfc1738' => KeyValuePairConverter::fromRFC1738($separator),
        'form_data' => KeyValuePairConverter::fromFormData($separator),
        default => KeyValuePairConverter::fromRFC3986($separator),
    };
    return $converter;
}

function parseEncType(?string $mode): int
{
    return match ($mode) {
        'rfc1738' => PHP_QUERY_RFC1738,
        default => PHP_QUERY_RFC3986,
    };
}

/**
 * @param array<string, mixed> $case
 */
function dispatch(array $case): mixed
{
    $fn = (string) $case['fn'];
    $a = $case['args'] ?? [];

    return match ($fn) {
        // --- UriString ---
        'uri_string.parse' => UriString::parse($a['uri']),
        'uri_string.parse_normalized' => UriString::parseNormalized($a['uri']),
        'uri_string.parse_authority' => UriString::parseAuthority($a['authority']),
        'uri_string.build' => UriString::build($a['components']),
        'uri_string.build_uri' => UriString::buildUri(
            $a['scheme'] ?? null,
            $a['authority'] ?? null,
            $a['path'] ?? null,
            $a['query'] ?? null,
            $a['fragment'] ?? null,
        ),
        'uri_string.build_authority' => UriString::buildAuthority($a['components']),
        'uri_string.normalize' => UriString::normalize($a['uri']),
        'uri_string.normalize_authority' => UriString::normalizeAuthority($a['authority']),
        'uri_string.resolve' => UriString::resolve($a['uri'], $a['base_uri'] ?? null),
        'uri_string.remove_dot_segments' => UriString::removeDotSegments($a['path']),
        'uri_string.to_iri_string' => UriString::toIriString($a['uri']),
        'uri_string.contains_rfc3986_chars' => UriString::containsRfc3986Chars($a['uri']),
        'uri_string.contains_rfc3987_chars' => UriString::containsRfc3987Chars($a['uri']),
        'uri_string.is_valid_scheme' => UriString::isValidScheme($a['scheme']),

        // --- RFC 3986 §5.4 combined resolution check ---
        'rfc3986.resolve' => (static function () use ($a): array {
            $uriString = UriString::resolve($a['reference'], $a['base']);
            try {
                $uri = ['ok' => true, 'value' => Uri::new($a['base'])->resolve($a['reference'])->toString()];
            } catch (Throwable $e) {
                $uri = ['ok' => false, 'error' => shortClass($e::class), 'message' => $e->getMessage()];
            }
            return [
                'uri_string' => $uriString,
                'uri' => $uri,
            ];
        })(),

        // --- Encoder ---
        'encoder.is_user_encoded' => Encoder::isUserEncoded($a['value']),
        'encoder.encode_user' => Encoder::encodeUser($a['value']),
        'encoder.normalize_user' => Encoder::normalizeUser($a['value']),
        'encoder.is_password_encoded' => Encoder::isPasswordEncoded($a['value']),
        'encoder.encode_password' => Encoder::encodePassword($a['value']),
        'encoder.normalize_password' => Encoder::normalizePassword($a['value']),
        'encoder.is_userinfo_encoded' => Encoder::isUserInfoEncoded($a['value']),
        'encoder.encode_userinfo' => Encoder::encodeUserInfo($a['value']),
        'encoder.normalize_userinfo' => Encoder::normalizeUserInfo($a['value']),
        'encoder.is_path_encoded' => Encoder::isPathEncoded($a['value']),
        'encoder.encode_path' => Encoder::encodePath($a['value']),
        'encoder.decode_path' => Encoder::decodePath($a['value']),
        'encoder.normalize_path' => Encoder::normalizePath($a['value']),
        'encoder.is_query_encoded' => Encoder::isQueryEncoded($a['value']),
        'encoder.decode_query' => Encoder::decodeQuery($a['value']),
        'encoder.normalize_query' => Encoder::normalizeQuery($a['value']),
        'encoder.is_fragment_encoded' => Encoder::isFragmentEncoded($a['value']),
        'encoder.decode_fragment' => Encoder::decodeFragment($a['value']),
        'encoder.normalize_fragment' => Encoder::normalizeFragment($a['value']),
        'encoder.normalize_host' => Encoder::normalizeHost($a['value']),
        'encoder.encode_query_or_fragment' => Encoder::encodeQueryOrFragment($a['value']),
        'encoder.encode_query_key_value' => Encoder::encodeQueryKeyValue($a['value']),
        'encoder.decode_all' => Encoder::decodeAll($a['value']),
        'encoder.decode_necessary' => Encoder::decodeNecessary($a['value']),
        'encoder.decode_unreserved' => Encoder::decodeUnreservedCharacters($a['value']),

        // --- HostRecord / IDNA / IPv4 / IPv6 ---
        'host.inspect' => (static function () use ($a): array {
            $h = HostRecord::from($a['host']);
            return [
                'value' => $h->value,
                'type' => $h->type->name,
                'format' => $h->format->name,
                'ascii' => $h->toAscii(),
                'unicode' => $h->toUnicode(),
                'percent_encoded' => $h->percentEncoded(),
                'is_domain' => $h->isDomainType(),
                'is_ipv4' => HostRecord::isIpv4($a['host']),
                'is_ipv6' => HostRecord::isIpv6($a['host']),
                'is_ipvfuture' => HostRecord::isIpvFuture($a['host']),
                'is_ip' => HostRecord::isIp($a['host']),
                'is_registered_name' => HostRecord::isRegisteredName($a['host']),
                'has_zone_id' => $h->hasZoneIdentifier(),
                'ip_version' => $h->ipVersion(),
                'ip_value' => $h->ipValue(),
            ];
        })(),
        'host.is_valid' => HostRecord::isValid($a['host']),
        'idna.to_ascii' => (static function () use ($a): array {
            $opt = match ($a['option'] ?? 'default') {
                'idna2008' => IdnaOption::forIDNA2008Ascii(),
                'transitional' => IdnaOption::forIDNA2008Ascii()->transitionalToAscii(),
                'std3' => IdnaOption::forIDNA2008Ascii()->useSTD3Rules(),
                default => null,
            };
            $res = IdnaConverter::toAscii($a['domain'], $opt);
            return [
                'domain' => $res->domain(),
                'has_errors' => $res->hasErrors(),
                'errors' => array_map(static fn ($e): string => $e->name, $res->errors()),
                'transitional_different' => $res->isTransitionalDifferent(),
            ];
        })(),
        'idna.to_unicode' => (static function () use ($a): array {
            $res = IdnaConverter::toUnicode($a['domain']);
            return [
                'domain' => $res->domain(),
                'has_errors' => $res->hasErrors(),
                'errors' => array_map(static fn ($e): string => $e->name, $res->errors()),
                'is_idn' => IdnaConverter::isIdn($a['domain']),
            ];
        })(),
        'ipv4.convert' => (static function () use ($a): array {
            $conv = IPv4Converter::fromEnvironment();
            return [
                'is_ipv4' => $conv->isIpv4($a['host']),
                'decimal' => $conv->toDecimal($a['host']),
                'octal' => $conv->toOctal($a['host']),
                'hexadecimal' => $conv->toHexadecimal($a['host']),
                'ipv6_6to4' => $conv->toIPv6Using6to4($a['host']),
                'ipv6_mapped' => $conv->toIPv6UsingMapping($a['host']),
            ];
        })(),
        'ipv6.convert' => [
            'is_ipv6' => IPv6Converter::isIpv6($a['host']),
            'compress' => IPv6Converter::compress($a['host']),
            'expand' => IPv6Converter::expand($a['host']),
            'normalize' => IPv6Converter::normalize($a['host']),
        ],
        'ipv6.compress_ip' => IPv6Converter::compressIp($a['ip']),
        'ipv6.expand_ip' => IPv6Converter::expandIp($a['ip']),

        // --- QueryString ---
        'query_string.parse' => QueryString::parseFromValue(
            $a['query'],
            parseKvpConverter($a['encoding'] ?? 'rfc3986', $a['separator'] ?? '&')
        ),
        'query_string.build' => QueryString::buildFromPairs(
            $a['pairs'],
            parseKvpConverter($a['encoding'] ?? 'rfc3986', $a['separator'] ?? '&'),
            match ($a['coercion'] ?? 'native') {
                'ecmascript' => StringCoercionMode::Ecmascript,
                default => StringCoercionMode::Native,
            }
        ),
        'query_string.extract' => QueryString::extractFromValue(
            $a['query'],
            parseKvpConverter($a['encoding'] ?? 'rfc3986', $a['separator'] ?? '&'),
            match ($a['mode'] ?? 'unmangled') {
                'native' => QueryExtractMode::Native,
                'lossless' => QueryExtractMode::LossLess,
                default => QueryExtractMode::Unmangled,
            }
        ),
        'query_string.compose' => QueryString::compose(
            $a['data'],
            $a['separator'] ?? '&',
            parseEncType($a['encoding'] ?? 'rfc1738'),
            match ($a['mode'] ?? 'native') {
                'compatible' => QueryComposeMode::Compatible,
                'safe' => QueryComposeMode::Safe,
                default => QueryComposeMode::Native,
            }
        ),

        // --- Uri ---
        'uri.new' => serializeUri(Uri::new($a['uri'])),
        'uri.parse' => (static function () use ($a): ?array {
            $u = Uri::parse($a['uri'], $a['base_uri'] ?? null);
            return null === $u ? null : serializeUri($u);
        })(),
        'uri.from_components' => serializeUri(Uri::fromComponents($a['components'])),
        'uri.from_server' => serializeUri(Uri::fromServer($a['server'])),
        'uri.from_template' => serializeUri(Uri::fromTemplate($a['template'], $a['variables'] ?? [])),
        'uri.modify' => (static function () use ($a): array {
            $u = Uri::new($a['uri']);
            foreach ($a['ops'] as $op) {
                $u = match ($op['op']) {
                    'scheme' => $u->withScheme($op['value']),
                    'userinfo' => $u->withUserInfo($op['user'], $op['pass'] ?? null),
                    'username' => $u->withUsername($op['value']),
                    'password' => $u->withPassword($op['value']),
                    'host' => $u->withHost($op['value']),
                    'port' => $u->withPort($op['value']),
                    'path' => $u->withPath($op['value']),
                    'query' => $u->withQuery($op['value']),
                    'fragment' => $u->withFragment($op['value']),
                    default => throw new InvalidArgumentException('unknown op ' . $op['op']),
                };
            }
            return serializeUri($u);
        })(),
        'uri.normalize' => serializeUri(Uri::new($a['uri'])->normalize()),
        'uri.resolve' => serializeUri(Uri::new($a['base'])->resolve($a['target'])),
        'uri.relativize' => serializeUri(Uri::new($a['base'])->relativize($a['target'])),
        'uri.equals' => (static function () use ($a): array {
            $u = Uri::new($a['uri']);
            return [
                'exclude_fragment' => $u->equals($a['other'], UriComparisonMode::ExcludeFragment),
                'include_fragment' => $u->equals($a['other'], UriComparisonMode::IncludeFragment),
                'same_document' => $u->isSameDocument($a['other']),
            ];
        })(),
        'uri.origin_check' => (static function () use ($a): array {
            $u = Uri::new($a['uri']);
            return [
                'origin' => $u->getOrigin(),
                'same_origin' => $u->isSameOrigin($a['other']),
                'cross_origin' => $u->isCrossOrigin($a['other']),
            ];
        })(),
        'uri.classify' => (static function () use ($a): array {
            $u = Uri::new($a['uri']);
            return [
                'is_absolute' => $u->isAbsolute(),
                'is_opaque' => $u->isOpaque(),
                'is_network_path' => $u->isNetworkPath(),
                'is_absolute_path' => $u->isAbsolutePath(),
                'is_relative_path' => $u->isRelativePath(),
                'is_local_file' => $u->isLocalFile(),
                'is_ipv4_host' => $u->isIpv4Host(),
                'is_ipv6_host' => $u->isIpv6Host(),
                'is_ipvfuture_host' => $u->isIpvFutureHost(),
                'is_ip_host' => $u->isIpHost(),
                'is_registered_name_host' => $u->isRegisteredNameHost(),
                'is_domain_host' => $u->isDomainHost(),
            ];
        })(),

        // --- Data & File URIs ---
        'uri.from_data' => serializeUri(Uri::fromData($a['data'], $a['mimetype'] ?? '', $a['parameters'] ?? '')),
        'uri.data_roundtrip_file' => (static function () use ($a): array {
            $tmp = tempnam(sys_get_temp_dir(), 'uri_conformance_');
            if (false === $tmp) {
                throw new RuntimeException('tempnam failed');
            }
            $dest = tempnam(sys_get_temp_dir(), 'uri_conformance_out_');
            if (false === $dest) {
                @unlink($tmp);
                throw new RuntimeException('tempnam failed');
            }
            try {
                $raw = base64_decode($a['bytes_base64'], true);
                file_put_contents($tmp, $raw);
                $uri = Uri::fromFileContents($tmp);
                $written = $uri->toFileContents($dest);
                $readBack = file_get_contents($dest);
                return [
                    'uri' => $uri->toString(),
                    'written_bytes' => $written,
                    'roundtrip_exact' => $readBack === $raw,
                    'decoded_base64' => base64_encode((string) $readBack),
                ];
            } finally {
                @unlink($tmp);
                @unlink($dest);
            }
        })(),
        'uri.from_unix_path' => (static function () use ($a): array {
            $u = Uri::fromUnixPath($a['path']);
            return [
                'uri' => $u->toString(),
                'unix_path' => $u->toUnixPath(),
                'rfc8089' => $u->toRfc8089(),
                'is_local_file' => $u->isLocalFile(),
            ];
        })(),
        'uri.from_windows_path' => (static function () use ($a): array {
            $u = Uri::fromWindowsPath($a['path']);
            return [
                'uri' => $u->toString(),
                'windows_path' => $u->toWindowsPath(),
                'rfc8089' => $u->toRfc8089(),
                'is_local_file' => $u->isLocalFile(),
            ];
        })(),
        'uri.from_rfc8089' => (static function () use ($a): array {
            $u = Uri::fromRfc8089($a['uri']);
            return [
                'uri' => $u->toString(),
                'rfc8089' => $u->toRfc8089(),
                'unix_path' => $u->toUnixPath(),
                'windows_path' => $u->toWindowsPath(),
                'is_local_file' => $u->isLocalFile(),
            ];
        })(),

        // --- Http / Builder / BaseUri / UriScheme ---
        'http.new' => serializeHttp(Http::new($a['uri'])),
        'http.factory' => serializeHttp((new HttpFactory())->createUri($a['uri'])),
        'http.parse' => (static function () use ($a): ?array {
            $h = Http::parse($a['uri'], $a['base_uri'] ?? null);
            return null === $h ? null : serializeHttp($h);
        })(),
        'http.from_components' => serializeHttp(Http::fromComponents($a['components'])),
        'http.from_server' => serializeHttp(Http::fromServer($a['server'])),
        'http.modify' => (static function () use ($a): array {
            $h = Http::new($a['uri']);
            foreach ($a['ops'] as $op) {
                $h = match ($op['op']) {
                    'scheme' => $h->withScheme($op['value']),
                    'userinfo' => $h->withUserInfo($op['user'], $op['pass'] ?? null),
                    'host' => $h->withHost($op['value']),
                    'port' => $h->withPort($op['value']),
                    'path' => $h->withPath($op['value']),
                    'query' => $h->withQuery($op['value']),
                    'fragment' => $h->withFragment($op['value']),
                    default => throw new InvalidArgumentException('unknown op ' . $op['op']),
                };
            }
            return serializeHttp($h);
        })(),
        'builder.build' => (static function () use ($a): array {
            $b = new Builder();
            if (array_key_exists('scheme', $a)) {
                $b->scheme($a['scheme']);
            }
            if (array_key_exists('authority', $a)) {
                $b->authority($a['authority']);
            }
            if (array_key_exists('user', $a) || array_key_exists('pass', $a)) {
                $b->userInfo($a['user'] ?? null, $a['pass'] ?? null);
            }
            if (array_key_exists('host', $a)) {
                $b->host($a['host']);
            }
            if (array_key_exists('port', $a)) {
                $b->port($a['port']);
            }
            if (array_key_exists('path', $a)) {
                $b->path($a['path']);
            }
            if (array_key_exists('query', $a)) {
                $b->query($a['query']);
            }
            if (array_key_exists('fragment', $a)) {
                $b->fragment($a['fragment']);
            }
            if (($a['reset'] ?? false) === true) {
                $b->reset();
            }
            $base = $a['base_uri'] ?? null;
            $valid = $b->validate($base);
            return [
                'valid' => $valid,
                'uri' => $b->build($base)->toString(),
            ];
        })(),
        'base_uri.ops' => (static function () use ($a): array {
            $b = BaseUri::from($a['base']);
            $res = [
                'string' => $b->getUriString(),
                'origin' => $b->origin()?->getUriString(),
                'is_absolute' => $b->isAbsolute(),
                'is_opaque' => $b->isOpaque(),
                'is_network_path' => $b->isNetworkPath(),
                'is_absolute_path' => $b->isAbsolutePath(),
                'is_relative_path' => $b->isRelativePath(),
                'is_local_file' => $b->isLocalFile(),
                'has_idn' => $b->hasIdn(),
                'has_ipv4' => $b->hasIPv4(),
                'unix_path' => $b->unixPath(),
                'windows_path' => $b->windowsPath(),
                'rfc8089' => $b->toRfc8089(),
            ];
            if (isset($a['target'])) {
                $res['resolved'] = $b->resolve($a['target'])->getUriString();
                $res['relativized'] = $b->relativize($a['target'])->getUriString();
                $res['is_cross_origin'] = $b->isCrossOrigin($a['target']);
                $res['is_same_document'] = $b->isSameDocument($a['target']);
            }
            return $res;
        })(),
        'scheme.inspect' => (static function () use ($a): array {
            $s = UriScheme::tryFrom($a['scheme']);
            if (null === $s) {
                return ['known' => false];
            }
            return [
                'known' => true,
                'value' => $s->value,
                'port' => $s->port(),
                'type' => $s->type()->name,
                'whatwg_special' => $s->isWhatWgSpecial(),
            ];
        })(),
        'scheme.from_port' => array_map(
            static fn (UriScheme $s): string => $s->value,
            UriScheme::fromPort($a['port'])
        ),

        // --- UriTemplate (RFC 6570) ---
        'template.expand' => (static function () use ($a): array {
            $tpl = new UriTemplate($a['template'], $a['defaults'] ?? []);
            $uri = ($a['strict'] ?? false)
                ? $tpl->expandOrFail($a['variables'] ?? [], $a['base_uri'] ?? null)
                : $tpl->expand($a['variables'] ?? [], $a['base_uri'] ?? null);
            return [
                'expanded' => $uri->toString(),
                'variable_names' => $tpl->getVariableNames(),
                'has_variable' => $tpl->hasVariable(),
            ];
        })(),
        'template.extract' => (static function () use ($a): array {
            $tpl = new UriTemplate($a['template']);
            $res = ($a['strict'] ?? false)
                ? $tpl->extractOrFail($a['uri'])
                : $tpl->extract($a['uri']);
            return [
                'matched' => $tpl->match($a['uri']),
                'successful' => $res->isSuccessful(),
                'variables' => $res->variables(),
                'names' => $res->names(),
                'missing_names' => $res->missingNames(),
                'reasons' => array_map(static fn ($r): string => $r->name, $res->reasons()),
            ];
        })(),
        'template.extract_typed' => (static function () use ($a): array {
            $tpl = new UriTemplate($a['template']);
            $res = $tpl->extract($a['uri']);
            $out = [];
            foreach ($a['getters'] as $g) {
                $name = $g['name'];
                $out[$name] = match ($g['type']) {
                    'string' => $res->string($name, $g['default'] ?? null),
                    'strings' => $res->strings($name, $g['default'] ?? null),
                    'integer' => $res->integer($name, $g['default'] ?? null),
                    'integers' => $res->integers($name, $g['default'] ?? null),
                    'float' => $res->float($name, $g['default'] ?? null),
                    'floats' => $res->floats($name, $g['default'] ?? null),
                    'boolean' => $res->boolean($name, $g['default'] ?? null),
                    'booleans' => $res->booleans($name, $g['default'] ?? null),
                    'host' => $res->host($name, $g['default'] ?? null),
                    default => throw new InvalidArgumentException('unknown getter type ' . $g['type']),
                };
            }
            return $out;
        })(),

        // --- Urn ---
        'urn.new' => serializeUrn(Urn::new($a['urn'])),
        'urn.parse' => (static function () use ($a): ?array {
            $u = Urn::parse($a['urn']);
            return null === $u ? null : serializeUrn($u);
        })(),
        'urn.from_rfc2141' => serializeUrn(Urn::fromRfc2141($a['nid'], $a['nss'])),
        'urn.from_components' => serializeUrn(Urn::fromComponents($a['components'])),
        'urn.modify' => (static function () use ($a): array {
            $u = Urn::new($a['urn']);
            foreach ($a['ops'] as $op) {
                $u = match ($op['op']) {
                    'nid' => $u->withNid($op['value']),
                    'nss' => $u->withNss($op['value']),
                    'r' => $u->withRComponent($op['value']),
                    'q' => $u->withQComponent($op['value']),
                    'f' => $u->withFComponent($op['value']),
                    default => throw new InvalidArgumentException('unknown urn op ' . $op['op']),
                };
            }
            return serializeUrn($u);
        })(),
        'urn.normalize' => serializeUrn(Urn::new($a['urn'])->normalize()),
        'urn.equals' => (static function () use ($a): array {
            $u = Urn::new($a['urn']);
            return [
                'exclude_components' => $u->equals($a['other'], UrnComparisonMode::ExcludeComponents),
                'include_components' => $u->equals($a['other'], UrnComparisonMode::IncludeComponents),
            ];
        })(),
        'urn.resolve' => Urn::new($a['urn'])->resolve($a['template'] ?? null)->toString(),

        // --- UrlPattern ---
        'url_pattern.match_extract' => (static function () use ($a): array {
            $mode = ($a['case_insensitive'] ?? false) ? MatchMode::CaseInsensitive : MatchMode::CaseSensitive;
            $pattern = UrlPattern::from($a['pattern'], $a['base_url'] ?? null, $mode);
            $matched = $pattern->match($a['input']);
            $res = $pattern->extract($a['input']);
            if (null === $res) {
                return [
                    'has_variable' => $pattern->hasVariable(),
                    'matched' => $matched,
                    'extracted' => null,
                ];
            }
            return [
                'has_variable' => $pattern->hasVariable(),
                'matched' => $matched,
                'has_value' => $res->hasValue(),
                'extracted' => [
                    'scheme' => $res->scheme->variables(),
                    'username' => $res->username->variables(),
                    'password' => $res->password->variables(),
                    'host' => $res->host->variables(),
                    'port' => $res->port->variables(),
                    'path' => $res->path->variables(),
                    'query' => $res->query->variables(),
                    'fragment' => $res->fragment->variables(),
                ],
            ];
        })(),
        'url_pattern.typed' => (static function () use ($a): array {
            $pattern = UrlPattern::from($a['pattern'], $a['base_url'] ?? null);
            $res = $pattern->extract($a['input']);
            if (null === $res) {
                return ['matched' => false];
            }
            $out = ['matched' => true];
            foreach ($a['getters'] as $g) {
                $comp = $res->{$g['component']};
                $name = $g['name'];
                $out[$g['component'] . '.' . $name] = match ($g['type']) {
                    'string' => $comp->string($name, $g['default'] ?? null),
                    'integer' => $comp->integer($name, $g['default'] ?? null),
                    'float' => $comp->float($name, $g['default'] ?? null),
                    'boolean' => $comp->boolean($name, $g['default'] ?? null),
                    default => throw new InvalidArgumentException('unknown getter type ' . $g['type']),
                };
            }
            return $out;
        })(),
        'url_pattern.builder' => (static function () use ($a): array {
            $b = isset($a['from'])
                ? UrlPatternBuilder::from($a['from'], $a['base_url'] ?? null)
                : new UrlPatternBuilder();
            foreach (['scheme', 'username', 'password', 'host', 'port', 'path', 'query', 'fragment'] as $comp) {
                if (array_key_exists($comp, $a)) {
                    $b->{$comp}($a[$comp]);
                }
            }
            if (array_key_exists('set_base_url', $a)) {
                $b->baseUrl($a['set_base_url']);
            }
            $type = match ($a['type'] ?? null) {
                'absolute' => PatternType::Absolute,
                'relative' => PatternType::Relative,
                default => null,
            };
            $mode = ($a['case_insensitive'] ?? false) ? MatchMode::CaseInsensitive : MatchMode::CaseSensitive;
            $valid = $b->validate($type);
            $pattern = $b->build($mode, $type);
            $res = $pattern->extract($a['input']);
            return [
                'valid' => $valid,
                'type' => $pattern->type->name,
                'has_variable' => $pattern->hasVariable(),
                'matched' => $pattern->match($a['input']),
                'path_vars' => null === $res ? null : $res->path->variables(),
                'host_vars' => null === $res ? null : $res->host->variables(),
                'query_vars' => null === $res ? null : $res->query->variables(),
            ];
        })(),

        default => throw new InvalidArgumentException("unknown fn {$fn}"),
    };
}
