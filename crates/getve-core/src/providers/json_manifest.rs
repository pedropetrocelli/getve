use jsonpath_rust::JsonPath;
use serde_json::Value;
use url::Url;

use crate::config::{AppConfig, ChecksumType};
use crate::error::{GetVeError, Result};
use crate::http::{PinnedHttpClient, filename_from_url};
use crate::providers::{
    DiscoveryResult, ExpectedChecksum, ReleaseCandidate, extract_regex_capture,
    resolve_checksum_template, truncate_release_notes,
};
use crate::version::sort_candidates;

pub async fn discover(app: &AppConfig, client: &PinnedHttpClient) -> Result<DiscoveryResult> {
    let source_url = Url::parse(&app.source_url)?;
    let resp = client.get_json(&source_url).await?;

    let version_path =
        app.discovery
            .version_jsonpath
            .as_deref()
            .ok_or_else(|| GetVeError::ExtractionFailed {
                provider: "json_manifest",
                reason: "discovery.version_jsonpath is required for json_manifest".to_string(),
            })?;
    let download_path = app
        .discovery
        .download_url_jsonpath
        .as_deref()
        .ok_or_else(|| GetVeError::ExtractionFailed {
            provider: "json_manifest",
            reason: "discovery.download_url_jsonpath is required for json_manifest".to_string(),
        })?;

    let mut root = resp.value;
    let mut notes = Vec::new();

    // If a declarative `json_filter` is configured, filter the target release array first
    // and sort it by `sort_by` so both `[0]` and `[*]` JSONPaths pick the right release.
    if let Some(filter_expr) = app.discovery.json_filter.as_deref() {
        let predicate = FilterExpr::parse(filter_expr)?;
        let array_key = detect_leading_array_key(version_path);
        let kept = apply_filter_and_sort(
            &mut root,
            array_key.as_deref(),
            &predicate,
            version_path,
            app,
        )?;
        notes.push(format!("json_filter kept {kept} matching item(s)"));
    }

    let raw_versions = query_strings(&root, version_path)?;
    let raw_urls = query_strings(&root, download_path)?;
    let raw_checksums = if app.verification.checksum_type != ChecksumType::None {
        if let Some(cs_path) = app.verification.checksum_jsonpath.as_deref() {
            query_strings(&root, cs_path)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let raw_release_notes =
        if let Some(notes_path) = app.discovery.release_notes_jsonpath.as_deref() {
            query_strings(&root, notes_path)?
        } else {
            Vec::new()
        };

    if raw_versions.is_empty() {
        return Err(GetVeError::ExtractionFailed {
            provider: "json_manifest",
            reason: format!("version_jsonpath '{version_path}' matched no values"),
        });
    }
    if raw_urls.is_empty() {
        return Err(GetVeError::ExtractionFailed {
            provider: "json_manifest",
            reason: format!("download_url_jsonpath '{download_path}' matched no values"),
        });
    }

    let count = raw_versions.len().min(raw_urls.len());
    let mut candidates = Vec::with_capacity(count);
    for i in 0..count {
        let raw_v = &raw_versions[i];
        let version = if let Some(pattern) = app.discovery.version_regex.as_deref() {
            extract_regex_capture(pattern, raw_v, app.discovery.version_capture_group)?
                .unwrap_or_else(|| raw_v.clone())
        } else {
            raw_v.clone()
        };

        let download_url =
            Url::parse(&raw_urls[i]).or_else(|_| resp.final_url.join(&raw_urls[i]))?;
        let filename = filename_from_url(&download_url);

        let expected_checksum = if app.verification.checksum_type == ChecksumType::None {
            None
        } else if let Some(inline) = raw_checksums.get(i).or_else(|| raw_checksums.first()) {
            Some(ExpectedChecksum::Inline(inline.clone()))
        } else {
            resolve_checksum_template(app, &download_url, &version, filename.as_deref())?
        };

        let release_notes = raw_release_notes
            .get(i)
            .or_else(|| raw_release_notes.first())
            .and_then(|s| truncate_release_notes(s));

        candidates.push(ReleaseCandidate {
            version,
            download_url,
            filename,
            expected_checksum,
            release_notes,
        });
    }

    let candidates_evaluated = candidates.len();
    sort_candidates(&mut candidates, app.discovery.sort_by, |c| &c.version);
    let selected = candidates.remove(0);

    Ok(DiscoveryResult {
        selected,
        candidates_evaluated,
        redirect_trace: resp.redirect_trace,
        notes,
    })
}

fn query_strings(root: &Value, path_str: &str) -> Result<Vec<String>> {
    let jp = JsonPath::<Value>::try_from(path_str).map_err(|err| GetVeError::JsonPathInvalid {
        path: path_str.to_string(),
        reason: err.to_string(),
    })?;
    let mut results = Vec::new();
    for item in jp.find_slice(root) {
        let val = item.to_data();
        match val {
            Value::String(s) if !s.trim().is_empty() => results.push(s.trim().to_string()),
            Value::Number(n) => results.push(n.to_string()),
            _ => {}
        }
    }
    Ok(results)
}

/// Extracts a leading field name before `[` from a JSONPath such as `$.Releases[0].Version`.
fn detect_leading_array_key(path: &str) -> Option<String> {
    let rest = path.strip_prefix("$.")?;
    let bracket = rest.find('[')?;
    let key = &rest[..bracket];
    if !key.is_empty() && !key.contains('.') {
        Some(key.to_string())
    } else {
        None
    }
}

/// Derives a per-element version JSONPath from a root path like `$.Releases[0].Version` -> `$.Version`.
fn derive_item_version_path(root_version_path: &str, array_key: Option<&str>) -> Option<String> {
    if let Some(key) = array_key {
        let prefix = format!("$.{key}[");
        if let Some(rest) = root_version_path.strip_prefix(&prefix)
            && let Some(close) = rest.find(']')
        {
            let tail = &rest[close + 1..];
            if tail.starts_with('.') {
                return Some(format!("${tail}"));
            }
        }
    } else if let Some(rest) = root_version_path.strip_prefix("$[")
        && let Some(close) = rest.find(']')
    {
        let tail = &rest[close + 1..];
        if tail.starts_with('.') {
            return Some(format!("${tail}"));
        }
    }
    None
}

fn apply_filter_and_sort(
    root: &mut Value,
    array_key: Option<&str>,
    predicate: &FilterExpr,
    version_path: &str,
    app: &AppConfig,
) -> Result<usize> {
    let target_array = match (root, array_key) {
        (Value::Array(arr), _) => arr,
        (Value::Object(map), Some(key)) => match map.get_mut(key) {
            Some(Value::Array(arr)) => arr,
            _ => {
                return Err(GetVeError::ExtractionFailed {
                    provider: "json_manifest",
                    reason: format!("expected array at '$.{key}' for json_filter"),
                });
            }
        },
        (Value::Object(map), None) => {
            // Fall back to the first top-level array of objects if no explicit key was detected.
            map.values_mut()
                .find_map(|v| v.as_array_mut())
                .ok_or_else(|| GetVeError::ExtractionFailed {
                    provider: "json_manifest",
                    reason: "json_filter requires a JSON array to filter".to_string(),
                })?
        }
        _ => {
            return Err(GetVeError::ExtractionFailed {
                provider: "json_manifest",
                reason: "json_filter requires a JSON object or array".to_string(),
            });
        }
    };

    target_array.retain(|item| predicate.matches(item));
    if target_array.is_empty() {
        return Err(GetVeError::ExtractionFailed {
            provider: "json_manifest",
            reason: "json_filter matched zero entries".to_string(),
        });
    }

    if let Some(item_v_path) = derive_item_version_path(version_path, array_key) {
        let mut keyed: Vec<(String, Value)> = target_array
            .drain(..)
            .map(|item| {
                let v = query_strings(&item, &item_v_path)
                    .ok()
                    .and_then(|mut vs| vs.drain(..).next())
                    .unwrap_or_default();
                (v, item)
            })
            .collect();
        sort_candidates(&mut keyed, app.discovery.sort_by, |(v, _)| v.as_str());
        *target_array = keyed.into_iter().map(|(_, item)| item).collect();
    }

    Ok(target_array.len())
}

const MAX_FILTER_PAREN_DEPTH: usize = 32;

// --- Strictly declarative JSON filter expression parser & evaluator ---

#[derive(Debug, Clone)]
enum FilterExpr {
    Or(Box<FilterExpr>, Box<FilterExpr>),
    And(Box<FilterExpr>, Box<FilterExpr>),
    Compare {
        path: Vec<String>,
        op: CompareOp,
        expected: Literal,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompareOp {
    Eq,
    Ne,
}

#[derive(Debug, Clone, PartialEq)]
enum Literal {
    Str(String),
    Bool(bool),
    Null,
    Num(f64),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
    Eq,
    Ne,
    And,
    Or,
    LParen,
    RParen,
}

impl FilterExpr {
    fn parse(input: &str) -> Result<Self> {
        let tokens = tokenize(input)?;
        if tokens.is_empty() {
            return Err(GetVeError::JsonFilterInvalid(
                "filter expression is empty".to_string(),
            ));
        }
        let mut parser = Parser {
            tokens,
            pos: 0,
            depth: 0,
        };
        let expr = parser.parse_or()?;
        if parser.pos < parser.tokens.len() {
            return Err(GetVeError::JsonFilterInvalid(format!(
                "unexpected trailing token at position {}",
                parser.pos
            )));
        }
        Ok(expr)
    }

    fn matches(&self, item: &Value) -> bool {
        match self {
            Self::Or(a, b) => a.matches(item) || b.matches(item),
            Self::And(a, b) => a.matches(item) && b.matches(item),
            Self::Compare { path, op, expected } => {
                let mut found = Vec::new();
                collect_path_values(item, path, &mut found);
                match op {
                    CompareOp::Eq => found.iter().any(|v| value_equals_literal(v, expected)),
                    CompareOp::Ne => {
                        !found.is_empty()
                            && found.iter().all(|v| !value_equals_literal(v, expected))
                    }
                }
            }
        }
    }
}

fn collect_path_values<'a>(current: &'a Value, path: &[String], out: &mut Vec<&'a Value>) {
    if path.is_empty() {
        out.push(current);
        return;
    }
    match current {
        Value::Object(map) => {
            if let Some(next) = map.get(&path[0]) {
                collect_path_values(next, &path[1..], out);
            }
        }
        Value::Array(arr) => {
            // Existential traversal into array elements (e.g. `File.Identifier`).
            for el in arr {
                collect_path_values(el, path, out);
            }
        }
        _ => {}
    }
}

fn value_equals_literal(val: &Value, lit: &Literal) -> bool {
    match (val, lit) {
        (Value::String(s), Literal::Str(e)) => s == e,
        (Value::Bool(b), Literal::Bool(e)) => b == e,
        (Value::Null, Literal::Null) => true,
        (Value::Number(n), Literal::Num(e)) => {
            n.as_f64().is_some_and(|v| (v - e).abs() < f64::EPSILON)
        }
        _ => false,
    }
}

fn tokenize(input: &str) -> Result<Vec<Token>> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '=' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                tokens.push(Token::Eq);
                i += 2;
            }
            '!' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                tokens.push(Token::Ne);
                i += 2;
            }
            '&' if i + 1 < chars.len() && chars[i + 1] == '&' => {
                tokens.push(Token::And);
                i += 2;
            }
            '|' if i + 1 < chars.len() && chars[i + 1] == '|' => {
                tokens.push(Token::Or);
                i += 2;
            }
            '\'' | '"' => {
                let quote = ch;
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        buf.push(chars[i + 1]);
                        i += 2;
                    } else if chars[i] == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        buf.push(chars[i]);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(GetVeError::JsonFilterInvalid(
                        "unterminated string literal".to_string(),
                    ));
                }
                tokens.push(Token::Str(buf));
            }
            c if c.is_ascii_digit()
                || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) =>
            {
                let start = i;
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                let n = raw.parse::<f64>().map_err(|_| {
                    GetVeError::JsonFilterInvalid(format!("invalid number literal '{raw}'"))
                })?;
                tokens.push(Token::Num(n));
            }
            c if c.is_ascii_alphabetic() || c == '_' || c == '@' || c == '$' => {
                let start = i;
                i += 1;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric()
                        || chars[i] == '_'
                        || chars[i] == '.'
                        || chars[i] == '-')
                {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                match raw.as_str() {
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    "null" => tokens.push(Token::Null),
                    _ => tokens.push(Token::Ident(raw)),
                }
            }
            other => {
                return Err(GetVeError::JsonFilterInvalid(format!(
                    "unexpected character '{other}' in json_filter"
                )));
            }
        }
    }

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn parse_or(&mut self) -> Result<FilterExpr> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr> {
        let mut left = self.parse_primary()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let right = self.parse_primary()?;
            left = FilterExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_primary(&mut self) -> Result<FilterExpr> {
        if matches!(self.peek(), Some(Token::LParen)) {
            if self.depth >= MAX_FILTER_PAREN_DEPTH {
                return Err(GetVeError::JsonFilterInvalid(format!(
                    "parenthesis nesting depth exceeds maximum of {MAX_FILTER_PAREN_DEPTH}"
                )));
            }
            self.next();
            self.depth += 1;
            let inner = self.parse_or();
            self.depth -= 1;
            let inner = inner?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(GetVeError::JsonFilterInvalid(
                    "expected closing ')'".to_string(),
                ));
            }
            return Ok(inner);
        }

        let Some(Token::Ident(raw_path)) = self.next() else {
            return Err(GetVeError::JsonFilterInvalid(
                "expected field path in json_filter".to_string(),
            ));
        };
        let path: Vec<String> = raw_path
            .trim_start_matches("@.")
            .trim_start_matches("$.")
            .split('.')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if path.is_empty() {
            return Err(GetVeError::JsonFilterInvalid(format!(
                "invalid field path '{raw_path}'"
            )));
        }

        let op = match self.next() {
            Some(Token::Eq) => CompareOp::Eq,
            Some(Token::Ne) => CompareOp::Ne,
            _ => {
                return Err(GetVeError::JsonFilterInvalid(
                    "expected '==' or '!=' operator".to_string(),
                ));
            }
        };

        let expected = match self.next() {
            Some(Token::Str(s)) => Literal::Str(s),
            Some(Token::Bool(b)) => Literal::Bool(b),
            Some(Token::Null) => Literal::Null,
            Some(Token::Num(n)) => Literal::Num(n),
            _ => {
                return Err(GetVeError::JsonFilterInvalid(
                    "expected string, boolean, number, or null literal".to_string(),
                ));
            }
        };

        Ok(FilterExpr::Compare { path, op, expected })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, ChecksumType, DiscoveryConfig, PackageConfig, PackageFormat,
        SortBy, SourceType, VerificationConfig,
    };
    use crate::test_support::{MockResponse, MockServer};

    #[tokio::test]
    async fn extracts_filtered_release_matching_spec_example_2() {
        let server = MockServer::start(|_| {
            let body = r#"{
              "Releases": [
                {
                  "CategoryName": "Beta",
                  "Version": "2.0.0-beta.1",
                  "File": [
                    {
                      "Identifier": ".rpm (Fedora/RHEL)",
                      "Url": "/dl/app-2.0.0-beta.1.rpm",
                      "Sha512CheckSum": "bbbb"
                    }
                  ]
                },
                {
                  "CategoryName": "Stable",
                  "Version": "1.2.0",
                  "File": [
                    {
                      "Identifier": ".deb (Ubuntu/Debian)",
                      "Url": "/dl/app-1.2.0.deb",
                      "Sha512CheckSum": "dddd"
                    }
                  ]
                },
                {
                  "CategoryName": "Stable",
                  "Version": "1.4.2",
                  "File": [
                    {
                      "Identifier": ".rpm (Fedora/RHEL)",
                      "Url": "/dl/app-1.4.2.rpm",
                      "Sha512CheckSum": "1111aaaa"
                    }
                  ]
                },
                {
                  "CategoryName": "Stable",
                  "Version": "1.10.0",
                  "File": [
                    {
                      "Identifier": ".rpm (Fedora/RHEL)",
                      "Url": "/dl/app-1.10.0.rpm",
                      "Sha512CheckSum": "9999ffff"
                    }
                  ]
                }
              ]
            }"#;
            MockResponse::json(200, body)
        })
        .await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "manifest-app".to_string(),
            name: "Manifest App".to_string(),
            source_type: SourceType::JsonManifest,
            source_url: server.url("/version.json"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                json_filter: Some(
                    "CategoryName == 'Stable' && File.Identifier == '.rpm (Fedora/RHEL)'"
                        .to_string(),
                ),
                version_jsonpath: Some("$.Releases[0].Version".to_string()),
                download_url_jsonpath: Some(
                    "$.Releases[0].File[?(@.Identifier=='.rpm (Fedora/RHEL)')].Url".to_string(),
                ),
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                checksum_type: ChecksumType::Sha512,
                checksum_jsonpath: Some(
                    "$.Releases[0].File[?(@.Identifier=='.rpm (Fedora/RHEL)')].Sha512CheckSum"
                        .to_string(),
                ),
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: Some("manifest-app".to_string()),
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate_allow_http_for_tests().unwrap();

        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();
        let res = discover(&app, &client).await.unwrap();
        assert_eq!(res.selected.version, "1.10.0");
        assert_eq!(
            res.selected.download_url.as_str(),
            server.url("/dl/app-1.10.0.rpm")
        );
        assert_eq!(
            res.selected.expected_checksum,
            Some(ExpectedChecksum::Inline("9999ffff".to_string()))
        );
    }

    #[tokio::test]
    async fn supports_wildcard_jsonpath_sorting() {
        let server = MockServer::start(|_| {
            MockResponse::json(
                200,
                r#"{
                  "items": [
                    { "ver": "1.0.0", "url": "/a-1.0.0.AppImage" },
                    { "ver": "2.3.1", "url": "/a-2.3.1.AppImage" },
                    { "ver": "1.9.0", "url": "/a-1.9.0.AppImage" }
                  ]
                }"#,
            )
        })
        .await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "wildcard-app".to_string(),
            name: "Wildcard App".to_string(),
            source_type: SourceType::JsonManifest,
            source_url: server.url("/releases.json"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                version_jsonpath: Some("$.items[*].ver".to_string()),
                download_url_jsonpath: Some("$.items[*].url".to_string()),
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate_allow_http_for_tests().unwrap();
        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();
        let res = discover(&app, &client).await.unwrap();
        assert_eq!(res.candidates_evaluated, 3);
        assert_eq!(res.selected.version, "2.3.1");
        assert_eq!(
            res.selected.download_url.as_str(),
            server.url("/a-2.3.1.AppImage")
        );
    }

    #[test]
    fn json_filter_enforces_max_parenthesis_depth() {
        let ok_expr = format!(
            "{}a == 'b'{}",
            "(".repeat(MAX_FILTER_PAREN_DEPTH),
            ")".repeat(MAX_FILTER_PAREN_DEPTH)
        );
        let parsed = FilterExpr::parse(&ok_expr).expect("depth 32 should be accepted");
        assert!(parsed.matches(&serde_json::json!({"a": "b"})));

        let too_deep = format!(
            "{}a == 'b'{}",
            "(".repeat(MAX_FILTER_PAREN_DEPTH + 1),
            ")".repeat(MAX_FILTER_PAREN_DEPTH + 1)
        );
        let err = FilterExpr::parse(&too_deep).unwrap_err();
        assert!(matches!(err, GetVeError::JsonFilterInvalid(_)));
    }

    #[tokio::test]
    async fn captures_optional_release_notes_via_jsonpath() {
        let server = MockServer::start(|_| {
            MockResponse::json(
                200,
                r#"{
                  "releases": [
                    {
                      "version": "1.2.0",
                      "url": "/dl/app-1.2.0.AppImage",
                      "notes": "Bug fixes and faster startup"
                    }
                  ]
                }"#,
            )
        })
        .await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "notes-json".to_string(),
            name: "Notes JSON".to_string(),
            source_type: SourceType::JsonManifest,
            source_url: server.url("/manifest.json"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                version_jsonpath: Some("$.releases[0].version".to_string()),
                download_url_jsonpath: Some("$.releases[0].url".to_string()),
                release_notes_jsonpath: Some("$.releases[0].notes".to_string()),
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate_allow_http_for_tests().unwrap();
        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();
        let res = discover(&app, &client).await.unwrap();
        assert_eq!(
            res.selected.release_notes.as_deref(),
            Some("Bug fixes and faster startup")
        );
    }
}
