use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::config::{AppConfig, ChecksumType, SourceType};
use crate::error::{GetVeError, Result};
use crate::http::{MAX_CHECKSUM_BYTES, PinnedHttpClient};
use crate::providers::{ExpectedChecksum, ReleaseCandidate};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified {
        algorithm: ChecksumType,
        digest: String,
    },
    Skipped,
}

impl fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified { algorithm, digest } => {
                let short = &digest[..digest.len().min(16)];
                write!(f, "VERIFIED ({algorithm}: {short}...)")
            }
            Self::Skipped => write!(f, "NOT CONFIGURED (checksum_type = none)"),
        }
    }
}

pub fn expected_hex_len(algorithm: ChecksumType) -> Option<usize> {
    match algorithm {
        ChecksumType::None => None,
        ChecksumType::Sha256 => Some(64),
        ChecksumType::Sha512 => Some(128),
    }
}

/// Determines the effective checksum algorithm for `candidate`.
/// For `apt_repo` sources, automatically uses an inline SHA-256 or SHA-512
/// digest extracted from the Debian `Packages` stanza even when `checksum_type`
/// was left at the default `none`.
pub fn effective_checksum_type(app: &AppConfig, candidate: &ReleaseCandidate) -> ChecksumType {
    if app.verification.checksum_type != ChecksumType::None {
        return app.verification.checksum_type;
    }
    if app.source_type == SourceType::AptRepo
        && let Some(ExpectedChecksum::Inline(raw)) = &candidate.expected_checksum
    {
        let trimmed = raw.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ChecksumType::Sha256;
        }
        if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ChecksumType::Sha512;
        }
    }
    ChecksumType::None
}

/// Resolves the expected hex checksum string (fetching a remote checksum manifest
/// through `PinnedHttpClient` if `checksum_url_template` was used).
pub async fn resolve_expected_digest(
    app: &AppConfig,
    candidate: &ReleaseCandidate,
    client: &PinnedHttpClient,
) -> Result<Option<String>> {
    let algorithm = effective_checksum_type(app, candidate);
    if algorithm == ChecksumType::None {
        return Ok(None);
    }

    let raw_text = match &candidate.expected_checksum {
        Some(ExpectedChecksum::Inline(val)) => val.clone(),
        Some(ExpectedChecksum::Url(url)) => {
            let resp = client.get_text_limited(url, MAX_CHECKSUM_BYTES).await?;
            resp.body
        }
        None => {
            return Err(GetVeError::ChecksumUnavailable(format!(
                "checksum_type is '{algorithm}', but neither checksum_jsonpath nor checksum_url_template resolved a checksum"
            )));
        }
    };

    let digest = extract_digest(
        &raw_text,
        algorithm,
        candidate.filename.as_deref(),
        app.verification.checksum_regex.as_deref(),
    )?;

    Ok(Some(digest))
}

/// Computes the streaming SHA-256 or SHA-512 hex digest of `path`.
pub fn compute_file_digest(path: &Path, algorithm: ChecksumType) -> Result<String> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 64 * 1024];

    match algorithm {
        ChecksumType::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        ChecksumType::Sha512 => {
            let mut hasher = Sha512::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        ChecksumType::None => Err(GetVeError::ChecksumUnavailable(
            "cannot compute digest when checksum_type is none".to_string(),
        )),
    }
}

/// Verifies `file_path` against the configured checksum. On mismatch, removes `file_path`
/// before returning `GetVeError::ChecksumMismatch`.
pub async fn verify_downloaded_file(
    app: &AppConfig,
    candidate: &ReleaseCandidate,
    file_path: &Path,
    client: &PinnedHttpClient,
) -> Result<VerificationStatus> {
    let algorithm = effective_checksum_type(app, candidate);
    if algorithm == ChecksumType::None {
        return Ok(VerificationStatus::Skipped);
    }

    let expected = resolve_expected_digest(app, candidate, client)
        .await?
        .ok_or_else(|| {
            GetVeError::ChecksumUnavailable("expected checksum could not be resolved".to_string())
        })?;

    let path_owned = file_path.to_path_buf();
    let actual = tokio::task::spawn_blocking(move || compute_file_digest(&path_owned, algorithm))
        .await
        .map_err(|e| GetVeError::Io(std::io::Error::other(e.to_string())))??;

    if !constant_time_eq_ascii(&expected, &actual) {
        let _ = std::fs::remove_file(file_path);
        return Err(GetVeError::ChecksumMismatch {
            algorithm: algorithm.to_string(),
            expected,
            actual,
        });
    }

    Ok(VerificationStatus::Verified {
        algorithm,
        digest: actual,
    })
}

pub fn extract_digest(
    raw: &str,
    algorithm: ChecksumType,
    filename: Option<&str>,
    checksum_regex: Option<&str>,
) -> Result<String> {
    let expected_len = expected_hex_len(algorithm)
        .ok_or_else(|| GetVeError::ChecksumUnavailable("checksum_type is none".to_string()))?;

    if let Some(pattern) = checksum_regex {
        let re = Regex::new(pattern).map_err(|source| GetVeError::RegexInvalid {
            pattern: pattern.to_string(),
            source,
        })?;
        let caps = re.captures(raw).ok_or_else(|| {
            GetVeError::ChecksumUnavailable(format!(
                "checksum_regex '{pattern}' did not match checksum payload"
            ))
        })?;
        let matched = caps
            .get(1)
            .or_else(|| caps.get(0))
            .map(|m| m.as_str().trim().to_ascii_lowercase())
            .unwrap_or_default();
        return validate_hex_digest(&matched, expected_len, algorithm);
    }

    let hex_token_re =
        Regex::new(&format!(r"(?i)\b([0-9a-f]{{{expected_len}}})\b")).expect("static hex regex");

    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    // If a filename is known and the checksum file lists multiple files, prefer matching line.
    if let Some(fname) = filename {
        for line in &lines {
            if line_matches_filename(line, fname)
                && let Some(caps) = hex_token_re.captures(line)
            {
                let digest = caps[1].to_ascii_lowercase();
                return validate_hex_digest(&digest, expected_len, algorithm);
            }
        }
    }

    // Fall back to a single unambiguous digest line. When the target filename is known,
    // only accept a bare digest line with no filename column so a line naming a different
    // file can never match.
    let mut matches = Vec::new();
    for line in &lines {
        if let Some(caps) = hex_token_re.captures(line) {
            if filename.is_some() && line.split_whitespace().count() != 1 {
                continue;
            }
            matches.push(caps[1].to_ascii_lowercase());
        }
    }
    if matches.len() == 1 {
        return validate_hex_digest(&matches[0], expected_len, algorithm);
    }

    Err(GetVeError::ChecksumUnavailable(format!(
        "could not uniquely locate a {algorithm} digest ({expected_len} hex chars){}",
        filename
            .map(|f| format!(" for filename '{f}'"))
            .unwrap_or_default()
    )))
}

fn line_matches_filename(line: &str, filename: &str) -> bool {
    // Handles:
    // - GNU coreutils: `<hash>  foo.rpm`, `<hash> *foo.rpm`, `<hash> ./dir/foo.rpm`
    // - BSD style: `SHA256 (foo.rpm) = <hash>`
    if line.contains(&format!("({filename})")) {
        return true;
    }
    for token in line.split_whitespace().skip(1) {
        let cleaned = token.trim_start_matches('*').trim_start_matches("./");
        let base = cleaned.rsplit('/').next().unwrap_or(cleaned);
        if base == filename {
            return true;
        }
    }
    false
}

fn validate_hex_digest(
    digest: &str,
    expected_len: usize,
    algorithm: ChecksumType,
) -> Result<String> {
    let lower = digest.trim().to_ascii_lowercase();
    if lower.len() == expected_len && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(lower)
    } else {
        Err(GetVeError::ChecksumUnavailable(format!(
            "extracted value '{}' is not a valid {algorithm} hex digest (expected {expected_len} hex chars)",
            digest
        )))
    }
}

pub(crate) fn constant_time_eq_ascii(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;
    use url::Url;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, PackageFormat, SourceType,
        VerificationConfig,
    };
    use crate::test_support::{MockResponse, MockServer};

    fn base_app(checksum_type: ChecksumType) -> AppConfig {
        AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "demo".to_string(),
            name: "Demo".to_string(),
            source_type: SourceType::DirectUrl,
            source_url: "http://127.0.0.1/app.rpm".to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                checksum_type,
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        }
    }

    #[tokio::test]
    async fn verifies_sha256_from_multi_file_checksum_manifest() {
        let payload = b"hello getve package payload";
        let expected_sha256 = hex::encode(Sha256::digest(payload));
        let other_sha256 = "0".repeat(64);
        let manifest =
            format!("{other_sha256}  other-file.rpm\n{expected_sha256}  *demo-1.0.rpm\n");

        let server = MockServer::start(move |_| MockResponse::text(200, manifest.clone())).await;

        let tmp = TempDir::new().unwrap();
        let pkg_path = tmp.path().join("demo-1.0.rpm");
        std::fs::write(&pkg_path, payload).unwrap();

        let app = base_app(ChecksumType::Sha256);
        let candidate = ReleaseCandidate {
            version: "1.0".to_string(),
            download_url: Url::parse(&server.url("/demo-1.0.rpm")).unwrap(),
            filename: Some("demo-1.0.rpm".to_string()),
            expected_checksum: Some(ExpectedChecksum::Url(
                Url::parse(&server.url("/SHA256SUMS")).unwrap(),
            )),
            release_notes: None,
        };

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let status = verify_downloaded_file(&app, &candidate, &pkg_path, &client)
            .await
            .unwrap();
        assert_eq!(
            status,
            VerificationStatus::Verified {
                algorithm: ChecksumType::Sha256,
                digest: expected_sha256,
            }
        );
        assert!(pkg_path.exists());
    }

    #[tokio::test]
    async fn deletes_file_and_errors_on_sha512_mismatch() {
        let payload = b"tampered bytes";
        let wrong_sha512 = "a".repeat(128);

        let tmp = TempDir::new().unwrap();
        let pkg_path = tmp.path().join("demo.rpm");
        std::fs::write(&pkg_path, payload).unwrap();

        let app = base_app(ChecksumType::Sha512);
        let candidate = ReleaseCandidate {
            version: "1.0".to_string(),
            download_url: Url::parse("http://127.0.0.1/demo.rpm").unwrap(),
            filename: Some("demo.rpm".to_string()),
            expected_checksum: Some(ExpectedChecksum::Inline(wrong_sha512)),
            release_notes: None,
        };

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let err = verify_downloaded_file(&app, &candidate, &pkg_path, &client)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::ChecksumMismatch { .. }));
        assert!(!pkg_path.exists(), "unverified file must be removed");
    }

    #[test]
    fn extracts_digest_with_custom_regex_and_bsd_format() {
        let digest = "f".repeat(64);
        let bsd = format!("SHA256 (app-2.0.AppImage) = {digest}\n");
        let parsed =
            extract_digest(&bsd, ChecksumType::Sha256, Some("app-2.0.AppImage"), None).unwrap();
        assert_eq!(parsed, digest);

        let custom_page = format!("checksum_value=\"{digest}\"");
        let parsed_re = extract_digest(
            &custom_page,
            ChecksumType::Sha256,
            None,
            Some(r#"checksum_value="([0-9a-f]{64})""#),
        )
        .unwrap();
        assert_eq!(parsed_re, digest);
    }

    #[test]
    fn rejects_single_line_checksum_naming_a_different_file() {
        let digest = "b".repeat(64);
        let mismatched_gnu = format!("{digest}  other-file.rpm\n");
        assert!(
            extract_digest(
                &mismatched_gnu,
                ChecksumType::Sha256,
                Some("demo.rpm"),
                None
            )
            .is_err()
        );

        let mismatched_bsd = format!("SHA256 (other-file.rpm) = {digest}\n");
        assert!(
            extract_digest(
                &mismatched_bsd,
                ChecksumType::Sha256,
                Some("demo.rpm"),
                None
            )
            .is_err()
        );

        // A bare digest line with no filename column is still accepted.
        let bare = format!("{digest}\n");
        assert_eq!(
            extract_digest(&bare, ChecksumType::Sha256, Some("demo.rpm"), None).unwrap(),
            digest
        );
    }
}
