use std::io::Read;

use flate2::read::GzDecoder;
use url::Url;

use crate::config::{AppConfig, ChecksumType, SortBy};
use crate::error::{GetVeError, Result};
use crate::http::{PinnedHttpClient, filename_from_url};
use crate::providers::{
    DiscoveryResult, ExpectedChecksum, ReleaseCandidate, extract_regex_capture,
    resolve_checksum_template,
};
use crate::version::compare_debian_versions;

/// Maximum fetched and decompressed size for an APT `Packages` / `Packages.gz` index (16 MiB).
pub const MAX_APT_PACKAGES_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct AptStanza {
    package: String,
    version: String,
    architecture: Option<String>,
    filename: String,
    sha256: Option<String>,
    sha512: Option<String>,
}

/// Maps a Rust `std::env::consts::ARCH` value to its standard Debian architecture name.
/// Returns an error for unrecognized architectures instead of silently defaulting.
pub fn debian_arch_for_rust_arch(rust_arch: &str) -> Result<&'static str> {
    match rust_arch {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        "arm" => Ok("armhf"),
        "x86" => Ok("i386"),
        "riscv64" => Ok("riscv64"),
        "powerpc64" => Ok("ppc64el"),
        "s390x" => Ok("s390x"),
        other => Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!(
                "unsupported host architecture '{other}' for APT repository; set discovery.apt_architecture explicitly"
            ),
        }),
    }
}

/// Maps the compiled host target architecture to its standard Debian architecture name.
/// Returns an error for unrecognized architectures instead of silently defaulting.
pub fn default_debian_arch() -> Result<&'static str> {
    debian_arch_for_rust_arch(std::env::consts::ARCH)
}

pub async fn discover(app: &AppConfig, client: &PinnedHttpClient) -> Result<DiscoveryResult> {
    discover_with_options(app, client, MAX_APT_PACKAGES_BYTES, std::env::consts::ARCH).await
}

#[cfg(test)]
async fn discover_with_max_bytes(
    app: &AppConfig,
    client: &PinnedHttpClient,
    max_bytes: usize,
) -> Result<DiscoveryResult> {
    discover_with_options(app, client, max_bytes, std::env::consts::ARCH).await
}

async fn discover_with_options(
    app: &AppConfig,
    client: &PinnedHttpClient,
    max_bytes: usize,
    host_arch: &str,
) -> Result<DiscoveryResult> {
    let target_package = app
        .discovery
        .apt_package_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: "discovery.apt_package_name is required for apt_repo".to_string(),
        })?;

    let explicit_arch = app
        .discovery
        .apt_architecture
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let default_arch = match explicit_arch {
        Some(arch) => arch,
        None => debian_arch_for_rust_arch(host_arch)?,
    };

    let source_url = Url::parse(&app.source_url)?;
    let resp = client.get_bytes_limited(&source_url, max_bytes).await?;
    let packages_text = decode_packages_payload(&resp.bytes, &resp.final_url, max_bytes)?;
    let repo_root = derive_apt_repo_root(&resp.final_url)?;

    let stanzas = parse_packages_stanzas(&packages_text);
    let mut notes = vec![format!("APT repo root: {repo_root}")];
    if let Some(arch) = explicit_arch {
        notes.push(format!(
            "filtered Package='{target_package}', Architecture='{arch}'"
        ));
    } else {
        notes.push(format!(
            "filtered Package='{target_package}', Architecture='{default_arch}' or 'all'"
        ));
    }

    let mut matched_candidates: Vec<(ReleaseCandidate, Option<&'static str>)> = Vec::new();

    for stanza in stanzas {
        if stanza.package != target_package {
            continue;
        }
        if !architecture_matches(stanza.architecture.as_deref(), explicit_arch, default_arch) {
            continue;
        }

        let download_url = resolve_apt_filename(&repo_root, &stanza.filename, client)?;
        let filename = filename_from_url(&download_url);

        let version = if let Some(pattern) = app.discovery.version_regex.as_deref() {
            extract_regex_capture(
                pattern,
                &stanza.version,
                app.discovery.version_capture_group,
            )?
            .unwrap_or_else(|| stanza.version.clone())
        } else {
            stanza.version.clone()
        };

        let (expected_checksum, checksum_note) = match app.verification.checksum_type {
            ChecksumType::Sha256 => {
                if let Some(digest) = stanza.sha256.clone() {
                    (
                        Some(ExpectedChecksum::Inline(digest)),
                        Some("extracted SHA256 from APT Packages stanza"),
                    )
                } else {
                    (
                        resolve_checksum_template(
                            app,
                            &download_url,
                            &version,
                            filename.as_deref(),
                        )?,
                        None,
                    )
                }
            }
            ChecksumType::Sha512 => {
                if let Some(digest) = stanza.sha512.clone() {
                    (
                        Some(ExpectedChecksum::Inline(digest)),
                        Some("extracted SHA512 from APT Packages stanza"),
                    )
                } else {
                    (
                        resolve_checksum_template(
                            app,
                            &download_url,
                            &version,
                            filename.as_deref(),
                        )?,
                        None,
                    )
                }
            }
            ChecksumType::None => {
                if let Some(digest) = stanza.sha256.clone() {
                    (
                        Some(ExpectedChecksum::Inline(digest)),
                        Some("auto-extracted SHA256 from APT Packages stanza"),
                    )
                } else if let Some(digest) = stanza.sha512.clone() {
                    (
                        Some(ExpectedChecksum::Inline(digest)),
                        Some("auto-extracted SHA512 from APT Packages stanza"),
                    )
                } else {
                    (None, None)
                }
            }
        };

        matched_candidates.push((
            ReleaseCandidate {
                version,
                download_url,
                filename,
                expected_checksum,
                release_notes: None,
            },
            checksum_note,
        ));
    }

    if matched_candidates.is_empty() {
        let arch_desc = explicit_arch.unwrap_or(default_arch);
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!(
                "no Packages stanza matched Package='{target_package}' for architecture '{arch_desc}'"
            ),
        });
    }

    let candidates_evaluated = matched_candidates.len();
    match app.discovery.sort_by {
        SortBy::PageOrder => {}
        SortBy::SemverDesc => {
            matched_candidates
                .sort_by(|(a, _), (b, _)| compare_debian_versions(&b.version, &a.version));
        }
        SortBy::LexicographicalDesc => {
            matched_candidates.sort_by(|(a, _), (b, _)| b.version.cmp(&a.version));
        }
    }

    let (selected, checksum_note) = matched_candidates.remove(0);
    if let Some(note) = checksum_note {
        notes.push(note.to_string());
    }

    Ok(DiscoveryResult {
        selected,
        candidates_evaluated,
        redirect_trace: resp.redirect_trace,
        notes,
    })
}

fn architecture_matches(
    stanza_arch: Option<&str>,
    explicit_arch: Option<&str>,
    default_arch: &str,
) -> bool {
    let Some(arch) = stanza_arch else {
        return false;
    };
    match explicit_arch {
        Some(wanted) => arch.eq_ignore_ascii_case(wanted),
        None => arch.eq_ignore_ascii_case(default_arch) || arch.eq_ignore_ascii_case("all"),
    }
}

fn decode_packages_payload(bytes: &[u8], final_url: &Url, max_bytes: usize) -> Result<String> {
    let is_gzip_magic = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    let raw = if is_gzip_magic {
        let decoder = GzDecoder::new(bytes);
        let limit = (max_bytes as u64).saturating_add(1);
        let mut out = Vec::new();
        decoder
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|e| GetVeError::ExtractionFailed {
                provider: "apt_repo",
                reason: format!("failed to decompress gzip Packages index from '{final_url}': {e}"),
            })?;
        if out.len() > max_bytes {
            return Err(GetVeError::ConfigInvalid(format!(
                "decompressed APT Packages index from '{final_url}' exceeds maximum allowed size of {max_bytes} bytes"
            )));
        }
        out
    } else {
        bytes.to_vec()
    };

    String::from_utf8(raw).map_err(|e| GetVeError::ExtractionFailed {
        provider: "apt_repo",
        reason: format!("APT Packages index from '{final_url}' is not valid UTF-8: {e}"),
    })
}

/// Derives the APT repository root URL from a `Packages` / `Packages.gz` URL.
///
/// - For standard dists layouts (`.../dists/<suite>/<component>/binary-<arch>/Packages[.gz]`),
///   returns everything up to (and excluding) `dists/`, terminated with `/`.
/// - For flat repository layouts (`.../Packages[.gz]`), returns the parent directory URL.
pub(crate) fn derive_apt_repo_root(packages_url: &Url) -> Result<Url> {
    let mut root = packages_url.clone();
    root.set_query(None);
    root.set_fragment(None);

    let path = packages_url.path();
    let root_path = if let Some(idx) = path.rfind("/dists/") {
        let prefix = &path[..idx];
        if prefix.is_empty() {
            "/".to_string()
        } else {
            format!("{prefix}/")
        }
    } else if let Some(idx) = path.rfind('/') {
        let prefix = &path[..idx];
        if prefix.is_empty() {
            "/".to_string()
        } else {
            format!("{prefix}/")
        }
    } else {
        "/".to_string()
    };

    root.set_path(&root_path);
    Ok(root)
}

/// Validates a `Filename:` field from an APT `Packages` stanza and resolves it
/// against `repo_root`, rejecting path traversal (`..`), backslashes, absolute
/// filesystem escapes, and cross-domain URLs outside `allowed_domains`.
pub(crate) fn resolve_apt_filename(
    repo_root: &Url,
    raw_filename: &str,
    client: &PinnedHttpClient,
) -> Result<Url> {
    let trimmed = raw_filename.trim();
    if trimmed.is_empty() {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: "APT stanza has empty Filename field".to_string(),
        });
    }

    if trimmed.chars().any(|c| c.is_control() || c == '\\') {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!(
                "APT Filename '{trimmed}' contains unsafe control or backslash characters"
            ),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!(
                "APT Filename '{trimmed}' contains disallowed percent-encoded path sequence"
            ),
        });
    }

    // Reject scheme-relative URLs (e.g. `//evil.example/pkg.deb`) via host validation or error.
    if trimmed.starts_with("//") {
        let candidate = repo_root.join(trimmed)?;
        client.validate_url_host(&candidate)?;
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!("APT Filename '{trimmed}' must be a relative path under the repo root"),
        });
    }

    // Handle absolute URLs explicitly so cross-domain hosts trigger DomainPinViolation.
    if trimmed.contains("://") {
        let candidate = Url::parse(trimmed)?;
        if has_dotdot_segment(candidate.path()) {
            return Err(GetVeError::ExtractionFailed {
                provider: "apt_repo",
                reason: format!("APT Filename '{trimmed}' contains disallowed '..' path traversal"),
            });
        }
        client.validate_url_host(&candidate)?;
        return Ok(candidate);
    }

    if trimmed.starts_with('/') {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!("APT Filename '{trimmed}' must not start with '/'"),
        });
    }

    if has_dotdot_segment(trimmed) {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!("APT Filename '{trimmed}' contains disallowed '..' path traversal"),
        });
    }

    let mut clean_rel = trimmed;
    while let Some(rest) = clean_rel.strip_prefix("./") {
        clean_rel = rest;
    }
    if clean_rel.is_empty() || clean_rel == "." || has_dotdot_segment(clean_rel) {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!("APT Filename '{trimmed}' is not a valid relative package path"),
        });
    }

    let resolved = repo_root.join(clean_rel)?;
    if !resolved.path().starts_with(repo_root.path()) {
        return Err(GetVeError::ExtractionFailed {
            provider: "apt_repo",
            reason: format!("APT Filename '{trimmed}' escaped repository root '{repo_root}'"),
        });
    }
    client.validate_url_host(&resolved)?;
    Ok(resolved)
}

fn has_dotdot_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "..")
}

/// Parses RFC822 / Deb822 Debian `Packages` stanzas separated by blank lines.
fn parse_packages_stanzas(text: &str) -> Vec<AptStanza> {
    let mut stanzas = Vec::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut architecture: Option<String> = None;
    let mut filename: Option<String> = None;
    let mut sha256: Option<String> = None;
    let mut sha512: Option<String> = None;
    let mut last_key: Option<String> = None;

    let flush = |stanzas: &mut Vec<AptStanza>,
                 package: &mut Option<String>,
                 version: &mut Option<String>,
                 architecture: &mut Option<String>,
                 filename: &mut Option<String>,
                 sha256: &mut Option<String>,
                 sha512: &mut Option<String>,
                 last_key: &mut Option<String>| {
        if let (Some(pkg), Some(ver), Some(fname)) =
            (package.take(), version.take(), filename.take())
            && !pkg.is_empty()
            && !ver.is_empty()
            && !fname.is_empty()
        {
            stanzas.push(AptStanza {
                package: pkg,
                version: ver,
                architecture: architecture.take().filter(|s| !s.is_empty()),
                filename: fname,
                sha256: sha256.take().filter(|s| !s.is_empty()),
                sha512: sha512.take().filter(|s| !s.is_empty()),
            });
        } else {
            *package = None;
            *version = None;
            *architecture = None;
            *filename = None;
            *sha256 = None;
            *sha512 = None;
        }
        *last_key = None;
    };

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            flush(
                &mut stanzas,
                &mut package,
                &mut version,
                &mut architecture,
                &mut filename,
                &mut sha256,
                &mut sha512,
                &mut last_key,
            );
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // RFC822 folded continuation line (e.g. multi-line Description).
            // Single-line control fields are never meaningfully folded, so ignore
            // continuation lines for non-tracked fields while keeping stanza intact.
            let _ = &last_key;
            continue;
        }
        if let Some((raw_key, raw_val)) = line.split_once(':') {
            let key = raw_key.trim().to_ascii_lowercase();
            let val = raw_val.trim().to_string();
            match key.as_str() {
                "package" => package = Some(val),
                "version" => version = Some(val),
                "architecture" => architecture = Some(val),
                "filename" => filename = Some(val),
                "sha256" => sha256 = Some(val),
                "sha512" => sha512 = Some(val),
                _ => {}
            }
            last_key = Some(key);
        }
    }

    flush(
        &mut stanzas,
        &mut package,
        &mut version,
        &mut architecture,
        &mut filename,
        &mut sha256,
        &mut sha512,
        &mut last_key,
    );

    stanzas
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256, Sha512};
    use tempfile::TempDir;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, PackageFormat, SourceType,
        VerificationConfig,
    };
    use crate::test_support::{MockResponse, MockServer};
    use crate::verifier::{VerificationStatus, verify_downloaded_file};

    fn apt_app(
        source_url: String,
        pkg_name: &str,
        arch: Option<&str>,
        checksum_type: ChecksumType,
    ) -> AppConfig {
        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "apt-demo".to_string(),
            name: "APT Demo".to_string(),
            source_type: SourceType::AptRepo,
            source_url,
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                apt_package_name: Some(pkg_name.to_string()),
                apt_architecture: arch.map(str::to_string),
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                checksum_type,
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Deb,
                installed_package_name: Some(pkg_name.to_string()),
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate_allow_http_for_tests().unwrap();
        app
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[tokio::test]
    async fn parses_multi_stanza_packages_selects_highest_version_and_verifies_sha256_out_of_box() {
        let deb_payload = b"fake-deb-package-bytes-v1.10.0";
        let expected_sha256 = hex::encode(Sha256::digest(deb_payload));
        let old_sha256 = "1".repeat(64);
        let rc_sha256 = "2".repeat(64);
        let arm_sha256 = "3".repeat(64);

        let packages = format!(
            "\
Package: other-tool
Version: 9.9.9-1
Architecture: amd64
Filename: pool/main/o/other-tool/other-tool_9.9.9-1_amd64.deb
SHA256: {old_sha256}
Description: Unrelated package
 With folded continuation lines
 .
 And another paragraph.

Package: claude-desktop
Version: 1.2.2-1
Architecture: amd64
Filename: pool/main/c/claude-desktop/claude-desktop_1.2.2-1_amd64.deb
SHA256: {old_sha256}

Package: claude-desktop
Version: 1.10.0~rc1-1
Architecture: amd64
Filename: pool/main/c/claude-desktop/claude-desktop_1.10.0~rc1-1_amd64.deb
SHA256: {rc_sha256}

Package: claude-desktop
Version: 1.10.0-1
Architecture: amd64
Filename: pool/main/c/claude-desktop/claude-desktop_1.10.0-1_amd64.deb
SHA256: {expected_sha256}

Package: claude-desktop
Version: 2.0.0-1
Architecture: arm64
Filename: pool/main/c/claude-desktop/claude-desktop_2.0.0-1_arm64.deb
SHA256: {arm_sha256}
"
        );

        let server = MockServer::start(move |req| match req.path.as_str() {
            "/apt/dists/stable/main/binary-amd64/Packages" => {
                MockResponse::text(200, packages.clone())
            }
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        // Even with ChecksumType::None (default), SHA256 from stanza is auto-extracted
        // and verified out of the box without a separate checksum URL!
        let app = apt_app(
            server.url("/apt/dists/stable/main/binary-amd64/Packages"),
            "claude-desktop",
            Some("amd64"),
            ChecksumType::None,
        );
        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();

        let res = discover(&app, &client).await.unwrap();
        assert_eq!(res.candidates_evaluated, 3);
        assert_eq!(res.selected.version, "1.10.0-1");
        assert_eq!(
            res.selected.download_url.as_str(),
            server.url("/apt/pool/main/c/claude-desktop/claude-desktop_1.10.0-1_amd64.deb")
        );
        assert_eq!(
            res.selected.filename.as_deref(),
            Some("claude-desktop_1.10.0-1_amd64.deb")
        );
        assert_eq!(
            res.selected.expected_checksum,
            Some(ExpectedChecksum::Inline(expected_sha256.clone()))
        );

        let tmp = TempDir::new().unwrap();
        let deb_path = tmp.path().join("claude-desktop_1.10.0-1_amd64.deb");
        std::fs::write(&deb_path, deb_payload).unwrap();
        let status = verify_downloaded_file(&app, &res.selected, &deb_path, &client)
            .await
            .unwrap();
        assert_eq!(
            status,
            VerificationStatus::Verified {
                algorithm: ChecksumType::Sha256,
                digest: expected_sha256,
            }
        );
    }

    #[tokio::test]
    async fn decompresses_packages_gz_and_enforces_decompressed_size_cap() {
        let sha512 = hex::encode(Sha512::digest(b"deb-content"));
        let packages = format!(
            "\
Package: demo-app\r
Version: 1:0.9.0-1\r
Architecture: all\r
Filename: ./pool/demo-app_0.9.0_all.deb\r
SHA512: {sha512}\r
\r
Package: demo-app\r
Version: 2.5.0-1\r
Architecture: all\r
Filename: ./pool/demo-app_2.5.0_all.deb\r
SHA512: {sha512}\r
"
        );
        let gz_small = gzip_bytes(packages.as_bytes());

        // Highly compressible payload (32 KiB of spaces) compresses to < 200 bytes
        // but exceeds a 4 KiB decompressed cap!
        let big_plain = format!("Package: bomb\nDescription: {}\n", " ".repeat(32 * 1024));
        let gz_bomb = gzip_bytes(big_plain.as_bytes());
        assert!(gz_bomb.len() < 1024);

        let server = MockServer::start(move |req| match req.path.as_str() {
            "/repo/Packages.gz" => MockResponse::bytes(200, gz_small.clone())
                .with_header("Content-Type", "application/gzip"),
            "/repo/bomb/Packages.gz" => MockResponse::bytes(200, gz_bomb.clone())
                .with_header("Content-Type", "application/gzip"),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let app = apt_app(
            server.url("/repo/Packages.gz"),
            "demo-app",
            None,
            ChecksumType::Sha512,
        );
        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();

        let res = discover(&app, &client).await.unwrap();
        // Epoch 1:0.9.0-1 beats 2.5.0-1 under Debian Policy §5.6.12!
        assert_eq!(res.selected.version, "1:0.9.0-1");
        assert_eq!(
            res.selected.download_url.as_str(),
            server.url("/repo/pool/demo-app_0.9.0_all.deb")
        );
        assert_eq!(
            res.selected.expected_checksum,
            Some(ExpectedChecksum::Inline(sha512))
        );

        // Now enforce a 4 KiB decompressed cap against the small compressed bomb.
        let bomb_app = apt_app(
            server.url("/repo/bomb/Packages.gz"),
            "bomb",
            None,
            ChecksumType::None,
        );
        let err = discover_with_max_bytes(&bomb_app, &client, 4096)
            .await
            .unwrap_err();
        assert!(
            matches!(err, GetVeError::ConfigInvalid(ref msg) if msg.contains("decompressed") && msg.contains("4096")),
            "expected decompressed size cap error, got: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_filename_path_traversal_and_cross_domain_violations() {
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let repo_root = Url::parse("http://127.0.0.1:8080/apt/").unwrap();

        for bad_path in [
            "../etc/passwd",
            "pool/../../secret.deb",
            "pool/%2e%2e/secret.deb",
            "pool/%2E%2E/secret.deb",
            "pool\\..\\secret.deb",
            "/etc/shadow",
            "",
        ] {
            let err = resolve_apt_filename(&repo_root, bad_path, &client).unwrap_err();
            assert!(
                matches!(
                    err,
                    GetVeError::ExtractionFailed {
                        provider: "apt_repo",
                        ..
                    }
                ),
                "expected traversal rejection for '{bad_path}', got: {err}"
            );
        }

        // Cross-domain absolute and scheme-relative Filenames must trigger DomainPinViolation.
        let cross_abs =
            resolve_apt_filename(&repo_root, "http://evil.example/pkg.deb", &client).unwrap_err();
        assert!(matches!(
            cross_abs,
            GetVeError::DomainPinViolation { ref host, .. } if host == "evil.example"
        ));

        let cross_rel =
            resolve_apt_filename(&repo_root, "//evil.example/pkg.deb", &client).unwrap_err();
        assert!(matches!(
            cross_rel,
            GetVeError::DomainPinViolation { ref host, .. } if host == "evil.example"
        ));

        // End-to-end check: Packages stanza with path traversal fails discover().
        let traversal_packages = "\
Package: evil-pkg
Version: 1.0.0
Architecture: amd64
Filename: pool/../../../evil.deb
";
        let server =
            MockServer::start(move |_| MockResponse::text(200, traversal_packages.to_string()))
                .await;
        let app = apt_app(
            server.url("/apt/dists/stable/main/binary-amd64/Packages"),
            "evil-pkg",
            Some("amd64"),
            ChecksumType::None,
        );
        let err = discover(&app, &client).await.unwrap_err();
        assert!(matches!(
            err,
            GetVeError::ExtractionFailed { provider: "apt_repo", ref reason } if reason.contains("..")
        ));
    }

    #[tokio::test]
    async fn enforces_allowed_domains_and_https_only_on_apt_repo() {
        // Strict production PinnedHttpClient rejects http:// URLs immediately.
        let strict_client =
            PinnedHttpClient::new(&["repo.example.org".to_string()], true, &BTreeMap::new())
                .unwrap();
        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "https-only-apt".to_string(),
            name: "HTTPS Only APT".to_string(),
            source_type: SourceType::AptRepo,
            source_url: "http://repo.example.org/dists/stable/main/binary-amd64/Packages"
                .to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                apt_package_name: Some("demo".to_string()),
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["repo.example.org".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Deb,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        assert!(app.normalize_and_validate().is_err());
        let err = discover(&app, &strict_client).await.unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(ref msg) if msg.contains("HTTPS-only")));

        // Redirect to an unapproved domain (127.0.0.1 -> localhost) is blocked.
        let evil = MockServer::start(|_| MockResponse::text(200, "Package: demo\n")).await;
        let evil_url = format!(
            "http://localhost:{}/dists/stable/main/binary-amd64/Packages",
            evil.port()
        );
        let good = MockServer::start(move |_| MockResponse::redirect(&evil_url)).await;

        let pinned_app = apt_app(
            good.url("/dists/stable/main/binary-amd64/Packages"),
            "demo",
            Some("amd64"),
            ChecksumType::None,
        );
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let err = discover(&pinned_app, &client).await.unwrap_err();
        assert!(matches!(
            err,
            GetVeError::DomainPinViolation { ref host, .. } if host == "localhost"
        ));
    }

    #[test]
    fn derives_apt_repo_root_for_dists_and_flat_layouts() {
        assert_eq!(
            derive_apt_repo_root(
                &Url::parse(
                    "https://repo.example.org/apt/dists/stable/main/binary-amd64/Packages.gz"
                )
                .unwrap()
            )
            .unwrap()
            .as_str(),
            "https://repo.example.org/apt/"
        );
        assert_eq!(
            derive_apt_repo_root(
                &Url::parse("https://repo.example.org/dists/bookworm/main/binary-arm64/Packages")
                    .unwrap()
            )
            .unwrap()
            .as_str(),
            "https://repo.example.org/"
        );
        assert_eq!(
            derive_apt_repo_root(&Url::parse("https://repo.example.org/deb/Packages.gz").unwrap())
                .unwrap()
                .as_str(),
            "https://repo.example.org/deb/"
        );
    }

    #[tokio::test]
    async fn rejects_unknown_host_arch_and_missing_stanza_architecture() {
        // Known architectures map cleanly; unknown architectures error instead of defaulting to amd64.
        assert_eq!(debian_arch_for_rust_arch("x86_64").unwrap(), "amd64");
        assert_eq!(debian_arch_for_rust_arch("aarch64").unwrap(), "arm64");
        let err = debian_arch_for_rust_arch("mips64").unwrap_err();
        assert!(matches!(
            err,
            GetVeError::ExtractionFailed {
                provider: "apt_repo",
                ref reason
            } if reason.contains("unsupported host architecture")
        ));

        let packages_with_arch = "\
Package: demo-pkg
Version: 1.0.0-1
Architecture: amd64
Filename: pool/main/d/demo-pkg/demo-pkg_1.0.0-1_amd64.deb
";
        let packages_missing_arch = "\
Package: demo-pkg
Version: 1.0.0-1
Filename: pool/main/d/demo-pkg/demo-pkg_1.0.0-1_unknown.deb
";
        let server = MockServer::start(move |req| match req.path.as_str() {
            "/with-arch/Packages" => MockResponse::text(200, packages_with_arch.to_string()),
            "/missing-arch/Packages" => MockResponse::text(200, packages_missing_arch.to_string()),
            _ => MockResponse::text(404, "not found"),
        })
        .await;
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();

        // Unknown host arch with no explicit recipe `apt_architecture` must error.
        let app_no_arch = apt_app(
            server.url("/with-arch/Packages"),
            "demo-pkg",
            None,
            ChecksumType::None,
        );
        let err = discover_with_options(&app_no_arch, &client, MAX_APT_PACKAGES_BYTES, "mips64")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            GetVeError::ExtractionFailed {
                provider: "apt_repo",
                ref reason
            } if reason.contains("mips64")
        ));

        // Explicit recipe `apt_architecture` succeeds even on an unrecognized host arch.
        let app_explicit = apt_app(
            server.url("/with-arch/Packages"),
            "demo-pkg",
            Some("amd64"),
            ChecksumType::None,
        );
        let res = discover_with_options(&app_explicit, &client, MAX_APT_PACKAGES_BYTES, "mips64")
            .await
            .unwrap();
        assert_eq!(res.selected.version, "1.0.0-1");

        // A stanza missing `Architecture:` must never match (even with host arch or explicit arch).
        let app_missing_auto = apt_app(
            server.url("/missing-arch/Packages"),
            "demo-pkg",
            None,
            ChecksumType::None,
        );
        assert!(
            discover_with_options(&app_missing_auto, &client, MAX_APT_PACKAGES_BYTES, "x86_64")
                .await
                .is_err()
        );
        let app_missing_explicit = apt_app(
            server.url("/missing-arch/Packages"),
            "demo-pkg",
            Some("amd64"),
            ChecksumType::None,
        );
        assert!(
            discover_with_options(
                &app_missing_explicit,
                &client,
                MAX_APT_PACKAGES_BYTES,
                "x86_64"
            )
            .await
            .is_err()
        );
    }
}
