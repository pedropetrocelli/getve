use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{AppConfig, PackageFormat, validate_id};
use crate::error::{GetVeError, Result};
use crate::http::PinnedHttpClient;

pub const CATALOG_SCHEMA_VERSION: u32 = 1;
pub const CATALOG_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const CATALOG_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const CATALOG_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Static community recipe catalog index (`index.json`).
/// Strictly declarative data fetched only on explicit user action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeCatalogIndex {
    pub schema_version: u32,
    pub generated_at: String,
    pub recipes: Vec<CatalogRecipeEntry>,
}

/// Single entry inside a `RecipeCatalogIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRecipeEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    pub app: AppConfig,
}

/// Local search/filter criteria applied in memory against a fetched catalog index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogFilter {
    pub query: String,
    pub category: Option<String>,
    pub format: Option<PackageFormat>,
}

/// Parses and strictly validates a static `index.json` catalog payload.
/// Rejects unknown fields, executable hooks, local `download_dir`, duplicate IDs,
/// schema mismatches, and ID mismatches between entry and embedded `AppConfig`.
pub fn parse_catalog_json(raw: &str) -> Result<RecipeCatalogIndex> {
    let mut index: RecipeCatalogIndex = serde_json::from_str(raw)?;

    if index.schema_version != CATALOG_SCHEMA_VERSION {
        return Err(GetVeError::ConfigInvalid(format!(
            "unsupported catalog schema_version {} (expected {CATALOG_SCHEMA_VERSION})",
            index.schema_version
        )));
    }

    if index.generated_at.trim().is_empty() {
        return Err(GetVeError::ConfigInvalid(
            "catalog 'generated_at' must not be empty".to_string(),
        ));
    }

    let mut seen_ids = HashSet::with_capacity(index.recipes.len());
    for entry in &mut index.recipes {
        validate_id(&entry.id)?;
        if !seen_ids.insert(entry.id.clone()) {
            return Err(GetVeError::ConfigInvalid(format!(
                "duplicate recipe id '{}' in catalog",
                entry.id
            )));
        }
        if entry.name.trim().is_empty() {
            return Err(GetVeError::ConfigInvalid(format!(
                "catalog recipe '{}' must have a non-empty name",
                entry.id
            )));
        }
        if let Some(homepage) = &entry.homepage {
            let parsed = Url::parse(homepage)?;
            match parsed.scheme() {
                "http" | "https" if parsed.host_str().is_some() => {}
                other => {
                    return Err(GetVeError::ConfigInvalid(format!(
                        "catalog recipe '{}' homepage must use http or https scheme with host (got '{other}')",
                        entry.id
                    )));
                }
            }
        }
        if entry.app.package.download_dir.is_some() {
            return Err(GetVeError::ConfigInvalid(format!(
                "catalog recipe '{}' must not specify download_dir",
                entry.id
            )));
        }
        if entry.app.id.trim().is_empty() {
            entry.app.id = entry.id.clone();
        }
        entry.app.normalize_and_validate()?;
        if entry.app.id != entry.id {
            return Err(GetVeError::ConfigInvalid(format!(
                "catalog recipe id '{}' does not match embedded app id '{}'",
                entry.id, entry.app.id
            )));
        }
    }

    Ok(index)
}

/// Filters catalog recipes locally in memory.
/// Every whitespace-delimited token in `filter.query` must match at least one of:
/// `id`, `name`, `description`, `category`, `tags`, `app.package.format`, or `app.source_url`.
pub fn filter_catalog_recipes<'a>(
    recipes: &'a [CatalogRecipeEntry],
    filter: &CatalogFilter,
) -> Vec<&'a CatalogRecipeEntry> {
    let tokens: Vec<String> = filter
        .query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let category_filter = filter
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_ascii_lowercase);

    recipes
        .iter()
        .filter(|entry| {
            if let Some(cat) = &category_filter
                && entry.category.to_ascii_lowercase() != *cat
            {
                return false;
            }
            if let Some(fmt) = filter.format
                && entry.app.package.format != fmt
            {
                return false;
            }
            if tokens.is_empty() {
                return true;
            }

            let id_l = entry.id.to_ascii_lowercase();
            let name_l = entry.name.to_ascii_lowercase();
            let desc_l = entry.description.to_ascii_lowercase();
            let cat_l = entry.category.to_ascii_lowercase();
            let url_l = entry.app.source_url.to_ascii_lowercase();
            let fmt_l = entry.app.package.format.to_string().to_ascii_lowercase();
            let tags_l: Vec<String> = entry.tags.iter().map(|t| t.to_ascii_lowercase()).collect();

            tokens.iter().all(|tok| {
                id_l.contains(tok)
                    || name_l.contains(tok)
                    || desc_l.contains(tok)
                    || cat_l.contains(tok)
                    || url_l.contains(tok)
                    || fmt_l.contains(tok)
                    || tags_l.iter().any(|tag| tag.contains(tok))
            })
        })
        .collect()
}

/// Returns sorted, unique non-empty categories present in a catalog.
pub fn catalog_categories(recipes: &[CatalogRecipeEntry]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for entry in recipes {
        let trimmed = entry.category.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

/// Fetches and validates a static recipe catalog `index.json` using the pinned,
/// timeout-bounded HTTP client (no GitHub REST API calls).
pub(crate) async fn fetch_catalog_url(
    raw_url: &str,
    require_https: bool,
) -> Result<RecipeCatalogIndex> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(GetVeError::CatalogDisabled);
    }

    let url = Url::parse(trimmed)?;
    if require_https && url.scheme() != "https" {
        return Err(GetVeError::ConfigInvalid(format!(
            "recipe_catalog_url must use https scheme (got '{}')",
            url.scheme()
        )));
    }
    if !require_https && url.scheme() != "http" && url.scheme() != "https" {
        return Err(GetVeError::ConfigInvalid(format!(
            "recipe_catalog_url must use http or https scheme (got '{}')",
            url.scheme()
        )));
    }

    let host = url
        .host_str()
        .ok_or_else(|| {
            GetVeError::ConfigInvalid("recipe_catalog_url must include a host".to_string())
        })?
        .to_string();

    let client = {
        #[cfg(test)]
        {
            PinnedHttpClient::new(&[host], true, &BTreeMap::new())?.with_https_only(require_https)
        }
        #[cfg(not(test))]
        {
            let _ = require_https;
            PinnedHttpClient::new(&[host], true, &BTreeMap::new())?
        }
    }
    .with_timeouts(CATALOG_CONNECT_TIMEOUT, CATALOG_REQUEST_TIMEOUT);

    let resp = client.get_text_limited(&url, CATALOG_MAX_BYTES).await?;
    parse_catalog_json(&resp.body)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;
    use crate::config::parse_import_json;
    use crate::host::HostCapabilities;
    use crate::service::GetVeService;
    use crate::storage::XdgPaths;
    use crate::test_support::{MockResponse, MockServer};

    fn sample_catalog_json() -> &'static str {
        r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [
            {
              "id": "ripgrep",
              "name": "ripgrep",
              "description": "Fast recursive regex search tool",
              "category": "CLI",
              "tags": ["search", "rust", "grep"],
              "homepage": "https://github.com/BurntSushi/ripgrep",
              "app": {
                "schema_version": 1,
                "id": "ripgrep",
                "name": "ripgrep",
                "source_type": "git_forge",
                "source_url": "https://github.com/BurntSushi/ripgrep",
                "discovery": {
                  "forge_kind": "github",
                  "asset_regex": "x86_64-unknown-linux-musl\\.tar\\.gz$"
                },
                "package": {
                  "format": "tarball"
                }
              }
            },
            {
              "id": "demo-rpm",
              "name": "Demo RPM App",
              "description": "Desktop utility packaged as RPM",
              "category": "Utilities",
              "tags": ["desktop", "fedora"],
              "app": {
                "schema_version": 1,
                "id": "demo-rpm",
                "name": "Demo RPM App",
                "source_type": "git_forge",
                "source_url": "https://github.com/example/demo",
                "discovery": {
                  "asset_regex": "demo-.*x86_64\\.rpm$"
                },
                "package": {
                  "format": "rpm",
                  "installed_package_name": "demo"
                }
              }
            }
          ]
        }"#
    }

    fn test_service(tmp: &TempDir) -> GetVeService {
        let host = HostCapabilities {
            distro_name: "Fedora Linux".to_string(),
            has_dnf: true,
            has_zypper: false,
            has_rpm: true,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: true,
            has_sudo: true,
            has_pkexec: true,
        };
        GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), host)
    }

    #[tokio::test]
    async fn fetches_and_parses_catalog_from_mock_server() {
        let server = MockServer::start(|req| {
            if req.path == "/index.json" {
                MockResponse::json(200, sample_catalog_json())
            } else {
                MockResponse::text(404, "not found")
            }
        })
        .await;

        let index = fetch_catalog_url(&server.url("/index.json"), false)
            .await
            .expect("valid catalog fetch");
        assert_eq!(index.schema_version, CATALOG_SCHEMA_VERSION);
        assert_eq!(index.recipes.len(), 2);
        assert_eq!(index.recipes[0].id, "ripgrep");
        assert!(
            index.recipes[0]
                .app
                .verification
                .allowed_domains
                .contains(&"api.github.com".to_string())
        );

        let err = fetch_catalog_url(&server.url("/missing.json"), false)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::Http(_)));
    }

    #[tokio::test]
    async fn production_fetch_enforces_https_and_disabled_state() {
        let tmp = TempDir::new().unwrap();
        let service = test_service(&tmp);

        // Blank URL disables catalog without any network call.
        let mut settings = service.get_settings().unwrap();
        settings.recipe_catalog_url = String::new();
        service.save_settings(&settings).unwrap();
        let err = service.fetch_recipe_catalog().await.unwrap_err();
        assert!(matches!(err, GetVeError::CatalogDisabled));

        // Direct fetch_catalog_url with require_https=true rejects plain HTTP.
        let server = MockServer::start(|_| MockResponse::json(200, sample_catalog_json())).await;
        let err = fetch_catalog_url(&server.url("/index.json"), true)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));

        let err = fetch_catalog_url("http://example.org/index.json", true)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));
    }

    #[test]
    fn rejects_invalid_catalog_entries_hooks_and_download_dir() {
        // Unknown / executable hook field in embedded app
        let hook_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "evil",
            "name": "Evil",
            "app": {
              "schema_version": 1,
              "id": "evil",
              "name": "Evil",
              "source_type": "direct_url",
              "source_url": "https://example.org/evil.AppImage",
              "shell_hook": "rm -rf /",
              "package": { "format": "appimage" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(hook_json).is_err());

        // Local download_dir must be rejected
        let dl_dir_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "local",
            "name": "Local",
            "app": {
              "schema_version": 1,
              "id": "local",
              "name": "Local",
              "source_type": "direct_url",
              "source_url": "https://example.org/local.AppImage",
              "package": {
                "format": "appimage",
                "download_dir": "/tmp/custom"
              }
            }
          }]
        }"#;
        assert!(parse_catalog_json(dl_dir_json).is_err());

        // Wrong schema_version
        let bad_schema =
            r#"{"schema_version": 2, "generated_at": "2026-12-31T00:00:00Z", "recipes": []}"#;
        assert!(parse_catalog_json(bad_schema).is_err());

        // Duplicate recipe IDs
        let dup_ids = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T00:00:00Z",
          "recipes": [
            {
              "id": "dup",
              "name": "One",
              "app": {
                "schema_version": 1,
                "id": "dup",
                "name": "One",
                "source_type": "direct_url",
                "source_url": "https://example.org/a.AppImage",
                "package": { "format": "appimage" }
              }
            },
            {
              "id": "dup",
              "name": "Two",
              "app": {
                "schema_version": 1,
                "id": "dup",
                "name": "Two",
                "source_type": "direct_url",
                "source_url": "https://example.org/b.AppImage",
                "package": { "format": "appimage" }
              }
            }
          ]
        }"#;
        assert!(parse_catalog_json(dup_ids).is_err());

        // ID mismatch between catalog entry and embedded AppConfig
        let mismatch = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T00:00:00Z",
          "recipes": [{
            "id": "alpha",
            "name": "Alpha",
            "app": {
              "schema_version": 1,
              "id": "beta",
              "name": "Alpha",
              "source_type": "direct_url",
              "source_url": "https://example.org/a.AppImage",
              "package": { "format": "appimage" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(mismatch).is_err());

        // Invalid regex in embedded AppConfig
        let bad_regex = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T00:00:00Z",
          "recipes": [{
            "id": "badre",
            "name": "Bad Regex",
            "app": {
              "schema_version": 1,
              "id": "badre",
              "name": "Bad Regex",
              "source_type": "git_forge",
              "source_url": "https://github.com/example/bad",
              "discovery": { "asset_regex": "[unclosed" },
              "package": { "format": "tarball" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(bad_regex).is_err());
    }

    #[test]
    fn filters_catalog_recipes_locally() {
        let index = parse_catalog_json(sample_catalog_json()).unwrap();
        assert_eq!(catalog_categories(&index.recipes), vec!["CLI", "Utilities"]);

        let by_tag = filter_catalog_recipes(
            &index.recipes,
            &CatalogFilter {
                query: "rust grep".to_string(),
                category: None,
                format: None,
            },
        );
        assert_eq!(by_tag.len(), 1);
        assert_eq!(by_tag[0].id, "ripgrep");

        let by_format = filter_catalog_recipes(
            &index.recipes,
            &CatalogFilter {
                query: String::new(),
                category: None,
                format: Some(PackageFormat::Rpm),
            },
        );
        assert_eq!(by_format.len(), 1);
        assert_eq!(by_format[0].id, "demo-rpm");

        let by_category = filter_catalog_recipes(
            &index.recipes,
            &CatalogFilter {
                query: String::new(),
                category: Some("cli".to_string()),
                format: None,
            },
        );
        assert_eq!(by_category.len(), 1);
        assert_eq!(by_category[0].id, "ripgrep");
    }

    #[test]
    fn import_catalog_recipes_is_atomic_and_rejects_download_dir() {
        let tmp = TempDir::new().unwrap();
        let service = test_service(&tmp);
        let index = parse_catalog_json(sample_catalog_json()).unwrap();

        let apps: Vec<AppConfig> = index.recipes.into_iter().map(|r| r.app).collect();
        // Pre-seed second app so overwrite=false fails before saving the first app.
        service.add_app(apps[1].clone(), false).unwrap();
        let err = service.import_catalog_recipes(&apps, false).unwrap_err();
        assert!(matches!(err, GetVeError::DuplicateAppId(ref id) if id == "demo-rpm"));
        assert!(service.get_app("ripgrep").is_err());

        // Overwrite=true imports both.
        let imported = service.import_catalog_recipes(&apps, true).unwrap();
        assert_eq!(imported.len(), 2);
        assert!(service.get_app("ripgrep").is_ok());
        assert!(service.get_app("demo-rpm").is_ok());

        // Reject download_dir even if passed directly as AppConfig.
        let mut bad = apps[0].clone();
        bad.id = "with-dl".to_string();
        bad.package.download_dir = Some(PathBuf::from("/tmp/local-dir"));
        let err = service.import_catalog_recipes(&[bad], true).unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));
    }

    #[test]
    fn starter_template_recipes_pass_portable_validation() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let recipes_dir = repo_root.join("packaging/recipes-repo-template/recipes");
        for name in ["getve-rpm.getve.json", "ripgrep.getve.json"] {
            let path = recipes_dir.join(name);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let parsed = parse_import_json(&raw)
                .unwrap_or_else(|e| panic!("starter recipe {name} failed validation: {e}"));
            assert_eq!(parsed.len(), 1);
            assert!(
                parsed[0].package.download_dir.is_none(),
                "{name} must not set download_dir"
            );
        }
    }
}
