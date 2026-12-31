use thiserror::Error;

pub type Result<T> = std::result::Result<T, GetVeError>;

#[derive(Debug, Error)]
pub enum GetVeError {
    #[error("invalid configuration: {0}")]
    ConfigInvalid(String),

    #[error("recipe catalog is disabled (configure a catalog URL in Settings)")]
    CatalogDisabled,

    #[error("app '{0}' not found")]
    AppNotFound(String),

    #[error("app with id '{0}' already exists")]
    DuplicateAppId(String),

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("invalid URL: {0}")]
    UrlParse(#[from] url::ParseError),

    #[error("domain pinning blocked host '{host}' (allowed: {allowed:?})")]
    DomainPinViolation { host: String, allowed: Vec<String> },

    #[error("redirect to '{target}' is disallowed because follow_redirects is false")]
    RedirectDisallowed { target: String },

    #[error("invalid HTTP header '{name}': {reason}")]
    InvalidHeader { name: String, reason: String },

    #[error("{provider} extraction failed: {reason}")]
    ExtractionFailed {
        provider: &'static str,
        reason: String,
    },

    #[error("invalid regex '{pattern}': {source}")]
    RegexInvalid {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("invalid CSS selector '{selector}': {reason}")]
    CssSelectorInvalid { selector: String, reason: String },

    #[error("invalid JSONPath '{path}': {reason}")]
    JsonPathInvalid { path: String, reason: String },

    #[error("invalid JSON filter expression: {0}")]
    JsonFilterInvalid(String),

    #[error("{algorithm} checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch {
        algorithm: String,
        expected: String,
        actual: String,
    },

    #[error("checksum unavailable: {0}")]
    ChecksumUnavailable(String),

    #[error("package format '{format}' cannot be installed on host '{host}' (download only)")]
    UnsupportedInstallFormat { format: String, host: String },

    #[error("app '{0}' is configured as track_only and cannot be installed")]
    TrackOnlyApp(String),

    #[error("unsafe archive entry path rejected: {0}")]
    UnsafeArchivePath(String),

    #[error("installer command '{command}' failed (status: {status:?}): {stderr}")]
    InstallerFailed {
        command: String,
        status: Option<i32>,
        stderr: String,
    },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("desktop notification failed: {0}")]
    Notification(String),

    #[error("systemd timer error: {0}")]
    Systemd(String),

    #[error("autostart configuration error: {0}")]
    Autostart(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
