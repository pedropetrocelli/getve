use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use zbus::zvariant::Value;

use crate::error::{GetVeError, Result};
use crate::host::InstallCapability;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const MAX_LISTED_UPDATES: usize = 5;

/// Pure-data representation of an `org.freedesktop.Notifications` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopNotification {
    pub app_name: String,
    pub app_icon: String,
    pub summary: String,
    pub body: String,
    /// FreeDesktop urgency level: `0` = low, `1` = normal, `2` = critical.
    pub urgency: u8,
    pub category: String,
    pub desktop_entry: String,
    /// Timeout in milliseconds (`-1` lets the notification daemon decide).
    pub expire_timeout_ms: i32,
}

impl DesktopNotification {
    pub fn new(summary: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            app_name: "GetVe".to_string(),
            app_icon: "io.github.pedropetrocelli.getve".to_string(),
            summary: summary.into(),
            body: body.into(),
            urgency: 1,
            category: "software.update".to_string(),
            desktop_entry: "io.github.pedropetrocelli.getve".to_string(),
            expire_timeout_ms: -1,
        }
    }
}

/// Delivery state of a single update notice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpdateNoticeState {
    #[default]
    Available,
    VerifiedDownloaded,
    VerifiedReadyToInstall,
    AutoInstalled,
}

/// Information about a single newly available update to include in a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateNotice {
    pub app_id: String,
    pub app_name: String,
    pub previous_version: Option<String>,
    pub latest_version: String,
    pub capability: InstallCapability,
    pub state: UpdateNoticeState,
}

/// Result of attempting to notify the user about updates from a check run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum NotificationOutcome {
    NothingToNotify {
        skipped_already_notified: usize,
    },
    Sent {
        notification_id: u32,
        notified_apps: Vec<String>,
    },
    Failed {
        attempted_apps: Vec<String>,
        error: String,
    },
}

/// Abstraction over desktop notification delivery so unit tests never require D-Bus.
pub trait Notifier: Send + Sync {
    fn send<'a>(&'a self, notification: &'a DesktopNotification) -> BoxFuture<'a, Result<u32>>;
}

/// Sends notifications over the user's session D-Bus via `org.freedesktop.Notifications`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DbusNotifier;

impl Notifier for DbusNotifier {
    fn send<'a>(&'a self, notification: &'a DesktopNotification) -> BoxFuture<'a, Result<u32>> {
        Box::pin(async move {
            let connection = zbus::Connection::session().await.map_err(|err| {
                GetVeError::Notification(format!("failed to connect to session D-Bus: {err}"))
            })?;

            let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
            hints.insert("urgency", Value::U8(notification.urgency));
            hints.insert(
                "desktop-entry",
                Value::from(notification.desktop_entry.as_str()),
            );
            hints.insert("category", Value::from(notification.category.as_str()));

            let actions: Vec<&str> = Vec::new();
            let reply = connection
                .call_method(
                    Some("org.freedesktop.Notifications"),
                    "/org/freedesktop/Notifications",
                    Some("org.freedesktop.Notifications"),
                    "Notify",
                    &(
                        notification.app_name.as_str(),
                        0u32,
                        notification.app_icon.as_str(),
                        notification.summary.as_str(),
                        notification.body.as_str(),
                        actions,
                        hints,
                        notification.expire_timeout_ms,
                    ),
                )
                .await
                .map_err(|err| {
                    GetVeError::Notification(format!(
                        "org.freedesktop.Notifications.Notify call failed: {err}"
                    ))
                })?;

            let notification_id: u32 = reply.body().deserialize().map_err(|err| {
                GetVeError::Notification(format!("failed to parse notification ID reply: {err}"))
            })?;

            Ok(notification_id)
        })
    }
}

/// Escapes dynamic text for FreeDesktop notification body markup (Pango/HTML subset).
pub fn escape_markup(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats one or more pending update notices into a single grouped desktop notification.
pub fn build_update_notification(notices: &[UpdateNotice]) -> Option<DesktopNotification> {
    if notices.is_empty() {
        return None;
    }

    if notices.len() == 1 {
        let notice = &notices[0];
        let version_line = match notice.previous_version.as_deref() {
            Some(prev) => format!(
                "{} → {}",
                escape_markup(prev),
                escape_markup(&notice.latest_version)
            ),
            None => escape_markup(&notice.latest_version),
        };
        let is_download_only = matches!(notice.capability, InstallCapability::DownloadOnly { .. });
        let (summary, body) = match notice.state {
            UpdateNoticeState::Available => {
                let summary = format!("GetVe: Update available for {}", notice.app_name);
                let body = if is_download_only {
                    format!(
                        "{version_line} (Download Only)\nRun: getve download {}",
                        escape_markup(&notice.app_id)
                    )
                } else {
                    format!(
                        "{version_line}\nRun: getve install {}",
                        escape_markup(&notice.app_id)
                    )
                };
                (summary, body)
            }
            UpdateNoticeState::VerifiedReadyToInstall => {
                let summary = format!("GetVe: Verified update ready for {}", notice.app_name);
                let body = format!(
                    "{version_line} (Verified update downloaded — ready to install)\nRun: getve install {}",
                    escape_markup(&notice.app_id)
                );
                (summary, body)
            }
            UpdateNoticeState::VerifiedDownloaded => {
                let summary = format!("GetVe: Verified update downloaded for {}", notice.app_name);
                let body = if is_download_only {
                    format!("{version_line} (Download Only — downloaded &amp; verified)")
                } else {
                    format!(
                        "{version_line} (Downloaded &amp; verified)\nRun: getve install {}",
                        escape_markup(&notice.app_id)
                    )
                };
                (summary, body)
            }
            UpdateNoticeState::AutoInstalled => {
                let summary = format!("GetVe: Updated {}", notice.app_name);
                let body = format!("{version_line} (Automatically installed)");
                (summary, body)
            }
        };
        return Some(DesktopNotification::new(summary, body));
    }

    let summary = format!("GetVe: {} updates available", notices.len());
    let mut lines = Vec::with_capacity(notices.len().min(MAX_LISTED_UPDATES) + 2);
    for notice in notices.iter().take(MAX_LISTED_UPDATES) {
        let transition = match notice.previous_version.as_deref() {
            Some(prev) => format!(
                "{} → {}",
                escape_markup(prev),
                escape_markup(&notice.latest_version)
            ),
            None => escape_markup(&notice.latest_version),
        };
        let suffix = match notice.state {
            UpdateNoticeState::Available => {
                if matches!(notice.capability, InstallCapability::DownloadOnly { .. }) {
                    " (Download Only)"
                } else {
                    ""
                }
            }
            UpdateNoticeState::VerifiedReadyToInstall => " (Verified, ready to install)",
            UpdateNoticeState::VerifiedDownloaded => " (Downloaded &amp; verified)",
            UpdateNoticeState::AutoInstalled => " (Auto-installed)",
        };
        lines.push(format!(
            "• {}: {transition}{suffix}",
            escape_markup(&notice.app_name)
        ));
    }

    if notices.len() > MAX_LISTED_UPDATES {
        lines.push(format!("… and {} more", notices.len() - MAX_LISTED_UPDATES));
    }

    lines.push("Run `getve check` to inspect or `getve install &lt;id&gt;` to update.".to_string());

    Some(DesktopNotification::new(summary, lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(
        id: &str,
        name: &str,
        prev: Option<&str>,
        latest: &str,
        capability: InstallCapability,
    ) -> UpdateNotice {
        UpdateNotice {
            app_id: id.to_string(),
            app_name: name.to_string(),
            previous_version: prev.map(str::to_string),
            latest_version: latest.to_string(),
            capability,
            state: UpdateNoticeState::Available,
        }
    }

    #[test]
    fn empty_notices_returns_none() {
        assert!(build_update_notification(&[]).is_none());
    }

    #[test]
    fn single_installable_update_formatting() {
        let notif = build_update_notification(&[notice(
            "demo-app",
            "Demo App",
            Some("1.0.0"),
            "1.4.0",
            InstallCapability::InstallableRootless,
        )])
        .unwrap();

        assert_eq!(notif.summary, "GetVe: Update available for Demo App");
        assert_eq!(notif.body, "1.0.0 → 1.4.0\nRun: getve install demo-app");
        assert_eq!(notif.app_name, "GetVe");
        assert_eq!(notif.app_icon, "io.github.pedropetrocelli.getve");
        assert_eq!(notif.desktop_entry, "io.github.pedropetrocelli.getve");
        assert_eq!(notif.urgency, 1);
    }

    #[test]
    fn single_download_only_update_formatting() {
        let notif = build_update_notification(&[notice(
            "tracked-deb",
            "Tracked Deb",
            Some("2.0.0"),
            "2.1.0",
            InstallCapability::DownloadOnly {
                reason: "track_only".to_string(),
            },
        )])
        .unwrap();

        assert_eq!(notif.summary, "GetVe: Update available for Tracked Deb");
        assert_eq!(
            notif.body,
            "2.0.0 → 2.1.0 (Download Only)\nRun: getve download tracked-deb"
        );
    }

    #[test]
    fn multiple_updates_group_and_truncate_above_five() {
        let items: Vec<UpdateNotice> = (1..=7)
            .map(|i| {
                notice(
                    &format!("app-{i}"),
                    &format!("App {i}"),
                    Some("1.0"),
                    &format!("2.{i}"),
                    if i == 2 {
                        InstallCapability::DownloadOnly {
                            reason: "unsupported".to_string(),
                        }
                    } else {
                        InstallCapability::InstallableRootless
                    },
                )
            })
            .collect();

        let notif = build_update_notification(&items).unwrap();
        assert_eq!(notif.summary, "GetVe: 7 updates available");
        assert!(notif.body.contains("• App 1: 1.0 → 2.1"));
        assert!(notif.body.contains("• App 2: 1.0 → 2.2 (Download Only)"));
        assert!(notif.body.contains("• App 5: 1.0 → 2.5"));
        assert!(!notif.body.contains("App 6"));
        assert!(notif.body.contains("… and 2 more"));
        assert!(notif.body.contains("getve install &lt;id&gt;"));
    }

    #[test]
    fn escapes_markup_in_dynamic_fields() {
        let notif = build_update_notification(&[notice(
            "bad-app",
            "<script>&app",
            Some("1.0<b>"),
            "2.0&1",
            InstallCapability::InstallableRootless,
        )])
        .unwrap();

        // Summary is plain text per FreeDesktop Notifications spec.
        assert_eq!(notif.summary, "GetVe: Update available for <script>&app");
        // Body must escape &, <, >.
        assert!(notif.body.starts_with("1.0&lt;b&gt; → 2.0&amp;1\n"));
        assert!(!notif.body.contains("<b>"));

        let grouped = build_update_notification(&[
            notice(
                "a",
                "<A>&B",
                Some("1"),
                "2",
                InstallCapability::InstallableRootless,
            ),
            notice(
                "b",
                "C>D",
                None,
                "3<x>",
                InstallCapability::InstallableRootless,
            ),
        ])
        .unwrap();
        assert!(grouped.body.contains("• &lt;A&gt;&amp;B: 1 → 2"));
        assert!(grouped.body.contains("• C&gt;D: 3&lt;x&gt;"));
    }

    #[test]
    fn formats_verified_ready_downloaded_and_auto_installed_notifications() {
        let mut ready = notice(
            "rpm-app",
            "RPM App",
            Some("1.0.0"),
            "1.1.0",
            InstallCapability::InstallableRequiresElevation {
                manager: crate::host::NativePackageManager::Dnf,
            },
        );
        ready.state = UpdateNoticeState::VerifiedReadyToInstall;
        let notif = build_update_notification(&[ready.clone()]).unwrap();
        assert_eq!(notif.summary, "GetVe: Verified update ready for RPM App");
        assert!(
            notif
                .body
                .contains("1.0.0 → 1.1.0 (Verified update downloaded — ready to install)")
        );
        assert!(notif.body.contains("Run: getve install rpm-app"));

        let mut downloaded = notice(
            "dl-app",
            "DL App",
            Some("1.0.0"),
            "1.2.0",
            InstallCapability::DownloadOnly {
                reason: "track_only".to_string(),
            },
        );
        downloaded.state = UpdateNoticeState::VerifiedDownloaded;
        let notif = build_update_notification(&[downloaded.clone()]).unwrap();
        assert_eq!(
            notif.summary,
            "GetVe: Verified update downloaded for DL App"
        );
        assert!(
            notif
                .body
                .contains("Download Only — downloaded &amp; verified")
        );

        let mut installed = notice(
            "ai-app",
            "AI App",
            Some("2.0.0"),
            "2.1.0",
            InstallCapability::InstallableRootless,
        );
        installed.state = UpdateNoticeState::AutoInstalled;
        let notif = build_update_notification(&[installed.clone()]).unwrap();
        assert_eq!(notif.summary, "GetVe: Updated AI App");
        assert_eq!(notif.body, "2.0.0 → 2.1.0 (Automatically installed)");

        let multi = build_update_notification(&[ready, downloaded, installed]).unwrap();
        assert!(multi.body.contains("(Verified, ready to install)"));
        assert!(multi.body.contains("(Downloaded &amp; verified)"));
        assert!(multi.body.contains("(Auto-installed)"));
    }
}
