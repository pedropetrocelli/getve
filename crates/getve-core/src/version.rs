use std::cmp::Ordering;

use semver::Version;

use crate::config::SortBy;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Num(u64),
    Text(String),
}

impl Ord for Segment {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Text(_)) => Ordering::Greater,
            (Self::Text(_), Self::Num(_)) => Ordering::Less,
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Segment {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LenientVersion {
    core: Vec<Segment>,
    prerelease: Option<Vec<Segment>>,
}

impl LenientVersion {
    fn parse(raw: &str) -> Self {
        let trimmed = strip_version_prefix(raw.trim());
        let without_build = trimmed.split('+').next().unwrap_or(trimmed);

        let (core_str, pre_str) = split_prerelease(without_build);
        let core = parse_segments(core_str);
        let prerelease = pre_str.map(parse_segments);

        Self { core, prerelease }
    }
}

impl Ord for LenientVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let max_len = self.core.len().max(other.core.len());
        for i in 0..max_len {
            let a = self.core.get(i).unwrap_or(&Segment::Num(0));
            let b = other.core.get(i).unwrap_or(&Segment::Num(0));
            let ord = a.cmp(b);
            if ord != Ordering::Equal {
                return ord;
            }
        }

        match (&self.prerelease, &other.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => {
                let len = a.len().max(b.len());
                for i in 0..len {
                    match (a.get(i), b.get(i)) {
                        (Some(sa), Some(sb)) => {
                            let ord = sa.cmp(sb);
                            if ord != Ordering::Equal {
                                return ord;
                            }
                        }
                        (Some(_), None) => return Ordering::Greater,
                        (None, Some(_)) => return Ordering::Less,
                        (None, None) => break,
                    }
                }
                Ordering::Equal
            }
        }
    }
}

impl PartialOrd for LenientVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn strip_version_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return rest;
    }
    trimmed
}

fn split_prerelease(s: &str) -> (&str, Option<&str>) {
    if let Some((core, pre)) = s.split_once('-') {
        return (core, Some(pre));
    }
    if let Some((core, pre)) = s.split_once('~') {
        return (core, Some(pre));
    }
    (s, None)
}

fn parse_segments(s: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    for part in s.split(['.', '-', '_', '~']) {
        if part.is_empty() {
            continue;
        }
        // Split mixed tokens like "rc1" or "beta2" into ["rc", 1].
        let mut chars = part.chars().peekable();
        while let Some(&ch) = chars.peek() {
            if ch.is_ascii_digit() {
                let mut num = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_digit() {
                        num.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if let Ok(n) = num.parse::<u64>() {
                    out.push(Segment::Num(n));
                } else {
                    out.push(Segment::Text(num));
                }
            } else {
                let mut text = String::new();
                while let Some(&c) = chars.peek() {
                    if !c.is_ascii_digit() {
                        text.push(c.to_ascii_lowercase());
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push(Segment::Text(text));
            }
        }
    }
    out
}

/// Compares two version strings using SemVer when valid, falling back to a
/// lenient numeric/prerelease version comparator for 2-part, 4-part, and date versions.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let na = strip_version_prefix(a);
    let nb = strip_version_prefix(b);

    if let (Ok(va), Ok(vb)) = (Version::parse(na), Version::parse(nb)) {
        return va.cmp(&vb);
    }

    LenientVersion::parse(na).cmp(&LenientVersion::parse(nb))
}

/// Compares two Debian version strings (`[epoch:]upstream_version[-debian_revision]`)
/// following Debian Policy §5.6.12 (`dpkg --compare-versions`).
///
/// - Optional numeric `epoch:` prefix is compared first (default `0`).
/// - Remaining string splits on the last `-` into `upstream` and `revision`.
/// - Within each part, non-digit and digit runs alternate; `~` sorts before everything
///   (including end-of-string), ASCII letters sort before punctuation, and digit runs
///   are compared numerically without fixed-width integer overflow.
pub fn compare_debian_versions(a: &str, b: &str) -> Ordering {
    let (epoch_a, rest_a) = split_debian_epoch(a.trim());
    let (epoch_b, rest_b) = split_debian_epoch(b.trim());

    let epoch_ord = compare_numeric_str(epoch_a, epoch_b);
    if epoch_ord != Ordering::Equal {
        return epoch_ord;
    }

    let (up_a, rev_a) = split_debian_revision(rest_a);
    let (up_b, rev_b) = split_debian_revision(rest_b);

    let up_ord = compare_debian_part(up_a, up_b);
    if up_ord != Ordering::Equal {
        return up_ord;
    }

    compare_debian_part(rev_a, rev_b)
}

fn split_debian_epoch(s: &str) -> (&str, &str) {
    if let Some((epoch, rest)) = s.split_once(':')
        && !epoch.is_empty()
        && epoch.bytes().all(|b| b.is_ascii_digit())
    {
        return (epoch, rest);
    }
    ("0", s)
}

fn split_debian_revision(s: &str) -> (&str, &str) {
    match s.rsplit_once('-') {
        Some((up, rev)) => (up, rev),
        None => (s, ""),
    }
}

fn debian_char_order(b: Option<u8>) -> i32 {
    match b {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

fn compare_numeric_str(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn compare_debian_part(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut ia = 0;
    let mut ib = 0;

    while ia < ab.len() || ib < bb.len() {
        // 1. Compare leading non-digit runs character by character.
        let mut na = ia;
        while na < ab.len() && !ab[na].is_ascii_digit() {
            na += 1;
        }
        let mut nb = ib;
        while nb < bb.len() && !bb[nb].is_ascii_digit() {
            nb += 1;
        }

        let sa = &ab[ia..na];
        let sb = &bb[ib..nb];
        let max_non_digit = sa.len().max(sb.len());
        for k in 0..max_non_digit {
            let oa = debian_char_order(sa.get(k).copied());
            let ob = debian_char_order(sb.get(k).copied());
            if oa != ob {
                return oa.cmp(&ob);
            }
        }
        ia = na;
        ib = nb;

        // 2. Compare leading ASCII digit runs numerically (empty run = 0).
        let mut da = ia;
        while da < ab.len() && ab[da].is_ascii_digit() {
            da += 1;
        }
        let mut db = ib;
        while db < bb.len() && bb[db].is_ascii_digit() {
            db += 1;
        }

        let num_a = std::str::from_utf8(&ab[ia..da]).unwrap_or("");
        let num_b = std::str::from_utf8(&bb[ib..db]).unwrap_or("");
        let num_ord = compare_numeric_str(num_a, num_b);
        if num_ord != Ordering::Equal {
            return num_ord;
        }
        ia = da;
        ib = db;
    }

    Ordering::Equal
}

/// Normalizes a native package manager version string (e.g. `1:2.3.4-1` from dpkg
/// or `2.3.4-1` from pacman) against an upstream version string so distro packaging
/// epochs and revisions do not cause false update alerts.
pub fn normalize_native_version(installed: &str, upstream: &str) -> String {
    let mut s = installed.trim();
    let upstream_clean = strip_version_prefix(upstream.trim());

    // Strip epoch prefix like "1:" if upstream has no epoch.
    if !upstream_clean.contains(':')
        && let Some((epoch, rest)) = s.split_once(':')
        && !epoch.is_empty()
        && epoch.chars().all(|c| c.is_ascii_digit())
    {
        s = rest;
    }

    // Strip package revision like "-1", "-1.fc45", "-0ubuntu1" when upstream has no hyphen.
    if !upstream_clean.contains('-')
        && let Some((base, rev)) = s.split_once('-')
        && !base.is_empty()
        && rev.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        s = base;
    }

    s.to_string()
}

/// Returns true if `candidate` is strictly newer than `installed`.
pub fn is_newer(candidate: &str, installed: &str) -> bool {
    let normalized_installed = normalize_native_version(installed, candidate);
    compare_versions(candidate, &normalized_installed) == Ordering::Greater
}

/// Sorts candidates according to `SortBy`.
pub fn sort_candidates<T, F>(items: &mut [T], sort_by: SortBy, version_of: F)
where
    F: Fn(&T) -> &str,
{
    match sort_by {
        SortBy::PageOrder => {}
        SortBy::SemverDesc => {
            items.sort_by(|a, b| compare_versions(version_of(b), version_of(a)));
        }
        SortBy::LexicographicalDesc => {
            items.sort_by(|a, b| version_of(b).cmp(version_of(a)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_and_prefixed_versions() {
        assert_eq!(compare_versions("v1.2.10", "1.2.2"), Ordering::Greater);
        assert_eq!(compare_versions("v2.0.0", "2.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.2.3", "1.2.3-beta.1"), Ordering::Greater);
        assert_eq!(
            compare_versions("1.2.3-rc.1", "1.2.3-beta.2"),
            Ordering::Greater
        );
    }

    #[test]
    fn compares_non_strict_versions() {
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.2.3.10", "1.2.3.2"), Ordering::Greater);
        assert_eq!(
            compare_versions("2026.12.30", "2026.3.5"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("1.5-rc2", "1.5-rc10"), Ordering::Less);
    }

    #[test]
    fn normalizes_distro_package_versions() {
        assert!(!is_newer("1.2.3", "1.2.3-1"));
        assert!(!is_newer("1.2.3", "1:1.2.3-0ubuntu1"));
        assert!(is_newer("1.2.4", "1.2.3-1"));
        assert!(is_newer("1.2.3", "1.2.3-rc1"));
    }

    #[test]
    fn sorts_by_all_modes() {
        let mut versions = vec!["1.2.0", "1.10.0", "1.3.0"];
        sort_candidates(&mut versions, SortBy::PageOrder, |v| v);
        assert_eq!(versions, vec!["1.2.0", "1.10.0", "1.3.0"]);

        sort_candidates(&mut versions, SortBy::SemverDesc, |v| v);
        assert_eq!(versions, vec!["1.10.0", "1.3.0", "1.2.0"]);

        sort_candidates(&mut versions, SortBy::LexicographicalDesc, |v| v);
        assert_eq!(versions, vec!["1.3.0", "1.2.0", "1.10.0"]);
    }

    #[test]
    fn compares_debian_versions_with_epochs_revisions_and_tildes() {
        assert_eq!(
            compare_debian_versions("1:1.0.0-1", "2.9.9-1"),
            Ordering::Greater
        );
        assert_eq!(
            compare_debian_versions("1.2.10-1", "1.2.2-1"),
            Ordering::Greater
        );
        assert_eq!(
            compare_debian_versions("1.2.3-2", "1.2.3-1"),
            Ordering::Greater
        );
        assert_eq!(
            compare_debian_versions("1.2.3-10", "1.2.3-2"),
            Ordering::Greater
        );
        assert_eq!(
            compare_debian_versions("1.2.3-1ubuntu2", "1.2.3-1ubuntu1"),
            Ordering::Greater
        );
        assert_eq!(
            compare_debian_versions("1.0~rc1-1", "1.0-1"),
            Ordering::Less
        );
        assert_eq!(
            compare_debian_versions("1.0~beta2", "1.0~rc1"),
            Ordering::Less
        );
        assert_eq!(compare_debian_versions("1.0~", "1.0"), Ordering::Less);
        assert_eq!(
            compare_debian_versions("1.0+git20260102", "1.0+git20260101"),
            Ordering::Greater
        );
        assert_eq!(
            compare_debian_versions("1.0+dfsg1", "1.0"),
            Ordering::Greater
        );
        assert_eq!(compare_debian_versions("0:1.2.3", "1.2.3"), Ordering::Equal);
    }
}
