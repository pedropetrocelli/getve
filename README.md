&lt;p align=&quot;center&quot;&gt;
  &lt;img src=&quot;packaging/desktop/getve.svg&quot; alt=&quot;GetVe logo&quot; width=&quot;96&quot; /&gt;
&lt;/p&gt;

&lt;h1 align=&quot;center&quot;&gt;GetVe&lt;/h1&gt;

&lt;p align=&quot;center&quot;&gt;
  &lt;strong&gt;Obtainium-inspired, distro-agnostic Linux application updater — 100% free, local-first, and under your control.&lt;/strong&gt;
&lt;/p&gt;

&lt;p align=&quot;center&quot;&gt;
  &lt;a href=&quot;LICENSE&quot;&gt;&lt;img alt=&quot;License: GPL-3.0&quot; src=&quot;https://img.shields.io/badge/license-GPL--3.0-10B981.svg&quot; /&gt;&lt;/a&gt;
  &lt;a href=&quot;https://github.com/pedropetrocelli/getve/releases&quot;&gt;&lt;img alt=&quot;GitHub Releases&quot; src=&quot;https://img.shields.io/github/v/release/pedropetrocelli/getve?color=10B981&quot; /&gt;&lt;/a&gt;
  &lt;a href=&quot;https://github.com/pedropetrocelli/getve-recipes&quot;&gt;&lt;img alt=&quot;Community Recipes&quot; src=&quot;https://img.shields.io/badge/recipes-244%2B%20verified-091315.svg&quot; /&gt;&lt;/a&gt;
&lt;/p&gt;

---

Many great Linux apps are published directly on GitHub, GitLab, Codeberg, or vendor websites as `.AppImage`, `.rpm`, `.deb`, `.pkg.tar.zst`, `.tar.*`, or `.flatpak` files—without an official distribution repository.

**GetVe** (*Get Version*) brings the philosophy of Android's **Obtainium** to **Linux as a whole, completely distro-agnostic**. Instead of manually checking websites for new releases—or handing control of your software to a centralized third-party store—you point GetVe directly at the upstream sources you trust. GetVe checks for updates locally, verifies cryptographic checksums, and lets you download or install on your own terms via a lightweight native desktop app (`getve-gui`) or CLI (`getve`).

## Private, Local, and Built for Your Control

| Pillar | How GetVe Protects You |
|---|---|
| **100% Local & Private** | Zero telemetry, zero analytics, zero accounts, zero cloud backend, zero ads or paywalls. Your apps and settings live strictly on your machine (`~/.config/getve/` and `~/.local/share/getve/`). Even the optional community recipe catalog is **strictly on-demand**—GetVe never contacts it at startup or during background checks unless you explicitly click **From Repo** or **Refresh**. |
| **Zero Executable Hooks** | Every app source and shareable recipe is pure, strictly validated declarative JSON (`git_forge`, `json_manifest`, `html_page`, or `direct_url`). Recipes can **never** contain or execute arbitrary shell commands. |
| **Hardened Downloads & Verification** | **HTTPS-only** with per-hop `allowed_domains` redirect pinning, bounded download sizes, streaming archive extraction, and **SHA-256 / SHA-512** checksum verification before install—plus commit-time `O_NOFOLLOW`, ownership, and hash re-verification immediately before any elevated install. |
| **Mandatory Root Confirmation** | Native system packages (`.rpm`, `.deb`, `.pkg.tar.zst`) **always** show the target version, source URL, verification status, and exact command, and require your explicit confirmation and password (`pkexec` in the GUI, `[y/N]` + `sudo` in the CLI). Background checks never elevate privileges. |
| **Strict Store Non-Interference** | GetVe tracks **only** the apps you explicitly add. It never scans, locks, wraps, or conflicts with KDE Discover, GNOME Software, `dnf`, `apt`, `pacman`, `zypper`, or `fwupd`. |
| **Full Distro Agnosticism** | Track and download **any** package format on **any** Linux distribution (**Track vs. Install decoupling**). Formats native to your host distro (plus rootless `.AppImage`, `.tar.*`, and user `.flatpak` bundles) install seamlessly; other formats remain available as **Download Only**. |

## Key Features

- **Native Rust + Slint Desktop GUI & CLI:** Fast, low-memory desktop interface (`getve-gui`) with Dark/Light/System themes, a 4-state system tray icon, optional autostart, desktop notifications, and a full-featured CLI (`getve`).
- **Four Declarative Source Providers:** Track releases from GitHub/GitLab/Codeberg (`git_forge`), JSON APIs (`json_manifest`), vendor download pages (`html_page`), or direct links (`direct_url`).
- **Optional On-Demand Community Catalog:** Browse and import 244+ verified recipes from [`pedropetrocelli/getve-recipes`](https://github.com/pedropetrocelli/getve-recipes) whenever you click **From Repo**—or disable/point it to your own static `index.json`.
- **Release Notes, Pause & Skip:** Preview upstream release notes before upgrading, pause updates per app, or skip a specific version.
- **User-Space Restore Points & Rollback:** Automatically retains previous versions of `.AppImage` and tarball installs so you can roll back cleanly (`getve rollback <app-id>` or one click in the GUI).
- **Portable Configs & Full Backups:** Export single recipes to share safely (stripped of local paths), or export/import a full settings + app backup when migrating machines (with automation safely reset to Off on import).

## Installation

Download the latest release package and `SHA256SUMS` from [GitHub Releases](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Fpedropetrocelli%2Fgetve%2Freleases):

```bash
# Optional: verify your download first
sha256sum -c --ignore-missing SHA256SUMS
```

| Distribution / Format | Install Command |
|---|---|
| **Fedora / RHEL (`.rpm`)** | `sudo dnf install ./getve-*.rpm` |
| **Debian / Ubuntu (`.deb`)** | `sudo apt install ./getve_*.deb` |
| **Arch Linux (`.pkg.tar.zst`)** | `sudo pacman -U ./getve-*.pkg.tar.zst` |
| **Any Linux Distro (`.AppImage`)** | `chmod +x GetVe-*.AppImage && ./GetVe-*.AppImage` *(launch GUI with `--gui`)* |

### Building from Source

Requires a recent Rust toolchain (`cargo` / `rustc`):

```bash
git clone https://github.com/pedropetrocelli/getve.git
cd getve
cargo build --release --workspace
```

## Quick CLI Reference

```bash
getve list                              # List tracked applications
getve check                             # Check all tracked apps for updates
getve check --notify                    # Headless check with desktop notifications
getve install <app-id>                  # Download, verify, and install an update
getve rollback <app-id>                 # Roll back a user-space AppImage/tarball install
getve backup export getve-backup.json   # Export settings and tracked apps
getve-gui                               # Launch the desktop application
```

## Licensing

GetVe is **100% free and open-source software forever**:

- **Distributed GUI binaries (`getve-gui`, `.rpm`, `.deb`, `.pkg.tar.zst`, `.AppImage`):** Licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**, due to the Slint GUI toolkit.
- **Core engine (`getve-core`) and CLI (`getve-cli`) source code:** Licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**.

See [LICENSE](https://www.google.com/search?q=LICENSE) for the full GNU General Public License v3.0 text.
