# GetVe Community Recipe Catalog

This repository hosts community-contributed, strictly declarative app recipes for [GetVe](https://github.com/pedropetrocelli/getve).

## Philosophy

- **Strictly on demand:** GetVe never pings or fetches this repository automatically. It only reads the static `index.json` file via `raw.githubusercontent.com` when a user explicitly clicks **Add from Repo** (or **Refresh**) in the GUI or runs `getve catalog search` / `getve catalog import`.
- **No executable code:** Every recipe is pure declarative JSON (`AppConfig` schema v1). Shell hooks, arbitrary commands, unknown fields, and machine-local `download_dir` paths are rejected by both CI and GetVe itself.
- **No vendor hardcoding in GetVe:** Community recipes live here so GetVe's Rust codebase stays completely vendor-agnostic.

## Repository Layout

```text
getve-recipes/
├── .github/workflows/validate-and-build-index.yml
├── scripts/build_index.py
├── recipes/
│   ├── getve-rpm.getve.json      # Portable GetVe AppConfig (required)
│   ├── getve-rpm.meta.json       # Optional catalog metadata (description, category, tags, homepage)
│   ├── ripgrep.getve.json
│   └── ripgrep.meta.json
└── index.json                    # Auto-generated static catalog index (do not edit manually)
```

## Contributing a Recipe

1. **Export a portable recipe** from GetVe (strips local paths like `download_dir` and default/empty fields):

   ```bash
   getve export <app-id> --portable -o recipes/<id>.getve.json
   ```

   Make sure the recipe's `"id"` matches the `<id>` filename prefix (lowercase ASCII letters, digits, `-`, and `_`).

2. **Optionally add catalog metadata** at `recipes/<id>.meta.json`:

   ```json
   {
     "description": "Short one-line description shown in the recipe browser",
     "category": "Utilities",
     "tags": ["cli", "search"],
     "homepage": "https://example.org/project"
   }
   ```

   Allowed keys in `.meta.json`: `description`, `category`, `tags`, `homepage`.

3. **Validate locally** before opening a pull request (uses only the Python 3 standard library):

   ```bash
   python3 scripts/build_index.py --check
   ```

   To preview the generated `index.json` without committing it:

   ```bash
   python3 scripts/build_index.py --output /tmp/index.json
   ```

4. **Open a Pull Request:** Do not commit edits to `index.json`. GitHub Actions validates every PR and automatically rebuilds and commits `index.json` when changes are merged into `main`.

## Validation Rules

Every `recipes/*.getve.json` must satisfy:

- Valid UTF-8 JSON object with `schema_version: 1`
- Non-empty `name`, valid slug `id` matching the filename `<id>.getve.json`
- Valid `source_type`: `git_forge`, `json_manifest`, `html_page`, `direct_url`, or `apt_repo`
- HTTPS `source_url` (and HTTPS `gpg_key_url` if specified)
- Valid `package.format`: `rpm`, `deb`, `arch_pkg`, `appimage`, `flatpak`, `tarball`, or `binary`
- Zero unknown fields (strictly matches GetVe's `AppConfig` schema)
- Zero `package.download_dir` (machine-local paths are forbidden)
- Valid Python/standard regex syntax for `asset_regex`, `link_regex`, `version_regex`, and `checksum_regex`
