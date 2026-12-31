#!/usr/bin/env python3
"""Validate GetVe community recipes and generate the static index.json catalog.

Uses only the Python 3 standard library (zero external dependencies).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = 1

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")

SOURCE_TYPES = {"git_forge", "json_manifest", "html_page", "direct_url"}
FORGE_KINDS = {"github", "gitlab", "gitea", "forgejo", "codeberg"}
SORT_BY_VALUES = {"semver_desc", "page_order", "lexicographical_desc"}
CHECKSUM_TYPES = {"none", "sha256", "sha512"}
PACKAGE_FORMATS = {"rpm", "deb", "arch_pkg", "appimage", "flatpak", "tarball", "binary"}

TOP_LEVEL_KEYS = {
    "schema_version",
    "id",
    "name",
    "source_type",
    "source_url",
    "custom_headers",
    "follow_redirects",
    "discovery",
    "verification",
    "package",
}
DISCOVERY_KEYS = {
    "forge_kind",
    "include_prereleases",
    "asset_regex",
    "link_css_selector",
    "link_regex",
    "version_css_selector",
    "version_regex",
    "version_capture_group",
    "version_jsonpath",
    "download_url_jsonpath",
    "json_filter",
    "release_notes_jsonpath",
    "sort_by",
}
VERIFICATION_KEYS = {
    "allowed_domains",
    "checksum_type",
    "checksum_jsonpath",
    "checksum_url_template",
    "checksum_regex",
    "gpg_key_url",
}
# Intentionally excludes `download_dir`: machine-local paths are forbidden in shared recipes.
PACKAGE_KEYS = {
    "format",
    "installed_package_name",
    "track_only",
}
META_KEYS = {
    "description",
    "category",
    "tags",
    "homepage",
}


class ValidationError(Exception):
    """Raised when a recipe or metadata file fails schema validation."""


def _check_unknown_keys(obj: dict[str, Any], allowed: set[str], ctx: str) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise ValidationError(f"{ctx}: unknown or disallowed field(s): {', '.join(extra)}")


def _validate_https_url(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{ctx}: must be a non-empty HTTPS URL string")
    parsed = urlparse(value.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValidationError(f"{ctx}: must use https:// scheme with a valid host (got {value!r})")
    return value.strip()


def _validate_optional_str(value: Any, ctx: str) -> None:
    if value is not None and not isinstance(value, str):
        raise ValidationError(f"{ctx}: must be a string")


def _validate_optional_regex(value: Any, ctx: str) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise ValidationError(f"{ctx}: regex must be a string")
    try:
        re.compile(value)
    except re.error as exc:
        raise ValidationError(f"{ctx}: invalid regex {value!r}: {exc}") from exc


def _validate_package_name(value: Any, ctx: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{ctx}: must be a non-empty string")
    if value.startswith("-"):
        raise ValidationError(f"{ctx}: must not start with '-'")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in "/\\" for ch in value):
        raise ValidationError(f"{ctx}: contains invalid characters")


def validate_recipe_app(data: Any, expected_id: str, path: Path) -> dict[str, Any]:
    ctx = str(path)
    if not isinstance(data, dict):
        raise ValidationError(f"{ctx}: root must be a JSON object")

    _check_unknown_keys(data, TOP_LEVEL_KEYS, ctx)

    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValidationError(
            f"{ctx}: schema_version must be {SCHEMA_VERSION} (got {data.get('schema_version')!r})"
        )

    recipe_id = data.get("id")
    if not isinstance(recipe_id, str) or not ID_RE.match(recipe_id):
        raise ValidationError(
            f"{ctx}: 'id' must match ^[a-z0-9][a-z0-9_-]{{0,127}}$ (got {recipe_id!r})"
        )
    if recipe_id != expected_id:
        raise ValidationError(
            f"{ctx}: 'id' ({recipe_id!r}) must match filename stem ({expected_id!r})"
        )

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError(f"{ctx}: 'name' must be a non-empty string")

    source_type = data.get("source_type")
    if source_type not in SOURCE_TYPES:
        raise ValidationError(
            f"{ctx}: 'source_type' must be one of {sorted(SOURCE_TYPES)} (got {source_type!r})"
        )

    _validate_https_url(data.get("source_url"), f"{ctx}.source_url")

    if "follow_redirects" in data and not isinstance(data["follow_redirects"], bool):
        raise ValidationError(f"{ctx}.follow_redirects: must be a boolean")

    custom_headers = data.get("custom_headers")
    if custom_headers is not None:
        if not isinstance(custom_headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in custom_headers.items()
        ):
            raise ValidationError(f"{ctx}.custom_headers: must be an object mapping string -> string")

    discovery = data.get("discovery")
    if discovery is not None:
        if not isinstance(discovery, dict):
            raise ValidationError(f"{ctx}.discovery: must be an object")
        _check_unknown_keys(discovery, DISCOVERY_KEYS, f"{ctx}.discovery")
        if "forge_kind" in discovery and discovery["forge_kind"] is not None:
            if discovery["forge_kind"] not in FORGE_KINDS:
                raise ValidationError(
                    f"{ctx}.discovery.forge_kind: must be one of {sorted(FORGE_KINDS)}"
                )
        if "include_prereleases" in discovery and not isinstance(
            discovery["include_prereleases"], bool
        ):
            raise ValidationError(f"{ctx}.discovery.include_prereleases: must be a boolean")
        if "sort_by" in discovery and discovery["sort_by"] not in SORT_BY_VALUES:
            raise ValidationError(
                f"{ctx}.discovery.sort_by: must be one of {sorted(SORT_BY_VALUES)}"
            )
        if "version_capture_group" in discovery:
            v = discovery["version_capture_group"]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValidationError(
                    f"{ctx}.discovery.version_capture_group: must be a non-negative integer"
                )
        for regex_key in ("asset_regex", "link_regex", "version_regex"):
            _validate_optional_regex(discovery.get(regex_key), f"{ctx}.discovery.{regex_key}")
        for str_key in (
            "link_css_selector",
            "version_css_selector",
            "version_jsonpath",
            "download_url_jsonpath",
            "json_filter",
            "release_notes_jsonpath",
        ):
            _validate_optional_str(discovery.get(str_key), f"{ctx}.discovery.{str_key}")

    verification = data.get("verification")
    if verification is not None:
        if not isinstance(verification, dict):
            raise ValidationError(f"{ctx}.verification: must be an object")
        _check_unknown_keys(verification, VERIFICATION_KEYS, f"{ctx}.verification")
        if "allowed_domains" in verification:
            domains = verification["allowed_domains"]
            if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
                raise ValidationError(f"{ctx}.verification.allowed_domains: must be a string array")
            for d in domains:
                stripped = d.strip()
                if not stripped or "/" in stripped or ":" in stripped or any(c.isspace() for c in stripped):
                    raise ValidationError(
                        f"{ctx}.verification.allowed_domains: invalid hostname {d!r}"
                    )
        if "checksum_type" in verification and verification["checksum_type"] not in CHECKSUM_TYPES:
            raise ValidationError(
                f"{ctx}.verification.checksum_type: must be one of {sorted(CHECKSUM_TYPES)}"
            )
        _validate_optional_regex(
            verification.get("checksum_regex"), f"{ctx}.verification.checksum_regex"
        )
        for str_key in ("checksum_jsonpath", "checksum_url_template"):
            _validate_optional_str(verification.get(str_key), f"{ctx}.verification.{str_key}")
        if verification.get("gpg_key_url") is not None:
            _validate_https_url(verification["gpg_key_url"], f"{ctx}.verification.gpg_key_url")

    package = data.get("package")
    if not isinstance(package, dict):
        raise ValidationError(f"{ctx}.package: required object is missing")
    if "download_dir" in package:
        raise ValidationError(
            f"{ctx}.package.download_dir: forbidden in community recipes (remove local paths)"
        )
    _check_unknown_keys(package, PACKAGE_KEYS, f"{ctx}.package")

    pkg_format = package.get("format")
    if pkg_format not in PACKAGE_FORMATS:
        raise ValidationError(
            f"{ctx}.package.format: must be one of {sorted(PACKAGE_FORMATS)} (got {pkg_format!r})"
        )
    _validate_package_name(
        package.get("installed_package_name"), f"{ctx}.package.installed_package_name"
    )
    if "track_only" in package and not isinstance(package["track_only"], bool):
        raise ValidationError(f"{ctx}.package.track_only: must be a boolean")

    return data


def validate_meta(meta_path: Path) -> dict[str, Any]:
    if not meta_path.exists():
        return {"description": "", "category": "", "tags": []}

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"{meta_path}: invalid JSON: {exc}") from exc

    if not isinstance(meta, dict):
        raise ValidationError(f"{meta_path}: root must be a JSON object")
    _check_unknown_keys(meta, META_KEYS, str(meta_path))

    result: dict[str, Any] = {
        "description": "",
        "category": "",
        "tags": [],
    }
    if "description" in meta:
        if not isinstance(meta["description"], str):
            raise ValidationError(f"{meta_path}.description: must be a string")
        result["description"] = meta["description"].strip()
    if "category" in meta:
        if not isinstance(meta["category"], str):
            raise ValidationError(f"{meta_path}.category: must be a string")
        result["category"] = meta["category"].strip()
    if "tags" in meta:
        tags = meta["tags"]
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise ValidationError(f"{meta_path}.tags: must be a string array")
        result["tags"] = [t.strip() for t in tags if t.strip()]
    if "homepage" in meta and meta["homepage"] is not None:
        result["homepage"] = _validate_https_url(meta["homepage"], f"{meta_path}.homepage")

    return result


def build_recipes(recipes_dir: Path) -> list[dict[str, Any]]:
    if not recipes_dir.is_dir():
        raise ValidationError(f"recipes directory not found: {recipes_dir}")

    recipe_files = sorted(recipes_dir.glob("*.getve.json"))
    seen_ids: set[str] = set()
    entries: list[dict[str, Any]] = []

    for path in recipe_files:
        expected_id = path.name[: -len(".getve.json")]
        if not ID_RE.match(expected_id):
            raise ValidationError(
                f"{path}: filename stem {expected_id!r} must match ^[a-z0-9][a-z0-9_-]{{0,127}}$"
            )
        if expected_id in seen_ids:
            raise ValidationError(f"{path}: duplicate recipe id {expected_id!r}")
        seen_ids.add(expected_id)

        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"{path}: invalid JSON: {exc}") from exc

        app = validate_recipe_app(raw, expected_id, path)
        meta = validate_meta(recipes_dir / f"{expected_id}.meta.json")

        entry: dict[str, Any] = {
            "id": expected_id,
            "name": app["name"].strip(),
            "description": meta["description"],
            "category": meta["category"],
            "tags": meta["tags"],
        }
        if "homepage" in meta:
            entry["homepage"] = meta["homepage"]
        entry["app"] = app
        entries.append(entry)

    # Also ensure there are no orphaned *.meta.json files without a matching recipe.
    for meta_path in sorted(recipes_dir.glob("*.meta.json")):
        meta_id = meta_path.name[: -len(".meta.json")]
        if meta_id not in seen_ids:
            raise ValidationError(
                f"{meta_path}: orphaned metadata file with no matching {meta_id}.getve.json"
            )

    entries.sort(key=lambda item: item["id"])
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate GetVe community recipes and generate index.json."
    )
    parser.add_argument(
        "--recipes-dir",
        type=Path,
        default=Path("recipes"),
        help="Directory containing *.getve.json files (default: recipes)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("index.json"),
        help="Output index.json path (default: index.json)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate recipes only without writing index.json",
    )
    parser.add_argument(
        "--update-if-changed",
        action="store_true",
        help="Skip rewriting index.json if recipes match the existing file (avoids timestamp churn)",
    )
    args = parser.parse_args(argv)

    try:
        recipes = build_recipes(args.recipes_dir)
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.check:
        print(f"Validated {len(recipes)} recipe(s) successfully.")
        return 0

    if args.update_if_changed and args.output.exists():
        try:
            existing = json.loads(args.output.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            existing = None
        if (
            isinstance(existing, dict)
            and existing.get("schema_version") == SCHEMA_VERSION
            and existing.get("recipes") == recipes
        ):
            print(f"index.json is already up to date ({len(recipes)} recipe(s)).")
            return 0

    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    index = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "recipes": recipes,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output} with {len(recipes)} recipe(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
