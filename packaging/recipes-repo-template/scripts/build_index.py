#!/usr/bin/env python3
"""Validate GetVe community recipes and generate the static index.json catalog.

Uses only the Python 3 standard library (zero external dependencies).
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = 1
MAX_INDEX_BYTES = 16 * 1024 * 1024  # 16 MiB

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")

SOURCE_TYPES = {"git_forge", "json_manifest", "html_page", "direct_url", "apt_repo"}
FORGE_KINDS = {"github", "gitlab", "gitea", "forgejo", "codeberg"}
SORT_BY_VALUES = {"semver_desc", "page_order", "lexicographical_desc"}
CHECKSUM_TYPES = {"none", "sha256", "sha512"}
PACKAGE_FORMATS = {"rpm", "deb", "arch_pkg", "appimage", "flatpak", "tarball", "binary"}

# Intentionally excludes `custom_headers`: forbidden in community recipes.
TOP_LEVEL_KEYS = {
    "schema_version",
    "id",
    "name",
    "source_type",
    "source_url",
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
    "apt_package_name",
    "apt_architecture",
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
    "known_appimage_paths",
}


class ValidationError(Exception):
    """Raised when a recipe or metadata file fails schema validation."""


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValidationError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _reject_control_chars(value: Any, ctx: str) -> None:
    if isinstance(value, str):
        for ch in value:
            cat = unicodedata.category(ch)
            if cat.startswith("C"):
                raise ValidationError(
                    f"{ctx}: disallowed Unicode control/bidi character U+{ord(ch):04X} (category {cat})"
                )
    elif isinstance(value, dict):
        for k, v in value.items():
            _reject_control_chars(k, f"{ctx}.<key>")
            _reject_control_chars(v, f"{ctx}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _reject_control_chars(item, f"{ctx}[{idx}]")


def _load_json_strict(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except ValidationError as exc:
        raise ValidationError(f"{path}: {exc}") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"{path}: invalid JSON: {exc}") from exc
    _reject_control_chars(data, str(path))
    return data


def _check_unknown_keys(obj: dict[str, Any], allowed: set[str], ctx: str) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise ValidationError(f"{ctx}: unknown or disallowed field(s): {', '.join(extra)}")


def _validate_public_hostname(raw_host: str, ctx: str) -> str:
    host = raw_host.strip()
    if not host or "/" in host or any(c.isspace() for c in host):
        raise ValidationError(f"{ctx}: invalid hostname {raw_host!r}")
    normalized = host.lower().rstrip(".")
    if not normalized or ".." in normalized or normalized.startswith("."):
        raise ValidationError(f"{ctx}: invalid hostname {raw_host!r}")
    if normalized == "localhost" or normalized.endswith(".localhost"):
        raise ValidationError(f"{ctx}: localhost is forbidden (got {raw_host!r})")
    ip_candidate = normalized.strip("[]")
    try:
        ipaddress.ip_address(ip_candidate)
    except ValueError:
        pass
    else:
        raise ValidationError(f"{ctx}: IP address literals are forbidden (got {raw_host!r})")
    if ":" in normalized or "[" in normalized or "]" in normalized:
        raise ValidationError(f"{ctx}: invalid hostname {raw_host!r}")
    labels = normalized.split(".")
    if len(labels) < 2 or all(
        lbl.isdigit() or lbl.startswith(("0x", "0X")) for lbl in labels
    ):
        raise ValidationError(
            f"{ctx}: hostname must be a public domain name (got {raw_host!r})"
        )
    return normalized


def _validate_https_url(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{ctx}: must be a non-empty HTTPS URL string")
    stripped = value.strip()
    parsed = urlparse(stripped)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ValidationError(f"{ctx}: must use https:// scheme with a valid host (got {value!r})")
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError(f"{ctx}: URL must not contain userinfo credentials")
    _validate_public_hostname(parsed.hostname, ctx)
    return stripped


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


def _validate_apt_architecture(value: Any, ctx: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not (1 <= len(value) <= 64):
        raise ValidationError(f"{ctx}: must be a 1..=64 character string")
    if not all(ch.isascii() and (ch.isalnum() or ch in "-_") for ch in value):
        raise ValidationError(
            f"{ctx}: may only contain ASCII letters, digits, '-' and '_' (got {value!r})"
        )


def _validate_known_appimage_path(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValidationError(f"{ctx}: must be a non-empty string with no surrounding whitespace")
    if "\0" in value or "\\" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError(f"{ctx}: contains illegal characters (got {value!r})")
    if not value.startswith("~/"):
        raise ValidationError(f"{ctx}: must start with '~/' (got {value!r})")
    if ".." in value:
        raise ValidationError(f"{ctx}: must not contain '..' (got {value!r})")
    if not value.endswith(".AppImage"):
        raise ValidationError(f"{ctx}: must end with '.AppImage' (got {value!r})")
    rel = value[2:]
    segments = rel.split("/")
    if not segments or any(seg == "" or seg in (".", "..") for seg in segments):
        raise ValidationError(f"{ctx}: contains empty or invalid path segments (got {value!r})")
    filename = segments[-1]
    if filename.startswith(".") or filename == ".AppImage":
        raise ValidationError(f"{ctx}: must not reference a hidden dotfile (got {value!r})")
    first = segments[0]
    if first in (".ssh", ".gnupg"):
        raise ValidationError(f"{ctx}: must not reference '~/{first}' (got {value!r})")
    if len(segments) >= 2 and first == ".local" and segments[1] == "bin":
        raise ValidationError(f"{ctx}: must not reference '~/.local/bin' (got {value!r})")
    if len(segments) >= 2 and first == ".config" and segments[1] in ("autostart", "systemd"):
        raise ValidationError(
            f"{ctx}: must not reference '~/.config/{segments[1]}' (got {value!r})"
        )
    return value


def validate_recipe_app(data: Any, expected_id: str, path: Path) -> dict[str, Any]:
    ctx = str(path)
    if not isinstance(data, dict):
        raise ValidationError(f"{ctx}: root must be a JSON object")

    if "custom_headers" in data:
        raise ValidationError(
            f"{ctx}.custom_headers: forbidden in community recipes"
        )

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

    source_url = _validate_https_url(data.get("source_url"), f"{ctx}.source_url")
    source_host = _validate_public_hostname(
        urlparse(source_url).hostname or "", f"{ctx}.source_url"
    )

    if "follow_redirects" in data and not isinstance(data["follow_redirects"], bool):
        raise ValidationError(f"{ctx}.follow_redirects: must be a boolean")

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
        _validate_package_name(
            discovery.get("apt_package_name"), f"{ctx}.discovery.apt_package_name"
        )
        _validate_apt_architecture(
            discovery.get("apt_architecture"), f"{ctx}.discovery.apt_architecture"
        )

    if source_type == "apt_repo":
        if not isinstance(discovery, dict) or not discovery.get("apt_package_name"):
            raise ValidationError(
                f"{ctx}.discovery.apt_package_name: required when source_type is 'apt_repo'"
            )

    verification = data.get("verification")
    if not isinstance(verification, dict):
        raise ValidationError(
            f"{ctx}.verification: required object with allowed_domains containing {source_host!r}"
        )
    _check_unknown_keys(verification, VERIFICATION_KEYS, f"{ctx}.verification")
    domains = verification.get("allowed_domains")
    if not isinstance(domains, list) or not domains or not all(isinstance(d, str) for d in domains):
        raise ValidationError(
            f"{ctx}.verification.allowed_domains: must be a non-empty string array containing {source_host!r}"
        )
    normalized_domains: set[str] = set()
    for d in domains:
        normalized_domains.add(
            _validate_public_hostname(d, f"{ctx}.verification.allowed_domains")
        )
    if source_host not in normalized_domains:
        raise ValidationError(
            f"{ctx}.verification.allowed_domains: must include source_url host {source_host!r}"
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

    meta = _load_json_strict(meta_path)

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
    if "known_appimage_paths" in meta and meta["known_appimage_paths"] is not None:
        raw_paths = meta["known_appimage_paths"]
        if not isinstance(raw_paths, list):
            raise ValidationError(f"{meta_path}.known_appimage_paths: must be a string array")
        validated_paths: list[str] = []
        for idx, p in enumerate(raw_paths):
            valid = _validate_known_appimage_path(p, f"{meta_path}.known_appimage_paths[{idx}]")
            if valid not in validated_paths:
                validated_paths.append(valid)
        if validated_paths:
            result["known_appimage_paths"] = validated_paths

    return result


def build_recipes(recipes_dir: Path) -> list[dict[str, Any]]:
    if not recipes_dir.is_dir():
        raise ValidationError(f"recipes directory not found: {recipes_dir}")

    recipe_files = sorted(recipes_dir.glob("*.getve.json"))
    seen_ids: set[str] = set()
    seen_known_appimage_paths: dict[str, str] = {}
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

        raw = _load_json_strict(path)
        app = validate_recipe_app(raw, expected_id, path)
        meta_path = recipes_dir / f"{expected_id}.meta.json"
        meta = validate_meta(meta_path)

        for kp in meta.get("known_appimage_paths", []):
            norm_kp = kp.lower()
            if norm_kp in seen_known_appimage_paths:
                owner = seen_known_appimage_paths[norm_kp]
                raise ValidationError(
                    f"{meta_path}: duplicate known_appimage_paths entry {kp!r} "
                    f"(already claimed by recipe {owner!r})"
                )
            seen_known_appimage_paths[norm_kp] = expected_id

        entry: dict[str, Any] = {
            "id": expected_id,
            "name": app["name"].strip(),
            "description": meta["description"],
            "category": meta["category"],
            "tags": meta["tags"],
        }
        if "homepage" in meta:
            entry["homepage"] = meta["homepage"]
        installed_pkg = app["package"].get("installed_package_name")
        if isinstance(installed_pkg, str) and installed_pkg.strip():
            entry["installed_package_name"] = installed_pkg.strip()
        if "known_appimage_paths" in meta:
            entry["known_appimage_paths"] = meta["known_appimage_paths"]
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


def serialize_index(recipes: list[dict[str, Any]], generated_at: str) -> str:
    index = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "recipes": recipes,
    }
    serialized = json.dumps(index, indent=2) + "\n"
    size_bytes = len(serialized.encode("utf-8"))
    if size_bytes >= MAX_INDEX_BYTES:
        raise ValidationError(
            f"generated index.json size ({size_bytes} bytes) must be below "
            f"16 MiB ({MAX_INDEX_BYTES} bytes)"
        )
    return serialized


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

    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        recipes = build_recipes(args.recipes_dir)
        serialized = serialize_index(recipes, generated_at)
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

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(serialized, encoding="utf-8")
    print(f"Wrote {args.output} with {len(recipes)} recipe(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
