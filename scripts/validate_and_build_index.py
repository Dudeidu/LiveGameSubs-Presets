#!/usr/bin/env python3
"""Validates all community presets in `presets/` and builds SHA-256 `index.json`."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import sys
import urllib.parse

SCHEMA_VERSION = 2
ALLOWED_FILES = frozenset({"zones.json", "preset_meta.json", "context.txt"})
MAX_SIZES = {
    "zones.json": 256 * 1024,
    "preset_meta.json": 32 * 1024,
    "context.txt": 512 * 1024,
}
PRESET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
LANG_CODE_RE = re.compile(r"^[a-z]{2,3}(?:-[a-z0-9]{2,4})?$")
VALID_ZONE_MODES = frozenset({"dialogue", "ui", "speaker", "auto", "ignore", "table"})
ALLOWED_ZONES_KEYS = frozenset({
    "schema_version",
    "min_app_version",
    "game_id",
    "display_name",
    "source_lang",
    "target_lang",
    "honorifics",
    "game_font_type",
    "translation_font_style",
    "translation_font_custom",
    "auto_detect_regions",
    "audio_subtitles_mode",
    "auto_render_style",
    "rotated_text_mode",
    "window_bounds_mode",
    "window_crop_rect",
    "cache_mode",
    "glossary_mode",
    "game_type",
    "executables",
    "ignored_words",
    "zones",
    "layout_states",
    "lore_url",
    "hook_hints",
})
FORBIDDEN_HOOK_KEYS = frozenset({"log_path", "remember_window_crop", "window_crop_frame_size"})
PROMPT_INJECTION_RE = re.compile(
    r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>",
    re.IGNORECASE,
)
BIDI_AND_INVISIBLE_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]")


def _is_public_https_url(raw_url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(raw_url)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host or host in ("localhost", "::1") or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return False
    except ValueError:
        pass
    return True


def validate_preset_dir(pdir: Path) -> dict:
    pid = pdir.name
    if not PRESET_ID_RE.match(pid):
        raise ValueError(f"Invalid preset folder name: {pid!r}")

    files_info: dict[str, dict] = {}
    for child in sorted(pdir.iterdir()):
        if child.is_symlink():
            raise ValueError(f"Symlink not allowed: {child}")
        if not child.is_file() or child.name not in ALLOWED_FILES:
            raise ValueError(f"Disallowed file in {pid}: {child.name}")
        size = child.stat().st_size
        if size > MAX_SIZES[child.name]:
            raise ValueError(f"{pid}/{child.name} exceeds max size ({size} > {MAX_SIZES[child.name]})")
        raw_bytes = child.read_bytes()
        text = raw_bytes.decode("utf-8")
        if chr(0) in text or BIDI_AND_INVISIBLE_RE.search(text):
            raise ValueError(f"{pid}/{child.name} contains disallowed NUL, BiDi override, or invisible characters")
        files_info[child.name] = {
            "size": size,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }

    for req in ("zones.json", "preset_meta.json"):
        if req not in files_info:
            raise ValueError(f"{pid} is missing required file: {req}")

    zones = json.loads((pdir / "zones.json").read_text(encoding="utf-8"))
    if not isinstance(zones, dict):
        raise ValueError(f"{pid}/zones.json root must be a JSON object")
    unknown_keys = sorted(set(zones.keys()) - ALLOWED_ZONES_KEYS)
    if unknown_keys:
        raise ValueError(f"{pid}/zones.json contains disallowed keys: {unknown_keys}")
    if zones.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{pid}/zones.json must have schema_version == {SCHEMA_VERSION}")
    if zones.get("game_id") != pid:
        raise ValueError(f"{pid}/zones.json game_id ({zones.get('game_id')!r}) must match folder name {pid!r}")

    src_lang = str(zones.get("source_lang", "en")).strip().lower()
    tgt_lang = str(zones.get("target_lang", "he")).strip().lower()
    if not LANG_CODE_RE.match(src_lang) or not LANG_CODE_RE.match(tgt_lang):
        raise ValueError(f"{pid}/zones.json has invalid language pair: {src_lang} -> {tgt_lang}")

    hh = zones.get("hook_hints")
    if isinstance(hh, dict):
        for hk in FORBIDDEN_HOOK_KEYS:
            if hk in hh:
                raise ValueError(f"{pid}/zones.json hook_hints contains forbidden key: {hk}")

    lore_url = str(zones.get("lore_url") or "").strip()
    if lore_url and not _is_public_https_url(lore_url):
        raise ValueError(f"{pid}/zones.json lore_url must be a public https:// URL")

    zone_list = zones.get("zones") or []
    if not isinstance(zone_list, list) or len(zone_list) > 64:
        raise ValueError(f"{pid}/zones.json zones must be a list of at most 64 items")
    for idx, z in enumerate(zone_list):
        if not isinstance(z, dict):
            raise ValueError(f"{pid}/zones.json zone[{idx}] must be an object")
        mode = str(z.get("mode", "dialogue")).strip().lower()
        if mode not in VALID_ZONE_MODES:
            raise ValueError(f"{pid}/zones.json zone[{idx}] has invalid mode: {mode!r}")
        rect = z.get("rect")
        if not isinstance(rect, dict):
            raise ValueError(f"{pid}/zones.json zone[{idx}] missing rect")
        for rk in ("x", "y", "w", "h"):
            val = rect.get(rk)
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val):
                raise ValueError(f"{pid}/zones.json zone[{idx}].rect.{rk} must be a finite number")
        if not (0.0 <= rect["x"] <= 1.0 and 0.0 <= rect["y"] <= 1.0 and 0.005 <= rect["w"] <= 1.0 and 0.005 <= rect["h"] <= 1.0):
            raise ValueError(f"{pid}/zones.json zone[{idx}].rect out of [0, 1] bounds")

    if len(zones.get("ignored_words") or []) > 500:
        raise ValueError(f"{pid}/zones.json exceeds max 500 ignored_words")
    if len(zones.get("layout_states") or []) > 32:
        raise ValueError(f"{pid}/zones.json exceeds max 32 layout_states")
    if len(zones.get("executables") or []) > 32:
        raise ValueError(f"{pid}/zones.json exceeds max 32 executables")

    if (pdir / "context.txt").is_file():
        ctx = (pdir / "context.txt").read_text(encoding="utf-8")
        if PROMPT_INJECTION_RE.search(ctx):
            raise ValueError(f"{pid}/context.txt contains disallowed chat-template tokens")

    meta = json.loads((pdir / "preset_meta.json").read_text(encoding="utf-8"))
    if meta.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{pid}/preset_meta.json must have schema_version == {SCHEMA_VERSION}")
    if meta.get("preset_id") != pid:
        raise ValueError(f"{pid}/preset_meta.json preset_id must match folder name {pid!r}")

    return {
        "preset_id": pid,
        "schema_version": SCHEMA_VERSION,
        "game_name": str(meta.get("game_name", pid)),
        "title": str(meta.get("title", pid)),
        "author": str(meta.get("author", "Community")),
        "source_lang": str(meta.get("source_lang", src_lang)),
        "target_lang": str(meta.get("target_lang", tgt_lang)),
        "description": str(meta.get("description", "")),
        "tags": [str(t) for t in (meta.get("tags") or [])],
        "files": files_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if index.json is out of date")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    presets_dir = root / "presets"
    entries = []
    for pdir in sorted(presets_dir.iterdir()):
        if pdir.is_dir():
            entries.append(validate_preset_dir(pdir))

    payload = {
        "schema_version": SCHEMA_VERSION,
        "presets": entries,
    }
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    index_path = root / "index.json"
    if args.check:
        if not index_path.is_file() or index_path.read_text(encoding="utf-8") != rendered:
            print("ERROR: index.json is missing or out of date. Run scripts/validate_and_build_index.py.", file=sys.stderr)
            return 1
        print(f"OK: validated {len(entries)} presets and index.json is up to date.")
        return 0
    index_path.write_text(rendered, encoding="utf-8")
    print(f"Validated {len(entries)} presets and wrote {index_path}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
