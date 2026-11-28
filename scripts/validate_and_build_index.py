#!/usr/bin/env python3
"""Validates all community presets in `presets/` and builds SHA-256 `index.json`."""

from __future__ import annotations

import argparse
import hashlib
import json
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
FORBIDDEN_ZONES_KEYS = frozenset({
    "monitor_id", "performance_profile", "ocr_backend", "websocket_port", "source_type", "skip_empty_glossary_prompt",
})
FORBIDDEN_HOOK_KEYS = frozenset({"log_path", "remember_window_crop", "window_crop_frame_size"})
PROMPT_INJECTION_RE = re.compile(
    r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>",
    re.IGNORECASE,
)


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
        raw_bytes.decode("utf-8")  # Enforce strict UTF-8
        files_info[child.name] = {
            "size": size,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }

    for req in ("zones.json", "preset_meta.json"):
        if req not in files_info:
            raise ValueError(f"{pid} is missing required file: {req}")

    zones = json.loads((pdir / "zones.json").read_text(encoding="utf-8"))
    if zones.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{pid}/zones.json must have schema_version == {SCHEMA_VERSION}")
    if zones.get("game_id") != pid:
        raise ValueError(f"{pid}/zones.json game_id ({zones.get('game_id')!r}) must match folder name {pid!r}")
    for fk in FORBIDDEN_ZONES_KEYS:
        if fk in zones:
            raise ValueError(f"{pid}/zones.json contains forbidden machine-local key: {fk}")
    hh = zones.get("hook_hints")
    if isinstance(hh, dict):
        for hk in FORBIDDEN_HOOK_KEYS:
            if hk in hh:
                raise ValueError(f"{pid}/zones.json hook_hints contains forbidden key: {hk}")
    lore_url = str(zones.get("lore_url") or "").strip()
    if lore_url:
        parsed = urllib.parse.urlparse(lore_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError(f"{pid}/zones.json lore_url must be a valid https:// URL")
    if len(zones.get("zones") or []) > 64:
        raise ValueError(f"{pid}/zones.json exceeds max 64 zones")

    if (pdir / "context.txt").is_file():
        ctx = (pdir / "context.txt").read_text(encoding="utf-8")
        if "\x00" in ctx or PROMPT_INJECTION_RE.search(ctx):
            raise ValueError(f"{pid}/context.txt contains disallowed control chars or chat-template tokens")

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
        "source_lang": str(meta.get("source_lang", zones.get("source_lang", "en"))),
        "target_lang": str(meta.get("target_lang", zones.get("target_lang", "he"))),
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
