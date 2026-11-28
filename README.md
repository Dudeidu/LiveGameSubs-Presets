# LiveGameSubs Community Presets

Curated, declarative game presets (capture regions, ignore zones, and lore glossaries) for **LiveGameSubs**.

## Security & Curation Policy
- **Zero executable code**: Only `zones.json`, `preset_meta.json`, and optional `context.txt` are allowed per preset folder.
- **Schema v2 enforced**: Every pull request is validated automatically by GitHub Actions (schema version, file allowlist, size caps, no symlinks, no local machine paths or `log_path` hooks, HTTPS-only `lore_url`, and prompt-injection token filtering).
- **Tamper-evident catalog**: `index.json` includes SHA-256 checksums for every preset file.

## Submitting a Preset
1. In LiveGameSubs, export your preset (or copy your sanitized preset folder into `presets/<preset_id>/`).
2. Run `python3 scripts/validate_and_build_index.py` locally to verify schema compliance and update `index.json`.
3. Open a Pull Request!
