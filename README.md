# LiveGameSubs Presets

Community game presets (capture zones, ignore regions, and glossaries) for [LiveGameSubs](https://github.com/Dudeidu/LiveGameSubs).

## Rules for Submitted Presets
- **Data files only:** Each folder under `presets/<preset_id>/` may contain only `zones.json`, `preset_meta.json`, and an optional `context.txt`. No scripts, binaries, or symlinks.
- **Schema v2:** Pull requests are checked automatically by GitHub Actions for schema version, file sizes, safe fields (no machine-local paths or `log_path` entries), and HTTPS-only wiki links.
- **Checksums:** `index.json` stores SHA-256 hashes for every file so the app can verify downloads.

## How to Add or Update a Preset
1. In LiveGameSubs, open **Preset Browser -> Export for Community PR** to generate a clean preset folder.
2. Copy that folder into `presets/<preset_id>/` in your fork of this repo.
3. Run `python3 scripts/validate_and_build_index.py` to check your files and update `index.json`.
4. Open a pull request against `main`.
