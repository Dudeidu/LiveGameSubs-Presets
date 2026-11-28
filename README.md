# LiveGameSubs Presets

Community game presets (capture zones, ignore regions, and glossaries) for [LiveGameSubs](https://github.com/Dudeidu/LiveGameSubs).

## How Submissions Work
Presets are submitted directly from inside **LiveGameSubs** (**Preset Browser -> Submit to Community**). You do not need a GitHub account or Git to share a preset.

Behind the scenes:
1. LiveGameSubs strips machine-local settings and sends the preset to the submission worker.
2. The worker validates schema v2 rules and opens a Pull Request here automatically.
3. GitHub Actions runs schema/security checks and an advisory AI review on the PR.
4. Once merged into `main`, `index.json` updates automatically and the preset appears in the app for everyone.

## Preset Rules
- Only `zones.json`, `preset_meta.json`, and an optional `context.txt` are allowed per preset folder.
- No scripts, binaries, symlinks, machine-local paths, or non-HTTPS links.
- Every file in `index.json` carries a SHA-256 checksum verified by the app on download.
