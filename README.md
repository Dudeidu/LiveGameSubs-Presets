# LiveGameSubs Presets

Community game presets (capture zones, ignore regions, and glossaries) for [LiveGameSubs](https://github.com/Dudeidu/LiveGameSubs).

## How Submissions Work
Presets are submitted directly from inside **LiveGameSubs** (**Preset Browser -> Submit to Community**). You do not need a GitHub account or Git to share a preset.

Behind the scenes:
1. LiveGameSubs strips machine-local settings and sends the preset to the submission worker.
2. The worker validates schema v2 rules and opens a Pull Request here automatically.
3. GitHub Actions runs **Validate Community Presets** (schema, file allowlist, size caps, HTTPS checks).
4. Optionally, the maintainer can run `scripts/review_pending_prs.py` locally against a local AI server to inspect pending PRs and post a green check / red cross (`Local AI Preset Review`) on GitHub.
5. Once merged into `main`, `index.json` updates automatically and the preset appears in the app for everyone.

## Local Maintainer AI Review
Start your local AI server (LM Studio, Ollama, or `llama-server` on `http://127.0.0.1:1234/v1`), then run:

```bash
export GITHUB_TOKEN="your_token_here"   # or log in with `gh auth login`
python3 scripts/review_pending_prs.py
```

Useful flags:
- `--dry-run` — inspect locally without updating the GitHub PR status
- `--comment` — also post the AI findings as a comment on the PR
- `--pr 12` — check only PR #12

## Preset Rules
- Only `zones.json`, `preset_meta.json`, and an optional `context.txt` are allowed per preset folder.
- No scripts, binaries, symlinks, machine-local paths, or non-HTTPS links.
- Every file in `index.json` carries a SHA-256 checksum verified by the app on download.
