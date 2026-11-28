#!/usr/bin/env python3
"""Submits both the SAFE and UNSAFE test presets to the live Cloudflare Worker."""

import json
from pathlib import Path
import urllib.request

URL = "https://livegamesubs-presets-submit.livegamesubs.workers.dev/submit"
ROOT = Path(__file__).resolve().parent

for name in ("safe_preset", "unsafe_preset"):
    payload = (ROOT / name / "submission.json").read_bytes()
    req = urllib.request.Request(
        URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "LiveGameSubs-Test/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        print(name, "->", resp.read().decode("utf-8"))
