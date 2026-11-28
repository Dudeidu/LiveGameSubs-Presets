/**
 * Cloudflare Worker for 1-click in-app LiveGameSubs preset submissions.

Deploy on Cloudflare Workers Free plan ($0/month, 100k req/day).
Required encrypted Worker secret:
  - GITHUB_TOKEN: Fine-grained PAT scoped ONLY to Dudeidu/LiveGameSubs-Presets
                  (Permissions: Contents Read & Write, Pull requests Read & Write).
Optional environment variables (wrangler.toml):
  - GITHUB_REPO: "Dudeidu/LiveGameSubs-Presets"
  - MAX_OPEN_PRS: "25"
  - RATE_LIMIT_PER_HOUR: "5"
 */

const MAX_BODY_BYTES = 800 * 1024;
const MAX_ZONES = 64;
const MAX_IGNORED_WORDS = 500;
const PRESET_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const FORBIDDEN_ZONES_KEYS = new Set([
  "monitor_id",
  "performance_profile",
  "ocr_backend",
  "websocket_port",
  "source_type",
  "skip_empty_glossary_prompt",
]);
const FORBIDDEN_HOOK_KEYS = new Set([
  "log_path",
  "remember_window_crop",
  "window_crop_frame_size",
]);
const PROMPT_INJECTION_RE =
  /<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>/gi;

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function sanitizeContext(text) {
  if (typeof text !== "string") return "";
  let cleaned = text.replace(/\x00/g, "");
  cleaned = cleaned.replace(/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");
  cleaned = cleaned.replace(PROMPT_INJECTION_RE, "");
  const enc = new TextEncoder().encode(cleaned);
  if (enc.length > 512 * 1024) {
    throw new Error("context.txt exceeds 512 KB limit.");
  }
  return cleaned;
}

function validateAndSanitizeSubmission(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("Invalid JSON body.");
  }
  const pid = String(payload.preset_id || "").trim();
  if (!PRESET_ID_RE.test(pid)) {
    throw new Error(`Invalid preset_id: ${pid}`);
  }
  if (payload.schema_version !== 2) {
    throw new Error("Only schema_version 2 is accepted.");
  }

  const zones = payload.zones;
  const meta = payload.meta;
  if (!zones || typeof zones !== "object" || Array.isArray(zones)) {
    throw new Error("Missing zones object.");
  }
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) {
    throw new Error("Missing meta object.");
  }

  // Strip machine-local / dangerous keys
  const cleanZones = { ...zones, schema_version: 2, game_id: pid };
  for (const k of FORBIDDEN_ZONES_KEYS) {
    delete cleanZones[k];
  }
  if (cleanZones.hook_hints && typeof cleanZones.hook_hints === "object") {
    const cleanHH = {};
    for (const [k, v] of Object.entries(cleanZones.hook_hints)) {
      if (!FORBIDDEN_HOOK_KEYS.has(k)) cleanHH[k] = v;
    }
    if (Object.keys(cleanHH).length > 0) cleanZones.hook_hints = cleanHH;
    else delete cleanZones.hook_hints;
  }
  if (Array.isArray(cleanZones.zones) && cleanZones.zones.length > MAX_ZONES) {
    throw new Error(`Too many zones (max ${MAX_ZONES}).`);
  }
  if (Array.isArray(cleanZones.ignored_words) && cleanZones.ignored_words.length > MAX_IGNORED_WORDS) {
    throw new Error(`Too many ignored_words (max ${MAX_IGNORED_WORDS}).`);
  }
  if (cleanZones.lore_url) {
    let parsed;
    try {
      parsed = new URL(String(cleanZones.lore_url));
    } catch {
      throw new Error("Invalid lore_url.");
    }
    if (parsed.protocol !== "https:") {
      throw new Error("lore_url must use https://.");
    }
  }

  const cleanMeta = {
    schema_version: 2,
    preset_id: pid,
    game_name: String(meta.game_name || pid).slice(0, 120),
    title: String(meta.title || pid).slice(0, 140),
    author: String(meta.author || "Community").slice(0, 64),
    source_lang: String(meta.source_lang || cleanZones.source_lang || "en").slice(0, 12),
    target_lang: String(meta.target_lang || cleanZones.target_lang || "he").slice(0, 12),
    description: String(meta.description || "").slice(0, 400),
    tags: Array.isArray(meta.tags) ? meta.tags.map((t) => String(t).slice(0, 32)).slice(0, 12) : [],
    upvotes: 1,
    rating: 5.0,
  };

  const cleanContext = sanitizeContext(payload.context_txt || "");
  const zonesStr = JSON.stringify(cleanZones, null, 2) + "\n";
  const metaStr = JSON.stringify(cleanMeta, null, 2) + "\n";
  if (new TextEncoder().encode(zonesStr).length > 256 * 1024) {
    throw new Error("zones.json exceeds 256 KB limit.");
  }
  if (new TextEncoder().encode(metaStr).length > 32 * 1024) {
    throw new Error("preset_meta.json exceeds 32 KB limit.");
  }

  return { pid, cleanMeta, zonesStr, metaStr, cleanContext };
}

async function checkRateLimit(request, maxPerHour) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const hourBucket = Math.floor(Date.now() / 3600000);
  const cacheKey = new Request(`https://rate-limit.internal/${ip}/${hourBucket}`);
  const cache = caches.default;
  const hit = await cache.match(cacheKey);
  const count = hit ? parseInt(await hit.text(), 10) || 0 : 0;
  if (count >= maxPerHour) {
    return false;
  }
  await cache.put(
    cacheKey,
    new Response(String(count + 1), {
      headers: { "Cache-Control": "max-age=3600" },
    }),
  );
  return true;
}

async function ghApi(env, path, method = "GET", body = null) {
  const repo = env.GITHUB_REPO || "Dudeidu/LiveGameSubs-Presets";
  const url = `https://api.github.com/repos/${repo}${path}`;
  const resp = await fetch(url, {
    method,
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "LiveGameSubs-Preset-Worker/1.0",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(`GitHub API ${resp.status}: ${data.message || "request failed"}`);
  }
  return data;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResp({ ok: true, service: "LiveGameSubs-Presets-Submit" });
    }
    if (request.method !== "POST" || url.pathname !== "/submit") {
      return jsonResp({ ok: false, error: "Not found" }, 404);
    }
    if (!env.GITHUB_TOKEN) {
      return jsonResp({ ok: false, error: "Server not configured" }, 503);
    }

    const maxPerHour = parseInt(env.RATE_LIMIT_PER_HOUR || "5", 10) || 5;
    if (!(await checkRateLimit(request, maxPerHour))) {
      return jsonResp({ ok: false, error: "Rate limit reached. Please try again in an hour." }, 429);
    }

    const rawText = await request.text();
    if (new TextEncoder().encode(rawText).length > MAX_BODY_BYTES) {
      return jsonResp({ ok: false, error: "Submission payload too large." }, 413);
    }

    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return jsonResp({ ok: false, error: "Malformed JSON." }, 400);
    }

    let submission;
    try {
      submission = validateAndSanitizeSubmission(parsed);
    } catch (err) {
      return jsonResp({ ok: false, error: err.message }, 400);
    }

    try {
      // Prevent open-PR flooding
      const maxOpenPrs = parseInt(env.MAX_OPEN_PRS || "25", 10) || 25;
      const openPrs = await ghApi(env, "/pulls?state=open&per_page=30");
      if (Array.isArray(openPrs) && openPrs.length >= maxOpenPrs) {
        return jsonResp({ ok: false, error: "Review queue is currently full. Please try again later." }, 503);
      }

      // 1. Get main HEAD commit & tree SHA
      const ref = await ghApi(env, "/git/ref/heads/main");
      const baseCommitSha = ref.object.sha;
      const baseCommit = await ghApi(env, `/git/commits/${baseCommitSha}`);
      const baseTreeSha = baseCommit.tree.sha;

      // 2. Create atomic Git tree with preset files
      const treeEntries = [
        { path: `presets/${submission.pid}/zones.json`, mode: "100644", type: "blob", content: submission.zonesStr },
        { path: `presets/${submission.pid}/preset_meta.json`, mode: "100644", type: "blob", content: submission.metaStr },
      ];
      if (submission.cleanContext.trim()) {
        treeEntries.push({
          path: `presets/${submission.pid}/context.txt`,
          mode: "100644",
          type: "blob",
          content: submission.cleanContext,
        });
      }
      const newTree = await ghApi(env, "/git/trees", "POST", {
        base_tree: baseTreeSha,
        tree: treeEntries,
      });

      // 3. Create commit & branch
      const newCommit = await ghApi(env, "/git/commits", "POST", {
        message: `preset(${submission.pid}): submit ${submission.cleanMeta.title}`,
        tree: newTree.sha,
        parents: [baseCommitSha],
      });
      const branchName = `submit/${submission.pid}-${Date.now().toString(36)}`;
      await ghApi(env, "/git/refs", "POST", {
        ref: `refs/heads/${branchName}`,
        sha: newCommit.sha,
      });

      // 4. Open Pull Request
      const prBody = [
        `Submitted directly from **LiveGameSubs** (v${String(parsed.app_version || "unknown")}).`,
        "",
        `- **Preset ID:** \`${submission.pid}\``,
        `- **Game:** ${submission.cleanMeta.game_name}`,
        `- **Languages:** ${submission.cleanMeta.source_lang} -> ${submission.cleanMeta.target_lang}`,
        `- **Author:** ${submission.cleanMeta.author}`,
        `- **Description:** ${submission.cleanMeta.description || "(none)"}`,
      ].join("\n");

      const pr = await ghApi(env, "/pulls", "POST", {
        title: `Preset: ${submission.cleanMeta.title}`,
        head: branchName,
        base: "main",
        body: prBody,
      });

      return jsonResp({
        ok: true,
        pr_number: pr.number,
        message: `Submitted for review (PR #${pr.number}). Once approved, it will appear automatically in the Preset Browser.`,
      });
    } catch (err) {
      return jsonResp({ ok: false, error: `Submission failed: ${err.message}` }, 502);
    }
  },
};
