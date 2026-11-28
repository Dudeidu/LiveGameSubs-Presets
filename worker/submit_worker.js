/**
 * Cloudflare Worker for 1-click in-app LiveGameSubs preset submissions.
 *
 * Deploy on Cloudflare Workers Free plan ($0/month, 100k req/day).
 * Required encrypted Worker secret:
 *   - GITHUB_TOKEN: Fine-grained PAT scoped ONLY to Dudeidu/LiveGameSubs-Presets
 *                   (Permissions: Contents Read & Write, Pull requests Read & Write).
 * Optional environment variables (wrangler.toml):
 *   - GITHUB_REPO: "Dudeidu/LiveGameSubs-Presets"
 *   - MAX_OPEN_PRS: "25"
 *   - RATE_LIMIT_PER_HOUR: "5"
 */

const MAX_BODY_BYTES = 800 * 1024;
const MAX_ZONES = 64;
const MAX_IGNORED_WORDS = 500;
const MAX_LAYOUT_STATES = 32;
const MAX_EXECUTABLES = 32;

const PRESET_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const LANG_CODE_RE = /^[a-z]{2,3}(?:-[a-z0-9]{2,4})?$/;
const VALID_ZONE_MODES = new Set(["dialogue", "ui", "speaker", "auto", "ignore", "table"]);
const ALLOWED_ZONES_KEYS = new Set([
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
]);
const FORBIDDEN_HOOK_KEYS = new Set([
  "log_path",
  "remember_window_crop",
  "window_crop_frame_size",
]);
const PROMPT_INJECTION_RE =
  /<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>/gi;
const BIDI_AND_INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function cleanSingleLine(val, maxLen) {
  return String(val || "")
    .replace(BIDI_AND_INVISIBLE_RE, "")
    .replace(/[\r\n\t\x00-\x1F\x7F]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function escapePrMarkdown(val) {
  return cleanSingleLine(val, 400)
    .replace(/[@]/g, "(at)")
    .replace(/[`*_[\]<>]/g, "\\$&");
}

function isPublicHttpsUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    return false;
  }
  const host = (parsed.hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    host.startsWith("fe80:") ||
    host.startsWith("fc") ||
    host.startsWith("fd")
  ) {
    return false;
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return false;
    }
  }
  return true;
}

function sanitizeContext(text) {
  if (typeof text !== "string") return "";
  let cleaned = text.replace(/\x00/g, "");
  cleaned = cleaned.replace(/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");
  cleaned = cleaned.replace(BIDI_AND_INVISIBLE_RE, "");
  cleaned = cleaned.replace(PROMPT_INJECTION_RE, "");
  const enc = new TextEncoder().encode(cleaned);
  if (enc.length > 512 * 1024) {
    throw new Error("context.txt exceeds 512 KB limit.");
  }
  return cleaned;
}

function validateZonesList(zonesArr) {
  if (!Array.isArray(zonesArr)) {
    throw new Error("zones must be a list.");
  }
  if (zonesArr.length > MAX_ZONES) {
    throw new Error(`Too many zones (max ${MAX_ZONES}).`);
  }
  for (const z of zonesArr) {
    if (!z || typeof z !== "object" || Array.isArray(z)) {
      throw new Error("Each zone entry must be an object.");
    }
    const mode = String(z.mode || "dialogue").toLowerCase();
    if (!VALID_ZONE_MODES.has(mode)) {
      throw new Error(`Invalid zone mode: ${mode}`);
    }
    if (!z.rect || typeof z.rect !== "object") {
      throw new Error("Each zone must define a rect.");
    }
    const { x, y, w, h } = z.rect;
    for (const [k, v] of Object.entries({ x, y, w, h })) {
      if (typeof v !== "number" || !Number.isFinite(v)) {
        throw new Error(`Zone rect.${k} must be a finite number.`);
      }
    }
    if (x < 0 || x > 1 || y < 0 || y > 1 || w < 0.005 || w > 1 || h < 0.005 || h > 1) {
      throw new Error("Zone rect coordinates must be within normalized [0, 1] bounds.");
    }
  }
}

function validateAndSanitizeSubmission(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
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

  // Strict allowlist for top-level zones.json keys
  const cleanZones = { schema_version: 2, game_id: pid };
  for (const [k, v] of Object.entries(zones)) {
    if (ALLOWED_ZONES_KEYS.has(k) && k !== "schema_version" && k !== "game_id") {
      cleanZones[k] = v;
    }
  }

  const srcLang = cleanSingleLine(cleanZones.source_lang || meta.source_lang || "en", 12).toLowerCase();
  const tgtLang = cleanSingleLine(cleanZones.target_lang || meta.target_lang || "he", 12).toLowerCase();
  if (!LANG_CODE_RE.test(srcLang) || !LANG_CODE_RE.test(tgtLang)) {
    throw new Error("Invalid source_lang or target_lang code.");
  }
  cleanZones.source_lang = srcLang;
  cleanZones.target_lang = tgtLang;

  if (cleanZones.hook_hints && typeof cleanZones.hook_hints === "object" && !Array.isArray(cleanZones.hook_hints)) {
    const cleanHH = {};
    for (const [k, v] of Object.entries(cleanZones.hook_hints)) {
      if (!FORBIDDEN_HOOK_KEYS.has(k)) cleanHH[k] = v;
    }
    if (Object.keys(cleanHH).length > 0) cleanZones.hook_hints = cleanHH;
    else delete cleanZones.hook_hints;
  } else {
    delete cleanZones.hook_hints;
  }

  if (cleanZones.zones !== undefined) {
    validateZonesList(cleanZones.zones);
  }
  if (Array.isArray(cleanZones.ignored_words) && cleanZones.ignored_words.length > MAX_IGNORED_WORDS) {
    throw new Error(`Too many ignored_words (max ${MAX_IGNORED_WORDS}).`);
  }
  if (Array.isArray(cleanZones.layout_states) && cleanZones.layout_states.length > MAX_LAYOUT_STATES) {
    throw new Error(`Too many layout_states (max ${MAX_LAYOUT_STATES}).`);
  }
  if (Array.isArray(cleanZones.executables) && cleanZones.executables.length > MAX_EXECUTABLES) {
    throw new Error(`Too many executables (max ${MAX_EXECUTABLES}).`);
  }
  if (cleanZones.lore_url) {
    if (!isPublicHttpsUrl(cleanZones.lore_url)) {
      throw new Error("lore_url must be a public https:// URL.");
    }
  }

  const cleanMeta = {
    schema_version: 2,
    preset_id: pid,
    game_name: cleanSingleLine(meta.game_name || pid, 120) || pid,
    title: cleanSingleLine(meta.title || pid, 140) || pid,
    author: cleanSingleLine(meta.author || "Community", 64) || "Community",
    source_lang: srcLang,
    target_lang: tgtLang,
    description: cleanSingleLine(meta.description || "", 400),
    tags: Array.isArray(meta.tags)
      ? meta.tags.map((t) => cleanSingleLine(t, 32)).filter(Boolean).slice(0, 12)
      : [],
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

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function decodeBase64Utf8(b64) {
  const bin = atob(String(b64 || "").replace(/\n/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8").decode(bytes);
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

async function ghApi(env, path, method = "GET", body = null, allow404 = false) {
  const repo = env.GITHUB_REPO || "Dudeidu/LiveGameSubs-Presets";
  const url = `https://api.github.com/repos/${repo}${path}`;
  const resp = await fetch(url, {
    method,
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "LiveGameSubs-Preset-Worker/1.1",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (allow404 && resp.status === 404) {
    return null;
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(`GitHub API ${resp.status}: ${data.message || "request failed"}`);
  }
  return data;
}

async function isIdenticalToMain(env, submission) {
  const existingZones = await ghApi(env, `/contents/presets/${submission.pid}/zones.json?ref=main`, "GET", null, true);
  if (!existingZones || !existingZones.content) {
    return { exists: false, identical: false };
  }
  const mainZonesTxt = decodeBase64Utf8(existingZones.content).trim();
  const existingCtx = await ghApi(env, `/contents/presets/${submission.pid}/context.txt?ref=main`, "GET", null, true);
  const mainCtxTxt = existingCtx && existingCtx.content ? decodeBase64Utf8(existingCtx.content).trim() : "";

  const mainSig = await sha256Hex(`${mainZonesTxt}\n---\n${mainCtxTxt}`);
  const subSig = await sha256Hex(`${submission.zonesStr.trim()}\n---\n${submission.cleanContext.trim()}`);
  return { exists: true, identical: mainSig === subSig };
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
      // 1. Prevent open-PR flooding AND duplicate open PRs for the same preset_id
      const maxOpenPrs = parseInt(env.MAX_OPEN_PRS || "25", 10) || 25;
      const openPrs = await ghApi(env, "/pulls?state=open&per_page=30");
      if (Array.isArray(openPrs)) {
        const dup = openPrs.find(
          (p) => p.head && typeof p.head.ref === "string" && p.head.ref.startsWith(`submit/${submission.pid}-`),
        );
        if (dup) {
          return jsonResp(
            { ok: false, error: `A submission for '${submission.pid}' is already pending review (PR #${dup.number}).` },
            409,
          );
        }
        if (openPrs.length >= maxOpenPrs) {
          return jsonResp({ ok: false, error: "Review queue is currently full. Please try again later." }, 503);
        }
      }

      // 2. Reject identical / no-op submissions already present on main
      const mainCheck = await isIdenticalToMain(env, submission);
      if (mainCheck.identical) {
        return jsonResp(
          { ok: false, error: `This preset ('${submission.pid}') is identical to the version already in the catalog.` },
          409,
        );
      }

      // 3. Get main HEAD commit & tree SHA
      const ref = await ghApi(env, "/git/ref/heads/main");
      const baseCommitSha = ref.object.sha;
      const baseCommit = await ghApi(env, `/git/commits/${baseCommitSha}`);
      const baseTreeSha = baseCommit.tree.sha;

      // 4. Create atomic Git tree with preset files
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

      // 5. Create commit & branch
      const actionLabel = mainCheck.exists ? "Update" : "New";
      const newCommit = await ghApi(env, "/git/commits", "POST", {
        message: `preset(${submission.pid}): ${actionLabel.toLowerCase()} ${submission.cleanMeta.title}`,
        tree: newTree.sha,
        parents: [baseCommitSha],
      });
      const branchName = `submit/${submission.pid}-${Date.now().toString(36)}`;
      await ghApi(env, "/git/refs", "POST", {
        ref: `refs/heads/${branchName}`,
        sha: newCommit.sha,
      });

      // 6. Open Pull Request with escaped Markdown (no @mention or image injection)
      const prBody = [
        `${actionLabel} preset submitted from **LiveGameSubs** (v${cleanSingleLine(parsed.app_version || "unknown", 24)}).`,
        "",
        `- **Preset ID:** \`${submission.pid}\``,
        `- **Game:** ${escapePrMarkdown(submission.cleanMeta.game_name)}`,
        `- **Languages:** ${submission.cleanMeta.source_lang} -> ${submission.cleanMeta.target_lang}`,
        `- **Author:** ${escapePrMarkdown(submission.cleanMeta.author)}`,
        `- **Description:** ${escapePrMarkdown(submission.cleanMeta.description) || "(none)"}`,
      ].join("\n");

      const pr = await ghApi(env, "/pulls", "POST", {
        title: `Preset (${actionLabel}): ${submission.cleanMeta.title}`,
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
