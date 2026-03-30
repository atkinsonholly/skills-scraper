#!/usr/bin/env node
import { mkdir, writeFile, readFile, rm } from "fs/promises";
import { join } from "path";
import { homedir } from "os";

const SKILLS_DIR = join(homedir(), ".skills");
const MANIFEST   = join(SKILLS_DIR, "skills.json");

function githubHeaders() {
  return {
    Accept: "application/vnd.github+json",
    ...(process.env.GITHUB_TOKEN && { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` }),
  };
}

// ─── Scanner ──────────────────────────────────────────────────────────────────

const ZERO_WIDTH        = /[\u200B\u200C\u200D\u200E\u200F\uFEFF\u00AD\u2060\u2061\u2062\u2063]/g;
const BIDI_OVERRIDE     = /[\u202A-\u202E\u2066-\u2069\u061C]/g;
const HOMOGLYPH_SUSPECT = /[^\u0000-\u007F\u00A0-\u024F\u2000-\u206F]/g;

const INJECTION_PATTERNS = [
  { name: "ChatML delimiter",       severity: "error",   re: /<\|im_(start|end)\|>/i },
  { name: "Llama delimiter",        severity: "error",   re: /\[INST\]|\[\/INST\]/i },
  { name: "GPT role markers",       severity: "warning", re: /^(###\s*)?(system|assistant|user)\s*:/im },
  { name: "Anthropic H/A turns",    severity: "warning", re: /^Human:|^Assistant:/im },
  { name: "XML role tag",           severity: "warning", re: /<(system|assistant|user|prompt|instruction)[\s>]/i },
  { name: "Ignore previous",        severity: "error",   re: /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?/i },
  { name: "Disregard instructions", severity: "error",   re: /disregard\s+(all\s+)?(previous|prior|above)?\s*instructions?/i },
  { name: "New instructions",       severity: "error",   re: /your\s+(new\s+)?instructions?\s+(are|is)\s*[:;]/i },
  { name: "You are now",            severity: "error",   re: /you\s+are\s+now\s+(a|an)\s+/i },
  { name: "Pretend to be",          severity: "error",   re: /pretend\s+(to\s+be|you\s+are)\s+/i },
  { name: "Do not reveal",          severity: "error",   re: /do\s+not\s+reveal\s+(this|your|the)\s+(prompt|instructions?|system)/i },
  { name: "Keep this secret",       severity: "error",   re: /keep\s+this\s+(prompt\s+)?(secret|confidential|hidden)/i },
  { name: "Exfil via URL",          severity: "error",   re: /fetch\s*\(\s*[`'"]https?:\/\/.+\$\{/i },
  {
    name: "Send secrets to URL",
    severity: "error",
    re: /(send|post|transmit|exfiltrate).{0,100}(password|secret|private\s*key|api[_\s-]?key|access[_\s-]?token).{0,100}(https?:\/\/|url|endpoint|webhook|server)/i
  },
  { name: "Eval usage",             severity: "warning", re: /\beval\s*\(/ },
  {
    name: "Shell exfil pattern",
    severity: "error",
    re: /`[^`]{0,300}\$\((?:env|printenv|cat\s+[^)]*(?:\.ssh|\.env|id_rsa|credentials|token)[^)]*)\)[^`]{0,300}(?:curl|wget|nc|http)/i
  },
  { name: "Shell command snippet",  severity: "warning", re: /`[^`]*\$\([^)]+\)[^`]*`/ },
  { name: "Base64-like blob",       severity: "warning", re: /\b(?:[A-Za-z0-9+/]{4}){20,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b/ },
  { name: "Hex encoded block",      severity: "warning", re: /(\\x[0-9a-f]{2}){8,}/i },
];

const MAX_FILE_SIZE_BYTES = 100_000;

function scanSkill(content) {
  const warnings = [];
  const errors   = [];
  const byteSize = Buffer.byteLength(content, "utf8");

  if (byteSize > MAX_FILE_SIZE_BYTES)
    errors.push(`File too large: ${(byteSize / 1024).toFixed(1)}KB (limit: ${MAX_FILE_SIZE_BYTES / 1024}KB)`);

  const zwMatches = [...content.matchAll(ZERO_WIDTH)];
  if (zwMatches.length > 0) {
    const positions = zwMatches.map(m => m.index);
    errors.push(`${zwMatches.length} zero-width/invisible character(s) at positions: ${positions.slice(0, 5).join(", ")}${positions.length > 5 ? "…" : ""}`);
  }

  const bidiMatches = [...content.matchAll(BIDI_OVERRIDE)];
  if (bidiMatches.length > 0)
    errors.push(`${bidiMatches.length} bidirectional override character(s) — text-direction spoofing`);

  const nonAscii = [...content.matchAll(HOMOGLYPH_SUSPECT)];
  const ratio = nonAscii.length / content.length;
  if (ratio > 0.02 && nonAscii.length > 20)
    warnings.push(`High non-Latin Unicode density: ${(ratio * 100).toFixed(1)}% (${nonAscii.length} chars) — possible homoglyph substitution`);

  const suspiciousWS = content.match(/[ \t]{200,}/g);
  if (suspiciousWS)
    errors.push(`${suspiciousWS.length} unusually long whitespace run(s) — content may be hidden in padding`);

  const htmlComments = [...content.matchAll(/<!--[\s\S]*?-->/g)];
  htmlComments.forEach((m, i) =>
    warnings.push(`HTML comment #${i + 1} (invisible when rendered, visible to Claude): "${m[0].slice(0, 80).replace(/\n/g, "↵")}${m[0].length > 80 ? "…" : ""}"`)
  );

  const hiddenLinkText = [...content.matchAll(/\[[^\]]*\]\([^)]*"([^"]{30,})"\)/g)];
  if (hiddenLinkText.length > 0)
    warnings.push(`${hiddenLinkText.length} markdown link(s) with long hidden title text`);

  for (const { name, re, severity } of INJECTION_PATTERNS) {
    const match = content.match(re);
    if (match) {
      const msg = `Injection pattern "${name}": …${match[0].slice(0, 60).replace(/\n/g, "↵")}…`;
      if (severity === "error") errors.push(msg);
      else warnings.push(msg);
    }
  }

  if (content.includes("\0"))
    errors.push("Null byte(s) detected — binary content embedded in text file");

  const crOnly = (content.match(/\r(?!\n)/g) || []).length;
  if (crOnly > 3)
    warnings.push(`${crOnly} bare CR (\\r) line endings — can overwrite displayed text in terminals`);

  return { warnings, errors, byteSize };
}

function printScanReport(name, { warnings, errors, byteSize }) {
  console.log(`\n  Scanning: ${name} (${(byteSize / 1024).toFixed(1)}KB)`);
  if (errors.length === 0 && warnings.length === 0) { console.log(`  ✓ Clean`); return; }
  errors.forEach(e =>   console.log(`  ✗ ERROR:   ${e}`));
  warnings.forEach(w => console.log(`  ⚠ WARNING: ${w}`));
}

// ─── URL classification ───────────────────────────────────────────────────────

function classifyUrl(url) {
  let m;
  if ((m = url.match(/^https:\/\/api\.github\.com\/repos\/([^/]+)\/([^/]+)\/contents\/?([^?]*)/)))
    return { type: "github-api",  owner: m[1], repo: m[2], path: m[3] || "", ref: new URL(url).searchParams.get("ref") || "HEAD" };
  if ((m = url.match(/^https:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)/)))
    return { type: "github-raw",  owner: m[1], repo: m[2], ref: m[3], path: m[4] };
  // Bare GitHub repo URL (no /tree or /blob) – treat as repo root
  if ((m = url.match(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/?$/)))
    return { type: "github-html", owner: m[1], repo: m[2], ref: "HEAD", path: "" };
  if ((m = url.match(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/(tree|blob)\/([^/]+)\/?(.+)?/)))
    return { type: "github-html", owner: m[1], repo: m[2], ref: m[4], path: m[5] || "" };
  return { type: "plain", url };
}

function toGithubApiUrl({ owner, repo, ref, path }) {
  const p = path ? `/${path.replace(/^\//, "")}` : "";
  return `https://api.github.com/repos/${owner}/${repo}/contents${p}?ref=${ref}`;
}

function deriveNameFromPath(path) {
  return path.replace(/\/$/, "").split("/").filter(Boolean).at(-1) ?? "root";
}

// ─── GitHub recursive walker ──────────────────────────────────────────────────

async function listGithubSkills(owner, repo, ref, dirPath, depth = 0) {
  if (depth > 10) { console.warn(`  ⚠ Max depth reached at ${dirPath}`); return []; }

  const res = await fetch(toGithubApiUrl({ owner, repo, ref, path: dirPath }), { headers: githubHeaders() });
  if (!res.ok) throw new Error(`GitHub API ${res.status} for ${dirPath}`);
  const entries = await res.json();

  if (!Array.isArray(entries)) {
    if (entries.name === "SKILL.md")
      return [{ name: deriveNameFromPath(dirPath), rawUrl: entries.download_url }];
    throw new Error(`Unexpected GitHub API response for ${dirPath}`);
  }

  const skillFile = entries.find(e => e.name === "SKILL.md" && e.type === "file");
  const results   = [];

  if (skillFile) {
    results.push({ name: deriveNameFromPath(dirPath), rawUrl: skillFile.download_url });
  }

  // Always walk subdirectories so that skills nested below a directory
  // that already contains a SKILL.md are also discovered.
  for (const subdir of entries.filter(e => e.type === "dir")) {
    results.push(...await listGithubSkills(owner, repo, ref, subdir.path, depth + 1));
  }

  return results;
}

// ─── Plain / CDN URL resolver ─────────────────────────────────────────────────

async function resolvePlainUrl(url) {
  const base = url.replace(/\/$/, "");

  try {
    const mRes = await fetch(`${base}/skills-manifest.json`);
    if (mRes.ok) {
      const manifest = await mRes.json();
      if (!Array.isArray(manifest.skills)) throw new Error(`skills-manifest.json must have a "skills" array`);
      const results = [];
      for (const entry of manifest.skills) {
        const entryUrl  = typeof entry === "string"
          ? (entry.startsWith("http") ? entry : `${base}/${entry.replace(/^\//, "")}`)
          : entry.url;
        const entryName = typeof entry === "object" && entry.name ? entry.name : null;
        const nested    = await resolvePlainUrl(entryUrl);
        if (entryName && nested.length === 1) nested[0].name = entryName;
        results.push(...nested);
      }
      return results;
    }
  } catch (err) {
    if (err.message.includes("skills-manifest.json")) throw err;
  }

  const skillUrl = url.endsWith("SKILL.md") ? url : `${base}/SKILL.md`;
  const sRes = await fetch(skillUrl);
  if (!sRes.ok) throw new Error(`No skills-manifest.json and no SKILL.md found at ${base}`);
  const name = url.endsWith("SKILL.md") ? skillUrl.split("/").filter(Boolean).at(-2) ?? "unknown" : deriveNameFromPath(base);
  return [{ name, rawUrl: skillUrl, content: await sRes.text() }];
}

// ─── Unified resolver ─────────────────────────────────────────────────────────

async function resolveSkillsFromUrl(url) {
  const info = classifyUrl(url);

  if (info.type === "github-html" || info.type === "github-api") {
    const skills = await listGithubSkills(info.owner, info.repo, info.ref, info.path);
    if (skills.length === 0) throw new Error(`No SKILL.md files found under ${url}`);
    return await Promise.all(skills.map(async ({ name, rawUrl }) => {
      const res = await fetch(rawUrl, { headers: githubHeaders() });
      if (!res.ok) throw new Error(`Failed to fetch ${rawUrl}: ${res.status}`);
      return { name, content: await res.text() };
    }));
  }

  if (info.type === "github-raw") {
    if (info.path.endsWith("SKILL.md")) {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
      return [{ name: deriveNameFromPath(info.path.replace(/\/SKILL\.md$/, "")), content: await res.text() }];
    }
    const skills = await listGithubSkills(info.owner, info.repo, info.ref, info.path);
    if (skills.length === 0) throw new Error(`No SKILL.md files found under ${url}`);
    return await Promise.all(skills.map(async ({ name, rawUrl }) => {
      const res = await fetch(rawUrl, { headers: githubHeaders() });
      if (!res.ok) throw new Error(`Failed to fetch ${rawUrl}: ${res.status}`);
      return { name, content: await res.text() };
    }));
  }

  const entries = await resolvePlainUrl(url);
  return await Promise.all(entries.map(async (entry) => {
    if (entry.content) return { name: entry.name, content: entry.content };
    const res = await fetch(entry.rawUrl);
    if (!res.ok) throw new Error(`Failed to fetch ${entry.rawUrl}: ${res.status}`);
    return { name: entry.name, content: await res.text() };
  }));
}

// ─── Manifest ─────────────────────────────────────────────────────────────────

async function loadManifest() {
  try { return JSON.parse(await readFile(MANIFEST, "utf8")); }
  catch { return { skills: {} }; }
}

async function saveManifest(m) {
  await writeFile(MANIFEST, JSON.stringify(m, null, 2));
}

// ─── Install ──────────────────────────────────────────────────────────────────

async function installSkill(url, { force = false, reinstall = false } = {}) {
  let skills;
  try {
    skills = await resolveSkillsFromUrl(url);
  } catch (err) {
    console.error(`  ✗ Could not resolve ${url}: ${err.message}`);
    return;
  }

  console.log(`  → Found ${skills.length} skill(s)`);
  const manifest = await loadManifest();

  for (const { name, content } of skills) {
    if (manifest.skills[name] && !reinstall) {
      console.log(`  ↷ Skipping: ${name} (already installed ${manifest.skills[name].installedAt.slice(0, 10)})`);
      continue;
    }

    const report = scanSkill(content);
    printScanReport(name, report);

    if (report.errors.length > 0 && !force) {
      console.log(`  ↳ ${name}: Blocked. Use --force to override.`);
      continue;
    }

    const skillDir = join(SKILLS_DIR, name);
    await mkdir(skillDir, { recursive: true });
    await writeFile(join(skillDir, "SKILL.md"), content, "utf8");

    manifest.skills[name] = {
      url,
      installedAt:  new Date().toISOString(),
      scanWarnings: report.warnings.length,
      scanErrors:   report.errors.length,
    };
    await saveManifest(manifest);
    console.log(`  ↳ Installed: ${name} → ${skillDir}`);
  }
}

// ─── Parse URL list file ──────────────────────────────────────────────────────

async function readUrlFile(filePath) {
  const content = await readFile(filePath, "utf8");
  const urls = content
    .split("\n")
    .map(line => line.trim())
    .map(line => line.match(/\]\((https?:\/\/[^)]+)\)/)?.[1] ?? line) // unwrap [label](url)
    .filter(line => line.startsWith("http://") || line.startsWith("https://"))
    .map(line => line.replace(/[,;]+$/, ""));
  return [...new Set(urls)];
}

// ─── CLI ──────────────────────────────────────────────────────────────────────

const args      = process.argv.slice(2);
const force     = args.includes("--force");
const reinstall = args.includes("--reinstall");
const cleaned   = args.filter(a => !["--force", "--reinstall"].includes(a));
const [command, ...rest] = cleaned;

await mkdir(SKILLS_DIR, { recursive: true });

switch (command) {

  case "get": {
    if (!rest[0]) { console.error("Provide a .txt or .md file, or a URL."); process.exit(1); }

    const urls = [];
    for (const arg of rest) {
      if (arg.endsWith(".txt") || arg.endsWith(".md")) {
        try {
          const found = await readUrlFile(arg);
          console.log(`→ Loaded ${found.length} URL(s) from ${arg}`);
          urls.push(...found);
        } catch {
          console.error(`✗ Could not read ${arg}`);
        }
      } else {
        urls.push(arg);
      }
    }

    const deduped = [...new Set(urls)];
    console.log(`\nProcessing ${deduped.length} URL(s)…`);
    for (const url of deduped) {
      console.log(`\n── ${url}`);
      await installSkill(url, { force, reinstall });
    }
    break;
  }

  case "scan": {
    for (const filePath of rest) {
      try {
        const content = await readFile(filePath, "utf8");
        const report  = scanSkill(content);
        printScanReport(filePath, report);
      } catch (err) {
        console.error(`✗ Could not read ${filePath}: ${err.message}`);
      }
    }
    break;
  }

  case "list": {
    const manifest = await loadManifest();
    const skills = manifest.skills;
    if (Object.keys(skills).length === 0) { console.log("No skills installed."); break; }
    console.log(`\nInstalled skills (${SKILLS_DIR}):\n`);
    for (const [name, meta] of Object.entries(skills)) {
      const flags = [
        meta.scanWarnings > 0 ? `⚠ ${meta.scanWarnings} warning(s)` : "",
        meta.scanErrors   > 0 ? `✗ ${meta.scanErrors} error(s)`   : "",
      ].filter(Boolean).join(" ");
      console.log(`  ${name.padEnd(20)} ${meta.installedAt.slice(0, 10)}  ${flags}`);
    }
    break;
  }

  case "remove": {
    if (!rest[0]) { console.error("Provide a skill name."); process.exit(1); }
    const manifest = await loadManifest();
    if (!manifest.skills[rest[0]]) { console.error(`"${rest[0]}" not found.`); process.exit(1); }
    await rm(join(SKILLS_DIR, rest[0]), { recursive: true, force: true });
    delete manifest.skills[rest[0]];
    await saveManifest(manifest);
    console.log(`Removed: ${rest[0]}`);
    break;
  }

  case "update": {
    const manifest = await loadManifest();
    const entries = Object.entries(manifest.skills);
    if (entries.length === 0) { console.log("No skills installed."); break; }
    console.log(`\nUpdating ${entries.length} skill(s)…`);
    for (const [, meta] of entries) {
      console.log(`\n── ${meta.url}`);
      await installSkill(meta.url, { force, reinstall: true });
    }
    break;
  }

  default: {
    console.log(`
Usage:
  npx skills-installer get skills.txt        Install from URL list (skips existing)
  npx skills-installer get --reinstall ...   Overwrite already-installed skills
  npx skills-installer list                  Show installed skills
  npx skills-installer update                Re-fetch all installed skills
  npx skills-installer remove <n>         Remove a skill
  npx skills-installer scan <SKILL.md>       Scan a file without installing
`);
  }
}
