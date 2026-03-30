# skills-installer

Install Claude SKILL.md files from a list of URLs — no setup, one command.

---

## How to use it

**1. Create a `skills.txt` file and paste in your URLs, one per line:**

```
https://github.com/your-org/skills/tree/main/docx/
https://github.com/your-org/skills/tree/main/pdf/
https://github.com/your-org/skills/tree/main/xlsx/
```

Lines starting with `#` are comments and are ignored. Blank lines are ignored.

**2. Run this one command:**

```bash
npx skills-installer get skills.txt
```

That's it. No installation, no setup. `npx` fetches the tool automatically the first time you run it.

Skills are saved to `~/.skills/`. Already-installed skills are skipped, so you can run this as many times as you like.

---

## Other commands

```bash
# See what's installed
npx skills-installer list

# Re-install everything (pick up updates)
npx skills-installer update

# Overwrite skills that are already installed
npx skills-installer get --reinstall skills.txt

# Remove a skill
npx skills-installer remove docx

# Scan a local SKILL.md file without installing it
npx skills-installer scan ./my-skill/SKILL.md
```

---

## URL formats

Any of these work in your `skills.txt`:

```
# A GitHub repo root URL — scans recursively from repo root
https://github.com/owner/repo

# A GitHub directory — installs every skill found inside it, recursively
https://github.com/owner/repo/tree/main/skills/

# A single skill
https://github.com/owner/repo/tree/main/docx/

# A direct link to a SKILL.md file
https://raw.githubusercontent.com/owner/repo/main/docx/SKILL.md
```

If a URL points at a directory containing multiple skills, all of them are installed automatically. You don't need to list each one individually.

---

## Security

Every file is scanned before it's written to disk. SKILL.md files are injected into Claude's system prompt, which makes them a potential attack surface for prompt injection.

High-confidence prompt-injection and exfiltration patterns are **blocked** by default. Lower-confidence signals (for example role markers, shell/code snippets, or long encoded-looking strings) are reported as **warnings** so legitimate security and tooling skills can still install. You'll see a clear report during install. Use `--force` to override blockers, but only after reviewing the file yourself.

---

## GitHub rate limits

The tool uses the GitHub API to walk directory URLs. Unauthenticated requests are limited to 60/hr. If you hit the limit, set a GitHub token:

```bash
export GITHUB_TOKEN=ghp_your_token_here
npx skills-installer get skills.txt
```

A token with no scopes works fine for public repos.
