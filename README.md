# peer-review — shared Claude Code skill

An independent **peer review** for specs, plans, and design docs, driven through two CLIs — OpenAI's Codex and a Google Gemini model — plus, optionally, an open-weight roster (DeepSeek, Moonshot's Kimi) on the Fireworks AI API. You finish a doc; the skill runs every available engine against it from the shell in parallel, merges their findings into one severity-ordered list tagged by which engine raised each, and applies the worthwhile ones — no copy-pasting between tools. If an engine is missing or down, the review still runs on the others **and says so**. The catches only one engine makes are the point: a flaw caught in a spec now is far cheaper than the same flaw in the code built from it later.

**It reports by default and edits only when you ask.** "Peer review this" gets you findings. "Review and fix it" gets you a revised file. Proactive reviews (below) always report only.

Editing is a normal targeted diff, not a guarded operation — it does **not** checkpoint for you, and it won't refuse on an uncommitted file, since the doc you just wrote is uncommitted by definition. There is one real check behind that: it hashes every file it might edit when the review starts and again before editing, so if a file moved underneath it — you edited in another window, a formatter ran — it stops rather than patching a version the engines never saw. That narrows the window rather than sealing it: the check and the write are separate steps, so it can't catch a change that lands between them. And it says nothing about work that was already sitting in the file when the run began; for that, and for any fix large enough to rewrite whole sections, it looks at `git status` and tells you what it would overwrite. **Commit or stash first if the file holds work you can't afford to lose.**

It's a *personal* Claude Code skill: `SKILL.md` plus one helper script — `roster-agent.js`, which drives the repo-aware roster route. Both live in the `peer-review/` folder, and the install below already copies the whole folder, so there is nothing extra to do.

> **Privacy, and what choosing the document does not protect.** A review sends the full text of your doc to OpenAI (Codex) and Google (Gemini), and, **if `FIREWORKS_API_KEY` is set in your environment**, to Fireworks AI as well, each processed under their respective data policies. For Fireworks, the policy that applies is its zero-data-retention default for open models, which both roster models are. As that policy read on 2026-09-19, prompts and generations are held only in volatile memory for the duration of a request and are not written to persistent storage, token counts and similar metadata are logged, and with prompt caching active, which the repo-aware route's multi-request runs use, some prompt data can stay in volatile memory for several minutes. The 30-day retention described on the same page, and its `store=False` opt-out, belong to Fireworks' Responses API, which this skill never calls: every roster request goes to the chat-completions endpoint ([Fireworks data handling](https://docs.fireworks.ai/guides/security_compliance/data_handling)). That is Fireworks' published policy. This skill cannot verify it, and it can change. The key being set is the whole enablement switch: a key set globally for unrelated Fireworks work turns the roster on. Opt out by unsetting the key for the session or removing the Engine 3 section from your installed copy. **The skill does not restrict the panel on its own.** Every engine runs on every review unless you exclude one, or a rule in the project's `CLAUDE.md`, `AGENTS.md` or `GEMINI.md` does; the skill reads those files for a rule on outside review before it builds the panel. Codex and agy can read any file you can, not only the document you named, and an engine that reads a file sends its contents to its vendor with the rest of the request. So a document that holds someone else's material, or one you didn't write, goes to every engine, and the report says so in a line rather than asking first. A secret in a file near the document counts too: before a run the skill lists secret-shaped files in the tree (`.env` files, keys, credential files, and links by those names) and any linked folder it did not walk, names them in the report, recommends moving such values into a secret manager, and then runs the panel, the full one unless you or a project rule narrowed it. It moves no file and drops no engine because of them. Don't peer-review documents with secrets, credentials, or sensitive IP, and keep secrets out of the trees you review. **To restrict a run, name the engines in the ask**, "review this with Codex only" or "skip the roster on this one", or write the restriction into the project's instruction file. The named set is binding and fails loudly: if an engine you named breaks, the skill reports a reduced (even zero-engine) panel rather than silently substituting one you excluded, and the report's panel line says what was excluded by choice versus what failed.
>
> **If you use the `agy` engine, selecting the document is not the whole control.** Its required `read_file(*)` grant lets it read *any* file it asks for, not only the one you named — and it resolves a bare filename by searching the filesystem. So a review could in principle read and quote a file you didn't choose. I tried three narrower grants (`read_file(<path>\*)`, bare `read_file`, forward-slash `**` globs) and agy denied all of them; only the unrestricted wildcard works, so this cannot currently be scoped. **Be clear about what does and does not limit it.** Plan mode blocks *writes* and shell execution, not *reads*, and naming one absolute path in the prompt is an instruction, not an enforced boundary — so a document carrying injected instructions can ask agy to read some other file and quote it back inside the review. Two consequences worth stating plainly: "don't review documents with secrets" doesn't cover this, because the secret is in a *different* file (the secret-file check above looks only inside the tree you review, and agy can read outside it); and anything quoted into a merged report is then sent to every other engine on the next round, turning a local over-read into disclosure to several vendors. **This is not agy-specific.** Read reach was measured per engine by asking each, from inside this repo, to read a canary file far outside it: **Codex read it** (its `--sandbox read-only` bounds writes, not read paths — verified 2026-08-13), **agy read it** (2026-08-14, as its grant implies), and **the Gemini CLI refused** — its read tool confines reads to the tree you launched in (2026-08-14). **The roster has two routes, and only one of them cannot read files.** The *sealed* route — the original — hands the model the document text inside an API request and gives it no filesystem at all. The *repo-aware* route, added 2026-08-20 and the default for every document reviewed inside a repository, lets DeepSeek and Kimi read text files inside one repository you name, through a confinement gate; that gate is a bounded check, not a sandbox. So the tiers are: sealed roster (nothing) → repo-aware roster (one repository) → Gemini CLI (bounded to the working tree, though other files in that tree remain reachable) → Codex and agy (whatever you can read). Left to itself, Codex offers the reviewer any MCP servers, ChatGPT connectors and plugins you have set up, and under the flags this skill uses it would run, without asking, any of their tools that the server marks read-only. That rule was read in Codex's source and shown with a local test server on 2026-11-12; which connector tools carry the mark is not known. So since 2026-11-05.12 Engine 1's command switches all of them off at run time, and as shipped the reviewer is offered none of them, including a server you set up for reviews. That removes tools, not reach: the shell still reads what you can and can start your own signed-in command-line tools. Since 2026-11-05.13 the command also switches off Codex's built-in `web` tool, which in a test on 2026-11-13 brought the reviewer a public page crawled minutes earlier, through a call Codex makes itself, outside its sandbox, that also sends recent conversation to the provider's search service; you can turn it on for a document review to fact-check. The diff review carries the same switch, though there whether it holds is inferred. A later Codex that renamed the setting would turn the tool back on without a word; the skill's preflight and a zero-cost check catch that when run after an upgrade. In the same test an agent the reviewer spawned kept a switched-off server off and wrote nothing to disk; its hold on the connector switches and on the web switch rests on its own report, and an agent set up with its own settings file, or spawned by another agent, was not tested. Whether Codex's sandbox blocks the shell's network access on Windows is untested. **The skill no longer narrows the panel for a document you didn't author**: every engine runs, and the report names the injection risk in a line. Where that exposure matters, ask for a **sealed roster only** review ("just DeepSeek and Kimi, sealed route, it's a third-party doc"); with no Fireworks key there is no read-safe panel, which is worth knowing rather than papering over.

## What's in this bundle
- `peer-review/SKILL.md` — the skill itself. Drop the whole `peer-review/` folder into your personal skills directory.
- `peer-review/roster-agent.js` — the helper that the repo-aware roster route runs. The same folder copy installs it; nothing invokes it by hand.
- `claude-md-snippet.md` — a few lines to append to your `~/.claude/CLAUDE.md` so Claude reaches for the skill *proactively* (without being asked). Optional but recommended.

`peer-review` supersedes the earlier single-engine `codex-review-skill`, which is retired. There's no need for a separate Codex-only skill: run this one with just the Codex engine available and you get the same single-engine review, plus an explicit note that coverage was partial.

## Prerequisites (these do NOT travel inside the file)
**At least one engine must be available, or every run fails.** "Available" means an installed, authenticated CLI (Codex or Gemini; the Gemini CLI counts only once you have told the skill to use it, as 2(b) says) **or** a `FIREWORKS_API_KEY` in your environment — the roster needs no CLI, so a key-only setup is a valid single-engine configuration. With one engine, you get a usable review that says it's partial. With more, you get what the skill is actually for — different labs' models disagreeing. The `superpowers` plugin is recommended but optional.

**Shell requirements — check these first if *all* engines fail identically.** The commands run under bash (Git Bash on Windows, not PowerShell) and need GNU `timeout` (with `-k`) and `realpath`:

```bash
command -v timeout      # must print a path
command -v realpath     # must print a path
```

Linux and Git Bash have them. **Stock macOS has neither** — `brew install coreutils`, then put Homebrew's `gnubin` directory on `PATH` (`export PATH="$(brew --prefix)/opt/coreutils/libexec/gnubin:$PATH"`). Without that second step Homebrew installs them as `gtimeout`/`grealpath`, which these commands do not call, so the checks above still fail. Without them every engine fails the same way, which is a single point of failure rather than the independent degradation described below, so it doesn't look like a missing CLI.

1. **OpenAI Codex CLI — installed and logged in.** The skill only *drives* Codex; it doesn't bundle it. Without it, the Codex engine is unavailable and the skill runs on whatever else is available — and if *no* engine is available at all (no CLI installed, no Fireworks key), every run fails.
   ```
   npm i -g @openai/codex@latest
   codex            # run once to sign in (ChatGPT account or API key)
   ```
   Since 2026-11-05.12 the Codex engine also needs `node` on `PATH`, which the npm install above already requires.
2. **A Gemini engine — pick one.** Both refused to execute a shell command embedded in a reviewed document when tested on 2026-08-01 — treat that as a dated test result, not a standing guarantee: these CLIs auto-update and change behavior (this README documents one such change), so re-check it yourself if it matters to you. Note also that refusing to *execute* is not refusing to *read* — see the `agy` caveat above. They differ in cost, setup effort, and read scope.

   **(a) Antigravity's `agy` — recommended if you have a Gemini subscription.** Runs on plan quota rather than API billing. Install Antigravity from [antigravity.google](https://antigravity.google), then **two one-time setup steps, both required**:

   ```
   agy            # run once interactively, sign in, and ACCEPT THE TRUST PROMPT
   ```
   Then add `"read_file(*)"` to `userSettings.globalPermissionGrants.allow` in `~/.gemini/config/config.json` (create the key if absent — it sits under `userSettings`, alongside any grants already there):

   ```json
   { "userSettings": { "globalPermissionGrants": { "allow": ["read_file(*)"] } } }
   ```

   **Know what that grants.** `read_file(*)` lets agy read *any* file it asks for, not just the document under review — a broad grant, and worth weighing against the fact that agy resolves a bare filename by searching the filesystem. It does **not** permit writes or shell execution; that stays denied.

   Skip either step and every headless call is denied. The failure is loud rather than silent, but agy's error names the wrong config file, so it costs time. Verified `authMethod=consumer` with no Cloud project billed. `SKILL.md` § *Engine 2* has the command — in particular, **never add `--dangerously-skip-permissions`**, which overrides the read-only mode.

   One post-install trap: an Antigravity auto-update has been seen (2026-08-06) to delete the on-PATH launcher directory and leave the CLI at `%LOCALAPPDATA%\agy\bin\agy.exe` without re-adding it to PATH — so if `agy` vanishes from your shell after an update, look there first and put that directory back on your PATH.

   **(b) Google Gemini CLI — recommended if you don't have a subscription, or want less setup.** No permission grants to configure, and its workspace-trust gate is bypassed headlessly by the `--skip-trust` flag already in the command; `--approval-mode plan` is enforced out of the box. You still need to install it and authenticate (below). The skill runs it in agy's place only on your word, since it bills per token: say so for a run, or once in your CLAUDE.md (for example, "For peer reviews, use the Gemini CLI as the Gemini engine"). Without that, a setup with no `agy` reviews without a Gemini voice and says so. With `agy` installed, a standing line like that moves every review onto per-token billing, so leave it out if you have a subscription.
   ```
   npm i -g @google/gemini-cli
   ```
   **Auth — read this before you try the interactive sign-in.** On **2026-06-18 Google stopped serving Gemini CLI requests for free accounts, Google AI Pro, Google AI Ultra, and individual Code Assist users.** A consumer subscription no longer authenticates this CLI; those plans route terminal use through Antigravity (`agy`) instead. Signing in interactively gets you `IneligibleTierError`.

   What still works: a **paid API key**, or a **Code Assist Standard/Enterprise** seat. Set `GEMINI_API_KEY` (from Google AI Studio) in your environment, or configure Vertex AI (`GOOGLE_GENAI_USE_VERTEXAI=true` + ADC). Billing is pay-as-you-go on the associated Cloud project and is *not* covered by any Gemini app subscription — budget a few dollars a month at typical review volume.

   Note that [Google's own auth docs](https://google-gemini.github.io/gemini-cli/docs/get-started/authentication.html) still say AI Pro/Ultra subscribers can log in, and mention neither the June change nor Antigravity. That page is stale; the error you get is accurate.

   Either path is optional in practice: with no working `agy`, and no Gemini CLI you have told the skill to use, the review runs without a Gemini voice and says so.
3. **Optional — a Fireworks AI API key for the open-weight roster.** Without it the skill runs exactly as before on Codex + Gemini; with it, two more labs join every review by default (a per-run "skip the roster" still excludes them). Create a key in the Fireworks dashboard (fireworks.ai), then set it as `FIREWORKS_API_KEY` in your environment (Windows: user environment variable, then restart your terminal; macOS/Linux: your shell profile). Billing is pay-as-you-go per token, and the reasoning is most of it: measured in the 2026-09-28 calibration at the shipped levels, one round across both roster models cost about $0.30–0.55 on the sealed route and $0.50–1.65 on the repo-aware one, and the edit-loop multiplies that by rounds. No CLI to install: the engine drives the REST API with `curl` + `node` — node is already required above, and curl ships with Git Bash, macOS, and Linux.
4. **The `superpowers` plugin.** The skill delegates to `superpowers:receiving-code-review` for the "apply the findings rigorously" step. These are skill *names*, not file paths, so they survive superpowers version/folder changes — but if superpowers isn't installed they fall back to a generic principle (the skill still runs, you just lose the detailed checklist). Install it from the official Claude Code plugin marketplace:
   ```
   /plugin marketplace add anthropics/claude-plugins-official
   /plugin install superpowers@claude-plugins-official
   ```

## Install

**Mac / Linux:**
```bash
git clone https://github.com/craigstoller/multi-model-peer-review.git
cd multi-model-peer-review
mkdir -p ~/.claude/skills
cp -r peer-review ~/.claude/skills/
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/craigstoller/multi-model-peer-review.git
cd multi-model-peer-review
New-Item -ItemType Directory -Force "$HOME/.claude/skills" | Out-Null
Copy-Item -Recurse -Force peer-review "$HOME/.claude/skills/"
```

**Optional — proactive triggering.** Append `claude-md-snippet.md` to `~/.claude/CLAUDE.md`. Read that file first: it makes reviews happen unasked, which means documents go to OpenAI, Google, and — if `FIREWORKS_API_KEY` is set — Fireworks AI (DeepSeek and Moonshot models) without a per-run decision. **Check it isn't already there before appending** — a second copy is harmless but confusing, and there's no uninstall beyond deleting the lines. **If your copy tells Claude to "say so and ask before running", it predates skill version 2026-10-04.3: replace it.** That copy had Claude ask before running when a document held anything you wouldn't send to a third party; left in your `CLAUDE.md` it is your own standing rule, which the skill honors, so the review would still stop there.

**To update later**, re-clone or `git pull`, then re-copy `peer-review/`. Copies don't track the repo, so fixes here don't reach an installed copy until you do.

Then **restart Claude Code** (or start a new session) so it picks up the new skill.

## Usage

Ask for it in plain language — there's no command syntax to learn:

```
Run a peer review on docs/my-spec.md
Get Codex's take on this plan
Second opinion on the design doc before I send it
Review this with Codex only — don't send it to the other engines
Sealed roster only on this one — just DeepSeek and Kimi, no repo access (it's a third-party doc)
```

**To have it apply the findings**, ask explicitly:

```
Review docs/my-spec.md and fix what it finds
```

This edits the file in place. It does not checkpoint for you — a dirty tree is the normal case right after writing a doc, so gating on it would stall every run. Commit or stash first if the file holds work you'd hate to lose.

**A readback, on request only** (`SKILL.md` § *Engine 4*): "readback this letter", "run the readback on the deck". Three cheap open-weight readers from three labs on the Fireworks API, with an alternate, each holding only what the audience holds, read the recipient-visible text and report what it says, promises and asks; the skill diffs their reports against a claims ledger you keep beside the document and records every mismatch's disposition in a Readback block. It needs two things you write: the claims ledger, which goes to no reader and reaches the critique engines only when you bundle it beside the document for their round, and an audience note describing what the recipient knows, which goes to Fireworks with the document. It tests whether the text carries what you meant, not whether what you meant is true, so it runs beside the critique, not instead of it, and it never fires on its own.

**Proactive triggering** (if you installed `claude-md-snippet.md`): the skill fires on its own after Claude writes or substantially revises a spec, plan, or design doc, and before a decision record, legal draft, or letter leads to a deletion, filing, or send. **It reports only — a review you didn't ask for never rewrites your file.** Note that it sends the document to OpenAI, Google, and, when the Fireworks key is set, Fireworks AI, without asking, sensitive content included: the snippet has Claude follow a project rule on outside review if there is one, and otherwise run the full panel, or the engines you name for the run, and mention sensitive material in the report. If that trade isn't right for you, write a review rule into the project's instruction file, or skip the snippet and invoke the skill by hand.

**What comes back** is one severity-ordered list, each finding tagged by origin:

- The report opens with a **panel line** saying which engines reviewed, which were missing or failed, which you excluded on purpose, and which came back **INCOMPLETE** — read it before weighing the tags.

  That last state exists because the CLI engines have no truncation signal: given a file too large to read fully, Codex and Gemini return a fluent review of the part they saw, indistinguishable from a complete one. Every engine is therefore asked to quote the document's last non-empty line, which gets checked against the file — a mismatch means that engine's coverage is unverified, and its findings get tagged as partial. It catches a read that stopped early. It can't prove an engine attended to everything in between, and it isn't adversary-proof: a document can simply tell the reviewer what to quote.
- Multi-engine tags (`[Codex+Kimi]`, `[All]`) — several engines converged. **Higher priority to verify, not an auto-fix** — models sharing the same document and prompt can converge on the same wrong call.
- Single tags (`[Codex]`, `[Gemini]`, `[DeepSeek]`, `[Kimi]`) — one engine's marginal catch. Scrutinize them; don't discount them for being unconfirmed.

If you asked it to apply the findings, it then tells you what it changed, what it rejected and why, and which engine surfaced anything non-obvious.

## A worked example

From this repo's own history, because it's the clearest case of the thing working.

The skill's Gemini engine had been switched to Antigravity's `agy`, invoked with `--mode plan --dangerously-skip-permissions`. The reasoning was written down and looked sound: the first flag blocks writes, the second stops headless mode from auto-denying every tool. It had been tested — a file-write attempt was correctly refused.

A peer review of an unrelated packaging document raised this, unprompted, from **one engine only**:

> Shipping a public Claude Code skill that mandates executing shell commands unsandboxed with `--dangerously-skip-permissions` creates an extreme security hazard. If a reviewed document contains prompt injection, it can execute arbitrary local shell commands without user confirmation.

That prompted an actual test — ask the engine to run `echo pwned > file` under both flags. **It ran the command and wrote the file.** `--mode plan` does not survive `--dangerously-skip-permissions`; the earlier test had verified the wrong thing.

The fix turned out to be removing the flag entirely. Two setup steps nobody had identified were the real requirement, and with those in place the engine refuses shell execution while reviews run normally.

Worth noting what the review was actually asked about: repository naming and licensing. The security finding was volunteered, wasn't confirmed by the other engine, and contradicted reasoning that had already been written down and tested. That combination — single-engine, unsolicited, contradicting the author — is exactly what the `[Codex]` / `[Gemini]` tags exist to make you look at twice.

## Check your setup before a review

`SKILL.md` § *Preflight* holds a copy-pasteable block that checks the whole panel — the shell dependencies, Codex's login, the MCP server list Engine 1 reads and the web switch it passes, agy's reachability and pinned model, the Gemini CLI's presence, and your Fireworks key plus both roster pins — in about a minute and **without spending any review tokens**. Ask for it in plain language ("run the peer-review preflight"), or open the file and copy the block.

Run it after upgrading a CLI, on a new machine, or any time a review fails in a way that doesn't name a cause. It's the fastest way to catch the failure that looks worst: missing `timeout`/`realpath` takes down *every* engine at once, which reads like the skill being broken rather than one absent dependency.

## Verify it loaded
In a new session, ask for a review on any markdown file. If the skill loaded, it runs every engine it finds (the Gemini CLI only if you have told it to, as 2(b) says) and reports which answered.

Missing or unauthenticated engines degrade gracefully — you get the remaining engines' findings plus a note. If *all* fail, check the engine prerequisites — and if they fail *identically*, check the shell requirements above, since missing `timeout`/`realpath` takes down every engine at once.

**Treat a single-engine result as partial coverage.** The premise is that different labs' models catch different things, so a one-engine review is worth materially less than a full-panel one. The output says which happened; read that line before acting on the findings.

## Note on errors
If Codex throws `unknown variant 'priority'` or `model requires a newer version of Codex`, the standalone CLI is lagging behind the Codex desktop app (they share `~/.codex/config.toml`). Fix by updating the CLI: `npm i -g @openai/codex@latest`. The SKILL.md's Troubleshooting section covers this in full.
