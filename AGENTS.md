# Agents guide

Follow `~/.oliviaos/DEV-STANDARD.md` (or the copy in the OliviaOS rules). This file
adds what is specific to this repository and wins where it differs.

oliviaos-guard is a Claude Code plugin (a mod) that enforces the OliviaOS Rule with
hooks. **This repository is public**: no secrets, host names, addresses or private
infrastructure details in code, tests, comments, commits or PR text.

- **Risk tier:** T1 (runs inside Olivia's own sessions). Changes to what the hooks
  block, allow or send are permission logic: human-only (DEV-STANDARD §2; no auto-merge).
- **Build:** none. Claude Code loads `hooks/register.tsx` directly.
- **Test:** `claude plugin test .` and `claude plugin validate .` (must pass before pushing)
- **Lint / types:** no separate step. `claude plugin validate .` prints type warnings; do not add new ones.
- **Run locally:** `claude --plugin-dir .` loads this checkout for one session. No
  config file and no `.env`.
- **Deploy:** merging to `main` is the release; installs update through the plugin
  marketplace. Raise `version` in `.claude-plugin/plugin.json` with every change to
  behaviour. Rollback: `git revert` in a new PR, with the version raised again.
- **Decisions log:** `README.md` describes the current behaviour; update it in the
  same PR as a behaviour change.

## Human-only paths

A PR that touches any of these waits for Olivia, in addition to DEV-STANDARD §2. This repository's list
is `.github/human-only-paths`; a global list applies on top. To check a PR, run
`~/.oliviaos/scripts/human-only-files botsarefuture/oliviaos-guard <pr>`: any file it prints makes the PR
human-only. It reads the list from the base branch. A new sensitive file is added to the list in the
same PR.

Rules:
1. Branch per task, never commit to `main`. Small PRs, Conventional Commits, body says why.
2. Bug fix = regression test. Feature = tests for main path + one failure path.
3. Fill in the PR template, including risk tier and rollback.
4. Get an independent review (fresh agent, `/code-review high`; `/security-review` for security-relevant changes). You never approve your own work.
5. Say plainly what you could not run or verify.
6. After opening a PR: push, run `~/.oliviaos/scripts/agent-review` (fresh independent reviewer on the
   subscription, posts the `agent-review` status), fix BLOCK findings and rerun after every push.
   Then, only if `gh api repos/{owner}/{repo}/rules/branches/main` lists those checks as
   required, enable auto-merge: `gh pr merge --auto --squash`. If it does not, or the call
   fails, never use `--auto` (it can merge at once); leave the PR for Olivia. With auto-merge on, GitHub merges once required checks
   (`tests`, `secrets`, `dependency-review`, `agent-review`) pass. PRs touching human-only paths wait for Olivia (no auto-merge); do not try to avoid them.
7. Merged and broken → revert first (`git revert`, new PR), debug second.

<!-- caveman-blocks:start -->
BLOCKS. Scripts in this repo are reusable blocks in .blocks/. Rules:
1. Check the block index below first. If a block fits, run it. If one almost fits, add a param to it.
2. A script you would run twice, or over ~10 lines, becomes a block, not a heredoc or a /tmp file.
3. Inputs are params. No hardcoded paths, ids, ports or dates.
4. Print one small JSON object: the answer, not the data. Filter, count and truncate in code.
5. Exit 0 on success, non-zero with {"error": ...} on failure.
6. Safe to re-run: idempotent, no prompts, cleans up after itself.
7. Header first: name, summary, params, effects, example. caveman-blocks lint checks it.
8. Compose: call existing blocks with caveman-blocks run instead of copying their code.

json-peek     --path <path> [--depth 2]         Shape of a JSON or JSONL file: keys, row count, one sample.…
replace-in-file --path <path> --old <str> --new <str> [--count 1] [--dry-run] Replace exact text in a file,…
<!-- caveman-blocks:end -->
