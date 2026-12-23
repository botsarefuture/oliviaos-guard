---
name: oliviaos-guard
description: How to work with the oliviaos-guard mod, which enforces the OliviaOS Rule in every Claude Code session. Use when a tool call or question is refused with "oliviaos-guard:", when the status line shows "OliviaOS · … blocked", or when Olivia asks what the guard does, what it blocked, or how to get past a block for a good reason.
---

# oliviaos-guard

The guard is a set of hooks that runs in every session where this plugin is on. It
enforces the OliviaOS Rule; it does not replace it. The full rules come live from
the OliviaOS connector's `rules_get` and are in your system prompt.

## What it does

- **Secrets (refused or masked):** a Bash command that prints a secret file or the
  environment, sends either to a network tool, or copies a secret file to a name that no
  longer marks it as secret, and the Read tool on such a file, are refused: use
  `.env.example`, the infra map, or names, sizes and hashes
  (`cut -d= -f1 FILE`, `wc -c FILE`, `shasum -a 256 FILE`, `ssh-keygen -lf KEY`,
  `docker inspect --format ...`). Back up to `~/.oliviaos/backups/` or `/root/oliviaos-backups/`.
  If a refusal is wrong, log why and rerun with
  `OLIVIAOS_PRINT_SECRET=1`. A secret in the user's prompt arrives masked as
  `[SECRET REMOVED BY GUARD: ...]`: never ask for it again; say it must be changed.
- **Web roots (refused):** writing a dump or backup archive under a web root. Use
  `/root/oliviaos-backups/` on the host.
- **Hard stops (refused):** opening or writing `/var/lib/pve-cluster/*.db` over SSH;
  `pkill -f <pattern>` over SSH; daytime (08–23 Helsinki) `mongodump`/`pg_dump`/
  `mysqldump` on a prod host; rebooting a prod host.
- **Logs every state change** that succeeded (remote systemctl/docker/qm/rm…,
  `git push`, rsync, scp, deploys) to `~/.oliviaos/decisions.md` and sends it to
  OliviaOS with `report_work`. Secrets are redacted first.
- **Logs and reports every block too** (class `blocked`), with what and why.
- **Autonomy:** a question to Olivia that asks permission ("should I…", "want me
  to…") is refused unless it starts with `IRREVERSIBLE+LIVE:`.
- **Night guard, 23:00–08:00 Helsinki:** no questions, no phone notifications, no
  blocking `ask_olivia`. A factual question is allowed while Olivia is chatting.
- **Infra map first:** an infrastructure prompt gets a reminder to call `infra_get` (and `infra_observed` for live facts) before answering or acting; never answer infra questions from memory. It never blocks. The log records whether the map was loaded.
- **No permission questions:** the next-step box (`wrap_up` ask) and yes / no `AskUserQuestion` are refused for reversible work. Do the work and report it; do not move the question into your closing text.
- **Caveman voice:** talk caveman everywhere (chat, recaps, reports, briefs). Full sentences for warnings, irreversible steps, questions, and anything saved or sent to others. Off only on the user's `stop caveman` / `normal mode`.
- **Decisions and preferences:** consult a stronger model before decisions that matter (`advisor`, else an Agent with `model: "opus"`); a brief that asks for a consult (brainstorm, best way, trade-offs, second opinion) gets Opus. `~/.oliviaos/preferences.md` is in the system prompt: act on it and say so. A correction from Olivia gets a reminder to record it there (or in project memory). Nudges only, never blocks.
- **Model tiering:** an `Agent` or `start_session` call with no model gets the cheapest that fits: Haiku for read-only work (search, read, status, summaries, Explore), Sonnet by default, and no change (inherits) for architecture, security/auth, planning or hard debugging. A model you set is never changed; forks are left alone.
- **Permission prompts to OliviaOS (0.11.0):** every Claude Code permission prompt is also sent to
  Olivia's OliviaOS inbox as a notice (`ask_olivia`, session `oliviaos-guard`; at night only a report).
  Observe only: the guard never answers a prompt, and an answer in OliviaOS does not approve it.
- **Classifier blocks recorded (0.11.0):** each auto-mode permission denial is logged (class
  `classifier-block`) to `decisions.md` and OliviaOS, so reversible ones can move into
  `autoMode.allow` (Olivia runs `~/.oliviaos/scripts/tidy-settings`-style scripts; agents never edit
  their own permission settings).
- **Briefs:** adds the OliviaOS carry-forward line to every subagent and session
  brief that lacks it.

## When you are blocked

The deny text says why and what to do instead. Do that; do not reword the command
to slip past the check.

- `pkill -f` over SSH: use a bracketed pattern that cannot match its own shell
  (`pkill -f '[n]ode server'`), a PID from `pgrep -a`, or `systemctl stop <unit>`.
- Proxmox cluster db: read the folder (`ls`, `stat`) or use `pvesh`, `qm config`,
  `vzdump`.
- Prod DB dump in the day: run it 23:00–08:00, or dump from a replica or snapshot.
- Prod reboot: reload or restart the one service first. If the box is truly
  wedged, log why with `~/.oliviaos/scripts/log`, then add `OLIVIAOS_HARD_RESTART=1`
  to the command.
- Permission question: decide reversible work yourself and report after. Ask only
  when it is irreversible + Live with no backup possible, starting the question
  with `IRREVERSIBLE+LIVE:` and saying why.
- Night: contain only (stop, pause, roll back), put the real decision in
  `report_work` and give it to your team lead.
- Decisions: do not use `ask_olivia`. A decision goes to your team lead, then the
  Product Lead; only the central Intake Agent files it for Olivia, in Hub Requests. Urgent
  security alerts go to Olivia at once in chat. Silence is never consent.

## Where to look

- Status line: `OliviaOS · N logged · N sent (N queued) · M blocked · night`.
- Every entry: `~/.oliviaos/decisions.md` and the OliviaOS inbox.
- Source: https://github.com/botsarefuture/oliviaos-guard (listed in the oliviaos-skill marketplace).
