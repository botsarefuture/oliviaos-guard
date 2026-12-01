# oliviaos-guard

Turns the OliviaOS Rule (`~/.oliviaos/RULES.md`) from text into hooks, so no session has to remember it.

- **HARD STOPS denied**: live `/var/lib/pve-cluster/` access, `pkill -f` over SSH, daytime DB dumps on prod (08–23 Helsinki), prod reboots without `OLIVIAOS_HARD_RESTART=1`.
- **Secrets stay out of transcripts** (since 0.12.0):
  - A prompt from the user that holds a secret-looking value (a known token shape, a private key block, a password in a URL, or "password is X" where X looks like a password) reaches the model with the value masked, plus a note to tell her it must be changed. The value itself is still in the transcript file on disk, which is why it must be changed.
  - A Bash command that would print a secret file's content is refused (since 0.13.0 this reads the command, not only its text; Read deny rules do not cover Bash). Secret files: `.env` and `.env.*` (not `.example`, `.sample`, `.template`, `.dist`), `~/.ssh/id_*` (not `.pub`), `~/.aws/credentials`, `~/.netrc`, key, token and secrets files. Printing tools: `cat`, `less`, `head`, `tail`, `grep`, `sed`, `awk`, `cut`, `sort`, `diff`, `base64`, `xxd`, `jq` and similar, also over ssh, in `bash -c` and in containers.
  - So is printing the environment (`env`, `printenv`, `export -p`, `docker inspect` without `--format`, `docker compose config`).
  - So is sending either one to a network tool (`env | curl ...`, `curl -d @.env`, `scp ~/.ssh/id_rsa host:`).
  - So is copying or redirecting a secret file to a name that no longer marks it as secret (`cp .env /tmp/x`), directly into `/tmp` or `/dev/shm`, or a private key to another host. Backups under `~/.oliviaos/backups/` or `oliviaos-backups/`, targets named like a secret file (`.env.bak`), and copies into a folder that keep the name (`cp ../main/.env .`, `scp .env host:/opt/app/`) pass. A folder target ends with `/`, or is `.`, `..` or a `../` path.
  - Names, counts, hashes and redacted output pass, and so does `.env.example`. The refusal points to `.env.example` and the infra map. `OLIVIAOS_PRINT_SECRET=1` in the command lets one through after the reason is logged.
  - Known gaps, on purpose (a seatbelt, not a jail): `source .env` and then `echo`, `echo $TOKEN`, `grep -r` over a folder, `find -exec`, `git log -p`, a variable or `$(...)` as the command or file name (`F=.env; cat $F`), a copy into a `$VAR` folder, here-strings, sed's `e` command, a file opened on another descriptor (`exec 3<.env; cat <&3`), a name written with a brace or glob (`cat .e*`), the lines of a multi-line value that hold no `=` in a names-only view, python or node one-liners, a file written first and uploaded later, copying a whole folder that holds a secret.
  - The Read tool is refused on such files.
- **No dump under a web root** (since 0.12.0): a command that writes a database dump or a backup archive under `/var/www`, `public_html`, `htdocs` or the nginx html folder is refused. Moving one out is allowed. Known gap: a tool that takes the path as a bare argument (`wp db export PATH`) is not caught.
- **Auto-log**: successful state-changing Bash commands (remote systemctl/docker/qm/rm…, git push, rsync, scp, deploys) go to `~/.oliviaos/decisions.md` via `~/.oliviaos/scripts/log`, class `auto-logged`, secrets redacted.
- **Carry-forward**: every `Agent` and `start_session` brief gets the OliviaOS rule + caveman + model-tiering line if missing.
- **Model tiering**: subagents and new sessions started without a model get Haiku for read-only work, Sonnet by default; architecture, security/auth, planning and hard debugging keep the session's model. A model that is set is never changed.
- **Infra map first**: a prompt about infrastructure (generic words, or host names learned from earlier `infra_get` results, stored only on your machine) gets a short reminder to call `infra_get` until the map is loaded. Server actions are logged with `infra map loaded first: yes/no`, and once per session an `infra-check` entry says whether the map was loaded before an infra answer. Reminder only, never blocks; the prompt text is not recorded.
- **Status line**: `OliviaOS · N logged · N sent · M blocked · night`.
- **Autonomy, always**: a system-prompt section tells every session to decide reversible work itself. A question to Olivia (AskUserQuestion, blocking `ask_olivia`) that asks permission is refused unless it starts with `IRREVERSIBLE+LIVE:` and says why no backup is possible. Blocking `ask_olivia` with a `default_action` is turned non-blocking.
- **Next-step box and yes/no questions**: a `wrap_up` question or `AskUserQuestion` whose answers are yes / no (or that asks permission in words) is refused unless it starts with `IRREVERSIBLE+LIVE:`. Questions about sending, paying or permanent deletion pass. Plain closing text cannot be blocked.
- **Caveman voice, everywhere**: every session gets the voice rule in its system prompt and a one-line reminder with each prompt: chat, recaps, reports, agent briefs. Full sentences stay for warnings, irreversible steps, questions, and anything saved or sent to other people. `stop caveman` / `normal mode` from the user turns it off for the session, `/caveman` turns it on.
- **Decisions and preferences**: the system prompt says to consult a stronger model before decisions that matter (the `advisor` tool, else an Agent with `model: "opus"`), not for trivial choices. A subagent or session brief that asks for a consult (brainstorm, best way, which approach, trade-offs, second opinion) and has no model gets Opus explicitly. `~/.oliviaos/preferences.md` (if present) goes into every session's system prompt: the quick list at its top, up to the first line of dashes (`---`), in full; the detailed entries below that line stay in the file. A file with no such line is cut at 12 KB: act on it and say so; her explicit answers win. A prompt from Olivia that looks like a correction ("no,", "don't", "I prefer", "from now on", "älä", "jatkossa"…) gets a one-line reminder to record a durable preference. Nudges only, never blocks; the file's content stays on your machine.
- **Night guard, 23:00–08:00 Helsinki**: AskUserQuestion, PushNotification and blocking `ask_olivia` are refused. Proactive file sends go quietly. A night section in the system prompt says: decide yourself, contain only (stop, pause, roll back), hold real decisions for the ~10:00 report.

## Install

```bash
claude plugin marketplace add botsarefuture/oliviaos-skill
claude plugin install oliviaos-guard@oliviaos
```

(The `oliviaos` marketplace in `botsarefuture/oliviaos-skill` lists this repo next to the OliviaOS skill. This repo is also a marketplace of its own: `/plugin install oliviaos-guard --marketplace botsarefuture/oliviaos-guard`.)
