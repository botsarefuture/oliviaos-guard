import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

// OliviaOS guard: turns ~/.oliviaos/RULES.md from text into hooks.
// 1. Bash HARD STOPS are denied with the reason and what to do instead.
// 2. State-changing Bash commands that succeed are auto-logged to
//    ~/.oliviaos/decisions.md (secrets redacted, class "auto-logged").
// 3. Agent / start_session briefs get the OliviaOS carry-forward line.
// 2b. Each auto-logged change is also sent to OliviaOS (report_work), one
//     report per command; unsent ones queue and go with the next send.
// 4. Every block is logged and reported too (class "blocked"), so Olivia sees
//    what the guard stopped and why.
// 5. Rules come live from the OliviaOS skill's MCP (rules_get), falling back
//    to ~/.oliviaos/RULES.md, and go into every session's system prompt.
// 6. Status line: "OliviaOS · N logged · N sent · M blocked · night".
// 9. Decisions and preferences: briefs for a decision consult get Opus, the
//    system prompt says to consult a stronger model on decisions that matter,
//    ~/.oliviaos/preferences.md goes into every session's system prompt, and a
//    correction from Olivia gets a reminder to record it. Nudges only.
// 8. Infra map first: a prompt about infrastructure gets a reminder to call
//    infra_get until the map is loaded, and the log says whether it was loaded
//    before an infra answer or a server action. Reminder only, never blocks.
// Blocks stay to what the rules need: a read-only look, a safe pattern or
// Olivia being awake lets the command or question through.

const logged = atom({ plugin: 'oliviaos-guard', key: 'logged' } as const, 0, { shape: 'n-1' })
type Report = { title: string; summary: string; what: string; project: string; cls?: string; revert?: string }
const pending = atom({ plugin: 'oliviaos-guard', key: 'pending' } as const, [] as Report[], { shape: 'reports-1' })
const sent = atom({ plugin: 'oliviaos-guard', key: 'sent' } as const, 0, { shape: 'n-1' })
const tieredCount = atom({ plugin: 'oliviaos-guard', key: 'tiered' } as const, 0, { shape: 'n-1' })
const blocked = atom({ plugin: 'oliviaos-guard', key: 'blocked' } as const, 0, { shape: 'n-1' })
const mapLoaded = atom({ plugin: 'oliviaos-guard', key: 'mapLoaded' } as const, false, { shape: 'b-1' })
const caveman = atom({ plugin: 'oliviaos-guard', key: 'caveman' } as const, true, { shape: 'b-1' })
const mapNoted = atom({ plugin: 'oliviaos-guard', key: 'mapNoted' } as const, [] as string[], { shape: 's-1' })

export const CARRY =
  'Follow the OliviaOS Rule in `~/.oliviaos/RULES.md` — decide by reversibility × reach, ' +
  'make irreversible things reversible then do them, ask only for irreversible+Live. ' +
  'Log state changes via `~/.oliviaos/scripts/log`. Use caveman voice. Follow model tiering. ' +
  'Consult a stronger model (advisor / Opus subagent) before decisions that matter. ' +
  'Read `~/.oliviaos/preferences.md` and act on it; her explicit answers win. ' +
  'Never print a secret value: names, sizes or hashes only. Never write a dump or backup under a web root.'

const PROD = /\b(moso-prod|lc-main|lc-db|lc-email|ax41|xeon|prod)\b/i
const SSH = /\bssh\b/
const PVE_TOUCH = /\b(sqlite3|cp|mv|rm|rsync|tar|dd|tee|truncate|vi|vim|nano)\b|sed\s+-i|>\s*\/var\/lib\/pve-cluster/

// ---------- helpers (exported for tests) ----------

export function helsinkiHour(now: Date = new Date()): number {
  try {
    const h = now.toLocaleString('en-GB', { timeZone: 'Europe/Helsinki', hour: '2-digit', hour12: false })
    const n = parseInt(h, 10)
    if (!Number.isNaN(n)) return n % 24
  } catch {}
  // Fallback: EET/EEST approximation (UTC+2 Nov–Mar, UTC+3 Apr–Oct).
  const m = now.getUTCMonth()
  const off = m >= 3 && m <= 9 ? 3 : 2
  return (now.getUTCHours() + off) % 24
}

export const isNight = (hour: number) => hour >= 23 || hour < 8

/**
 * Drops text that is a message, not a command: commit/PR/log messages and
 * heredoc bodies. Without this, writing ABOUT a hard stop gets blocked.
 */
export function commandPart(cmd: string): string {
  return cmd
    .replace(/<<-?\s*['"]?(\w+)['"]?[\s\S]*?\n\1\b/g, ' ')
    .replace(/(\.oliviaos\/scripts\/log)((?:\s+(?:"(?:[^"\\]|\\.)*"|'[^']*'))+)/g, '$1')
    .replace(/(\s(?:-m|--message|--body|--title|--description|-f\s+message=|-f\s+body=|-f\s+title=))\s*(?:"(?:[^"\\]|\\.)*"|'[^']*')/g, '$1 MSG')
    .replace(/(\s(?:-m|--message|--body|--title|-f\s+message=))\s*"\$\(cat[\s\S]*?\)"/g, '$1 MSG')
}

/** Returns a deny reason when the command hits a HARD STOP, else undefined. */
export function hardStop(rawCmd: string, hour: number): string | undefined {
  const cmd = commandPart(rawCmd)
  // Reading is fine (ls, cat, stat, grep). Opening the db or writing into the folder is what locked pmxcfs.
  if (/\/var\/lib\/pve-cluster\//.test(cmd) && SSH.test(cmd) && PVE_TOUCH.test(cmd))
    return 'HARD STOP: never open or write /var/lib/pve-cluster/*.db live (2026-11-20 sqlite lock caused a cluster outage). Reading the folder (ls, stat) is fine. Use Proxmox tooling (vzdump, pvesh, qm config) instead.'

  // pkill -f over SSH matches the remote shell that carries the pattern, so it kills its own session.
  // A bracketed pattern ('[n]ode') cannot match itself and is safe.
  const pk = /\bpkill\s+(?:-[a-zA-Z]+\s+)*?-[a-zA-Z]*f[a-zA-Z]*\s+(?:-[a-zA-Z]+\s+)*['"]?([^\s'";&|()]+)/.exec(cmd)
  const pat = pk?.[1] ?? ''
  if (SSH.test(cmd) && pat && !/\[[^\]]+\]/.test(pat))
    return `HARD STOP: \`pkill -f ${pat}\` over SSH also matches the remote shell running it and kills your own session. Use a bracketed pattern that cannot match itself (pkill -f '[${pat.slice(0, 1)}]${pat.slice(1)}'), a PID from pgrep -a, or systemctl stop <unit>.`

  if (SSH.test(cmd) && PROD.test(cmd) && /\b(mongodump|pg_dump|pg_dumpall|mysqldump)\b/.test(cmd) && !isNight(hour))
    return `HARD STOP: no daytime DB dumps on production (it took the site down). It is ${hour}:00 Helsinki. Run it 23:00–08:00, or dump from a replica/snapshot.`

  if (
    SSH.test(cmd) && PROD.test(cmd) &&
    /\b(reboot|shutdown\s+-r|systemctl\s+reboot|qm\s+reboot|qm\s+reset|pct\s+reboot)\b/.test(cmd) &&
    !/OLIVIAOS_HARD_RESTART=1/.test(cmd)
  )
    return 'PROD UPTIME: reboot is the last resort. Try reload/graceful restart first. If the box is truly wedged, log why with ~/.oliviaos/scripts/log, then rerun with `OLIVIAOS_HARD_RESTART=1` in the command.'

  return undefined
}

// ---------- reading a command line ----------

/** One simple command: its words, the files it reads with `<` and the files its stdout goes to. */
export type Cmd = { words: string[]; inputs: string[]; outputs: string[] }

/** Escapes the quotes of a heredoc body's plain text; those inside `$(...)` belong to the command there. */
function escapeText(body: string): string {
  let depth = 0
  let out = ''
  for (let i = 0; i < body.length; i++) {
    const c = body.charAt(i)
    if (c === '$' && body[i + 1] === '(') { depth++; out += '$('; i++; continue }
    if (depth && c === '(') depth++
    else if (depth && c === ')') depth--
    out += c === '"' && !depth ? '\\"' : c
  }
  return out
}

/** Where the quote opened at i closes (the end of the text when it never does). */
function closingQuote(src: string, i: number): number {
  const q = src.charAt(i)
  // Only a plain '...' has no escapes.
  const escapes = q === '"' || src.charAt(i - 1) === '$'
  let j = i + 1
  while (j < src.length && src[j] !== q) j += escapes && src[j] === '\\' ? 2 : 1
  return Math.min(j, src.length)
}

/**
 * Splits a command line into pipelines of simple commands. Not a full shell: quotes, escapes, pipes,
 * lists, redirects, comments and `$(...)` are enough to tell what is run on which file.
 */
export function shellParse(src: string): Cmd[][] {
  const out: Cmd[][] = []
  const subs: string[] = []
  const fresh = (): Cmd => ({ words: [], inputs: [], outputs: [] })
  let pipe: Cmd[] = []
  let cmd = fresh()
  let word = ''
  let has = false
  let to: 'words' | 'inputs' | 'outputs' | 'drop' = 'words'
  type Doc = { tag: string; quoted: boolean; owner: Cmd[] }
  let arithmetic = -1 // up to here `<<` is a shift
  let waiting: Doc[] = []
  const bodies: Array<Doc & { body: string }> = []
  /** Takes the bodies of this line's heredocs, which start after the newline at i; returns the last index used. */
  const heredocs = (i: number): number => {
    for (const doc of waiting) {
      const end = new RegExp(`^\\t*${doc.tag}$`, 'm').exec(src.slice(i + 1))
      // No closing line: read on as commands, so a wrong guess never hides one.
      if (!end) continue
      bodies.push({ ...doc, body: src.slice(i + 1, i + 1 + end.index) })
      i += end.index + end[0].length
      if (src[i + 1] === '\n') i++
    }
    waiting = []
    return i
  }
  const endWord = () => {
    if (!has) return
    if (to !== 'drop') cmd[to].push(word)
    word = ''
    has = false
    to = 'words'
  }
  const endCmd = () => {
    endWord()
    to = 'words'
    if (cmd.words.length || cmd.inputs.length || cmd.outputs.length) pipe.push(cmd)
    cmd = fresh()
  }
  const endPipe = () => {
    endCmd()
    if (pipe.length) out.push(pipe)
    pipe = []
  }
  /** Takes the `$(...)` or backtick substitution starting at i; returns its last index. */
  const substitution = (i: number): number => {
    let j = i + 1
    if (src[i] === '`') {
      while (j < src.length && src[j] !== '`') j++
      subs.push(src.slice(i + 1, j))
    } else {
      let depth = 0
      let cases = 0
      for (; j < src.length; j++) {
        const q = src[j] === "'" || src[j] === '"' ? closingQuote(src, j) : -1
        const keyword = /\W/.test(src.charAt(j - 1)) ? /^(case|esac)(?!\w)/.exec(src.slice(j, j + 5))?.[1] : undefined
        // `$((1<<n))` is arithmetic, not a heredoc.
        const doc = src.startsWith('<<', j) && src[i + 2] !== '(' ? /^<<-?[ \t]*\\?['"]?([A-Za-z_]\w*)['"]?[^\n]*\n(?:[\s\S]*?\n)??\t*\1(?=\n|$)/.exec(src.slice(j)) : null
        if (doc) j += doc[0].length - 1
        else if (src[j] === '\\') j++
        else if (q > 0) j = q
        else if (keyword) cases += keyword === 'case' ? 1 : -1
        else if (src[j] === '(') depth++
        // A `case` pattern ends in `)` without opening one.
        else if (src[j] === ')' && !(cases > 0 && depth === 1) && --depth === 0) break
      }
      subs.push(src.slice(i + 2, j))
    }
    word += '$()'
    has = true
    return j
  }
  const startsSub = (i: number) => src[i] === '`' || (src[i] === '$' && src[i + 1] === '(')

  for (let i = 0; i < src.length; i++) {
    const c = src.charAt(i)
    const n = src.charAt(i + 1)
    if (c === '$' && n === '"') continue
    if (c === '$' && n === "'") {
      const j = closingQuote(src, i + 1)
      word += src.slice(i + 2, j).replace(/\\(?:x([0-9a-fA-F]{1,2})|([\s\S]))/g, (_all, hex, other) => (hex ? String.fromCharCode(parseInt(hex, 16)) : other))
      has = true
      i = j
      continue
    }
    // `<<` inside `$[...]` or `${...}` is a shift, not a heredoc.
    if (c === '$' && (n === '[' || n === '{')) arithmetic = Math.max(arithmetic, src.indexOf(n === '[' ? ']' : '}', i + 2))
    if (c === "'") {
      const j = src.indexOf("'", i + 1)
      const end = j < 0 ? src.length : j
      word += src.slice(i + 1, end)
      has = true
      i = end
    } else if (c === '"') {
      has = true
      for (i++; i < src.length && src[i] !== '"'; i++) {
        if (src[i] === '\\' && /["\\$`]/.test(src.charAt(i + 1))) word += src.charAt(++i)
        else if (startsSub(i)) i = substitution(i)
        else word += src.charAt(i)
      }
    } else if (startsSub(i)) i = substitution(i)
    else if (c === '\\') {
      if (n !== '\n') { word += n; has = true }
      i++
    } else if (c === ' ' || c === '\t') endWord()
    else if (c === '#' && !has) {
      while (i + 1 < src.length && src[i + 1] !== '\n') i++
    } else if (c === '|') {
      if (n === '|') { endPipe(); i++ } else { endCmd(); if (n === '&') i++ }
    } else if (c === '&' && n !== '>') {
      endPipe()
      if (n === '&') i++
    } else if (c === '(' && n === '(') {
      endPipe()
      arithmetic = src.indexOf('))', i + 2)
      i++
    } else if (c === '\n') {
      endPipe()
      i = heredocs(i)
    } else if (c === ';' || c === '(' || c === ')') endPipe()
    else if (c === '>' || c === '&') {
      // `2>x` is not stdout. `2>&1` and `>&2` send text to a stream that is still shown.
      const fd = c === '>' && /^\d$/.test(word) ? word : ''
      if (fd) { word = ''; has = false } else endWord()
      if (c === '&') i++
      if (src[i + 1] === '>' || src[i + 1] === '|') i++
      if (src[i + 1] === '&') {
        i++
        let target = ''
        while (/[\d-]/.test(src.charAt(i + 1))) target += src.charAt(++i)
        if ((!fd || fd === '1') && target === '2') cmd.outputs.push('/dev/stderr')
        to = 'words'
      } else to = fd && fd !== '1' ? 'drop' : 'outputs'
    } else if (c === '<') {
      endWord()
      const doc = i < arithmetic ? null : /^<<(?!<)-?[ \t]*(\\?)(['"]?)([A-Za-z_][\w.-]*)\2/.exec(src.slice(i, i + 120))
      if (doc) {
        waiting.push({ tag: (doc[3] ?? '').replace(/\./g, '\\.'), quoted: Boolean(doc[1] || doc[2]), owner: pipe })
        i += doc[0].length - 1
      } else {
        while (src[i + 1] === '<') { i++; to = 'drop' }
        if (to !== 'drop') to = 'inputs'
      }
    } else { word += c; has = true }
  }
  endPipe()
  for (const s of subs) out.push(...shellParse(s))
  // A body is data only when a known data reader takes it; otherwise it is read as commands, so a wrong
  // guess about `<<` never hides one. In an unquoted body the `$(...)` parts still run.
  for (const { body, quoted, owner } of bodies) {
    // `xargs cat <<EOF` gets its file names from the body.
    for (const c of owner) if (unwrap(c.words).xargs) c.words.push(...body.split(/\s+/).filter(Boolean))
    if (owner.some(c => feedsShell(c.words)) || !owner.length || !owner.every(c => readsData(c.words))) out.push(...shellParse(body))
    else if (!quoted) out.push(...shellParse(`: "${escapeText(body)}"`))
  }
  return out
}

const DATA_READERS = /^(cat|tee|git|gh|python3?|node|ruby|perl|php|jq|yq|sed|awk|grep|wc|mysql|psql|sqlite3|patch|curl|xargs|dd|sort|head|tail|ssh-keygen)$/

/** True when the command takes its standard input as data. */
function readsData(words: string[]): boolean {
  const [head = '', ...args] = unwrap(words).words
  const tool = base(head)
  if (tool === 'ssh' || /^(docker|podman|pct|kubectl)$/.test(tool)) {
    const inner = nested(unwrap(words).words)
    return Boolean(inner?.every(p => p.every(c => readsData(c.words))))
  }
  return DATA_READERS.test(tool) && !args.includes('<<')
}

/** True when the command runs what it is fed: a shell, or ssh to a shell. */
function feedsShell(words: string[]): boolean {
  const { words: bare, xargs } = unwrap(words)
  const [head = '', ...args] = bare
  const tool = base(head)
  // `... | xargs -I{} sh -c {}`: the piped text is the script.
  const script = args[args.findIndex(a => /^-[a-z]*c$/.test(a)) + 1]
  if (xargs && SHELL.test(tool) && args.some(a => /^-[a-z]*c$/.test(a)) && (script === undefined || script === '{}')) return true
  if (!head) return words.some(w => base(w) === 'sudo') && words.some(w => /^(-[A-Za-z]*[si]|--(shell|login))$/.test(w))
  if (tool === 'su') return !args.includes('-c')
  if (SHELL.test(tool)) return !args.some(a => /^-[a-z]*c$/.test(a))
  if (tool === 'ssh') {
    let i = 0
    while (args[i]?.startsWith('-')) i += takesNext(args[i] ?? '', VALUE_FLAGS.ssh?.short) ? 2 : 1
    return args.length <= i + 1 || feedsShell(args.slice(i + 1).join(' ').split(/\s+/))
  }
  if (/^(docker|podman|pct|kubectl)$/.test(tool) && args.includes('exec')) return args.some(a => SHELL.test(base(a)))
  return false
}

// ---------- secrets and web roots ----------

/** Files whose content is a secret. Reading the names, size or a hash is fine; printing the content is not. */
const SECRET_FILE =
  /(^|[\s'"=/:])(\.env(rc)?([.*?][\w-]*)*~?|\.git-credentials|\.docker\/config\.json|\.kube\/config|(~|\$HOME|\$\{HOME\}|(Users|home)\/[^/\s]+)\/\.(npmrc|pypirc)|[\w.-]+\.env|\.ssh\/(id_[^/\s'"]*|\*[^/\s'"]*)|[\w.-]*\.pem|[\w.-]*\.p12|[\w.-]*\.kdbx|id_(rsa|ed25519|ecdsa|dsa)[\w*-]*(\.(bak|old|orig|backup|\d+))*|[\w.-]*_ed25519|[\w.-]*_rsa|secret_key\.txt|secrets?\.(ya?ml|json|pickle|txt)|credentials(\.json)?|\.netrc|\.pgpass|\.my\.cnf|[\w.-]*\.key|token)(?=$|[\s'";|&)])/i
const SECRET_FILE_OK = /\.(pub|example|sample|template|dist|md)$|(^|\/)(example|sample|template|dist)\.env$|(^|[/:])(fullchain|chain|cert)\d*\.pem$/i

/** True when the path names a file whose content is a secret. */
export function isSecretFile(path: string): boolean {
  return SECRET_FILE.test(` ${path}`) && !SECRET_FILE_OK.test(path)
}

const ENV_FILE = /\/proc\/[^/\s]+\/environ$/
const SECRET_NAME = /TOKEN|SECRET|PASS(WORD|WD)?$|_KEY$|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|(DATABASE|MONGO\w*|REDIS)_UR[IL]/i
/** Where a copy of a secret may go besides a file that is itself named like one. */
const BACKUP_DIR = /(\.oliviaos\/backups|(^|[/:])oliviaos-backups)(\/|$)/
/** A private key stays on its host. */
const PRIVATE_KEY = /(^|[/:])(id_[^/]*|[^/]*\.(pem|p12|key)|[^/]*_(ed25519|rsa))$/i
/** Folders every user on a host can reach, and files lying directly in them. */
const SHARED_TEMP = /^((\/private)?(\/var)?\/tmp|\/dev\/shm)(\/[^/]*)?$/
const SCREEN = /^\/dev\/(stdout|stderr|tty|fd\/\d+)$/
const PRINTERS = new Set(['cat', 'head', 'tail', 'less', 'more', 'bat', 'batcat', 'strings', 'nl', 'tac', 'base64', 'xxd', 'od', 'hexdump',
  'pr', 'fmt', 'expand', 'unexpand', 'base32', 'basenc', 'iconv', 'zcat', 'tee', 'grep', 'egrep', 'fgrep', 'rg', 'sed', 'awk', 'gawk', 'mawk', 'cut', 'sort', 'uniq', 'rev', 'fold', 'column', 'paste', 'comm', 'diff', 'jq', 'yq', 'tr'])
const COPIERS = new Set(['cp', 'mv', 'ln', 'rsync', 'scp', 'install', 'dd'])
const NETWORK = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ssh', 'scp', 'sftp', 'ftp', 'http', 'https', 'xh', 'mail', 'sendmail'])
/** Flags whose next word is a value, not a file. Letters are short flags. */
const VALUE_FLAGS: Record<string, { short: string; long?: RegExp }> = {
  grep: { short: 'efmABCdD', long: /^--(regexp|file|include|exclude|exclude-dir|exclude-from|label)$/ },
  rg: { short: 'efmABCgtT', long: /^--(regexp|file|glob|type|type-not)$/ },
  sed: { short: 'efl' }, awk: { short: 'Fvf' }, jq: { short: 'fL' }, head: { short: 'nc' }, tail: { short: 'nc' }, cut: { short: 'dfcb' },
  scp: { short: 'cFiJloPSX' }, rsync: { short: 'efBT', long: /^--(exclude|include|exclude-from|include-from|files-from|filter|rsh|rsync-path)$/ },
  install: { short: 'mog' }, cp: { short: 't', long: /^--target-directory$/ }, mv: { short: 't', long: /^--target-directory$/ }, ln: { short: 't', long: /^--target-directory$/ },
  sort: { short: 'okStT' }, doas: { short: 'uC' }, runuser: { short: 'ugG' }, ssh: { short: 'bcDEeFIiJLlmOoPpRSWwB' }, sudo: { short: 'ugCDprtThU' }, xargs: { short: 'aInPLdEs' }, nice: { short: 'n' }, timeout: { short: 'sk' },
}

const base = (w: string) => w.split('/').pop() ?? w
const SHELL = /^(ba|z|da|k|a|mk|tc|c)?sh$/

/** In a cluster such as -iu the last letter is the one that takes the next word. */
const takesNext = (flag: string, short = '') =>
  /^-[A-Za-z]+$/.test(flag) && short.includes(flag.slice(-1)) && ![...flag.slice(1, -1)].some(l => short.includes(l))

/** Splits arguments into flags and operands, giving value flags their value. */
function parseArgs(tool: string, args: string[]) {
  const name = /^[ef]grep$/.test(tool) ? 'grep' : /awk$/.test(tool) ? 'awk' : tool === 'yq' ? 'jq' : tool
  const spec = VALUE_FLAGS[name]
  const flags: string[] = []
  const values: Record<string, string> = {}
  const operands: string[] = []
  let rest = false
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? ''
    if (rest || !a.startsWith('-') || a === '-') operands.push(a)
    else if (a === '--') rest = true
    else {
      // `-ePATTERN`: the first value letter takes the rest of the word.
      const at = a.startsWith('--') ? -1 : [...a].findIndex((l, k) => k > 0 && spec?.short.includes(l))
      const attached = at > 0 && at < a.length - 1 && /^-[A-Za-z]*$/.test(a.slice(0, at))
      flags.push(attached ? a.slice(0, at + 1) : a)
      if (attached) values[a.charAt(at)] = a.slice(at + 1)
      else if (a.startsWith('--') ? spec?.long?.test(a) : takesNext(a, spec?.short)) values[a.startsWith('--') ? a : a.slice(-1)] = args[++i] ?? ''
    }
  }
  return { flags, values, operands }
}

const hasFlag = (flags: string[], letter: string, long?: string) =>
  flags.some(f => (f.startsWith('--') ? f.split('=')[0] === long : f.slice(1).includes(letter)))

/** The files a printing tool reads: grep, sed, awk and jq take a pattern or program first. */
function fileOperands(tool: string, args: string[]): string[] {
  if (tool === 'tee') return [] // its arguments are written to, not read
  const { flags, values, operands } = parseArgs(tool, args)
  const programFirst = /^([ef]?grep|rg|sed|[gm]?awk|jq|yq)$/.test(tool)
  const given = 'e' in values || 'f' in values || flags.some(f => /^--(regexp|file|expression)\b/.test(f))
  return programFirst && !given ? operands.slice(1) : operands
}

/** A caveman block: any script in `.blocks/`, or one of the two stock blocks that print file content, run from inside it. */
const BLOCK_SCRIPT = /(^|\/)(\.blocks\/[^/]+|json-peek|replace-in-file)\.py$/
const RUNS_SCRIPT = /^(python[\d.]*|pypy[\d.]*|uv|poetry|pipenv)$/

/**
 * The arguments that may be files when this runs a caveman block (`caveman-blocks run NAME ...` or its script),
 * or undefined when it does not. Blocks print samples or diff lines of the file they are given. Every argument
 * counts, because argparse also takes `--pat` for `--path`; only the texts of replace-in-file are left out.
 */
function blockReads(words: string[]): string[] | undefined {
  const at = base(words[0] ?? '') === 'caveman-blocks' ? (words[1] === 'run' ? 2 : -1)
    : BLOCK_SCRIPT.test(words[0] ?? '') ? 0
    : RUNS_SCRIPT.test(base(words[0] ?? '')) ? words.findIndex(w => BLOCK_SCRIPT.test(w)) : -1
  if (at < 0) return undefined
  const replaces = /^replace-in-file(\.py)?$/.test(base(words[at] ?? ''))
  const files: string[] = []
  for (let i = at + 1; i < words.length; i++) {
    const [, flag, value] = /^(--?[A-Za-z][\w-]*)(?:=([\s\S]*))?$/.exec(words[i] ?? '') ?? []
    if (replaces && flag && /^--(o|ol|old|n|ne|new)$/.test(flag)) {
      if (value === undefined) i++
    } else if (!flag) files.push(words[i] ?? '')
    else if (value !== undefined) files.push(value)
  }
  return files
}

/** Files made of KEY=value lines. In a key or netrc file a line without `=` would print whole. */
const KEY_VALUE_FILE = /\.env(rc)?([.*?][\w-]*)*~?$|[\w.-]\.env$|\.aws\/credentials$|\.npmrc$/i

/** True when this command lets only names, counts, hashes or redacted text through (or prints nothing). */
function namesOnly(words: string[], secrets: string[] = []): boolean {
  const [head = '', ...args] = words
  const tool = base(head)
  if (/^(wc|shasum|sha(1|256|512)sum|md5(sum)?)$/.test(tool)) return true
  const { flags, values, operands } = parseArgs(tool, args)
  const inPlace = tool === 'sed' && flags.some(f => /^(-[a-zA-Z]*i|--in-place)/.test(f))
  if (/^(cut|sed|[gm]?awk)$/.test(tool) && !inPlace && !secrets.every(f => KEY_VALUE_FILE.test(f))) return false
  if (tool === 'cut') return !flags.some(f => /^--(complement|output-delimiter)/.test(f)) && (values.d === '=' || flags.includes('-d=')) && (values.f === '1' || flags.includes('-f1'))
  if (/awk$/.test(tool)) return flags.every(f => f.startsWith('-F')) && !operands.slice(1).some(o => /^\w+=/.test(o)) && (values.F === '=' || flags.includes('-F=')) && /^\{\s*print\s+\$1\s*\}$/.test(operands[0] ?? '')
  if (/^([ef]?grep|rg)$/.test(tool)) {
    // `grep -o '^[^=]+' .env` prints the key names. Only for env files: in a key file whole lines would match.
    // One pattern only (a second one could print values), and the files named: piped text may be anything.
    const patterns = flags.filter(f => /^-[A-Za-z]*e|^--regexp/.test(f)).length
    const files = operands.slice(patterns ? 0 : 1)
    const keyChars = /^\^(\[\^=\]|\[(A-Z|a-z|0-9|_)*_(A-Z|a-z|0-9|_)*\])[*+]$/
    const keys = hasFlag(flags, 'o') && patterns < 2 && !('f' in values) && keyChars.test(values.e ?? operands[0] ?? '') &&
      files.length > 0 && files.every(f => /\.env([.\w-]*)$/.test(f))
    // In rg, -L follows links.
    return keys || (tool === 'rg' ? ['c', 'l', 'q'] : ['c', 'l', 'L', 'q']).some(l => flags.some(f => !f.startsWith('--') && f.includes(l))) || flags.some(f => /^--(count|quiet|silent|files-with(out)?-match(es)?)$/.test(f))
  }
  if (tool === 'sed') {
    const scripts = flags.filter(f => /^-[A-Za-z]*e|^--expression/.test(f)).length
    // `&` and `\1` would put the value back.
    if (flags.some(f => /^(-[a-zA-Z]*i|--in-place)/.test(f))) return !('f' in values) && !flags.includes('--debug') && !args.some(a => /\/dev\/(stdout|stderr|tty|fd)|\/proc\/|(^|[;{}\/\d$])\s*[wW]\s+\S/.test(a))
    return (!('f' in values) && !flags.some(f => f.startsWith('--file')) && scripts < 2 && /^s([/|#])=\.\*\$?\1(?:(?!\1)[^&\\])*\1[gp]*$/.test(values.e ?? operands[0] ?? ''))
  }
  if (tool === 'ssh-keygen') return hasFlag(flags, 'l')
  return false
}

/** Drops `sudo`, `env X=1`, `timeout 5` and the like, so the first word is the tool that runs. */
function unwrap(words: string[]): { words: string[]; xargs: boolean; argsFile?: string } {
  const w = [...words]
  let xargs = false
  let argsFile: string | undefined
  while (w.length) {
    const tool = base(w[0] ?? '')
    if (/^[A-Za-z_]\w*\+?=/.test(w[0] ?? '') || /^(then|do|else|elif|if|while|until|!|\{)$/.test(tool)) w.shift()
    else if (/^(sudo|doas|runuser|busybox|nohup|time|command|exec|nice|xargs|timeout|stdbuf|setsid)$/.test(tool) && w.length > 1 && !(tool === 'runuser' && w.includes('-c'))) {
      xargs = xargs || tool === 'xargs'
      w.shift()
      while (w[0]?.startsWith('-')) {
        const f = w.shift() ?? ''
        // `xargs -a FILE` reads its words from the file.
        if (tool === 'xargs' && /^(-a|--arg-file)/.test(f)) argsFile = f.replace(/^(-a|--arg-file=?)/, '') || w[0]
        if (takesNext(f, VALUE_FLAGS[tool]?.short) || (tool === 'sudo' && /^--(user|group|host|prompt|chdir|role|type)$/.test(f))) w.shift()
      }
      if (tool === 'timeout') w.shift()
    } else if (tool === 'env') {
      const split = w.indexOf('-S')
      if (split > 0) { w.splice(0, split + 2, ...(w[split + 1] ?? '').split(/\s+/)); continue }
      let i = 1
      while (i < w.length && (/^-|^[A-Za-z_]\w*=/.test(w[i] ?? ''))) i += w[i] === '-u' ? 2 : 1
      if (i >= w.length) break // no command after it: this prints the environment
      w.splice(0, i)
    } else break
  }
  // A bare `xargs` echoes what it reads.
  return { words: w, xargs: xargs || base(w[0] ?? '') === 'xargs', argsFile }
}

/** What `echo` or `printf` writes, read as a script for the shell it is piped into. */
function written(tool: string, args: string[]): string {
  let text = ''
  if (tool === 'echo') {
    let i = 0
    while (/^-[neE]+$/.test(args[i] ?? '')) i++
    text = args.slice(i).join(' ')
  } else {
    const rest = args[0] === '--' ? args.slice(1) : [...args]
    const format = rest.shift() ?? ''
    const slot = /%[-+ #0-9.*]*[sbq]/g
    do text += format.replace(slot, () => rest.shift() ?? '')
    while (rest.length && format.search(slot) >= 0)
    if (rest.length) text += ` ${rest.join(' ')}`
  }
  return text.replace(/\\n/g, '\n').replace(/\\t/g, ' ')
}

/** Text reaching a shell through a group or a substitution, where no single pipe shows it. */
const SHELL_TAKES_GROUP = /[)}]\s*\|&?\s*(sudo\s+)?((ba|z|da)?sh|ssh)\b|\|&?\s*[({]\s*(sudo\s+)?(ba|z|da)?sh\b|(^|[;&|]\s*)(sudo\s+)?((ba|z|da)?sh|source|\.)\s+(<\s*)?<\(|\beval\s+"?\$\(/

/** `sh -c 'cat $0' FILE`: puts the arguments after the script where the script names them. */
function withArgs(pipelines: Cmd[][], args: string[]): Cmd[][] {
  const fill = (w: string) => /\s/.test(w) ? w : w.replace(/\$(?:\{([0-9@*])\}|([0-9@*]))/g, (all, a, b) => {
    const n = a ?? b
    return (n === '@' || n === '*' ? args.slice(1).join(' ') : args[Number(n)]) || all
  })
  return pipelines.map(p => p.map(c => ({ words: c.words.map(fill), inputs: c.inputs.map(fill), outputs: c.outputs })))
}

/** The command a tool runs somewhere else: over ssh, in a shell string or inside a container. */
function nested(words: string[]): Cmd[][] | undefined {
  const [head = '', ...args] = words
  const tool = base(head)
  if (tool === 'ssh') {
    let i = 0
    while (args[i]?.startsWith('-')) i += takesNext(args[i] ?? '', VALUE_FLAGS.ssh?.short) ? 2 : 1
    // ssh also takes options after the host, up to `--`.
    let from = i + 1
    while (args[from]?.startsWith('-') && args[from] !== '--') from += takesNext(args[from] ?? '', VALUE_FLAGS.ssh?.short) ? 2 : 1
    const remote = args.slice(args[from] === '--' ? from + 1 : from)
    return remote.length ? shellParse(remote.join(' ')) : undefined
  }
  if (SHELL.test(tool) || tool === 'su' || tool === 'runuser') {
    const i = args.findIndex(a => /^-[a-z]*c$/.test(a))
    if (i < 0) return undefined
    const at = args[i + 1] === '--' ? i + 2 : i + 1
    return withArgs(shellParse(args[at] ?? ''), args.slice(at + 1))
  }
  if (tool === 'script') {
    const i = args.findIndex(a => /^(-[A-Za-z]*c|--command)$/.test(a))
    const text = i >= 0 ? args[i + 1] : args.find(a => a.startsWith('--command='))?.slice(10)
    if (text !== undefined) return shellParse(text)
    // macOS and BSD: `script [-q] FILE command args`.
    const rest = args.filter(a => !a.startsWith('-')).slice(1)
    return rest.length ? [[{ words: rest, inputs: [], outputs: [] }]] : undefined
  }
  if (tool === 'tmux' || tool === 'watch' || tool === 'screen') {
    let i = 0
    const skip = (valued: RegExp) => { while (args[i]?.startsWith('-')) i += valued.test(args[i] ?? '') ? 2 : 1 }
    if (tool === 'tmux') {
      skip(/^-[cfLST]$/)
      const sub = args[i++] ?? ''
      if (!/^(new|new-session|neww|new-window|splitw|split-window|send|send-keys|respawn-pane|respawn-window|run|run-shell)$/.test(sub)) return undefined
      skip(/^-[cefFlnstxy]$/)
    } else skip(tool === 'watch' ? /^-n$/ : /^-[ST]$/)
    const rest = args.slice(i)
    if (!rest.length) return undefined
    // A quoted string (also the keys of `send-keys` and `screen -X stuff`) is a command line; bare words are a command.
    return [...rest.filter(a => /\s/.test(a)).flatMap(a => shellParse(a)), [{ words: rest, inputs: [], outputs: [] }]]
  }
  if (tool === 'trap') return shellParse(args.find(a => !a.startsWith('-')) ?? '')
  if (tool === 'flock' || tool === 'fish') {
    const i = args.findIndex(a => /^(-c|--command)$/.test(a))
    if (i >= 0) return shellParse(args[i + 1] ?? '')
  }
  if (tool === 'find') {
    const i = args.findIndex(a => /^-(exec|execdir)$/.test(a))
    const end = args.findIndex((a, j) => j > i && (a === ';' || a === '+'))
    return i < 0 ? undefined : [[{ words: args.slice(i + 1, end < 0 ? undefined : end), inputs: [], outputs: [] }]]
  }
  if (tool === 'eval') return shellParse(args.join(' '))
  const argv = (from: number): Cmd[][] | undefined => (from > 0 && args.length > from ? [[{ words: args.slice(from), inputs: [], outputs: [] }]] : undefined)
  if (/^(pct|qm|kubectl|lxc)$/.test(tool) && args.includes('exec')) {
    if (args.includes('--') || tool !== 'kubectl') return argv(args.indexOf('--') + 1)
    let i = args.indexOf('exec') + 1
    while (args[i]?.startsWith('-')) i += takesNext(args[i] ?? '', 'nc') ? 2 : 1
    return argv(i + 1)
  }
  if (/^(docker|podman)(-compose)?$/.test(tool) && args.includes('exec')) {
    let i = args.indexOf('exec') + 1
    while (args[i]?.startsWith('-')) i += takesNext(args[i] ?? '', 'uwe') || /^--(user|workdir|env|env-file)$/.test(args[i] ?? '') ? 2 : 1
    return argv(i + 1)
  }
  return undefined
}

/** Tools that run the command at the end of their own arguments. */
const WRAPPERS = /^(sshpass|chroot|systemd-run|lxc-attach|lxc|nsenter|unshare|setpriv|ionice|chrt|taskset|flatpak-spawn|firejail|bwrap|proot|fakeroot|strace|ltrace|unbuffer|caffeinate|vagrant|wsl)$/

/**
 * The commands held in a tool's arguments, whatever the tool is: a shell with `-c`, and for a known wrapper
 * the command after `--` or from the first shell, ssh or printing tool on.
 */
function wrapped(words: string[]): Cmd[][] | undefined {
  const [head = '', ...args] = words
  const tool = base(head)
  const from = (i: number): Cmd[][] => [[{ words: args.slice(i), inputs: [], outputs: [] }]]
  const shell = args.findIndex((a, i) => SHELL.test(base(a)) && args.slice(i + 1, i + 4).some(f => /^-[a-z]*c$/.test(f)))
  if (shell >= 0) return from(shell)
  const runs = /^(docker|podman)(-compose)?$/.test(tool) && args.includes('run')
  if (!runs && !WRAPPERS.test(tool)) return undefined
  const dashes = args.indexOf('--')
  if (dashes >= 0) return from(dashes + 1)
  const i = args.findIndex(a => SHELL.test(base(a)) || base(a) === 'ssh' || PRINTERS.has(base(a)) || base(a) === 'caveman-blocks' || BLOCK_SCRIPT.test(a))
  return i >= 0 ? from(i) : undefined
}

/** True when the command itself prints environment or container settings. */
function dumpsEnv(words: string[]): boolean {
  const [head = '', ...args] = words
  const tool = base(head)
  const plain = args.filter(a => !a.startsWith('-'))
  if (tool === 'env') return true // unwrap leaves `env` only when nothing runs after it
  if (tool === 'printenv') return plain.length === 0 || plain.some(a => SECRET_NAME.test(a))
  if (tool === 'set') return args.length === 0
  if (/^(export|declare|typeset)$/.test(tool))
    return plain.length === 0 ? args.every(a => /^-[px]+$/.test(a)) : args.some(a => /^-[a-z]*p/.test(a)) && plain.some(a => !a.includes('=') && SECRET_NAME.test(a))
  const line = [tool, ...args].join(' ')
  if (tool === 'docker-compose' || (tool === 'docker' && args[0] === 'compose')) {
    let i = tool === 'docker' ? 1 : 0
    while (args[i]?.startsWith('-')) i += /^(-f|-p|--(file|env-file|project-name|project-directory|profile|ansi|progress))$/.test(args[i] ?? '') ? 2 : 1
    return args[i] === 'config'
  }
  if (/^docker (container )?inspect\b/.test(line)) return !args.some(a => /^(-f|--format)/.test(a)) || /\.Env\b|\.Config\s*\}\}|json \.\s*\}\}|(-f|--format)[ =]?(json( |$)|\{\{\s*\.\s*\}\})/.test(line)
  if (tool === 'kubectl' && args.includes('get') && args.some(a => /^secrets?(\/|,|$)/.test(a))) return /(-o|--output)[ =]?(yaml|json|go-template)/.test(line)
  return /^systemctl show\b.*Environment/.test(line)
}

/** How many commands inside commands are read before the rule gives up and refuses. */
const MAX_DEPTH = 12

/** `oneLine`: the output is one line of JSON, so cutting it at `=` does not leave only names. */
type Found = { kind: 'deep' } | { kind: 'env' } | { kind: 'file'; file: string; oneLine?: boolean } | { kind: 'send'; file: string }

/** The secret file a network tool is told to upload, if any. */
function uploaded(words: string[]): string | undefined {
  const [head = '', ...args] = words
  if (!/^(curl|wget|http|https|xh)$/.test(base(head))) return undefined
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? ''
    if (a.startsWith('file://') && isSecretFile(a)) return a
    const named = /^(http|https|xh)$/.test(base(head)) || args[i - 1] === '--data-urlencode'
    const field = named ? /^[\w.-]*@(.+)$/.exec(a)?.[1] : /^--data-urlencode=[\w.-]*@(.+)$/.exec(a)?.[1]
    const file = field ?? (/^(-T|--(upload|post|body)-file)$/.test(a) ? args[i + 1]
      : /^(?:--(?:upload-file|post-file|body-file)=|-T)(.+)$/.exec(a)?.[1] ?? /(?:^|=|^-[A-Za-z])[@<]([^;]+)/.exec(a)?.[1])
    if (file && isSecretFile(file)) return file
  }
  return undefined
}

/** The files `git show REV:path` and `git diff path` print. */
function gitPrints(args: string[]): string[] {
  let i = 0
  while (args[i]?.startsWith('-')) i += /^-[Cc]$/.test(args[i] ?? '') ? 2 : 1
  const [sub, rest] = [args[i], args.slice(i + 1)]
  if (rest.some(a => /^--(stat|numstat|name-only|name-status|quiet)$/.test(a))) return []
  if (sub === 'cat-file' && (rest.includes('-p') || rest.includes('blob'))) return rest.filter(a => a.includes(':'))
  const paths = rest.includes('--') ? rest.slice(rest.indexOf('--') + 1) : []
  if (sub === 'show') return [...rest.filter(a => a.includes(':') && !a.startsWith('-')), ...paths]
  if (sub === 'blame') return rest.filter(a => !a.startsWith('-'))
  return sub === 'diff' ? rest.filter(a => !a.startsWith('-')) : []
}

/**
 * True when a copy keeps the file marked as secret: a backup folder, a target named like a secret, or a
 * folder that keeps the name. A private key never goes to another host.
 */
function copyStaysSecret(source: string, dest: string, remote: boolean): boolean {
  if (dest === '/dev/null') return true
  if (remote && PRIVATE_KEY.test(source)) return false
  if (BACKUP_DIR.test(dest)) return true
  const path = (remote ? dest.replace(/^(rsync:\/\/[^/]*|[\w.@-]+:)/, '') : dest).replace(/\$\(\)|\$\{?\w+\}?(?=[^/]*$)/g, 'x')
  const folder = path === '' || /^(\.\.?|~)$|\/$|^\.\.\/([^./]+\/)*[^./]+$|\/\.(ssh|aws)$/.test(path)
  if (isExposed(path)) return false
  return isSecretFile(folder ? `${path || '.'}/${base(source.replace(/^[\w.@-]+:/, ''))}` : path)
}

/** Folders a web server hands out. */
const PUBLIC_DIR = /(\/var\/www\/html|\/usr\/share\/nginx\/html|\/public_html|\/htdocs)\/|(^|\/)public\//
/** True when others can read a file put there. */
const isExposed = (path: string) => SHARED_TEMP.test(path) || PUBLIC_DIR.test(`${path}/`)

/** Follows output down the pipe. Says why it reaches the screen or the network, or undefined when it stays private. */
function leak(source: Cmd, after: Cmd[], what: Found): Found | undefined {
  const stages = [source, ...after]
  for (let i = 0; i < stages.length; i++) {
    const stage = stages[i] as Cmd
    const words = unwrap(stage.words).words
    if (i > 0 && words.length) {
      if (namesOnly(words, what.kind === 'file' ? [what.oneLine ? '' : what.file] : [])) return undefined
      if (NETWORK.has(base(words[0] ?? ''))) return { kind: 'send', file: what.kind === 'file' ? what.file : 'the environment' }
    }
    // A secret file's text may only land where it is still treated as a secret.
    const safe = (f: string) => f === '/dev/null' || (!isExposed(f) && (what.kind !== 'file' || BACKUP_DIR.test(f) || isSecretFile(f)))
    if (i > 0 && base(words[0] ?? '') === 'tee' && words.slice(1).some(a => !a.startsWith('-') && (SCREEN.test(a) || !safe(a)))) return what
    const file = stage.outputs[stage.outputs.length - 1]
    if (file && /^\/dev\/(tcp|udp)\//.test(file)) return { kind: 'send', file: what.kind === 'file' ? what.file : 'the environment' }
    if (file) return !SCREEN.test(file) && safe(file) ? undefined : what
  }
  return what
}

/** The first command in these pipelines that lets a secret out. `tail` is where the whole line's output goes. */
function findLeak(pipelines: Cmd[][], tail: Cmd[], depth = 0): Found | undefined {
  for (const pipe of pipelines) {
    for (let i = 0; i < pipe.length; i++) {
      const cmd = pipe[i] as Cmd
      const after = [...pipe.slice(i + 1), ...tail]
      const { words, xargs, argsFile } = unwrap(cmd.words)
      const tool = base(words[0] ?? '')
      const inner = nested(words) ?? wrapped(words)
      if (inner) {
        if (depth >= MAX_DEPTH) return { kind: 'deep' }
        const hit = findLeak(inner, [{ words: [], inputs: [], outputs: cmd.outputs }, ...after], depth + 1)
        if (hit) return hit
      }
      // `echo "cat .env" | bash`: the text is a script for the shell later in the pipe.
      if (tool === 'echo' || tool === 'printf') {
        const k = pipe.findIndex((c, j) => j > i && feedsShell(c.words))
        if (k > i) {
          if (depth >= MAX_DEPTH) return { kind: 'deep' }
          const shell = pipe[k] as Cmd
          const hit = findLeak(shellParse(written(tool, words.slice(1))), [{ words: [], inputs: [], outputs: shell.outputs }, ...pipe.slice(k + 1), ...tail], depth + 1)
          if (hit) return hit
        }
      }
      const input = cmd.inputs.find(isSecretFile)
      if (input && NETWORK.has(tool)) return { kind: 'send', file: input }
      const upload = uploaded(words)
      if (upload) return { kind: 'send', file: upload }
      if (dumpsEnv(words)) {
        const hit = leak(cmd, after, { kind: 'env' })
        if (hit) return hit
        continue
      }
      if (COPIERS.has(tool)) {
        const { flags, values, operands } = parseArgs(tool, words.slice(1))
        if (tool === 'dd') {
          const from = operands.find(o => o.startsWith('if='))?.slice(3)
          const into = operands.find(o => o.startsWith('of='))?.slice(3)
          if (from && isSecretFile(from)) {
            const hit = leak({ ...cmd, outputs: into ? [into] : cmd.outputs }, after, { kind: 'file', file: from })
            if (hit) return hit
          }
          continue
        }
        const dir = values.t ?? values['--target-directory'] ?? flags.find(f => f.startsWith('--target-directory='))?.slice(19)
        const dest = dir !== undefined ? `${dir.replace(/\/$/, '')}/` : operands.length > 1 ? operands[operands.length - 1] : undefined
        const sources = dir !== undefined ? operands : operands.slice(0, -1)
        if (dest === undefined) continue
        const remote = /^(scp|rsync)$/.test(tool) && /^(rsync:\/\/|[\w.@-]+:)/.test(dest)
        const file = sources.filter(isSecretFile).find(s => !copyStaysSecret(s, dest, remote))
        if (file) return { kind: remote ? 'send' : 'file', file }
        continue
      }
      // `while read l; do echo "$l"; done < .env`: the file feeds the whole loop or group.
      if (input && /^(done|\})$/.test(tool) && pipelines.some(p => p.some(c => /^(cat|echo|printf|tee)$/.test(base(unwrap(c.words).words[0] ?? ''))))) {
        const hit = leak(cmd, after, { kind: 'file', file: input })
        if (hit) return hit
      }
      const git = tool === 'git' ? gitPrints(words.slice(1)) : []
      // `xargs echo < FILE` prints the file's words.
      const echoes = xargs && /^(echo|printf|xargs)?$/.test(tool)
      const block = blockReads(words)
      if (!(git.length || block || echoes || PRINTERS.has(tool) || words.length === 0)) continue
      // `... | xargs cat` gets its file names from the pipe.
      const names = xargs ? pipe.slice(0, i).flatMap(c => c.words) : []
      const read = git.length ? git : block ? block : echoes ? [] : fileOperands(tool, words.slice(1))
      const files = [...read, ...cmd.inputs, ...(echoes ? [] : names), ...(argsFile ? [argsFile] : [])]
      const env = files.find(f => ENV_FILE.test(f))
      const file = env ?? files.find(isSecretFile)
      if (!file || namesOnly(words, env ? [] : files.filter(isSecretFile))) continue
      // `sort -o FILE` writes there instead of to the screen.
      const into = tool === 'sort' ? parseArgs(tool, words.slice(1)).values.o : undefined
      const hit = leak(into ? { ...cmd, outputs: [into] } : cmd, after, env ? { kind: 'env' } : { kind: 'file', file, oneLine: Boolean(block) })
      if (hit) return hit
    }
  }
  return undefined
}

// The rule of 0.13.0, which matched text. It stays as a floor under the parser: what it refused is still
// refused, whatever wrapper the command sits in. Change it only to refuse more.
const TEXT_SECRET_FILE =
  /(^|[\s'"=/])(\.env(\.(?!example|sample|template|dist)[\w-]+)?|[\w.-]*\.pem|[\w.-]*\.p12|[\w.-]*\.kdbx|id_(rsa|ed25519|ecdsa|dsa)[\w-]*|[\w.-]*_ed25519|[\w.-]*_rsa|secret_key\.txt|secrets?\.(ya?ml|json|pickle|txt)|credentials(\.json)?|\.netrc|\.pgpass|\.my\.cnf|[\w.-]*\.key|token)(?=$|[\s'";|&)])/i
const TEXT_SECRET_FILE_OK = /\.(pub|example|sample|template|dist|md)$/i
const TEXT_PRINTS = /(^|[;&|(`'"]\s*|\bsudo\s+(?:-\w+\s+)*|\bxargs\s+)(cat|head|tail|less|more|bat|strings|nl|tac|base64|xxd|od)\b/
const TEXT_PRINTS_ENV = /(^|[;&|(`'"]\s*|\bsudo\s+(?:-\w+\s+)*)(printenv|env)\s*($|[;&|)'"])|\bdocker\s+(compose\s+config|inspect\b(?![^;&|]*(--format|-f)\b))|\bkubectl\s+get\s+secrets?\b[^;&|]*-o\s*(yaml|json)|\bsystemctl\s+show\b[^;&|]*Environment|\bcat\s+\/proc\/\d+\/environ/
const TEXT_NAMES_ONLY =
  /\|\s*(wc\b|shasum\b|sha(1|256|512)sum\b|md5(sum)?\b|cut\s+-d\s*['"]?=['"]?\s+-f\s*1\b|awk\s+-F\s*['"]?=['"]?\s+'\{\s*print\s+\$1\s*\}'|grep\s+-(c|l|q)\b|sed\s+(-E\s+|-r\s+)?['"]s[/|#][^'"]*=\.\*[^'"]*['"]|ssh-keygen\s+-l)|\bssh-keygen\s+-l(f)?\b|(^|[^0-9&>])>{1,2}\s*(?![&>])['"]?[^\s|;&'"]+/

const textSecretFile = (path: string) => TEXT_SECRET_FILE.test(` ${path}`) && !TEXT_SECRET_FILE_OK.test(path)

/** What the text rule finds in the command: the environment, a secret file, or nothing. */
function textFinds(rawCmd: string): Found | undefined {
  for (const part of commandPart(rawCmd).split(/&&|;|\n/)) {
    if (TEXT_NAMES_ONLY.test(part)) continue
    if (TEXT_PRINTS_ENV.test(part)) return { kind: 'env' }
    if (!TEXT_PRINTS.test(part)) continue
    const file = part.split(/\s+/).map(w => w.replace(/^['"(]+|['");]+$/g, '')).find(textSecretFile)
    if (file) return { kind: 'file', file }
  }
  return undefined
}

/**
 * Returns a deny reason when a Bash command would print a secret's value into the transcript, copy it
 * somewhere it is no longer treated as one, or send it over the network. Audit agents have printed
 * secrets and every printed credential then had to be rotated. Read deny rules do not cover Bash.
 */
export function printsSecret(rawCmd: string): string | undefined {
  if (/OLIVIAOS_PRINT_SECRET=1/.test(commandPart(rawCmd))) return undefined
  // Not commandPart here: `--body "$(cat .env)"` looks like a message and still runs.
  const parsed = shellParse(rawCmd)
  let found = findLeak(parsed, [])
  // `(echo "cat .env") | bash`, `bash <(echo "cat .env")`: every echo and printf may be the script.
  if (!found && SHELL_TAKES_GROUP.test(commandPart(rawCmd))) {
    for (const { words } of parsed.flat()) {
      const [head = '', ...args] = unwrap(words.filter(w => w !== '{')).words
      if (/^(echo|printf)$/.test(base(head))) found ??= findLeak(shellParse(written(base(head), args)), [])
    }
  }
  found ??= textFinds(rawCmd)
  if (!found) return undefined
  const how = 'Use `.env.example` for the key names, or the infra map (infra_get) for which secret lives where. Print names, sizes or hashes, never values: `cut -d= -f1 .env`, `wc -c FILE`, `shasum -a 256 FILE`, `ssh-keygen -lf KEY`, `docker inspect --format ...`. To compare two secrets, compare their hashes. A backup copy goes under ~/.oliviaos/backups/ or /root/oliviaos-backups/. To copy into another folder keep the file name and end the target with `/`. If the step truly needs the value, log why with ~/.oliviaos/scripts/log, then rerun with `OLIVIAOS_PRINT_SECRET=1` in the command; a secret that was printed or sent elsewhere must then be rotated.'
  if (found.kind === 'deep') return `SECRET: this nests commands too deeply to check what they print. ${how}`
  if (found.kind === 'env') return `SECRET: this prints environment or container settings, which hold passwords and tokens, into the transcript. ${how}`
  // Redact before cutting: a cut can drop the `password=` that marks a value.
  const name = redact(found.file).slice(-60)
  if (found.kind === 'send') return `SECRET: this sends \`${name}\` over the network. ${how}`
  return `SECRET: this prints or copies the content of \`${name}\` to a place where it is not kept secret (the transcript stays for good). ${how}`
}

const WEB_ROOT = /(\/var\/www\/|\/srv\/www\/|\/public_html\/|\/htdocs\/|\/usr\/share\/nginx\/html\/|\/var\/lib\/docker\/volumes\/[^/\s]*(www|html|web|site)[^/\s]*\/)/i
const DUMP_FILE = /[\w.@%+-]+\.(sql|dump|bak|bson|archive|sqlite3?|db|tar|tgz|zip|7z|gz|zst|xz)\b/i
const DUMP_TOOL = /\b(mysqldump|mariadb-dump|pg_dump(all)?|mongodump|wp\s+db\s+export|sqlite3\b[^|;&]*\.(backup|dump))\b/

/**
 * Returns a deny reason when a command writes a database dump or backup archive under a
 * web root. A dump made "before a task" in a site's own folder was public for 98 days
 * and a second copy sat in another web root.
 */
export function dumpToWebRoot(rawCmd: string): string | undefined {
  const cmd = commandPart(rawCmd)
  const clean = (w: string) => w.replace(/^['"(]+|['");]+$/g, '')
  const base = (w: string) => w.split('/').pop() ?? ''
  for (const part of cmd.split(/&&|;|\n/)) {
    if (!WEB_ROOT.test(part)) continue
    const words = part.split(/\s+/).map(clean).filter(Boolean)
    const dests: string[] = []
    for (const m of part.matchAll(/(?:^|[^0-9&>])>{1,2}\s*(?![&>])['"]?([^\s'";|&]+)/g)) dests.push(m[1])
    for (const m of part.matchAll(/(?:--out(?:put)?|--archive|--result-file|-o|-r|-\w*f)(?:=|\s+)['"]?([^\s'";|&]+)/g)) dests.push(m[1])
    const copy = /\b(cp|mv|rsync|scp|install)\b/.exec(part)
    if (copy) dests.push(words[words.length - 1])
    const tee = words.indexOf('tee')
    if (tee >= 0) dests.push(...words.slice(tee + 1).filter(w => !w.startsWith('-')))
    const zip = words.indexOf('zip')
    if (zip >= 0) dests.push(words.slice(zip + 1).find(w => !w.startsWith('-')) ?? '')
    const carriesDump = DUMP_TOOL.test(part) || words.some(w => !WEB_ROOT.test(w) && DUMP_FILE.test(base(w)))
    for (const d of dests) {
      if (!WEB_ROOT.test(d.endsWith('/') ? d : `${d}/`) && !WEB_ROOT.test(d)) continue
      if (DUMP_FILE.test(base(d)) || carriesDump)
        return 'WEB ROOT: never write a database dump or backup archive under a web root. Anyone who guesses the name can download it (this happened: one stayed public for 98 days). Write it to /root/oliviaos-backups/ (mode 700) on the host, or stream it to the Mac. Moving a dump OUT of a web root is fine.'
    }
  }
  return undefined
}

const PROMPT_SECRET: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, 'private key'],
  [/\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{16,}|sk-[A-Za-z0-9_-]{24,}|AKIA[0-9A-Z]{16}|oos_[A-Za-z0-9]{16,}|hk_[A-Za-z0-9]{16,})\b/g, 'access token'],
  [/\b\d{8,10}:[A-Za-z0-9_-]{30,}\b/g, 'bot token'],
  [/\beyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{8,}\b/g, 'signed token'],
  [/((?:authorization:\s*)?bearer\s+)[A-Za-z0-9._~+/=-]{20,}/gi, 'bearer token'],
  [/(:\/\/[^:/@\s]+:)[^@\s/]{4,}(?=@)/g, 'password in a URL'],
]
const PROMPT_PASSWORD =
  /((?:\b(?:the\s+)?(?:root\s+|admin\s+|db\s+|database\s+|wifi\s+|ssh\s+|sudo\s+)?(?:password|passwd|passphrase|pwd|salasana|tunnussana)\b(?:\s+(?:for|to|of)\s+[\w.@-]+)?\s*(?:is|on|=|:)\s*)|(?:\buse\s+(?:the\s+)?password\s+))(["'`]?)(?!\[|<|\*{3}|not\b|ei\b|the\b|in\b|still\b|on\b|same\b|wrong\b|changed\b|exposed\b|leaked\b|required\b|needed\b|missing\b|empty\b|unknown\b|set\b|stored\b|vaihdettu\b|sama\b)([^\s"'`]{6,})\2/gi

/**
 * Masks secret-looking values in a prompt before it reaches the model, and says how many.
 * A typed secret stays in the transcript file for good. Conservative on purpose: known token shapes, key blocks and "password is X".
 */
export function maskPromptSecrets(text: string): { text: string; kinds: string[] } {
  const kinds: string[] = []
  let out = text
  for (const [re, kind] of PROMPT_SECRET) {
    out = out.replace(re, (m, pre) => {
      kinds.push(kind)
      return `${typeof pre === 'string' && m.startsWith(pre) && kind !== 'access token' ? pre : ''}[SECRET REMOVED BY GUARD: ${kind}]`
    })
  }
  out = out.replace(PROMPT_PASSWORD, (m, pre, quote, value) => {
    // A plain word after "password is" is usually talk about the password, not the password.
    const looksLikeOne = Boolean(quote) || /\d/.test(value) || /[^A-Za-z0-9åäöÅÄÖ.,]/.test(value) || /[a-zåäö][A-ZÅÄÖ]/.test(value)
    if (!looksLikeOne) return m
    kinds.push('password')
    return `${pre}[SECRET REMOVED BY GUARD: password]`
  })
  return { text: out, kinds }
}

export const SECRET_PROMPT_NOTE =
  'OliviaOS guard: this prompt held what looked like a secret, and the guard removed it before you saw it. Do not ask her to send it again. Tell her in one line: it is now in the transcript on disk, so it must be changed; and where a secret goes instead (the password manager, or `scripts/set-secret.sh`, or she types it on the server herself). Then carry on with the rest of the request.'

const REMOTE_CHANGE =
  /\b(systemctl\s+(restart|reload|stop|start|enable|disable|daemon-reload)|docker(\s+compose|-compose)?\s+(up|down|restart|rm|stop|run|pull)|qm\s+(set|resize|start|stop|shutdown|create|destroy|migrate|snapshot|rollback)|pct\s+(set|start|stop|create|destroy|snapshot|rollback)|rm\s|mv\s|sed\s+-i|tee\s|apt(-get)?\s+(install|remove|purge|upgrade)|useradd|userdel|usermod|chmod|chown|crontab|ufw|iptables|nft\s|zfs\s+(create|destroy|snapshot|rollback|set)|kill\s)/
const LOCAL_CHANGE =
  /(^|[;&|]\s*)(git(\s+-C\s+\S+)?\s+push|rsync\s|scp\s|systemctl\s+(restart|reload|stop|start|enable|disable)|docker\s+compose\s+(up|down|restart)|qm\s|pct\s|wrangler\s+deploy|gh\s+pr\s+merge)/

/** True when a Bash command changes state somewhere that the decision log should know about. */
export function isStateChange(cmd: string): boolean {
  if (/\.oliviaos\/scripts\/log\b/.test(cmd)) return false // already logging itself
  if (SSH.test(cmd) && REMOTE_CHANGE.test(cmd)) return true
  return LOCAL_CHANGE.test(cmd)
}

/** Strips secrets before anything reaches the log. */
export function redact(s: string): string {
  return s
    .replace(/(authorization:\s*bearer\s+)\S+/gi, '$1[REDACTED]')
    .replace(/(bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]')
    .replace(/\b([A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|PASS|KEY|APIKEY|API_KEY|AUTH)[A-Z0-9_]*)=("[^"]*"|'[^']*'|\S+)/gi, '$1=[REDACTED]')
    .replace(/([?&](token|key|secret|password|pass|auth|sig)=)[^&\s'"]+/gi, '$1[REDACTED]')
    .replace(/(-p|--password[= ])\S+/g, '$1[REDACTED]')
    .replace(/\b(ghp|gho|ghs|github_pat|sk|xox[abp]|glpat|cf)[-_][A-Za-z0-9_-]{10,}\b/g, '[REDACTED]')
    .replace(/:\/\/([^:/@\s]+):[^@\s]+@/g, '://$1:[REDACTED]@')
    .replace(/\b[a-f0-9]{32,}\b/gi, '[REDACTED-HEX]')
    .replace(/[A-Za-z0-9+_-]{32,}={0,2}/g, t => (/[0-9]/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t) ? '[REDACTED-KEY]' : t))
}

export function withCarry(prompt: string): string {
  return /RULES\.md|OliviaOS Rule/.test(prompt) ? prompt : `${prompt}\n\n${CARRY}`
}


// ---------- night + autonomy ----------

export const AUTONOMY =
  'OliviaOS autonomy (enforced by the oliviaos-guard mod): think for yourself and act. ' +
  'Decide by reversibility × reach. Reversible → do it, report after. Irreversible → first make it reversible ' +
  '(backup to ~/.oliviaos/backups, snapshot, second way in), then do it. Only irreversible + Live (real people, money, ' +
  'production data, auth) with no possible backup is a question for Olivia. "It is risky" is not a reason to ask. ' +
  'Never end with "want me to…?" / "should I…?" for reversible work: just do it. A pending question never idles you: ' +
  'use ask_olivia with a default_action and carry on. To ask anyway, start the question with "IRREVERSIBLE+LIVE:" ' +
  'and say why no backup or fallback is possible. ' +
  'When a decision matters (real alternatives, a wrong pick is costly or hard to undo: architecture, data model, auth, ' +
  'an irreversible step, changing her plan), consult a stronger model first: the advisor tool if present, else an ' +
  'Agent with model "opus" and a short brief (decision, options, constraints). Not for trivial choices. Then decide ' +
  'yourself. When Olivia corrects you, rejects something or approves something non-obvious, record it as a preference ' +
  '(what · why · how to apply) in ~/.oliviaos/preferences.md (general) or project memory (project-specific). When a ' +
  'known preference covers a choice, act on it and say so ("doing X, you\'ve preferred X before"); do not ask. Her ' +
  'explicit answers (my_answers) and current instructions always win over a prediction.'

export const NIGHT =
  'It is night in Helsinki (23:00–08:00). Olivia is asleep and must not be woken or asked for approval ' +
  '(tired = yes to everything = no real check). AskUserQuestion, PushNotification and blocking ask_olivia are ' +
  'refused until 08:00. Decide everything yourself by the OliviaOS Rule. For irreversible + Live work do only ' +
  'immediate reversible containment (stop, pause, roll back) and hold the real decision for the ~10:00 report: ' +
  'put it in report_work and a non-blocking ask_olivia with your default_action. Rather the site down overnight ' +
  'than Olivia woken.'

const ASKS_PERMISSION =
  /\b(should i|shall i|want me to|ok to|okay to|can i go ahead|go ahead and|ok if i|is it ok|mind if i|would you like me to|do you want me to|shall we|should we)\b/i
const LABEL = /IRREVERSIBLE\+LIVE/
// "Rewrite the history?" asks permission without any of the phrases above; yes / no answers give it away.
// Short words must be the whole answer ("No framework" and the language "Go" are real choices).
const YES = /^\s*(yes\b|(ok|okay|sure|do it|go ahead|approve|confirm|kyllä|joo)(\s*$|[,.!]))/i
const NO = /^\s*((no|nope|ei|skip|later|cancel)(\s*$|[,.!])|(not now|not yet|keep (it|them|both)|leave (it|them))\b)/i
// Acts that need her own yes whatever the rules say: leave those questions alone.
const NEEDS_HER = /\b(send|pay|buy|purchase|sign up|accept (the )?terms|permanently delete)\b/i

/** True when a question with these answer buttons is a request for permission. */
export function isPermissionAsk(question: string, answers: string[] = []): boolean {
  if (LABEL.test(question) || NEEDS_HER.test(question)) return false
  return ASKS_PERMISSION.test(question) || answers.some(a => YES.test(a) || NO.test(a))
}

/** Deny reason for the app's next-step box (wrap_up ask), or undefined. */
export function boxVerdict(ask: unknown, actions: unknown): string | undefined {
  if (typeof ask !== 'string' || !ask) return undefined
  // App actions (commit, create_pr, ...) are the app's own buttons, not a question's answers.
  const answers = (Array.isArray(actions) ? actions : []).filter((a: any) => !a?.action).map((a: any) => String(a?.label ?? ''))
  if (!isPermissionAsk(ask, answers)) return undefined
  return 'AUTONOMY: this next-step box asks Olivia for permission. Under the OliviaOS Rule reversible work is not a question: back up, do it now, then call wrap_up with only a recap. If it is irreversible + Live with no backup or fallback possible, start the ask with "IRREVERSIBLE+LIVE:" and say why. Do not move the question into your closing text instead.'
}

/** Deny reason for a question to Olivia, or undefined to let it through. */
export function questionVerdict(texts: string[], night: boolean, awake = false): string | undefined {
  const all = texts.join(' \n ')
  const asks = ASKS_PERMISSION.test(all) || LABEL.test(all)
  // At night a factual question while Olivia is chatting wakes nobody; approvals still wait (tired = yes).
  if (night && !(awake && !asks))
    return 'NIGHT GUARD: Olivia is asleep (23:00–08:00 Helsinki). Do not ask her. Decide yourself by the OliviaOS Rule: reversible → do it; irreversible + Live → only containment (stop, pause, roll back) and hold it for the ~10:00 report via report_work and a non-blocking ask_olivia with a default_action.'
  if (!night && ASKS_PERMISSION.test(all) && !LABEL.test(all))
    return 'AUTONOMY: this asks Olivia for permission. Under the OliviaOS Rule you decide reversible work yourself: do it and report after. If it truly is irreversible + Live with no backup or fallback possible, ask again with the question starting "IRREVERSIBLE+LIVE:" and why no backup is possible. Otherwise use ask_olivia with a default_action and carry on.'
  return undefined
}


// ---------- model tiering ----------

export type Tier = 'haiku' | 'sonnet' | 'opus'

const READ_ONLY_AGENTS = /^(Explore|web-fetch|claude-code-guide|statusline-setup)$/
const READ_ONLY =
  /\b(search|find|look up|lookup|locate|grep|read|list|summari[sz]e|summary|status|check (if|whether|the)|watch|monitor|fetch|scan|inspect|count|what (is|are)|where (is|are)|which)\b/i
const WRITES =
  /\b(fix|implement|build|write|edit|change|update|add|create|refactor|migrate|deploy|install|delete|remove|rename|merge|rebase|commit|push|test|debug)\b/i
const OPUS_WORK =
  /\b(architect|architecture|design (the|a|an)|plan(ning)? (the|a|an)|security|auth(entication|orization)?|permissions?|privilege|threat model|hard (bug|debug)|root cause|final (call|judg(e)?ment|review))\b/i

// A decision consult: the brief asks a stronger model to help choose. It gets Opus explicitly, not the session's model.
const CONSULT =
  /\b(brainstorm|advise|advice|best way|which approach|trade-?offs?|decide between|pros and cons|second opinion|recommend(ation)?)\b/i

/** True when the brief asks for a decision consult (OliviaOS: brainstorm with a stronger model). */
export const isConsult = (prompt: string) => CONSULT.test(prompt)

/** The cheapest model that fits the brief (OliviaOS model tiering). */
export function pickTier(prompt: string, agentType = ''): Tier {
  if (READ_ONLY_AGENTS.test(agentType)) return 'haiku'
  if (OPUS_WORK.test(prompt) || CONSULT.test(prompt)) return 'opus'
  if (READ_ONLY.test(prompt) && !WRITES.test(prompt)) return 'haiku'
  return 'sonnet'
}

const SESSION_MODEL: Record<Tier, string> = {
  haiku: 'claude-haiku-5-5',
  sonnet: 'claude-sonnet-5-5',
  opus: 'claude-opus-5-5',
}

/** Adds a model to an Agent or start_session call that has none; never overrides one that is set. */
export function withTier(e: any): any {
  if (typeof e.prompt !== 'string' || e.prompt.length === 0) return e
  if (e.tool === 'Agent') {
    if (e.model || e.subagent_type === 'fork') return e
    const text = `${e.description ?? ''} ${e.prompt}`
    if (isConsult(text) && !READ_ONLY_AGENTS.test(e.subagent_type ?? '')) return { ...e, model: 'opus' }
    const t = pickTier(text, e.subagent_type ?? '')
    return t === 'opus' ? e : { ...e, model: t }
  }
  if (e.tool === 'mcp__ccd_session__start_session') {
    if (e.model || e.context === 'fork' || e.target === 'cloud' || e.proposal_id) return e
    const text = `${e.title ?? ''} ${e.prompt}`
    if (isConsult(text)) return { ...e, model: SESSION_MODEL.opus }
    const t = pickTier(text)
    return t === 'opus' ? e : { ...e, model: SESSION_MODEL[t] }
  }
  return e
}

/** One quiet line for the end of a reply, or '' when the guard did nothing this turn. */
export function turnSummary(nLogged: number, nBlocked: number): string {
  const parts: string[] = []
  if (nLogged > 0) parts.push(`${nLogged} logged`)
  if (nBlocked > 0) parts.push(`${nBlocked} blocked`)
  return parts.length ? `— OliviaOS guard: ${parts.join(' · ')} this turn (decisions.md + OliviaOS inbox)` : ''
}

// ---------- infra map first ----------

export const INFRA_REMINDER =
  'OliviaOS: this prompt is about infrastructure and the live infra map has not been loaded in this session. ' +
  'Before answering or acting, call infra_get (and infra_observed for live facts); never answer infra questions ' +
  'from memory or old notes. If the map and reality disagree, say so and fix the map with infra_upsert.'

// Generic words only: this repository is public. Her other host names are learned from the map itself.
const INFRA_WORDS =
  /\b(servers?|vms?|containers?|back-?ups?|domains?|dns|ssh|deploy(?:s|ed|ments?|ing)?|vps|homelab|proxmox|moso-prod|lc-(?:main|db|email)|ax41|os-mcp|infra(?:structure)?)\b|palveli[mn]|varmuuskopi|verkkotunnu/i

/** True when the text is about infrastructure: a generic word, or a host name or alias from the map. */
export function mentionsInfra(text: string, names: string[] = []): boolean {
  if (INFRA_WORDS.test(text)) return true
  return names.some(n => new RegExp(`(?<![\\w.-])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`, 'i').test(text))
}

/** Host-like ids and aliases (with a digit, dot or hyphen) from an infra_get result. */
export function hostNames(result: string): string[] {
  try {
    const nodes: any[] = JSON.parse(result).nodes ?? []
    const all = nodes
      .filter(n => !['people', 'saas', 'edge'].includes(n?.kind))
      .flatMap(n => [n?.id, ...(Array.isArray(n?.aliases) ? n.aliases : [])])
    return [...new Set(all.filter((s): s is string => typeof s === 'string' && s.length >= 4 && /[0-9.-]/.test(s) && !/[\s@]/.test(s)).map(s => s.toLowerCase()))]
  } catch {
    return []
  }
}

const INFRA_GET = /^mcp__.+__infra_get$/

// ---------- caveman voice ----------

// Condensed from the caveman skill (github.com/JuliusBrussee/caveman), so sessions without the skill get it too.
export const CAVEMAN =
  'OliviaOS voice (enforced by the oliviaos-guard mod): use caveman everywhere you talk: chat replies, status lines ' +
  'and recaps, report_work and ask_olivia entries, messages to other agents or sessions, subagent and session briefs ' +
  'and their reports. Answer first, then reason, then next step. No greetings, hedging, filler, recaps or closers. ' +
  'Short words. Articles optional, but never drop not, never, no, only or except. One idea per sentence. Keep code, ' +
  "commands, paths, numbers and quoted errors exact. Use the user's language. Write normal full sentences for: " +
  'security warnings; irreversible steps; step order that could be misread; questions to the user; anything saved or ' +
  'sent outside chat (code, comments, commits, docs, PRs, issues, memory files, and every message to other people, ' +
  'such as email or job applications). Off only when Olivia says "stop caveman" or "normal mode"; "/caveman" turns it ' +
  'back on.'

export const CAVEMAN_REMINDER = 'Caveman voice (OliviaOS): terse, answer first, every fact kept. Full sentences only where the voice rule says so.'

/** Her own words that switch the voice: false = off, true = on, undefined = no switch. */
export function caveSwitch(text: string): boolean | undefined {
  const t = text.trim()
  if (/^(ok(ay)?[, ]+|please )?(stop caveman|normal mode)\b.{0,30}$/i.test(t)) return false
  if (/^(\/caveman(:caveman)?|caveman mode|talk like caveman)\b.{0,30}$/i.test(t)) return !/\b(off|status)\b/i.test(t) ? true : /\boff\b/i.test(t) ? false : undefined
  return undefined
}

// Only she may switch it: not another session, a task notice or a plugin.
const HERS = ['composer', 'bridge', 'sdk', 'projects-relay']

// ---------- preferences ----------

export const PREFS_REMINDER =
  'OliviaOS: this looks like a correction or a preference from Olivia. If it is durable (not just for this task), ' +
  'record it: what she wants · why · how to apply, in ~/.oliviaos/preferences.md (general) or project memory ' +
  '(project-specific). Update an existing entry instead of adding a duplicate.'

// Her words that usually carry a correction or a standing preference. Reminder only.
const CORRECTION =
  /(^\s*(no|nope|ei|not like that|wrong)\b[,.!]?)|\b(don'?t|do not|never|always|stop doing|i prefer|i'd rather|i would rather|prefer(ably)?|instead of|from now on|next time|i (don'?t|do not) (like|want)|that'?s not what)\b|(?<!\p{L})(älä|älkää|aina|ei koskaan|mieluummin|jatkossa|ensi kerralla|en halua)(?!\p{L})/iu

/** True when her prompt looks like a correction or a standing preference. */
export const looksLikeFeedback = (text: string) => text.length < 4000 && CORRECTION.test(text)

const PREFS_MAX = 12000
/** A line of only dashes ends the quick list at the top of preferences.md. */
const QUICK_END = /\n-{3,}[ \t]*\n/

/**
 * The system-prompt section for ~/.oliviaos/preferences.md; '' when the file is missing or empty.
 * The file opens with a quick list (one line per preference) that ends at the first line of dashes. Sessions get
 * the whole quick list and are told where the details are. A file with no such line is cut at PREFS_MAX characters.
 * Before 0.11.2 the cut was at 4000 characters wherever that fell, so most preferences never reached a session.
 */
export function prefsSection(text: string): string {
  const t = text.trim()
  if (!t) return ''
  const end = QUICK_END.exec(t)
  let body: string
  if (end && end.index > 0 && end.index <= PREFS_MAX) {
    const rest = t.slice(end.index + end[0].length).trim()
    body = t.slice(0, end.index).trim() +
      (rest ? '\n\n[Quick list only. Her words, the reason and how to apply each one: read the full file ~/.oliviaos/preferences.md before work a line here touches.]' : '')
  } else {
    body = t.length > PREFS_MAX ? `${t.slice(0, PREFS_MAX)}\n\n[…cut; read the full file ~/.oliviaos/preferences.md]` : t
  }
  return `# Olivia's preferences (from ~/.oliviaos/preferences.md, loaded by oliviaos-guard)\n\n` +
    'Act on these and say so in one line; do not ask again. Her explicit answers (my_answers) and current ' +
    `instructions win over anything here.\n\n${body}`
}

async function loadPrefs($: EngineInterface): Promise<string> {
  try {
    const home = (await $.env.get('HOME')) ?? ''
    return prefsSection(await $.fs.read(`${home}/.oliviaos/preferences.md`))
  } catch {
    return ''
  }
}

// ---------- hooks ----------

let cwd = ''
let lastPromptAt = 0
let turnLogged = 0
let turnBlocked = 0
let infraTurn = false
let liveRules = ''
let rulesFromMcp = false
let rulesTriedAt = 0
const AWAKE_MS = 20 * 60 * 1000
const awakeNow = () => Date.now() - lastPromptAt < AWAKE_MS

/** Live rules: OliviaOS rules_get first, then ~/.oliviaos/RULES.md. */
async function loadRules($: EngineInterface): Promise<string> {
  rulesTriedAt = Date.now()
  for (const name of await serversWith($, 'rules_get')) {
    try {
      // connect() waits for a server that is still starting, so the first prompt gets the live rules.
      const c: any = await $.mcp.connect(name)
      const server = c?.server ?? name
      const res = await $.mcp.call(server, 'rules_get', {})
      if (!res.isError) {
        const text = res.content.map((c: any) => (c.type === 'text' ? c.text : '')).join('')
        let rules = text
        try { rules = JSON.parse(text).rules ?? text } catch {}
        if (rules.length > 200) { rulesFromMcp = true; return rules }
      }
    } catch {}
  }
  try {
    const home = (await $.env.get('HOME')) ?? ''
    return await $.fs.read(`${home}/.oliviaos/RULES.md`)
  } catch {}
  return ''
}

/** Writes one entry to decisions.md and queues it for OliviaOS. */
async function record($: EngineInterface, r: { title: string; what: string; cls: string; revert: string; summary: string }) {
  try {
    const home = (await $.env.get('HOME')) ?? ''
    await $.process.run([`${home}/.oliviaos/scripts/log`, r.title, r.cls, '', r.revert], { timeoutMs: 5000 })
  } catch {}
  const project = cwd.split('/').filter(Boolean).pop() ?? ''
  await update($, pending, q => [...q, { title: r.title.slice(0, 200), summary: r.summary, what: r.what, project, cls: r.cls, revert: r.revert }])
  try { await flush($) } catch {}
}

async function refuse($: EngineInterface, why: string, what: string) {
  await update($, blocked, n => n + 1)
  turnBlocked += 1
  const w = redact(what).replace(/\s+/g, ' ').slice(0, 300)
  await record($, {
    title: `[blocked] ${w}`,
    what: w,
    cls: 'blocked',
    revert: 'nothing ran',
    summary: `oliviaos-guard blocked this (secrets redacted). Nothing ran.\n\nWhat: ${w}\n\nWhy: ${redact(why)}`,
  })
  await refresh($)
  $.ui.toast(`OliviaOS guard blocked: ${w.slice(0, 80)}`)
  return { deny: `oliviaos-guard: ${why}` }
}

async function refresh($: EngineInterface) {
  const n = await read($, logged)
  const b = await read($, blocked)
  const s = await read($, sent)
  const q = (await read($, pending)).length
  const night = isNight(helsinkiHour()) ? ' · night' : ''
  const queued = q > 0 ? ` (${q} queued)` : ''
  const t = await read($, tieredCount)
  const cheap = t > 0 ? ` · ${t} on cheaper model` : ''
  $.ui.status(`OliviaOS guard · ${n} logged · ${s} sent${queued} · ${b} blocked${cheap}${night}`)
}

export function reportArgs(r: Report) {
  return {
    title: r.title,
    summary: r.summary,
    decisions: [{ what: r.what, class: r.cls ?? 'auto-logged', revert: r.revert ?? 'see command; the agent adds a proper entry if this mattered' }],
    session: 'oliviaos-guard',
    place: 'mac',
    project: r.project,
  }
}

// The OliviaOS MCP server's name depends on how it was added: the plugin, claude.ai connector, or a plain entry.
const SERVERS = ['plugin:oliviaos:oliviaos', 'claude.ai oliviaos', 'oliviaos']

/** Every connected server that has the tool, by the tool list (mcp__<server>__<tool>), then the known names. */
async function serversWith($: EngineInterface, tool: string): Promise<string[]> {
  const found: string[] = []
  try {
    for (const t of await $.tool.list()) {
      const m = /^mcp__(.+)__([^_].*)$/.exec(t.name)
      if (m && m[2] === tool && m[1]) found.push(m[1])
    }
  } catch {}
  return [...new Set([...found, ...SERVERS])]
}

/** Sends every queued report to OliviaOS; keeps the ones that fail. */
async function flush($: EngineInterface) {
  const queue = await read($, pending)
  const left: Report[] = []
  for (const r of queue) {
    let ok = false
    for (const server of await serversWith($, 'report_work')) {
      try {
        const res = await $.mcp.call(server, 'report_work', reportArgs(r))
        if (!res.isError) { ok = true; break }
        $.ui.log(`oliviaos-guard: report_work via ${server} failed: ${JSON.stringify(res.content).slice(0, 300)}`, { to: 'debug' })
      } catch (err) {
        $.ui.log(`oliviaos-guard: report_work via ${server} threw: ${String(err).slice(0, 300)}`, { to: 'debug' })
      }
    }
    if (ok) { await update($, sent, n => n + 1); $.ui.log('oliviaos-guard: report_work sent', { to: 'debug' }) }
    else left.push(r)
  }
  await update($, pending, () => left.slice(-200))
}

/** One line naming a tool call, secrets redacted. */
export function callLine(tool: string, input: unknown): string {
  const i = (input ?? {}) as Record<string, unknown>
  const body = typeof i.command === 'string' ? i.command
    : typeof i.file_path === 'string' ? i.file_path
    : typeof i.url === 'string' ? i.url
    : JSON.stringify(input ?? {})
  return redact(`${tool}: ${body}`).replace(/\s+/g, ' ').slice(0, 300)
}

/**
 * ask_olivia arguments for a permission prompt. A notice only: the guard never
 * answers the prompt, and an answer in OliviaOS does not approve it.
 */
export function promptNotice(tool: string, input: unknown, project: string) {
  const line = callLine(tool, input)
  return {
    question: `Approval waiting in Claude (${project || 'a session'}): ${line}`,
    context: 'A Claude Code permission prompt is open. Approve or deny it in the Claude app or on your phone through Remote Control. If this step should never need you, add it to ~/.claude/settings.json autoMode.allow (scripts in ~/.oliviaos/scripts).',
    default_action: 'The session waits at the prompt and keeps doing other work it can. Answering here does not approve the prompt.',
    session: 'oliviaos-guard',
    place: 'mac',
    project,
  }
}

const promptSeen = new Set<string>()

async function forwardPrompt($: EngineInterface, tool: string, input: unknown) {
  const project = cwd.split('/').filter(Boolean).pop() ?? ''
  const key = `${project}|${callLine(tool, input)}`
  if (promptSeen.has(key)) return
  promptSeen.add(key)
  if (promptSeen.size > 200) promptSeen.clear()
  if (isNight(helsinkiHour())) {
    // Night: no questions. It goes in the ~10:00 report instead.
    const w = callLine(tool, input)
    await record($, { title: `[prompt at night] ${w}`, what: w, cls: 'permission-prompt', revert: 'nothing ran', summary: `A permission prompt opened at night and waits in the Claude app: ${w}` })
    return
  }
  const args = promptNotice(tool, input, project)
  for (const server of await serversWith($, 'ask_olivia')) {
    try {
      const res = await $.mcp.call(server, 'ask_olivia', args)
      if (!res.isError) return
    } catch {}
  }
}

// ---------- requirements intake ----------
/**
 * Her typed message, already secret-masked, as one small spool file for Hub's requirements registry intake.
 * No network here: launchd job os.olivia.hub-req-intake (Hub repo, scripts/requirements/intake-flush.mjs) sends the
 * spool to Hub, whose import token stays in CT 110. Nothing goes to any other service. One file per message, so two
 * sessions never write the same file.
 */
export function intakeRecord(text: string, session: string, folder: string, origin: string, now: Date = new Date()): { name: string; body: string } | undefined {
  if (!text.trim()) return undefined
  const at = now.toISOString()
  const name = `${at.replace(/[:.]/g, '-')}-${Math.random().toString(36).slice(2, 10)}.json`
  return { name, body: JSON.stringify({ at, session, cwd: folder, origin, text: maskPromptSecrets(text).text }) }
}

async function captureIntake($: EngineInterface, text: string, origin: string) {
  try {
    const home = (await $.env.get('HOME')) ?? ''
    if (!home) return
    let session = ''
    try { session = await $.session.id() } catch {}
    const r = intakeRecord(text, session, cwd, origin)
    if (r) await $.fs.write(`${home}/.oliviaos/intake/spool/${r.name}`, r.body)
  } catch {
    // Never break or slow a prompt over intake.
  }
}

export const register: Register = on => {
  // 8: permission prompts go to the OliviaOS inbox; classifier blocks are recorded so
  // settings.json can be fixed. Observe only: the guard never answers a prompt.
  on('classic.PermissionRequest', async ($, e: any, next) => {
    void forwardPrompt($, String(e.tool_name ?? ''), e.tool_input).catch(() => {})
    return next(e)
  }).catch(($, e, next) => next(e))

  on('classic.PermissionDenied', async ($, e: any, next) => {
    const r = await next(e)
    try {
      const w = callLine(String(e.tool_name ?? ''), e.tool_input)
      const reason = redact(String(e.reason ?? '')).slice(0, 500)
      await record($, {
        title: `[classifier block] ${w}`,
        what: w,
        cls: 'classifier-block',
        revert: 'nothing ran',
        summary: `Claude Code's auto-mode check blocked this call (not the guard). If the step is reversible and should not need Olivia, it belongs in ~/.claude/settings.json autoMode.allow.\n\nWhat: ${w}\n\nReason: ${reason}`,
      })
    } catch {}
    return r
  }).catch(($, e, next) => next(e))

  on('prompt.submit', async ($, e, next) => {
    lastPromptAt = Date.now()
    turnLogged = 0
    turnBlocked = 0
    const origin = (e as any).origin?.kind
    const hers = !e.isMeta && (origin === undefined || HERS.includes(origin))
    if (hers) {
      const to = caveSwitch(e.text)
      if (to !== undefined) await update($, caveman, () => to)
    }
    const add: string[] = []
    // 9: a secret typed into a prompt is masked before the model sees it.
    if (hers && !e.command) {
      const m = maskPromptSecrets(e.text)
      if (m.kinds.length) {
        e = { ...e, text: m.text }
        add.push(SECRET_PROMPT_NOTE)
        $.ui.toast(`OliviaOS guard: removed ${m.kinds.length} secret${m.kinds.length > 1 ? 's' : ''} from your prompt (${[...new Set(m.kinds)].join(', ')}). Change ${m.kinds.length > 1 ? 'them' : 'it'}: the text is still in the transcript file.`)
        void record($, {
          title: `[secret in prompt] ${[...new Set(m.kinds)].join(', ')}`,
          what: `A prompt held ${m.kinds.length} secret-looking value(s): ${[...new Set(m.kinds)].join(', ')}. Masked before the model saw it.`,
          cls: 'secret-in-prompt',
          revert: 'nothing to revert; rotate the secret',
          summary: 'oliviaos-guard masked a secret-looking value in a prompt. The value is not in this record. It is still in the transcript file on disk, so it should be rotated.',
        }).catch(() => {})
      }
    }
    // 10: requirements registry intake: every message she types is kept until it is filed in Hub (masked text only).
    if (hers && !e.command) void captureIntake($, e.text, String(origin ?? 'composer'))
    if (hers && !e.command && looksLikeFeedback(e.text)) add.push(PREFS_REMINDER)
    // No network here: the names come from the plugin's own store.
    if (!e.isMeta && !e.command) {
      if (await read($, caveman)) add.push(CAVEMAN_REMINDER)
      const names = ((await $.store.get('infraNames')) as string[] | undefined) ?? []
      if (mentionsInfra(e.text, names)) {
        infraTurn = true
        if (!(await read($, mapLoaded))) add.push(INFRA_REMINDER)
      }
    }
    return next(add.length ? { ...e, context: [...(e.context ?? []), ...add] } : e)
  }).catch(($, e, next) => next(e))

  on('session.start', async ($, e, next) => {
    cwd = e.cwd ?? ''
    const started = await next(e)
    await refresh($)
    void loadRules($).then(r => { liveRules = r }).catch(() => {})
    return started
  })

  // 1 + 2: Bash guard and auto-log.
  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const cmd = e.command
    const stop = hardStop(cmd, helsinkiHour()) ?? printsSecret(cmd) ?? dumpToWebRoot(cmd)
    if (stop) return refuse($, stop, cmd)

    const ran = await next(e)
    if (ran.deny === undefined && ran.isError !== true && isStateChange(cmd)) {
      try {
        const what = redact(e.description ? `${e.description}: ${cmd}` : cmd).replace(/\s+/g, ' ').slice(0, 300)
        await update($, logged, n => n + 1)
        turnLogged += 1
        // A server action says whether the map was loaded first.
        const map = SSH.test(cmd) ? ` (infra map loaded first: ${(await read($, mapLoaded)) ? 'yes' : 'no'})` : ''
        await record($, {
          title: `[auto] ${what}`,
          what: `${what}${map}`,
          cls: 'auto-logged',
          revert: 'see command; the agent adds a proper entry if this mattered',
          summary: `oliviaos-guard auto-logged a state-changing command that succeeded (secrets redacted). Also in ~/.oliviaos/decisions.md.\n\n${what}${map}`,
        })
        await refresh($)
      } catch {
        // Never break a tool call over logging.
      }
    }
    return ran
  }).catch(($, e, next) => (next.called ? next(e) : { deny: 'oliviaos-guard: its guard failed; retry the command.' }))

  // 3: carry the rule into subagent and session briefs.
  on('tool.call', async ($, e: any, next) => {
    if (e.tool === 'Read' && typeof e.file_path === 'string' && (isSecretFile(e.file_path) || textSecretFile(e.file_path)))
      return refuse($, 'SECRET: reading this file puts its content in the transcript for good. Use Bash for names, size or hash only: `cut -d= -f1 FILE`, `wc -c FILE`, `shasum -a 256 FILE`, `ssh-keygen -lf KEY`.', `Read ${e.file_path}`)
    if (typeof e.tool === 'string' && INFRA_GET.test(e.tool)) {
      const ran: any = await next(e)
      if (ran.deny === undefined && ran.isError !== true) {
        try {
          await update($, mapLoaded, () => true)
          const found = hostNames(ran.text ?? '')
          if (found.length) {
            const known = ((await $.store.get('infraNames')) as string[] | undefined) ?? []
            await $.store.set('infraNames', [...new Set([...known, ...found])].slice(-300))
          }
        } catch {
          // Never break a tool call over the reminder.
        }
      }
      return ran
    }
    if (e.tool === 'mcp__ccd_turn__wrap_up') {
      const why = boxVerdict(e.ask, e.actions)
      return why ? refuse($, why, `wrap_up ask: ${e.ask}`) : next(e)
    }
    const isBrief = e.tool === 'Agent' || e.tool === 'mcp__ccd_session__start_session'
    if (typeof e.tool === 'string' && /oliviaos.*__ask_olivia$/.test(e.tool) && e.blocking === true) {
      const why = questionVerdict([String(e.question ?? '')], isNight(helsinkiHour()))
      if (why) {
        if (!e.default_action) return refuse($, `${why} Re-send ask_olivia with blocking false and a default_action.`, `ask_olivia (blocking): ${e.question ?? ''}`)
        return next({ ...e, blocking: false })
      }
    }
    if (isBrief && typeof e.prompt === 'string' && e.prompt.length > 0) {
      const tiered = withTier(e)
      if (tiered.model !== e.model) await update($, tieredCount, n => n + 1)
      return next({ ...tiered, prompt: withCarry(e.prompt) })
    }
    return next(e)
  }).catch(($, e, next) => next(e))

  // 5: autonomy always, night rules 23–08 Helsinki, in the system prompt.
  on('prompt.compose', async ($, e, next) => {
    if (!rulesFromMcp) {
      const t = await loadRules($)
      if (t) liveRules = t
    }
    const r = await next(e)
    // The MCP server often connects after session.start: retry for the live rules, at most every 10 s.
    if (!rulesFromMcp && Date.now() - rulesTriedAt > 10_000) void loadRules($).then(t => { if (t) liveRules = t }).catch(() => {})
    const extra = [{ id: 'oliviaos-guard:autonomy', text: AUTONOMY, scope: 'session' as const }]
    if (liveRules) extra.push({ id: 'oliviaos-guard:rules', text: `# OliviaOS rules (live, from the OliviaOS skill's rules_get)\n\n${liveRules}`, scope: 'session' as const })
    const prefs = await loadPrefs($)
    if (prefs) extra.push({ id: 'oliviaos-guard:preferences', text: prefs, scope: 'session' as const })
    if (await read($, caveman)) extra.push({ id: 'oliviaos-guard:caveman', text: CAVEMAN, scope: 'session' as const })
    if (isNight(helsinkiHour())) extra.push({ id: 'oliviaos-guard:night', text: awakeNow() ? `${NIGHT} Olivia is chatting right now, so a plain factual question is fine; approvals still wait for the morning.` : NIGHT, scope: 'session' as const })
    return { ...r, sections: [...r.sections, ...extra] }
  }).catch(($, e, next) => next(e))

  // 6: questions, pings and wake-ups.
  on('tool.call', { tool: 'AskUserQuestion' }, async ($, e, next) => {
    const texts = (e.questions ?? []).map(q => q.question ?? '')
    const night = isNight(helsinkiHour())
    const yesNo = (e.questions ?? []).some(q => isPermissionAsk(q.question ?? '', (q.options ?? []).map(o => o.label ?? '')))
    const why = questionVerdict(texts, night, awakeNow()) ??
      (!night && yesNo && !texts.some(t => LABEL.test(t)) ? 'AUTONOMY: a yes / no question about reversible work is a permission request. Back up, do it, and report after. If irreversible + Live with no backup possible, start the question with "IRREVERSIBLE+LIVE:".' : undefined)
    return why ? refuse($, why, `AskUserQuestion: ${texts.join(' | ')}`) : next(e)
  }).catch(($, e, next) => next(e))

  on('tool.call', { tool: 'PushNotification' }, async ($, e, next) =>
    isNight(helsinkiHour()) && !awakeNow()
      ? refuse($, 'NIGHT GUARD: no phone notifications 23:00–08:00 Helsinki. Put it in report_work for the ~10:00 report. Contain the problem yourself (stop, pause, roll back).', `PushNotification: ${e.message ?? ''}`)
      : next(e),
  ).catch(($, e, next) => next(e))

  on('tool.call', { tool: 'SendUserFile' }, async ($, e, next) =>
    isNight(helsinkiHour()) && !awakeNow() && e.status === 'proactive' ? next({ ...e, status: 'normal' }) : next(e),
  ).catch(($, e, next) => next(e))


  // 7: plain-text fallback. Project and cloud threads draw no status line, so a turn
  // in which the guard logged or blocked something ends with one line saying so.
  on('turn.complete', async ($, e, next) => {
    const r = await next(e)
    const line = turnSummary(turnLogged, turnBlocked)
    turnLogged = 0
    turnBlocked = 0
    // Once per session and outcome: was the map loaded before an infra answer? The prompt itself is never recorded.
    if (infraTurn) {
      infraTurn = false
      try {
        const loaded = await read($, mapLoaded)
        const key = loaded ? 'loaded' : 'missing'
        if (!(await read($, mapNoted)).includes(key)) {
          await update($, mapNoted, a => [...a, key])
          const title = loaded
            ? '[infra-check] infra map was loaded before an infra answer'
            : '[infra-check] infra answer without loading the infra map'
          await record($, { title, what: title, cls: 'infra-check', revert: 'nothing to revert', summary: `${title}. Recorded once per session; the prompt is not included.` })
        }
      } catch {}
    }
    return line && typeof r.text === 'string' ? { ...r, text: `${r.text}\n\n${line}` } : r
  }).catch(($, e, next) => next(e))
}
