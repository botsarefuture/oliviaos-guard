// Builds what the SessionStart and SubagentStart command hooks put into context: the quick list of
// ~/.oliviaos/preferences.md. preferences-hook.mjs is the command; this file has no imports, so the tests can load it.
//
// Why a command hook and not `prompt.compose`: on a machine with managed settings Claude Code runs prompt.compose
// past every mod the organization did not seat, so the section was dropped without a word. Command hooks still run.
// This is the only place that sends the preferences; register.tsx must not send them too (no duplicate text).
//
// Claude Code caps each hook's additionalContext at 10,000 characters and replaces anything longer with a file path
// and a 2,000-character preview (https://code.claude.com/docs/en/hooks). Each hook is measured on its own, so the list
// is split at line ends over MAX_PARTS hook entries in hooks.json. The "Safety" block always opens part 1.
// Nothing is left out silently: every failure is a notice that Claude and the user both see.

export const HOOK_CAP = 10_000
export const MAX_PARTS = 3
/** Characters of list text per part; the rest of the cap is for the heading and a notice. */
const BODY = 8_800
const FILE = '~/.oliviaos/preferences.md'

/** A line of only dashes ends the quick list at the top of preferences.md. */
const QUICK_END = /^-{3,}[ \t]*$/
const SAFETY = /^(#{1,6}\s+)?\**Safety\**:?\**\s*$/i

// The quick list should hold no secret. If one slips in, it must not go into every transcript.
const SECRETS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----.*/g,
  /\b(ghp|gho|ghs|github_pat|sk|xox[abp]|glpat|cf)[-_][A-Za-z0-9_-]{10,}/g,
  /(?<=:\/\/[^:/@\s]+:)[^@\s]+(?=@)/g,
  /(?<=\b(password|passwd|token|secret|api[ _-]?key)\s*[=:]\s*)(?=\S*\d)\S{8,}/gi,
]
const mask = line => SECRETS.reduce((s, re) => s.replace(re, '[REDACTED BY GUARD]'), line)

const notice = text => `⚠️ oliviaos-guard: ${text}`

/**
 * The text of each part, and the warning to show the user ('' when all is well).
 * @param {string | undefined} text the file's content; undefined when it could not be read
 * @returns {{ parts: string[], warning: string }}
 */
export function buildParts(text) {
  if (text === undefined || !text.trim()) {
    const warning = notice(`${FILE} is ${text === undefined ? 'missing or unreadable' : 'empty'}, so Olivia's safety lines and preferences are NOT loaded in this session. Say so, and read ~/.oliviaos/RULES.md before you act.`)
    return { parts: [warning], warning }
  }
  const all = text.trim().split(/\r?\n/).map(mask)
  const end = all.findIndex((l, i) => i > 0 && QUICK_END.test(l))
  const quick = end > 0 ? all.slice(0, end) : all
  const warnings = []

  // The Safety block runs from its heading to the next blank line that follows its text.
  const from = quick.findIndex(l => SAFETY.test(l))
  let safety = []
  let rest = quick
  if (from >= 0) {
    let to = from + 1
    while (to < quick.length && !quick[to].trim()) to++
    while (to < quick.length && quick[to].trim()) to++
    safety = quick.slice(from, to)
    rest = [...quick.slice(0, from), ...quick.slice(to)]
  }
  if (safety.length < 2) warnings.push(`no "Safety" block found in the quick list of ${FILE}: the safety lines are NOT loaded. Read the top of that file before you act.`)
  if (end <= 0) {
    // Without the end line there is no telling the list from the detailed entries, and those must not be sent.
    rest = []
    warnings.push(`${FILE} has no line of dashes (---) that ends the quick list, so only the Safety block is loaded. Read the quick list in the file.`)
  }

  const bodies = ['']
  let dropped = 0
  let full = false
  for (const line of [...safety, '', ...rest]) {
    if (full || line.length > BODY) {
      if (line.trim()) dropped++
      continue
    }
    const last = bodies[bodies.length - 1]
    if (last.length + line.length + 1 <= BODY) bodies[bodies.length - 1] = `${last}${line}\n`
    else if (bodies.length < MAX_PARTS) bodies.push(`${line}\n`)
    else {
      full = true
      if (line.trim()) dropped++
    }
  }
  if (dropped) warnings.push(`the quick list is too long for the hook output limit: ${dropped} line(s) are left out. Read the quick list in ${FILE}, and shorten it.`)

  const warning = warnings.map(notice).join('\n')
  const parts = bodies.map((body, i) => {
    const head = `# Olivia's preferences, part ${i + 1} of ${bodies.length} (quick list of ${FILE}, loaded by oliviaos-guard)`
    const intro = i === 0
      ? '\n\nAct on these and say so in one line; do not ask again. Her explicit answers (my_answers) and current instructions win over anything here. ' +
        `Her words, the reason and how to apply each one are in the full file: read it before work a line here touches.${warning ? `\n\n${warning}` : ''}`
      : ''
    return `${head}${intro}\n\n${body.trim()}`.trim()
  })
  return { parts, warning }
}

/**
 * What one hook entry prints; '' when there is no such part.
 * @param {string} event @param {number} part @param {string | undefined} text
 */
export function hookOutput(event, part, text) {
  const { parts, warning } = buildParts(text)
  const additionalContext = parts[part - 1]
  if (!additionalContext) return ''
  return JSON.stringify({
    ...(warning && part === 1 ? { systemMessage: warning } : {}),
    hookSpecificOutput: { hookEventName: event, additionalContext },
  })
}
