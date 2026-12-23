// Builds what the SessionStart and SubagentStart command hooks put into context: the quick list of
// ~/.oliviaos/preferences.md. preferences-hook.mjs is the command; the tests load this file directly.
//
// Why a command hook and not `prompt.compose`: on a machine with managed settings Claude Code runs prompt.compose
// past every mod the organization did not seat, so the section was dropped without a word. Command hooks still run.
// This is the only place that sends the preferences; register.tsx must not send them too (no duplicate text).
//
// Claude Code caps each hook's additionalContext at 10,000 characters and replaces anything longer with a file path
// and a 2,000-character preview (https://code.claude.com/docs/en/hooks). Each hook is measured on its own, so the list
// is split at line ends over MAX_PARTS hook entries in hooks.json. The "Safety" block always opens part 1.
// The quick list ends at one explicit marker line, <!-- end of quick list -->. Failures that this code can see are
// a notice to Claude and the user. A timeout of the part 1 hook cannot be seen from here.

import { maskPreferences } from './secrets.mjs'

export const HOOK_CAP = 10_000
export const MAX_PARTS = 3
/** Characters of list text per part; the rest of the cap is for the heading and the notices. */
const BODY = 8_500
const FILE = '~/.oliviaos/preferences.md'

const END = /^<!--\s*end of quick list\s*-->[ \t]*$/i
const SAFETY = /^(#{1,6}\s+)?\**Safety\**:?\**\s*$/i
const ITEM = /^\s*[-*+]\s/
const DASHES = /^-{3,}[ \t]*$/

/** A heading, or a plain group title: after a blank line, not indented, not an item, with items under it. */
function isTitle(lines, i) {
  const l = lines[i]
  if (/^#{1,6}\s/.test(l)) return true
  if (!l.trim() || /^\s/.test(l) || ITEM.test(l) || DASHES.test(l) || lines[i - 1]?.trim()) return false
  const next = lines.slice(i + 1).find(x => x.trim())
  return next !== undefined && ITEM.test(next)
}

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
  const all = maskPreferences(text.trim()).split(/\r?\n/)
  const end = all.findIndex(l => END.test(l))
  const quick = end >= 0 ? all.slice(0, end) : all
  while (quick.length && (!quick[quick.length - 1].trim() || DASHES.test(quick[quick.length - 1]))) quick.pop()
  const warnings = []

  // The Safety block runs from its heading to the next title; a blank line does not end it.
  const from = quick.findIndex(l => SAFETY.test(l))
  let safety = []
  let rest = quick
  if (from >= 0) {
    let to = from + 1
    while (to < quick.length && !isTitle(quick, to) && !(end < 0 && DASHES.test(quick[to]))) to++
    safety = quick.slice(from, to)
    while (safety.length && !safety[safety.length - 1].trim()) safety.pop()
    rest = [...quick.slice(0, from), ...quick.slice(to)]
  }
  if (safety.length < 2) warnings.push(`no "Safety" block found in the quick list of ${FILE}: the safety lines are NOT loaded. Read the top of that file before you act.`)
  if (end < 0) {
    // Without the marker there is no telling the list from the detailed entries, and those must not be sent.
    rest = []
    warnings.push(`${FILE} has no <!-- end of quick list --> marker, so nothing below the Safety block is loaded. Read the quick list in the file, and add the marker.`)
  }

  const bodies = ['']
  let dropped = 0
  let full = false
  let safetyOutside = 0
  const lines = [...safety, '', ...rest]
  for (const [n, line] of lines.entries()) {
    const isSafety = n < safety.length && line.trim() !== ''
    if (full || line.length > BODY) {
      if (line.trim()) dropped++
      if (isSafety) safetyOutside++
      continue
    }
    const last = bodies[bodies.length - 1]
    if (last.length + line.length + 1 <= BODY) bodies[bodies.length - 1] = `${last}${line}\n`
    else if (bodies.length < MAX_PARTS) bodies.push(`${line}\n`)
    else {
      full = true
      if (line.trim()) dropped++
    }
    if (isSafety && (bodies.length > 1 || full)) safetyOutside++
  }
  if (safetyOutside) warnings.unshift(`${safetyOutside} SAFETY line(s) are NOT in part 1 and may not be loaded at all. Read the Safety block at the top of ${FILE} before you act, and shorten it.`)
  if (dropped) warnings.push(`the quick list is too long for the hook output limit: ${dropped} line(s) are left out. Read the quick list in ${FILE}, and shorten it.`)

  const warning = warnings.map(notice).join('\n')
  const parts = bodies.map((body, i) => {
    const head = `# Olivia's preferences, part ${i + 1} of ${bodies.length} (quick list of ${FILE}, loaded by oliviaos-guard)`
    const intro = i === 0
      ? '\n\nAct on these and say so in one line; do not ask again. Her explicit answers (my_answers) and current instructions win over anything here. ' +
        `Her words, the reason and how to apply each one are in the full file: read it before work a line here touches.${bodies.length > 1 ? ` This list comes in ${bodies.length} parts; if you do not have all ${bodies.length}, read the quick list in the file before you act.` : ''}${warning ? `\n\n${warning}` : ''}`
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
