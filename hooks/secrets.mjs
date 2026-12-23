// Secret patterns shared by the guard's redact() and prompt masking (register.tsx) and by the preferences
// command hook (preferences.mjs), so the two cannot drift apart. No imports: node runs it directly.

export const BEARER_HEADER = /(authorization:\s*bearer\s+)\S+/gi
export const BEARER = /(bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi
export const ASSIGNMENT = /\b([A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|PASS|KEY|APIKEY|API_KEY|AUTH)[A-Z0-9_]*)=("[^"]*"|'[^']*'|\S+)/gi
export const HEX = /\b[a-f0-9]{32,}\b/gi

/** A quoted password may hold spaces. */
const QUOTED_PASSWORD = /((?:password|passwd|passphrase|salasana)\s*[:=]\s*)("(?!\[)[^"\n]+"|'(?!\[)[^'\n]+')/gi
// BEGIN line, header lines (Proc-Type: ...), one blank line, then every unbroken key-like line, indented or CRLF too.
const OPEN_KEY =
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[^\n]*(?:\n[ \t]*[A-Za-z][A-Za-z-]*:[^\n]*)*(?:\n[ \t\r]*(?=\n))?(?:\n[ \t]*[A-Za-z0-9+/=]+[ \t\r]*(?=\n|$))*/g
/** Long mixed-case tokens with digits and no known prefix. */
export const maskMixed = (text, mask) =>
  text.replace(/[A-Za-z0-9+_-]{32,}={0,2}/g, t => (/[0-9]/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t) ? mask : t))

const PROMPT_SECRET = [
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
export function maskPromptSecrets(text) {
  const kinds = []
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
  out = out.replace(QUOTED_PASSWORD, (m, pre) => {
    kinds.push('password')
    return `${pre}[SECRET REMOVED BY GUARD: password]`
  })
  // A key block with no END line: the BEGIN line and the key-like lines under it.
  out = out.replace(OPEN_KEY, () => {
    kinds.push('private key')
    return '[SECRET REMOVED BY GUARD: private key]'
  })
  return { text: out, kinds }
}

/**
 * The preferences file, masked as one text before it is split into lines. Prose, so only the patterns that do not
 * eat ordinary words: redact()'s command-line rules (such as -p) stay out.
 * @param {string} text
 */
export function maskPreferences(text) {
  return maskMixed(maskPromptSecrets(text).text, '[SECRET REMOVED BY GUARD]')
    .replace(BEARER_HEADER, '$1[SECRET REMOVED BY GUARD]')
    .replace(ASSIGNMENT, (m, name, _k, value) => (value.startsWith('[SECRET') ? m : `${name}=[SECRET REMOVED BY GUARD]`))
    .replace(HEX, '[SECRET REMOVED BY GUARD]')
    .replace(/(:\/\/[^:/@\s]+:)(?!\[)[^@\s]+(?=@)/g, '$1[SECRET REMOVED BY GUARD]')
    .replace(/\b(ghp|gho|ghs|github_pat|sk|xox[abp]|glpat|cf)[-_][A-Za-z0-9_-]{10,}/g, '[SECRET REMOVED BY GUARD]')
    .replace(/(\b(?:password|passwd|token|secret|api[ _-]?key)\s*[=:]\s*)(?!\[)(?=\S*\d)\S{8,}/gi, '$1[SECRET REMOVED BY GUARD]')
}
