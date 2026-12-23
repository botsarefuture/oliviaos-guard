import { expect, test } from 'claude-code/testing'
import { buildParts, hookOutput, HOOK_CAP, MAX_PARTS } from './preferences.mjs'

const SAFETY = 'Safety\n- safe one\n- safe two'
const list = (n: number) => Array.from({ length: n }, (_, i) => `- preference number ${i} with enough words to be a real line of text`).join('\n')
const file = (n: number) => `# Prefs\n\n## Quick list\n\n${SAFETY}\n\nWork\n${list(n)}\n\n<!-- end of quick list -->\n\n---\n\n## Entries\n\n- DETAIL-ONLY her words`
const count = (s: string, x: string) => s.split(x).length - 1

// Key lines are put together at run time: a secret scanner reads the literal form as a key.
const PEM = (kind: string) => ['-----', kind, ' PRIVATE', ' KEY-----'].join('')

test('preferences: a short quick list is one part, Safety first, details left out', async () => {
  const { parts, warning } = buildParts(file(3))
  expect(parts.length).toBe(1)
  expect(warning).toBe('')
  expect(parts[0]).toContain('- safe two')
  expect(parts[0]).toContain('preference number 2')
  expect(parts[0]).toMatch(/my_answers/)
  expect(parts[0]).not.toContain('DETAIL-ONLY')
  expect(parts[0]!.indexOf('Safety\n- safe one') < parts[0]!.indexOf('## Quick list')).toBe(true)
  // A dash inside a line does not end the list.
  expect(buildParts('Safety\n- a --- b\n- c\n\n<!-- end of quick list -->\n\n- d').parts[0]).toContain('- c')
})

test('preferences: a long quick list is split at line ends, each part under the cap, every line once', async () => {
  const { parts, warning } = buildParts(file(240))
  expect(parts.length > 1 && parts.length <= MAX_PARTS).toBe(true)
  expect(warning).toBe('')
  expect(parts.every(p => p.length < HOOK_CAP)).toBe(true)
  const all = parts.join('\n')
  for (let i = 0; i < 240; i++) expect(count(all, `- preference number ${i} with enough words to be a real line of text`)).toBe(1)
  expect(count(all, '- safe one')).toBe(1)
  expect(parts[0]).toContain('- safe one')
  expect(all).not.toContain('DETAIL-ONLY')
})

test('preferences: Safety opens part 1 even when it stands low in the list', async () => {
  const { parts } = buildParts(`# Prefs\n${list(240)}\n\n## Safety\n\n- low but first\n\n<!-- end of quick list -->\n`)
  expect(parts[0]).toContain('- low but first')
})

test('preferences: nothing is left out silently', async () => {
  for (const missing of [undefined, '', '  \n']) {
    const { parts, warning } = buildParts(missing)
    expect(parts).toEqual([warning])
    expect(warning).toMatch(/NOT loaded/)
  }
  const long = buildParts(file(1000))
  expect(long.parts.length).toBe(MAX_PARTS)
  expect(long.parts.every(p => p.length < HOOK_CAP)).toBe(true)
  const left = Number(/(\d+) line\(s\) are left out/.exec(long.parts[0]!)?.[1])
  expect(left).toBe(1000 - count(long.parts.join('\n'), 'preference number'))
  // One line longer than a part cannot be split at a line end, so it is reported too.
  expect(buildParts(`${SAFETY}\n- ${'x'.repeat(12_000)}\n\n<!-- end of quick list -->\n`).warning).toMatch(/1 line\(s\) are left out/)
  expect(buildParts('# Prefs\n\nWork\n- a\n\n<!-- end of quick list -->\n').parts[0]).toMatch(/no "Safety" block/)
  // No end line: the detailed entries cannot be told apart, so only Safety goes out.
  const open = buildParts(`${SAFETY}\n\n## Entries\n\n- DETAIL-ONLY her words`)
  expect(open.parts[0]).toContain('- safe two')
  expect(open.parts[0]).toMatch(/no <!-- end of quick list --> marker/)
  expect(open.parts[0]).not.toContain('DETAIL-ONLY')
})

test('preferences: a secret value in the list is masked', async () => {
  const tok = `ghp_${'a1B2'.repeat(8)}`
  const out = buildParts(`${SAFETY}\n- token ${tok}\n- db://user:hunter22@host\n- password: hunter2222\n\n<!-- end of quick list -->\n`).parts[0]!
  expect(out).not.toContain(tok)
  expect(out).not.toContain('hunter')
  expect(out).toContain('REMOVED BY GUARD')
})

test('preferences: hook output is valid for both events, and a part that does not exist prints nothing', async () => {
  for (const event of ['SessionStart', 'SubagentStart']) {
    const out = JSON.parse(hookOutput(event, 1, file(3)))
    expect(out.hookSpecificOutput.hookEventName).toBe(event)
    expect(out.hookSpecificOutput.additionalContext).toContain('- safe one')
    expect(out.systemMessage).toBe(undefined)
    expect(hookOutput(event, 2, file(3))).toBe('')
    expect(JSON.parse(hookOutput(event, 1, undefined)).systemMessage).toMatch(/missing/)
    expect(hookOutput(event, 2, undefined)).toBe('')
  }
})

test('preferences: prompt.compose does not send them too', async ($, on) => {
  on('prompt.compose', () => ({ sections: [] }))
  on('store.get', () => ({ value: undefined }))
  const r: any = await $.prompt.compose({ model: 'claude-opus-5-6', promptModel: 'claude-opus-5-6', surfaces: [], tools: [], outputStyle: null, traits: [] } as any)
  expect(r.sections.some((s: any) => s.id === 'oliviaos-guard:autonomy')).toBe(true)
  expect(r.sections.some((s: any) => /preferences/.test(s.id))).toBe(false)
})

const END = '<!-- end of quick list -->'

test('preferences: dashes and blank lines do not cut the list or the Safety block', async () => {
  const { parts, warning } = buildParts(`Safety\n- one\n---\n- two\n\n- three\n\nWork\n- four\n\n---\n\n- five\n\n${END}\n- DETAIL-ONLY`)
  expect(warning).toBe('')
  for (const l of ['one', 'two', 'three', 'four', 'five']) expect(parts[0]).toContain(`- ${l}`)
  expect(parts[0]).not.toContain('DETAIL-ONLY')
  // With no marker the whole Safety block still goes out, blank line and all.
  const open = buildParts('Safety\n- one\n\n- two\n\nWork\n- DETAIL-ONLY')
  expect(open.parts[0]).toContain('- two')
  expect(open.parts[0]).not.toContain('DETAIL-ONLY')
})

test('preferences: a safety line outside part 1 is named as one', async () => {
  expect(buildParts(`Safety\n- ${'x'.repeat(12_000)}\n- short\n\n${END}\n`).warning).toMatch(/1 SAFETY line\(s\)/)
  const many = Array.from({ length: 200 }, (_, i) => `- safety rule ${i} with enough words to be a real line`).join('\n')
  expect(buildParts(`Safety\n${many}\n\n${END}\n`).warning).toMatch(/SAFETY line\(s\) are NOT in part 1/)
})

test('preferences: part 1 says how many parts there are', async () => {
  const { parts } = buildParts(file(240))
  expect(parts[0]).toContain(`comes in ${parts.length} parts`)
  expect(buildParts(file(3)).parts[0]).not.toContain('comes in')
  expect(parts.every(p => p.length < HOOK_CAP)).toBe(true)
})

test('preferences: key bodies, bearer, assignments, key ids, hex and quoted passwords are masked', async () => {
  // Made-up values, put together at run time so that no key shape stands in this file.
  const secrets = ['QUJD'.repeat(7), 'Ab1x'.repeat(6), ['sup3r', 's3cret', 'value'].join(''), ['AK', 'IA', 'Q'.repeat(16)].join(''), 'ab'.repeat(32), 'correct horse battery']
  const [body, bearer, env, aws, hex, quoted] = secrets
  for (const end of [`\n${PEM('END OPENSSH')}`, '']) {
    const text = `Safety\n- a\n- ${PEM('BEGIN OPENSSH')}\n${body}${end}\n- Authorization: Bearer ${bearer}\n- DB_PASSWORD=${env}\n- id ${aws}\n- ${hex}\n- password: "${quoted}"\n\n${END}\n`
    const out = buildParts(text).parts.join('\n')
    for (const s of secrets) expect(out).not.toContain(s)
  }
  // Ordinary prose stays.
  expect(buildParts(`Safety\n- a step-up-page and sub-project\n\n${END}\n`).parts[0]).toContain('step-up-page and sub-project')
})

test('preferences: a key with no END line is masked through headers, indents, CRLF and a short last line', async () => {
  const long = 'QUJD'.repeat(16)
  const short = 'Zm9v'
  const begin = PEM('BEGIN RSA')
  for (const [nl, pad] of [['\n', ''], ['\r\n', ''], ['\n', '    ']]) {
    for (const head of [[], ['Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,00', '']]) {
      const text = ['Safety', '- a', `- ${begin}`, ...[...head, long, short].map(l => pad + l), '- after the key', '', END, ''].join(nl)
      const out = buildParts(text).parts.join('\n')
      expect(out).not.toContain(long)
      expect(out).not.toContain(short)
      expect(out).toContain('after the key')
    }
  }
})

test('preferences: a long mixed token with no known prefix is masked', async () => {
  const token = 'Ab3'.repeat(14)
  expect(buildParts(`Safety\n- use ${token} here\n\n${END}\n`).parts[0]).not.toContain(token)
})
