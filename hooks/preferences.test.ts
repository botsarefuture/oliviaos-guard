import { expect, test } from 'claude-code/testing'
import { buildParts, hookOutput, HOOK_CAP, MAX_PARTS } from './preferences.mjs'

const SAFETY = 'Safety\n- safe one\n- safe two'
const list = (n: number) => Array.from({ length: n }, (_, i) => `- preference number ${i} with enough words to be a real line of text`).join('\n')
const file = (n: number) => `# Prefs\n\n## Quick list\n\n${SAFETY}\n\nWork\n${list(n)}\n\n---\n\n## Entries\n\n- DETAIL-ONLY her words`
const count = (s: string, x: string) => s.split(x).length - 1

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
  expect(buildParts('Safety\n- a --- b\n- c\n\n---\n\n- d').parts[0]).toContain('- c')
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
  const { parts } = buildParts(`# Prefs\n${list(240)}\n\n## Safety\n\n- low but first\n\n---\n`)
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
  expect(buildParts(`${SAFETY}\n- ${'x'.repeat(12_000)}\n\n---\n`).warning).toMatch(/1 line\(s\) are left out/)
  expect(buildParts('# Prefs\n\nWork\n- a\n\n---\n').parts[0]).toMatch(/no "Safety" block/)
  // No end line: the detailed entries cannot be told apart, so only Safety goes out.
  const open = buildParts(`${SAFETY}\n\n## Entries\n\n- DETAIL-ONLY her words`)
  expect(open.parts[0]).toContain('- safe two')
  expect(open.parts[0]).toMatch(/no line of dashes/)
  expect(open.parts[0]).not.toContain('DETAIL-ONLY')
})

test('preferences: a secret value in the list is masked', async () => {
  const tok = `ghp_${'a1B2'.repeat(8)}`
  const out = buildParts(`${SAFETY}\n- token ${tok}\n- db://user:hunter22@host\n- password: hunter2222\n\n---\n`).parts[0]!
  expect(out).not.toContain(tok)
  expect(out).not.toContain('hunter')
  expect(out).toContain('REDACTED BY GUARD')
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
