// The command that hooks.json runs: node preferences-hook.mjs <SessionStart|SubagentStart> <part 1..MAX_PARTS>
// Prints one JSON object, or nothing when the list has no such part. Reads one file, writes nothing.
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { hookOutput } from './preferences.mjs'

let text
try {
  text = readFileSync(`${homedir()}/.oliviaos/preferences.md`, 'utf8')
} catch {
  // Missing or unreadable: the output says so.
}
process.stdout.write(hookOutput(process.argv[2], Number(process.argv[3]), text))
