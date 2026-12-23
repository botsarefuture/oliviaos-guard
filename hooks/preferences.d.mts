export const HOOK_CAP: number
export const MAX_PARTS: number
export function buildParts(text: string | undefined): { parts: string[]; warning: string }
export function hookOutput(event: string, part: number, text: string | undefined): string
