export const BEARER_HEADER: RegExp
export const BEARER: RegExp
export const ASSIGNMENT: RegExp
export const HEX: RegExp
export function maskPromptSecrets(text: string): { text: string; kinds: string[] }
export function maskPreferences(text: string): string
export function maskMixed(text: string, mask: string): string
