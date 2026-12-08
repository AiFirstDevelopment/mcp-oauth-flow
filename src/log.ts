// What the example prints: each step's title, then the real request and response lines, with secrets shortened.

export type Log = (line: string) => void

/** Prints nothing. The default when no log is given. */
export const quiet: Log = () => {}

/** The first 8 characters of a secret, then an ellipsis: enough to tell two values apart, not enough to use one. */
export function shorten(secret: string): string {
  return secret.length <= 10 ? secret : `${secret.slice(0, 8)}…`
}

/** The query parameters whose values are secrets or long random strings. */
const SECRET_PARAMETERS = ['code', 'state', 'code_challenge', 'code_verifier', 'access_token']

/** A URL with its secret query parameters shortened. */
export function shortenUrl(url: string): string {
  const parsed = new URL(url)
  for (const name of SECRET_PARAMETERS) {
    const value = parsed.searchParams.get(name)
    if (value !== null) parsed.searchParams.set(name, shorten(value))
  }
  return decodeURIComponent(parsed.toString())
}

/** A form body with its secret values shortened. */
export function shortenForm(form: URLSearchParams): string {
  const copy = new URLSearchParams(form)
  for (const name of SECRET_PARAMETERS) {
    const value = copy.get(name)
    if (value !== null) copy.set(name, shorten(value))
  }
  return decodeURIComponent(copy.toString())
}

/** A step's title. */
export function step(log: Log, number: number, title: string): void {
  log('')
  log(`Step ${number}. ${title}`)
}
