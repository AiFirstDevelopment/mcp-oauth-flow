// The values the three parties agree on. Addresses are not here: every server listens on a port the operating
// system picks, on 127.0.0.1, so the example runs anywhere without configuration.

/** Read access: list the documents. Every MCP request needs at least this. */
export const READ = 'docs:read'
/** Write access: remove a file. Asked for only when a tool needs it (the step-up). */
export const WRITE = 'docs:write'

/** The scopes the authorization server can grant, with the words the consent page shows for each. */
export const SCOPES: Record<string, string> = {
  [READ]: 'Read your documents',
  [WRITE]: 'Remove a file',
}

/** How long an authorization code can be exchanged: 60 seconds. */
export const CODE_LIFETIME_SECONDS = 60
/** How long an access token is valid: one hour. */
export const TOKEN_LIFETIME_SECONDS = 3600

/** The redirect URI the client registers in its metadata document: a loopback address with no port (RFC 8252 7.3). */
export const REGISTERED_REDIRECT_URI = 'http://localhost/callback'
/** The client picks its loopback port in the dynamic range, 49152 to 65535. */
export const LOOPBACK_PORT_MIN = 49152
export const LOOPBACK_PORT_MAX = 65535
