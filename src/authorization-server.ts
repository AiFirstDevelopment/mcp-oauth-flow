// The authorization server: where the person signs in and approves, and where the client trades the authorization
// code for an access token. It is its own HTTP server, separate from the MCP server (in production it could be Okta,
// Entra ID or Auth0).
import { timingSafeEqual } from 'node:crypto'
import { CODE_LIFETIME_SECONDS, READ, SCOPES, TOKEN_LIFETIME_SECONDS } from './config.js'
import type { ClientMetadata } from './client-metadata.js'
import type { Handler } from './http.js'
import { quiet, shorten, shortenUrl, type Log } from './log.js'
import { randomValue, sha256, type TokenStore } from './tokens.js'

export interface AuthorizationServerOptions {
  /** The authorization server's identifier, its origin here. */
  issuer: string
  /** The MCP servers it issues tokens for (RFC 8707 resource indicators). */
  resources: string[]
  tokens: TokenStore
  log?: Log
  /** The clock, in seconds since the epoch. Tests move it forward to expire a code. */
  now?: () => number
}

/** A validated authorization request, kept between the consent page and the person's answer. */
export interface AuthorizationRequest {
  clientId: string
  clientName: string
  redirectUri: string
  state: string
  codeChallenge: string
  scopes: string[]
  resource: string
  /** A random value also set as a cookie on the consent page, so only that browser can submit the answer. */
  browserBinding: string
  expiresAt: number
}

/** What is stored with an authorization code. The code itself is not stored, only its hash. */
interface CodeRecord {
  clientId: string
  redirectUri: string
  codeChallenge: string
  scopes: string[]
  resource: string
  expiresAt: number
  used: boolean
}

// ---------------------------------------------------------------------------------------------------------------
// Step 3. The authorization server's metadata (RFC 8414)

/** The document at /.well-known/oauth-authorization-server: where to send the person, where to trade the code. */
export function authorizationServerMetadata(issuer: string) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    scopes_supported: Object.keys(SCOPES),
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    token_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    // The redirect carries `iss`, so the client can check which authorization server answered (RFC 9207).
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Step 6. The loopback redirect URI (RFC 8252 7.3)

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

/**
 * Whether a redirect URI in a request matches one the client registered. An exact match is accepted. For a registered
 * loopback URI (http, host localhost, 127.0.0.1 or [::1]) the scheme, host, path and query must match and any port
 * is accepted, because a native client listens on a port it picks each time.
 */
export function redirectUriAllowed(requested: string, registered: string[]): boolean {
  let asked: URL
  try {
    asked = new URL(requested)
  } catch {
    return false
  }
  if (asked.hash !== '') return false
  return registered.some((entry) => {
    if (entry === requested) return true
    const allowed = new URL(entry)
    if (allowed.protocol !== 'http:' || !LOOPBACK_HOSTS.has(allowed.hostname)) return false
    return asked.protocol === allowed.protocol && asked.hostname === allowed.hostname && asked.pathname === allowed.pathname && asked.search === allowed.search
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Step 7. The authorization endpoint: fetch the client's metadata, show the consent page, issue the code

/**
 * Fetches the client ID metadata document the client ID points to and checks it. The client ID must be an https URL;
 * http is accepted only on a loopback host, so this example runs locally. The document's `client_id` must equal the URL.
 */
export async function fetchClientMetadata(clientId: string, log: Log = quiet): Promise<ClientMetadata> {
  const url = new URL(clientId)
  const loopback = url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname)
  if (url.protocol !== 'https:' && !loopback) throw new Error('The client ID must be an https URL.')
  log(`  authorization server → GET ${clientId}`)
  // The authorization server fetches a URL the client chose, so the fetch is bounded: no redirects, 5 seconds, 5 KB.
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(5000) })
  if (!response.ok) throw new Error(`The client metadata document answered ${response.status}.`)
  const document = JSON.parse(await readLimited(response, CLIENT_METADATA_MAX_BYTES)) as ClientMetadata
  log(`  authorization server ← ${response.status} {"client_name":"${document.client_name}","redirect_uris":${JSON.stringify(document.redirect_uris)}}`)
  if (document.client_id !== clientId) throw new Error('The client metadata document names another client ID.')
  if (!Array.isArray(document.redirect_uris) || document.redirect_uris.length === 0) throw new Error('The client metadata document lists no redirect URIs.')
  if (document.token_endpoint_auth_method !== 'none') throw new Error('Only public clients (token_endpoint_auth_method none) are supported.')
  return document
}

/** The largest client ID metadata document the authorization server reads. */
export const CLIENT_METADATA_MAX_BYTES = 5 * 1024

/** A response body as text, refused once it passes `limit` bytes, without reading the rest. */
async function readLimited(response: Response, limit: number): Promise<string> {
  const declared = Number(response.headers.get('Content-Length') ?? 0)
  if (declared > limit) throw new Error(`The client metadata document is larger than ${limit} bytes.`)
  const reader = response.body?.getReader()
  if (reader === undefined) return ''
  const chunks: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > limit) {
      await reader.cancel()
      throw new Error(`The client metadata document is larger than ${limit} bytes.`)
    }
    chunks.push(value)
  }
  return Buffer.concat(chunks).toString('utf8')
}

const escapeHtml = (text: string) => text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`)

/**
 * The consent page: the client's name, where the access will be sent, and one checkbox per scope. The scopes the
 * client asked for are ticked, and the person can untick them; the others are shown unticked and disabled, since only
 * what was asked for can be granted.
 */
export function consentPage(request: AuthorizationRequest, requestId: string): string {
  const boxes = Object.entries(SCOPES).map(([scope, label]) => {
    const state = request.scopes.includes(scope) ? ' checked' : ' disabled'
    const note = request.scopes.includes(scope) ? '' : ' (not asked for by the app)'
    return `<label><input type="checkbox" name="scope" value="${escapeHtml(scope)}"${state}> ${escapeHtml(label)} (${escapeHtml(scope)})${note}</label><br>`
  })
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Allow ${escapeHtml(request.clientName)}?</title></head>
<body>
<h1>Allow ${escapeHtml(request.clientName)} to use your documents?</h1>
<p>The access will be sent to <strong>${escapeHtml(new URL(request.redirectUri).host)}</strong>, an app on your computer.</p>
<form method="post" action="/authorize">
<input type="hidden" name="request_id" value="${escapeHtml(requestId)}">
${boxes.join('\n')}
<button name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button>
</form>
</body></html>`
}

/** The redirect back to the client: the redirect URI with the code (or an error), the state and the issuer added. */
function redirectToClient(redirectUri: string, issuer: string, parameters: Record<string, string>): Response {
  const location = new URL(redirectUri)
  for (const [name, value] of Object.entries({ ...parameters, iss: issuer })) location.searchParams.set(name, value)
  return new Response(null, { status: 302, headers: { Location: location.toString(), 'Cache-Control': 'no-store' } })
}

const errorPage = (status: number, text: string) =>
  new Response(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Error</title></head><body><p>${escapeHtml(text)}</p></body></html>`, {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  })

const tokenError = (error: string, description: string, status = 400) =>
  Response.json({ error, error_description: description }, { status, headers: { 'Cache-Control': 'no-store' } })

// ---------------------------------------------------------------------------------------------------------------
// Step 9. The token endpoint: check the code and the PKCE verifier, issue the access token

/** PKCE (RFC 7636): the verifier's SHA-256, base64url-encoded, must equal the challenge sent at the start. */
export function verifyPkce(verifier: string, challenge: string): boolean {
  // A verifier is 43 to 128 characters of A-Z, a-z, 0-9 and - . _ ~.
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) return false
  const computed = Buffer.from(sha256(verifier))
  const expected = Buffer.from(challenge)
  return computed.length === expected.length && timingSafeEqual(computed, expected)
}

// ---------------------------------------------------------------------------------------------------------------

/** The authorization server's HTTP handler. */
export function authorizationServer(options: AuthorizationServerOptions): Handler {
  const { issuer, resources, tokens } = options
  const log = options.log ?? quiet
  const now = options.now ?? (() => Math.floor(Date.now() / 1000))
  const pending = new Map<string, AuthorizationRequest>()
  const codes = new Map<string, CodeRecord>()

  /** Drops consent requests and codes past their lifetime, so neither map grows without bound. */
  function purgeExpired(): void {
    const time = now()
    for (const [id, request] of pending) if (request.expiresAt < time) pending.delete(id)
    // A code is kept 10 minutes past its expiry, so a late or repeated use gets a precise error (and, if repeated,
    // revokes its tokens) rather than "unknown".
    for (const [hash, record] of codes) if (record.expiresAt + 600 < time) codes.delete(hash)
  }

  /** GET /authorize: validate the request, fetch the client's metadata, show the consent page. */
  async function showConsent(url: URL): Promise<Response> {
    const query = url.searchParams
    const clientId = query.get('client_id') ?? ''
    const redirectUri = query.get('redirect_uri') ?? ''
    log(`  browser → GET ${shortenUrl(url.toString())}`)

    // The client and its redirect URI are checked first. If either is wrong, the answer is an error page, never a
    // redirect, so the authorization server cannot be used to send a browser to an address the client did not register.
    let client: ClientMetadata
    try {
      client = await fetchClientMetadata(clientId, log)
    } catch (error) {
      return errorPage(400, `Unknown client: ${(error as Error).message}`)
    }
    if (!redirectUriAllowed(redirectUri, client.redirect_uris)) {
      log(`  authorization server: redirect_uri ${redirectUri} does not match ${client.redirect_uris.join(', ')}; refused`)
      return errorPage(400, 'The redirect_uri is not one this client registered.')
    }
    log(`  authorization server: redirect_uri ${redirectUri} matches ${client.redirect_uris.join(', ')} (scheme, host and path; any port)`)

    // From here an error goes back to the client on its redirect URI.
    const state = query.get('state') ?? ''
    const refuse = (error: string, description: string) => redirectToClient(redirectUri, issuer, { error, error_description: description, state })
    if (query.get('response_type') !== 'code') return refuse('unsupported_response_type', 'response_type must be code.')
    const codeChallenge = query.get('code_challenge') ?? ''
    if (query.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return refuse('invalid_request', 'PKCE with S256 is required.')
    const resource = query.get('resource') ?? ''
    if (!resources.includes(resource)) return refuse('invalid_target', 'The resource is not one this server issues tokens for.')
    // With no scope parameter the default is read access.
    const asked = (query.get('scope') ?? '').split(' ').filter(Boolean)
    const scopes = asked.length === 0 ? [READ] : asked
    if (scopes.some((scope) => !(scope in SCOPES))) return refuse('invalid_scope', 'Unknown scope.')

    const requestId = randomValue()
    const request: AuthorizationRequest = {
      clientId, clientName: client.client_name, redirectUri, state, codeChallenge, scopes, resource,
      browserBinding: randomValue(), expiresAt: now() + 600,
    }
    pending.set(requestId, request)
    log(`  authorization server ← 200 consent page: "Allow ${client.client_name} to use your documents?" ${Object.entries(SCOPES).map(([scope, label]) => `[${scopes.includes(scope) ? 'x' : ' '}] ${label}`).join(' ')}`)
    return new Response(consentPage(request, requestId), {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Set-Cookie': `consent=${request.browserBinding}; HttpOnly; SameSite=Strict; Path=/authorize`,
        // No other site may show this page in a frame, where a click on Allow could be tricked (clickjacking).
        'Content-Security-Policy': "frame-ancestors 'none'",
        'X-Frame-Options': 'DENY',
      },
    })
  }

  /** POST /authorize: the person's answer. On Allow, issue a code and redirect the browser to the client. */
  async function approve(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text())
    const requestId = form.get('request_id') ?? ''
    const asked = pending.get(requestId)
    pending.delete(requestId)
    const cookie = /(?:^|;\s*)consent=([^;]+)/.exec(request.headers.get('Cookie') ?? '')?.[1]
    if (asked === undefined || asked.expiresAt < now() || cookie !== asked.browserBinding) return errorPage(400, 'This consent page has expired. Start again from the app.')

    // Only scopes the client asked for and the person left ticked are granted.
    const granted = form.getAll('scope').filter((scope) => asked.scopes.includes(scope))
    log(`  browser → POST /authorize decision=${form.get('decision')} scope=${granted.join(' ')}`)
    if (form.get('decision') !== 'allow' || granted.length === 0) {
      return redirectToClient(asked.redirectUri, issuer, { error: 'access_denied', error_description: 'The request was denied.', state: asked.state })
    }

    const code = randomValue()
    codes.set(sha256(code), {
      clientId: asked.clientId, redirectUri: asked.redirectUri, codeChallenge: asked.codeChallenge,
      scopes: granted, resource: asked.resource, expiresAt: now() + CODE_LIFETIME_SECONDS, used: false,
    })
    const answer = redirectToClient(asked.redirectUri, issuer, { code, state: asked.state })
    log(`  authorization server ← 302 Location: ${shortenUrl(answer.headers.get('Location') ?? '')}`)
    return answer
  }

  /** POST /token: the authorization code grant with PKCE. */
  async function exchange(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text())
    if (form.get('grant_type') !== 'authorization_code') return tokenError('unsupported_grant_type', 'Only authorization_code is supported.')
    const code = form.get('code') ?? ''
    const codeHash = sha256(code)
    const record = codes.get(codeHash)
    if (record === undefined) return tokenError('invalid_grant', 'Unknown authorization code.')

    // A code is single use. A second use means it was copied: it is refused and the tokens issued for it are revoked.
    if (record.used) {
      tokens.revokeForCode(codeHash)
      return tokenError('invalid_grant', 'The authorization code was already used.')
    }
    record.used = true
    if (record.expiresAt < now()) return tokenError('invalid_grant', 'The authorization code has expired.')
    if (form.get('client_id') !== record.clientId) return tokenError('invalid_grant', 'The code was issued to another client.')
    if (form.get('redirect_uri') !== record.redirectUri) return tokenError('invalid_grant', 'The redirect_uri does not match the authorization request.')
    const verifier = form.get('code_verifier')
    if (verifier === null) return tokenError('invalid_request', 'code_verifier is required.')
    if (!verifyPkce(verifier, record.codeChallenge)) return tokenError('invalid_grant', 'The code_verifier does not match the code_challenge.')
    const resource = form.get('resource') ?? record.resource
    if (resource !== record.resource) return tokenError('invalid_target', 'The resource does not match the authorization request.')

    const accessToken = tokens.issue({ clientId: record.clientId, scopes: record.scopes, resource: record.resource, expiresAt: now() + TOKEN_LIFETIME_SECONDS, codeHash })
    log(`  authorization server: SHA-256(code_verifier) = ${shorten(sha256(verifier))} equals code_challenge ${shorten(record.codeChallenge)}`)
    return Response.json(
      { access_token: accessToken, token_type: 'Bearer', expires_in: TOKEN_LIFETIME_SECONDS, scope: record.scopes.join(' ') },
      { headers: { 'Cache-Control': 'no-store' } },
    )
  }

  return async (request) => {
    const url = new URL(request.url)
    purgeExpired()
    if (request.method === 'GET' && url.pathname === '/.well-known/oauth-authorization-server') return Response.json(authorizationServerMetadata(issuer))
    if (request.method === 'GET' && url.pathname === '/authorize') return showConsent(url)
    if (request.method === 'POST' && url.pathname === '/authorize') return approve(request)
    if (request.method === 'POST' && url.pathname === '/token') return exchange(request)
    return new Response('Not found', { status: 404 })
  }
}
