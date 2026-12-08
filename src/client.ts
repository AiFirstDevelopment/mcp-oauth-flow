// The MCP client's side of the flow, as Claude Code follows it: it knows only the MCP server's URL, discovers the
// authorization server, has the person approve in their browser, and trades the code for an access token.
import { createServer, type Server } from 'node:http'
import { LOOPBACK_PORT_MAX, LOOPBACK_PORT_MIN } from './config.js'
import { quiet, shorten, shortenForm, shortenUrl, step, type Log } from './log.js'
import { randomValue, sha256 } from './tokens.js'

/** The fields of RFC 9728's protected resource metadata the client uses. */
export interface ProtectedResourceMetadata {
  resource: string
  authorization_servers: string[]
  scopes_supported?: string[]
}

/** The fields of RFC 8414's authorization server metadata the client uses. */
export interface AuthorizationServerMetadata {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  code_challenge_methods_supported?: string[]
  authorization_response_iss_parameter_supported?: boolean
  client_id_metadata_document_supported?: boolean
}

/** Opens a URL in the person's browser. In tests, a scripted browser. */
export type OpenBrowser = (url: string) => Promise<void> | void

// ---------------------------------------------------------------------------------------------------------------
// Step 1. Send an MCP request; with no token the answer is 401

let nextId = 1

/**
 * One JSON-RPC request to the MCP server over HTTP, with the access token when there is one. After `initialize`, the
 * client also sends the negotiated protocol version in the MCP-Protocol-Version header.
 */
export async function sendMcpRequest(mcpUrl: string, method: string, params: Record<string, unknown>, token: string | null, log: Log = quiet, protocolVersion?: string): Promise<Response> {
  return post(mcpUrl, { jsonrpc: '2.0', id: nextId++, method, params }, token, log, protocolVersion)
}

/** One JSON-RPC notification (no id, no result), such as notifications/initialized. */
export async function sendMcpNotification(mcpUrl: string, method: string, token: string | null, log: Log = quiet, protocolVersion?: string): Promise<Response> {
  return post(mcpUrl, { jsonrpc: '2.0', method }, token, log, protocolVersion)
}

async function post(mcpUrl: string, message: Record<string, unknown>, token: string | null, log: Log, protocolVersion?: string): Promise<Response> {
  const body = JSON.stringify(message)
  log(`  → POST ${mcpUrl}${token === null ? '' : `  Authorization: Bearer ${shorten(token)}`}`)
  log(`    ${body}`)
  const response = await fetch(mcpUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(protocolVersion === undefined ? {} : { 'MCP-Protocol-Version': protocolVersion }),
      ...(token === null ? {} : { Authorization: `Bearer ${token}` }),
    },
    body,
  })
  log(`  ← ${response.status} ${response.statusText}`)
  const challenge = response.headers.get('WWW-Authenticate')
  if (challenge !== null) log(`    WWW-Authenticate: ${challenge}`)
  return response
}

/** The JSON-RPC result of a successful MCP response, whether the server answered with JSON or one SSE event. */
export async function readMcpResult(response: Response, log: Log = quiet): Promise<unknown> {
  const text = await response.text()
  const json = (response.headers.get('Content-Type') ?? '').includes('text/event-stream')
    ? text.split('\n').filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim()).at(-1) ?? ''
    : text
  log(`    ${json}`)
  const message = JSON.parse(json) as { result?: unknown; error?: { message: string } }
  if (message.error !== undefined) throw new Error(message.error.message)
  return message.result
}

// ---------------------------------------------------------------------------------------------------------------
// Step 2. Read the challenge, then the protected resource metadata

/** The parameters of a `WWW-Authenticate: Bearer` header, for example resource_metadata, scope and error. */
export function parseBearerChallenge(header: string): Record<string, string> {
  if (!/^Bearer(\s|$)/i.test(header)) throw new Error('Not a Bearer challenge.')
  const parameters: Record<string, string> = {}
  for (const match of header.slice(6).matchAll(/([a-z_]+)="((?:[^"\\]|\\.)*)"/gi)) parameters[match[1]] = match[2].replace(/\\(.)/g, '$1')
  return parameters
}

/**
 * Where to look for the protected resource metadata, in order. The URL from the 401's `resource_metadata` if it has
 * one; otherwise the well-known URIs of RFC 9728, first with the MCP endpoint's path appended, then at the root.
 */
export function protectedResourceMetadataUrls(mcpUrl: string, fromChallenge?: string): string[] {
  if (fromChallenge !== undefined) return [fromChallenge]
  const url = new URL(mcpUrl)
  const path = url.pathname === '/' ? '' : url.pathname.replace(/\/$/, '')
  const root = `${url.origin}/.well-known/oauth-protected-resource`
  return path === '' ? [root] : [`${root}${path}`, root]
}

/** GETs each URL in turn until one answers 200 with JSON. */
async function fetchFirst(urls: string[], log: Log): Promise<unknown> {
  for (const url of urls) {
    log(`  → GET ${url}`)
    const response = await fetch(url, { headers: { Accept: 'application/json' } })
    if (!response.ok) {
      log(`  ← ${response.status}`)
      continue
    }
    const document = await response.json()
    log(`  ← ${response.status} ${JSON.stringify(document)}`)
    return document
  }
  throw new Error(`No metadata at ${urls.join(' or ')}.`)
}

/** GET the protected resource metadata document: the one the 401 named, or a well-known URI. */
export async function fetchProtectedResourceMetadata(fromChallenge: string | undefined, mcpUrl: string, log: Log = quiet): Promise<ProtectedResourceMetadata> {
  const document = (await fetchFirst(protectedResourceMetadataUrls(mcpUrl, fromChallenge), log)) as ProtectedResourceMetadata
  // The document must describe the server the client is connecting to, so another server cannot send it elsewhere.
  if (document.resource !== mcpUrl) throw new Error(`The metadata is for ${document.resource}, not ${mcpUrl}.`)
  if (!Array.isArray(document.authorization_servers) || document.authorization_servers.length === 0) throw new Error('The metadata names no authorization server.')
  return document
}

// ---------------------------------------------------------------------------------------------------------------
// Step 3. Read the authorization server's metadata

/**
 * Where to look for the authorization server's metadata, in the order the MCP specification gives. For an issuer
 * with no path: OAuth 2.0 authorization server metadata (RFC 8414), then OpenID Connect discovery. For an issuer with
 * a path: RFC 8414 with the path inserted after the well-known part, OpenID Connect with the path inserted, then
 * OpenID Connect with the path appended.
 */
export function authorizationServerMetadataUrls(issuer: string): string[] {
  const url = new URL(issuer)
  const path = url.pathname === '/' ? '' : url.pathname.replace(/\/$/, '')
  if (path === '') return [`${url.origin}/.well-known/oauth-authorization-server`, `${url.origin}/.well-known/openid-configuration`]
  return [
    `${url.origin}/.well-known/oauth-authorization-server${path}`,
    `${url.origin}/.well-known/openid-configuration${path}`,
    `${url.origin}${path}/.well-known/openid-configuration`,
  ]
}

/** GET the authorization server's metadata, and check what the flow needs. */
export async function fetchAuthorizationServerMetadata(issuer: string, log: Log = quiet): Promise<AuthorizationServerMetadata> {
  const document = (await fetchFirst(authorizationServerMetadataUrls(issuer), log)) as AuthorizationServerMetadata
  if (document.issuer !== issuer) throw new Error('The metadata names another issuer.')
  if (!document.code_challenge_methods_supported?.includes('S256')) throw new Error('The authorization server does not support PKCE with S256.')
  if (document.client_id_metadata_document_supported !== true) {
    throw new Error('The authorization server does not accept a client ID metadata document. A real client would fall back to dynamic client registration (RFC 7591), which this example leaves out.')
  }
  return document
}

// ---------------------------------------------------------------------------------------------------------------
// Step 5. PKCE and state

/** A random code verifier, kept by the client, and its S256 code challenge, the only part sent at the start. */
export function makePkce(): { verifier: string; challenge: string } {
  const verifier = randomValue()
  return { verifier, challenge: sha256(verifier) }
}

/** A random state, to match the redirect to this request. */
export function makeState(): string {
  return randomValue()
}

// ---------------------------------------------------------------------------------------------------------------
// Step 6. The loopback redirect: a server on 127.0.0.1 only, on a free random port

/** A random port in the dynamic range, 49152 to 65535. */
export function randomPort(): number {
  return LOOPBACK_PORT_MIN + Math.floor(Math.random() * (LOOPBACK_PORT_MAX - LOOPBACK_PORT_MIN + 1))
}

export interface LoopbackServer {
  port: number
  redirectUri: string
  /** Resolves with the authorization code once a callback with the right state and issuer arrives. */
  code: Promise<string>
  server: Server
  close(): void
}

/**
 * Picks a random port, checks it is free by binding it, and listens on 127.0.0.1 only, so no other machine can
 * connect. The redirect URI names the IP literal 127.0.0.1, not localhost (RFC 8252 8.3): localhost can resolve to
 * ::1 first, where another process on this computer could listen on the same port and receive the code.
 */
export async function startLoopbackServer(expectedState: string, issuer: IssuerCheck, timeoutMs = 300_000, log: Log = quiet): Promise<LoopbackServer> {
  let resolveCode!: (code: string) => void
  let rejectCode!: (error: Error) => void
  const code = new Promise<string>((resolve, reject) => { resolveCode = resolve; rejectCode = reject })
  code.catch(() => {}) // a rejection is seen by whoever awaits `code`

  let announced = false
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (req.method !== 'GET' || url.pathname !== '/callback') {
      res.writeHead(404).end()
      return
    }
    if (!announced) step(log, 8, 'The browser follows the redirect to 127.0.0.1; the client checks the state and takes the code')
    announced = true
    log(`  browser → GET ${shortenUrl(`http://127.0.0.1:${port}${req.url ?? ''}`)}`)
    const outcome = checkCallback(url.searchParams, expectedState, issuer)
    if ('refused' in outcome) {
      log(`  client ← refused: ${outcome.refused}`)
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' }).end(outcome.refused)
      if (outcome.final) finish(() => rejectCode(new Error(outcome.refused)))
      return
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', Connection: 'close' })
    res.end('You can close this tab.')
    log('  client ← 200 "You can close this tab." Then it shuts the loopback server down.')
    finish(() => resolveCode(outcome.code))
  })

  let port = 0
  for (let attempt = 0; ; attempt++) {
    port = randomPort()
    try {
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject)
        server.listen({ host: '127.0.0.1', port }, () => { server.off('error', reject); resolve() })
      })
      break
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EADDRINUSE' || attempt === 20) throw error
    }
  }

  const timer = setTimeout(() => finish(() => rejectCode(new Error('No answer from the browser in time.'))), timeoutMs)
  function finish(settle: () => void) {
    clearTimeout(timer)
    server.close()
    server.closeIdleConnections()
    settle()
  }

  return { port, redirectUri: `http://127.0.0.1:${port}/callback`, code, server, close: () => finish(() => rejectCode(new Error('Closed.'))) }
}

// ---------------------------------------------------------------------------------------------------------------
// Step 7. The authorization request: the URL the browser opens

/** The authorization endpoint with the request's parameters, URL-encoded. */
export function buildAuthorizationUrl(metadata: AuthorizationServerMetadata, parameters: { clientId: string; redirectUri: string; scope: string; state: string; challenge: string; resource: string }): string {
  const url = new URL(metadata.authorization_endpoint)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('client_id', parameters.clientId)
  url.searchParams.set('redirect_uri', parameters.redirectUri)
  // With no scope to ask for, the parameter is left out and the authorization server applies its default.
  if (parameters.scope !== '') url.searchParams.set('scope', parameters.scope)
  url.searchParams.set('state', parameters.state)
  url.searchParams.set('code_challenge', parameters.challenge)
  url.searchParams.set('code_challenge_method', 'S256')
  url.searchParams.set('resource', parameters.resource)
  return url.toString()
}

// ---------------------------------------------------------------------------------------------------------------
// Step 8. The callback: check the state and the issuer, take the code

/**
 * What the client expects in the response's `iss` parameter (RFC 9207): the issuer it sent the request to, and whether
 * that authorization server said in its metadata that it always sends `iss`.
 */
export interface IssuerCheck {
  issuer: string
  required: boolean
}

/** The issuer check for an authorization server, from its metadata. */
export const issuerCheck = (metadata: AuthorizationServerMetadata): IssuerCheck =>
  ({ issuer: metadata.issuer, required: metadata.authorization_response_iss_parameter_supported === true })

/**
 * The client's check of the redirect's query string. A wrong state or issuer is refused and the client keeps waiting
 * for its own response; an error from the authorization server (the person denied) ends the wait.
 *
 * `iss` defends against a mix-up attack: a client that talks to several authorization servers could be tricked into
 * sending a code from one to another's token endpoint. A wrong `iss` is always refused; a missing one only when the
 * authorization server advertised `authorization_response_iss_parameter_supported`.
 */
export function checkCallback(query: URLSearchParams, expectedState: string, issuer: IssuerCheck): { code: string } | { refused: string; final: boolean } {
  if (query.get('state') !== expectedState) return { refused: 'The state does not match the request this client sent.', final: false }
  const iss = query.get('iss')
  if (iss === null ? issuer.required : iss !== issuer.issuer) return { refused: 'The response is from another authorization server.', final: false }
  const error = query.get('error')
  if (error !== null) return { refused: `The authorization server answered ${error}: ${query.get('error_description') ?? ''}`, final: true }
  const code = query.get('code')
  if (code === null || code === '') return { refused: 'The response has no code.', final: false }
  return { code }
}

// ---------------------------------------------------------------------------------------------------------------
// Step 9. The token request, on the back channel

export interface TokenResponse {
  access_token: string
  token_type: string
  expires_in: number
  scope: string
}

/** POST the code with the PKCE verifier to the token endpoint, form-encoded, and receive the access token. */
export async function exchangeCode(metadata: AuthorizationServerMetadata, parameters: { code: string; verifier: string; redirectUri: string; clientId: string; resource: string }, log: Log = quiet): Promise<TokenResponse> {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code: parameters.code,
    code_verifier: parameters.verifier,
    redirect_uri: parameters.redirectUri,
    client_id: parameters.clientId,
    resource: parameters.resource,
  })
  log(`  → POST ${metadata.token_endpoint}  Content-Type: application/x-www-form-urlencoded`)
  log(`    ${shortenForm(form)}`)
  const response = await fetch(metadata.token_endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form })
  const body = (await response.json()) as TokenResponse & { error?: string; error_description?: string }
  if (!response.ok) {
    log(`  ← ${response.status} ${JSON.stringify(body)}`)
    throw new Error(`Token request refused: ${body.error}: ${body.error_description}`)
  }
  log(`  ← ${response.status} ${JSON.stringify({ ...body, access_token: shorten(body.access_token) })}`)
  if (body.token_type.toLowerCase() !== 'bearer') throw new Error('Expected a Bearer token.')
  return body
}

// ---------------------------------------------------------------------------------------------------------------
// Steps 5 to 9 together: one sign-in for a set of scopes

export interface SignIn {
  clientId: string
  resource: string
  metadata: AuthorizationServerMetadata
  openBrowser: OpenBrowser
  log?: Log
  timeoutMs?: number
}

/** PKCE and state, the loopback server, the browser, the callback and the token request. Returns the access token. */
export async function signIn(scope: string, options: SignIn): Promise<TokenResponse> {
  const log = options.log ?? quiet

  step(log, 5, 'PKCE: a random code_verifier, kept; its S256 code_challenge, sent. A random state.')
  const { verifier, challenge } = makePkce()
  const state = makeState()
  log(`  code_verifier=${shorten(verifier)} (never leaves the client until step 9)`)
  log(`  code_challenge=BASE64URL(SHA-256(code_verifier))=${shorten(challenge)}  state=${shorten(state)}`)

  step(log, 6, 'Loopback redirect: a free random port, a server on 127.0.0.1 only')
  const loopback = await startLoopbackServer(state, issuerCheck(options.metadata), options.timeoutMs, log)
  log(`  listening on 127.0.0.1:${loopback.port}; redirect_uri=${loopback.redirectUri}`)

  step(log, 7, 'The browser opens the authorization endpoint; the person approves on the consent page')
  const url = buildAuthorizationUrl(options.metadata, { clientId: options.clientId, redirectUri: loopback.redirectUri, scope, state, challenge, resource: options.resource })
  log(`  open ${shortenUrl(url)}`)
  try {
    await options.openBrowser(url)
  } catch (error) {
    loopback.close()
    throw error
  }

  const code = await loopback.code

  step(log, 9, 'Token request on the back channel: the code and the code_verifier')
  return exchangeCode(options.metadata, { code, verifier, redirectUri: loopback.redirectUri, clientId: options.clientId, resource: options.resource }, log)
}
