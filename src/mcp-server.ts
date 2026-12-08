// The MCP server: an OAuth resource server. It never sees the person's sign-in; it checks the access token on every
// request and each tool's scopes.
import { createMcpHandler, McpServer, requireScopes } from '@modelcontextprotocol/server'
import { z } from 'zod'
import { READ, WRITE } from './config.js'
import type { Handler } from './http.js'
import type { Grant, TokenStore } from './tokens.js'

export const MCP_PATH = '/mcp'
export const METADATA_PATH = '/.well-known/oauth-protected-resource/mcp'

export interface McpServerOptions {
  /** The MCP server's origin; its resource identifier is origin + /mcp. */
  origin: string
  /** The authorization server that issues its tokens. */
  issuer: string
  tokens: TokenStore
  /** The documents the tools list and remove. */
  documents: string[]
}

// ---------------------------------------------------------------------------------------------------------------
// Step 1. No token: 401 with the address of the protected resource metadata

/**
 * The 401 answer. `resource_metadata` tells the client where to read which authorization server to use, and `scope`
 * what to ask for first. A token that was sent but is not valid adds `error="invalid_token"` (RFC 6750 3.1).
 */
export function unauthorized(metadataUrl: string, error?: string): Response {
  const parameters = [`resource_metadata="${metadataUrl}"`, `scope="${READ}"`, ...(error === undefined ? [] : [`error="${error}"`])]
  return Response.json({ error: error ?? 'unauthorized' }, {
    status: 401,
    headers: { 'WWW-Authenticate': `Bearer ${parameters.join(', ')}` },
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Step 2. The protected resource metadata (RFC 9728)

/** The document at /.well-known/oauth-protected-resource/mcp: which authorization server issues tokens for this server. */
export function protectedResourceMetadata(resource: string, issuer: string) {
  return {
    resource,
    authorization_servers: [issuer],
    scopes_supported: [READ, WRITE],
    bearer_methods_supported: ['header'],
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Step 10. Every request carries the access token; the server checks it, then each tool checks its scopes

/**
 * Checks the Authorization header: a Bearer token whose hash is in the store, not expired, and issued for this MCP
 * server (its audience). Any failure is the same 401, so a caller learns nothing about why.
 */
export function authenticate(request: Request, tokens: TokenStore, resource: string, metadataUrl: string): Grant & { token: string } | Response {
  const match = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i.exec(request.headers.get('Authorization') ?? '')
  if (match === null) return unauthorized(metadataUrl)
  const token = match[1]
  const grant = tokens.lookup(token)
  if (grant === undefined || grant.expiresAt <= Date.now() / 1000 || grant.resource !== resource) return unauthorized(metadataUrl, 'invalid_token')
  return { ...grant, token }
}

/** The tools. Each declares its scopes; a call without them is refused by the SDK with a 403 step-up challenge. */
function build(documents: string[]): McpServer {
  const server = new McpServer({ name: 'documents', version: '1.0.0' })

  server.registerTool('list_documents', {
    description: 'Lists your documents.',
    inputSchema: {},
    scopeChallenge: requireScopes(READ),
  }, async () => ({ content: [{ type: 'text' as const, text: documents.join('\n') }] }))

  server.registerTool('remove_file', {
    description: 'Removes one of your documents. It cannot be undone.',
    inputSchema: { name: z.string().describe('The document name, as list_documents gives it.') },
    annotations: { destructiveHint: true },
    scopeChallenge: requireScopes(READ, WRITE),
  }, async ({ name }) => {
    const index = documents.indexOf(name)
    if (index === -1) return { content: [{ type: 'text' as const, text: `No document named ${name}.` }], isError: true }
    documents.splice(index, 1)
    return { content: [{ type: 'text' as const, text: `Removed ${name}.` }] }
  })

  return server
}

/** The MCP server's HTTP handler: the metadata document, then the token check, then the MCP request. */
export function mcpServer(options: McpServerOptions): Handler {
  const resource = `${options.origin}${MCP_PATH}`
  const metadataUrl = `${options.origin}${METADATA_PATH}`
  const handler = createMcpHandler(() => build(options.documents))
  return async (request) => {
    const url = new URL(request.url)
    if (request.method === 'GET' && url.pathname === METADATA_PATH) return Response.json(protectedResourceMetadata(resource, options.issuer))
    if (url.pathname !== MCP_PATH) return new Response('Not found', { status: 404 })

    const caller = authenticate(request, options.tokens, resource, metadataUrl)
    if (caller instanceof Response) return caller

    // `authInfo` gives the SDK the token's scopes, which `requireScopes` checks, and the metadata address its 403 names.
    return handler.fetch(request, {
      authInfo: { token: caller.token, clientId: caller.clientId, scopes: caller.scopes, expiresAt: caller.expiresAt, resource: new URL(resource), resourceMetadataUrl: metadataUrl },
    })
  }
}
