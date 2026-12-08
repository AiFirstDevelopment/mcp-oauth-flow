// Step 4. The client's client ID is the URL of its client ID metadata document. The authorization server fetches it
// to learn the client's name and the redirect URIs it may use, so the client needs no registration in advance.
// A real client serves this document over HTTPS (Claude Code's is on claude.ai); here a tiny static server on
// 127.0.0.1 serves it over HTTP, which the authorization server accepts only for a loopback host.
import { READ, REGISTERED_REDIRECT_URI, WRITE } from './config.js'
import type { Handler } from './http.js'

export const CLIENT_METADATA_PATH = '/client-metadata.json'

export interface ClientMetadata {
  client_id: string
  client_name: string
  redirect_uris: string[]
  grant_types: string[]
  response_types: string[]
  token_endpoint_auth_method: string
  scope: string
}

/** The document. Its `client_id` must equal the URL it is served at. */
export function clientMetadataDocument(clientId: string): ClientMetadata {
  return {
    client_id: clientId,
    client_name: 'MCP OAuth flow example client',
    redirect_uris: [REGISTERED_REDIRECT_URI],
    grant_types: ['authorization_code'],
    response_types: ['code'],
    // A public client: it has no secret, which is why it must use PKCE.
    token_endpoint_auth_method: 'none',
    scope: `${READ} ${WRITE}`,
  }
}

/** The static server: one document at one path. */
export function clientMetadataServer(origin: string): Handler {
  const document = clientMetadataDocument(`${origin}${CLIENT_METADATA_PATH}`)
  return async (request) => {
    const url = new URL(request.url)
    if (request.method !== 'GET' || url.pathname !== CLIENT_METADATA_PATH) return new Response('Not found', { status: 404 })
    return Response.json(document, { headers: { 'Cache-Control': 'max-age=3600' } })
  }
}
