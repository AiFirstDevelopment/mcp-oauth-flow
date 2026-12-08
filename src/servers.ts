// Starts the three servers on 127.0.0.1, each on its own port: the client ID metadata document, the authorization
// server and the MCP server.
import { authorizationServer } from './authorization-server.js'
import { CLIENT_METADATA_PATH, clientMetadataServer } from './client-metadata.js'
import { listen } from './http.js'
import { quiet, type Log } from './log.js'
import { MCP_PATH, mcpServer } from './mcp-server.js'
import { TokenStore } from './tokens.js'

export interface Servers {
  mcpUrl: string
  clientId: string
  issuer: string
  tokens: TokenStore
  documents: string[]
  close(): Promise<void>
}

export async function startServers(options: { log?: Log; now?: () => number } = {}): Promise<Servers> {
  const metadata = await listen()
  const authorization = await listen()
  const mcp = await listen()
  const tokens = new TokenStore()
  const documents = ['architecture.pdf', 'q3-report.pdf', 'onboarding.md']
  const mcpUrl = `${mcp.origin}${MCP_PATH}`

  metadata.use(clientMetadataServer(metadata.origin))
  authorization.use(authorizationServer({ issuer: authorization.origin, resources: [mcpUrl], tokens, log: options.log ?? quiet, now: options.now }))
  mcp.use(mcpServer({ origin: mcp.origin, issuer: authorization.origin, tokens, documents }))

  return {
    mcpUrl,
    clientId: `${metadata.origin}${CLIENT_METADATA_PATH}`,
    issuer: authorization.origin,
    tokens,
    documents,
    close: async () => { await Promise.all([metadata.close(), authorization.close(), mcp.close()]) },
  }
}
