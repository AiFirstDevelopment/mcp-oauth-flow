// The whole flow, in order, from an MCP server URL to a tool call that needed a step-up.
import {
  fetchAuthorizationServerMetadata, fetchProtectedResourceMetadata, parseBearerChallenge, readMcpResult, sendMcpNotification,
  sendMcpRequest, signIn, type OpenBrowser, type TokenResponse,
} from './client.js'
import { quiet, step, type Log } from './log.js'

export interface FlowResult {
  /** The documents list_documents returned, one per line. */
  listed: string
  /** What remove_file answered. */
  removed: string
  /** The first token, then the step-up's token if remove_file needed one. */
  tokens: TokenResponse[]
}

/** The protocol version this client asks for in `initialize`. */
const PROTOCOL_VERSION = '2025-11-25'

const textOf = (result: unknown) => (result as { content: { text: string }[] }).content[0].text

const initializeParams = {
  protocolVersion: PROTOCOL_VERSION,
  capabilities: {},
  clientInfo: { name: 'mcp-oauth-flow-example', version: '1.0.0' },
}

/** Connects to the MCP server at `mcpUrl` as the client `clientId`, lists the documents, then removes the first one. */
export async function runFlow(mcpUrl: string, clientId: string, openBrowser: OpenBrowser, log: Log = quiet): Promise<FlowResult> {
  step(log, 1, 'The client sends its first MCP request, initialize, with no token; the MCP server answers 401')
  const first = await sendMcpRequest(mcpUrl, 'initialize', initializeParams, null, log)
  if (first.status !== 401) throw new Error(`Expected 401, got ${first.status}.`)
  const challenge = parseBearerChallenge(first.headers.get('WWW-Authenticate') ?? '')

  step(log, 2, 'The client reads resource_metadata from the header and fetches the protected resource metadata (RFC 9728)')
  const resource = await fetchProtectedResourceMetadata(challenge.resource_metadata, mcpUrl, log)

  step(log, 3, "The client fetches the authorization server's metadata (RFC 8414)")
  const metadata = await fetchAuthorizationServerMetadata(resource.authorization_servers[0], log)

  step(log, 4, "The client's client ID is the URL of its client ID metadata document")
  log(`  client_id=${clientId}`)

  // The scope to ask for: the 401's `scope`, or else every scope the protected resource metadata lists.
  const scope = challenge.scope ?? resource.scopes_supported?.join(' ') ?? ''
  const sign = (wanted: string) => signIn(wanted, { clientId, resource: resource.resource, metadata, openBrowser, log })
  const tokens = [await sign(scope)]
  let token = tokens[0].access_token

  step(log, 10, 'Every MCP request carries the access token')
  const initialized = await sendMcpRequest(mcpUrl, 'initialize', initializeParams, token, log)
  if (initialized.status !== 200) throw new Error(`initialize answered ${initialized.status}.`)
  const version = ((await readMcpResult(initialized, log)) as { protocolVersion: string }).protocolVersion
  await sendMcpNotification(mcpUrl, 'notifications/initialized', token, log, version)
  const tools = await sendMcpRequest(mcpUrl, 'tools/list', {}, token, log, version)
  if (tools.status !== 200) throw new Error(`tools/list answered ${tools.status}.`)
  await readMcpResult(tools, (line) => log(line.length > 200 ? `${line.slice(0, 200)}…` : line))
  const listing = await sendMcpRequest(mcpUrl, 'tools/call', { name: 'list_documents', arguments: {} }, token, log, version)
  if (listing.status !== 200) throw new Error(`list_documents answered ${listing.status}.`)
  const listed = textOf(await readMcpResult(listing, log))
  const name = listed.split('\n')[0]

  log('')
  log('  remove_file needs docs:write:')
  let removal = await sendMcpRequest(mcpUrl, 'tools/call', { name: 'remove_file', arguments: { name } }, token, log, version)
  if (removal.status === 403) {
    const stepUp = parseBearerChallenge(removal.headers.get('WWW-Authenticate') ?? '')
    if (stepUp.error !== 'insufficient_scope') throw new Error(`Expected insufficient_scope, got ${stepUp.error}.`)

    log('')
    // The 403 names the scopes the call needs; without them, ask for every scope the server supports.
    const more = stepUp.scope ?? resource.scopes_supported?.join(' ') ?? ''
    log(`Step-up. The client runs steps 5 to 9 again, asking for scope="${more}"`)
    tokens.push(await sign(more))
    token = tokens[1].access_token

    step(log, 10, 'The same call with the new token')
    removal = await sendMcpRequest(mcpUrl, 'tools/call', { name: 'remove_file', arguments: { name } }, token, log, version)
  }
  if (removal.status !== 200) throw new Error(`remove_file answered ${removal.status}.`)
  const removed = textOf(await readMcpResult(removal, log))

  return { listed, removed, tokens }
}
