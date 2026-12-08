// The whole flow, in order, from an MCP server URL to a tool call that needed a step-up.
import {
  fetchAuthorizationServerMetadata, fetchProtectedResourceMetadata, parseBearerChallenge, readMcpResult, sendMcpRequest,
  signIn, type OpenBrowser, type TokenResponse,
} from './client.js'
import { quiet, step, type Log } from './log.js'

export interface FlowResult {
  /** The documents list_documents returned, one per line. */
  listed: string
  /** What remove_file answered after the step-up. */
  removed: string
  /** The first token (the scope the 401 asked for) and the second (after the 403's step-up). */
  tokens: [TokenResponse, TokenResponse]
}

const textOf = (result: unknown) => (result as { content: { text: string }[] }).content[0].text

/** Connects to the MCP server at `mcpUrl` as the client `clientId`, lists the documents, then removes the first one. */
export async function runFlow(mcpUrl: string, clientId: string, openBrowser: OpenBrowser, log: Log = quiet): Promise<FlowResult> {
  step(log, 1, 'The client sends an MCP request with no token; the MCP server answers 401')
  const first = await sendMcpRequest(mcpUrl, 'tools/list', {}, null, log)
  if (first.status !== 401) throw new Error(`Expected 401, got ${first.status}.`)
  const challenge = parseBearerChallenge(first.headers.get('WWW-Authenticate') ?? '')

  step(log, 2, 'The client reads resource_metadata from the header and fetches the protected resource metadata (RFC 9728)')
  const resource = await fetchProtectedResourceMetadata(challenge.resource_metadata, mcpUrl, log)

  step(log, 3, "The client fetches the authorization server's metadata (RFC 8414)")
  const metadata = await fetchAuthorizationServerMetadata(resource.authorization_servers[0], log)

  step(log, 4, "The client's client ID is the URL of its client ID metadata document")
  log(`  client_id=${clientId}`)

  const sign = (scope: string) => signIn(scope, { clientId, resource: resource.resource, metadata, openBrowser, log })
  const readToken = await sign(challenge.scope)

  step(log, 10, 'Every MCP request carries the access token')
  const listing = await sendMcpRequest(mcpUrl, 'tools/call', { name: 'list_documents', arguments: {} }, readToken.access_token, log)
  if (listing.status !== 200) throw new Error(`list_documents answered ${listing.status}.`)
  const listed = textOf(await readMcpResult(listing, log))
  const name = listed.split('\n')[0]

  log('')
  log(`  remove_file needs docs:write, which this token does not have:`)
  const refused = await sendMcpRequest(mcpUrl, 'tools/call', { name: 'remove_file', arguments: { name } }, readToken.access_token, log)
  if (refused.status !== 403) throw new Error(`Expected 403, got ${refused.status}.`)
  const stepUp = parseBearerChallenge(refused.headers.get('WWW-Authenticate') ?? '')
  if (stepUp.error !== 'insufficient_scope') throw new Error(`Expected insufficient_scope, got ${stepUp.error}.`)

  log('')
  log(`Step-up. The client runs steps 5 to 9 again, asking for scope="${stepUp.scope}"`)
  const writeToken = await sign(stepUp.scope)

  step(log, 10, 'The same call with the new token')
  const removal = await sendMcpRequest(mcpUrl, 'tools/call', { name: 'remove_file', arguments: { name } }, writeToken.access_token, log)
  if (removal.status !== 200) throw new Error(`remove_file answered ${removal.status}.`)
  const removed = textOf(await readMcpResult(removal, log))

  return { listed, removed, tokens: [readToken, writeToken] }
}
