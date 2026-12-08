// npm start: the whole flow for real. Your browser opens twice: once for docs:read, once for the step-up to docs:write.
import { openInBrowser } from './browser.js'
import { runFlow } from './flow.js'
import { startServers } from './servers.js'

const log = (line: string) => console.log(line)
const servers = await startServers({ log })
console.log(`Client ID metadata document: ${servers.clientId}`)
console.log(`Authorization server:        ${servers.issuer}`)
console.log(`MCP server:                  ${servers.mcpUrl}`)
console.log('Your browser opens twice: approve "Read your documents", then "Remove a file".')

try {
  const result = await runFlow(servers.mcpUrl, servers.clientId, openInBrowser, log)
  console.log('')
  console.log(`Done. ${result.removed} The last token's scope: ${result.tokens.at(-1)?.scope}.`)
} catch (error) {
  console.error('')
  console.error(`The flow stopped: ${(error as Error).message}`)
  process.exitCode = 1
} finally {
  await servers.close()
}
