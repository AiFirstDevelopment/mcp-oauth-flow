// Runs the flow for real over HTTP on 127.0.0.1. The only difference from `npm start` is the browser: here a scripted
// fetch loads the consent page, submits the ticked boxes with Allow, and follows the 302 to the loopback server.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { networkInterfaces } from 'node:os'
import { connect } from 'node:net'
import { redirectUriAllowed } from '../src/authorization-server.js'
import {
  buildAuthorizationUrl, exchangeCode, fetchAuthorizationServerMetadata, makePkce, makeState, parseBearerChallenge,
  sendMcpRequest, startLoopbackServer, type OpenBrowser,
} from '../src/client.js'
import { LOOPBACK_PORT_MAX, LOOPBACK_PORT_MIN, READ, REGISTERED_REDIRECT_URI } from '../src/config.js'
import { runFlow } from '../src/flow.js'
import { startServers, type Servers } from '../src/servers.js'

/** A browser that approves whatever boxes the consent page has ticked. */
const scriptedBrowser: OpenBrowser = async (url) => {
  const page = await fetch(url, { redirect: 'manual' })
  if (page.status === 302) {
    await fetch(page.headers.get('Location') ?? '')
    return
  }
  assert.equal(page.status, 200, await page.clone().text())
  const html = await page.text()
  const requestId = /name="request_id" value="([^"]+)"/.exec(html)?.[1] ?? ''
  const form = new URLSearchParams({ request_id: requestId, decision: 'allow' })
  for (const match of html.matchAll(/name="scope" value="([^"]+)" checked/g)) form.append('scope', match[1])
  const cookie = (page.headers.get('Set-Cookie') ?? '').split(';')[0]
  const answer = await fetch(new URL('/authorize', url), {
    method: 'POST', redirect: 'manual', body: form,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: cookie },
  })
  assert.equal(answer.status, 302)
  await fetch(answer.headers.get('Location') ?? '')
}

/** Steps 3 to 8 without the token request: an authorization code, and what the client kept to exchange it. */
async function getCode(servers: Servers, scope = READ) {
  const metadata = await fetchAuthorizationServerMetadata(servers.issuer)
  const { verifier, challenge } = makePkce()
  const state = makeState()
  const loopback = await startLoopbackServer(state, servers.issuer)
  await scriptedBrowser(buildAuthorizationUrl(metadata, { clientId: servers.clientId, redirectUri: loopback.redirectUri, scope, state, challenge, resource: servers.mcpUrl }))
  const code = await loopback.code
  return { metadata, code, verifier, redirectUri: loopback.redirectUri }
}

async function tokenRequest(servers: Servers, fields: Record<string, string>) {
  const response = await fetch(`${servers.issuer}/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: servers.clientId, resource: servers.mcpUrl, ...fields }),
  })
  return { status: response.status, body: (await response.json()) as Record<string, string> }
}

test('the whole flow: 401, discovery, consent, the code for a token, a tool call, then the 403 step-up and the call again', async () => {
  const lines: string[] = []
  const servers = await startServers({ log: (line) => lines.push(line) })
  try {
    const result = await runFlow(servers.mcpUrl, servers.clientId, scriptedBrowser, (line) => lines.push(line))
    console.log(lines.join('\n'))
    assert.equal(result.listed, 'architecture.pdf\nq3-report.pdf\nonboarding.md')
    assert.equal(result.removed, 'Removed architecture.pdf.')
    assert.deepEqual(servers.documents, ['q3-report.pdf', 'onboarding.md'])
    assert.equal(result.tokens[0].scope, 'docs:read')
    assert.equal(result.tokens[1].scope, 'docs:read docs:write')
    assert.equal(result.tokens[0].token_type, 'Bearer')
    // Every step ran, in order, and the step-up ran steps 5 to 9 again.
    const steps = lines.filter((line) => /^Step \d+\./.test(line)).map((line) => Number(/^Step (\d+)/.exec(line)?.[1]))
    assert.deepEqual(steps, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 5, 6, 7, 8, 9, 10])
    assert.ok(lines.some((line) => line.includes('WWW-Authenticate: Bearer resource_metadata=') && line.includes('scope="docs:read"')))
    assert.ok(lines.some((line) => line.includes('error="insufficient_scope"') && line.includes('scope="docs:read docs:write"')))
  } finally {
    await servers.close()
  }
})

test('a stolen code is useless: no verifier, or a wrong one, is refused', async () => {
  const servers = await startServers()
  try {
    const stolen = await getCode(servers)
    const without = await tokenRequest(servers, { code: stolen.code, redirect_uri: stolen.redirectUri })
    assert.equal(without.status, 400)
    assert.equal(without.body.error, 'invalid_request')

    const another = await getCode(servers)
    const wrong = await tokenRequest(servers, { code: another.code, redirect_uri: another.redirectUri, code_verifier: makePkce().verifier })
    assert.equal(wrong.status, 400)
    assert.equal(wrong.body.error, 'invalid_grant')
    assert.equal(wrong.body.error_description, 'The code_verifier does not match the code_challenge.')

    const mine = await getCode(servers)
    const right = await tokenRequest(servers, { code: mine.code, redirect_uri: mine.redirectUri, code_verifier: mine.verifier })
    assert.equal(right.status, 200)
  } finally {
    await servers.close()
  }
})

test('a code used twice is refused, and the token issued for it is revoked', async () => {
  const servers = await startServers()
  try {
    const { metadata, code, verifier, redirectUri } = await getCode(servers)
    const token = await exchangeCode(metadata, { code, verifier, redirectUri, clientId: servers.clientId, resource: servers.mcpUrl })
    const call = () => sendMcpRequest(servers.mcpUrl, 'tools/call', { name: 'list_documents', arguments: {} }, token.access_token)
    assert.equal((await call()).status, 200)

    const again = await tokenRequest(servers, { code, redirect_uri: redirectUri, code_verifier: verifier })
    assert.equal(again.status, 400)
    assert.equal(again.body.error_description, 'The authorization code was already used.')
    assert.equal((await call()).status, 401)
  } finally {
    await servers.close()
  }
})

test('a code past its 60 seconds is refused', async () => {
  let offset = 0
  const servers = await startServers({ now: () => Math.floor(Date.now() / 1000) + offset })
  try {
    const { code, verifier, redirectUri } = await getCode(servers)
    offset = 61
    const late = await tokenRequest(servers, { code, redirect_uri: redirectUri, code_verifier: verifier })
    assert.equal(late.status, 400)
    assert.equal(late.body.error_description, 'The authorization code has expired.')
  } finally {
    await servers.close()
  }
})

test('the code must be sent with the redirect_uri and client_id it was issued for', async () => {
  const servers = await startServers()
  try {
    const first = await getCode(servers)
    const otherRedirect = await tokenRequest(servers, { code: first.code, redirect_uri: 'http://localhost:50000/callback', code_verifier: first.verifier })
    assert.equal(otherRedirect.body.error_description, 'The redirect_uri does not match the authorization request.')
    const second = await getCode(servers)
    const otherClient = await tokenRequest(servers, { code: second.code, redirect_uri: second.redirectUri, code_verifier: second.verifier, client_id: 'https://other.example/client.json' })
    assert.equal(otherClient.body.error_description, 'The code was issued to another client.')
  } finally {
    await servers.close()
  }
})

test('a callback with the wrong state is refused; the client keeps waiting for its own', async () => {
  const state = makeState()
  const loopback = await startLoopbackServer(state, 'http://127.0.0.1:1')
  const forged = await fetch(`http://localhost:${loopback.port}/callback?code=attacker-code&state=${makeState()}&iss=http://127.0.0.1:1`)
  assert.equal(forged.status, 400)
  assert.equal(await forged.text(), 'The state does not match the request this client sent.')
  const otherIssuer = await fetch(`http://localhost:${loopback.port}/callback?code=x&state=${state}&iss=http://evil.example`)
  assert.equal(otherIssuer.status, 400)
  const real = await fetch(`http://localhost:${loopback.port}/callback?code=real-code&state=${state}&iss=http://127.0.0.1:1`)
  assert.equal(await real.text(), 'You can close this tab.')
  assert.equal(await loopback.code, 'real-code')
})

test('redirect_uri: any port on the registered loopback URI; another path or a non-loopback host is refused', async () => {
  const registered = [REGISTERED_REDIRECT_URI]
  assert.equal(redirectUriAllowed('http://localhost:57958/callback', registered), true)
  assert.equal(redirectUriAllowed('http://localhost:49152/callback', registered), true)
  assert.equal(redirectUriAllowed('http://localhost/callback', registered), true)
  assert.equal(redirectUriAllowed('http://localhost:57958/other', registered), false)
  assert.equal(redirectUriAllowed('http://evil.example:57958/callback', registered), false)
  assert.equal(redirectUriAllowed('https://localhost:57958/callback', registered), false)
  assert.equal(redirectUriAllowed('http://127.0.0.1:57958/callback', registered), false)

  // The same rule at the authorization endpoint: a refused redirect_uri gets an error page, never a redirect.
  const servers = await startServers()
  try {
    const metadata = await fetchAuthorizationServerMetadata(servers.issuer)
    const open = (redirectUri: string) => fetch(buildAuthorizationUrl(metadata, {
      clientId: servers.clientId, redirectUri, scope: READ, state: makeState(), challenge: makePkce().challenge, resource: servers.mcpUrl,
    }), { redirect: 'manual' })
    assert.equal((await open('http://localhost:61234/callback')).status, 200)
    assert.equal((await open('http://localhost:50001/callback')).status, 200)
    for (const refused of ['http://localhost:61234/other', 'http://evil.example:61234/callback']) {
      const response = await open(refused)
      assert.equal(response.status, 400)
      assert.equal(response.headers.get('Location'), null)
    }
  } finally {
    await servers.close()
  }
})

test('a missing, unknown, expired or other-audience token gets 401 with the resource_metadata header', async () => {
  const servers = await startServers()
  try {
    const now = Math.floor(Date.now() / 1000)
    const expired = servers.tokens.issue({ clientId: servers.clientId, scopes: [READ], resource: servers.mcpUrl, expiresAt: now - 1, codeHash: 'x' })
    const elsewhere = servers.tokens.issue({ clientId: servers.clientId, scopes: [READ], resource: 'http://127.0.0.1:1/mcp', expiresAt: now + 3600, codeHash: 'x' })
    const metadataUrl = servers.mcpUrl.replace('/mcp', '/.well-known/oauth-protected-resource/mcp')
    for (const token of [null, 'not-a-token-this-server-issued', expired, elsewhere]) {
      const response = await sendMcpRequest(servers.mcpUrl, 'tools/list', {}, token)
      assert.equal(response.status, 401)
      const challenge = parseBearerChallenge(response.headers.get('WWW-Authenticate') ?? '')
      assert.equal(challenge.resource_metadata, metadataUrl)
      assert.equal(challenge.scope, 'docs:read')
      assert.equal(challenge.error, token === null ? undefined : 'invalid_token')
    }
    const metadata = await (await fetch(metadataUrl)).json() as { authorization_servers: string[] }
    assert.deepEqual(metadata.authorization_servers, [servers.issuer])
  } finally {
    await servers.close()
  }
})

test('the loopback server listens on 127.0.0.1 only, on a port from 49152 to 65535', async () => {
  const loopback = await startLoopbackServer(makeState(), 'http://127.0.0.1:1')
  try {
    const address = loopback.server.address()
    assert.ok(address !== null && typeof address === 'object')
    assert.equal(address.address, '127.0.0.1')
    assert.ok(loopback.port >= LOOPBACK_PORT_MIN && loopback.port <= LOOPBACK_PORT_MAX)
    assert.equal(loopback.redirectUri, `http://localhost:${loopback.port}/callback`)

    // Connecting on any of this machine's other addresses is refused.
    const others = Object.values(networkInterfaces()).flat().filter((entry) => entry !== undefined && !entry.internal && entry.family === 'IPv4')
    for (const entry of others) {
      const outcome = await new Promise<string>((resolve) => {
        const socket = connect({ host: entry!.address, port: loopback.port })
        socket.once('connect', () => { socket.destroy(); resolve('connected') })
        socket.once('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'))
      })
      assert.equal(outcome, 'ECONNREFUSED', `${entry!.address}:${loopback.port}`)
    }
  } finally {
    loopback.close()
  }
})
