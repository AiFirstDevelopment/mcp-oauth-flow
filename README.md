# How an MCP client signs in: the OAuth 2.1 flow

The OAuth 2.1 flow an MCP client such as Claude Code follows when it connects to an MCP server that needs
authorization, step by step and runnable, in TypeScript with tests. It is the code behind the video
[OAuth Deep Dive with an MCP Server (OAuth 2.1, PKCE)](https://youtu.be/wFTCpM89ZFg) and the article
[How an MCP client signs in: the OAuth 2.1 flow, step by step, in TypeScript](https://joelstevick.com/blog/how-an-mcp-client-signs-in-oauth-flow).

Three servers run on 127.0.0.1, each on its own port: the **MCP server** (the resource server, with two tools,
`list_documents` and `remove_file`), the **authorization server** (the consent page and the token endpoint), and a
static server for the client's **client ID metadata document**. The **client** is a separate module that knows only
the MCP server's URL.

## The steps

| Step | What happens | Code |
| --- | --- | --- |
| 1 | The client sends its first MCP request, `initialize`, with no token; the MCP server answers 401 with `WWW-Authenticate: Bearer resource_metadata="…", scope="docs:read"` | `sendMcpRequest` in `src/client.ts`, `unauthorized` in `src/mcp-server.ts` |
| 2 | The client reads the header and fetches the protected resource metadata (RFC 9728), which names the authorization server; with no `resource_metadata` in the header it tries the well-known URIs | `parseBearerChallenge`, `fetchProtectedResourceMetadata`; `protectedResourceMetadata` |
| 3 | The client fetches the authorization server's metadata (RFC 8414, else OpenID Connect discovery): its endpoints, PKCE with S256, client ID metadata documents | `fetchAuthorizationServerMetadata`; `authorizationServerMetadata` in `src/authorization-server.ts` |
| 4 | The client's client ID is the URL of its client ID metadata document: its name and `redirect_uris: ["http://127.0.0.1/callback", "http://localhost/callback"]` | `clientMetadataDocument` in `src/client-metadata.ts` |
| 5 | PKCE: a random code verifier the client keeps, and its S256 code challenge, the only part sent; a random state | `makePkce`, `makeState` |
| 6 | Loopback redirect: a free random port from 49152 to 65535, a server bound to 127.0.0.1 only, `redirect_uri=http://127.0.0.1:<port>/callback` (the IP literal, as RFC 8252 8.3 recommends); the authorization server accepts any port when scheme, host and path match (RFC 8252 7.3) | `startLoopbackServer`; `redirectUriAllowed` |
| 7 | The browser opens the authorization endpoint; the server fetches the client's metadata, shows the consent page with one checkbox per scope, and on Allow stores the code with the scopes both asked for and ticked and answers 302 to `redirect_uri?code=…&state=…&iss=…` | `buildAuthorizationUrl`; `fetchClientMetadata`, `consentPage` |
| 8 | The browser follows the 302 to 127.0.0.1; the client checks the state and the `iss` parameter (RFC 9207), answers "You can close this tab." and shuts its server down | `checkCallback` |
| 9 | Token request on the back channel: the code, the code verifier, the redirect URI, the client ID and the resource (RFC 8707); the server checks SHA-256 of the verifier against the challenge and issues an opaque access token, storing only its hash | `exchangeCode`; `verifyPkce` |
| 10 | Every MCP request carries `Authorization: Bearer …`; `remove_file` needs `docs:write` and is refused with 403 `insufficient_scope`, so the client runs steps 5 to 9 again for both scopes and the call succeeds | `authenticate` in `src/mcp-server.ts`, `runFlow` in `src/flow.ts` |

`signIn` in `src/client.ts` runs steps 5 to 9; `runFlow` in `src/flow.ts` runs them all in order, including the
step-up.

## Run the tests

```sh
npm ci
npm test
```

Node 20 or later. The tests run the whole flow over HTTP on 127.0.0.1 and print every step with its real requests and
responses, secrets shortened. The browser is scripted: it loads the consent page, submits the ticked boxes with Allow,
and follows the 302 to the client's loopback server. They also check that a stolen code without the right verifier is
refused, that a code works once and expires after 60 seconds, that a callback with the wrong state is refused, that
the redirect URI accepts any port but not another path or host, that a missing, unknown or expired token gets 401 with
the `resource_metadata` header, that the loopback server listens on 127.0.0.1 only, that discovery falls back to the
well-known URIs, that a wrong or missing `iss` is handled per RFC 9207, and that the consent page cannot be framed.

## Run it with your browser

```sh
npm ci
npm start
```

Your browser opens at the consent page twice: first for "Read your documents" (`docs:read`), then, after the 403, for
"Remove a file" (`docs:write`). Click Allow each time. The terminal prints each step as it happens.

## What is simplified

- The authorization server and the MCP server share one token store in memory. When they run separately, the MCP
  server checks a token through introspection (RFC 7662), or the tokens are signed JWTs it verifies itself.
- There is no sign-in before the consent page: whoever opens it approves.
- There is no refresh token; the client signs in again when its token expires.
- The client needs an authorization server that accepts client ID metadata documents. A real client falls back to
  dynamic client registration (RFC 7591) when it does not; this example leaves that out and stops with an error.
- A real client ID metadata document is served over HTTPS; the authorization server here accepts HTTP only for a
  loopback host, so the example runs locally.

## License

MIT
