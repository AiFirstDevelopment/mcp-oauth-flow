// A small bridge from Node's HTTP server to web-standard Request and Response, so every server in this repository
// is a plain `(request: Request) => Promise<Response>` function.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

export type Handler = (request: Request) => Promise<Response>

export interface Listening {
  /** The server's origin, for example http://127.0.0.1:53124. */
  origin: string
  /** Sets the handler. A server starts before its handler so that two servers can learn each other's origin. */
  use(handler: Handler): void
  close(): Promise<void>
}

/** Starts an HTTP server on 127.0.0.1 and a port the operating system picks. */
export async function listen(handler?: Handler): Promise<Listening> {
  let current: Handler = handler ?? (async () => new Response('Not ready', { status: 503 }))
  const server: Server = createServer((req, res) => {
    toRequest(req)
      .then((request) => current(request))
      .then((response) => send(res, response))
      .catch((error: unknown) => {
        res.statusCode = 500
        res.end(String(error))
      })
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen({ host: '127.0.0.1', port: 0 }, resolve)
  })
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    use: (next) => { current = next },
    close: () => new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections() }),
  }
}

async function toRequest(req: IncomingMessage): Promise<Request> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  const headers = new Headers()
  for (const [name, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) for (const item of value) headers.append(name, item)
    else if (value !== undefined) headers.set(name, value)
  }
  const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks)
  return new Request(`http://${req.headers.host ?? '127.0.0.1'}${req.url ?? '/'}`, { method: req.method, headers, body })
}

async function send(res: ServerResponse, response: Response): Promise<void> {
  const headers: Record<string, string> = {}
  response.headers.forEach((value, name) => { headers[name] = value })
  res.writeHead(response.status, headers)
  res.end(Buffer.from(await response.arrayBuffer()))
}
