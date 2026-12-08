// The access tokens the authorization server issues and the MCP server checks. A token is an opaque random string;
// only its SHA-256 hash is stored, so a copy of the store cannot be used to call the MCP server.
//
// Here the two servers share this store in memory. In a deployment where they run separately, the MCP server asks the
// authorization server about a token through introspection (RFC 7662), or the tokens are signed JWTs it verifies itself.
import { createHash, randomBytes } from 'node:crypto'

/** A random value of 32 bytes, base64url-encoded (43 characters). Used for codes, tokens, the state and the PKCE verifier. */
export function randomValue(): string {
  return randomBytes(32).toString('base64url')
}

/** SHA-256 of a string, base64url-encoded: the same encoding as a PKCE code challenge. */
export function sha256(text: string): string {
  return createHash('sha256').update(text).digest('base64url')
}

/** What a token grants. */
export interface Grant {
  clientId: string
  scopes: string[]
  /** The MCP server the token is for (RFC 8707): its audience. */
  resource: string
  /** Seconds since the epoch. */
  expiresAt: number
  /** The hash of the authorization code it was issued for, so a reused code can revoke it. */
  codeHash: string
}

export class TokenStore {
  private readonly byHash = new Map<string, Grant>()

  /** Makes a new access token for the grant and stores only its hash. */
  issue(grant: Grant): string {
    const token = randomValue()
    this.byHash.set(sha256(token), grant)
    return token
  }

  /** The grant of a token, looked up by the token's hash; undefined if it was never issued or was revoked. */
  lookup(token: string): Grant | undefined {
    return this.byHash.get(sha256(token))
  }

  /** Revokes every token issued for an authorization code. */
  revokeForCode(codeHash: string): void {
    for (const [hash, grant] of this.byHash) if (grant.codeHash === codeHash) this.byHash.delete(hash)
  }
}
