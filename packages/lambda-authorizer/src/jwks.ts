import * as jwt from 'jsonwebtoken';
import { JwksClient } from 'jwks-rsa';
import type { JWKSCache } from '@cedar-platform/shared-types';

/**
 * JWKS Validator that fetches and caches keys from Cognito's JWKS endpoint.
 * Cache TTL defaults to 3600 seconds (1 hour).
 */
export class JWKSValidator {
  private cache: JWKSCache | null = null;
  private client: JwksClient;
  private issuer: string;

  constructor(
    private userPoolId: string,
    private region: string,
    private cacheTtl: number = 3600
  ) {
    this.issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
    this.client = new JwksClient({
      jwksUri: `${this.issuer}/.well-known/jwks.json`,
      cache: true,
      cacheMaxAge: cacheTtl * 1000,
      rateLimit: true,
    });
  }

  /**
   * Validate a JWT token against the JWKS endpoint.
   * Returns the decoded token payload on success.
   * Throws on validation failure.
   */
  async validate(token: string): Promise<Record<string, unknown>> {
    // Decode header to get kid
    const decoded = jwt.decode(token, { complete: true });
    if (!decoded || typeof decoded === 'string') {
      throw new Error('Invalid JWT: unable to decode token');
    }

    const kid = decoded.header.kid;
    if (!kid) {
      throw new Error('Invalid JWT: missing kid in header');
    }

    // Get signing key from JWKS
    let signingKey: string;
    try {
      const key = await this.client.getSigningKey(kid);
      signingKey = key.getPublicKey();
    } catch (error) {
      throw new Error(`JWKS key fetch failed: ${error instanceof Error ? error.message : String(error)}`);
    }

    // Verify token
    try {
      const payload = jwt.verify(token, signingKey, {
        issuer: this.issuer,
        algorithms: ['RS256'],
      });

      if (typeof payload === 'string') {
        return JSON.parse(payload);
      }
      return payload as Record<string, unknown>;
    } catch (error) {
      throw new Error(`JWT verification failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}
