import {
  VerifiedPermissionsClient,
  IsAuthorizedWithTokenCommand,
} from '@aws-sdk/client-verifiedpermissions';
import type { CedarSDKConfig, UserIdentity, EntityRef } from './types';
import { resolvePolicyStoreId } from './types';

export interface NextMiddlewareConfig extends CedarSDKConfig {
  /** Paths to skip authorization for (e.g., public routes) */
  skipPaths?: string[];
}

/**
 * Next.js middleware for Cedar policy authorization via Amazon Verified Permissions.
 *
 * @example
 * ```typescript
 * // middleware.ts
 * import { cedarMiddleware } from 'cedar-authorize/nextjs';
 *
 * export default cedarMiddleware({
 *   policyStoreId: 'PSxxxxxxxx',
 *   region: 'us-east-1',
 *   skipPaths: ['/api/health', '/_next'],
 * });
 * ```
 */
export function cedarMiddleware(config: NextMiddlewareConfig) {
  const client = new VerifiedPermissionsClient({ region: config.region });

  return async (request: Request): Promise<Response | undefined> => {
    const url = new URL(request.url);
    const path = url.pathname;

    // Skip authorization for configured paths
    if (config.skipPaths?.some((skip) => path.startsWith(skip))) {
      return undefined;
    }

    // Extract bearer token
    const authHeader = request.headers.get('authorization');
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return new Response(JSON.stringify({ error: 'Unauthorized' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const token = authHeader.slice(7);

    // Decode token for identity
    let identity: UserIdentity;
    try {
      const parts = token.split('.');
      if (parts.length !== 3) throw new Error('Invalid token');
      const payload = JSON.parse(atob(parts[1]));
      identity = {
        principal: { type: 'User', id: payload.sub || 'anonymous' },
        claims: payload,
        tenantId: payload['custom:tenantId'] || payload.tenantId,
      };
    } catch {
      return new Response(JSON.stringify({ error: 'Unauthorized: invalid token' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    // Resolve policy store ID (static or per-tenant)
    const policyStoreId = await resolvePolicyStoreId(config.policyStoreId, identity);

    // Map request to Cedar entities
    const action: EntityRef = config.actionMapper
      ? config.actionMapper(request)
      : { type: 'Action', id: `${request.method} ${path}` };
    const resource: EntityRef = config.resourceMapper
      ? config.resourceMapper(request)
      : { type: 'Resource', id: path };

    // Call AVP
    try {
      const command = new IsAuthorizedWithTokenCommand({
        policyStoreId,
        accessToken: token,
        action: { actionType: action.type, actionId: action.id },
        resource: { entityType: resource.type, entityId: resource.id },
        ...(identity.tenantId
          ? { context: { contextMap: { tenantId: { string: String(identity.tenantId) } } } }
          : {}),
      });

      const response = await client.send(command);

      if (response.decision === 'ALLOW') {
        return undefined; // Continue to route handler
      }

      return new Response(JSON.stringify({ error: 'Forbidden' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      });
    } catch (error) {
      console.error('Cedar middleware error:', error);
      if (config.onError === 'allow') return undefined;
      return new Response(JSON.stringify({ error: 'Forbidden: authorization service unavailable' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      });
    }
  };
}
