import {
  VerifiedPermissionsClient,
  IsAuthorizedWithTokenCommand,
} from '@aws-sdk/client-verifiedpermissions';
import type { CedarSDKConfig, UserIdentity, EntityRef } from './types';
import { resolvePolicyStoreId } from './types';
import { EventEmitter } from 'events';

export interface CedarAuthorizeOptions extends CedarSDKConfig {
  /** Event emitter for error/authorization events */
  emitter?: EventEmitter;
}

/**
 * Express.js middleware for Cedar policy authorization via Amazon Verified Permissions.
 *
 * Features:
 * - Automatic JWT extraction and identity resolution
 * - Multi-tenant support: context injection and per-tenant policy store routing
 * - Fail-closed error handling (deny on service unavailability)
 * - Event emitter for observability (denied, error events)
 *
 * @example
 * ```typescript
 * import { cedarAuthorize } from 'cedar-authorize';
 *
 * // Single policy store
 * app.use(cedarAuthorize({
 *   policyStoreId: 'PSxxxxxxxx',
 *   region: 'us-east-1',
 * }));
 *
 * // Per-tenant policy store routing
 * app.use(cedarAuthorize({
 *   policyStoreId: async (identity) => {
 *     return await lookupPolicyStore(identity.tenantId);
 *   },
 *   region: 'us-east-1',
 * }));
 * ```
 */
export function cedarAuthorize(config: CedarAuthorizeOptions) {
  const client = new VerifiedPermissionsClient({ region: config.region });
  const emitter = config.emitter || new EventEmitter();

  return async (req: any, res: any, next: any) => {
    try {
      // Step 1: Extract user identity
      const identity = extractIdentity(req, config);
      if (!identity) {
        res.status(401).json({ error: 'Unauthorized: unable to extract identity' });
        return;
      }

      // Step 2: Map request to action and resource
      const action = config.actionMapper
        ? config.actionMapper(req)
        : defaultActionMapper(req);
      const resource = config.resourceMapper
        ? config.resourceMapper(req)
        : defaultResourceMapper(req);

      // Step 3: Extract bearer token for AVP
      const token = extractBearerToken(req);
      if (!token) {
        res.status(401).json({ error: 'Unauthorized: missing bearer token' });
        return;
      }

      // Step 4: Resolve policy store ID (static or per-tenant)
      const policyStoreId = await resolvePolicyStoreId(config.policyStoreId, identity);

      // Step 5: Call AVP IsAuthorizedWithToken with multi-tenant context
      const contextMap = buildContextMap(identity);
      const command = new IsAuthorizedWithTokenCommand({
        policyStoreId,
        accessToken: token,
        action: {
          actionType: action.type,
          actionId: action.id,
        },
        resource: {
          entityType: resource.type,
          entityId: resource.id,
        },
        ...(contextMap ? { context: { contextMap } } : {}),
      });

      const response = await client.send(command);

      if (response.decision === 'ALLOW') {
        // Attach authorization info to request for downstream use
        req.cedarAuth = {
          identity,
          decision: 'Allow',
          determiningPolicies: response.determiningPolicies,
          policyStoreId,
        };
        next();
      } else {
        emitter.emit('denied', { identity, action, resource, policyStoreId });
        res.status(403).json({ error: 'Forbidden' });
      }
    } catch (error) {
      // Fail-closed: deny on any error
      console.error('Cedar authorization error:', error);
      emitter.emit('error', error);

      if (config.onError === 'allow') {
        next();
      } else {
        res.status(403).json({ error: 'Forbidden: authorization service unavailable' });
      }
    }
  };
}

// --- Internal Helpers ---

function extractIdentity(req: any, config: CedarAuthorizeOptions): UserIdentity | null {
  if (config.identityExtractor) {
    return config.identityExtractor(req);
  }

  const token = extractBearerToken(req);
  if (!token) return null;

  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());

    return {
      principal: { type: 'User', id: payload.sub || 'anonymous' },
      claims: payload,
      tenantId: payload['custom:tenantId'] || payload.tenantId,
    };
  } catch {
    return null;
  }
}

function extractBearerToken(req: any): string | null {
  const authHeader = req.headers?.authorization || req.headers?.Authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  return authHeader.slice(7);
}

function defaultActionMapper(req: any): EntityRef {
  return { type: 'Action', id: `${req.method} ${req.path || req.url}` };
}

function defaultResourceMapper(req: any): EntityRef {
  return { type: 'Resource', id: req.path || req.url || '/' };
}

function buildContextMap(identity: UserIdentity): Record<string, { string: string }> | undefined {
  if (!identity.tenantId) return undefined;
  return { tenantId: { string: String(identity.tenantId) } };
}
