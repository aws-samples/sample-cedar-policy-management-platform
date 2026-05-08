import {
  VerifiedPermissionsClient,
  IsAuthorizedWithTokenCommand,
} from '@aws-sdk/client-verifiedpermissions';
import type { CedarSDKConfig, UserIdentity, EntityRef } from './types';
import { resolvePolicyStoreId } from './types';

let cachedClient: VerifiedPermissionsClient | null = null;
let cachedRegion: string | null = null;

function getClient(region: string): VerifiedPermissionsClient {
  if (!cachedClient || cachedRegion !== region) {
    cachedClient = new VerifiedPermissionsClient({ region });
    cachedRegion = region;
  }
  return cachedClient;
}

/**
 * Check if a user is authorized to perform an action on a resource.
 *
 * Use this inside route handlers for sub-resource and field-level authorization
 * checks that go beyond route-level middleware.
 *
 * @returns `true` if authorized, `false` if denied or on error (fail-closed)
 *
 * @example
 * ```typescript
 * import { can } from 'cedar-authorize';
 *
 * app.get('/documents/:id', async (req, res) => {
 *   const user = req.cedarAuth.identity;
 *
 *   if (await can(user, 'ViewConfidential', { type: 'Document', id: req.params.id }, config)) {
 *     res.json({ ...doc, confidentialNotes: doc.notes });
 *   } else {
 *     res.json({ ...doc, confidentialNotes: '[REDACTED]' });
 *   }
 * });
 * ```
 */
export async function can(
  user: UserIdentity,
  action: string,
  resource: EntityRef,
  config: CedarSDKConfig
): Promise<boolean> {
  const client = getClient(config.region);

  try {
    // Resolve policy store ID (static or per-tenant)
    const policyStoreId = await resolvePolicyStoreId(config.policyStoreId, user);

    const command = new IsAuthorizedWithTokenCommand({
      policyStoreId,
      action: { actionType: 'Action', actionId: action },
      resource: { entityType: resource.type, entityId: resource.id },
      ...(user.tenantId
        ? { context: { contextMap: { tenantId: { string: String(user.tenantId) } } } }
        : {}),
    });

    const response = await client.send(command);
    return response.decision === 'ALLOW';
  } catch (error) {
    console.error('can() authorization check failed:', error);
    return false; // Fail-closed
  }
}
