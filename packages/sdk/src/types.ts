/**
 * Cedar SDK Types
 * Self-contained - no external workspace dependencies required.
 */

/** Reference to a Cedar entity (principal, action, or resource) */
export interface EntityRef {
  type: string;
  id: string;
}

/** Extracted user identity from a request */
export interface UserIdentity {
  /** Cedar principal entity */
  principal: EntityRef;
  /** All JWT claims */
  claims: Record<string, unknown>;
  /** Tenant identifier (if multi-tenant) */
  tenantId?: string;
}

/**
 * Policy store identifier. Can be a static string or a function that resolves
 * the policy store dynamically per request (for multi-tenant per-store routing).
 *
 * Static (single tenant or shared store):
 *   policyStoreId: 'PSxxxxxxxx'
 *
 * Dynamic (per-tenant policy stores):
 *   policyStoreId: async (identity) => lookupStoreForTenant(identity.tenantId)
 */
export type PolicyStoreResolver = string | ((identity: UserIdentity) => string | Promise<string>);

/** Configuration for the Cedar authorization middleware */
export interface CedarSDKConfig {
  /**
   * Amazon Verified Permissions Policy Store ID.
   * Pass a string for single-store setups, or a function for per-tenant store routing.
   */
  policyStoreId: PolicyStoreResolver;
  /** AWS Region where the policy store is located */
  region: string;
  /** Custom function to extract user identity from request (optional) */
  identityExtractor?: (req: unknown) => UserIdentity | null;
  /** Custom function to map request to Cedar action (optional) */
  actionMapper?: (req: unknown) => EntityRef;
  /** Custom function to map request to Cedar resource (optional) */
  resourceMapper?: (req: unknown) => EntityRef;
  /** Behavior on authorization service error: 'deny' (default) or 'allow' */
  onError?: 'deny' | 'allow';
}

/**
 * Resolve the policy store ID from config. Handles both static strings
 * and dynamic resolver functions.
 */
export async function resolvePolicyStoreId(
  policyStoreId: PolicyStoreResolver,
  identity: UserIdentity
): Promise<string> {
  if (typeof policyStoreId === 'string') {
    return policyStoreId;
  }
  return policyStoreId(identity);
}
