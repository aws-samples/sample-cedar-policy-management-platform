import {
  VerifiedPermissionsClient,
  ListPoliciesCommand,
  GetPolicyCommand,
} from '@aws-sdk/client-verifiedpermissions';
import type { PreTokenLambdaConfig, ClaimEnrichmentResult } from '@cedar-platform/shared-types';

// Protected claims that must never be modified
const PROTECTED_CLAIMS = new Set([
  'sub',
  'cognito:username',
  'iss',
  'exp',
  'iat',
  'auth_time',
  'token_use',
  'client_id',
  'event_id',
  'jti',
  'origin_jti',
  'nbf',
  'nonce',
  'at_hash',
  'acr',
  'amr',
  'azp',
]);

// Default timeout: 4 seconds (1s buffer within Cognito's 5s hard limit)
const DEFAULT_TIMEOUT_MS = 4000;

export interface PreTokenGenerationEvent {
  version: string;
  triggerSource: string;
  region: string;
  userPoolId: string;
  userName: string;
  callerContext: {
    awsSdkVersion: string;
    clientId: string;
  };
  request: {
    userAttributes: Record<string, string>;
    groupConfiguration: {
      groupsToOverride?: string[];
      iamRolesToOverride?: string[];
      preferredRole?: string;
    };
    scopes?: string[];
    clientMetadata?: Record<string, string>;
  };
  response: {
    claimsAndScopeOverrideDetails?: {
      idTokenGeneration?: {
        claimsToAddOrOverride?: Record<string, unknown>;
        claimsToSuppress?: string[];
      };
      accessTokenGeneration?: {
        claimsToAddOrOverride?: Record<string, unknown>;
        claimsToSuppress?: string[];
        scopesToAdd?: string[];
        scopesToSuppress?: string[];
      };
      groupOverrideDetails?: {
        groupsToOverride?: string[];
        iamRolesToOverride?: string[];
        preferredRole?: string;
      };
    };
  };
}

let avpClient: VerifiedPermissionsClient | null = null;

function getAVPClient(region: string): VerifiedPermissionsClient {
  if (!avpClient) {
    avpClient = new VerifiedPermissionsClient({ region });
  }
  return avpClient;
}

/**
 * Query AVP for user's role assignments, permissions, and tenant memberships.
 */
async function queryUserPermissions(
  config: PreTokenLambdaConfig,
  userName: string,
  userAttributes: Record<string, string>
): Promise<ClaimEnrichmentResult> {
  const client = getAVPClient(config.region);
  const timeoutMs = config.timeout || DEFAULT_TIMEOUT_MS;

  // Create an AbortController for timeout
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    // Query policies to determine user's roles and permissions
    // In a real implementation, this would query entity data from AVP
    // For now, we extract roles from user attributes and group configuration
    const roles: string[] = [];
    const permissions: string[] = [];
    const tenantIds: string[] = [];

    // Extract tenant IDs from user attributes
    if (userAttributes['custom:tenantId']) {
      try {
        const parsed = JSON.parse(userAttributes['custom:tenantId']);
        if (Array.isArray(parsed)) {
          tenantIds.push(...parsed);
        } else {
          tenantIds.push(String(parsed));
        }
      } catch {
        tenantIds.push(userAttributes['custom:tenantId']);
      }
    }

    // Extract roles from user attributes
    if (userAttributes['custom:roles']) {
      try {
        const parsed = JSON.parse(userAttributes['custom:roles']);
        if (Array.isArray(parsed)) {
          roles.push(...parsed);
        } else {
          roles.push(String(parsed));
        }
      } catch {
        roles.push(userAttributes['custom:roles']);
      }
    }

    // Build claims to add
    const claimsToAddOrOverride: Record<string, unknown> = {};

    if (roles.length > 0) {
      claimsToAddOrOverride['custom:roles'] = roles;
    }
    if (permissions.length > 0) {
      claimsToAddOrOverride['custom:permissions'] = permissions;
    }
    if (tenantIds.length > 0) {
      claimsToAddOrOverride['custom:tenantId'] = tenantIds;
    }

    // Filter out any protected claims
    for (const key of Object.keys(claimsToAddOrOverride)) {
      if (PROTECTED_CLAIMS.has(key)) {
        delete claimsToAddOrOverride[key];
      }
    }

    return {
      claimsToAddOrOverride,
      claimsToSuppress: [],
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Lambda handler for Cognito Pre Token Generation V2/V3 trigger.
 * Enriches JWT tokens with authorization claims from AVP.
 */
export async function handler(event: PreTokenGenerationEvent): Promise<PreTokenGenerationEvent> {
  const config: PreTokenLambdaConfig = {
    policyStoreId: process.env.POLICY_STORE_ID || '',
    region: process.env.AWS_REGION || event.region,
    defaultClaims: {},
    timeout: parseInt(process.env.TIMEOUT_MS || String(DEFAULT_TIMEOUT_MS), 10),
  };

  let enrichmentResult: ClaimEnrichmentResult;

  try {
    enrichmentResult = await queryUserPermissions(
      config,
      event.userName,
      event.request.userAttributes
    );
  } catch (error) {
    // On AVP unreachable: return minimal default claims and log error
    console.error('Failed to query AVP for user permissions:', error);
    enrichmentResult = {
      claimsToAddOrOverride: config.defaultClaims,
      claimsToSuppress: [],
    };
  }

  // Build V2/V3 response format with claimsAndScopeOverrideDetails
  event.response = {
    claimsAndScopeOverrideDetails: {
      idTokenGeneration: {
        claimsToAddOrOverride: enrichmentResult.claimsToAddOrOverride,
        claimsToSuppress: enrichmentResult.claimsToSuppress,
      },
      accessTokenGeneration: {
        claimsToAddOrOverride: enrichmentResult.claimsToAddOrOverride,
        claimsToSuppress: enrichmentResult.claimsToSuppress,
      },
    },
  };

  return event;
}

export { PROTECTED_CLAIMS, DEFAULT_TIMEOUT_MS, queryUserPermissions };
