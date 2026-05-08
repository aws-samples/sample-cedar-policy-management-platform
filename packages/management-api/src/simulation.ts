import {
  VerifiedPermissionsClient,
  IsAuthorizedCommand,
} from '@aws-sdk/client-verifiedpermissions';
import type {
  SimulationRequest,
  SimulationResult,
  TestCase,
} from '@cedar-platform/shared-types';

let avpClient: VerifiedPermissionsClient | null = null;

function getAVPClient(): VerifiedPermissionsClient {
  if (!avpClient) {
    avpClient = new VerifiedPermissionsClient({ region: process.env.AWS_REGION || 'us-east-1' });
  }
  return avpClient;
}

/**
 * Simulate an authorization request against current policies.
 * Returns the decision with determining policies.
 */
export async function simulateAuthorization(
  policyStoreId: string,
  request: SimulationRequest
): Promise<SimulationResult> {
  const client = getAVPClient();

  try {
    const command = new IsAuthorizedCommand({
      policyStoreId,
      principal: {
        entityType: request.principal.type,
        entityId: request.principal.id,
      },
      action: {
        actionType: request.action.type,
        actionId: request.action.id,
      },
      resource: {
        entityType: request.resource.type,
        entityId: request.resource.id,
      },
      context: request.context
        ? { contextMap: Object.fromEntries(
            Object.entries(request.context).map(([k, v]) => [k, { string: String(v) }])
          )}
        : undefined,
      entities: request.entities
        ? {
            entityList: request.entities.map((e) => ({
              identifier: {
                entityType: e.uid.type,
                entityId: e.uid.id,
              },
              attributes: Object.fromEntries(
                Object.entries(e.attrs).map(([k, v]) => [k, { string: String(v) }])
              ),
              parents: e.parents.map((p) => ({
                entityType: p.type,
                entityId: p.id,
              })),
            })),
          }
        : undefined,
    });

    const response = await client.send(command);

    const decision: 'Allow' | 'Deny' = response.decision === 'ALLOW' ? 'Allow' : 'Deny';

    const determiningPolicies = (response.determiningPolicies || []).map((p) => ({
      policyId: p.policyId || 'unknown',
      effect: decision === 'Allow' ? ('permit' as const) : ('forbid' as const),
    }));

    const errors = (response.errors || []).map((e) => e.errorDescription || 'Unknown error');

    return {
      decision,
      determiningPolicies,
      errors: errors.length > 0 ? errors : undefined,
    };
  } catch (error) {
    return {
      decision: 'Deny',
      determiningPolicies: [],
      errors: [error instanceof Error ? error.message : String(error)],
    };
  }
}

/**
 * Convert a simulation scenario into a reusable test case.
 */
export function saveSimulationAsTestCase(
  request: SimulationRequest,
  result: SimulationResult,
  name: string
): TestCase {
  return {
    name,
    principal: request.principal,
    action: request.action,
    resource: request.resource,
    context: request.context,
    entities: request.entities,
    expectedDecision: result.decision,
  };
}
