import {
  VerifiedPermissionsClient,
  IsAuthorizedWithTokenCommand,
} from '@aws-sdk/client-verifiedpermissions';
import type {
  IAMPolicyDocument,
  AuthorizationContext,
  LambdaAuthorizerConfig,
  EntityRef,
  JWKSCache,
} from '@cedar-platform/shared-types';

export { extractToken } from './jwt';
export { JWKSValidator } from './jwks';
export { RequestMapper } from './request-mapper';

import { extractToken } from './jwt';
import { JWKSValidator } from './jwks';
import { RequestMapper } from './request-mapper';

// --- Types ---

export interface APIGatewayAuthorizerEvent {
  type: 'TOKEN' | 'REQUEST';
  authorizationToken?: string;
  headers?: Record<string, string>;
  methodArn: string;
  httpMethod?: string;
  resource?: string;
  path?: string;
  requestContext?: {
    httpMethod?: string;
    resourcePath?: string;
    path?: string;
    accountId?: string;
    apiId?: string;
    stage?: string;
  };
}

// --- Main Handler ---

let avpClient: VerifiedPermissionsClient | null = null;
let jwksValidator: JWKSValidator | null = null;

function getAVPClient(region: string): VerifiedPermissionsClient {
  if (!avpClient) {
    avpClient = new VerifiedPermissionsClient({ region });
  }
  return avpClient;
}

function getJWKSValidator(config: LambdaAuthorizerConfig): JWKSValidator {
  if (!jwksValidator) {
    jwksValidator = new JWKSValidator(
      config.cognitoUserPoolId,
      config.cognitoRegion,
      config.jwksCacheTtl
    );
  }
  return jwksValidator;
}

/**
 * Generate an IAM Policy Document for API Gateway.
 */
export function generatePolicyDocument(
  principalId: string,
  effect: 'Allow' | 'Deny',
  resource: string,
  context?: Record<string, string | number | boolean>
): IAMPolicyDocument {
  return {
    principalId,
    policyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Action: 'execute-api:Invoke',
          Effect: effect,
          Resource: resource,
        },
      ],
    },
    context,
  };
}

/**
 * Lambda Authorizer handler for API Gateway.
 * Validates JWT, maps request to Cedar entities, calls AVP IsAuthorizedWithToken.
 */
export async function handler(
  event: APIGatewayAuthorizerEvent
): Promise<IAMPolicyDocument> {
  const config: LambdaAuthorizerConfig = {
    policyStoreId: process.env.POLICY_STORE_ID || '',
    cognitoUserPoolId: process.env.COGNITO_USER_POOL_ID || '',
    cognitoRegion: process.env.COGNITO_REGION || process.env.AWS_REGION || '',
    jwksCacheTtl: parseInt(process.env.JWKS_CACHE_TTL || '3600', 10),
    defaultDeny: true,
  };

  const methodArn = event.methodArn;

  // Step 1: Extract JWT token
  const token = extractToken(event);
  if (!token) {
    console.error('Missing or malformed JWT token');
    return generatePolicyDocument('unauthorized', 'Deny', methodArn);
  }

  // Step 2: Validate JWT signature via JWKS
  const validator = getJWKSValidator(config);
  let decodedToken: Record<string, unknown>;

  try {
    decodedToken = await validator.validate(token);
  } catch (error) {
    console.error('JWT validation failed:', error);
    return generatePolicyDocument('unauthorized', 'Deny', methodArn);
  }

  // Step 3: Map request to Cedar authorization context
  const requestMapper = new RequestMapper();
  const authContext = requestMapper.mapRequest(event, decodedToken);

  // Step 4: Call AVP IsAuthorizedWithToken
  const client = getAVPClient(config.cognitoRegion);

  try {
    const command = new IsAuthorizedWithTokenCommand({
      policyStoreId: config.policyStoreId,
      accessToken: token,
      action: {
        actionType: authContext.action.type,
        actionId: authContext.action.id,
      },
      resource: {
        entityType: authContext.resource.type,
        entityId: authContext.resource.id,
      },
    });

    const response = await client.send(command);
    const decision = response.decision === 'ALLOW' ? 'Allow' : 'Deny';
    const principalId = (decodedToken.sub as string) || 'unknown';

    // Include determining policies in context (stringified for API Gateway)
    const context: Record<string, string | number | boolean> = {};
    if (response.determiningPolicies && response.determiningPolicies.length > 0) {
      context.determiningPolicies = JSON.stringify(
        response.determiningPolicies.map((p) => p.policyId)
      );
    }

    return generatePolicyDocument(principalId, decision, methodArn, context);
  } catch (error) {
    // Fail-closed: deny on any AVP error
    console.error('AVP authorization call failed:', error);
    return generatePolicyDocument('unauthorized', 'Deny', methodArn);
  }
}
