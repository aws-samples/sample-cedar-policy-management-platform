import * as cdk from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as apigateway from 'aws-cdk-lib/aws-apigateway';
import { Construct } from 'constructs';

export interface CedarAuthorizationProps {
  /** The Cognito User Pool to attach the Pre-Token Lambda trigger to */
  cognitoUserPool: cognito.IUserPool;
  /** The API Gateway REST API to attach the Lambda Authorizer to */
  apiGateway: apigateway.IRestApi;
  /** The ARN of the AVP Policy Store */
  policyStoreArn: string;
  /** Optional custom claim mappings for the Pre-Token Lambda */
  claimMappings?: Record<string, string>;
  /** Lambda memory size in MB (default: 256) */
  lambdaMemorySize?: number;
  /** Lambda timeout (default: 5 seconds) */
  lambdaTimeout?: cdk.Duration;
  /** Authorizer cache TTL in seconds (default: 300, max: 3600) */
  authorizerCacheTtl?: number;
  /** Path to the Pre-Token Lambda code */
  preTokenLambdaCodePath?: string;
  /** Path to the Authorizer Lambda code */
  authorizerLambdaCodePath?: string;
}

/**
 * L3 CDK Construct that deploys the Cedar authorization infrastructure:
 * - Pre-Token Generation Lambda (attached to Cognito User Pool)
 * - Lambda Authorizer (attached to API Gateway)
 * - Minimum IAM roles with least-privilege permissions
 */
export class CedarAuthorization extends Construct {
  public readonly preTokenLambda: lambda.Function;
  public readonly authorizerLambda: lambda.Function;
  public readonly authorizerRole: iam.Role;
  public readonly authorizer: apigateway.TokenAuthorizer;

  constructor(scope: Construct, id: string, props: CedarAuthorizationProps) {
    super(scope, id);

    const memorySize = props.lambdaMemorySize || 256;
    const timeout = props.lambdaTimeout || cdk.Duration.seconds(5);
    const cacheTtl = Math.min(props.authorizerCacheTtl || 300, 3600);

    // Extract policy store ID from ARN
    const policyStoreId = cdk.Fn.select(1, cdk.Fn.split('/', props.policyStoreArn));

    // --- Pre-Token Generation Lambda ---

    const preTokenRole = new iam.Role(this, 'PreTokenLambdaRole', {
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole'),
      ],
    });

    // Grant AVP permissions
    preTokenRole.addToPolicy(
      new iam.PolicyStatement({
        effect: iam.Effect.ALLOW,
        actions: [
          'verifiedpermissions:IsAuthorized',
          'verifiedpermissions:IsAuthorizedWithToken',
          'verifiedpermissions:GetPolicy',
          'verifiedpermissions:ListPolicies',
        ],
        resources: [props.policyStoreArn],
      })
    );

    this.preTokenLambda = new lambda.Function(this, 'PreTokenLambda', {
      runtime: lambda.Runtime.NODEJS_18_X,
      handler: 'index.handler',
      code: props.preTokenLambdaCodePath
        ? lambda.Code.fromAsset(props.preTokenLambdaCodePath)
        : lambda.Code.fromInline('exports.handler = async (event) => event;'),
      memorySize,
      timeout: cdk.Duration.seconds(4), // 1s buffer within Cognito's 5s limit
      role: preTokenRole,
      environment: {
        POLICY_STORE_ID: policyStoreId,
        TIMEOUT_MS: '4000',
        ...(props.claimMappings ? { CLAIM_MAPPINGS: JSON.stringify(props.claimMappings) } : {}),
      },
    });

    // Grant Cognito permission to invoke the Lambda
    this.preTokenLambda.addPermission('CognitoInvoke', {
      principal: new iam.ServicePrincipal('cognito-idp.amazonaws.com'),
      sourceArn: props.cognitoUserPool.userPoolArn,
    });

    // --- Lambda Authorizer ---

    this.authorizerRole = new iam.Role(this, 'AuthorizerLambdaRole', {
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole'),
      ],
    });

    // Grant AVP permissions for authorization
    this.authorizerRole.addToPolicy(
      new iam.PolicyStatement({
        effect: iam.Effect.ALLOW,
        actions: [
          'verifiedpermissions:IsAuthorized',
          'verifiedpermissions:IsAuthorizedWithToken',
        ],
        resources: [props.policyStoreArn],
      })
    );

    this.authorizerLambda = new lambda.Function(this, 'AuthorizerLambda', {
      runtime: lambda.Runtime.NODEJS_18_X,
      handler: 'index.handler',
      code: props.authorizerLambdaCodePath
        ? lambda.Code.fromAsset(props.authorizerLambdaCodePath)
        : lambda.Code.fromInline('exports.handler = async (event) => ({ principalId: "user", policyDocument: { Version: "2012-10-17", Statement: [{ Action: "execute-api:Invoke", Effect: "Deny", Resource: event.methodArn }] } });'),
      memorySize,
      timeout,
      role: this.authorizerRole,
      environment: {
        POLICY_STORE_ID: policyStoreId,
        COGNITO_USER_POOL_ID: props.cognitoUserPool.userPoolId,
        COGNITO_REGION: cdk.Stack.of(this).region,
        JWKS_CACHE_TTL: '3600',
      },
    });

    // --- API Gateway Token Authorizer ---

    this.authorizer = new apigateway.TokenAuthorizer(this, 'CedarAuthorizer', {
      handler: this.authorizerLambda,
      resultsCacheTtl: cdk.Duration.seconds(cacheTtl),
    });
  }
}
