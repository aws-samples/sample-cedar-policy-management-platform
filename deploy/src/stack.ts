import * as cdk from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as apigateway from 'aws-cdk-lib/aws-apigateway';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as s3deploy from 'aws-cdk-lib/aws-s3-deployment';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as verifiedpermissions from 'aws-cdk-lib/aws-verifiedpermissions';
import { Construct } from 'constructs';

export class CedarPlatformStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // ================================================================
    // Amazon Verified Permissions - Policy Store
    // ================================================================
    const policyStore = new verifiedpermissions.CfnPolicyStore(this, 'PolicyStore', {
      validationSettings: { mode: 'OFF' },
      description: 'Cedar Policy Management Platform',
    });

    // Default permit-all policy (for demo — remove in production)
    new verifiedpermissions.CfnPolicy(this, 'DefaultPermitPolicy', {
      policyStoreId: policyStore.attrPolicyStoreId,
      definition: {
        static: {
          statement: 'permit(principal, action, resource);',
          description: 'Default permit-all policy (demo only)',
        },
      },
    });

    // ================================================================
    // Cognito User Pool
    // ================================================================
    const userPool = new cognito.UserPool(this, 'UserPool', {
      userPoolName: 'cedar-platform-users',
      selfSignUpEnabled: true,
      signInAliases: { email: true },
      autoVerify: { email: true },
      passwordPolicy: {
        minLength: 8,
        requireLowercase: true,
        requireUppercase: true,
        requireDigits: true,
      },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      customAttributes: {
        tenantId: new cognito.StringAttribute({ mutable: true }),
        roles: new cognito.StringAttribute({ mutable: true }),
      },
    });

    // Cognito Hosted UI Domain
    const userPoolDomain = userPool.addDomain('Domain', {
      cognitoDomain: {
        domainPrefix: `cedar-platform-${cdk.Aws.ACCOUNT_ID}`,
      },
    });

    // ================================================================
    // Pre-Token Generation Lambda (Claim Enrichment)
    // ================================================================
    const preTokenLambda = new lambda.Function(this, 'PreTokenLambda', {
      runtime: lambda.Runtime.NODEJS_18_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset('../packages/pre-token-lambda/dist'),
      timeout: cdk.Duration.seconds(4),
      memorySize: 256,
      environment: {
        POLICY_STORE_ID: policyStore.attrPolicyStoreId,
        TIMEOUT_MS: '4000',
      },
    });

    preTokenLambda.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'verifiedpermissions:IsAuthorized',
        'verifiedpermissions:IsAuthorizedWithToken',
        'verifiedpermissions:GetPolicy',
        'verifiedpermissions:ListPolicies',
      ],
      resources: [policyStore.attrArn],
    }));

    userPool.addTrigger(cognito.UserPoolOperation.PRE_TOKEN_GENERATION_CONFIG, preTokenLambda);

    // ================================================================
    // Lambda Authorizer (Policy Enforcement Point)
    // ================================================================
    const authorizerLambda = new lambda.Function(this, 'AuthorizerLambda', {
      runtime: lambda.Runtime.NODEJS_18_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset('../packages/lambda-authorizer/dist'),
      timeout: cdk.Duration.seconds(10),
      memorySize: 256,
      environment: {
        POLICY_STORE_ID: policyStore.attrPolicyStoreId,
        COGNITO_USER_POOL_ID: userPool.userPoolId,
        COGNITO_REGION: this.region,
        JWKS_CACHE_TTL: '3600',
      },
    });

    authorizerLambda.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'verifiedpermissions:IsAuthorized',
        'verifiedpermissions:IsAuthorizedWithToken',
      ],
      resources: [policyStore.attrArn],
    }));

    // ================================================================
    // Policy Management API Lambda
    // ================================================================
    const policyApiLambda = new lambda.Function(this, 'PolicyApiLambda', {
      runtime: lambda.Runtime.NODEJS_18_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset('../deploy/policy-api/dist'),
      timeout: cdk.Duration.seconds(15),
      memorySize: 256,
      environment: {
        POLICY_STORE_ID: policyStore.attrPolicyStoreId,
      },
    });

    policyApiLambda.addToRolePolicy(new iam.PolicyStatement({
      actions: ['verifiedpermissions:*'],
      resources: [policyStore.attrArn],
    }));

    // ================================================================
    // API Gateway
    // ================================================================
    const api = new apigateway.RestApi(this, 'Api', {
      restApiName: 'cedar-platform-api',
      description: 'Cedar Policy Management Platform API',
      deployOptions: { stageName: 'prod' },
      defaultCorsPreflightOptions: {
        allowOrigins: apigateway.Cors.ALL_ORIGINS,
        allowMethods: apigateway.Cors.ALL_METHODS,
        allowHeaders: ['Content-Type', 'Authorization'],
      },
    });

    // Gateway responses with CORS headers (for 4XX/5XX from authorizer)
    api.addGatewayResponse('Default4XX', {
      type: apigateway.ResponseType.DEFAULT_4XX,
      responseHeaders: {
        'Access-Control-Allow-Origin': "'*'",
        'Access-Control-Allow-Headers': "'Content-Type,Authorization'",
      },
    });
    api.addGatewayResponse('Default5XX', {
      type: apigateway.ResponseType.DEFAULT_5XX,
      responseHeaders: {
        'Access-Control-Allow-Origin': "'*'",
      },
    });

    // Token Authorizer (no caching for demo — policy changes take effect immediately)
    const authorizer = new apigateway.TokenAuthorizer(this, 'TokenAuthorizer', {
      handler: authorizerLambda,
      resultsCacheTtl: cdk.Duration.seconds(0),
    });

    // Protected endpoint (requires Cedar authorization)
    const protectedResource = api.root.addResource('protected');
    protectedResource.addMethod('GET', new apigateway.MockIntegration({
      integrationResponses: [{
        statusCode: '200',
        responseTemplates: {
          'application/json': '{"message":"Authorized! Cedar policies evaluated successfully."}',
        },
        responseParameters: {
          'method.response.header.Access-Control-Allow-Origin': "'*'",
        },
      }],
      requestTemplates: { 'application/json': '{"statusCode": 200}' },
    }), {
      authorizer,
      methodResponses: [{
        statusCode: '200',
        responseParameters: {
          'method.response.header.Access-Control-Allow-Origin': true,
        },
      }],
    });

    // Health endpoint (no auth)
    const healthResource = api.root.addResource('health');
    healthResource.addMethod('GET', new apigateway.MockIntegration({
      integrationResponses: [{
        statusCode: '200',
        responseTemplates: {
          'application/json': '{"status":"healthy","platform":"cedar-policy-management"}',
        },
        responseParameters: {
          'method.response.header.Access-Control-Allow-Origin': "'*'",
        },
      }],
      requestTemplates: { 'application/json': '{"statusCode": 200}' },
    }), {
      methodResponses: [{
        statusCode: '200',
        responseParameters: {
          'method.response.header.Access-Control-Allow-Origin': true,
        },
      }],
    });

    // Policy management endpoints (Lambda proxy)
    const policiesResource = api.root.addResource('policies');
    const policyIntegration = new apigateway.LambdaIntegration(policyApiLambda);
    policiesResource.addMethod('GET', policyIntegration);
    policiesResource.addMethod('POST', policyIntegration);

    const policyIdResource = policiesResource.addResource('{policyId}');
    policyIdResource.addMethod('PUT', policyIntegration);
    policyIdResource.addMethod('DELETE', policyIntegration);

    // ================================================================
    // Cognito App Client (with OAuth for Hosted UI)
    // ================================================================
    const userPoolClient = userPool.addClient('AppClient', {
      userPoolClientName: 'cedar-platform-app',
      authFlows: {
        userPassword: true,
        userSrp: true,
      },
      oAuth: {
        flows: { authorizationCodeGrant: true },
        scopes: [
          cognito.OAuthScope.OPENID,
          cognito.OAuthScope.EMAIL,
          cognito.OAuthScope.PROFILE,
        ],
        // Placeholder — update after deployment with actual CloudFront URL
        callbackUrls: ['http://localhost:3000/'],
        logoutUrls: ['http://localhost:3000/'],
      },
      generateSecret: false,
    });

    // ================================================================
    // AVP Identity Source (connects Cognito to AVP)
    // ================================================================
    new verifiedpermissions.CfnIdentitySource(this, 'CognitoIdentitySource', {
      policyStoreId: policyStore.attrPolicyStoreId,
      configuration: {
        cognitoUserPoolConfiguration: {
          userPoolArn: userPool.userPoolArn,
          clientIds: [userPoolClient.userPoolClientId],
        },
      },
      principalEntityType: 'User',
    });

    // ================================================================
    // Demo Website (S3 + CloudFront)
    // ================================================================
    const websiteBucket = new s3.Bucket(this, 'DemoBucket', {
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
    });

    const distribution = new cloudfront.Distribution(this, 'DemoDistribution', {
      defaultBehavior: {
        origin: origins.S3BucketOrigin.withOriginAccessControl(websiteBucket),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      },
      defaultRootObject: 'index.html',
    });

    // Deploy demo site (placeholder — actual HTML generated post-deploy)
    new s3deploy.BucketDeployment(this, 'DeployDemoSite', {
      sources: [s3deploy.Source.asset('../deploy/demo')],
      destinationBucket: websiteBucket,
      distribution,
      distributionPaths: ['/*'],
    });

    // ================================================================
    // Express.js API Lambda (demonstrates cedar-authorize)
    // ================================================================
    const expressApiLambda = new lambda.Function(this, 'ExpressApiLambda', {
      runtime: lambda.Runtime.NODEJS_18_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset('../deploy/express-api/dist'),
      timeout: cdk.Duration.seconds(15),
      memorySize: 256,
      environment: {
        POLICY_STORE_ID: policyStore.attrPolicyStoreId,
      },
    });

    expressApiLambda.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'verifiedpermissions:IsAuthorized',
        'verifiedpermissions:IsAuthorizedWithToken',
      ],
      resources: [policyStore.attrArn],
    }));

    // Express API endpoints (cedar-authorize demo)
    const sdkDemoResource = api.root.addResource('sdk-demo');
    const sdkProxy = sdkDemoResource.addResource('{proxy+}');
    const expressIntegration = new apigateway.LambdaIntegration(expressApiLambda);
    sdkProxy.addMethod('ANY', expressIntegration);
    sdkDemoResource.addMethod('ANY', expressIntegration);

    // ================================================================
    // DynamoDB Tables
    // ================================================================
    new dynamodb.Table(this, 'PolicyMetadataTable', {
      tableName: 'CedarPolicyMetadata',
      partitionKey: { name: 'tenantId', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'policySortKey', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    new dynamodb.Table(this, 'TenantConfigTable', {
      tableName: 'CedarTenantConfig',
      partitionKey: { name: 'tenantId', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    new dynamodb.Table(this, 'AuditLogTable', {
      tableName: 'CedarAuditLog',
      partitionKey: { name: 'tenantId', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'sortKey', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // ================================================================
    // Outputs
    // ================================================================
    new cdk.CfnOutput(this, 'DemoUrl', {
      value: `https://${distribution.distributionDomainName}`,
      description: 'Demo website URL (open in browser)',
    });

    new cdk.CfnOutput(this, 'ApiUrl', {
      value: api.url,
      description: 'API Gateway URL',
    });

    new cdk.CfnOutput(this, 'PolicyStoreId', {
      value: policyStore.attrPolicyStoreId,
      description: 'AVP Policy Store ID',
    });

    new cdk.CfnOutput(this, 'UserPoolId', {
      value: userPool.userPoolId,
      description: 'Cognito User Pool ID',
    });

    new cdk.CfnOutput(this, 'UserPoolClientId', {
      value: userPoolClient.userPoolClientId,
      description: 'Cognito App Client ID',
    });

    new cdk.CfnOutput(this, 'CognitoDomain', {
      value: `${userPoolDomain.domainName}.auth.${this.region}.amazoncognito.com`,
      description: 'Cognito Hosted UI Domain',
    });

    new cdk.CfnOutput(this, 'CloudFrontDomain', {
      value: distribution.distributionDomainName,
      description: 'CloudFront distribution domain (use for Cognito callback URL)',
    });
  }
}
