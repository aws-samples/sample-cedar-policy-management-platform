import * as cdk from 'aws-cdk-lib';
import { CedarPlatformStack } from './stack';

const app = new cdk.App();

new CedarPlatformStack(app, 'CedarPolicyManagementStack', {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION || 'us-east-1',
  },
  description: 'Cedar Policy Management Platform - Fine-grained authorization with Amazon Verified Permissions',
});
