# Cedar Policy Management Platform

Fine-grained authorization engine built on [Amazon Verified Permissions](https://aws.amazon.com/verified-permissions/) and the [Cedar policy language](https://www.cedarpolicy.com/). This platform enables customers to edit Cedar policies in a visual editor and observe authorization decisions change in real-time.

This project includes [`cedar-authorize`](https://www.npmjs.com/package/cedar-authorize), an npm package developed to address the authorization middleware use cases in this solution. The SDK provides Express.js and Next.js middleware for Amazon Verified Permissions with multi-tenant support, automatic JWT extraction, and fail-closed error handling. Install it with `npm install cedar-authorize`.

## What This Does

This platform provides the missing management layer for Amazon Verified Permissions:

- **Visual Policy Editor** - Write, deploy, and test Cedar policies from a browser UI
- **Pre-Token Generation Lambda** - Enriches Cognito JWT tokens with roles, permissions, and tenant IDs from AVP
- **Lambda Authorizer** - Evaluates Cedar policies at the API Gateway perimeter for every request
- **Policy Management API** - CRUD operations on Cedar policies with immediate effect
- **Multi-Tenant Support** - Tenant-scoped policy templates with cross-tenant isolation
- **CI/CD Plugin** - Validate, test, deploy, and rollback pipeline for Cedar policies

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      AUTHENTICATION PHASE                            │
├─────────────────────────────────────────────────────────────────────┤
│ 1. User signs in to Cognito User Pool                               │
│ 2. Cognito triggers Pre-Token Lambda                                │
│ 3. Lambda enriches JWT with custom:roles, custom:tenantId           │
│ 4. Enriched JWT returned to client                                  │
└─────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      AUTHORIZATION PHASE                             │
├─────────────────────────────────────────────────────────────────────┤
│ 5. Client calls API with JWT in Authorization header                │
│ 6. API Gateway invokes Lambda Authorizer                            │
│ 7. Authorizer calls AVP IsAuthorizedWithToken                       │
│ 8. AVP evaluates Cedar policies (ALLOW or DENY)                     │
│ 9. Request proceeds to backend or returns 403 Forbidden             │
└─────────────────────────────────────────────────────────────────────┘
```

## Prerequisites

- [Node.js](https://nodejs.org/) 18+
- [pnpm](https://pnpm.io/) 9+
- [AWS CLI](https://aws.amazon.com/cli/) configured with appropriate credentials
- [AWS CDK](https://aws.amazon.com/cdk/) (`npm install -g aws-cdk`)

## Quick Start

### 1. Clone and Install

```bash
git clone https://github.com/paramanandmallik/cedar-policy-management-platform.git
cd cedar-policy-management-platform
pnpm install
```

### 2. Build All Packages

```bash
pnpm build
```

### 3. Bundle Lambda Functions

```bash
npx esbuild packages/pre-token-lambda/src/index.ts --bundle --platform=node --target=node18 --outfile=packages/pre-token-lambda/dist/index.js --external:@aws-sdk/client-verifiedpermissions

npx esbuild packages/lambda-authorizer/src/index.ts --bundle --platform=node --target=node18 --outfile=packages/lambda-authorizer/dist/index.js --external:@aws-sdk/client-verifiedpermissions

npx esbuild deploy/policy-api/index.ts --bundle --platform=node --target=node18 --outfile=deploy/policy-api/dist/index.js --external:@aws-sdk/client-verifiedpermissions
```

### 4. Bootstrap CDK (first time only)

```bash
cd deploy
npx cdk bootstrap
```

### 5. Deploy

```bash
cd deploy
npx cdk deploy --require-approval never
```

### 6. Post-Deploy Configuration

After deployment, CDK outputs the resource IDs. Update the Cognito app client callback URLs with the CloudFront domain:

```bash
# Get outputs
aws cloudformation describe-stacks --stack-name CedarPolicyManagementStack --query 'Stacks[0].Outputs'

# Update Cognito callback URLs with the CloudFront domain from outputs
aws cognito-idp update-user-pool-client \
  --user-pool-id <UserPoolId from outputs> \
  --client-id <UserPoolClientId from outputs> \
  --supported-identity-providers COGNITO \
  --callback-urls '["https://<CloudFrontDomain from outputs>/"]' \
  --logout-urls '["https://<CloudFrontDomain from outputs>/"]' \
  --allowed-o-auth-flows code \
  --allowed-o-auth-scopes openid email profile \
  --allowed-o-auth-flows-user-pool-client \
  --explicit-auth-flows ALLOW_USER_PASSWORD_AUTH ALLOW_REFRESH_TOKEN_AUTH ALLOW_USER_SRP_AUTH
```

Then update `deploy/demo/index.html` with your actual values and re-upload:

```bash
# Edit CONFIG in deploy/demo/index.html with your outputs, then:
aws s3 cp deploy/demo/index.html s3://<DemoBucket>/index.html --content-type text/html
```

### 7. Create a Test User

```bash
aws cognito-idp sign-up \
  --client-id <UserPoolClientId> \
  --username you@example.com \
  --password YourPassword1! \
  --user-attributes Name=custom:tenantId,Value=tenant-1 Name=custom:roles,Value=admin

aws cognito-idp admin-confirm-sign-up \
  --user-pool-id <UserPoolId> \
  --username you@example.com
```

### 8. Open the Demo

Navigate to the CloudFront URL from the stack outputs. Sign in and start editing Cedar policies.

## Example Cedar Policies

Deploy these from the visual editor to observe how Cedar authorization works in real-time.

### ALLOW: Permit All Authenticated Users

```cedar
permit(principal, action, resource);
```

The broadest possible policy. Every authenticated user is allowed access to every resource.

### DENY: Forbid All

```cedar
forbid(principal, action, resource);
```

Explicitly denies everyone. In Cedar, `forbid` always overrides `permit` when both match a request.

### DENY: No Policies (Default Deny)

Delete all policies from the store. Cedar's default behavior is that if no `permit` policy matches the request, the decision is **DENY**. You do not need a `forbid` policy because absence of permission is denial.

### ALLOW: Permit Only a Specific User

```cedar
permit(
  principal == User::"<YOUR-USER-SUB>",
  action,
  resource
);
```

Replace the UUID with your user's `sub` claim (visible in the JWT Claims panel). Only this specific user is allowed. Everyone else is denied.

### DENY: Forbid Overrides Permit

Deploy **both** of these policies simultaneously:

```cedar
permit(principal, action, resource);
```

```cedar
forbid(
  principal == User::"<YOUR-USER-SUB>",
  action,
  resource
);
```

Even though the first policy permits everyone, the second explicitly forbids this user. **Forbid always wins over permit.** This is Cedar's key security property.

### ALLOW: Action-Based (GET Only)

```cedar
permit(
  principal,
  action == Action::"GET /protected",
  resource
);
```

Only allows GET requests to `/protected`. POST, PUT, and DELETE to the same path are denied.

### ALLOW: Tenant-Scoped Isolation

```cedar
permit(
  principal,
  action,
  resource
) when {
  principal has tenantId &&
  resource has tenantId &&
  principal.tenantId == resource.tenantId
};
```

The multi-tenant isolation pattern. Users from tenant A cannot access resources belonging to tenant B. Access is only permitted when the principal's `tenantId` matches the resource's `tenantId`.

### DENY: Condition Never Satisfied

```cedar
permit(
  principal,
  action,
  resource
) when {
  context has currentHour &&
  context.currentHour >= 9 &&
  context.currentHour <= 17
};
```

This policy only permits access during business hours (9-17). Since the Lambda Authorizer does not inject `currentHour` into the context, the `when` condition is never satisfied and the result is **DENY**.

## Key Cedar Concepts

| Concept | Behavior |
|---------|----------|
| **Default deny** | No matching `permit` means the request is denied |
| **Forbid overrides permit** | If both match the same request, `forbid` wins |
| **Principal constraints** | `principal == User::"..."` restricts to specific users |
| **Action constraints** | `action == Action::"GET /path"` restricts to specific operations |
| **Conditions (`when`)** | Additional attribute checks that must be true for the policy to apply |
| **Tenant isolation** | `principal.tenantId == resource.tenantId` enforces cross-tenant boundaries |
| **Immediate effect** | Policy changes in AVP take effect on the next authorization request |

## SDK: cedar-authorize

This platform includes a standalone SDK that you can install in any Express.js or Next.js application:

```bash
npm install cedar-authorize
```

The SDK provides one-line middleware that handles JWT extraction, multi-tenant context injection, per-tenant policy store routing, Cedar entity mapping, and fail-closed error handling. These are capabilities not available in the raw AWS packages.

The platform includes a deployed Express.js API demonstrating all three key features:
- Static policy store authorization (`/sdk-demo/api/static/documents`)
- Per-tenant policy store routing (`/sdk-demo/api/multi-tenant/documents`)
- Field-level authorization with `can()` helper (`/sdk-demo/api/documents/:id`)

[Full SDK documentation](./packages/sdk/README.md) | [npm](https://www.npmjs.com/package/cedar-authorize) | [SDK source](https://github.com/paramanandmallik/cedar-authorize)

## Project Structure

```
├── packages/
│   ├── shared-types/        # TypeScript interfaces
│   ├── parser/              # Cedar parse/validate/format (wraps @cedar-policy/cedar-wasm)
│   ├── testing/             # Policy test runner (local cedar-wasm evaluation)
│   ├── pre-token-lambda/    # Cognito Pre-Token Generation V2/V3 trigger
│   ├── lambda-authorizer/   # API Gateway Lambda Authorizer (JWKS + AVP)
│   ├── sdk/                 # Express.js/Next.js middleware + can() helper (published to npm)
│   ├── cicd/                # CI/CD pipeline (validate, test, deploy, rollback)
│   ├── management-api/      # Policy CRUD, versioning, RBAC, simulation
│   └── cdk/                 # Reusable CDK L3 Construct
├── deploy/
│   ├── src/                 # CDK deployment stack (creates all infrastructure)
│   ├── demo/                # Demo website (S3 + CloudFront)
│   └── policy-api/          # Policy management API Lambda
└── README.md
```

## Built On Top Of

This platform extends these AWS packages (not competing with them):

| Package | Role in This Platform |
|---------|----------------------|
| `@cedar-policy/cedar-wasm` | Cedar parsing and validation engine |
| `@cedar-policy/authorization-for-expressjs` | Express middleware base (extended with multi-tenant support) |
| `@verifiedpermissions/authorization-clients-js` | AVP authorization client |
| `@aws-sdk/client-verifiedpermissions` | AVP API calls |
| `@cdklabs/cdk-verified-permissions` | CDK L2 constructs for policy stores |

## Running Tests

```bash
pnpm test
```

## Teardown

```bash
cd deploy
npx cdk destroy --force
```

## Security Considerations

### Authorization Design
- This platform implements fail-closed authorization. If no permit policy
  matches, the request is denied (Cedar default behavior).
- forbid policies always override permit policies when both match.
- Policy changes take effect immediately. Test in non-production first.

### Credential Handling
- Never hardcode AWS credentials. Use IAM roles or AWS CLI profiles.
- The demo password YourPassword1! is for testing only. Enforce strong
  password policies and MFA in production Cognito User Pools.
- Rotate Cognito app client secrets regularly.

### JWT Security
- The Lambda Authorizer validates JWTs against Cognito JWKS endpoint.
- Configure short-lived access tokens (recommended: 5-15 minutes).
- Validate the aud claim matches your Cognito app client ID.

### Multi-Tenant Isolation
- Tenant isolation relies on the custom:tenantId claim in the JWT.
- Ensure the Pre-Token Lambda cannot be bypassed to inject arbitrary tenant IDs.
- Test cross-tenant access scenarios before production deployment.

### Infrastructure
- The CDK stack deploys with --require-approval never. In production,
  remove this flag and review all IAM changes before deployment.
- Enable CloudTrail logging for all AVP API calls.
- Consider enabling AWS WAF on the API Gateway for additional protection.

For security vulnerability reporting, see CONTRIBUTING.md.


## Disclaimer

This project is provided as a sample implementation for educational purposes.
It is not intended for production use without additional security review.
Users are responsible for:

- Reviewing and customizing all Cedar policies before production deployment
- Securing Cognito User Pool configurations (MFA, password policies)
- Implementing proper key rotation and secret management
- Conducting their own security assessment of the deployed infrastructure
- Complying with their organization's security and compliance requirements
See [CONTRIBUTING](CONTRIBUTING.md) for security reporting guidelines.

## License

This project is licensed under the Apache-2.0 License.
