/**
 * Express.js Lambda demonstrating cedar-authorize with per-tenant policy store routing.
 *
 * This Lambda runs an Express app behind API Gateway that uses cedar-authorize
 * to authorize requests. It demonstrates:
 * 1. Static policy store (single tenant)
 * 2. Dynamic per-tenant policy store routing via policyStoreId resolver
 * 3. Field-level authorization with can() helper
 */
import express from 'express';
import { cedarAuthorize, can } from 'cedar-authorize';
import type { UserIdentity } from 'cedar-authorize';

const app = express();
app.use(express.json());

const POLICY_STORE_ID = process.env.POLICY_STORE_ID || '';
const REGION = process.env.AWS_REGION || 'us-east-1';

// Simulated per-tenant policy store mapping
// In production, this would be a DynamoDB lookup
const TENANT_STORE_MAP: Record<string, string> = {
  'tenant-1': POLICY_STORE_ID, // All tenants use same store in this demo
  'tenant-2': POLICY_STORE_ID, // but the routing mechanism is demonstrated
};

// ================================================================
// Route 1: Static policy store (simple setup)
// ================================================================
app.get('/api/static/documents', cedarAuthorize({
  policyStoreId: POLICY_STORE_ID,
  region: REGION,
}), (req: any, res) => {
  res.json({
    message: 'Authorized via static policy store',
    policyStoreId: POLICY_STORE_ID,
    user: req.cedarAuth?.identity?.principal,
    tenant: req.cedarAuth?.identity?.tenantId,
  });
});

// ================================================================
// Route 2: Dynamic per-tenant policy store routing
// ================================================================
app.get('/api/multi-tenant/documents', cedarAuthorize({
  policyStoreId: async (identity: UserIdentity) => {
    const tenantId = identity.tenantId || 'default';
    const storeId = TENANT_STORE_MAP[tenantId] || POLICY_STORE_ID;
    console.log(`Routing tenant "${tenantId}" to policy store "${storeId}"`);
    return storeId;
  },
  region: REGION,
}), (req: any, res) => {
  res.json({
    message: 'Authorized via per-tenant policy store routing',
    resolvedPolicyStore: req.cedarAuth?.policyStoreId,
    user: req.cedarAuth?.identity?.principal,
    tenant: req.cedarAuth?.identity?.tenantId,
  });
});

// ================================================================
// Route 3: Field-level authorization with can()
// ================================================================
app.get('/api/documents/:id', cedarAuthorize({
  policyStoreId: POLICY_STORE_ID,
  region: REGION,
}), async (req: any, res) => {
  const user: UserIdentity = req.cedarAuth.identity;
  const docId = req.params.id;

  // Simulated document
  const doc = {
    id: docId,
    title: 'Quarterly Report',
    content: 'Revenue grew 15% YoY...',
    confidentialNotes: 'Board discussed acquisition of...',
  };

  // Field-level check: can this user see confidential notes?
  const canViewConfidential = await can(
    user,
    'ViewConfidential',
    { type: 'Document', id: docId },
    { policyStoreId: POLICY_STORE_ID, region: REGION }
  );

  if (canViewConfidential) {
    res.json({ ...doc, accessLevel: 'full' });
  } else {
    res.json({
      id: doc.id,
      title: doc.title,
      content: doc.content,
      confidentialNotes: '[REDACTED]',
      accessLevel: 'restricted',
    });
  }
});

// ================================================================
// Health check (no auth)
// ================================================================
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'healthy',
    sdk: 'cedar-authorize@1.0.0',
    features: [
      'static-policy-store',
      'per-tenant-routing',
      'field-level-authorization',
    ],
  });
});

// ================================================================
// Lambda handler (API Gateway proxy)
// ================================================================
export const handler = async (event: any, context: any) => {
  // Convert API Gateway event to Express request
  const { default: serverlessExpress } = await import('@codegenie/serverless-express');
  const serverlessHandler = serverlessExpress({ app });
  return serverlessHandler(event, context);
};

// Local development
if (process.env.LOCAL_DEV) {
  const port = 3001;
  app.listen(port, () => {
    console.log(`cedar-authorize Express example running on http://localhost:${port}`);
    console.log(`Policy Store: ${POLICY_STORE_ID}`);
    console.log(`Region: ${REGION}`);
  });
}
