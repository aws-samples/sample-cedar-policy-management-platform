// ============================================================
// Cedar Policy Management Platform - Shared Types
// ============================================================

// --- Core Cedar Types ---

export interface EntityRef {
  type: string;
  id: string;
}

export interface Entity {
  uid: EntityRef;
  attrs: Record<string, unknown>;
  parents: EntityRef[];
}

export interface PolicyAST {
  /** Opaque AST representation from cedar-wasm */
  [key: string]: unknown;
}

export interface CedarSchema {
  namespace: string;
  entityTypes: Record<string, CedarEntityType>;
  actions: Record<string, CedarAction>;
}

export interface CedarEntityType {
  shape: {
    type: 'Record';
    attributes: Record<string, CedarAttribute>;
  };
  memberOfTypes?: string[];
}

export interface CedarAttribute {
  type: string;
  required?: boolean;
}

export interface CedarAction {
  appliesTo: {
    principalTypes: string[];
    resourceTypes: string[];
    context?: { type: string; attributes: Record<string, unknown> };
  };
}

// --- Parser Types ---

export interface ParseResult {
  success: boolean;
  ast?: PolicyAST;
  errors?: ParseError[];
}

export interface ParseError {
  message: string;
  line: number;
  column: number;
}

export interface ValidationResult {
  valid: boolean;
  errors?: ValidationError[];
}

export interface ValidationError {
  message: string;
  policyId?: string;
  severity: 'error' | 'warning';
}

export interface RoundTripResult {
  equivalent: boolean;
  originalText: string;
  formattedText: string;
}

// --- Testing Framework Types ---

export interface TestCase {
  name: string;
  principal: EntityRef;
  action: EntityRef;
  resource: EntityRef;
  context?: Record<string, unknown>;
  entities?: Entity[];
  expectedDecision: 'Allow' | 'Deny';
}

export interface TestResult {
  name: string;
  passed: boolean;
  expectedDecision: 'Allow' | 'Deny';
  actualDecision: 'Allow' | 'Deny';
  determiningPolicies?: string[];
  errors?: string[];
  duration?: number;
}

export interface TestSuite {
  name: string;
  description?: string;
  testCases: TestCase[];
  policies: string[];
  schema: CedarSchema;
}

export interface TestSuiteResult {
  total: number;
  passed: number;
  failed: number;
  errors: number;
  results: TestResult[];
  duration: number;
}

// --- Policy Version Control Types ---

export interface PolicyVersion {
  policyId: string;
  version: number;
  policyText: string;
  author: string;
  timestamp: string;
  description: string;
  status: 'active' | 'archived' | 'draft';
}

export interface PolicyDiff {
  additions: string[];
  deletions: string[];
  modifications: Array<{ before: string; after: string }>;
}

// --- Simulation Types ---

export interface SimulationRequest {
  principal: EntityRef;
  action: EntityRef;
  resource: EntityRef;
  context?: Record<string, unknown>;
  entities?: Entity[];
}

export interface SimulationResult {
  decision: 'Allow' | 'Deny';
  determiningPolicies: Array<{
    policyId: string;
    effect: 'permit' | 'forbid';
    description?: string;
  }>;
  errors?: string[];
}

// --- Multi-Tenant Types ---

export interface TenantConfig {
  tenantId: string;
  policyStoreId: string;
  policyStoreArn: string;
  schemaVersion: string;
  templates: string[];
  createdAt: string;
  updatedAt: string;
  settings: {
    maxPolicies: number;
    allowCustomPolicies: boolean;
    autoApplyTemplateUpdates: boolean;
  };
}

// --- Audit Log Types ---

export interface AuditLogRecord {
  tenantId: string;
  sortKey: string;
  eventId: string;
  userId: string;
  action: 'create' | 'update' | 'delete' | 'deploy' | 'rollback' | 'simulate';
  resourceType: 'policy' | 'template' | 'testSuite' | 'tenant';
  resourceId: string;
  details: Record<string, unknown>;
  timestamp: string;
}

// --- IAM Policy Document Types ---

export interface IAMPolicyDocument {
  principalId: string;
  policyDocument: {
    Version: '2012-10-17';
    Statement: Array<{
      Action: 'execute-api:Invoke';
      Effect: 'Allow' | 'Deny';
      Resource: string;
    }>;
  };
  context?: Record<string, string | number | boolean>;
}

// --- Pre-Token Lambda Types ---

export interface PreTokenLambdaConfig {
  policyStoreId: string;
  region: string;
  defaultClaims: Record<string, unknown>;
  timeout: number;
}

export interface ClaimEnrichmentResult {
  claimsToAddOrOverride: Record<string, unknown>;
  claimsToSuppress: string[];
}

// --- Lambda Authorizer Types ---

export interface LambdaAuthorizerConfig {
  policyStoreId: string;
  cognitoUserPoolId: string;
  cognitoRegion: string;
  jwksCacheTtl: number;
  defaultDeny: boolean;
}

export interface AuthorizationContext {
  principal: EntityRef;
  action: EntityRef;
  resource: EntityRef;
  context: Record<string, unknown>;
}

// --- SDK Middleware Types ---

export interface AuthorizationSDKConfig {
  policyStoreId: string;
  region: string;
  identityExtractor?: (req: unknown) => UserIdentity;
  actionMapper?: (req: unknown) => EntityRef;
  resourceMapper?: (req: unknown) => EntityRef;
  onError?: 'deny' | 'allow';
}

export interface UserIdentity {
  principal: EntityRef;
  claims: Record<string, unknown>;
  tenantId?: string;
}

// --- CI/CD Plugin Types ---

export interface CICDPluginConfig {
  policyStoreId: string;
  region: string;
  policyDirectory: string;
  schemaFile: string;
  testDirectory?: string;
  rollbackOnFailure: boolean;
}

export interface DeploymentResult {
  success: boolean;
  version: string;
  previousVersion?: string;
  testResults?: TestSuiteResult;
  errors?: string[];
}

export interface RollbackResult {
  success: boolean;
  restoredVersion: string;
  message: string;
}

// --- DynamoDB Record Types ---

export interface PolicyMetadataRecord {
  tenantId: string;
  policySortKey: string;
  policyId: string;
  version: number;
  policyText: string;
  author: string;
  timestamp: string;
  description: string;
  status: 'active' | 'archived' | 'draft';
  avpPolicyId?: string;
  templateId?: string;
  schemaVersion?: string;
}

export interface TestSuiteRecord {
  tenantId: string;
  suiteId: string;
  name: string;
  description: string;
  testCases: TestCase[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  lastRunResult?: {
    passed: number;
    failed: number;
    timestamp: string;
  };
}

// --- JWKS Cache Types ---

export interface JWKSCache {
  keys: Array<Record<string, unknown>>;
  fetchedAt: number;
  ttl: number;
}
