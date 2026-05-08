import {
  VerifiedPermissionsClient,
  CreatePolicyCommand,
  CreatePolicyTemplateCommand,
  ListPolicyTemplatesCommand,
} from '@aws-sdk/client-verifiedpermissions';
import { DynamoDBDocumentClient, PutCommand, GetCommand } from '@aws-sdk/lib-dynamodb';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import type { TenantConfig } from '@cedar-platform/shared-types';

const TENANT_TABLE = process.env.TENANT_TABLE_NAME || 'TenantConfig';
const MAX_TEMPLATES_PER_STORE = 40; // AVP limit

let avpClient: VerifiedPermissionsClient | null = null;
let docClient: DynamoDBDocumentClient | null = null;

function getAVPClient(): VerifiedPermissionsClient {
  if (!avpClient) {
    avpClient = new VerifiedPermissionsClient({ region: process.env.AWS_REGION || 'us-east-1' });
  }
  return avpClient;
}

function getDocClient(): DynamoDBDocumentClient {
  if (!docClient) {
    docClient = DynamoDBDocumentClient.from(
      new DynamoDBClient({ region: process.env.AWS_REGION || 'us-east-1' })
    );
  }
  return docClient;
}

/**
 * Instantiate a policy template for a specific tenant.
 * Generates a Cedar policy scoped to the tenant boundary.
 */
export function instantiateTemplate(
  tenantId: string,
  resourceTypes: string[],
  permittedActions: string[]
): string {
  // Generate a Cedar forbid policy that denies cross-tenant access
  const resourceConditions = resourceTypes
    .map((rt) => `resource is ${rt}`)
    .join(' || ');

  const actionConditions = permittedActions
    .map((a) => `action == Action::"${a}"`)
    .join(' || ');

  // Tenant-scoped permit policy
  const permitPolicy = `permit(
  principal,
  action,
  resource
) when {
  principal has tenantId &&
  resource has tenantId &&
  principal.tenantId == "${tenantId}" &&
  resource.tenantId == "${tenantId}"
};`;

  // Tenant isolation forbid policy
  const forbidPolicy = `forbid(
  principal,
  action,
  resource
) when {
  principal has tenantId &&
  resource has tenantId &&
  principal.tenantId != resource.tenantId
};`;

  return `// Tenant: ${tenantId}\n// Auto-generated tenant-scoped policies\n\n${permitPolicy}\n\n${forbidPolicy}`;
}

/**
 * Provision a new tenant with all applicable policy templates.
 */
export async function provisionTenant(
  tenantId: string,
  policyStoreId: string,
  templateIds: string[]
): Promise<TenantConfig> {
  const client = getAVPClient();
  const db = getDocClient();

  // Check template count limit
  const listCommand = new ListPolicyTemplatesCommand({ policyStoreId });
  const existing = await client.send(listCommand);
  const currentCount = existing.policyTemplates?.length || 0;

  if (currentCount >= MAX_TEMPLATES_PER_STORE) {
    throw new Error(
      `Cannot provision tenant: policy store has ${currentCount}/${MAX_TEMPLATES_PER_STORE} templates (AVP limit reached)`
    );
  }

  const now = new Date().toISOString();
  const tenantConfig: TenantConfig = {
    tenantId,
    policyStoreId,
    policyStoreArn: `arn:aws:verifiedpermissions::${process.env.AWS_ACCOUNT_ID || '000000000000'}:policy-store/${policyStoreId}`,
    schemaVersion: '1.0',
    templates: templateIds,
    createdAt: now,
    updatedAt: now,
    settings: {
      maxPolicies: 100,
      allowCustomPolicies: true,
      autoApplyTemplateUpdates: true,
    },
  };

  // Store tenant config
  await db.send(
    new PutCommand({
      TableName: TENANT_TABLE,
      Item: tenantConfig,
    })
  );

  // Instantiate policies for the tenant
  for (const templateId of templateIds) {
    const policyText = instantiateTemplate(tenantId, ['Resource'], ['read', 'write']);

    await client.send(
      new CreatePolicyCommand({
        policyStoreId,
        definition: {
          static: {
            statement: policyText,
            description: `Auto-generated for tenant ${tenantId} from template ${templateId}`,
          },
        },
      })
    );
  }

  return tenantConfig;
}

export { MAX_TEMPLATES_PER_STORE };
