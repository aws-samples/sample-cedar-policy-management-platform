import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import {
  DynamoDBDocumentClient,
  PutCommand,
  QueryCommand,
  GetCommand,
} from '@aws-sdk/lib-dynamodb';
import { v4 as uuidv4 } from 'uuid';
import type {
  PolicyMetadataRecord,
  PolicyVersion,
  PolicyDiff,
} from '@cedar-platform/shared-types';

const TABLE_NAME = process.env.POLICY_TABLE_NAME || 'PolicyMetadata';

let docClient: DynamoDBDocumentClient | null = null;

function getDocClient(): DynamoDBDocumentClient {
  if (!docClient) {
    const client = new DynamoDBClient({
      region: process.env.AWS_REGION || 'us-east-1',
    });
    docClient = DynamoDBDocumentClient.from(client);
  }
  return docClient;
}

/**
 * Create a new policy with version 1.
 */
export async function createPolicy(
  tenantId: string,
  policyText: string,
  author: string,
  description: string
): Promise<PolicyVersion> {
  const client = getDocClient();
  const policyId = uuidv4();
  const version = 1;
  const timestamp = new Date().toISOString();

  const record: PolicyMetadataRecord = {
    tenantId,
    policySortKey: `${policyId}#${version}`,
    policyId,
    version,
    policyText,
    author,
    timestamp,
    description,
    status: 'active',
  };

  await client.send(
    new PutCommand({
      TableName: TABLE_NAME,
      Item: record,
    })
  );

  return {
    policyId,
    version,
    policyText,
    author,
    timestamp,
    description,
    status: 'active',
  };
}

/**
 * Update a policy, creating a new version.
 * Version numbers are monotonically increasing.
 */
export async function updatePolicy(
  tenantId: string,
  policyId: string,
  policyText: string,
  author: string,
  description: string
): Promise<PolicyVersion> {
  const client = getDocClient();

  // Get current max version
  const history = await getVersionHistory(tenantId, policyId);
  const maxVersion = history.length > 0 ? Math.max(...history.map((v) => v.version)) : 0;
  const newVersion = maxVersion + 1;
  const timestamp = new Date().toISOString();

  // Mark previous active version as archived
  if (history.length > 0) {
    const currentActive = history.find((v) => v.status === 'active');
    if (currentActive) {
      await client.send(
        new PutCommand({
          TableName: TABLE_NAME,
          Item: {
            tenantId,
            policySortKey: `${policyId}#${currentActive.version}`,
            policyId,
            version: currentActive.version,
            policyText: currentActive.policyText,
            author: currentActive.author,
            timestamp: currentActive.timestamp,
            description: currentActive.description,
            status: 'archived',
          },
        })
      );
    }
  }

  // Create new version
  const record: PolicyMetadataRecord = {
    tenantId,
    policySortKey: `${policyId}#${newVersion}`,
    policyId,
    version: newVersion,
    policyText,
    author,
    timestamp,
    description,
    status: 'active',
  };

  await client.send(
    new PutCommand({
      TableName: TABLE_NAME,
      Item: record,
    })
  );

  return {
    policyId,
    version: newVersion,
    policyText,
    author,
    timestamp,
    description,
    status: 'active',
  };
}

/**
 * Get version history for a policy in reverse chronological order.
 */
export async function getVersionHistory(
  tenantId: string,
  policyId: string
): Promise<PolicyVersion[]> {
  const client = getDocClient();

  const result = await client.send(
    new QueryCommand({
      TableName: TABLE_NAME,
      KeyConditionExpression: 'tenantId = :tid AND begins_with(policySortKey, :prefix)',
      ExpressionAttributeValues: {
        ':tid': tenantId,
        ':prefix': `${policyId}#`,
      },
      ScanIndexForward: false, // Reverse order (newest first)
    })
  );

  const items = (result.Items || []) as PolicyMetadataRecord[];

  return items
    .map((item) => ({
      policyId: item.policyId,
      version: item.version,
      policyText: item.policyText,
      author: item.author,
      timestamp: item.timestamp,
      description: item.description,
      status: item.status,
    }))
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
}

/**
 * Compare two policy versions and return a diff.
 */
export function diffPolicies(textA: string, textB: string): PolicyDiff {
  const linesA = textA.split('\n');
  const linesB = textB.split('\n');

  const additions: string[] = [];
  const deletions: string[] = [];
  const modifications: Array<{ before: string; after: string }> = [];

  const setA = new Set(linesA);
  const setB = new Set(linesB);

  for (const line of linesB) {
    if (!setA.has(line) && line.trim()) {
      additions.push(line);
    }
  }

  for (const line of linesA) {
    if (!setB.has(line) && line.trim()) {
      deletions.push(line);
    }
  }

  // Simple line-by-line comparison for modifications
  const minLen = Math.min(linesA.length, linesB.length);
  for (let i = 0; i < minLen; i++) {
    if (linesA[i] !== linesB[i] && linesA[i].trim() && linesB[i].trim()) {
      modifications.push({ before: linesA[i], after: linesB[i] });
    }
  }

  return { additions, deletions, modifications };
}

/**
 * Rollback to a previous version.
 * Creates a new version entry recording the rollback action.
 */
export async function rollbackPolicy(
  tenantId: string,
  policyId: string,
  targetVersion: number,
  author: string
): Promise<PolicyVersion> {
  // Get the target version's policy text
  const history = await getVersionHistory(tenantId, policyId);
  const target = history.find((v) => v.version === targetVersion);

  if (!target) {
    throw new Error(`Version ${targetVersion} not found for policy ${policyId}`);
  }

  // Create a new version with the rolled-back text
  return updatePolicy(
    tenantId,
    policyId,
    target.policyText,
    author,
    `Rollback to version ${targetVersion}`
  );
}

export { getDocClient, TABLE_NAME };
