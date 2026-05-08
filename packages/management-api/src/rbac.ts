import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand } from '@aws-sdk/lib-dynamodb';
import { v4 as uuidv4 } from 'uuid';
import type { AuditLogRecord } from '@cedar-platform/shared-types';

const AUDIT_TABLE = process.env.AUDIT_TABLE_NAME || 'AuditLog';

export type Role = 'Viewer' | 'Editor' | 'Admin';
export type Operation = 'read' | 'create' | 'update' | 'delete' | 'deploy' | 'rollback' | 'manage_users';

export const ROLES: Record<Role, Set<Operation>> = {
  Viewer: new Set(['read']),
  Editor: new Set(['read', 'create', 'update']),
  Admin: new Set(['read', 'create', 'update', 'delete', 'deploy', 'rollback', 'manage_users']),
};

/**
 * Check if a user with a given role has permission to perform an operation.
 */
export function checkPermission(role: Role, operation: Operation): boolean {
  const permissions = ROLES[role];
  if (!permissions) return false;
  return permissions.has(operation);
}

/**
 * Enforce permission check. Throws if not authorized.
 */
export function enforcePermission(role: Role, operation: Operation): void {
  if (!checkPermission(role, operation)) {
    throw new PermissionDeniedError(
      `Insufficient permissions: role '${role}' cannot perform '${operation}'`
    );
  }
}

export class PermissionDeniedError extends Error {
  public readonly statusCode = 403;
  constructor(message: string) {
    super(message);
    this.name = 'PermissionDeniedError';
  }
}

/**
 * Create an audit log entry for a policy modification action.
 */
export async function createAuditLog(
  tenantId: string,
  userId: string,
  action: AuditLogRecord['action'],
  resourceType: AuditLogRecord['resourceType'],
  resourceId: string,
  details: Record<string, unknown> = {}
): Promise<void> {
  const client = DynamoDBDocumentClient.from(
    new DynamoDBClient({ region: process.env.AWS_REGION || 'us-east-1' })
  );

  const timestamp = new Date().toISOString();
  const eventId = uuidv4();

  const record: AuditLogRecord = {
    tenantId,
    sortKey: `${timestamp}#${eventId}`,
    eventId,
    userId,
    action,
    resourceType,
    resourceId,
    details,
    timestamp,
  };

  await client.send(
    new PutCommand({
      TableName: AUDIT_TABLE,
      Item: record,
    })
  );
}

/**
 * Enforce multi-tenant isolation.
 * Verifies that the requesting user belongs to the target tenant.
 */
export function enforceTenantIsolation(
  userTenantId: string,
  targetTenantId: string
): void {
  if (userTenantId !== targetTenantId) {
    throw new PermissionDeniedError(
      'Access denied: cannot access resources belonging to another tenant'
    );
  }
}
