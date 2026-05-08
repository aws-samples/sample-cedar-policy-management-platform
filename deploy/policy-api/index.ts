import {
  VerifiedPermissionsClient,
  CreatePolicyCommand,
  DeletePolicyCommand,
  GetPolicyCommand,
  ListPoliciesCommand,
  UpdatePolicyCommand,
} from '@aws-sdk/client-verifiedpermissions';

const POLICY_STORE_ID = process.env.POLICY_STORE_ID || '';
const client = new VerifiedPermissionsClient({ region: process.env.AWS_REGION || 'us-east-1' });

export async function handler(event: any) {
  const headers = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
  };

  // Handle CORS preflight
  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 200, headers, body: '' };
  }

  try {
    const path = event.path || '';
    const method = event.httpMethod || 'GET';
    const body = event.body ? JSON.parse(event.body) : {};

    // GET /policies - List all policies
    if (method === 'GET' && (path === '/policies' || path === '/prod/policies')) {
      const result = await client.send(new ListPoliciesCommand({ policyStoreId: POLICY_STORE_ID }));
      const policies = [];

      for (const p of result.policies || []) {
        try {
          const detail = await client.send(new GetPolicyCommand({
            policyStoreId: POLICY_STORE_ID,
            policyId: p.policyId!,
          }));
          policies.push({
            policyId: p.policyId,
            policyType: p.policyType,
            effect: detail.definition?.static?.statement ? 
              (detail.definition.static.statement.trim().startsWith('permit') ? 'Permit' : 'Forbid') : 'Unknown',
            statement: detail.definition?.static?.statement || '',
            description: detail.definition?.static?.description || '',
            createdDate: p.createdDate,
            lastUpdatedDate: p.lastUpdatedDate,
          });
        } catch {
          policies.push({
            policyId: p.policyId,
            policyType: p.policyType,
            effect: 'Unknown',
            statement: '',
            description: '',
          });
        }
      }

      return { statusCode: 200, headers, body: JSON.stringify({ policies }) };
    }

    // POST /policies - Create a new policy
    if (method === 'POST' && (path === '/policies' || path === '/prod/policies')) {
      const { statement, description, replaceAll } = body;
      if (!statement) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: 'statement is required' }) };
      }

      // If replaceAll is true, delete all existing policies first
      if (replaceAll) {
        const existing = await client.send(new ListPoliciesCommand({ policyStoreId: POLICY_STORE_ID }));
        for (const p of existing.policies || []) {
          try {
            await client.send(new DeletePolicyCommand({
              policyStoreId: POLICY_STORE_ID,
              policyId: p.policyId!,
            }));
          } catch (e) {
            // Skip policies that can't be deleted (e.g., template-linked)
          }
        }
      }

      const result = await client.send(new CreatePolicyCommand({
        policyStoreId: POLICY_STORE_ID,
        definition: {
          static: { statement, description: description || '' },
        },
      }));

      return {
        statusCode: 201,
        headers,
        body: JSON.stringify({
          policyId: result.policyId,
          effect: result.effect,
          message: replaceAll ? 'Policy deployed (replaced all existing)' : 'Policy created successfully',
        }),
      };
    }

    // PUT /policies/{id} - Update a policy
    if (method === 'PUT' && (path.startsWith('/policies/') || path.startsWith('/prod/policies/'))) {
      const policyId = path.split('/').pop()!;
      const { statement, description } = body;
      if (!statement) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: 'statement is required' }) };
      }

      await client.send(new UpdatePolicyCommand({
        policyStoreId: POLICY_STORE_ID,
        policyId,
        definition: {
          static: { statement, description: description || '' },
        },
      }));

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({ policyId, message: 'Policy updated successfully' }),
      };
    }

    // DELETE /policies/{id} - Delete a policy
    if (method === 'DELETE' && (path.startsWith('/policies/') || path.startsWith('/prod/policies/'))) {
      const policyId = path.split('/').pop()!;

      await client.send(new DeletePolicyCommand({
        policyStoreId: POLICY_STORE_ID,
        policyId,
      }));

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({ policyId, message: 'Policy deleted successfully' }),
      };
    }

    return { statusCode: 404, headers, body: JSON.stringify({ error: 'Not found' }) };
  } catch (err: any) {
    console.error('Policy API error:', err);
    return {
      statusCode: 500,
      headers,
      body: JSON.stringify({ error: err.message || 'Internal server error' }),
    };
  }
}
