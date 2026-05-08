import {
  VerifiedPermissionsClient,
  CreatePolicyCommand,
  UpdatePolicyCommand,
  GetPolicyCommand,
  DeletePolicyCommand,
} from '@aws-sdk/client-verifiedpermissions';
import { parse, validate } from '@cedar-platform/parser';
import { runTestSuite } from '@cedar-platform/testing';
import type {
  CICDPluginConfig,
  DeploymentResult,
  RollbackResult,
  CedarSchema,
  TestSuite,
} from '@cedar-platform/shared-types';
import * as fs from 'fs';
import * as path from 'path';

/**
 * Validate a Cedar policy file against syntax and schema.
 * Returns validation errors or success.
 */
export async function validatePolicy(
  policyFile: string,
  schemaFile: string
): Promise<{ valid: boolean; errors: string[] }> {
  const policyText = fs.readFileSync(policyFile, 'utf-8');
  const schema: CedarSchema = JSON.parse(fs.readFileSync(schemaFile, 'utf-8'));

  // Step 1: Parse syntax
  const parseResult = await parse(policyText);
  if (!parseResult.success) {
    return {
      valid: false,
      errors: (parseResult.errors || []).map(
        (e) => `Syntax error at line ${e.line}, column ${e.column}: ${e.message}`
      ),
    };
  }

  // Step 2: Validate against schema
  const validationResult = await validate(policyText, schema);
  if (!validationResult.valid) {
    return {
      valid: false,
      errors: (validationResult.errors || []).map((e) => e.message),
    };
  }

  return { valid: true, errors: [] };
}

/**
 * Run test suite against policies. Returns test results.
 * Blocks deployment if any test fails.
 */
export async function runTests(
  testDirectory: string,
  policies: string[],
  schema: CedarSchema
): Promise<{ passed: boolean; results: { passed: number; failed: number; errors: string[] } }> {
  // Load test cases from directory
  const testFiles = fs.readdirSync(testDirectory).filter((f) => f.endsWith('.json'));
  const testCases = testFiles.flatMap((file) => {
    const content = JSON.parse(fs.readFileSync(path.join(testDirectory, file), 'utf-8'));
    return Array.isArray(content) ? content : [content];
  });

  const suite: TestSuite = {
    name: 'CI/CD Test Suite',
    testCases,
    policies,
    schema,
  };

  const result = await runTestSuite(suite);

  return {
    passed: result.failed === 0 && result.errors === 0,
    results: {
      passed: result.passed,
      failed: result.failed,
      errors: result.results
        .filter((r) => !r.passed)
        .map((r) => `${r.name}: expected ${r.expectedDecision}, got ${r.actualDecision}`),
    },
  };
}

/**
 * Deploy a Cedar policy to AVP.
 * Records version and previous version for rollback.
 */
export async function deploy(
  policyText: string,
  config: CICDPluginConfig,
  existingPolicyId?: string
): Promise<DeploymentResult> {
  const client = new VerifiedPermissionsClient({ region: config.region });

  try {
    let previousVersion: string | undefined;

    if (existingPolicyId) {
      // Get current version before updating
      const getCommand = new GetPolicyCommand({
        policyStoreId: config.policyStoreId,
        policyId: existingPolicyId,
      });
      const existing = await client.send(getCommand);
      previousVersion = existingPolicyId;

      // Update existing policy
      const updateCommand = new UpdatePolicyCommand({
        policyStoreId: config.policyStoreId,
        policyId: existingPolicyId,
        definition: {
          static: {
            statement: policyText,
          },
        },
      });
      const result = await client.send(updateCommand);

      return {
        success: true,
        version: result.policyId || existingPolicyId,
        previousVersion,
      };
    } else {
      // Create new policy
      const createCommand = new CreatePolicyCommand({
        policyStoreId: config.policyStoreId,
        definition: {
          static: {
            statement: policyText,
          },
        },
      });
      const result = await client.send(createCommand);

      return {
        success: true,
        version: result.policyId || 'unknown',
      };
    }
  } catch (error) {
    return {
      success: false,
      version: '',
      errors: [error instanceof Error ? error.message : String(error)],
    };
  }
}

/**
 * Rollback to a previous policy version.
 */
export async function rollback(
  config: CICDPluginConfig,
  currentPolicyId: string,
  previousPolicyText: string
): Promise<RollbackResult> {
  const client = new VerifiedPermissionsClient({ region: config.region });

  try {
    const updateCommand = new UpdatePolicyCommand({
      policyStoreId: config.policyStoreId,
      policyId: currentPolicyId,
      definition: {
        static: {
          statement: previousPolicyText,
        },
      },
    });

    await client.send(updateCommand);

    return {
      success: true,
      restoredVersion: currentPolicyId,
      message: `Successfully rolled back policy ${currentPolicyId}`,
    };
  } catch (error) {
    return {
      success: false,
      restoredVersion: '',
      message: `Rollback failed: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

/**
 * Full CI/CD pipeline: validate → test → deploy.
 * Blocks at any stage on failure.
 */
export async function runPipeline(config: CICDPluginConfig): Promise<DeploymentResult> {
  const schemaText = fs.readFileSync(config.schemaFile, 'utf-8');
  const schema: CedarSchema = JSON.parse(schemaText);

  // Load all policy files
  const policyFiles = fs.readdirSync(config.policyDirectory).filter((f) => f.endsWith('.cedar'));
  const policies: string[] = policyFiles.map((f) =>
    fs.readFileSync(path.join(config.policyDirectory, f), 'utf-8')
  );

  // Step 1: Validate all policies
  for (const policyFile of policyFiles) {
    const fullPath = path.join(config.policyDirectory, policyFile);
    const result = await validatePolicy(fullPath, config.schemaFile);
    if (!result.valid) {
      return {
        success: false,
        version: '',
        errors: [`Validation failed for ${policyFile}: ${result.errors.join(', ')}`],
      };
    }
  }

  // Step 2: Run tests (if test directory configured)
  if (config.testDirectory) {
    const testResult = await runTests(config.testDirectory, policies, schema);
    if (!testResult.passed) {
      return {
        success: false,
        version: '',
        errors: [`Tests failed: ${testResult.results.errors.join(', ')}`],
      };
    }
  }

  // Step 3: Deploy each policy
  const deployedVersions: string[] = [];
  for (const policyText of policies) {
    const result = await deploy(policyText, config);
    if (!result.success) {
      // Rollback on failure if configured
      if (config.rollbackOnFailure) {
        console.error('Deployment failed, rollback not yet implemented for batch');
      }
      return result;
    }
    deployedVersions.push(result.version);
  }

  return {
    success: true,
    version: deployedVersions.join(','),
  };
}

export type { CICDPluginConfig, DeploymentResult, RollbackResult };
