import type {
  TestCase,
  TestResult,
  TestSuite,
  TestSuiteResult,
  CedarSchema,
  EntityRef,
  Entity,
} from '@cedar-platform/shared-types';

// cedar-wasm loaded dynamically
let cedarWasm: typeof import('@cedar-policy/cedar-wasm/nodejs') | null = null;

async function getCedarWasm() {
  if (!cedarWasm) {
    cedarWasm = await import('@cedar-policy/cedar-wasm/nodejs');
  }
  return cedarWasm;
}

/**
 * Run a single test case against a set of Cedar policies.
 * Evaluates the authorization decision locally using cedar-wasm.
 */
export async function runTestCase(
  testCase: TestCase,
  policies: string[],
  schema: CedarSchema
): Promise<TestResult> {
  const startTime = performance.now();
  const cedar = await getCedarWasm();

  try {
    // Combine all policies into a single policy set
    const policyText = policies.join('\n');

    // Build entities for the authorization request
    const entities = buildEntities(testCase);

    // Build context (must be Record<string, CedarValueJson>)
    const context: Record<string, unknown> = {};
    if (testCase.context) {
      for (const [key, value] of Object.entries(testCase.context)) {
        context[key] = value;
      }
    }

    // Call cedar-wasm isAuthorized
    const response = cedar.isAuthorized({
      principal: toEntityUid(testCase.principal),
      action: toEntityUid(testCase.action),
      resource: toEntityUid(testCase.resource),
      context: context as any,
      policies: { staticPolicies: policyText },
      entities: entities as any,
    });

    const duration = performance.now() - startTime;

    if (response.type === 'success') {
      const actualDecision = response.response.decision === 'allow' ? 'Allow' : 'Deny';
      const determiningPolicies = response.response.diagnostics.reason;

      return {
        name: testCase.name,
        passed: actualDecision === testCase.expectedDecision,
        expectedDecision: testCase.expectedDecision,
        actualDecision,
        determiningPolicies,
        duration,
      };
    }

    // type === 'failure'
    const errors = response.errors.map((e) => e.message);

    return {
      name: testCase.name,
      passed: false,
      expectedDecision: testCase.expectedDecision,
      actualDecision: 'Deny',
      errors,
      duration,
    };
  } catch (error) {
    const duration = performance.now() - startTime;
    const errorMessage = error instanceof Error ? error.message : String(error);

    return {
      name: testCase.name,
      passed: false,
      expectedDecision: testCase.expectedDecision,
      actualDecision: 'Deny',
      errors: [errorMessage],
      duration,
    };
  }
}

/**
 * Run a full test suite, executing all test cases and aggregating results.
 * Supports batch execution of up to 1000 test cases.
 */
export async function runTestSuite(suite: TestSuite): Promise<TestSuiteResult> {
  const startTime = performance.now();
  const results: TestResult[] = [];
  let passed = 0;
  let failed = 0;
  let errors = 0;

  for (const testCase of suite.testCases) {
    const result = await runTestCase(testCase, suite.policies, suite.schema);
    results.push(result);

    if (result.errors && result.errors.length > 0) {
      errors++;
    } else if (result.passed) {
      passed++;
    } else {
      failed++;
    }
  }

  const duration = performance.now() - startTime;

  return {
    total: suite.testCases.length,
    passed,
    failed,
    errors,
    results,
    duration,
  };
}

// --- Helper Functions ---

function toEntityUid(ref: EntityRef): { __entity: { type: string; id: string } } {
  return { __entity: { type: ref.type, id: ref.id } };
}

function buildEntities(testCase: TestCase): Array<{
  uid: { __entity: { type: string; id: string } };
  attrs: Record<string, unknown>;
  parents: Array<{ __entity: { type: string; id: string } }>;
}> {
  if (!testCase.entities || testCase.entities.length === 0) {
    return [];
  }

  return testCase.entities.map((entity: Entity) => ({
    uid: toEntityUid(entity.uid),
    attrs: entity.attrs as Record<string, any>,
    parents: entity.parents.map(toEntityUid),
  })) as any;
}

export type {
  TestCase,
  TestResult,
  TestSuite,
  TestSuiteResult,
  CedarSchema,
  EntityRef,
  Entity,
};
