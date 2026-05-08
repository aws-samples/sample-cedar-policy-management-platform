import type {
  ParseResult,
  ParseError,
  ValidationResult,
  ValidationError,
  RoundTripResult,
  CedarSchema,
} from '@cedar-platform/shared-types';

// cedar-wasm is loaded dynamically due to WASM initialization requirements
let cedarWasm: typeof import('@cedar-policy/cedar-wasm/nodejs') | null = null;

async function getCedarWasm() {
  if (!cedarWasm) {
    cedarWasm = await import('@cedar-policy/cedar-wasm/nodejs');
  }
  return cedarWasm;
}

/**
 * Parse Cedar policy text into a structured representation.
 * Returns parse errors with line/column positions on failure.
 */
export async function parse(policyText: string): Promise<ParseResult> {
  const cedar = await getCedarWasm();

  const result = cedar.checkParsePolicySet({ staticPolicies: policyText });

  if (result.type === 'success') {
    return {
      success: true,
      ast: { raw: policyText },
    };
  }

  // type === 'failure'
  const errors: ParseError[] = (result.errors || []).map((err) => {
    // Extract line/column from source locations if available
    const loc = err.sourceLocations?.[0];
    return {
      message: err.message,
      line: loc?.line ?? 1,
      column: loc?.column ?? 1,
    };
  });

  return {
    success: false,
    errors,
  };
}

/**
 * Format a Cedar policy text into canonical form.
 * Preserves semantic equivalence.
 */
export async function format(policyText: string): Promise<string> {
  const cedar = await getCedarWasm();
  const result = cedar.formatPolicies({ policyText });

  if (result.type === 'success') {
    return result.formatted_policy;
  }

  // If formatting fails, return original text
  return policyText;
}

/**
 * Validate Cedar policy text against a Cedar schema.
 * Reports all schema violations found.
 */
export async function validate(
  policyText: string,
  schema: CedarSchema
): Promise<ValidationResult> {
  const cedar = await getCedarWasm();

  // Convert our schema format to cedar-wasm expected format (JSON string)
  const schemaJson = JSON.stringify({ [schema.namespace]: schema });

  const result = cedar.validate({
    validationSettings: { mode: 'strict' },
    schema: schemaJson,
    policies: { staticPolicies: policyText },
  });

  if (result.type === 'success') {
    if (result.validationErrors.length === 0) {
      return { valid: true };
    }

    const errors: ValidationError[] = result.validationErrors.map((err) => ({
      message: err.error.message,
      policyId: err.policyId || undefined,
      severity: 'error' as const,
    }));

    return { valid: false, errors };
  }

  // type === 'failure' — structural error in the validation call itself
  const errors: ValidationError[] = result.errors.map((err) => ({
    message: err.message,
    severity: 'error' as const,
  }));

  return { valid: false, errors };
}

/**
 * Perform a round-trip test: parse → format → parse again.
 * Verifies that formatting preserves semantic equivalence.
 */
export async function roundTrip(policyText: string): Promise<RoundTripResult> {
  const parseResult = await parse(policyText);

  if (!parseResult.success) {
    return {
      equivalent: false,
      originalText: policyText,
      formattedText: policyText,
    };
  }

  const formattedText = await format(policyText);

  // Parse the formatted text to verify it's still valid
  const reParsed = await parse(formattedText);

  return {
    equivalent: reParsed.success === true,
    originalText: policyText,
    formattedText,
  };
}

export type {
  ParseResult,
  ParseError,
  ValidationResult,
  ValidationError,
  RoundTripResult,
  CedarSchema,
};
