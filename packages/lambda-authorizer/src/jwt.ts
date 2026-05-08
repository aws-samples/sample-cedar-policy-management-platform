import type { APIGatewayAuthorizerEvent } from './index';

/**
 * Extract JWT token from the Authorization header.
 * Supports both TOKEN type (authorizationToken field) and REQUEST type (headers).
 * Returns null if token is missing or malformed.
 */
export function extractToken(event: APIGatewayAuthorizerEvent): string | null {
  let rawToken: string | undefined;

  if (event.type === 'TOKEN') {
    rawToken = event.authorizationToken;
  } else if (event.type === 'REQUEST') {
    // Look in headers (case-insensitive)
    const headers = event.headers || {};
    rawToken =
      headers['Authorization'] ||
      headers['authorization'] ||
      headers['AUTHORIZATION'];
  }

  if (!rawToken) {
    return null;
  }

  // Strip "Bearer " prefix if present
  const token = rawToken.startsWith('Bearer ')
    ? rawToken.slice(7)
    : rawToken;

  // Basic JWT format validation: must have 3 dot-separated parts
  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }

  // Validate each part is non-empty and looks like base64url
  const base64urlRegex = /^[A-Za-z0-9_-]+$/;
  for (const part of parts) {
    if (!part || !base64urlRegex.test(part)) {
      return null;
    }
  }

  return token;
}
