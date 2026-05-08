import type { AuthorizationContext, EntityRef } from '@cedar-platform/shared-types';
import type { APIGatewayAuthorizerEvent } from './index';

/**
 * Maps HTTP requests to Cedar authorization context.
 * Derives principal from JWT sub, action from HTTP method+path, resource from path.
 */
export class RequestMapper {
  /**
   * Map an API Gateway authorizer event to a Cedar AuthorizationContext.
   */
  mapRequest(
    event: APIGatewayAuthorizerEvent,
    decodedToken: Record<string, unknown>
  ): AuthorizationContext {
    const principal = this.derivePrincipal(decodedToken);
    const action = this.deriveAction(event);
    const resource = this.deriveResource(event);
    const context = this.buildContext(event, decodedToken);

    return { principal, action, resource, context };
  }

  /**
   * Derive Cedar principal from JWT token claims.
   */
  private derivePrincipal(decodedToken: Record<string, unknown>): EntityRef {
    const sub = (decodedToken.sub as string) || 'anonymous';
    return {
      type: 'User',
      id: sub,
    };
  }

  /**
   * Derive Cedar action from HTTP method and path.
   * Format: "Action::<METHOD> <path>"
   */
  private deriveAction(event: APIGatewayAuthorizerEvent): EntityRef {
    let method = 'GET';
    let path = '/';

    if (event.type === 'REQUEST') {
      method = event.httpMethod || event.requestContext?.httpMethod || 'GET';
      path = event.path || event.requestContext?.resourcePath || '/';
    } else {
      // For TOKEN type, extract from methodArn
      const arnParts = event.methodArn.split(':');
      if (arnParts.length >= 6) {
        const resourcePart = arnParts[5]; // apiId/stage/method/resource
        const segments = resourcePart.split('/');
        if (segments.length >= 3) {
          method = segments[2] || 'GET';
          path = '/' + segments.slice(3).join('/');
        }
      }
    }

    return {
      type: 'Action',
      id: `${method} ${path}`,
    };
  }

  /**
   * Derive Cedar resource from the request path.
   */
  private deriveResource(event: APIGatewayAuthorizerEvent): EntityRef {
    let path = '/';

    if (event.type === 'REQUEST') {
      path = event.resource || event.path || '/';
    } else {
      const arnParts = event.methodArn.split(':');
      if (arnParts.length >= 6) {
        const resourcePart = arnParts[5];
        const segments = resourcePart.split('/');
        if (segments.length >= 4) {
          path = '/' + segments.slice(3).join('/');
        }
      }
    }

    return {
      type: 'Resource',
      id: path,
    };
  }

  /**
   * Build additional context from request and token claims.
   */
  private buildContext(
    event: APIGatewayAuthorizerEvent,
    decodedToken: Record<string, unknown>
  ): Record<string, unknown> {
    const context: Record<string, unknown> = {};

    // Include tenant ID if present in token
    if (decodedToken['custom:tenantId']) {
      context.tenantId = decodedToken['custom:tenantId'];
    }

    // Include roles if present
    if (decodedToken['custom:roles']) {
      context.roles = decodedToken['custom:roles'];
    }

    // Include source IP if available
    if (event.type === 'REQUEST' && event.requestContext) {
      context.sourceIp = (event.requestContext as Record<string, unknown>).identity;
    }

    return context;
  }
}
