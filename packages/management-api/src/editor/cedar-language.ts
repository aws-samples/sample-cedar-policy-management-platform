/**
 * Monaco Editor language definition for Cedar policy language.
 * Provides syntax highlighting, autocomplete, and validation integration.
 */

export const CEDAR_LANGUAGE_ID = 'cedar';

/**
 * Cedar language monarch tokenizer for Monaco Editor.
 */
export const cedarLanguageDefinition = {
  keywords: [
    'permit', 'forbid', 'when', 'unless', 'if', 'then', 'else',
    'true', 'false', 'in', 'has', 'like', 'is',
    'principal', 'action', 'resource', 'context',
  ],

  operators: [
    '==', '!=', '<', '>', '<=', '>=', '&&', '||', '!', '+', '-', '*',
    '.', '::', '?',
  ],

  symbols: /[=><!~?:&|+\-*\/\^%]+/,

  tokenizer: {
    root: [
      // Comments
      [/\/\/.*$/, 'comment'],
      [/\/\*/, 'comment', '@comment'],

      // Strings
      [/"([^"\\]|\\.)*$/, 'string.invalid'],
      [/"/, 'string', '@string'],

      // Keywords
      [/[a-zA-Z_]\w*/, {
        cases: {
          '@keywords': 'keyword',
          '@default': 'identifier',
        },
      }],

      // Entity references (Type::"id")
      [/[A-Z]\w*::/, 'type'],

      // Numbers
      [/\d+/, 'number'],

      // Operators
      [/@symbols/, {
        cases: {
          '@operators': 'operator',
          '@default': '',
        },
      }],

      // Delimiters
      [/[{}()\[\]]/, '@brackets'],
      [/[;,]/, 'delimiter'],
    ],

    comment: [
      [/[^\/*]+/, 'comment'],
      [/\*\//, 'comment', '@pop'],
      [/[\/*]/, 'comment'],
    ],

    string: [
      [/[^\\"]+/, 'string'],
      [/\\./, 'string.escape'],
      [/"/, 'string', '@pop'],
    ],
  },
};

/**
 * Cedar language configuration for Monaco Editor.
 */
export const cedarLanguageConfiguration = {
  comments: {
    lineComment: '//',
    blockComment: ['/*', '*/'] as [string, string],
  },
  brackets: [
    ['{', '}'] as [string, string],
    ['(', ')'] as [string, string],
    ['[', ']'] as [string, string],
  ],
  autoClosingPairs: [
    { open: '{', close: '}' },
    { open: '(', close: ')' },
    { open: '[', close: ']' },
    { open: '"', close: '"' },
  ],
  surroundingPairs: [
    { open: '{', close: '}' },
    { open: '(', close: ')' },
    { open: '[', close: ']' },
    { open: '"', close: '"' },
  ],
};

/**
 * Build autocomplete suggestions from a Cedar schema.
 */
export function buildAutocompleteSuggestions(schema: {
  namespace: string;
  entityTypes: Record<string, unknown>;
  actions: Record<string, unknown>;
}): Array<{ label: string; kind: string; detail: string }> {
  const suggestions: Array<{ label: string; kind: string; detail: string }> = [];

  // Entity types
  for (const entityType of Object.keys(schema.entityTypes)) {
    suggestions.push({
      label: `${schema.namespace}::${entityType}`,
      kind: 'Class',
      detail: `Entity type: ${entityType}`,
    });
  }

  // Actions
  for (const action of Object.keys(schema.actions)) {
    suggestions.push({
      label: `Action::"${action}"`,
      kind: 'Function',
      detail: `Action: ${action}`,
    });
  }

  // Add Cedar keywords
  for (const keyword of cedarLanguageDefinition.keywords) {
    suggestions.push({
      label: keyword,
      kind: 'Keyword',
      detail: 'Cedar keyword',
    });
  }

  return suggestions;
}
