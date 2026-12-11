declare module 'fengari-web' {
  export const lua: any;
  export const lauxlib: any;
  export const lualib: any;
  export const interop: any;
  export function to_luastring(str: string): Uint8Array;
  export function to_jsstring(bytes: Uint8Array): string;
}

declare module 'luaparse' {
  export interface ParseOptions {
    wait?: boolean;
    comments?: boolean;
    scope?: boolean;
    locations?: boolean;
    ranges?: boolean;
    extendedIdentifiers?: boolean;
    luaVersion?: '5.1' | '5.2' | '5.3' | 'LuaJIT';
  }

  export interface BaseNode {
    type: string;
    range?: [number, number];
    loc?: unknown;
  }

  export interface Identifier extends BaseNode {
    type: 'Identifier';
    name: string;
  }

  export interface NumericLiteral extends BaseNode {
    type: 'NumericLiteral';
    value: number;
    raw: string;
  }

  export interface BooleanLiteral extends BaseNode {
    type: 'BooleanLiteral';
    value: boolean;
    raw: string;
  }

  export interface BinaryExpression extends BaseNode {
    type: 'BinaryExpression';
    operator: string;
    left: Expression;
    right: Expression;
  }

  export interface IndexExpression extends BaseNode {
    type: 'IndexExpression';
    base: Expression;
    index: Expression;
  }

  export interface OtherExpression extends BaseNode {
    type:
      | 'StringLiteral'
      | 'NilLiteral'
      | 'VarargLiteral'
      | 'UnaryExpression'
      | 'LogicalExpression'
      | 'MemberExpression'
      | 'CallExpression'
      | 'TableCallExpression'
      | 'StringCallExpression'
      | 'TableConstructorExpression'
      | 'FunctionDeclaration';
    [key: string]: unknown;
  }

  export type Expression =
    | Identifier
    | NumericLiteral
    | BooleanLiteral
    | BinaryExpression
    | IndexExpression
    | OtherExpression;

  export interface IfClause extends BaseNode {
    type: 'IfClause' | 'ElseifClause';
    condition: Expression;
    body: Statement[];
  }

  export interface ElseClause extends BaseNode {
    type: 'ElseClause';
    body: Statement[];
  }

  export interface IfStatement extends BaseNode {
    type: 'IfStatement';
    clauses: (IfClause | ElseClause)[];
  }

  export interface WhileStatement extends BaseNode {
    type: 'WhileStatement';
    condition: Expression;
    body: Statement[];
  }

  export interface LocalStatement extends BaseNode {
    type: 'LocalStatement';
    variables: Identifier[];
    init: Expression[];
  }

  export interface AssignmentStatement extends BaseNode {
    type: 'AssignmentStatement';
    variables: Expression[];
    init: Expression[];
  }

  export interface FunctionDeclaration extends BaseNode {
    type: 'FunctionDeclaration';
    identifier: Identifier | Expression | null;
    isLocal: boolean;
    parameters: Expression[];
    body: Statement[];
  }

  export interface OtherStatement extends BaseNode {
    type:
      | 'BreakStatement'
      | 'ReturnStatement'
      | 'DoStatement'
      | 'RepeatStatement'
      | 'ForNumericStatement'
      | 'ForGenericStatement'
      | 'CallStatement'
      | 'LabelStatement'
      | 'GotoStatement';
    [key: string]: unknown;
  }

  export type Statement =
    | IfStatement
    | WhileStatement
    | LocalStatement
    | AssignmentStatement
    | FunctionDeclaration
    | OtherStatement;

  export interface Chunk extends BaseNode {
    type: 'Chunk';
    body: Statement[];
  }

  export function parse(code: string, options?: ParseOptions): Chunk;
}
