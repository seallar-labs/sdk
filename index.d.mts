export type Role = 'mandate' | 'risk' | 'operations';
type Selection =
  | { domain: 'shopping'; target: 'demo-sports-shop' | 'demo-marketplace'; action: 'purchase' }
  | { domain: 'travel'; target: 'seoul-hotel' | 'busan-hotel'; action: 'refundable' | 'non_refundable' }
  | { domain: 'document'; target: 'project-brief' | 'team-report'; action: 'view' | 'share_external' }
  | { domain: 'email'; target: 'team-inbox' | 'partner-inbox'; action: 'draft' | 'send' }
  | { domain: 'transfer'; target: 'treasury-wallet' | 'partner-wallet'; action: 'transfer' }
  | { domain: 'subscription'; target: 'demo-studio' | 'demo-music'; action: 'one_month' | 'auto_renew' };
export type Policy = Selection & {
  budget_minor: number; auto_limit_minor: number; max_uses: number; ttl_seconds: number;
};
export type Grant = Policy & {
  mode: 'sandbox'; currency: 'DemoUSD'; delegation_id: string;
  status: 'ACTIVE' | 'EXPIRED' | 'REVOKED'; remaining_minor: number; remaining_uses: number;
  created_at: number; expires_at: number; revoked_at: number | null;
};
export interface Draft {
  target: Policy['target']; action: Policy['action']; amount_minor: number;
}
export interface Proposal extends Draft { request_id: string }
export type Denial = 'target_not_allowed' | 'action_not_allowed' | 'uses_exhausted' | 'budget_exceeded';
export type Preview = { mode: 'sandbox'; preview: true } & (
  | { status: 'PENDING_APPROVAL'; required_approvals: 2; reason: null }
  | { status: 'APPROVED'; required_approvals: 0; reason: null }
  | { status: 'DENIED'; required_approvals: 0; reason: Denial }
);
export interface Receipt {
  receipt_id: string; executed_at: number; remaining_minor: number; remaining_uses: number; sha256: string;
}
export type Execution = Proposal & {
  mode: 'sandbox'; currency: 'DemoUSD'; domain: Policy['domain']; delegation_id: string;
  created_at: number; approvals: Role[]; required_approvals: 0 | 2;
} & (
  | { status: 'COMPLETED'; receipt: Receipt; reason: null }
  | { status: 'PENDING_APPROVAL' | 'APPROVED'; receipt: null; reason: null }
  | { status: 'DENIED'; receipt: null; reason: Denial }
);
export interface Reader {
  policy(): Promise<Grant>;
  get(id: string): Promise<Execution>;
  receipt(id: string): Promise<Receipt>;
  history(): Promise<{ grant: Grant; executions: Execution[] }>;
}
export interface Owner extends Reader {
  approve(id: string, role: Role): Promise<Execution>;
  revoke(): Promise<Grant>;
}
export interface Agent extends Reader {
  propose(proposal: Proposal): Promise<Execution>;
  execute(id: string): Promise<Execution>;
}
export interface Session { readonly grant: Grant; readonly owner: Owner; readonly agent: Agent }
export const DEFAULT_URL: 'https://api.seallar.com/v1';
export interface SandboxClient {
  preview(policy: Policy, draft: Draft): Promise<Preview>;
  createDelegation(policy: Policy): Promise<Session>;
}
export interface Options {
  environment: 'sandbox';
  /** Optional transport for tests. The SDK always targets the hosted sandbox. */
  fetch?: typeof globalThis.fetch;
}
export function createClient(options: Options): SandboxClient;
export function requestId(): string;
export function verifyReceipt(item: unknown): boolean;
export class SandboxError extends Error {
  constructor(code: string, status?: number, uncertain?: boolean, id?: string);
  readonly code: string;
  readonly status: number;
  readonly uncertain: boolean;
  readonly requestId?: string;
}
