export class SigningError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, status?: number);
}

export interface WithdrawalIntent {
  readonly requestId: string;
  readonly keyId: string;
  /** Exact canonical unsigned type-2 ERC-20 transaction in standard Base64. */
  readonly original: string;
}

export interface ApprovalProof {
  readonly expires_at: number;
  readonly signatures: readonly { readonly approver_id: string; readonly signature: string }[];
}

export interface ApprovalChallenge {
  readonly requestId: string;
  readonly keyId: string;
  readonly protocol: 'seallar-sandbox/application-approval/v1';
  readonly expiresAt: number;
  readonly digestBase64: string;
}

export interface KeyDescriptor {
  readonly keyId: string;
  readonly publicKeyDerBase64: string;
  readonly approvalRequired: true;
  readonly algorithm: 'NONE_WITH_ECDSA';
  readonly signatureFormat: 'DER' | 'RAW';
  readonly maxIntentBytes: number;
}

export interface VerifiedWithdrawal {
  readonly requestId: string;
  readonly keyId: string;
  readonly status: 'COMPLETED';
  readonly verified: true;
  readonly nonce: bigint;
  readonly sender: string;
  readonly transactionHash: string;
  readonly signedTransactionBase64: string;
}

export type SigningResult = VerifiedWithdrawal | {
  readonly requestId: string;
  readonly keyId: string;
  readonly status: 'RESERVED' | 'SUBMITTED' | 'UNKNOWN' | 'FAILED';
  readonly verified: false;
};

export interface SandboxSigningClient {
  readKey(keyId: string): Promise<KeyDescriptor>;
  challenge(intent: WithdrawalIntent): Promise<ApprovalChallenge>;
  /** One durable attempt per ID in this tenant directory. Reconcile exclusively via status. */
  submit(intent: WithdrawalIntent, proof: ApprovalProof): Promise<SigningResult>;
  status(intent: WithdrawalIntent): Promise<SigningResult>;
}

export function createSandboxSigningClient(options: { directory: string; binDirectory?: string }): SandboxSigningClient;
/** Verify a saved API response envelope against your original input and independent SPKI pin. */
export function verifyCompleted(
  intent: WithdrawalIntent,
  receipt: unknown,
  trustedPublicKeyDerBase64: string,
): VerifiedWithdrawal;
