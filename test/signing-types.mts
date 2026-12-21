import {
  createSandboxSigningClient, verifyCompleted, type WithdrawalIntent, type ApprovalProof,
} from '@seallar/sdk/signing';

declare const intent: WithdrawalIntent;
declare const approval: ApprovalProof;
declare const receipt: unknown;
const client = createSandboxSigningClient({ directory: '/enrollment' });
const key = await client.readKey(intent.keyId);
const proof = await client.challenge(intent);
const digest: string = proof.digestBase64;
const submitted = await client.submit(intent, approval);
if (submitted.verified) {
  const hash: string = submitted.transactionHash;
  const nonce: bigint = submitted.nonce;
}
const reply = await client.status(intent);
if (reply.status !== 'COMPLETED') {
  // @ts-expect-error No signed transaction is exposed until independent receipt verification.
  reply.signedTransactionBase64;
}
verifyCompleted(intent, receipt, key.publicKeyDerBase64);
// @ts-expect-error Enrolled signing cannot be redirected to another API.
createSandboxSigningClient({ directory: '/enrollment', url: 'https://example.invalid/' });
// @ts-expect-error An external approval is required.
client.submit(intent);
