import { readText } from './files.mjs';
import { createSandboxSigningClient } from './signing.mjs';
import { parseObject } from './validation.mjs';

const usage = `Usage (set SBX to your absolute sandbox enrollment directory):
  node node/sandbox.mjs challenge REQUEST_ID KEY_ID ORIGINAL_FILE
  node node/sandbox.mjs submit    REQUEST_ID KEY_ID ORIGINAL_FILE APPROVAL_FILE
  node node/sandbox.mjs status    REQUEST_ID KEY_ID ORIGINAL_FILE
`;

async function main(args) {
  const [command, requestId, keyId, tx, proof] = args;
  if (command === '--help' && args.length === 1) {
    process.stdout.write(usage);
    return 0;
  }
  if (!(command === 'submit' ? args.length === 5 :
    ['challenge', 'status'].includes(command) && args.length === 4)) {
    process.stderr.write(usage);
    return 2;
  }
  try {
    const client = createSandboxSigningClient({ directory: process.env.SBX, binDirectory: process.env.SEALLAR_SANDBOX_BIN });
    const intent = { requestId, keyId, original: await readText(tx, 16_384) };
    if (command === 'challenge') {
      const reply = await client.challenge(intent);
      console.log('request_id=' + requestId);
      console.log('key_id=' + keyId);
      console.log('protocol=' + reply.protocol);
      console.log('expires_at=' + reply.expiresAt);
      console.log('digest_b64=' + reply.digestBase64);
      return 0;
    }
    const result = command === 'submit'
      ? await client.submit(intent, parseObject(await readText(proof, 540_000)))
      : await client.status(intent);
    console.log('request_id=' + requestId);
    console.log('status=' + result.status);
    if (result.verified) {
      console.log('verified=true');
      console.log('transaction_hash=' + result.transactionHash);
      return 0;
    }
    if (result.status === 'FAILED') return 1;
    console.log('next=status');
    return 3;
  } catch (error) {
    if (['status_unresolved', 'already_attempted'].includes(error.code)) {
      console.error('Outcome unresolved or already attempted. Run status with the original request ID.');
      return 3;
    }
    console.error('Sandbox operation failed. Check enrollment, input and receipt. Reconcile attempts using status only.');
    return 1;
  }
}

process.exitCode = await main(process.argv.slice(2));
