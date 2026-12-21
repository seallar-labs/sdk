import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { decodeRlp, encodeRlp } from 'ethers';
import { secp256k1 } from '@noble/curves/secp256k1';
import { createSandboxSigningClient, SigningError, verifyCompleted } from '@seallar/sdk/signing';
import fixture from '../jvm/sdk/src/test/resources/withdrawal-example.json' with { type: 'json' };
import { parseObject } from '../node/validation.mjs';

const { request_id: requestId, key_id: keyId, original, registered_public_key_der: pin, receipt } = fixture;
const intent = { requestId, keyId, original };
const expires = () => Math.floor(Date.now() / 1000) + 300;
const proof = () => ({ expires_at: expires(), signatures: [{ approver_id: 'reviewer-A', signature: 'AQID' }] });

test('JVM signed example verifies with DER and raw secp256k1 signatures', () => {
  const verified = verifyCompleted(intent, receipt, pin);
  assert.equal(verified.transactionHash, receipt.data.evm.transaction_hash);
  assert.equal(verified.signedTransactionBase64, receipt.data.evm.signed_transaction);
  assert.equal(verified.nonce, 0n);
  const raw = structuredClone(receipt);
  raw.data.evm.intent.nonce = 0;
  raw.data.signature_format = 'RAW';
  const sig = secp256k1.Signature.fromDER(Buffer.from(receipt.data.signature, 'base64'));
  raw.data.signature = Buffer.from(sig.toCompactRawBytes()).toString('base64');
  assert.deepEqual(verifyCompleted(intent, raw, pin), verified);
});

test('completed receipt requires ID, key, original, digest, nonce, signature, signer and hash', () => {
  for (const field of ['request_id', 'key_id', 'status', 'public_key_der', 'algorithm', 'signature',
    'signature_format', 'evm.intent.nonce', 'evm.intent.raw', 'evm.signed_transaction',
    'evm.unsigned_transaction', 'evm.digest', 'evm.sender', 'evm.transaction_hash']) {
    const altered = structuredClone(receipt);
    const path = field.split('.');
    const key = path.pop();
    path.reduce((obj, prop) => obj[prop], altered.data)[key] = 'other';
    assert.throws(() => verifyCompleted(intent, altered, pin), { code: 'receipt_verification_failed' }, field);
  }
  // A substituted SPKI in both enrollment and data still cannot match the recovered signer.
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const other = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const changed = structuredClone(receipt);
  changed.data.public_key_der = other;
  assert.throws(() => verifyCompleted(intent, changed, other), { code: 'receipt_verification_failed' });
});

function change(index, value) {
  const fields = decodeRlp(Buffer.from(original, 'base64').subarray(1));
  fields[index] = typeof value === 'function' ? value(fields[index]) : value;
  return Buffer.from('02' + encodeRlp(fields).slice(2), 'hex').toString('base64');
}

test('rejects invalid transfers, unsafe IDs, expired approvals and duplicate approvers before I/O', async () => {
  const client = createSandboxSigningClient({ directory: '/unused-test-directory' });
  for (const bad of ['bad', original + '\n', receipt.data.evm.signed_transaction,
    change(0, '0x'), change(1, '0x00'), change(1, '0x010000000000000000'), change(2, '0xffffffff'),
    change(4, '0x'), change(4, '0x010000000000000000'), change(5, '0x' + '00'.repeat(20)),
    change(6, '0x01'), change(7, data => data.slice(0, 10) + '0'.repeat(64) + data.slice(74)),
    change(7, data => data.slice(0, 74) + '0'.repeat(64)), change(8, ['0x'])]) {
    await assert.rejects(client.challenge({ ...intent, original: bad }), { code: 'invalid_withdrawal' });
  }
  await assert.rejects(client.challenge({ ...intent, requestId: '../key' }), { code: 'invalid_withdrawal' });
  await assert.rejects(client.submit(intent, { ...proof(), expires_at: 1 }), { code: 'invalid_approval_expiry' });
  const duplicate = proof();
  duplicate.signatures.push(duplicate.signatures[0]);
  await assert.rejects(client.submit(intent, duplicate), { code: 'duplicate_approver' });
  await assert.rejects(client.submit(intent, { ...proof(), inlineKey: 'not accepted' }), { code: 'invalid_approval' });
  assert.throws(() => createSandboxSigningClient({ directory: 'relative' }), SigningError);
  assert.throws(() => createSandboxSigningClient({ directory: '/x', environment: 'production' }), SigningError);
});

test('strict JSON rejects duplicate fields, trailing input and excessive nesting', () => {
  for (const bad of ['{"data":1,"data":2}', '{"data":{"a":1,"\\u0061":2}}', '{}{}',
    '{"data":' + '['.repeat(24) + '0' + ']'.repeat(24) + '}']) {
    assert.throws(() => parseObject(bad), { code: 'invalid_json' });
  }
  const sample = { str: ':"\\:', list: [{ n: 1 }] };
  assert.deepEqual(parseObject(JSON.stringify(sample)), sample);
  assert.equal(parseObject('{"nonce":18446744073709551615}').nonce, '18446744073709551615');
});

// The helper has no network access or credentials. It consumes the actual bridge
// envelope and returns only explicitly selected fixture transcripts.
async function enrollment(t, mode = 'ok') {
  const directory = await mkdtemp(join(tmpdir(), 'seallar-node-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  for (const folder of ['pq', 'bin']) await mkdir(join(directory, folder), { mode: 0o700 });
  const files = {
    'secret.txt': 'fixture-secret', 'client-id.txt': 'client', 'public-key.base64': pin,
    'server.sha256': 'a'.repeat(64), 'client.sha256': 'b'.repeat(64),
    'case.json': JSON.stringify({ ...fixture, mode, expiry: expires() }),
  };
  for (const [name, data] of Object.entries(files)) {
    await writeFile(join(directory, name), data + '\n', { mode: 0o600 });
  }
  const helper = join(directory, 'bin', 'pq-transport');
  await writeFile(helper, '#!' + process.execPath + '\n' + `
    const fs = require('node:fs');
    const path = require('node:path');
    const dir = path.dirname(process.argv[2]);
    const f = JSON.parse(fs.readFileSync(path.join(dir, 'case.json')));
    const req = JSON.parse(fs.readFileSync(0));
    if (Object.keys(process.env).includes('SBX') || req.headers['X-Seallar-Environment'] !== 'sandbox') process.exit(1);
    const payload = Buffer.from(req.body, 'base64').toString();
    const calls = path.join(dir, 'calls');
    fs.appendFileSync(calls, req.method + ' ' + req.path + '\\n');
    const headers = { 'Content-Type': ['application/json'], 'X-Seallar-Environment': ['sandbox'] };
    const tls = { version: 'TLS 1.3', curve: 'X25519MLKEM768', alpn: 'http/1.1',
      server_key: 'ML-DSA-65', client_key: 'ML-DSA-65', verified_name: 'api.seallar.com' };
    let result;
    if (req.path === '/oauth/token') {
      result = { access_token: 'fixture-bearer', token_type: 'Bearer', expires_in: 300,
        scope: new URLSearchParams(payload).get('scope') };
      if (f.mode === 'excess-scope') result.scope = 'read sign';
      if (f.mode === 'weak-tls') tls.curve = 'X25519';
      if (f.mode === 'ambiguous-env') headers['x-seallar-environment'] = ['production'];
    } else if (req.path.startsWith('/v1/signing-keys/')) {
      result = { data: { ...f.receipt.data, approval_required: true, max_intent_bytes: 8192 } };
      if (f.mode === 'different-key') result.data.public_key_der = 'AQID';
    } else if (req.path === '/v1/approval-challenges') {
      result = { data: { protocol: 'seallar-sandbox/application-approval/v1',
        expires_at: f.expiry, digest_b64: f.receipt.data.evm.intent.digest } };
    } else if (req.path === '/v1/signing-requests') {
      if (f.mode === 'lost') { console.error('fixture-secret'); process.exit(1); }
      result = { data: { request_id: f.request_id, key_id: f.key_id, status: 'SUBMITTED' } };
    } else {
      result = f.receipt;
    }
    console.log(JSON.stringify({ headers, tls, status: 200, body: Buffer.from(JSON.stringify(result)).toString('base64') }));
  `, { mode: 0o700 });
  return {
    directory, client: createSandboxSigningClient({ directory }),
    calls: async () => (await readFile(join(directory, 'calls'), 'utf8')).trim().split('\n'),
  };
}

test('readKey, challenge, submit and status expose only bound results and no credentials', async t => {
  const { client, directory, calls } = await enrollment(t);
  assert.equal((await client.readKey(keyId)).publicKeyDerBase64, pin);
  assert.equal((await client.challenge(intent)).digestBase64, receipt.data.evm.intent.digest);
  const attempts = await Promise.allSettled([client.submit(intent, proof()), client.submit(intent, proof())]);
  assert.deepEqual(attempts.map(a => a.value?.status ?? a.reason.code).sort(), ['SUBMITTED', 'already_attempted']);
  const marker = createHash('sha256').update(requestId).digest('hex') + '.attempt';
  assert.equal(await readFile(join(directory, 'state', 'sandbox', marker), 'utf8'), requestId);
  assert.equal((await client.status(intent)).verified, true);
  assert.equal((await calls()).filter(line => line === 'POST /v1/signing-requests').length, 1);
  await chmod(join(directory, 'secret.txt'), 0o644);
  await assert.rejects(client.readKey(keyId), { code: 'insecure_secret' });
});

test('lost POST response triggers a single read and never replays the signature request', async t => {
  const { client, directory, calls } = await enrollment(t, 'lost');
  assert.equal((await client.submit(intent, proof())).verified, true);
  await assert.rejects(createSandboxSigningClient({ directory }).submit(intent, proof()), { code: 'already_attempted' });
  assert.deepEqual(await calls(), [
    'POST /oauth/token', 'GET /v1/signing-keys/' + keyId, 'POST /v1/signing-requests',
    'POST /oauth/token', 'GET /v1/signing-requests/' + requestId,
  ]);
});

test('sandbox client rejects TLS, scope, environment and key mismatches before signing', async t => {
  for (const mode of ['weak-tls', 'ambiguous-env', 'excess-scope', 'different-key']) {
    const { client, calls } = await enrollment(t, mode);
    await assert.rejects(client.readKey(keyId), error => {
      assert(error instanceof SigningError);
      assert.doesNotMatch(error.stack, /fixture-bearer|fixture-secret/);
      return true;
    });
    assert(!(await calls()).includes('POST /v1/signing-requests'));
  }
});
