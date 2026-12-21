import { isAbsolute, resolve } from 'node:path';
import { checkDirectory, journal } from './files.mjs';
import { session } from './transport.mjs';
import { base64, check, id, record, SigningError } from './validation.mjs';
import { verifyCompleted, withdrawal } from './withdrawal.mjs';

export { SigningError, verifyCompleted };

const requests = '/v1/signing-requests';
const now = () => Math.floor(Date.now() / 1000);

async function guarded(fn) {
  try {
    return await fn();
  } catch (error) {
    if (error instanceof SigningError) throw error;
    throw new SigningError('invalid_configuration');
  }
}

function approvalProof(input) {
  check(record(input) && Object.keys(input).length === 2, 'invalid_approval');
  const { expires_at, signatures } = input;
  check(Number.isSafeInteger(expires_at) && expires_at > now(), 'invalid_approval_expiry');
  check(Array.isArray(signatures) && signatures.length > 0 && signatures.length <= 8, 'invalid_approval');
  const seen = new Set();
  const copy = [];
  for (const item of signatures) {
    check(record(item) && Object.keys(item).length === 2, 'invalid_approval');
    const { approver_id, signature } = item;
    check(!seen.has(id(approver_id)), 'duplicate_approver');
    seen.add(approver_id);
    base64(signature, 66476, 'invalid_approval');
    copy.push({ approver_id, signature });
  }
  return { expires_at, signatures: copy };
}

async function readKey(auth, keyId, original) {
  const data = await auth.call('/v1/signing-keys/' + keyId);
  const { algorithm, signature_format: signatureFormat, max_intent_bytes: maxIntentBytes } = data;
  check(data.key_id === keyId && data.public_key_der === auth.trusted && data.approval_required === true &&
    algorithm === 'NONE_WITH_ECDSA' && ['RAW', 'DER'].includes(signatureFormat) &&
    Number.isInteger(maxIntentBytes) && maxIntentBytes > 0 && maxIntentBytes <= 8192, 'wrong_enrollment');
  if (original) check(Buffer.byteLength(original, 'base64') <= maxIntentBytes, 'intent_too_large');
  return Object.freeze({ keyId, publicKeyDerBase64: auth.trusted, approvalRequired: true,
    algorithm, signatureFormat, maxIntentBytes });
}

function result(intent, data, trusted) {
  const { requestId, keyId } = intent;
  check(data.request_id === requestId && data.key_id === keyId, 'mismatched_operation');
  const { status } = data;
  if (status === 'COMPLETED') return verifyCompleted(intent, { data }, trusted);
  check(['SUBMITTED', 'RESERVED', 'UNKNOWN', 'FAILED'].includes(status));
  return Object.freeze({ requestId, keyId, status, verified: false });
}

async function lookup(profile, intent, priorKey) {
  try {
    const auth = await session(profile, 'read');
    if (priorKey) check(priorKey === auth.trusted, 'wrong_enrollment');
    return result(intent, await auth.call(requests + '/' + intent.requestId), auth.trusted);
  } catch (error) {
    if (error.status === 404 || error.status >= 500 || error.code === 'transport_failure') {
      throw new SigningError('status_unresolved');
    }
    throw error;
  }
}

/** Enrolled sandbox only. One directory per tenant, shared by all SDKs on this host. */
export function createSandboxSigningClient(options) {
  check(record(options) && Object.keys(options).every(k => ['directory', 'binDirectory'].includes(k)),
    'invalid_configuration');
  const { directory: root, binDirectory } = options;
  check(typeof root === 'string' && isAbsolute(root) &&
    (binDirectory === undefined || (typeof binDirectory === 'string' && isAbsolute(binDirectory))),
    'invalid_configuration');
  const directory = resolve(root);
  const profile = { directory, bin: binDirectory === undefined ? resolve(root, 'bin') : resolve(binDirectory) };
  return Object.freeze({
    readKey(keyId) {
      return guarded(async () => {
        id(keyId);
        return readKey(await session(profile, 'read'), keyId);
      });
    },

    challenge(input) {
      return guarded(async () => {
        const { requestId, keyId, original } = withdrawal(input);
        const auth = await session(profile, 'read sign');
        await readKey(auth, keyId, original);
        const data = await auth.call('/v1/approval-challenges', {
          request_id: requestId, key_id: keyId, intent: original,
        });
        const { protocol, expires_at: expiresAt, digest_b64: digestBase64 } = data;
        check(protocol === 'seallar-sandbox/application-approval/v1' &&
          Number.isSafeInteger(expiresAt) && expiresAt > now() && base64(digestBase64, 44).length === 32,
          'invalid_challenge');
        return Object.freeze({ requestId, keyId, protocol, expiresAt, digestBase64 });
      });
    },

    submit(input, proof) {
      return guarded(async () => {
        const intent = withdrawal(input);
        const { requestId, keyId, original } = intent;
        const approval = approvalProof(proof);
        await checkDirectory(directory);
        const recordAttempt = await journal(directory, requestId);
        const auth = await session(profile, 'read sign');
        await readKey(auth, keyId, original);
        check(approval.expires_at > now(), 'approval_expired');
        await recordAttempt();
        check(approval.expires_at > now(), 'approval_expired');
        let data;
        try {
          data = await auth.call(requests, {
            target: { kind: 'key', id: keyId }, action: 'sign',
            intent: { request_id: requestId, original, approval },
          });
        } catch (error) {
          const lost = error.code === 'transport_failure' || error.code === 'uncertain' ||
            error.code === 'invalid_json' || error.status >= 500 || error.status === 409;
          if (!lost) throw error;
          // A lost write can only be reconciled by a read with the same ID.
          try {
            return await lookup(profile, intent, auth.trusted);
          } catch (failure) {
            if (failure instanceof SigningError && failure.code !== 'request_failed') throw failure;
            throw new SigningError('status_unresolved');
          }
        }
        return result(intent, data, auth.trusted);
      });
    },

    status(input) {
      return guarded(() => lookup(profile, withdrawal(input)));
    },
  });
}
