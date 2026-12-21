import { createPublicKey } from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1';
import { computeAddress, decodeRlp, encodeRlp, hexlify, keccak256, SigningKey } from 'ethers';
import { base64, check, id, SigningError } from './validation.mjs';

export function decodeKey(pin) {
  try {
    const der = base64(pin, 512);
    const spki = { format: 'der', type: 'spki' };
    const key = createPublicKey({ ...spki, key: der });
    check(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'secp256k1');
    check(der.equals(key.export(spki)));
    const { x, y } = key.export({ format: 'jwk' });
    return hexlify(Buffer.concat([Buffer.of(4), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]));
  } catch {
    throw new SigningError('invalid_enrolled_key');
  }
}

function scalar(hex) {
  check(typeof hex === 'string' && hex.length <= 66 && !hex.startsWith('0x00'));
  return hex === '0x' ? 0n : BigInt(hex);
}

function encode(fields) {
  return '0x02' + encodeRlp(fields).slice(2);
}

function envelope(original, signed) {
  const bytes = base64(original, signed ? 11032 : 10924);
  check(bytes.length <= (signed ? 8272 : 8192) && bytes[0] === 2);
  const fields = decodeRlp(bytes.subarray(1));
  check(Array.isArray(fields) && fields.length === (signed ? 12 : 9) && encode(fields) === hexlify(bytes));
  check(Array.isArray(fields[8]) && fields[8].length === 0);
  const [chain, nonce, priority, cap, gas, token, value, data] = fields;
  check(scalar(chain) > 0n && scalar(nonce) < (1n << 64n) && scalar(priority) <= scalar(cap));
  check(scalar(gas) > 0n && gas.length <= 18 && scalar(value) === 0n);
  check(typeof token === 'string' && token.length === 42 && BigInt(token) !== 0n);
  check(typeof data === 'string' && /^0xa9059cbb0{24}[0-9a-f]{104}$/.test(data));
  check(BigInt('0x' + data.slice(34, 74)) !== 0n && BigInt('0x' + data.slice(74)) !== 0n);
  return fields;
}

// Copy primitive fields before the first await so a caller cannot change them mid-request.
export function withdrawal(input) {
  try {
    const { requestId, keyId, original } = input;
    envelope(original, false);
    return { requestId: id(requestId), keyId: id(keyId), original };
  } catch {
    throw new SigningError('invalid_withdrawal');
  }
}

function signature(data) {
  const bytes = base64(data.signature, 104);
  if (data.signature_format === 'RAW') return secp256k1.Signature.fromCompact(bytes);
  check(data.signature_format === 'DER');
  const sig = secp256k1.Signature.fromDER(bytes);
  check(bytes.equals(sig.toDERRawBytes()));
  return sig;
}

// Only the locally retained original and the independently provisioned SPKI
// are trusted. Reconstruct both hashes from bytes and recover the exact signer.
export function verifyCompleted(input, receipt, trustedPublicKeyDerBase64) {
  const { requestId, keyId, original } = withdrawal(input);
  const expected = decodeKey(trustedPublicKeyDerBase64);
  try {
    const data = receipt.data;
    check(data.status === 'COMPLETED' && data.request_id === requestId && data.key_id === keyId);
    check(data.algorithm === 'NONE_WITH_ECDSA' && data.public_key_der === trustedPublicKeyDerBase64);
    const evm = data.evm;
    check(evm.unsigned_transaction === original && evm.intent.raw === original);
    const signedTransactionBase64 = evm.signed_transaction;
    const fields = envelope(signedTransactionBase64, true);
    const unsigned = encode(fields.slice(0, 9));
    check(unsigned === hexlify(Buffer.from(original, 'base64')));
    const digest = keccak256(unsigned);
    const transactionHash = keccak256(encode(fields));
    check(evm.digest === digest && evm.transaction_hash === transactionHash);
    const nonce = scalar(fields[1]);
    const declared = evm.intent.nonce;
    check((typeof declared === 'string' || Number.isSafeInteger(declared)) && String(declared) === String(nonce));
    const parity = scalar(fields[9]);
    const { r, s } = signature(data).normalizeS();
    check(parity <= 1n && r === scalar(fields[10]) && s === scalar(fields[11]));
    const recovered = SigningKey.recoverPublicKey(digest, { r, s, yParity: Number(parity) });
    const sender = computeAddress(expected).toLowerCase();
    check(recovered === expected && evm.sender === sender);
    return Object.freeze({ requestId, keyId, status: 'COMPLETED', verified: true, nonce, sender,
      transactionHash, signedTransactionBase64 });
  } catch {
    throw new SigningError('receipt_verification_failed');
  }
}
