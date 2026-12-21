import { execFile } from 'node:child_process';
import { lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { performance } from 'node:perf_hooks';
import { checkDirectory, readText } from './files.mjs';
import { base64, check, id, parseObject, record, SigningError } from './validation.mjs';
import { decodeKey } from './withdrawal.mjs';

const execute = promisify(execFile);
const tls = {
  version: 'TLS 1.3', curve: 'X25519MLKEM768', alpn: 'http/1.1',
  server_key: 'ML-DSA-65', client_key: 'ML-DSA-65', verified_name: 'api.seallar.com',
};
const utf8 = new TextDecoder('utf-8', { fatal: true });
const json = 'application/json';

async function bridge(helper, args, payload) {
  try {
    // One invocation, no shell. Credentials travel only through stdin.
    const exchange = execute(helper, args, {
      env: {}, encoding: 'buffer', timeout: 15_000, killSignal: 'SIGKILL', maxBuffer: 671_744,
    });
    const { child } = exchange;
    child.stdin.on('error', () => child.kill('SIGKILL'));
    child.stdin.end(JSON.stringify(payload));
    const { stdout } = await exchange;
    return parseObject(utf8.decode(stdout), 8);
  } catch {
    throw new SigningError('transport_failure');
  }
}

function header(headers, wanted) {
  const names = Object.keys(headers).filter(key => key.toLowerCase() === wanted);
  check(names.length === 1);
  const values = headers[names[0]];
  check(Array.isArray(values) && values.length === 1 && typeof values[0] === 'string');
  return values[0];
}

function decode(reply, path) {
  const { status, headers, body } = reply;
  check(Number.isInteger(status) && status >= 200 && status < 600 && !(status >= 300 && status < 400));
  check(record(reply.tls) && Object.keys(reply.tls).length === Object.keys(tls).length &&
    Object.entries(tls).every(([key, value]) => reply.tls[key] === value), 'invalid_tls');
  check(record(headers) && Object.values(headers).every(values =>
    Array.isArray(values) && values.every(value => typeof value === 'string')));
  check(header(headers, 'x-seallar-environment') === 'sandbox', 'wrong_environment');
  const bytes = body === '' ? Buffer.alloc(0) : base64(body, 262_144);
  const submitting = path === '/v1/signing-requests';
  if (status >= 400) {
    // Do not include response messages, headers or helper output in errors.
    if (submitting) {
      let problem;
      try {
        problem = parseObject(utf8.decode(bytes));
      } catch {
        throw new SigningError('request_failed', status);
      }
      if ([problem.code, problem.error].some(code =>
        code === 'execution_unknown' || code === 'operation_or_nonce_conflict')) {
        throw new SigningError('uncertain', status);
      }
    }
    throw new SigningError('request_failed', status);
  }
  check(status === 200 || (submitting && status === 202));
  check(header(headers, 'content-type').split(';')[0].trim().toLowerCase() === json);
  return parseObject(utf8.decode(bytes));
}

// Acquire a fresh, operation-scoped token. Neither it nor the Basic credential
// is exposed on the client object, command line or child environment.
export async function session({ directory, bin }, scope) {
  const helper = join(bin, 'pq-transport');
  const pq = join(directory, 'pq');
  await checkDirectory(directory);
  await checkDirectory(bin, false);
  await checkDirectory(pq);
  const stat = await lstat(helper);
  check(stat.isFile() && (stat.mode & 0o100) && !(stat.mode & 0o6022) && stat.uid === process.geteuid(),
    'insecure_helper');
  const server = await readText(join(directory, 'server.sha256'), 128);
  const client = await readText(join(directory, 'client.sha256'), 128);
  check(server !== client && [server, client].every(pin => /^[a-f0-9]{64}$/.test(pin) && /[^0]/.test(pin)), 'invalid_pin');
  const trusted = await readText(join(directory, 'public-key.base64'), 1024);
  decodeKey(trusted);
  const clientId = id(await readText(join(directory, 'client-id.txt'), 1024));
  const secret = await readText(join(directory, 'secret.txt'), 1024, true);
  check(/^[!-~]{1,120}$/.test(secret), 'invalid_credential');
  const basic = Buffer.from(clientId + ':' + secret).toString('base64');
  check(basic.length <= 160, 'invalid_credential');

  async function send(path, authorization, body, contentType) {
    const headers = {
      Accept: 'application/json, application/problem+json',
      'X-Seallar-Environment': 'sandbox',
      Authorization: authorization,
    };
    if (contentType) headers['Content-Type'] = contentType;
    const reply = await bridge(helper, [pq, server, client], {
      path, method: body ? 'POST' : 'GET', headers, body: Buffer.from(body).toString('base64'),
    });
    return decode(reply, path);
  }

  const form = new URLSearchParams({ grant_type: 'client_credentials', scope });
  const started = performance.now();
  const token = await send('/oauth/token', 'Basic ' + basic, form.toString(), 'application/x-www-form-urlencoded');
  check(typeof token.access_token === 'string' && /^[!-~]{1,16384}$/.test(token.access_token) &&
    token.token_type === 'Bearer' && Number.isInteger(token.expires_in) &&
    token.expires_in >= 1 && token.expires_in <= 300 && typeof token.scope === 'string' &&
    token.scope.split(' ').sort().join(' ') === scope, 'invalid_access_token');
  const expiry = started + token.expires_in * 1000;
  return {
    trusted,
    async call(path, payload) {
      check(performance.now() < expiry, 'token_expired');
      const response = await send(path, 'Bearer ' + token.access_token,
        payload ? JSON.stringify(payload) : '', payload ? json : undefined);
      check(record(response.data));
      return response.data;
    },
  };
}
