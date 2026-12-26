import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DEFAULT_URL, SandboxError, createClient, requestId } from '@seallar/sdk';

delete process.env.SEALLAR_ENVIRONMENT;
delete process.env.SEALLAR_BASE_URL;

const header = 'X-Seallar-Environment';
const policy = {
  domain: 'shopping', target: 'demo-sports-shop', action: 'purchase',
  budget_minor: 10000, auto_limit_minor: 2000, max_uses: 3, ttl_seconds: 900,
};
const draft = { target: policy.target, action: policy.action, amount_minor: 7500 };
const result = { mode: 'sandbox', preview: true, status: 'PENDING_APPROVAL', required_approvals: 2, reason: null };

test('the preview sends one simulated purchase without credentials', async () => {
  const calls = [];
  const client = createClient({
    environment: 'sandbox',
    fetch: async (url, options) => {
      calls.push({ url, ...options });
      return Response.json({ data: result }, { headers: { [header]: 'sandbox' } });
    },
  });
  assert.equal(calls.length, 0);
  assert.deepEqual(await client.preview(policy, draft), result);
  assert.equal(calls.length, 1);
  const [call] = calls;
  assert.equal(call.url, DEFAULT_URL + '/previews');
  assert.equal(call.method, 'POST');
  assert.equal(call.redirect, 'manual');
  assert.equal(call.credentials, 'omit');
  assert.equal(new Headers(call.headers).get(header), 'sandbox');
  assert.equal(new Headers(call.headers).has('Authorization'), false);
  assert.deepEqual(JSON.parse(call.body), {
    ...policy, proposed_target: draft.target, proposed_action: draft.action, amount_minor: draft.amount_minor,
  });
  assert.equal(client.sign, undefined);
  assert.notEqual(requestId(), requestId());
});

test('invalid environment, mixed credentials and fractional amounts stop before transport', async () => {
  let calls = 0;
  const fetch = async () => { calls++; };
  assert.throws(() => createClient(), TypeError);
  assert.throws(() => createClient({ environment: 'other', fetch }), TypeError);
  assert.throws(() => createClient({ environment: 'sandbox', oauth: {}, fetch }), TypeError);
  const client = createClient({ environment: 'sandbox', fetch });
  await assert.rejects(client.preview(policy, { ...draft, amount_minor: 7.5 }), TypeError);
  assert.equal(calls, 0);
});

test('an unexpected environment or redirect stops the request', async () => {
  for (const response of [
    Response.json({ data: result }),
    Response.json({ data: result }, { headers: { [header]: 'production' } }),
    Response.json({ data: result }, { headers: [[header, 'sandbox'], [header, 'sandbox']] }),
    Response.json({ data: { ...result, mode: 'production' } }, { headers: { [header]: 'sandbox' } }),
    Response.redirect('https://example.invalid/v1/previews'),
  ]) {
    const client = createClient({
      environment: 'sandbox',
      fetch: async () => response,
    });
    await assert.rejects(client.preview(policy, draft), error =>
      error instanceof SandboxError && error.code === 'environment_mismatch');
  }
});

test('a failed TLS handshake does not fall back to a second endpoint', async () => {
  const calls = [];
  const client = createClient({
    environment: 'sandbox',
    fetch: async (url, options) => {
      calls.push([options.method, url]);
      throw new TypeError('TLS certificate required');
    },
  });
  await assert.rejects(client.preview(policy, draft), error =>
    error instanceof SandboxError && error.code === 'response_unavailable');
  assert.deepEqual(calls, [['POST', DEFAULT_URL + '/previews']]);
});

test('a missing environment echo on an error stops reconciliation without replaying the request', async () => {
  const calls = [];
  const id = requestId();
  const client = createClient({
    environment: 'sandbox',
    fetch: async (url, options) => {
      calls.push([url, options.method]);
      assert.equal(new Headers(options.headers).get(header), 'sandbox');
      if (url === DEFAULT_URL + '/delegations') {
        return Response.json({ data: {
          mode: 'sandbox', status: 'ACTIVE', delegation_id: 'pol_' + 'a'.repeat(32),
          owner_token: 'own_' + 'b'.repeat(64), agent_token: 'agt_' + 'c'.repeat(64),
        } }, { status: 201, headers: { [header]: 'sandbox' } });
      }
      return Response.json({ error: { code: 'unavailable' } }, { status: 503 });
    },
  });
  const { agent } = await client.createDelegation(policy);
  await assert.rejects(agent.execute(id), error =>
    error instanceof SandboxError && error.code === 'environment_mismatch' &&
    error.status === 503 && error.uncertain);
  assert.deepEqual(calls, [
    [DEFAULT_URL + '/delegations', 'POST'],
    [DEFAULT_URL + '/requests/' + id + '/execute', 'POST'],
  ]);
});

test('a lost execution response is reconciled by one read without repeating the write', async () => {
  const calls = [];
  const id = requestId();
  const delegation_id = 'pol_' + '1'.repeat(32);
  const client = createClient({
    environment: 'sandbox',
    fetch: async (url, options) => {
      calls.push([options.method, url]);
      assert.equal(new Headers(options.headers).get(header), 'sandbox');
      if (url.endsWith('/execute')) throw new Error('response interrupted');
      const data = url.endsWith('/delegations') ? {
        mode: 'sandbox', status: 'ACTIVE', delegation_id, owner_token: 'own_' + 'a'.repeat(64),
        agent_token: 'agt_' + 'b'.repeat(64),
      } : { mode: 'sandbox', status: 'DENIED', delegation_id, request_id: id, approvals: [], reason: 'budget_exceeded' };
      return Response.json({ data }, { headers: { [header]: 'sandbox' } });
    },
  });
  const { owner, agent } = await client.createDelegation(policy);
  assert.equal(owner.execute, undefined);
  assert.equal(agent.approve, undefined);
  assert.equal((await agent.execute(id)).status, 'DENIED');
  assert.deepEqual(calls, [
    ['POST', DEFAULT_URL + '/delegations'],
    ['POST', DEFAULT_URL + '/requests/' + id + '/execute'],
    ['GET', DEFAULT_URL + '/requests/' + id],
  ]);
});

test('production options and endpoint overrides cannot configure the sandbox', () => {
  assert.equal(DEFAULT_URL, 'https://api.seallar.com/v1');
  for (const options of [
    { environment: 'production' },
    { environment: 'sandbox', baseUrl: 'https://example.invalid/v1' },
    { environment: 'sandbox', token: 'invalid' },
    { environment: 'sandbox', authorize: () => {} },
  ]) assert.throws(() => createClient(options), TypeError);
  try {
    process.env.SEALLAR_ENVIRONMENT = 'production';
    assert.throws(() => createClient({ environment: 'sandbox' }), TypeError);
    delete process.env.SEALLAR_ENVIRONMENT;
    for (const url of ['https://example.invalid/v1', 'https://seallar.com/v1', 'https://docs.seallar.com/v1']) {
      process.env.SEALLAR_BASE_URL = url;
      assert.throws(() => createClient({ environment: 'sandbox' }), TypeError);
    }
    process.env.SEALLAR_BASE_URL = DEFAULT_URL + '/';
    assert.doesNotThrow(() => createClient({ environment: 'sandbox' }));
  } finally {
    delete process.env.SEALLAR_ENVIRONMENT;
    delete process.env.SEALLAR_BASE_URL;
  }
});
