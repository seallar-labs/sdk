import { createHash, randomUUID } from 'node:crypto';

export const DEFAULT_URL = 'https://seallar.com/v1';
const environmentHeader = 'X-Seallar-Environment';
const roles = ['mandate', 'risk', 'operations'];
const statuses = ['PENDING_APPROVAL', 'APPROVED', 'DENIED', 'COMPLETED'];
const policyKeys = ['domain', 'target', 'action', 'budget_minor', 'auto_limit_minor', 'max_uses', 'ttl_seconds'];
const draftKeys = ['target', 'action', 'amount_minor'];
const proposalKeys = ['request_id', ...draftKeys];

export const requestId = () => 'req_' + randomUUID();

export class SandboxError extends Error {
  constructor(code, status = 0, uncertain = false, id) {
    super(code);
    this.name = 'SandboxError';
    this.code = code;
    this.status = status;
    this.uncertain = uncertain;
    this.requestId = id;
  }
}

function check(condition) {
  if (!condition) throw new TypeError('Invalid sandbox input');
}

function validId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(id);
}

function fields(input, keys) {
  check(input && Object.keys(input).length === keys.length);
  return Object.fromEntries(keys.map(key => {
    const value = input[key];
    check(Object.hasOwn(input, key) && (key.endsWith('_minor') || key === 'max_uses' || key === 'ttl_seconds'
      ? Number.isSafeInteger(value) && value >= 0 : typeof value === 'string' && value.length > 0));
    return [key, value];
  }));
}

function validReceipt(r) {
  return r && Object.keys(r).length === 5 &&
    typeof r.receipt_id === 'string' && /^rcp_[0-9a-f]{32}$/.test(r.receipt_id) &&
    typeof r.sha256 === 'string' && /^[0-9a-f]{64}$/.test(r.sha256) &&
    [r.executed_at, r.remaining_minor, r.remaining_uses].every(x => Number.isSafeInteger(x) && x >= 0);
}

/** Checks the sandbox checksum. It does not authenticate a signer. */
export function verifyReceipt(item) {
  const r = item?.receipt;
  if (item?.mode !== 'sandbox' || item.status !== 'COMPLETED' || item.currency !== 'DemoUSD' ||
      !/^pol_[0-9a-f]{32}$/.test(item.delegation_id) || !validId(item.request_id) ||
      !validReceipt(r) ||
      ![item.domain, item.target, item.action].every(x => typeof x === 'string' && x) ||
      !Array.isArray(item.approvals) || !item.approvals.every(x => roles.includes(x)) ||
      !Number.isSafeInteger(item.amount_minor) || item.amount_minor < 0) return false;
  const bytes = JSON.stringify([item.delegation_id, item.request_id, item.domain, item.target,
    item.action, item.amount_minor, item.currency, item.approvals, r.receipt_id, r.executed_at,
    r.remaining_minor, r.remaining_uses]);
  return createHash('sha256').update(bytes).digest('hex') === r.sha256;
}

// The public client is scoped to one hosted simulator. Configuration from
// a service using another environment must never select a different origin.
export function createClient({ environment, fetch: fetchFn = globalThis.fetch, ...other } = {}) {
  check(environment === 'sandbox' && !Object.keys(other).length && typeof fetchFn === 'function');
  check((process.env.SEALLAR_ENVIRONMENT ?? 'sandbox') === 'sandbox');
  check((process.env.SEALLAR_BASE_URL ?? DEFAULT_URL).replace(/\/$/, '') === DEFAULT_URL);
  return Object.freeze({
    preview: (policy, draft) => forecast(policy, draft, fetchFn),
    createDelegation: policy => create(policy, fetchFn),
  });
}

function transport(fetchFn, token) {
  return async (path, body) => {
    const write = body !== undefined;
    const headers = { [environmentHeader]: 'sandbox' };
    if (token) headers.Authorization = 'Bearer ' + token;
    if (write) headers['Content-Type'] = 'application/json';
    let response, packet;
    try {
      response = await fetchFn(DEFAULT_URL + path, {
        method: write ? 'POST' : 'GET', headers, redirect: 'manual', credentials: 'omit', cache: 'no-store',
        signal: AbortSignal.timeout(10000), body: write ? JSON.stringify(body) : undefined,
      });
      const echo = response.headers.get(environmentHeader);
      if (response.redirected || response.type === 'opaqueredirect' ||
          (response.status >= 300 && response.status < 400) || (response.url && response.url !== DEFAULT_URL + path) ||
          (echo !== null && echo !== 'sandbox')) {
        throw new SandboxError('environment_mismatch', response.status, write);
      }
      packet = await response.json();
      if (packet?.data?.mode === 'production' || packet?.error?.code === 'environment_mismatch') {
        throw new SandboxError('environment_mismatch', response.status, write);
      }
    } catch (error) {
      if (error instanceof SandboxError) throw error;
      throw new SandboxError('response_unavailable', response?.status, write);
    }
    if (!response.ok || !packet?.data || typeof packet.data !== 'object') {
      const code = packet?.error?.code;
      const safe = typeof code === 'string' && /^[a-z][a-z_]{0,63}$/.test(code);
      throw new SandboxError(safe ? code : 'invalid_response', response.status,
        write && (response.status >= 500 || response.status < 400 || response.status === 408));
    }
    return packet.data;
  };
}

function roleClient(fetchFn, delegationId, token, owner) {
  const send = transport(fetchFn, token);
  const grantPath = '/delegations/' + delegationId;
  const path = id => {
    check(validId(id));
    return '/requests/' + id;
  };
  function grant(data) {
    if (data?.mode !== 'sandbox' || data.delegation_id !== delegationId ||
        !['ACTIVE', 'REVOKED', 'EXPIRED'].includes(data.status) ||
        'owner_token' in data || 'agent_token' in data) throw new SandboxError('invalid_grant');
    return data;
  }
  function item(data, id) {
    if (data?.mode !== 'sandbox' || !validId(id) || data.request_id !== id ||
        data.delegation_id !== delegationId || !statuses.includes(data.status) ||
        !Array.isArray(data.approvals) || 'owner_token' in data || 'agent_token' in data) {
      throw new SandboxError('unexpected_execution');
    }
    if (data.status === 'COMPLETED' && !verifyReceipt(data)) throw new SandboxError('invalid_receipt');
    return data;
  }
  const read = {
    policy: async () => grant(await send(grantPath)),
    get: async id => item(await send(path(id)), id),
    async receipt(id) {
      const receipt = await send(path(id) + '/receipt');
      if (!validReceipt(receipt)) throw new SandboxError('invalid_receipt');
      return receipt;
    },
    async history() {
      const data = await send('/requests?delegation_id=' + delegationId);
      if (!Array.isArray(data.executions)) throw new SandboxError('invalid_history');
      return { grant: grant(data.grant), executions: data.executions.map(x => item(x, x?.request_id)) };
    },
  };

  // Never replay a POST. A lost response allows one read under the original role.
  async function write(route, body, id, confirmed) {
    try {
      const data = await send(route, body);
      return id ? item(data, id) : grant(data);
    } catch (error) {
      if (!(error instanceof SandboxError) || !error.uncertain || error.code === 'environment_mismatch') throw error;
      const saved = await (id ? read.get(id) : read.policy()).catch(() => null);
      if (saved && confirmed(saved)) return saved;
      throw new SandboxError('outcome_unconfirmed', error.status, true, id);
    }
  }

  if (owner) return Object.freeze({
    ...read,
    approve(id, role) {
      check(roles.includes(role));
      return write(path(id) + '/approvals', { role }, id, x => x.approvals.includes(role));
    },
    revoke: () => write(grantPath + '/revoke', {}, undefined, x => x.status === 'REVOKED'),
  });
  return Object.freeze({
    ...read,
    propose(input) {
      const body = fields(input, proposalKeys);
      check(validId(body.request_id));
      const same = x => proposalKeys.every(key => x[key] === body[key]);
      return write('/requests', { delegation_id: delegationId, ...body }, body.request_id, same).then(x => {
        if (!same(x)) throw new SandboxError('proposal_mismatch');
        return x;
      });
    },
    execute: id => write(path(id) + '/execute', {}, id, x => ['COMPLETED', 'DENIED'].includes(x.status)),
  });
}

async function forecast(policy, draft, fetchFn) {
  const { target, action, amount_minor } = fields(draft, draftKeys);
  const data = await transport(fetchFn)('/previews', {
    ...fields(policy, policyKeys), proposed_target: target, proposed_action: action, amount_minor,
  });
  if (data.mode !== 'sandbox' || data.preview !== true || Object.keys(data).length !== 5 ||
      !['PENDING_APPROVAL', 'APPROVED', 'DENIED'].includes(data.status) ||
      data.required_approvals !== (data.status === 'PENDING_APPROVAL' ? 2 : 0) ||
      !(data.status === 'DENIED' ? ['target_not_allowed', 'action_not_allowed', 'budget_exceeded', 'uses_exhausted']
        .includes(data.reason) : data.reason === null)) throw new SandboxError('invalid_preview');
  return data;
}

async function create(policy, fetchFn) {
  const { owner_token, agent_token, ...grant } =
    await transport(fetchFn)('/delegations', fields(policy, policyKeys));
  if (!/^own_[0-9a-f]{64}$/.test(owner_token) || !/^agt_[0-9a-f]{64}$/.test(agent_token) ||
      !/^pol_[0-9a-f]{32}$/.test(grant.delegation_id) || grant.mode !== 'sandbox' ||
      grant.status !== 'ACTIVE') throw new SandboxError('invalid_grant', 201, true);
  return Object.freeze({
    grant,
    owner: roleClient(fetchFn, grant.delegation_id, owner_token, true),
    agent: roleClient(fetchFn, grant.delegation_id, agent_token, false),
  });
}
