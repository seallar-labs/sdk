import {
  createClient, DEFAULT_URL, requestId, verifyReceipt,
  type Draft, type Policy, type Preview, type SandboxClient,
} from '@seallar/sdk';

const endpoint: 'https://api.seallar.com/v1' = DEFAULT_URL;
const sandbox: SandboxClient = createClient({ environment: 'sandbox' });
const policy = {
  domain: 'shopping', target: 'demo-sports-shop', action: 'purchase',
  budget_minor: 10000, auto_limit_minor: 2000, max_uses: 3, ttl_seconds: 900,
} satisfies Policy;
const draft: Draft = { target: policy.target, action: policy.action, amount_minor: 7500 };
const forecast: Preview = await sandbox.preview(policy, draft);
if (forecast.status === 'PENDING_APPROVAL') {
  const approvals: 2 = forecast.required_approvals;
}
const { agent, owner } = await sandbox.createDelegation(policy);
const proposal = await agent.propose({ request_id: requestId(), ...draft });
const verified: boolean = verifyReceipt(proposal);
// @ts-expect-error Only the owner may approve a proposal.
agent.approve(proposal.request_id, 'risk');
// @ts-expect-error Only the agent may execute a request.
owner.execute(proposal.request_id);
// @ts-expect-error A sandbox client cannot send a production signing request.
sandbox.sign({});

// @ts-expect-error The production environment is unavailable in this package.
createClient({ environment: 'production' });
// @ts-expect-error The simulator cannot be redirected to another origin.
createClient({ environment: 'sandbox', baseUrl: 'https://example.invalid/v1' });
// @ts-expect-error Sandbox credentials cannot be replaced by static access tokens.
createClient({ environment: 'sandbox', token: 'invalid' });
