# Seallar SDKs

Choose the SDK for your application and environment.

| SDK | Use |
| --- | --- |
| Node.js (`@seallar/sdk`) | Node.js SDK for the public simulator. |
| [Node.js / TypeScript](./SANDBOX.md) | Enrolled sandbox signing via `@seallar/sdk/signing` and the Node.js CLI. |
| [Rust](./SANDBOX.md) | Enrolled sandbox signing via `seallar-sdk` and the `seallar-sandbox` CLI. |
| [Kotlin/JVM](./jvm/README.md) | Kotlin and Java client for `api.seallar.com` with PQ mTLS, [enrolled sandbox signing](./jvm/README.md#enrolled-sandbox-signing), and a Spring Boot example. The reference ERC-20 flow was verified on an isolated SBX01 hardware tenant. |

For the [enrolled customer sandbox](./SANDBOX.md), use the reviewed source bundle. Both Node.js and Rust are sandbox release candidates. Each completed a hardware signing test on SBX01, a separate receipt lookup and ledger reconciliation. The npm simulator release 0.1.1 does not contain the signing entry point.

## Public simulator in Node.js

See whether an action needs approval before creating a delegation. This sandbox client uses synthetic data and cannot sign or transfer assets. The simulator entry point ships as ESM with TypeScript declarations.

[한국어 안내](https://github.com/seallar-labs/sdk/blob/main/README.ko.md) · [API guide](https://seallar.com/docs/agents/) · [Try the policy demo](https://seallar.com/demo/policy/)

## Preview a request

Use Node.js 24 or later. npm version 0.1.1 targets the previous simulator. To try the updated endpoint, run this example from the root of this checkout after installing dependencies.

```sh
npm ci --ignore-scripts
```

The example uses a spending budget of 100 DemoUSD with an automatic limit of 20. Amounts are in minor units. The proposed 75 DemoUSD purchase fits the budget but needs two approvals. A preview creates no delegation and performs no transaction.

```js
import { createClient } from '@seallar/sdk';

const client = createClient({ environment: 'sandbox' });
const policy = {
  domain: 'shopping',
  target: 'demo-sports-shop',
  action: 'purchase',
  budget_minor: 10000,
  auto_limit_minor: 2000,
  max_uses: 3,
  ttl_seconds: 900,
};
const draft = { target: policy.target, action: policy.action, amount_minor: 7500 };
const result = await client.preview(policy, draft);
console.log(result.status, result.required_approvals);
```

The simulator returns `PENDING_APPROVAL 2`. Change `amount_minor` to `1500` to see `APPROVED 0`, or `11000` to see `DENIED 0` with `result.reason === 'budget_exceeded'`. The [browser demo](https://seallar.com/demo/policy/) lets you explore the same decisions without installing the SDK.

## Sandbox workflow

Set `environment: 'sandbox'` explicitly. The simulator sends requests only to `https://api.seallar.com/v1`. If you previously set `SEALLAR_BASE_URL` for the old endpoint, unset it. The SDK rejects production settings, custom base URLs, external credentials and redirects. Use only synthetic examples.

The SDK sends `X-Seallar-Environment: sandbox` and requires the same header on every response, including errors. If it is missing or mismatched, the SDK raises `environment_mismatch`. Check the original request before retrying an action.

| Step | Method | Result |
| --- | --- | --- |
| Check a request | `client.preview(policy, draft)` | Predicted decision and number of approvals |
| Begin a simulation | `client.createDelegation(policy)` | A temporary grant and separate owner and agent handles |
| Submit an action | `agent.propose({ ...draft, request_id: requestId() })` | A request bound to this grant |
| Approve | `owner.approve(id, role)` | Updated decision for the request |
| Execute | `agent.execute(id)` | Completed sandbox action with its receipt |
| Review or revoke | `owner.history()` or `owner.revoke()` | Activity for this grant or the revoked grant |

Keep the owner and agent handles separate. The owner approves on behalf of the roles `mandate`, `risk` or `operations`. Two distinct roles must approve a pending request before it can execute.

Use a fresh `requestId()` for each action and save the ID before proposing it. If a response is lost, the client can read the original request once. A `SandboxError` with `uncertain: true` means the outcome needs reconciliation. Check `agent.get(id)` on the same grant before taking another action. Avoid submitting a second request for the same action.

Use `verifyReceipt(execution)` to check the checksum of a completed simulation. The checksum covers the request, approvals and remaining balance. It does not prove a real signature or payment.

## Test a checkout

For the full offline test suite, TypeScript checks and package inventory, use the following commands. Only dependency installation needs registry access.

```sh
npm ci --ignore-scripts
npm run check
npm pack --dry-run
```

The tests use synthetic HTTP responses and an offline transport helper. They send no requests to Seallar and require no credentials.

## License

The Node.js sandbox SDK is available under the [Apache License 2.0](./LICENSE), starting with version 0.1.1. See [NOTICE](./NOTICE) for attribution. The license applies to this SDK. Access to Seallar's hosted services is separate.

For integration support, contact [contact@seallar.com](mailto:contact@seallar.com).
