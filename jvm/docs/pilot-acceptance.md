# Isolated ERC-20 pilot acceptance

Run acceptance in a dedicated pilot tenant with a designated test signing key and a synthetic chain. The test covers signing and receipt recovery. It ends before any blockchain broadcast.

## Provision the route and credentials

- Reserve a rehearsal cell, ledger and catalog assignment for this pilot. Record the reviewed release digest and check that related rehearsals are idle.
- Use an ingress reviewed for `api.seallar.com` and verify its DNS, server certificate and TLS trust. Preserve the original client authentication at the intended edge. Verify that the gateway selects the signing cell by enrolled sender and echoes the request environment.
- Enroll tenant client-bound OAuth, a supported sender proof provider, the two application approval roles required by the test policy and the designated test signing key. Pin the public verification key independently at onboarding. Keep the tenant's storage and provider credentials inside their authorized boundary.
- Before a signing request, require the operator approval for this rehearsal and independently confirm the synthetic chain, receiver, amount and test key. Record stable request and nonce references before the first write.

## Exercise one request

| Step | Evidence to retain |
| --- | --- |
| Client-bound OAuth | Token exchange and key read succeed within the assigned tenant. A credential for a different tenant or one that has been revoked is denied. |
| Approval | The challenge binds the exact unsigned EIP-1559 transaction, key and work ID. The two application approvals match it. The request without the required proof is denied. |
| Submission | Record the one accepted submission and the server's durable completion status. Record the signed-result digest and confirmation that the pinned key and original request validate it. |
| Response loss | Induce a response loss after the first accepted submission using a reviewed test transport. The client looks up the original ID. It accepts the stored result once verified. |
| Reconciliation | Compare signing dispatch and receipt counts before and after recovery. Require one authorized dispatch and one durable result. Unresolved requests remain in reconciliation with the same ID and nonce. |

Report loopback, software-provider, hardware-backed and public-ingress results by their actual test environment. The public route is ready when its independent external checks and the tenant test both pass. Existing demo state belongs to its original sandbox during any hostname migration.
