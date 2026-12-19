# Isolated ERC-20 pilot acceptance

Run acceptance in a dedicated pilot tenant with a designated test signing key and a synthetic chain. The test covers signing and receipt recovery. It ends before any blockchain broadcast.

## Verified reference scope

An isolated JVM SDK reference run on Securosys SBX01 connected through the `api.seallar.com` ingress with TLS 1.3, `X25519MLKEM768` and ML-DSA-65 certificate authentication. After one approved signing submission, the reference client discarded the response and verified the stored receipt using the original request ID and the trusted signing public key. The ledger showed one hardware signing dispatch and one completed result. The reference run stopped before blockchain broadcast.

The reference run used a dedicated pilot adapter. Run the checks below with the published adapter and the intended tenant before qualifying that deployment.

## Provision the route and credentials

- Reserve a rehearsal cell, ledger and catalog assignment for this pilot. Record the reviewed release digest and check that related rehearsals are idle.
- Use the reviewed `https://api.seallar.com` ingress. For a PQ mTLS enrollment, check DNS, TLS 1.3, `X25519MLKEM768`, the enrolled ML-DSA-65 client identity and the server trust chain and leaf pins. Verify that the gateway selects the signing cell by enrolled sender and echoes the request environment.
- Enroll client-bound OAuth, the sender identity required by the tenant, the two application approval roles required by the test policy and the designated test signing key. Pin the signing public key independently at onboarding. Keep the tenant's storage and provider credentials inside their authorized boundary.
- Before a signing request, require the operator approval for this rehearsal and independently confirm the synthetic chain, receiver, amount and test key. Record stable request and nonce references before the first write.

## Exercise one request

| Step | Evidence to retain |
| --- | --- |
| Client-bound OAuth | Token exchange and key read succeed within the assigned tenant. A credential for a different tenant or one that has been revoked is denied. |
| Approval | The challenge binds the exact unsigned EIP-1559 transaction, key and work ID. The two application approvals match it. The request without the required proof is denied. |
| Submission | Record the one accepted submission and the server's durable completion status. Record the signed-result digest and confirmation that the pinned key and original request validate it. |
| Response loss | Discard the response after the first accepted submission using a reviewed test transport. Recover with `GET /v1/signing-requests/{request_id}` and the original request ID. Verify the returned result against the original transaction and trusted signing public key. |
| Reconciliation | Compare signing dispatch and receipt counts before and after recovery. Require one authorized dispatch and one durable result. Keep the original request ID, key ID, transaction bytes and nonce until reconciliation. Continue with status lookups while the outcome is uncertain. |

Report loopback, software-provider, hardware-backed and public-ingress results by their actual test environment. The public route is ready when its independent external checks and the tenant test both pass. Existing demo state belongs to its original sandbox during any hostname migration.
