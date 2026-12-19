# Spring Boot withdrawal pilot

This Java command-line application uses the Seallar Kotlin/JVM SDK to authenticate to `https://api.seallar.com`, open an approval challenge, submit an approved ERC-20 request, and verify the recorded result. The CLI runs locally and exits after each command. The integrating application owns transaction broadcast.

## Build

Use Java 17 or newer and Maven 3.6.3 or newer.

```sh
./mvnw -Pexamples verify
```

Run this command from the `jvm/` directory. The executable archive is `examples/spring-boot/target/seallar-spring-boot-example-0.1.0.jar`. The example uses [Spring Boot 4.2.1](https://spring.io/blog/2026/12/17/spring-boot-4-2-1-available-now/).

## Prepare an enrolled pilot

Obtain the enrolled signing key ID, trusted Base64 DER signing public key, OAuth client and required approvers from the pilot operator. Select the authentication method registered for that client.

Set these shared environment variables in a local terminal. Use a private secret file and a per-tenant submission directory on persistent storage. Reuse that directory across invocations so the application can detect an earlier submission attempt.

```sh
umask 077
export SEALLAR_PILOT_CLIENT_ID='your-enrolled-client-id'
export SEALLAR_PILOT_CLIENT_SECRET_FILE='/path/to/private/client-secret.txt'
export SEALLAR_PILOT_PINNED_KEY_FILE='/path/to/onboarding/public-key.base64'
export SEALLAR_PILOT_STATE_DIR='/path/to/private/tenant-withdrawal-state'
export PILOT_APP=examples/spring-boot/target/seallar-spring-boot-example-0.1.0.jar
```

### PQ mTLS

Build the Go transport with Go 1.27.4 or newer. From `jvm/`, run:

```sh
(cd tools/pq-transport && go build -trimpath -o /absolute/path/to/seallar-pq-transport .)
```

Put `pq-roots.pem`, `pq-client.pem` and `pq-client-key.pem` in the owner-only enrollment directory. Configure the independently approved SHA-256 fingerprints of the server and client leaf certificates in lowercase hex. The fingerprints hash the leaf DER bytes. See the [SDK enrollment instructions](../../README.md#connect-with-pq-mtls) for file permissions, trust roots and certificate rotation.

```sh
export SEALLAR_PILOT_AUTH=pq-mtls
export SEALLAR_PILOT_PQ_HELPER=/absolute/path/to/seallar-pq-transport
export SEALLAR_PILOT_PQ_ENROLLMENT_DIR=/path/to/private/pq-enrollment
export SEALLAR_PILOT_PQ_SERVER_LEAF_SHA256='<approved-server-leaf-der-sha256>'
export SEALLAR_PILOT_PQ_CLIENT_LEAF_SHA256='<enrolled-client-leaf-der-sha256>'
```

The SDK routes OAuth, approval and signing calls to `https://api.seallar.com` over TLS 1.3 with `X25519MLKEM768` and ML-DSA-65 certificate authentication. Launch the example with `java -jar "$PILOT_APP"` followed by the command.

### Activate sandbox signing in the example

For an activated sandbox signing tenant, configure its own certificate, OAuth client, signing key and approvals. Select `SEALLAR_PILOT_ENVIRONMENT=sandbox` together with `SEALLAR_PILOT_AUTH=pq-mtls`. Sandbox submissions use the `sandbox` subdirectory of `SEALLAR_PILOT_STATE_DIR` for attempt markers. Run `status` with the environment and request ID used for the original submission. The default `SEALLAR_PILOT_ENVIRONMENT=production` uses the existing state directory directly.

### DPoP

For a DPoP-enrolled OAuth client, set `SEALLAR_PILOT_AUTH=dpop` or use the default. Package the approved implementation as a provider JAR with its fully qualified class name in `META-INF/services/com.seallar.sdk.DpopProofProvider`. Point `PILOT_PROVIDER_DIR` at the approved JAR directory. Launch DPoP commands with `java -Dloader.path="$PILOT_PROVIDER_DIR" -jar "$PILOT_APP"`.

## Review, approve and submit

Prepare the Base64-encoded unsigned EIP-1559 ERC-20 transaction in `original.base64`. Use a request ID assigned once to the approved operation, the same key ID and the same unsigned transaction bytes throughout. The SDK obtains a client-bound token during each command.

```sh
java -jar "$PILOT_APP" \
  challenge withdrawal-001 enrolled-key original.base64
```

Share the challenge via the tenant's trusted approval channel. Each enrolled reviewer checks the full original transaction, request ID and key ID before approving the exact digest and expiry. Collect the approval proof in a restricted local file with the shape below. Replace the descriptions with the actual expiry and signatures from the single challenge.

```text
{
  "expires_at": <Unix timestamp returned by the challenge>,
  "signatures": [
    { "approver_id": "<enrolled approver ID>", "signature": "<approved Base64 signature>" }
  ]
}
```

Submit within the challenge window. The client verifies that the registered key descriptor matches the trusted local public key.

```sh
java -jar "$PILOT_APP" \
  submit withdrawal-001 enrolled-key original.base64 approval.json
```

## Recover a lost signing response

The example records the first attempt in its submission journal before sending the signing POST. If the response is lost, it looks up that request once with a `read` token. If the result stays unresolved, keep the original request ID, key ID, unsigned transaction bytes and EVM nonce reserved. Reuse the same state directory and run `status` with those original values.

```sh
java -jar "$PILOT_APP" \
  status withdrawal-001 enrolled-key original.base64
```

`status` sends `GET /v1/signing-requests/{request_id}`. For `RESERVED`, `SUBMITTED`, `UNKNOWN`, or a temporarily missing result, repeat only the status lookup and retain the attempt record. Keep the nonce reserved and avoid a second signing POST or a new request ID while the outcome is uncertain. If the result stays unresolved, ask the tenant operator to reconcile it against its ledger.

On `COMPLETED`, the example verifies the recorded result against the original transaction and onboarding signing public key. It prints the verification status and transaction hash. Exit code `0` indicates a created challenge or verified result, `3` calls for reconciliation, `1` indicates an operation or verification error, and `2` indicates invalid arguments.

[Seallar tenant Signing API](https://seallar.com/docs/api/)
