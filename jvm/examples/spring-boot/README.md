# Spring Boot withdrawal pilot

This Java command-line application uses the Seallar Kotlin/JVM SDK to authenticate to `https://api.seallar.com`, open an approval challenge, submit an approved ERC-20 request, and verify the recorded result. The CLI runs locally and exits after each command. The integrating application owns transaction broadcast.

## Build

Use Java 17 or newer and Maven 3.6.3 or newer.

```sh
./mvnw -Pexamples verify
```

Run this command from the `jvm/` directory. The executable archive is `examples/spring-boot/target/seallar-spring-boot-example-0.1.0.jar`. The example uses [Spring Boot 4.2.1](https://spring.io/blog/2026/12/17/spring-boot-4-2-1-available-now/).

## Prepare an enrolled pilot

Obtain an enrolled signing key, trusted Base64 DER public key, OAuth client, registered DPoP provider and the required approvers from the pilot operator. The production gateway requires a supported registered cryptographic provider. A stock Java 17 TLS client and a generic OAuth token are insufficient. Configure the SDK to use the enrolled DPoP proof implementation for this example.

Package the tenant's approved Java implementation of `com.seallar.sdk.DpopProofProvider` as a provider JAR. Register its fully qualified implementation name in `META-INF/services/com.seallar.sdk.DpopProofProvider`. The SDK supplies the exact HTTP method, canonical request URI and access token when the call is token-bound. The provider returns a fresh proof using the enrolled key. Use the operator-approved key storage and cryptographic provider. Store no credential in the example JAR or source tree.

Set these environment variables in a local terminal. Keep the secret file and the per-tenant submission directory private. The file for the pinned public key holds the approved public key from onboarding.

```sh
umask 077
export SEALLAR_PILOT_CLIENT_ID='your-enrolled-client-id'
export SEALLAR_PILOT_CLIENT_SECRET_FILE='/path/to/private/client-secret.txt'
export SEALLAR_PILOT_PINNED_KEY_FILE='/path/to/onboarding/public-key.base64'
export SEALLAR_PILOT_STATE_DIR='/path/to/private/tenant-withdrawal-state'
export PILOT_PROVIDER_DIR='/path/to/approved/provider-jars'
export PILOT_APP=examples/spring-boot/target/seallar-spring-boot-example-0.1.0.jar
```

The state directory is for a single tenant on a persistent local filesystem. Reuse it across invocations. Share the same per-request state if you incorporate submission into another application.

## Review, approve and submit

Prepare the Base64-encoded unsigned EIP-1559 ERC-20 transaction in `original.base64`. Use a request ID assigned once to the approved operation, the same key ID and the same unsigned transaction bytes throughout. The SDK obtains a client-bound token during each command.

```sh
java -Dloader.path="$PILOT_PROVIDER_DIR" -jar "$PILOT_APP" \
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
java -Dloader.path="$PILOT_PROVIDER_DIR" -jar "$PILOT_APP" \
  submit withdrawal-001 enrolled-key original.base64 approval.json
```

The example records the first submission attempt per request ID before sending its only signing POST. If the response is lost, it looks up that request once. If the status remains unresolved, keep the original request ID, unsigned transaction and EVM nonce reserved. Reconcile with the status command.

```sh
java -Dloader.path="$PILOT_PROVIDER_DIR" -jar "$PILOT_APP" \
  status withdrawal-001 enrolled-key original.base64
```

The status command requests read scope. `RESERVED`, `SUBMITTED` and `UNKNOWN` indicate that reconciliation is still in progress. A missing result immediately after a timeout does not establish that dispatch failed. Keep the attempt record and reconcile through the tenant operator before taking another signing action.

On `COMPLETED`, the example verifies the recorded result against the original transaction and onboarding public key. It prints the verification status and transaction hash. Exit code `0` indicates a created challenge or verified result, `3` calls for reconciliation, `1` indicates an operation or verification error, and `2` indicates invalid arguments.

[Seallar tenant Signing API](https://seallar.com/docs/api/)
