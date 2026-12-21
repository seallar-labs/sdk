# Seallar SDK for Kotlin and Java

[한국어 안내](README.ko.md)

Use the Seallar Signing API from a JVM application. The SDK supports the tenant ERC-20 withdrawal pilot and requires Java 17 or newer. The tenant Signing API uses `https://api.seallar.com` for OAuth, approvals and signing. The gateway assigns the tenant from the enrolled sender credential.

This repository contains the SDK and a [Java Spring Boot sample](examples/spring-boot/README.md). See the [Signing API guide](https://seallar.com/docs/api/) for request fields and tenant onboarding.

## Install from this repository

From the repository root, with Java 17 or later:

```sh
cd jvm
./mvnw -Pexamples clean install
```

The build installs `com.seallar:seallar-sdk:0.1.0` into your local Maven repository. Declare it as a dependency in your own Maven project.

```xml
<dependency>
    <groupId>com.seallar</groupId>
    <artifactId>seallar-sdk</artifactId>
    <version>0.1.0</version>
</dependency>
```

Gradle consumers can use `mavenLocal()` and `implementation("com.seallar:seallar-sdk:0.1.0")`. The SDK source is distributed through this GitHub repository. See [release operations](RELEASING.md) to build the sources and API documentation archives.

## Connect with PQ mTLS

For a tenant enrolled for PQ mTLS, build the [Go transport](tools/pq-transport/README.md) with Go 1.27.4 or newer. Run this from the repository root and install the executable in a trusted location on the JVM application's host.

```sh
cd jvm/tools/pq-transport
go build -trimpath -o /absolute/path/to/seallar-pq-transport .
```

Obtain the tenant's certificate material and OAuth credentials from the operator. On a POSIX host, set the enrollment directory to mode `0700` and its regular files to `0600`. The files are `pq-roots.pem` (approved server trust roots), `pq-client.pem` (enrolled client certificate chain) and `pq-client-key.pem` (matching private key). Supply the independently approved server and client **leaf** certificate SHA-256 fingerprints as 64 lowercase hex characters. Each fingerprint hashes the DER bytes of its leaf certificate. Obtain the pins through a trusted onboarding channel and update them only after verifying the corresponding rotation. Keep the asset signing public key trusted at onboarding for receipt verification.

The transport connects directly to `api.seallar.com` and requires TLS 1.3, `X25519MLKEM768` key exchange, ML-DSA-65 certificate authentication and both expected leaf fingerprints. The gateway binds the OAuth client to its enrolled certificate. Keep the OAuth secret and private key outside the application archive and source tree.

### Kotlin and Java

Kotlin

```kotlin
import com.seallar.sdk.PqMtlsTransport
import com.seallar.sdk.SeallarClient

val transport = PqMtlsTransport.create(helper, enrollmentDir, serverLeafSha256, clientLeafSha256)
val client = SeallarClient.builder().withMtlsTransport(transport).build()
val token = client.issueToken(clientId, clientSecret, "read")
val key = client.readKey(token, enrolledKeyId)
```

Java

```java
import com.seallar.sdk.KeyDescriptor;
import com.seallar.sdk.OAuthToken;
import com.seallar.sdk.PqMtlsTransport;
import com.seallar.sdk.SeallarClient;

SeallarClient client = SeallarClient.builder()
        .withMtlsTransport(PqMtlsTransport.create(helper, enrollmentDir, serverLeafSha256, clientLeafSha256))
        .build();
OAuthToken token = client.issueToken(clientId, clientSecret, "read");
KeyDescriptor key = client.readKey(token, enrolledKeyId);
```

`helper` and `enrollmentDir` are `java.nio.file.Path` values. For tenants enrolled with DPoP, use `withDpopProofProvider(enrolledProvider)`. For an enrolled ML-DSA-65 JCA key, construct that provider with `MldsaDpopProofProvider.create(privateKey, publicKey, jcaProvider)`.

### Enrolled sandbox signing

Once your sandbox signing tenant has been activated, use its own PQ mTLS enrollment, OAuth client, signing key and approval policy. Use `withSandboxMtlsTransport(sandboxTransport)` in Kotlin or Java to select it explicitly. The existing `withMtlsTransport(transport)` and DPoP configuration select production. The sandbox client sends `X-Seallar-Environment: sandbox` with every request, requires the same response header and accepts tokens issued for the sandbox.

```kotlin
val sandboxTransport = PqMtlsTransport.create(helper, sandboxEnrollmentDir, sandboxServerLeafSha256, sandboxClientLeafSha256)
val sandboxClient = SeallarClient.builder().withSandboxMtlsTransport(sandboxTransport).build()
val sandboxToken = sandboxClient.issueToken(sandboxClientId, sandboxClientSecret, "read")
val sandboxKey = sandboxClient.readKey(sandboxToken, enrolledSandboxKeyId)
```

### Enrolled ERC-20 wallet with cumulative limits

For a sandbox application assigned a quota-managed wallet, obtain the wallet ID, the current `policy_proof` and `quota_proof`, and the trusted derived signing public key through onboarding. Build the quota intent with the request ID, business ID, active quota root and unsigned ERC-20 transfer. Persist the original intent and nonce before submitting. Use the same `QuotaWalletIntent` for every status lookup.

```kotlin
val intent = QuotaWalletIntent.of(enrolledWalletId, quotaIntentJsonBytes)
val token = sandboxClient.issueToken(sandboxClientId, sandboxClientSecret)
sandboxClient.submitQuotaWallet(token, intent)
val status = sandboxClient.quotaWalletStatus(token, intent)
if (status.status == SigningStatus.COMPLETED) {
    val receipt = sandboxClient.verifyCompletedQuotaWallet(intent, status, trustedDerivedPublicKeyDerBase64)
}
```

If submission raises `SubmissionUncertainException`, use `quotaWalletStatus` on the original intent. Keep the nonce reserved while the result is unresolved. The SDK exposes the original request-body hash before dispatch and a receipt binding hash after successful receipt verification, for your operator's ledger reconciliation.

## Submit and recover by request ID

1. Persist the request ID, signing key ID, exact unsigned transaction bytes and reserved EVM nonce. Request an approval challenge and collect signatures from the enrolled approvers.
2. Record the submission attempt before calling `submit` once. If `submit` raises `SubmissionUncertainException` after a lost response or returns a pending result, hold the original request and poll `status` with the original `WithdrawalIntent` in the same environment.
3. Reconcile `RESERVED`, `SUBMITTED`, `UNKNOWN`, or a temporary missing result with the same ID. Keep the nonce reserved and avoid another signing POST or an ID change while the outcome is unresolved. If status stays unresolved, contact the tenant operator for ledger reconciliation.
4. Verify a `COMPLETED` result against the exact original transaction and the signing public key trusted at onboarding. The application owns any decision to broadcast and track confirmations.

The status call issues `GET /v1/signing-requests/{request_id}` and requires only the `read` scope.

```kotlin
val originalIntent = com.seallar.sdk.WithdrawalIntent.of(requestId, keyId, originalBase64)
val readToken = client.issueToken(clientId, clientSecret, "read")
val recorded = client.status(readToken, originalIntent)
if (recorded.status == com.seallar.sdk.SigningStatus.COMPLETED) {
    client.verifyCompleted(originalIntent, recorded, enrolledSigningPublicKeyDerBase64)
}
```

See [isolated pilot acceptance](docs/pilot-acceptance.md) for the hardware-backed test scope and the evidence to collect for your tenant.

## License

This SDK and the example use the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
