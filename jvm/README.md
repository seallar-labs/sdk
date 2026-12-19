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

## Kotlin and Java

Use the enrolled application's DPoP provider and OAuth credentials. For an enrolled ML-DSA-65 JCA key, construct the proof provider with `MldsaDpopProofProvider.create(privateKey, publicKey, jcaProvider)`.

Kotlin

```kotlin
import com.seallar.sdk.SeallarClient

val client = SeallarClient.builder().withDpopProofProvider(enrolledProvider).build()
val token = client.issueToken(clientId, clientSecret, "read")
val key = client.readKey(token, enrolledKeyId)
```

Java

```java
import com.seallar.sdk.KeyDescriptor;
import com.seallar.sdk.OAuthToken;
import com.seallar.sdk.SeallarClient;

SeallarClient client = SeallarClient.builder()
        .withDpopProofProvider(enrolledProvider)
        .build();
OAuthToken token = client.issueToken(clientId, clientSecret, "read");
KeyDescriptor key = client.readKey(token, enrolledKeyId);
```

## Integrate with a tenant

1. Enroll the application's OAuth credential and sender key with the tenant operator. Use the approved sender proof provider and keep its key in the application's key store.
2. Record the request ID, key ID and exact unsigned transaction bytes. Request an approval challenge and collect signatures from the enrolled approvers.
3. Submit the approved request once. If the response is lost or the request is unresolved, read its status using the same ID and retain the original transaction and nonce until reconciliation.
4. Accept the durable signed result after checking it against the original request and the public key trusted at onboarding.

The signing result is returned to the calling application. The application owns any decision to broadcast and track confirmations.

[Isolated pilot acceptance](docs/pilot-acceptance.md) specifies the evidence needed before claiming the SDK has been tested with a live tenant.

## License

This SDK and the example use the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
