# 씰라 Kotlin/JVM SDK

Java 17 이상에서 Kotlin과 Java로 씰라의 테넌트 서명 API를 호출합니다. 첫 지원 업무는 ERC-20 출금 서명입니다. OAuth 토큰 교환과 승인, 서명, 결과 조회는 모두 `https://api.seallar.com`에서 수행하며 게이트웨이가 등록된 호출 자격으로 테넌트를 결정합니다.

현재 공개본은 미리보기입니다. 격리된 실장비 시험에서 확인한 범위는 [파일럿 검증 안내](docs/pilot-acceptance.md)에서 확인할 수 있습니다.

## GitHub 소스에서 설치

이 저장소를 받은 다음 `jvm/`에서 실행하세요.

```sh
cd jvm
./mvnw -Pexamples clean install
```

이 명령으로 SDK와 예제를 시험하고, SDK를 로컬 Maven 저장소에 설치할 수 있습니다. 앱에서는 `com.seallar:seallar-sdk:0.1.0`을 의존성으로 지정합니다. Gradle에서 쓰려면 저장소에 `mavenLocal()`을 추가합니다.

## PQ mTLS로 연결하기

PQ mTLS를 등록한 테넌트에서는 Go 1.27.4 이상으로 [전송 도구](tools/pq-transport/README.md)를 빌드한 뒤 JVM 앱이 실행되는 호스트의 신뢰할 수 있는 경로에 설치합니다. 저장소 루트에서 아래 명령을 실행합니다.

```sh
cd jvm/tools/pq-transport
go build -trimpath -o /absolute/path/to/seallar-pq-transport .
```

테넌트 운영자로부터 OAuth 자격과 PQ mTLS 등록 파일을 받습니다. POSIX 호스트에서 등록 디렉터리 권한은 `0700`, 각 일반 파일의 권한은 `0600`으로 설정합니다. `pq-roots.pem`은 승인된 서버 신뢰 루트, `pq-client.pem`은 등록된 클라이언트 인증서 체인, `pq-client-key.pem`은 해당 개인키입니다.

서버와 클라이언트의 말단 인증서 DER를 각각 SHA-256으로 해시한 값이 필요합니다. 온보딩에서 신뢰할 수 있는 별도 경로로 확인한 64자리 소문자 16진수 값을 사용합니다. 결과 서명 검증에는 온보딩에서 받은 자산 서명 공개키를 사용합니다.

전송 도구는 `api.seallar.com`에 직접 연결합니다. TLS 1.3, `X25519MLKEM768` 키 교환, ML-DSA-65 인증서 인증과 두 말단 인증서 지문 검증을 모두 요구합니다. 게이트웨이는 등록된 클라이언트 인증서와 OAuth 자격을 대조합니다.

```kotlin
import com.seallar.sdk.PqMtlsTransport
import com.seallar.sdk.SeallarClient

val transport = PqMtlsTransport.create(helper, enrollmentDir, serverLeafSha256, clientLeafSha256)
val client = SeallarClient.builder().withMtlsTransport(transport).build()
val token = client.issueToken(clientId, clientSecret, "read")
val key = client.readKey(token, enrolledKeyId)
```

`helper`와 `enrollmentDir`은 `java.nio.file.Path`입니다. Java 연동 코드는 [영문 SDK 안내](README.md#connect-with-pq-mtls)에 있습니다. DPoP로 등록한 테넌트에서는 `withDpopProofProvider`를 사용합니다.

### 등록된 샌드박스에서 서명하기

샌드박스 서명 테넌트를 개통한 뒤 해당 환경에 등록된 PQ mTLS 인증서, OAuth 클라이언트, 서명 키와 승인 정책을 사용합니다. Kotlin과 Java에서 `withSandboxMtlsTransport(sandboxTransport)`로 샌드박스를 선택합니다. 기존 `withMtlsTransport(transport)`와 DPoP 설정은 운영 환경을 사용합니다. 샌드박스 클라이언트는 모든 요청에 `X-Seallar-Environment: sandbox`를 보내고, 응답의 같은 헤더 값과 해당 환경에서 발급한 토큰을 확인합니다.

```kotlin
val sandboxTransport = PqMtlsTransport.create(helper, sandboxEnrollmentDir, sandboxServerLeafSha256, sandboxClientLeafSha256)
val sandboxClient = SeallarClient.builder().withSandboxMtlsTransport(sandboxTransport).build()
val sandboxToken = sandboxClient.issueToken(sandboxClientId, sandboxClientSecret, "read")
val sandboxKey = sandboxClient.readKey(sandboxToken, enrolledSandboxKeyId)
```

### 누적 한도 적용 ERC-20 지갑

샌드박스에서 누적 한도 지갑을 배정받으면 지갑 ID, 활성 `policy_proof`와 `quota_proof`, 검증된 파생 서명 공개키를 준비합니다. 요청 ID, 업무 ID, 활성 한도 루트와 서명 전 ERC-20 원문을 담아 `QuotaWalletIntent.of(walletId, intentJsonBytes)`로 구성하고, 제출 전에 원문과 nonce를 보관합니다.

`submitQuotaWallet`을 한 번 호출하고 같은 인텐트로 `quotaWalletStatus`를 조회합니다. 응답 유실이나 `SubmissionUncertainException`이 발생해도 같은 ID를 조회하며 결과가 확정되기 전까지 nonce 예약을 유지합니다. `COMPLETED`는 `verifyCompletedQuotaWallet`에 등록된 파생 공개키를 제공해 영수증을 검증합니다. [Kotlin 예제](README.md#enrolled-erc-20-wallet-with-cumulative-limits)

## 같은 요청 ID로 결과 복구하기

1. 요청 ID, 키 ID, 서명할 원본 트랜잭션 바이트와 예약한 EVM nonce를 영속 저장소에 기록합니다. 승인 챌린지를 발급하고 등록된 승인자의 서명을 모읍니다.
2. 제출 시도를 기록하고 승인된 요청을 한 번 제출합니다. 응답을 잃거나 `SubmissionUncertainException`을 받으면 같은 환경에서 같은 `WithdrawalIntent`로 `status`를 호출합니다.
3. `status`는 `read` 범위 토큰으로 `GET /v1/signing-requests/{request_id}`를 호출합니다. `RESERVED`, `SUBMITTED`, `UNKNOWN` 또는 일시적인 조회 결과 없음 상태에서는 같은 ID로 조회를 이어갑니다. 결과가 확정될 때까지 원래 nonce를 예약 상태로 두고, 추가 서명 POST와 새 ID 발급을 보류합니다. 미확정 상태가 지속되면 테넌트 운영자에게 원장 대사를 요청합니다.
4. `COMPLETED`이면 `verifyCompleted`로 원본 거래와 신뢰하는 자산 서명 공개키에 대해 결과를 검증합니다. 브로드캐스트와 확인 추적은 호출 앱이 담당합니다.

[Java Spring Boot 예제](examples/spring-boot/README.md) · [Signing API 문서](https://seallar.com/ko/docs/api/)

SDK와 예제에는 [Apache License 2.0](LICENSE)이 적용됩니다.
