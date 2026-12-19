# 씰라 Kotlin/JVM SDK

Java 17 이상에서 Kotlin과 Java로 씰라의 테넌트 서명 API를 호출합니다. 첫 지원 업무는 ERC-20 출금 서명입니다. OAuth 토큰 교환과 승인, 서명, 결과 조회는 모두 `https://api.seallar.com`에서 수행하며 게이트웨이가 등록된 호출 자격으로 테넌트를 결정합니다.

현재 공개본은 미리보기입니다. 격리된 시험 결과와 공개 테넌트 검증의 범위는 [인수 기준](docs/pilot-acceptance.md)에 분리해 기록합니다.

## GitHub 소스에서 설치

이 저장소를 받은 다음 `jvm/`에서 실행하세요.

```sh
cd jvm
./mvnw -Pexamples clean install
```

이 명령으로 SDK와 예제를 시험하고, SDK를 로컬 Maven 저장소에 설치할 수 있습니다. 앱에서는 `com.seallar:seallar-sdk:0.1.0`을 의존성으로 지정합니다. Gradle에서 쓰려면 저장소에 `mavenLocal()`을 추가합니다.

## 연동 흐름

1. 테넌트 운영자로부터 등록된 OAuth 자격, DPoP 키, 승인자와 검증 공개키를 받습니다.
2. 요청 ID와 서명할 원본을 보관합니다. 승인 챌린지를 발급하고 등록된 승인자의 서명을 모읍니다.
3. 승인된 요청을 제출합니다. 제출 후 응답을 받지 못하면 같은 ID로 상태를 조회하고 원래 nonce를 보존합니다.
4. 완료 결과의 서명을 원본 요청과 등록된 공개키로 검증합니다. 네트워크 제출은 호출 앱이 담당합니다.

[Java Spring Boot 예제](examples/spring-boot/README.md) · [Kotlin과 Java 호출 코드](README.md#kotlin-and-java) · [Signing API 문서](https://seallar.com/ko/docs/api/)

SDK와 예제에는 [Apache License 2.0](LICENSE)이 적용됩니다.
