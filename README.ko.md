# 씰라 SDK

애플리케이션과 이용 환경에 맞는 SDK를 선택하세요.

| SDK | 용도 |
| --- | --- |
| Node.js (`@seallar/sdk`) | 공개 시뮬레이터용 Node.js SDK입니다. |
| [Node.js / TypeScript](./SANDBOX.ko.md) | 고객 샌드박스 서명용 `@seallar/sdk/signing`과 Node.js CLI를 제공합니다. |
| [Rust](./SANDBOX.ko.md) | 고객 샌드박스 서명용 `seallar-sdk`와 `seallar-sandbox` CLI를 제공합니다. |
| [Kotlin/JVM](./jvm/README.ko.md) | `api.seallar.com`에 PQ mTLS로 연결하는 Kotlin·Java 클라이언트와 Spring Boot 예제를 제공합니다. [등록된 샌드박스에서 서명](./jvm/README.ko.md#등록된-샌드박스에서-서명하기)할 수 있습니다. ERC-20 참조 흐름은 격리된 SBX01 실장비 테넌트에서 검증했습니다. |

[고객 샌드박스](./SANDBOX.ko.md)는 검토한 소스 묶음으로 시작하세요. Node.js와 Rust는 각각 실제 SBX01 서명, 영수증 재조회, 원장 대사까지 검증한 샌드박스 출시 후보입니다. npm 시뮬레이터 0.1.1에는 서명 모듈이 없습니다.

## Node.js 공개 시뮬레이터

위임된 요청이 승인 기준에 맞는지 확인하고 샌드박스에서 승인과 실행을 체험합니다. 실제 서명이나 자산 전송은 일어나지 않습니다. Node.js 24 이상에서 동작하며 ESM과 TypeScript 타입을 제공합니다.

[한국어 API 문서](https://seallar.com/ko/docs/agents/) · [브라우저에서 정책 체험](https://seallar.com/ko/demo/policy/) · [English](./README.md)

## 요청 미리보기

npm 0.1.1은 이전 시뮬레이터 주소를 사용합니다. 새 주소로 미리보기를 실행하려면 이 저장소의 루트에서 의존성을 설치한 뒤 아래 예제를 실행하세요.

```sh
npm ci --ignore-scripts
```

아래 예제는 한도 100 DemoUSD, 자동 승인 기준 20 DemoUSD인 구매 위임을 가정합니다. 금액은 최소 화폐 단위로 입력합니다. 미리보기에서는 위임을 생성하거나 거래를 실행하지 않습니다.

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

샌드박스 API를 사용할 수 있는 환경에서는 요청 금액에 따라 결과가 달라집니다.

| 요청 금액 | `amount_minor` | 결과 |
| --- | ---: | --- |
| 15 DemoUSD | 1500 | `APPROVED` · 자동 승인 |
| 75 DemoUSD | 7500 | `PENDING_APPROVAL` · 두 명의 승인 필요 |
| 110 DemoUSD | 11000 | `DENIED` · 예산 초과 |

## 샌드박스 실행

`createClient({ environment: 'sandbox' })`로 환경을 명시합니다. 시뮬레이터는 `https://api.seallar.com/v1`로만 요청을 보냅니다. 이전 주소를 `SEALLAR_BASE_URL`에 설정했다면 해당 환경 변수를 해제하세요. 운영 환경, 다른 API 주소, 외부 인증 정보와 리다이렉트는 허용하지 않습니다. 예시 데이터만 사용하세요.

SDK는 `X-Seallar-Environment: sandbox`를 보내고 오류를 포함한 모든 응답에서 같은 헤더를 확인합니다. 헤더가 없거나 값이 다르면 `environment_mismatch` 오류가 발생합니다. 원래 요청의 결과를 확인한 뒤 재시도 여부를 결정하세요.

1. `client.createDelegation(policy)`로 임시 위임을 생성합니다. 반환된 소유자(`owner`)와 에이전트(`agent`) 권한을 분리해 관리하세요.
2. `requestId()`로 새 ID를 만들어 보관한 뒤 `agent.propose({ ...draft, request_id: id })`로 요청합니다.
3. 승인 대기 중이면 `owner.approve(id, role)`을 사용합니다. `mandate`, `risk`, `operations` 중 서로 다른 두 역할이 승인해야 합니다.
4. 승인된 요청에 `agent.execute(id)`를 호출합니다. `verifyReceipt(execution)`은 실행 결과의 체크섬을 확인합니다. 실제 결제나 전자 서명을 증명하지 않습니다.
5. 소유자는 `owner.history()`로 내역을 조회하고 `owner.revoke()`로 위임을 철회할 수 있습니다.

응답이 끊기면 SDK가 원래 요청을 한 번 조회할 수 있습니다. `SandboxError`의 `uncertain`이 참이면 같은 위임에서 `agent.get(id)`로 결과를 확인하세요. 같은 업무를 새 요청으로 반복하지 마세요.

## 저장소에서 확인하기

`npm test`는 외부 API 호출이나 인증 없이 실행됩니다. 개발 의존성을 `npm ci --ignore-scripts`로 설치하면 `npm run check`로 TypeScript 검사까지 실행할 수 있습니다.

## 라이선스

Node.js 샌드박스 SDK는 0.1.1부터 [Apache License 2.0](./LICENSE)으로 제공합니다. 저작권 표기는 [NOTICE](./NOTICE)에서 확인할 수 있습니다. 이 라이선스는 SDK에 적용됩니다. 씰라 호스팅 서비스의 이용 권한은 별도입니다.

연동 문의는 [contact@seallar.com](mailto:contact@seallar.com)으로 보내 주세요.
