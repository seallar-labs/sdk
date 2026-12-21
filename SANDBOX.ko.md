# 고객 샌드박스 서명

[English](SANDBOX.md) · 시험 체인 31337에서 승인된 ERC-20 이체 한 건에 서명하고 영수증을 확인합니다. 거래를 블록체인에 전송하지 않습니다.

## 검증한 버전과 범위

[커밋 `98fd0a4`](https://github.com/seallar-labs/sdk/commit/98fd0a47d982898abbc66006fed2d73e55681bcf)의 Node.js와 Rust CLI를 Linux AMD64 환경에서 각각 시험했습니다. 등록한 고정 IP에서 `api.seallar.com`으로 서로 다른 요청을 보냈습니다. 각 요청에서 SBX01이 한 번 서명했고, 별도로 조회한 영수증이 제출 응답 및 PostgreSQL 19 원장 기록과 일치했습니다.

두 클라이언트는 샌드박스 출시 후보입니다. 각 앱의 고정 IP, 인증서와 승인 정책은 연동 전에 별도로 확인하세요.

## 접속과 설정

[고객 콘솔](https://console.seallar.com/sandbox/access)에서 배정된 앱을 선택하고 ML-DSA-65 공개 말단 인증서 한 장과 고정 공인 출구 IPv4를 등록하세요. 검증 코드가 만료되기 전에 SDK 서버에서 별도로 받은 접속 검증 도구를 실행하세요. 승인 후 OAuth 조회 권한을 확인하고, 서명 권한과 거래 승인자를 별도로 준비하세요.

macOS 또는 Linux에서 앱마다 전용 폴더를 두고 유지하세요. 폴더 권한은 0700, 인증 정보와 승인 파일은 0600으로 설정합니다. 키, 토큰, 승인 파일을 지원팀에 보내지 마세요. 아래 명령은 새 작업 폴더에 공개 GitHub 저장소를 복제합니다. 설치 전에 출력된 커밋을 담당자가 확인한 버전과 대조하세요.

```sh
umask 077
export SBX="$HOME/seallar-sandbox"
mkdir -p "$SBX/bin" "$SBX/pq" "$SBX/state" "$SBX/run"
chmod 700 "$SBX" "$SBX/bin" "$SBX/pq" "$SBX/state" "$SBX/run"
git clone https://github.com/seallar-labs/sdk.git "$SBX/sdk"
git -C "$SBX/sdk" checkout --detach 98fd0a47d982898abbc66006fed2d73e55681bcf
git -C "$SBX/sdk" rev-parse HEAD
```

아래 파일을 `$SBX`에 준비하세요. 각 설정값은 한 줄로 저장하고 인증서 지문 두 개와 서명 공개키를 신뢰할 수 있는 경로로 대조하세요. Go 1.27.4 이상으로 공통 전송 도구를 빌드하세요. Node.js와 Rust는 Java 설치가 필요 없습니다.

```text
pq/pq-client.pem        ML-DSA-65 client chain, leaf first
pq/pq-client-key.pem    local client key
pq/pq-roots.pem         enrolled sandbox API trust roots
server.sha256           server leaf DER SHA-256, lowercase hex
client.sha256           client leaf DER SHA-256, lowercase hex
client-id.txt           sandbox OAuth client ID (read sign)
secret.txt              sandbox OAuth client secret
public-key.base64       enrolled transaction signing public key, DER Base64
key-id.txt              registered test signing key ID
run/request-id.txt      unique signing request ID
run/original.base64     original unsigned EIP-1559 transfer, Base64
run/approval.json       approved proof, needed only for submit
```

```sh
(cd "$SBX/sdk/jvm/tools/pq-transport" && go build -trimpath -o "$SBX/bin/pq-transport" .)
```

Node.js·Rust CLI에서 인증 정보 폴더의 실행 권한이 제한된 경우, 신뢰하는 pq-transport를 설치한 본인 소유의 절대 디렉터리를 `SEALLAR_SANDBOX_BIN`으로 지정할 수 있습니다. 외부 입력을 경로로 사용하지 마세요.

## CLI 하나 선택

같은 터미널에서 선택한 언어의 블록 하나만 실행하세요. 오류가 나면 멈추세요. 새 터미널에서는 `export SBX`부터 다시 실행합니다.

### Node.js 24+

```sh
(cd "$SBX/sdk" && npm ci --ignore-scripts)
export SBX="$HOME/seallar-sandbox"
seallar_sandbox() {
  node "$SBX/sdk/node/sandbox.mjs" "$@"
}
seallar_sandbox --help
```

### Rust 1.88+

```sh
cargo build --locked --manifest-path "$SBX/sdk/rust/Cargo.toml"
export SBX="$HOME/seallar-sandbox"
seallar_sandbox() {
  "$SBX/sdk/rust/target/debug/seallar-sandbox" "$@"
}
seallar_sandbox --help
```

### JVM · JDK 17+

```sh
(cd "$SBX/sdk/jvm" && ./mvnw -Pexamples clean verify)
export SBX="$HOME/seallar-sandbox"
seallar_sandbox() {
  sh "$SBX/sdk/jvm/sandbox.sh" "$@"
}
seallar_sandbox --help
```

## 승인, 한 번만 제출, 영수증 검증

서명 요청 ID, 키, 원문 바이트와 nonce를 함께 보관하세요. 처음 시작하는 거래에는 고유한 서명 요청 ID를 사용하세요.

```sh
RID="$(cat "$SBX/run/request-id.txt")"
KEY="$(cat "$SBX/key-id.txt")"
TX="$SBX/run/original.base64"
seallar_sandbox challenge "$RID" "$KEY" "$TX"
```

등록된 승인자와 원문, 체인, 토큰, 수신자, 금액, nonce, 요청 ID와 키 ID, 승인 다이제스트, 만료 시각을 대조합니다. [승인 파일](jvm/examples/spring-boot/README.md#activate-sandbox-signing-in-the-example)에는 정수 `expires_at`과 승인자별 `approver_id`, `signature`가 포함된 `signatures` 배열이 필요합니다. `$SBX/run/approval.json`에 저장하고 만료 전 한 번만 제출하세요.

```sh
seallar_sandbox submit "$RID" "$KEY" "$TX" "$SBX/run/approval.json"
```

제출을 시도한 뒤에는 원래 입력값으로 다음 조회만 실행하세요.

```sh
seallar_sandbox status "$RID" "$KEY" "$TX"
```

같은 ID, `status=COMPLETED`, `verified=true`와 일치하는 `transaction_hash`를 확인하세요. 세 CLI는 같은 호스트의 `$SBX/state/sandbox`에 제출 기록을 공유합니다. 실패해도 기록을 보존하세요. UNKNOWN, 시간 초과, 조회 누락 또는 미확정 상태라면 nonce를 유지하고 대사를 요청하세요. ID, 폴더, 언어나 호스트를 바꿔 다시 제출하지 마세요.

## 앱 연동

### Node.js와 TypeScript

앱 폴더에서 `npm install --ignore-scripts --install-links "$SBX/sdk"`로 검토한 소스를 설치하세요. 서명 기능은 ESM의 signing 경로에 있습니다. 기본 `@seallar/sdk`는 공개 시뮬레이터를 호출합니다. 다음 코드는 기존 요청만 조회합니다.

```js
import { createSandboxSigningClient } from '@seallar/sdk/signing';

export async function lookup(requestId, keyId, original) {
  const client = createSandboxSigningClient({ directory: process.env.SBX });
  const receipt = await client.status({ requestId, keyId, original });
  if (!receipt.verified) return { status: receipt.status };
  return { status: receipt.status, transactionHash: receipt.transactionHash };
}
```

새 거래는 위 세 필드를 담은 객체로 `await client.challenge(intent)`를 호출하세요. 외부 승인 후 JSON을 파싱한 객체를 사용해 `await client.submit(intent, proof)`를 한 번만 호출합니다. [타입 정의](node/signing.d.mts)를 참고하세요.

### Rust

`cargo add --path "$SBX/sdk/rust"`로 로컬 의존성을 추가하세요. 동기식 클라이언트입니다. 기존 요청은 다음과 같이 조회합니다.

```rust
use seallar_sdk::{SandboxClient, SigningResult, WithdrawalIntent};

pub fn lookup(rid: &str, key: &str, original: &str)
    -> Result<SigningResult, Box<dyn std::error::Error>>
{
    let client = SandboxClient::open(std::env::var("SBX")?)?;
    let intent = WithdrawalIntent::new(rid, key, original)?;
    Ok(client.status(&intent)?)
}
```

새 거래라면 `client.challenge(&intent)?`로 승인을 요청하고 승인받은 JSON 문자열을 `client.submit(&intent, &approval_json)?`에 한 번만 전달하세요. `SigningResult::Completed { transaction_hash }`일 때만 검증이 끝난 것입니다.

JVM 앱에서는 [Kotlin과 Java 예제](jvm/README.ko.md#등록된-샌드박스에서-서명하기)를 참고하세요.

## 개발자용 로컬 시험

세 도구 모음과 Python 3.10 이상을 설치한 뒤 SDK 루트에서 실행하세요. 마지막 시험은 모의 전송 도구와 공개 서명 예제를 사용하며 게이트웨이에 접속하지 않습니다.

```sh
npm ci --ignore-scripts && npm run check
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --locked --manifest-path rust/Cargo.toml
(cd jvm && ./mvnw -Pexamples clean verify)
(cd jvm/tools/pq-transport && go test ./...)
python3 conformance/check.py
```
