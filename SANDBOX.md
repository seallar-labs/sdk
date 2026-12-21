# Enrolled sandbox signing

[한국어](SANDBOX.ko.md) · Sign one approved ERC-20 test transfer on chain 31337 and verify its receipt. No command broadcasts to a blockchain.

## Tested revision and scope

We tested the Node.js and Rust CLIs at [commit `98fd0a4`](https://github.com/seallar-labs/sdk/commit/98fd0a47d982898abbc66006fed2d73e55681bcf) on Linux AMD64. Each client submitted a distinct request to `api.seallar.com` from a registered static IP. SBX01 signed once per request. Each independently retrieved receipt matched the submission response and the PostgreSQL 19 ledger.

Both clients are sandbox release candidates. Verify the static IP, certificate and approval policy for each application before integration.

## Connect an enrolled application

In the [customer console](https://console.seallar.com/sandbox/access), select the assigned app, register only the public ML-DSA-65 leaf certificate, and request its static public egress IPv4. Prove the IP and certificate on the SDK host using the separately provided onboarding probe before the code expires. Wait for approval and confirm OAuth read access. Arrange separate signing access and registered approvers.

Use macOS or Linux. Keep one private, persistent directory per application. Use mode 0700 for private directories and 0600 for files holding credentials or approvals. Do not send keys, tokens or proof files to support. Clone the public GitHub repository into a fresh workspace. Before installation, compare the printed commit with the revision confirmed by your onboarding contact.

```sh
umask 077
export SBX="$HOME/seallar-sandbox"
mkdir -p "$SBX/bin" "$SBX/pq" "$SBX/state" "$SBX/run"
chmod 700 "$SBX" "$SBX/bin" "$SBX/pq" "$SBX/state" "$SBX/run"
git clone https://github.com/seallar-labs/sdk.git "$SBX/sdk"
git -C "$SBX/sdk" checkout --detach 98fd0a47d982898abbc66006fed2d73e55681bcf
git -C "$SBX/sdk" rev-parse HEAD
```

Place each file below in `$SBX`. Use one line per value and confirm both leaf fingerprints and the transaction signing public key independently. Build the helper using Go 1.27.4+ from the verified checkout. Java is optional for Node.js and Rust.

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

For a noexec credential volume, the Node.js and Rust CLIs accept `SEALLAR_SANDBOX_BIN` as the absolute directory of your trusted pq-transport executable. Use an operator-owned directory and keep this setting independent of request data.

## Choose one CLI

In the same shell, execute only the block for your runtime. Stop on any error. For a new shell, restore just the block starting at `export SBX`.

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

## Approve, submit once and reconcile

Keep the ID, key, exact unsigned bytes and nonce together. Use a fresh signing ID for a new operation.

```sh
RID="$(cat "$SBX/run/request-id.txt")"
KEY="$(cat "$SBX/key-id.txt")"
TX="$SBX/run/original.base64"
seallar_sandbox challenge "$RID" "$KEY" "$TX"
```

Review the original bytes, chain, token, recipient, amount, nonce, IDs, digest and expiry with your registered approvers. Obtain the [approval proof](jvm/examples/spring-boot/README.md#activate-sandbox-signing-in-the-example) containing integer `expires_at` and `signatures` entries with `approver_id` and `signature`. Save it as `$SBX/run/approval.json`. Submit once before expiry.

```sh
seallar_sandbox submit "$RID" "$KEY" "$TX" "$SBX/run/approval.json"
```

After an attempt, use only this lookup with the original inputs.

```sh
seallar_sandbox status "$RID" "$KEY" "$TX"
```

Confirm the same ID, `status=COMPLETED`, `verified=true` and a matching `transaction_hash`. The three CLIs share a local attempt journal under `$SBX/state/sandbox` on this host. Keep it even on failure. For UNKNOWN, timeouts, a missing record or an unresolved status, reserve the nonce and ask for reconciliation. Never resubmit using another ID, directory, language or host.

## Integrate with your application

### Node.js and TypeScript

From your app directory install the reviewed source with `npm install --ignore-scripts --install-links "$SBX/sdk"`. Use the ESM signing entry point. The base `@seallar/sdk` import runs the public simulator. This example only reads an existing operation.

```js
import { createSandboxSigningClient } from '@seallar/sdk/signing';

export async function lookup(requestId, keyId, original) {
  const client = createSandboxSigningClient({ directory: process.env.SBX });
  const receipt = await client.status({ requestId, keyId, original });
  if (!receipt.verified) return { status: receipt.status };
  return { status: receipt.status, transactionHash: receipt.transactionHash };
}
```

For a new request, call `await client.challenge(intent)` with the same three fields. After external approval, call `await client.submit(intent, proof)` once. Use a parsed proof object. See [types](node/signing.d.mts).

### Rust

Add the local dependency with `cargo add --path "$SBX/sdk/rust"`. The client is synchronous. Read an existing operation as follows.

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

For a new operation use `client.challenge(&intent)?` and then `client.submit(&intent, &approval_json)?` once with the approved JSON string. Only `SigningResult::Completed { transaction_hash }` indicates verified completion.

For JVM applications see [Kotlin and Java](jvm/README.md#enrolled-sandbox-signing).

## Local checks for maintainers

Run from the source root with Python 3.10+ after installing the three toolchains. The last test uses a synthetic subprocess and a public signed fixture. It never contacts the gateway.

```sh
npm ci --ignore-scripts && npm run check
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --locked --manifest-path rust/Cargo.toml
(cd jvm && ./mvnw -Pexamples clean verify)
(cd jvm/tools/pq-transport && go test ./...)
python3 conformance/check.py
```
