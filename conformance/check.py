"""Run python3 conformance/check.py [jvm node rust] after building the desired CLIs.

Only exercises the process and wire contracts with a synthetic receipt. No network,
real credentials, approval authority, TLS handshake or live signature is involved.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = {
    "jvm": ["sh", ROOT / "jvm/sandbox.sh"],
    "node": ["node", ROOT / "node/sandbox.mjs"],
    "rust": [ROOT / "rust/target/debug/seallar-sandbox"],
}
CASE = json.loads((ROOT / "jvm/sdk/src/test/resources/withdrawal-example.json").read_text())
RID, KID = CASE["request_id"], CASE["key_id"]
EVM = CASE["receipt"]["data"]["evm"]
COMPLETE = dict(request_id=RID, status="COMPLETED", verified="true", transaction_hash=EVM["transaction_hash"])


def prepare(home):
    for directory in ("bin", "pq", "state", "run"):
        (home / directory).mkdir()
    helper = home / "bin/pq-transport"
    helper.write_text(f"#!{sys.executable} -I\n" + Path(__file__).with_name("fixture.py").read_text())
    helper.chmod(0o700)
    expiry = int(time.time()) + 300
    challenge = dict(protocol="seallar-sandbox/application-approval/v1", expires_at=expiry,
                     digest_b64=base64.b64encode(bytes(range(32))).decode("ascii"))
    approval = dict(expires_at=expiry, signatures=[dict(approver_id="approval-1", signature="QQ==")])
    files = {"client-id.txt": "client", "secret.txt": "offline-secret", "key-id.txt": KID,
             "server.sha256": "a" * 64, "client.sha256": "b" * 64,
             "public-key.base64": CASE["registered_public_key_der"], "run/original.base64": CASE["original"],
             "run/request-id.txt": RID, "run/approval.json": json.dumps(approval),
             "case.json": json.dumps(dict(CASE, challenge=challenge, approval=approval))}
    for name, content in files.items():
        (home / name).write_text(content + "\n")
    return dict(request_id=RID, key_id=KID, **challenge)


def run(home, sdk, command, code, calls, output=None, mode="ok"):
    env = dict(PATH=os.environ["PATH"], SBX=str(home))
    if sdk != "jvm" and mode == "external-bin":
        env["SEALLAR_SANDBOX_BIN"] = str(home / "tools")
    if sdk == "jvm" and "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    args = [*CLI[sdk], command, RID, KID, home / "run/original.base64"]
    if command == "submit":
        args.append(home / "run/approval.json")
    (home / "mode").write_text(mode)
    (home / "calls").write_text("")
    result = subprocess.run(args, cwd=home, env=env, text=True, capture_output=True, timeout=30)
    failure = home / "failure"
    if failure.exists():
        raise AssertionError(f"{sdk} {command} {mode}\n{failure.read_text()}")
    actual = " ".join((home / "calls").read_text().split())
    detail = f"{sdk} {command} {mode} exited {result.returncode}, calls={actual!r}\n{result.stdout}{result.stderr}"
    assert result.returncode == code and actual in calls.split("|"), detail
    secrets = ("offline-secret", "offline-write", "offline-read", base64.b64encode(b"client:offline-secret").decode())
    assert not any(x in result.stdout + result.stderr for x in secrets), f"{sdk} leaked a fixture credential"
    expected = [f"{k}={v}" for k, v in (output or {}).items()]
    assert result.stdout.splitlines() == expected, detail


def check(sdk, clients):
    with tempfile.TemporaryDirectory() as folder:
        home = Path(folder).resolve()
        challenge = prepare(home)
        run(home, sdk, "challenge", 1, "write key", mode="wrong-key")
        run(home, sdk, "challenge", 0, "write key challenge", challenge)
        run(home, sdk, "submit", 0, "write key submit", COMPLETE)
        run(home, sdk, "status", 0, "read status", COMPLETE)
        run(home, sdk, "status", 1, "read status", mode="bad-receipt")
        run(home, sdk, "status", 1, "read status", mode="bad-env")
        # The JVM helper reports invalid TLS evidence as an unresolved I/O failure.
        run(home, sdk, "status", 3 if sdk == "jvm" else 1, "read status", mode="bad-tls")
        run(home, sdk, "status", 1, "read status", mode="wrong-request")
        if sdk != "jvm":
            (home / "bin").rename(home / "tools")
            run(home, sdk, "status", 0, "read status", COMPLETE, mode="external-bin")
    with tempfile.TemporaryDirectory() as folder:
        home = Path(folder).resolve()
        prepare(home)
        run(home, sdk, "submit", 3, "write key submit read status",
            dict(request_id=RID, status="UNKNOWN", next="status"), mode="lost")
        # Another process using the same journal may check enrollment, never submit again.
        for other in clients:
            run(home, other, "submit", 3, "|write key", mode="duplicate")
            run(home, other, "status", 0, "read status", COMPLETE)
    print(f"{sdk} offline flow and {sdk} -> {', '.join(clients)} reconciliation passed", flush=True)


if __name__ == "__main__":
    selected = sys.argv[1:] or list(CLI)
    if not __debug__ or not all(name in CLI for name in selected):
        sys.exit("Use python3 conformance/check.py [jvm node rust] without -O")
    os.umask(0o077)
    for name in selected:
        check(name, selected)
