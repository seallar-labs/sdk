"""Offline stand-in for the PQ helper. Only installed in temporary test homes."""
import base64
import hashlib
import json
import sys
import traceback
from pathlib import Path
from urllib.parse import parse_qs


def b64(data):
    return base64.b64encode(data).decode("ascii")


def exchange(home):
    assert sys.argv[1:] == [str(home / "pq"), "a" * 64, "b" * 64]
    request = json.load(sys.stdin)
    assert request.keys() <= {"method", "path", "headers", "body"}
    route = request["method"], request["path"]
    headers = {key.lower(): value for key, value in request["headers"].items()}
    assert len(headers) == len(request["headers"])
    assert headers.keys() <= {"accept", "content-type", "authorization", "x-seallar-environment"}
    assert headers["x-seallar-environment"] == "sandbox"
    raw = base64.b64decode(request.get("body") or "", validate=True)
    assert len(raw) <= 640 * 1024
    case = json.loads((home / "case.json").read_text())
    mode = (home / "mode").read_text()
    rid, kid = case["request_id"], case["key_id"]
    result = case["receipt"]
    if route == ("POST", "/oauth/token"):
        assert headers["authorization"] == "Basic " + b64(b"client:offline-secret")
        assert headers["content-type"].split(";")[0] == "application/x-www-form-urlencoded"
        form = parse_qs(raw.decode(), strict_parsing=True, keep_blank_values=True)
        scope = form["scope"][0]
        assert form == {"grant_type": ["client_credentials"], "scope": [scope]}
        assert scope in ("read", "read sign")
        event = "read" if scope == "read" else "write"
        result = {"access_token": "offline-" + event, "token_type": "Bearer",
                  "scope": scope, "expires_in": 300}
    else:
        status = ("GET", "/v1/signing-requests/" + rid)
        assert headers["authorization"] == "Bearer offline-" + ("read" if route == status else "write")
        if request["method"] == "POST":
            assert headers["content-type"].split(";")[0] == "application/json"
        else:
            assert raw == b""
        if route == ("GET", "/v1/signing-keys/" + kid):
            event = "key"
            result = {"data": {"key_id": kid, "public_key_der": case["registered_public_key_der"],
                               "algorithm": "NONE_WITH_ECDSA", "signature_format": "DER",
                               "approval_required": True, "max_intent_bytes": 8192}}
            if mode == "wrong-key":
                # An independently generated and well-formed secp256k1 public key.
                result["data"]["public_key_der"] = (
                    "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEFgpuSJsLX1Dj7cN66sRieWqI8abZlBKY"
                    "nlLVLdTgKtt9J1uGR2nQz3pfeBV8qpEkyp4YMW87jEfr5nhPTt7aCg==")
        elif route == ("POST", "/v1/approval-challenges"):
            event = "challenge"
            assert json.loads(raw) == {"request_id": rid, "key_id": kid, "intent": case["original"]}
            result = {"data": case["challenge"]}
        elif route == ("POST", "/v1/signing-requests"):
            event = "submit"
            marker = hashlib.sha256(rid.encode()).hexdigest() + ".attempt"
            assert (home / "state" / "sandbox" / marker).read_bytes() == rid.encode()
            assert json.loads(raw) == {
                "target": {"kind": "key", "id": kid}, "action": "sign",
                "intent": {"request_id": rid, "original": case["original"], "approval": case["approval"]}}
        elif route == status:
            event = "status"
            if mode == "lost":
                result = {"data": {"request_id": rid, "key_id": kid, "status": "UNKNOWN"}}
            if mode == "wrong-request":
                result["data"]["request_id"] = "another-request"
            if mode == "bad-receipt":
                result["data"]["evm"]["transaction_hash"] = "0x" + "0" * 64
        else:
            raise AssertionError(route)

    with (home / "calls").open("a") as log:
        print(event, file=log)
    if event == "submit" and mode == "lost":
        sys.exit(1)  # The service received the request but no response makes it back.
    env = "production" if event == "status" and mode == "bad-env" else "sandbox"
    curve = "X25519" if event == "status" and mode == "bad-tls" else "X25519MLKEM768"
    print(json.dumps({
        "status": 200, "body": b64(json.dumps(result).encode()),
        "headers": {"Content-Type": ["application/json"], "X-Seallar-Environment": [env]},
        "tls": {"version": "TLS 1.3", "curve": curve, "alpn": "http/1.1",
                "server_key": "ML-DSA-65", "client_key": "ML-DSA-65", "verified_name": "api.seallar.com"}}))


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    if not (root / "case.json").is_file() or not __debug__:
        sys.exit(1)
    try:
        exchange(root)
    except Exception:
        (root / "failure").write_text(traceback.format_exc())
        sys.exit(1)
