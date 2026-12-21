#!/usr/bin/env python3
"""Independent checker for the Manteclaw x402 receipt test vectors.

Verifies every vector in this repository using ONLY the material
published here (receipt-key.json + the vector files). It does not
contact the live service and shares no code with the receipt issuer.

Requires: Python 3.10+ and the `cryptography` package
(`pip install cryptography`) for Ed25519 verification.

Exit code 0 = every expectation met:
  01 valid v2 receipt verifies (signature + all digests + retrieval)
  02 tampered v2 receipt is REJECTED (signature fails)
  03 replayed payment was REFUSED (recorded HTTP 402
     payment_replay_detected, fingerprint matches vector 01)
  04 legacy v1 receipt verifies under the v1 rules
"""
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey)

ROOT = os.path.dirname(os.path.abspath(__file__))
failures = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name +
          (f"  [{extra}]" if extra else ""))
    if not cond:
        failures.append(name)


def load_json(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return json.load(f)


def load_bytes(rel):
    with open(os.path.join(ROOT, rel), "rb") as f:
        return f.read()


def verify(receipt, pubkey_b64):
    """Verify a receipt dict per its version's published rules."""
    r = dict(receipt)
    sig = base64.b64decode(r.pop("signature"))
    if r.get("version") == 1:
        # v1: sorted-keys canonical form
        data = json.dumps(r, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    else:
        # v2: the exact transmitted bytes — same key order as received,
        # separators (",", ":"), UTF-8. Python dicts preserve the order
        # json.loads read, which is the transmitted order.
        data = json.dumps(r, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pubkey_b64))
    try:
        pub.verify(sig, data)
        return True
    except Exception:
        return False


def request_digest(method, path, raw_query, body_bytes):
    """manteclaw-request-digest/v1: SHA-256 over four '\\n'-joined lines:
    METHOD, path, sorted raw query pairs, hex sha256 of the body."""
    pairs = sorted(raw_query.split("&")) if raw_query else []
    lines = [method.upper(), path, "&".join(pairs),
             hashlib.sha256(body_bytes).hexdigest()]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


key = load_json("receipt-key.json")
PUB = key["public_key"]
check("key material is Ed25519", key.get("algorithm") == "Ed25519",
      key.get("key_id", ""))

# ---------------- vector 01: valid v2 ----------------
v1dir = "vectors/01-valid-v2-xrpl"
hdr = load_bytes(f"{v1dir}/receipt-header.b64").decode().strip()
receipt = json.loads(base64.b64decode(hdr))
check("01 receipt is version 2", receipt.get("version") == 2)
check("01 signature verifies", verify(receipt, PUB))
body = load_bytes(f"{v1dir}/response-body.json")
check("01 response_sha256 matches body",
      receipt["response_sha256"] == hashlib.sha256(body).hexdigest())
req = load_json(f"{v1dir}/request.json")
digest = request_digest(req["method"], req["path"], req["query"],
                        req["body"].encode("utf-8"))
check("01 request_sha256 recomputes", receipt["request_sha256"] == digest)
pay = load_json(f"{v1dir}/payment-header.json")
fp = "sha256:" + hashlib.sha256(pay["value"].encode()).hexdigest()
check("01 payment_fingerprint matches payment header",
      receipt["payment_fingerprint"] == fp)
retr = load_json(f"{v1dir}/retrieval-response.json")
check("01 retrieval returned the identical receipt header",
      retr.get("receipt_header") == hdr)
check("01 not_bound states the boundary",
      receipt.get("not_bound") == ["result_coverage", "response_headers"])

# ---------------- vector 02: tampered v2 ----------------
t_hdr = load_bytes("vectors/02-tampered-v2-xrpl/receipt-header.b64")
t_receipt = json.loads(base64.b64decode(t_hdr.decode().strip()))
check("02 tampered amount differs from vector 01",
      t_receipt["amount"] != receipt["amount"])
check("02 tampered receipt is REJECTED", not verify(t_receipt, PUB))

# ---------------- vector 03: replay refused ----------------
replay = load_json("vectors/03-replay-xrpl/replay-response.json")
check("03 replay error is payment_replay_detected",
      replay.get("error") == "payment_replay_detected")
check("03 replay body fingerprint matches vector 01 receipt",
      replay.get("payment_fingerprint") == receipt["payment_fingerprint"])

# ---------------- vector 04: legacy v1 ----------------
l_hdr = load_bytes("vectors/04-legacy-v1-cardano/receipt-header.b64")
l_receipt = json.loads(base64.b64decode(l_hdr.decode().strip()))
check("04 receipt is version 1", l_receipt.get("version") == 1)
check("04 v1 signature verifies (sorted-keys form)",
      verify(l_receipt, PUB))
l_body = load_bytes("vectors/04-legacy-v1-cardano/response-body.json")
check("04 response_sha256 matches body",
      l_receipt["response_sha256"] == hashlib.sha256(l_body).hexdigest())
check("04 v1 receipt has no not_bound (boundary not stated)",
      "not_bound" not in l_receipt)

print()
if failures:
    print("RESULT: FAIL —", len(failures), "check(s) failed:", failures)
    sys.exit(1)
print("RESULT: PASS — valid receipt verifies, tampered receipt is "
      "rejected, replay was refused, legacy v1 receipt verifies.")
