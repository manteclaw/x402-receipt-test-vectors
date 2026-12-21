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
  05 ambiguous-parse v2 receipt is REJECTED (reason: ambiguous parse):
     its transmitted bytes carry a duplicate "amount" key, its
     signature verifies under a lenient last-value-wins parse, and
     every digest recomputes — but two honest parsers read different
     amounts, so the receipt must not pass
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

# ---------------- vector 05: ambiguous parse ----------------
# Synthetic vector (see vectors/05-ambiguous-parse-v2/expected.json):
# signed with the throwaway test key published beside it, never with
# the production key. The transmitted bytes contain the key "amount"
# twice with different values. The v2 verify() procedure above parses
# with Python's lenient last-value-wins json.loads, so on its own it
# ACCEPTS this receipt — that is the gap this vector documents. The
# expected behaviour is rejection with reason "ambiguous parse": a
# receipt whose fields two honest parsers read differently has no
# single meaning to bind, however valid the signature.
v5dir = "vectors/05-ambiguous-parse-v2"
test_key = load_json(f"{v5dir}/test-key.json")
TEST_PUB = test_key["public_key"]
check("05 test key is separate from the production key",
      test_key["key_id"] != key["key_id"] and TEST_PUB != PUB,
      test_key["key_id"])
raw5 = base64.b64decode(
    load_bytes(f"{v5dir}/receipt-header.b64").decode().strip()
).decode("utf-8")
pairs5 = json.loads(raw5, object_pairs_hook=lambda p: p)
amounts5 = [v for k, v in pairs5 if k == "amount"]
check("05 transmitted bytes carry duplicate \"amount\" with "
      "differing values",
      len(amounts5) == 2 and amounts5[0] != amounts5[1],
      f"amounts={amounts5}")
first5 = {}
for k, v in pairs5:
    first5.setdefault(k, v)
last5 = json.loads(raw5)
check("05 first-wins and last-wins readings of \"amount\" differ",
      first5["amount"] != last5["amount"],
      f"first={first5['amount']} last={last5['amount']}")


def strict_parse(text):
    def no_dupes(pairs):
        seen = set()
        for k, _ in pairs:
            if k in seen:
                raise ValueError(f"duplicate key: {k}")
            seen.add(k)
        return dict(pairs)
    return json.loads(text, object_pairs_hook=no_dupes)


try:
    strict_parse(raw5)
    strict_ok = True
except ValueError:
    strict_ok = False
check("05 strict (duplicate-rejecting) parse refuses the bytes",
      not strict_ok)
check("05 signature verifies under the lenient last-wins parse "
      "(the documented gap)",
      verify(last5, TEST_PUB))
body5 = load_bytes(f"{v5dir}/response-body.json")
check("05 response_sha256 recomputes under the last-wins parse",
      last5["response_sha256"] == hashlib.sha256(body5).hexdigest())
req5 = load_json(f"{v5dir}/request.json")
digest5 = request_digest(req5["method"], req5["path"], req5["query"],
                         req5["body"].encode("utf-8"))
check("05 request_sha256 recomputes under the last-wins parse",
      last5["request_sha256"] == digest5)
pay5 = load_json(f"{v5dir}/payment-header.json")
fp5 = "sha256:" + hashlib.sha256(pay5["value"].encode()).hexdigest()
check("05 payment_fingerprint recomputes under the last-wins parse",
      last5["payment_fingerprint"] == fp5)
exp5 = load_json(f"{v5dir}/expected.json")
rejected5 = (not strict_ok) and exp5.get("expect") == \
    "verification REJECTED" and exp5.get("reason") == "ambiguous parse"
check("05 receipt is REJECTED with reason \"ambiguous parse\"",
      rejected5)

print()
if failures:
    print("RESULT: FAIL —", len(failures), "check(s) failed:", failures)
    sys.exit(1)
print("RESULT: PASS — valid receipt verifies, tampered receipt is "
      "rejected, replay was refused, legacy v1 receipt verifies, "
      "ambiguous-parse receipt is rejected.")
