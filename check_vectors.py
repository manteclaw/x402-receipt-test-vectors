#!/usr/bin/env python3
"""Independent checker for the Manteclaw x402 receipt test vectors.

Verifies every vector in this repository using ONLY the material
published here (receipt-key.json + the vector files). It does not
contact the live service and shares no code with the receipt issuer.

Requires: Python 3.10+ and the `cryptography` package
(`pip install cryptography`) for Ed25519 verification.

The reference verification procedure is verify_document(): it takes
the receipt's exact transmitted text and applies a STRICT-PARSE GATE
before any signature check. A document is refused with the distinct
reason "ambiguous parse" — not "bad signature" — when it contains a
duplicate key at any object level, or a number that loses precision
or is non-canonical (an integer not exactly representable as a
float64, a decimal/exponent number whose exact value differs from
its float64 reading, or a NaN/Infinity literal). Only a document
that passes the gate reaches the Ed25519 signature check.

Exit code 0 = every expectation met:
  01 valid v2 receipt verifies (signature + all digests + retrieval)
  02 tampered v2 receipt is REJECTED (reason: bad signature)
  03 replayed payment was REFUSED (recorded HTTP 402
     payment_replay_detected, fingerprint matches vector 01)
  04 legacy v1 receipt verifies under the v1 rules
  05 ambiguous-parse v2 receipt is REJECTED by the procedure itself
     (reason: ambiguous parse): its transmitted bytes carry a
     duplicate "amount" key, so the strict-parse gate refuses it
     before the signature check — even though its signature
     verifies under a lenient last-value-wins parse and every
     digest recomputes. (The pre-hardening procedure, which parsed
     leniently, accepted it; the checker still demonstrates that
     lenient-parse signature validity to show why the gate runs
     first.)
"""
import base64
import hashlib
import json
import math
import os
import sys
from decimal import Decimal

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


class AmbiguousParse(ValueError):
    """A receipt document whose field set has no single meaning:
    duplicate keys, or numbers that different honest parsers read
    as different values."""


def _no_duplicate_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise AmbiguousParse(f"duplicate key: {k!r}")
        seen.add(k)
    return dict(pairs)


def _strict_int(token):
    value = int(token)
    try:
        exact = int(float(value)) == value
    except OverflowError:
        exact = False
    if not exact:
        raise AmbiguousParse(
            f"integer not exactly representable as float64: {token}")
    return value


def _strict_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise AmbiguousParse(f"non-finite number: {token}")
    # The token is unambiguous only if its exact decimal value is
    # the value every float64 parser produces; otherwise a decimal
    # reader and a float reader extract different numbers.
    if Decimal(token) != Decimal(value):
        raise AmbiguousParse(f"precision-losing number: {token}")
    return value


def _reject_constant(name):
    raise AmbiguousParse(f"non-canonical number literal: {name}")


def strict_parse(text):
    """Parse a receipt document strictly. Raises AmbiguousParse on
    duplicate keys at any object level, precision-losing numbers,
    or non-canonical number forms."""
    return json.loads(text,
                      object_pairs_hook=_no_duplicate_keys,
                      parse_int=_strict_int,
                      parse_float=_strict_float,
                      parse_constant=_reject_constant)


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


def verify_document(raw_text, pubkey_b64):
    """The reference verification procedure, over the receipt's
    exact transmitted text. Returns (status, receipt): status is
    "verified", "ambiguous parse" (the strict-parse gate refused
    the bytes before any signature check; receipt is None), or
    "bad signature"."""
    try:
        receipt = strict_parse(raw_text)
    except AmbiguousParse:
        return "ambiguous parse", None
    if verify(receipt, pubkey_b64):
        return "verified", receipt
    return "bad signature", receipt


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
raw1 = base64.b64decode(hdr).decode("utf-8")
status1, receipt = verify_document(raw1, PUB)
receipt = receipt or {}
check("01 receipt is version 2", receipt.get("version") == 2)
check("01 signature verifies", status1 == "verified")
body = load_bytes(f"{v1dir}/response-body.json")
check("01 response_sha256 matches body",
      receipt.get("response_sha256") == hashlib.sha256(body).hexdigest())
req = load_json(f"{v1dir}/request.json")
digest = request_digest(req["method"], req["path"], req["query"],
                        req["body"].encode("utf-8"))
check("01 request_sha256 recomputes", receipt.get("request_sha256") == digest)
pay = load_json(f"{v1dir}/payment-header.json")
fp = "sha256:" + hashlib.sha256(pay["value"].encode()).hexdigest()
check("01 payment_fingerprint matches payment header",
      receipt.get("payment_fingerprint") == fp)
retr = load_json(f"{v1dir}/retrieval-response.json")
check("01 retrieval returned the identical receipt header",
      retr.get("receipt_header") == hdr)
check("01 not_bound states the boundary",
      receipt.get("not_bound") == ["result_coverage", "response_headers"])

# ---------------- vector 02: tampered v2 ----------------
t_hdr = load_bytes("vectors/02-tampered-v2-xrpl/receipt-header.b64")
raw2 = base64.b64decode(t_hdr.decode().strip()).decode("utf-8")
status2, t_receipt = verify_document(raw2, PUB)
t_receipt = t_receipt or {}
check("02 tampered amount differs from vector 01",
      t_receipt.get("amount") != receipt.get("amount"))
check("02 tampered receipt is REJECTED", status2 == "bad signature",
      f"reason: {status2}")

# ---------------- vector 03: replay refused ----------------
replay = load_json("vectors/03-replay-xrpl/replay-response.json")
check("03 replay error is payment_replay_detected",
      replay.get("error") == "payment_replay_detected")
check("03 replay body fingerprint matches vector 01 receipt",
      replay.get("payment_fingerprint") == receipt["payment_fingerprint"])

# ---------------- vector 04: legacy v1 ----------------
l_hdr = load_bytes("vectors/04-legacy-v1-cardano/receipt-header.b64")
raw4 = base64.b64decode(l_hdr.decode().strip()).decode("utf-8")
status4, l_receipt = verify_document(raw4, PUB)
l_receipt = l_receipt or {}
check("04 receipt is version 1", l_receipt.get("version") == 1)
check("04 v1 signature verifies (sorted-keys form)",
      status4 == "verified")
l_body = load_bytes("vectors/04-legacy-v1-cardano/response-body.json")
check("04 response_sha256 matches body",
      l_receipt.get("response_sha256") ==
      hashlib.sha256(l_body).hexdigest())
check("04 v1 receipt has no not_bound (boundary not stated)",
      "not_bound" not in l_receipt)

# ---------------- vector 05: ambiguous parse ----------------
# Synthetic vector (see vectors/05-ambiguous-parse-v2/expected.json):
# signed with the throwaway test key published beside it, never with
# the production key. The transmitted bytes contain the key "amount"
# twice with different values. The reference procedure's strict-parse
# gate refuses the bytes before any signature check, so the
# procedure itself rejects this receipt with reason "ambiguous
# parse". Historical note: the pre-hardening procedure parsed with
# Python's lenient last-value-wins json.loads and ACCEPTED this
# receipt — the checks below still demonstrate that lenient-parse
# signature validity, which is exactly why the gate has to run
# first: a receipt whose fields two honest parsers read differently
# has no single meaning to bind, however valid the signature.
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
try:
    strict_parse(raw5)
    strict_ok = True
except AmbiguousParse:
    strict_ok = False
check("05 strict-parse gate refuses the bytes", not strict_ok)
check("05 signature verifies under the lenient last-wins parse "
      "(valid signature — the gate, not the signature, rejects it)",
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
status5, _receipt5 = verify_document(raw5, TEST_PUB)
exp5 = load_json(f"{v5dir}/expected.json")
rejected5 = status5 == "ambiguous parse" and \
    exp5.get("expect") == "verification REJECTED" and \
    exp5.get("reason") == "ambiguous parse"
check("05 receipt is REJECTED with reason \"ambiguous parse\"",
      rejected5, f"procedure status: {status5}")

print()
if failures:
    print("RESULT: FAIL —", len(failures), "check(s) failed:", failures)
    sys.exit(1)
print("RESULT: PASS — valid receipt verifies, tampered receipt is "
      "rejected, replay was refused, legacy v1 receipt verifies, "
      "ambiguous-parse receipt is rejected.")
