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
  06 payer-bound recovery cases (synthetic, receipts 1.3.4):
     a valid challenge redeems on Base (EIP-191 recovery to the
     payer) and on Solana (Ed25519 against the payer's key); an
     expired challenge, a replayed challenge and a wrong-wallet
     signature are rejected with the recorded 410 / 410 / 403
     outcomes; XRPL and Cardano refuse the challenge itself with
     the recorded 501 unsupported_on_this_rail shape. Recovery is
     server behaviour, so the checker executes the cryptography
     and the TTL arithmetic offline and asserts the recorded
     shapes of the state transitions it cannot re-execute (see
     vectors/06-payer-bound-recovery/expected.json).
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


# -- payer-bound recovery primitives (vector 06) ------------------
# Recovery signatures are checked, not just recorded, so the
# checker needs EIP-191 personal_sign recovery for the EVM rails
# and base58 decoding for Solana. `cryptography` offers neither
# secp256k1 public-key recovery nor Keccak-256 (its SHA3 is the
# NIST variant, not Keccak), so both are implemented here in pure
# Python, independently of the issuer's code.

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_KECCAK_R = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_MASK64 = (1 << 64) - 1


def _rol64(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak256(data):
    """Keccak-256 (original Keccak padding 0x01, NOT NIST SHA3)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25  # lane index x + 5*y
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8],
                                       "little")
        for rc in _KECCAK_RC:
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^
                 state[x + 15] ^ state[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1)
                 for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(
                        state[x + 5 * y], _KECCAK_R[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ (
                        (~b[(x + 1) % 5 + 5 * y]) &
                        b[(x + 2) % 5 + 5 * y])
            state[0] ^= rc
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
           0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _SECP_P == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1) * pow(2 * y1, -1, _SECP_P) % _SECP_P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, _SECP_P) % _SECP_P
    x3 = (m * m - x1 - x2) % _SECP_P
    return x3, (m * (x1 - x3) - y1) % _SECP_P


def _ec_mul(k, point):
    out = None
    while k:
        if k & 1:
            out = _ec_add(out, point)
        point = _ec_add(point, point)
        k >>= 1
    return out


def _checksum_addr(addr_hex_lower):
    digest = _keccak256(addr_hex_lower.encode("ascii")).hex()
    out = "0x"
    for ch, h in zip(addr_hex_lower, digest):
        out += ch.upper() if int(h, 16) >= 8 else ch
    return out


def evm_recover_address(message, sig):
    """Recover the EIP-191 personal_sign signer of `message` (bytes)
    from a 65-byte signature; checksummed address or None."""
    if len(sig) != 65:
        return None
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    v = sig[64]
    if v >= 27:
        v -= 27
    if v not in (0, 1) or not (0 < r < _SECP_N and 0 < s < _SECP_N):
        return None
    digest = _keccak256(
        b"\x19Ethereum Signed Message:\n"
        + str(len(message)).encode("ascii") + message)
    z = int.from_bytes(digest, "big")
    alpha = (pow(r, 3, _SECP_P) + 7) % _SECP_P
    beta = pow(alpha, (_SECP_P + 1) // 4, _SECP_P)
    y = beta if (beta % 2) == v else _SECP_P - beta
    r_point = (r, y)
    if _ec_mul(_SECP_N, r_point) is not None:
        return None
    r_inv = pow(r, -1, _SECP_N)
    q = _ec_mul(r_inv, _ec_add(
        _ec_mul(s, r_point),
        _ec_mul((-z) % _SECP_N, _SECP_G)))
    if q is None:
        return None
    pub = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return _checksum_addr(_keccak256(pub)[-20:].hex())


_B58_ALPHABET = \
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(text):
    n = 0
    for ch in text.strip():
        idx = _B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError("bad base58")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def iso_epoch(text):
    """Epoch seconds for an ISO-8601 'Z' timestamp."""
    from datetime import datetime, timezone
    return datetime.strptime(
        text, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc).timestamp()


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


# ---------------- vector 06: payer-bound recovery ----------------
# Synthetic vector set (see vectors/06-payer-bound-recovery/
# expected.json): payer-bound receipt recovery, receipts 1.3.4.
# Recovery is rail-server behaviour, not a document format, so the
# cases are recorded request/response artifacts in the pack's
# idiom. The checker EXECUTES everything that is checkable offline
# — both signature schemes (EIP-191 recovery on Base, Ed25519 on
# Solana), the challenge-message bindings, the TTL arithmetic
# against the recorded presentation times, and the issuer
# signatures of the returned receipts — and asserts the recorded
# shapes of the server-side state transitions (single-use consume,
# expiry, 501) that no offline file can re-execute. Each case's
# expected.json states which is which.
v6dir = "vectors/06-payer-bound-recovery"
keys6 = load_json(f"{v6dir}/test-keys.json")
ISSUER6 = keys6["issuer"]["public_key"]
PAYER6 = keys6["payer_evm"]["address"]
WRONG6 = keys6["wrong_wallet_evm"]["address"]
SOLPAYER6 = keys6["payer_solana"]["public_key"]
check("06 test keys are separate from the production key and "
      "the vector-05 test key",
      keys6["issuer"]["key_id"] != key["key_id"] and
      keys6["issuer"]["key_id"] != test_key["key_id"] and
      ISSUER6 != PUB and ISSUER6 != TEST_PUB,
      keys6["issuer"]["key_id"])
exp6 = load_json(f"{v6dir}/expected.json")
check("06 set is marked synthetic with an execution boundary",
      exp6.get("synthetic") is True and
      "execution_boundary" in exp6)


def check_challenge(cdir, record, expect_rail):
    """Shared challenge-shape checks: the response's message is
    the canonical manteclaw-receipt-recovery/v1 message binding
    the settlement record, and the TTL is 300 seconds. Returns
    the challenge-response dict."""
    resp = load_json(f"{cdir}/challenge-response.json")
    lines = [
        "manteclaw-receipt-recovery/v1",
        "rail: " + record["rail"],
        "call_id: " + record["call_id"],
        "payment_fingerprint: " + record["payment_fingerprint"],
        "nonce: " + resp["nonce"],
        "expires_at: " + resp["expires_at"],
    ]
    check(f"06 challenge message binds the settled call ({cdir})",
          resp.get("message") == "\n".join(lines) and
          record["rail"] == expect_rail and
          len(resp["nonce"]) == 64 and
          resp.get("single_use") is True and
          resp.get("expires_in_seconds") == 300,
          resp.get("challenge_id", ""))
    return resp


def check_returned_receipt(cdir, resp, record):
    """A successful redeem returns the call's receipt: its header
    matches the stored header file, and the receipt verifies
    under the test issuer key with matching payer and call_id."""
    hdr = load_bytes(f"{cdir}/receipt-header.b64").decode().strip()
    raw = base64.b64decode(hdr).decode("utf-8")
    status, rcpt = verify_document(raw, ISSUER6)
    rcpt = rcpt or {}
    check(f"06 redeem returns the receipt, verified under the "
          f"test issuer key ({cdir})",
          resp.get("receipt_header") == hdr and
          resp.get("recovered_via") == "payer_signature" and
          status == "verified" and
          rcpt.get("payer") == record["payer"] and
          rcpt.get("call_id") == record["call_id"])
    return rcpt


# ---- case a: valid redeem, Base (EVM personal_sign) ----
aadir = f"{v6dir}/a-valid-redeem/evm-base"
arec = load_json(f"{aadir}/settlement-record.json")
ach = check_challenge(aadir, arec, "base")
check("06a challenge TTL is 300s from the recorded issue time",
      iso_epoch(ach["expires_at"]) -
      iso_epoch("2026-12-21T00:00:00Z") == 300)
apay = load_json(f"{aadir}/payment-header.json")
check("06a payment_fingerprint recomputes from payment header",
      arec["payment_fingerprint"] ==
      "sha256:" + hashlib.sha256(apay["value"].encode()).hexdigest())
areq = load_json(f"{aadir}/redeem-request.json")
asig = bytes.fromhex(areq["body"]["signature"][2:])
check("06a redeem signature recovers to the stored payer",
      evm_recover_address(ach["message"].encode(), asig) == PAYER6,
      PAYER6)
check("06a redeem was presented inside the TTL",
      iso_epoch(areq["presented_at"]) < iso_epoch(ach["expires_at"]))
aresp = load_json(f"{aadir}/redeem-response.json")
arcpt = check_returned_receipt(aadir, aresp, arec)
abody = load_bytes(f"{aadir}/response-body.json")
check("06a returned receipt digests recompute",
      arcpt.get("response_sha256") ==
      hashlib.sha256(abody).hexdigest() and
      arcpt.get("payment_fingerprint") ==
      arec["payment_fingerprint"])

# ---- case a: valid redeem, Solana (Ed25519) ----
asdir = f"{v6dir}/a-valid-redeem/solana"
srec = load_json(f"{asdir}/settlement-record.json")
sch = check_challenge(asdir, srec, "solana")
sreq = load_json(f"{asdir}/redeem-request.json")
ssig = base64.b64decode(sreq["body"]["signature"])
try:
    Ed25519PublicKey.from_public_bytes(
        b58decode(SOLPAYER6)).verify(
            ssig, sch["message"].encode("utf-8"))
    sol_ok = True
except Exception:
    sol_ok = False
check("06a Solana redeem signature verifies against the payer "
      "public key", sol_ok and srec["payer"] == SOLPAYER6)
check("06a Solana redeem was presented inside the TTL",
      iso_epoch(sreq["presented_at"]) < iso_epoch(sch["expires_at"]))
sresp = load_json(f"{asdir}/redeem-response.json")
check_returned_receipt(asdir, sresp, srec)

# ---- case b: expired challenge ----
bdir = f"{v6dir}/b-expired-challenge"
brec = load_json(f"{bdir}/settlement-record.json")
bch = check_challenge(bdir, brec, "base")
breq = load_json(f"{bdir}/redeem-request.json")
bsig = bytes.fromhex(breq["body"]["signature"][2:])
check("06b redeem signature still recovers to the payer "
      "(expiry is the sole defect)",
      evm_recover_address(bch["message"].encode(), bsig) == PAYER6)
bresp = load_json(f"{bdir}/redeem-response.json")
bexp = load_json(f"{bdir}/expected.json")
check("06b redeem presented after expires_at is REJECTED "
      "(410 challenge_expired)",
      iso_epoch(breq["presented_at"]) >
      iso_epoch(bch["expires_at"]) and
      bresp.get("error") == "challenge_expired" and
      bexp.get("http_status") == 410 and
      bexp.get("error") == "challenge_expired",
      f"presented {breq['presented_at']}, "
      f"expired {bch['expires_at']}")

# ---- case c: replayed / consumed challenge ----
cdir = f"{v6dir}/c-replayed-challenge"
crec = load_json(f"{cdir}/settlement-record.json")
cch = check_challenge(cdir, crec, "base")
creq1 = load_json(f"{cdir}/redeem-request-1.json")
creq2 = load_json(f"{cdir}/redeem-request-2.json")
check("06c second redeem body is identical to the first "
      "(same challenge_id, same signature)",
      creq1["body"] == creq2["body"] and
      creq1["body"]["challenge_id"] == cch["challenge_id"])
csig = bytes.fromhex(creq1["body"]["signature"][2:])
check("06c first redeem signature recovers to the payer",
      evm_recover_address(cch["message"].encode(), csig) == PAYER6)
cresp1 = load_json(f"{cdir}/redeem-response-1.json")
check_returned_receipt(cdir, cresp1, crec)
cresp2 = load_json(f"{cdir}/redeem-response-2.json")
cexp = load_json(f"{cdir}/expected.json")
check("06c replayed challenge is REJECTED "
      "(410 challenge_already_used)",
      cresp2.get("error") == "challenge_already_used" and
      cexp.get("http_status") == 410 and
      cexp.get("error") == "challenge_already_used")

# ---- case d: wrong-wallet signature ----
ddir = f"{v6dir}/d-wrong-wallet"
drec = load_json(f"{ddir}/settlement-record.json")
dch = check_challenge(ddir, drec, "base")
dreq = load_json(f"{ddir}/redeem-request.json")
dsig = bytes.fromhex(dreq["body"]["signature"][2:])
drec_addr = evm_recover_address(dch["message"].encode(), dsig)
check("06d redeem signature recovers to the wrong wallet, "
      "not the payer",
      drec_addr == WRONG6 and drec_addr != PAYER6,
      f"recovered {drec_addr}")
dresp = load_json(f"{ddir}/redeem-response.json")
dexp = load_json(f"{ddir}/expected.json")
check("06d wrong-wallet redeem is REJECTED "
      "(403 signature_mismatch) and consumed the challenge",
      iso_epoch(dreq["presented_at"]) <
      iso_epoch(dch["expires_at"]) and
      dresp.get("error") == "signature_mismatch" and
      "challenge has been consumed" in dresp.get("message", "") and
      dexp.get("http_status") == 403 and
      dexp.get("error") == "signature_mismatch")

# ---- case e: unsupported rails (XRPL, Cardano) ----
edir = f"{v6dir}/e-unsupported-rail"
eexp = load_json(f"{edir}/expected.json")
for rail, form in (("xrpl", "r"), ("cardano", "addr1")):
    erec = load_json(f"{edir}/settlement-record-{rail}.json")
    eresp = load_json(f"{edir}/challenge-response-{rail}.json")
    check(f"06e {rail} challenge is REFUSED "
          f"(501 unsupported_on_this_rail), no challenge issued",
          eresp.get("error") == "unsupported_on_this_rail" and
          eresp.get("rail") == rail and
          "challenge_id" not in eresp and
          "nonce" not in eresp and
          "hashed address" in eresp.get("message", "") and
          erec["payer"].startswith(form) and
          eexp.get("http_status") == 501 and
          eexp.get("error") == "unsupported_on_this_rail",
          rail)

print()
if failures:
    print("RESULT: FAIL —", len(failures), "check(s) failed:", failures)
    sys.exit(1)
print("RESULT: PASS — valid receipt verifies, tampered receipt is "
      "rejected, replay was refused, legacy v1 receipt verifies, "
      "ambiguous-parse receipt is rejected, payer-bound recovery "
      "cases match (valid redeem on Base and Solana; expired, "
      "replayed and wrong-wallet redeems rejected; XRPL/Cardano "
      "refused 501).")
