#!/usr/bin/env python3
"""Standalone verifier for ONE Manteclaw x402 signed receipt.

Verifies a single receipt header file against a published Ed25519
public key, using the same procedure as the pack's reference
checker (check_vectors.py) but as a small, self-contained tool:
no imports from the checker, no network access, no state.

Dependency: Python 3.10+ and the `cryptography` package
(`pip install cryptography`) — the same single dependency the
pack's checker uses, for Ed25519 verification. Everything else
is the Python standard library.

Usage:
    python3 tools/verify_receipt.py RECEIPT_HEADER_FILE [options]

    RECEIPT_HEADER_FILE   a file containing the base64
                          X-MANTECLAW-RECEIPT header value
                          (e.g. vectors/01-valid-v2-xrpl/receipt-header.b64)

Options:
    --key KEY_JSON        JSON file carrying the verification key,
                          in the pack's key-file format: either a
                          top-level "public_key" (receipt-key.json,
                          vectors/05-.../test-key.json) or an
                          "issuer" object with "public_key"
                          (vectors/06-.../test-keys.json).
                          Default: the pack's receipt-key.json at
                          the repository root.
    --body FILE           response body bytes; when given,
                          response_sha256 is recomputed and compared.
    --request FILE        request description JSON in the pack's
                          request.json format (method, path, query,
                          body); when given, request_sha256 is
                          recomputed (recipe manteclaw-request-digest/v1)
                          and compared.
    --payment-header FILE payment header JSON in the pack's
                          payment-header.json format ({"value": ...});
                          when given, payment_fingerprint is
                          recomputed and compared.

Verification order (exactly):
    1. STRICT-PARSE GATE — the receipt's transmitted bytes are
       parsed strictly. A duplicate key at any object level, a
       precision-losing or non-canonical number, or bytes that are
       not valid JSON at all are rejected as "ambiguous parse"
       BEFORE any digest or signature check.
    2. DIGEST RECOMPUTATION — for each bound artifact supplied on
       the command line (response body, request description,
       payment header), its digest is recomputed and compared
       against the signed receipt field.
    3. ED25519 SIGNATURE — verified over the receipt per its
       version's rules (v2: the exact transmitted bytes without
       the signature field, in transmitted key order; v1: the
       sorted-keys canonical form).

Exit codes:
    0   valid            — gate passed, every supplied digest
                           matched, signature verified.
    2   ambiguous parse  — the strict-parse gate refused the
                           document (class "ambiguous parse").
    3   digest mismatch  — a supplied artifact's recomputed digest
                           differs from the signed receipt field
                           (class "digest mismatch").
    4   bad signature    — the Ed25519 signature does not verify,
                           or the receipt carries no usable
                           signature field (class "bad signature").
    1   usage/input error — unreadable file, invalid base64, or a
                           key file with no usable public key.
                           (Not a verdict on the receipt.)

The valid verdict is printed on stdout; each rejection class is
printed on stderr with its class name.

REPLAY BOUNDARY: this tool is stateless. It verifies a receipt
DOCUMENT — parse, digests, signature — and nothing else. It
CANNOT detect replay: refusing a re-presented payment
(vector 03's case, HTTP 402 payment_replay_detected) is a
server-side state check against the shared settlement registry,
and is outside this tool's scope. A receipt that this tool
reports as valid may still be a replay the server would refuse;
a "valid" verdict here means "this document is authentic and
unambiguous", never "this payment would be served again".
"""
import argparse
import base64
import hashlib
import json
import math
import os
import sys
from decimal import Decimal

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey)

EXIT_VALID = 0
EXIT_USAGE = 1
EXIT_AMBIGUOUS_PARSE = 2
EXIT_DIGEST_MISMATCH = 3
EXIT_BAD_SIGNATURE = 4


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
    if Decimal(token) != Decimal(value):
        raise AmbiguousParse(f"precision-losing number: {token}")
    return value


def _reject_constant(name):
    raise AmbiguousParse(f"non-canonical number literal: {name}")


def strict_parse(text):
    """Parse a receipt document strictly. Raises AmbiguousParse on
    duplicate keys at any object level, precision-losing numbers,
    non-canonical number forms, or invalid JSON."""
    try:
        return json.loads(text,
                          object_pairs_hook=_no_duplicate_keys,
                          parse_int=_strict_int,
                          parse_float=_strict_float,
                          parse_constant=_reject_constant)
    except AmbiguousParse:
        raise
    except ValueError as e:
        raise AmbiguousParse(f"not parseable as strict JSON: {e}")


def request_digest(method, path, raw_query, body_bytes):
    """manteclaw-request-digest/v1: SHA-256 over four '\\n'-joined
    lines: METHOD, path, sorted raw query pairs, hex sha256 of
    the body."""
    pairs = sorted(raw_query.split("&")) if raw_query else []
    lines = [method.upper(), path, "&".join(pairs),
             hashlib.sha256(body_bytes).hexdigest()]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def signature_verifies(receipt, pubkey_b64):
    """Verify the receipt's Ed25519 signature per its version's
    published rules. Returns False if the signature field is
    missing or unusable, or verification fails."""
    r = dict(receipt)
    sig_field = r.pop("signature", None)
    if not isinstance(sig_field, str):
        return False
    try:
        sig = base64.b64decode(sig_field)
        pub = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(pubkey_b64))
    except Exception:
        return False
    if r.get("version") == 1:
        # v1: sorted-keys canonical form
        data = json.dumps(r, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    else:
        # v2: the exact transmitted bytes — same key order as
        # received, separators (",", ":"), UTF-8.
        data = json.dumps(r, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    try:
        pub.verify(sig, data)
        return True
    except Exception:
        return False


def load_public_key(key_path):
    """Extract the base64 Ed25519 public key from a pack key file:
    a top-level "public_key", or "issuer": {"public_key": ...}."""
    with open(key_path) as f:
        doc = json.load(f)
    if isinstance(doc.get("public_key"), str):
        return doc["public_key"]
    issuer = doc.get("issuer")
    if isinstance(issuer, dict) and \
            isinstance(issuer.get("public_key"), str):
        return issuer["public_key"]
    raise ValueError(
        f"no usable public_key in key file: {key_path}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify ONE Manteclaw x402 receipt header file "
                    "(strict-parse gate, then digests, then the "
                    "Ed25519 signature). Stateless: replay refusal "
                    "is a server-side state check and is outside "
                    "this tool's scope — see the module header.")
    parser.add_argument("receipt_header",
                        help="file containing the base64 "
                             "X-MANTECLAW-RECEIPT header value")
    default_key = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        os.pardir, "receipt-key.json")
    parser.add_argument("--key", default=default_key,
                        help="key JSON file (default: the pack's "
                             "receipt-key.json)")
    parser.add_argument("--body",
                        help="response body file; recompute and "
                             "compare response_sha256")
    parser.add_argument("--request",
                        help="request.json file; recompute and "
                             "compare request_sha256")
    parser.add_argument("--payment-header",
                        help="payment-header.json file; recompute "
                             "and compare payment_fingerprint")
    args = parser.parse_args(argv)

    try:
        pubkey_b64 = load_public_key(args.key)
        with open(args.receipt_header) as f:
            header_b64 = f.read().strip()
        raw_text = base64.b64decode(header_b64).decode("utf-8")
    except Exception as e:
        print(f"ERROR (input): {e}", file=sys.stderr)
        return EXIT_USAGE

    # (1) strict-parse gate — before any digest or signature check
    try:
        receipt = strict_parse(raw_text)
    except AmbiguousParse as e:
        print(f"REJECTED — ambiguous parse: {e}", file=sys.stderr)
        return EXIT_AMBIGUOUS_PARSE
    if not isinstance(receipt, dict):
        print("REJECTED — ambiguous parse: receipt is not a JSON "
              "object", file=sys.stderr)
        return EXIT_AMBIGUOUS_PARSE

    # (2) digest recomputation over the supplied bound artifacts
    try:
        if args.body is not None:
            with open(args.body, "rb") as f:
                body = f.read()
            actual = hashlib.sha256(body).hexdigest()
            if receipt.get("response_sha256") != actual:
                print(f"REJECTED — digest mismatch: "
                      f"response_sha256 is "
                      f"{receipt.get('response_sha256')}, "
                      f"recomputed {actual}", file=sys.stderr)
                return EXIT_DIGEST_MISMATCH
        if args.request is not None:
            with open(args.request) as f:
                req = json.load(f)
            actual = request_digest(
                req["method"], req["path"], req["query"],
                req["body"].encode("utf-8"))
            if receipt.get("request_sha256") != actual:
                print(f"REJECTED — digest mismatch: "
                      f"request_sha256 is "
                      f"{receipt.get('request_sha256')}, "
                      f"recomputed {actual}", file=sys.stderr)
                return EXIT_DIGEST_MISMATCH
        if args.payment_header is not None:
            with open(args.payment_header) as f:
                pay = json.load(f)
            actual = "sha256:" + hashlib.sha256(
                pay["value"].encode()).hexdigest()
            if receipt.get("payment_fingerprint") != actual:
                print(f"REJECTED — digest mismatch: "
                      f"payment_fingerprint is "
                      f"{receipt.get('payment_fingerprint')}, "
                      f"recomputed {actual}", file=sys.stderr)
                return EXIT_DIGEST_MISMATCH
    except (OSError, ValueError, KeyError) as e:
        print(f"ERROR (input): {e}", file=sys.stderr)
        return EXIT_USAGE

    # (3) Ed25519 signature verification
    if not signature_verifies(receipt, pubkey_b64):
        print("REJECTED — bad signature: the Ed25519 signature "
              "does not verify against the key in "
              f"{args.key}", file=sys.stderr)
        return EXIT_BAD_SIGNATURE

    print(f"VALID: receipt verifies (version "
          f"{receipt.get('version')}, call_id "
          f"{receipt.get('call_id')}); strict-parse gate passed, "
          f"supplied digests match, Ed25519 signature verified. "
          f"Note: replay refusal is a server-side state check "
          f"outside this tool's scope.")
    return EXIT_VALID


if __name__ == "__main__":
    sys.exit(main())
