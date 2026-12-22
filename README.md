# Manteclaw x402 receipt test vectors

Real receipts from the live Manteclaw x402 service, published so anyone
can check the receipt claims independently — no trust in this repo
required beyond the published public key.

Every paid call to the Manteclaw x402 rails (Base, Solana, XRPL,
Cardano, Polygon) returns a signed receipt in the
`X-MANTECLAW-RECEIPT` response header. Vectors 01–04 are actual
receipts issued by the production service (self-test payments from the
service's own dedicated buyer wallets — the same calls used to prove
the system end-to-end), plus the artifacts needed to verify them.
Vector 05 is a synthetic parse-ambiguity case, marked as such
wherever it appears; it is signed with a throwaway test key, never
the production key. Vector 06 is a synthetic set covering
payer-bound receipt recovery (receipts 1.3.4): recovery is
rail-server behaviour rather than a document format, so its cases
are recorded request/response artifacts built with throwaway test
keys, and each case states plainly which of its assertions the
checker executes and which are recorded protocol shapes.

## Run the checker

```bash
pip install cryptography
python3 check_vectors.py
```

Expected result: the valid receipt verifies, the tampered receipt is
rejected, the replayed payment is shown refused, the legacy v1
receipt verifies under the v1 rules, the ambiguous-parse receipt
is rejected (reason: ambiguous parse) even though its signature
verifies under a lenient parse, and the payer-bound recovery cases
match: a valid challenge redeems on Base and on Solana, while an
expired challenge, a replayed challenge and a wrong-wallet
signature are rejected and the XRPL/Cardano challenge requests are
refused with 501. The checker uses only the files
in this repo; it never contacts the live service and shares no code
with the receipt issuer.

## Standalone verifier

`tools/verify_receipt.py` verifies ONE receipt on its own — the
same procedure as the checker above, packaged as a small
standalone tool for a receipt you hold, rather than a run over
the whole pack. Its one dependency is the same as the checker's:
Python 3.10+ and the `cryptography` package
(`pip install cryptography`).

```bash
python3 tools/verify_receipt.py vectors/01-valid-v2-xrpl/receipt-header.b64 \
    --body vectors/01-valid-v2-xrpl/response-body.json \
    --request vectors/01-valid-v2-xrpl/request.json \
    --payment-header vectors/01-valid-v2-xrpl/payment-header.json
```

The key defaults to this repo's `receipt-key.json`; pass
`--key` with a vector's own key file (e.g. vector 05's
`test-key.json`, or vector 06's `test-keys.json`, whose issuer key
it reads) to verify receipts signed with those test keys. The
`--body`, `--request` and `--payment-header` arguments are
optional: each one supplied is recomputed and compared against
the signed receipt field.

Verification order is fixed: (1) the strict-parse gate —
duplicate keys, precision-losing or non-canonical numbers are
rejected as "ambiguous parse" before anything else; (2) digest
recomputation over the supplied bound artifacts; (3) the Ed25519
signature check. Outcomes are distinct exit codes:

| Exit | Outcome |
|---|---|
| 0 | Valid — gate passed, supplied digests match, signature verifies |
| 2 | Rejected — ambiguous parse |
| 3 | Rejected — digest mismatch |
| 4 | Rejected — bad signature |
| 1 | Usage/input error (unreadable file, bad base64, unusable key file) — not a verdict on the receipt |

**Replay boundary:** the tool is stateless and verifies a receipt
document only. It cannot detect replay — refusing a re-presented
payment (vector 03's case) is a server-side state check against
the shared settlement registry, outside this tool's scope. A
"valid" verdict means the document is authentic and unambiguous,
never that the payment would be served again.

## The vectors

| Vector | What it is | Expected |
|---|---|---|
| `vectors/01-valid-v2-xrpl` | A real v2 receipt (XRPL rail, `GET /status`, 2000 drops XRP, issued 2026-12-21) with its response body, request description, payment header, and the live `/receipt` retrieval response | Verifies |
| `vectors/02-tampered-v2-xrpl` | Vector 01 with `amount` changed to `999999999` after signing, original signature kept | Verification **fails** |
| `vectors/03-replay-xrpl` | Vector 01's exact payment header re-presented to the same route, captured live | Refused: HTTP 402, `payment_replay_detected` |
| `vectors/04-legacy-v1-cardano` | A real v1 receipt (Cardano rail, issued 2026-12-14) with its response body | Verifies under the v1 rules |
| `vectors/05-ambiguous-parse-v2` | A **synthetic** v2 receipt whose transmitted bytes carry the key `amount` twice with different values, signed with the throwaway test key published beside it (never the production key); every digest recomputes under a last-value-wins parse | Verification **rejected**: ambiguous parse |
| `vectors/06-payer-bound-recovery` | A **synthetic** set for payer-bound receipt recovery (receipts 1.3.4), built with throwaway test keys: five cases as request/response artifacts — valid redeem (Base + Solana), expired challenge, replayed challenge, wrong-wallet signature, unsupported rail | Redeem succeeds for the payer only; expired/replayed rejected (410), wrong wallet rejected (403 `signature_mismatch`), XRPL/Cardano refused (501 `unsupported_on_this_rail`) |

## Verify by hand

Key material is in `receipt-key.json` (the same document the rails
publish at `/.well-known/receipt-key`): Ed25519, key id
`manteclaw-receipts-1a52645f3cf3`.

**Version 2** (receipts issued from Dec 19, 2026):

1. Base64-decode the `X-MANTECLAW-RECEIPT` header and parse the JSON
   strictly, preserving key order — refuse the document outright if
   it contains a duplicate key or a precision-losing number (see
   "Parse ambiguity" below); such a receipt is rejected with reason
   "ambiguous parse" before any signature check.
2. Remove the `signature` field and re-serialize the rest exactly as
   received: same key order, separators `(",", ":")`, UTF-8. V2 signs
   the exact transmitted bytes — there is no re-canonicalization step.
3. Verify the Ed25519 signature over those bytes against the public
   key in `receipt-key.json`.
4. Check `response_sha256` equals the SHA-256 of the response body
   bytes.
5. Check `request_sha256` by recomputing the request digest,
   recipe `manteclaw-request-digest/v1`: SHA-256 over the UTF-8 of
   four `\n`-joined lines — (1) the request method in upper case;
   (2) the resource path (no scheme, host or query); (3) the raw query
   string with its `&`-separated pairs sorted lexicographically as raw
   strings and rejoined with `&` (empty when there was no query);
   (4) the lowercase hex SHA-256 of the exact request body bytes.
   All headers are excluded; the payment header is bound separately
   as `payment_fingerprint` = `"sha256:" + SHA-256 of the exact
   payment header value`.
6. Check `settlement_hash` against the on-chain settlement
   transaction for the payment.
7. Read `not_bound`: it names what the receipt does **not** bind
   (result coverage and response headers). Only the fields present
   and covered by the signature are bound.

**Version 1** (earlier receipts): same steps, except the signed form
is the receipt object without `signature`, serialized with sorted
keys, separators `(",", ":")`, UTF-8. V1 receipts carry no
`not_bound` field. Reading rule: a receipt that lacks `not_bound`, or
whose version is unknown to you, states no boundary — read it as
"boundary not stated", never as "nothing is left unbound".

**Replay:** every settled payment is recorded in a settlement
registry shared across all five rails, keyed by the payment
fingerprint. Re-presenting the same payment is refused with HTTP 402
and error `payment_replay_detected`, and no paid response is served.
Vector 03 is a live capture of exactly that refusal.

**Parse ambiguity:** a signature binds bytes, but a reader acts on
parsed fields. If the transmitted JSON parses ambiguously — a
duplicate key with two different values, or a number that loses
precision in some parsers (an integer beyond float53) — two honest
readers extract different field values from the same verified bytes,
and the receipt has no single meaning to bind. Such a receipt must
be **rejected with the reason "ambiguous parse"** — a distinct
rejection from a bad signature. Vector 05 is exactly that case: its
signature verifies under a lenient last-value-wins parse, and every
digest recomputes, yet a first-value-wins reader reads a different
`amount` and a strict reader refuses the document outright. The
pack's reference checker originally accepted it on exactly that
lenient basis; the checker now applies a strict-parse gate —
refusing duplicate keys and precision-losing numbers — before the
signature check, and rejects vector 05 itself with reason
"ambiguous parse" (it still demonstrates the lenient-parse
signature validity, to show why the gate has to run first). It is
synthetic and signed with a throwaway test key
published beside it, because the live issuer never emits duplicate
keys and the production key is never used to fabricate fixtures.
Verifiers should parse strictly — refusing duplicate keys and
precision-losing numbers — before checking the signature.

**Retrieval:** `GET /receipt?call_id=…` on any rail, presenting the
original payment header, returns the identical signed receipt
(vector 01 includes a live retrieval response). The fingerprint or
call ID alone is a lookup key, never a credential.

**Payer-bound recovery** (receipts 1.3.4, live Dec 21, 2026): an
additional retrieval auth path for a payer who no longer has the
original payment header. `POST /receipt-recovery/challenge`, naming
a settled call with exactly one of `call_id`, `fingerprint` or
`settlement_hash`, returns a single-use challenge: a nonce and a
canonical message (recipe `manteclaw-receipt-recovery/v1`) binding
that call's rail, call ID and payment fingerprint, valid for 300
seconds. The payer signs the message with the settlement wallet and
presents `POST /receipt-recovery/redeem {challenge_id, signature}`.
The challenge is consumed on first use — success or failure, before
any signature check — and only a signature that verifies against
the payer stored in the settlement record returns the receipt. On
Base and Polygon the signature is an EIP-191 `personal_sign` and
the recovered address must equal the stored payer; on Solana it is
an Ed25519 signature verified against the stored base58 public key.
Outcomes: success → HTTP 200 with the receipt
(`recovered_via: "payer_signature"`); expired challenge → 410
`challenge_expired`; already-used challenge → 410
`challenge_already_used`; any other wallet's signature → 403
`signature_mismatch` (and the attempt still consumes the
challenge). On XRPL and Cardano the settlement record stores only a
hashed address — no recoverable public key exists — so the
challenge request itself is refused with 501
`unsupported_on_this_rail`, by design; those rails keep using the
payment-header retrieval above. Vector 06 covers all five
outcomes. Because recovery is server behaviour (state, a live
clock, an atomic consume), not a document format, the vector
represents the cases as recorded request/response artifacts: the
checker executes every signature, message binding and TTL
computation offline, and asserts the recorded shapes of the state
transitions no file can re-execute — the boundary is stated in the
vector's `expected.json` files rather than blurred.

## Also in this repo

- `registration-record.md` — the service's public registration record
  (A2A Registry), with the true registration date.
- `sml-verification-record.md` — the dated per-rail verification
  record for the SML x402 Directory listings.

Receipt format v1.2 / shared settlement registry v1.3.3, live on all
five rails since Dec 19, 2026. Payer-bound recovery (receipts
1.3.4) live on Base, Polygon and Solana since Dec 21, 2026;
unsupported by design on XRPL and Cardano.

---
<!-- manteclaw-funnel -->
**More from Manteclaw:** free MCP server with 100 tools (no API key) — add `https://manteclaw-mcp-lite.fly.dev/mcp` to your MCP client. Paid per-call x402 APIs (signed receipts, five chains): https://manteclaw-x402.fly.dev/ · Offline dev-tool bundles: [Protocol Dev Toolkit](https://payhip.com/b/ek1vQ) and more at https://payhip.com/Manteclaw
