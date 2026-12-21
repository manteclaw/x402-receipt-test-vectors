# SML x402 Directory — dated per-rail verification record

The SML x402 Directory (scriptmasterlabs.com) accepts a plain form
submission per endpoint URL and live-probes the endpoint's x402
challenge at submission time; it offers **no per-listing
last-verified date field** and no metadata field a submitter can set.
This record therefore publishes the actual verification dates from
the submission run itself, per rail. Dates are the dates the
directory's own live probe verified (or rejected) the listings —
nothing here has been re-dated.

## How the listings were verified

- Submissions ran Dec 12–19, 2026 (form POST per endpoint URL;
  the directory live-probes the 402 challenge before listing).
- Final totals were read back from the submission state on
  **Dec 19, 2026 (00:48 EST run)**, when the submission run completed
  with "0 to submit" remaining on every rail.
- Per-listing submission state (URL, rail, status, attempts) is the
  record of that run; it carries no per-listing date field, so the
  honest per-listing statement is the run window below, not a
  fabricated per-listing date.

## Per-rail record

| Rail | Endpoints submitted | Listed (probe-verified) | Final-rejected (3 attempts) | Verification window | Status |
|---|---|---|---|---|---|
| Base | 209 | 209 | 0 | Dec 12–19, 2026 | Verified — listed |
| Solana | 209 | 209 | 0 | Dec 12–19, 2026 | Verified — listed |
| XRPL | 210 | 208 | 2 | Dec 12–19, 2026 | Verified — listed (2 endpoints final-rejected by the probe) |
| Polygon | 169 unique URLs (of 209 manifest resources) | 167 | 2 | Dec 12–19, 2026 | Verified — listed (2 endpoints final-rejected by the probe) |
| Cardano | 210 | 0 | 210 | Dec 12–19, 2026 | **Unverified — NOT listed** |

**Total listed: 793.**

## Cardano — stated plainly

Cardano's 210 endpoints are **absent** from the SML directory. All
210 were submitted and all 210 were final-rejected (HTTP 422): the
directory's probe cannot verify/settle Cardano payments — a checker
limitation on the directory side, the same class of exclusion the
directory applies to networks outside its supported set. This
absence is **not resolved** and is not claimed to be. Cardano's last
actual check date is the final submission read-back,
**Dec 19, 2026**, at which the listings stood rejected/unverified.

## What "last verified" means here

For the 793 listed endpoints, the last verification is the
directory's live probe during the Dec 12–19, 2026 submission run,
confirmed by the Dec 19, 2026 completion read-back. No scheduled
re-verification exists on the directory side, and none is claimed:
if a listing's endpoint changes, this record does not update itself.
A fresh verification will be published as a new dated record, never
by editing these dates.
