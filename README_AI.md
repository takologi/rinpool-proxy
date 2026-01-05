# README_AI.md (Authoritative task + implementation notes)

This document is the **complete, authoritative spec** for what `rinpool-proxy` is supposed to do and how it should be implemented.

If you need to recreate, repair, or extend the program with a different AI model, this file should be sufficient context.

## Goals / purpose

Build a developer-oriented Stratum TCP proxy for RinCoin / RinHash workflows.

Two phases:

### Phase 1 (wire proxy + exact logging)

- Create a proxy between **one miner** and **one mining pool**.
- **TCP only**. No TLS termination. No concurrency.
- Forward bytes *unchanged* between miner and pool.
- Log all newline-delimited traffic.

Logging destinations:

- The proxy always prints log lines to stdout.
- If a `log_file` CLI argument is provided, it also writes the same log lines to that file.

**Log format (Phase 1)**

Every received message (a line delimited by `\n`) becomes **exactly one log line**:

```
<timestamp>\t<origin>\t<payload>
```

- `timestamp`: UTC RFC3339-like with milliseconds, e.g. `2026-01-01T12:34:56.789Z`
- `origin`: one of:
  - `miner` (line received from miner)
  - `pool` (line received from pool)
  - `proxy` (internal logs; used in Phase 2)
- `payload`: the raw line content **as received**, excluding the terminating `\n`

Important properties:

- The proxy forwards bytes unchanged.
- Raw payload logging is “exact” with respect to line boundaries:
  - a payload is everything up to (but not including) `\n`
  - no JSON parsing is required in Phase 1

### Phase 2 (job cache + share evaluation)

Extend the proxy to:

1. Cache the latest job received from the pool.
2. For each share submitted by the miner, compute:
   - the share’s `rinhash` value
   - the share’s difficulty (as a float)
3. Write the share evaluation to the same log file using `origin=proxy`.

Only RinHash is required.

## Stratum protocol assumptions (Phase 2)

This proxy is intended primarily for the BTC-family Stratum JSON-RPC messages commonly used by scrypt-like and related coins.

The proxy assumes the following message shapes (best-effort parsing; ignore lines that don’t match):

### Pool → miner

1) `mining.set_difficulty`

```json
{"id": null, "method": "mining.set_difficulty", "params": [DIFFICULTY]}
```

- Cache `DIFFICULTY` (double).

2) `mining.notify`

```json
{
  "id": null,
  "method": "mining.notify",
  "params": [
    job_id,
    prevhash_hex,
    coinb1_hex,
    coinb2_hex,
    merkle_branch_hex_array,
    version_hex,
    nbits_hex,
    ntime_hex,
    clean_jobs
  ]
}
```

- Cache the latest job fields above.

3) Response to `mining.subscribe`

Typical:

```json
{"id": 1, "result": [subscriptions, extranonce1_hex, extranonce2_size], "error": null}
```

- Cache `extranonce1` and `extranonce2_size`.

### Miner → pool

1) `mining.submit`

```json
{"id": X, "method": "mining.submit", "params": [worker, job_id, extranonce2_hex, ntime_hex, nonce_hex]}
```

For each submit, compute the share hash and difficulty using the cached job.

## Share evaluation algorithm

Given:

- cached job: `prevhash`, `coinb1`, `coinb2`, `merkle_branch[]`, `version`, `nbits`, `ntime`
- cached subscription: `extranonce1`, `extranonce2_size`
- share submit: `extranonce2`, `ntime`, `nonce`

### Step 1: build coinbase

```
coinbase = coinb1 || extranonce1 || extranonce2 || coinb2
```

All are binary buffers.

### Step 2: merkle root

Compute:

- `root = SHA256d(coinbase)`
- For each `branch` in `merkle_branch[]`:
  - `root = SHA256d(root || branch)`

### Step 3: build 80-byte header

Header layout:

- version (4)
- prevhash (32)
- merkleroot (32)
- ntime (4)
- nbits (4)
- nonce (4)

This project currently uses the same “Scrypt-family” header formatting as `tnn-miner`’s `ENDIAN_SWAP_32_BE` pipeline:

- version, ntime, nbits are written via `be32enc()` from the decoded u32 values
- prevhash is written with 32-bit word swapping (8x `be32enc`)
- merkle root is copied as-is (no 32-bit swapping)

Then, overlay the submit’s `ntime` and `nonce` into the header as follows:

- interpret `ntime_hex` and `nonce_hex` as 32-bit integers
- serialize into the header using **little-endian** (`le32enc`)

Rationale: this matches the `tnn-miner` convention where miners may byte-swap submitted values so that pool-side little-endian serialization yields the internal header layout.

If you need other header endianness variants, add them as explicit modes (do not add any extra UX).

### Step 4: compute RinHash

Compute RinHash over the 80-byte header.

Reuse the existing implementation from the parent `tnn-miner` repo:

- `tnn-miner/src/crypto/rinhash/rinhash.cpp`
- `tnn-miner/src/crypto/rinhash/rinhash.h`

RinHash uses BLAKE3 + Argon2 + SHA3 (Keccak) under the hood.

### Step 5: compute difficulty

Compute a “share difficulty” as a floating-point ratio derived from the hash.

This project uses the same `diff1` convention as `tnn-miner`’s `BTCStratum::diffToWords`:

- `diff1_target = 0xffff0000 << (32*6)` in a 256-bit integer space
- interpret the 32-byte hash as a 256-bit integer (little-endian)
- `difficulty = diff1_target / hash_integer`

This produces a large dynamic range and is meant for developer analysis.

Optionally, if `mining.set_difficulty` was observed, compute whether the share meets the pool difficulty using the same `diffToWords` + `RinHash::checkHash` logic.

## Phase 2 logging

Phase 2 must not modify Phase 1 raw logging.

It may emit additional `origin=proxy` log lines:

- `subscribe_result`
- `pool_difficulty`
- `job_cached`
- `share_eval`

All Phase 2 payloads should be single-line JSON objects (still logged as the payload part in the `timestamp\torigin\tpayload` format).

## Non-goals / constraints

- No TLS termination.
- No multi-miner concurrency.
- No attempt to be production-grade.
- No additional UI/flags unless explicitly requested.

## Standalone repository notes (important)

This repository is intentionally **standalone** (it does not depend on the larger `tnn-miner` source tree).

- The RinHash implementation and its crypto dependencies were copied in as a minimal vendored subset under `src/crypto/` and `extern/`.
- Licenses and third-party attributions are tracked in:
  - `LICENSE`
  - `THIRD_PARTY_NOTICES.md`
  - `licenses/` (vendor license texts)

## Code organization expectations

- Keep forwarding behavior simple and correct.
- Phase 2 parsing must be best-effort and never break the proxy.
- Prefer reusing the vendored helpers already present in this repo (endian helpers, hex helpers, RinHash).

## Build entrypoint

The intended build UX is **one command** from repo root:

- `make`

This is a thin wrapper around CMake (Release build) and produces `build/rinpool-proxy`.
For full build prerequisites and distro notes, see `BUILD.md`.

## Files of interest

- `src/main.cpp`: proxy + Phase 1 logging + Phase 2 evaluation hooks
- `src/crypto/rinhash/rinhash.{h,cpp}`: RinHash implementation
- `extern/BLAKE3/c/*`: vendored BLAKE3 C implementation (portable path only)
- `CMakeLists.txt`: builds using the vendored crypto sources and OpenSSL
- `Makefile`: one-command build wrapper (`make`)
- `BUILD.md`: build prerequisites/instructions (Debian 12)
- `README.md`: user-facing overview + usage
- `README_AI.md`: this spec

## Implementation notes (current behavior)

- Transport: TCP only, dual-stack listener (IPv6 + IPv4-mapped), single active miner connection at a time.
- Forwarding: bytes are forwarded unchanged; logging is derived from incoming byte streams by splitting on `\n`.
- Console output:
  - Writes the same log lines to stdout as to the optional log file.
  - ANSI colors are applied to stdout only when stdout is a TTY (log file remains uncolored).
- JSON parsing:
  - Phase 2 uses a minimal, best-effort JSON-RPC parser sufficient for `method`, `params`, and typical subscribe `result`.
  - Unknown/malformed lines must not crash or stall the proxy.
