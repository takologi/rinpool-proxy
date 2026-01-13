## Attention! 
*There is a follow-up project that performs the same task while being much more universal and versatile. No dependency on a single hash algo, the hashing is taken from the coin's core (as long as it is a bitcoin/litecoin fork), regex decorators included - see [stratum-proxy](github.com/takologi/stratum-proxy). Of course it supporst Rincoin but many others. No coding should be necessary to plug a new UTXO coin.*

*This project has been left here for anyone that likes its simplicity. Otherwise try [stratum-proxy](github.com/takologi/stratum-proxy) instead.*


# rinpool-proxy

`rinpool-proxy` is a small **developer-focused** TCP Stratum proxy, a helper tool for developers of miners or pools for the Rincoin project.

It sits between a miner and a mining pool, forwards traffic **byte-for-byte**, and writes a log that lets you replay, debug, and analyze what actually happened on the wire.

This project is intentionally simple: **single miner + single pool**, no concurrency, **TCP only** (no TLS termination).

*Feel free to copy this code and use it as a skeleton for other cryptocurrency projects, provided you give credit to the Rincoin project.*

***Warning: do not use in production! This tool is intended for testing and development. It is not hardened, it logs sensitive traffic to disk, and it does not attempt to be robust against malicious inputs.***

## Build from source

See [BUILD.md](BUILD.md).

## Run

Usage:

- `./build/rinpool-proxy <upstream_url> <local_port> [log_file]`

Examples:

- `./build/rinpool-proxy stratum+tcp://127.0.0.1:3333 4444 run.log`
- `./build/rinpool-proxy 127.0.0.1:3333 4444 run.log`
- `./build/rinpool-proxy 127.0.0.1:3333 4444`

Then point your miner to `127.0.0.1:<local_port>`.

Logging destinations

- The proxy always prints log lines to stdout.
- If you provide `log_file`, it will also write the same log lines to that file.

Note: TCP only

If your pool URL is `stratum+ssl://...` you must connect to a non-TLS endpoint instead (or use a different tool to terminate TLS). This proxy intentionally does not implement TLS.

## Logging format (Phase 1)

Each **received** newline-delimited message becomes exactly one log line:

- `timestamp\torigin\tpayload`

Where:

- `timestamp` is UTC RFC3339-like with milliseconds (e.g. `2026-01-01T12:34:56.789Z`)
- `origin` is `miner` (from miner), `pool` (from pool), or `proxy` (proxy-generated)
- `payload` is the raw message content **as received**, without the terminating `\n`

No JSON parsing is performed in Phase 1; non-JSON lines are logged the same way.

## Extra logs (Phase 2)

In addition to logging the raw miner/pool lines, the proxy may emit additional `origin=proxy` lines when it successfully parses Stratum messages.

These `proxy` payloads are JSON objects (single-line) such as:

- `{"type":"subscribe_result", ...}`
- `{"type":"pool_difficulty", ...}`
- `{"type":"job_cached", ...}`
- `{"type":"share_eval", ...}`

The proxy always keeps the raw traffic log intact; Phase 2 logs are additive.

## Additional info

See [README_AI.md](README_AI.md) if you want to get more information about technical details and purpose of this project. It contains all the specs needed for you or an AI model to understand it and be able to change it, respectively.


## Licensing

This project is distributed under the **MIT License**.

You are free to copy, modify, and distribute this software, provided you include the original copyright notice and license. In short: **feel free to copy this code and use it as a skeleton for other cryptocurrency projects, provided you give credit to the Rincoin project.**

### Third-Party Components

Some parts of this repository are vendored from other open-source projects and retain their original licenses:

- **Argon2 & Blake2b** (used for RinHash): [BSD-3-Clause](licenses/TEVADOR_BSD3.txt) (from Tevador/RandomX)
- **BLAKE3**: [CC0 1.0 Universal](licenses/BLAKE3_LICENSE_CC0.txt) (Public Domain)
- **Tiny-Keccak**: CC0 1.0 Universal (Public Domain)

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full details.
