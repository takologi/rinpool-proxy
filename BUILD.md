# BUILD.md

This file documents how to build `rinpool-proxy` from source.

Tested on: Debian 12 (bookworm).

## Prerequisites (Debian 12)

Install build tools and headers:

```bash
sudo apt update
sudo apt install -y \
  build-essential \
  cmake \
  pkg-config \
  libssl-dev \
  libboost-dev
```

Notes:

- `libssl-dev` provides OpenSSL `libcrypto`.
- `libboost-dev` provides Boost headers used by this project (multiprecision).

## Build (single command)

From the repository root:

```bash
make
```

This runs CMake in Release mode and produces:

- `build/rinpool-proxy`

## Clean

```bash
make clean
```

## Troubleshooting

- If you see OpenSSL 3.x deprecation warnings (e.g. `SHA256_Init` deprecated): these are warnings only and the build should still succeed.
- If CMake can’t find OpenSSL, confirm `libssl-dev` is installed and re-run `make clean && make`.
