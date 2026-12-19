# Evidence Ledger Core

[![CI](https://github.com/MonikaDvorackova/evidence-ledger-core/actions/workflows/ci.yml/badge.svg)](https://github.com/MonikaDvorackova/evidence-ledger-core/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey.svg)](LICENSE)

## Overview

Rust CLI for an append-only evidence log. Records contain sequence, previous digest, hex-encoded event bytes, and SHA-256 digest. Every append verifies the existing chain first.

## Quickstart

```sh
cargo run -- append evidence.log 'evaluation=passed'
cargo run -- verify evidence.log
```

## Verification

```sh
cargo test --all-targets
```

## Scope and limitations

Local hash chain; no external anchor or authenticated timestamps. Concurrent appends fail closed; a crash can leave a stale lock.

## Portfolio

Part of the [engineering prototype collection](https://github.com/MonikaDvorackova/MonikaDvorackova/blob/main/ENGINEERING.md).
