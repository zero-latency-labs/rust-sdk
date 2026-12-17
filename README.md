# ZeroLatency Rust SDK

Rust crates for trading on the ZeroLatency exchange.

| Crate | Contents |
| --- | --- |
| [`sdk`](sdk) | REST and WebSocket clients for trading, account management, market data and private account streams. Start with its [README](sdk/README.md). |
| [`requests`](requests) | The request bodies clients sign, the keys that sign them, and forced requests, which go through the settlement contract on Ethereum. |
| [`primitives`](primitives) | IDs, prices, quantities, timestamps, assets and markets. |
| [`types_derive`](types_derive) | A derive macro that `primitives` uses internally. Rust requires procedural macros to live in their own crate. |

## Install

```toml
[dependencies]
sdk = { git = "https://github.com/zero-latency-labs/rust-sdk" }
```

`main` only holds releases, so this follows the latest release, and your `Cargo.lock` pins the one you built with. To pin one, add its tag, such as `tag = "vX.Y.Z"`.

## Changelog

Changes per release are in [sdk/CHANGELOG.md](sdk/CHANGELOG.md).

## License

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.
