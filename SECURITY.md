# Security Policy

## Reporting a Vulnerability

Because this SDK handles cryptographic signing keys, EIP-712 digests, and live trading and fund-movement requests, please report security issues privately rather than opening a public GitHub issue.

You can report a vulnerability through either channel:

- **GitHub Private Vulnerability Reporting:** open a private advisory at <https://github.com/zero-latency-labs/rust-sdk/security/advisories/new>.
- **Email:** send details to `security@zerolatencylabs.com`.

Please include a clear description of the issue, affected version or commit, reproduction steps or proof of concept, and potential impact. We will acknowledge receipt and coordinate a fix before public disclosure.

## Supported Versions

Only the latest tagged release is actively supported. Because the exchange protocol may evolve across `0.x` releases, keep your dependency updated to the newest release tag.
