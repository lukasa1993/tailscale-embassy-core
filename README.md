# tailscale-embassy-core

[![CI](https://github.com/lukasa1993/tailscale-embassy-core/actions/workflows/ci.yml/badge.svg)](https://github.com/lukasa1993/tailscale-embassy-core/actions/workflows/ci.yml)

An experimental, bounded `#![no_std]` Tailscale protocol core designed for
Embassy applications.

> This is an unofficial interoperability prototype, not an official Tailscale
> client and not production-ready. Do not use it to protect sensitive traffic
> or expose an embedded device to untrusted peers.

The crate provides fixed-capacity machine and node keys, TS2021 control/Noise
and HTTP/2 state, authenticated map handling, DERP framing, encrypted disco
Ping/Pong, IPv4/UDP and ICMP parsing, packet-filter enforcement, and a bounded
multi-peer WireGuard router with a small on-demand session cache. Platform
behavior is supplied through bounded
`Clock`, `Rng`, `Storage`, `TcpTransport`, `TlsTransport`, and `UdpTransport`
traits. The default build does not enable an allocator.

## Use

Until the crate is published to a registry, consume it from Git and pin a
reviewed revision in your application:

```toml
[dependencies]
tailscale-embassy-core = { git = "https://github.com/lukasa1993/tailscale-embassy-core", default-features = false }
```

## Verify

```sh
cargo test
rustup target add thumbv7em-none-eabihf
cargo check --target thumbv7em-none-eabihf --no-default-features
```

See also [`tailscale-embassy-net`](https://github.com/lukasa1993/tailscale-embassy-net)
for Embassy transports and [`tailscale-host`](https://github.com/lukasa1993/tailscale-host)
for the host fixture.

## License and attribution

Licensed under either Apache-2.0 or MIT at your option. Protocol sequencing
adapted from Tailscale sources is documented in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
