# MingHe (鸣鹤)

**Minimal Secure SIP Voice Communication Server** — Written in Pure Rust
This branch is designed for legacy hardware (FXO gateways, older IPPBX) and supports UDP and TLS 1.0. When enabling compatibility support, please ensure it is deployed only within a trusted internal network and never exposed directly to the public Internet.

[中文文档](README.md)

---

## Features

- 🔒 **TLS Signaling Encryption** — SIP over TLS (SIPS) on port 5061, TLS 1.2/1.3
- 🎵 **SRTP Media Encryption** — AES_CM_128_HMAC_SHA1_80 / AEAD_AES_128_GCM (RFC 7714) with SDES key exchange
- 🔑 **SIP Digest Authentication** — MD5 digest auth with default and per-extension passwords
- 🛡️ **IP Blacklist** — Permanently block an IP after configurable failures within a configurable window; threshold, window, and on/off are all configurable; anti brute-force and scanning
- 📡 **RTP Media Relay** — Transparent server-side relay with address learning
- 💬 **Extension Instant Messaging** — SIP MESSAGE text exchange; messages are queued while offline and auto-delivered on registration
- 📱 **Internal Extensions** — 1000–2000 range (configurable), INVITE/BYE/CANCEL/ACK
- 🌐 **IP Certificates** — No domain required; auto-generates IP-based TLS certificates
- 🔄 **Auto Cert Renewal** — Self-signed certs auto-renew 30 days before expiry with hot-reload
- 🐳 **Docker Ready** — Multi-arch images (amd64/arm64), one-command compose deployment
- 🦀 **Pure Rust** — Async high-performance (tokio), memory-safe, zero GC

## Quick Start

### Docker / VPS Deployment (Recommended)

```bash
# 1. Prepare configuration
mkdir -p config
cp config.template.toml config/config.toml

# 2. Edit config (at minimum, change host and default_password)
vim config/config.toml

# 3. Start
docker compose up -d

# 4. View logs
docker compose logs -f
```

> Docker Compose uses a named volume for self-signed certificates by default, so you do not need to create a local `certs` directory.

> ⚠️ This project no longer ships a Zeabur template. SIP signaling uses TCP/TLS, but audio media uses SRTP/UDP. The configured UDP port range must be reachable from clients on the same public port numbers advertised in SDP. Platforms that only support HTTP/TCP forwarding, random external ports, or no UDP port ranges are not suitable for direct deployment.

### Build from Source

```bash
# Requirements: Rust 1.75+
cargo build --release

# Run
./target/release/minghe -c config.toml
```

## Configuration

Configuration is in TOML format. See [`config.template.toml`](config.template.toml) for the full template.

### Minimal Configuration

```toml
[server]
listen_addr = "0.0.0.0"
sip_port = 5061
host = "192.168.1.100"          # Your server IP or domain

[extensions]
range_start = 1000
range_end = 2000
default_password = "YourPassword123"

[tls]
cert_path = ""                   # Empty = auto-generate self-signed cert
key_path = ""

[media]
rtp_port_start = 20000
rtp_port_end = 20020
media_addr = "192.168.1.100"     # Required: media IP reachable by clients
```

> ⚠️ Do not leave `media_addr` empty. In Docker, cloud platforms, or multi-NIC environments, auto-detection often returns a container/private interface address, which can cause calls to connect with no audio. Set it to the public or LAN IP reachable by Bria, Linkvil, and other clients.

> Each call uses two even UDP ports by default, for example `20000/UDP` and `20002/UDP` for the first call. Firewalls, cloud security groups, and container port mappings must allow both.

> The default `20000-20020/udp` range supports about 10 concurrent calls and is friendly to small VPS instances. For more concurrency, expand `config.toml`, Docker port mappings, and firewall/security-group rules together. Do not map `20000-30000/udp` by default on small hosts; Docker may stall while creating thousands of UDP mappings.

### Platform Requirements

| Item | Requirement |
|:-----|:------------|
| SIP signaling | Fixed public TCP port, default `5061/tcp` |
| SRTP media | Fixed public UDP port range, default `20000-20020/udp` |
| Port mapping | External ports must match the ports advertised in SDP |
| Media address | `media_addr` must be a public or LAN IP reachable by clients |

If the platform cannot expose a fixed UDP port range, the usual symptom is: extensions register, calls connect, calls can be answered, but both sides have no audio.

### Per-Extension Passwords

Set individual passwords in `[passwords]`. Extensions not listed use `default_password`:

```toml
[passwords]
1001 = "velox@2026"
1002 = "alice@2026"
```

### Trunk Routing (Optional, Android Voice/SMS Gateway)

When `[trunk]` is absent, the server keeps the pure extension PBX behavior. When configured, numbers outside the extension range can be dialed out through a registered Android voice gateway (e.g. `android-voice-sip-agent`); INVITE calls and SIP MESSAGE SMS share the same routing table:

```toml
[[trunk.route]]
gateway_extension = "1602"            # Must be inside the extension range and registered by the gateway app
route_prefixes = ["0", "1", "+"]      # Empty array = catch-all for all numbers outside the extension range
# sim_slot = 0                        # Optional: Android logical SIM slot (0-based); omit for gateway default SIM

[[trunk.route]]
gateway_extension = "1603"
route_prefixes = ["13", "15", "18"]
sim_slot = 1
```

The single-route shorthand is also supported (cannot be combined with `[[trunk.route]]`):

```toml
[trunk]
gateway_extension = "1602"
route_prefixes = ["0", "1", "+"]
```

Routing rules:

- A callee that is a registered extension (including a gateway extension itself) → normal extension routing, unchanged;
- A callee inside the extension range but not registered → `404`, never routed to cellular;
- A callee outside the extension range matching a route prefix (longest prefix wins; empty array is the catch-all) → the INVITE or MESSAGE is forwarded to the registered Contact of that route's `gateway_extension`, with `X-VSA-Dial: <callee>` injected as-is (including `+`); `X-VSA-SIMSLOT: <slot>` is added only when `sim_slot` is configured;
- A callee outside the extension range matching no prefix → `404`;
- A route matched but the gateway is unregistered/has no usable connection, or the caller is that gateway extension itself (loop protection) → `480` for INVITE; MESSAGE is stored for the gateway extension while offline and delivered with `X-VSA-Dial`/`X-VSA-SIMSLOT` re-injected on registration;
- `X-VSA-Dial`/`X-VSA-SIMSLOT` are injected only on the trunk path (and any client-supplied copies are stripped); the extension path keeps passing headers through unchanged (so `X-VSA-SIMSLOT` from the gateway for cellular-inbound calls is preserved);
- Invalid configuration (gateway extension outside the extension range, invalid or duplicate prefix, `sim_slot` beyond `i32` range) fails at startup.

Gateway app notes:

- Set the app's SIP username to `gateway_extension` (e.g. `1602`), with the same password as Minghe and the usual transport/SRTP settings;
- Leave the app's "allowed dial prefixes" empty, or make sure it covers the prefixes allowed by `route_prefixes`;
- Dialing the gateway extension itself returns `404` from the app (the gateway is not a phone); test trunk routing with a number outside the extension range.

### TLS Certificates

| Mode | Config | Description |
|:-----|:-------|:------------|
| **Self-signed** | `cert_path = ""` | Auto-generated, auto-renewed 30 days before expiry |
| **IP Certificate** | `host = "1.2.3.4"` | Auto-detects IP, generates IP SAN certificate |
| **Domain Certificate** | `host = "sip.example.com"` | Auto-detects domain, generates DNS SAN certificate |
| **External Certificate** | `cert_path = "/path/to/cert.pem"` | Use Let's Encrypt or other external certs |

## Client Configuration

Recommended clients:

- iOS / Android: Bria Mobile app
- Desk phones: Fanvil Linkvil W610W / W620W

Other clients should support SIP over TLS, SDES-SRTP (`AES_CM_128_HMAC_SHA1_80` or `AEAD_AES_128_GCM`), and configurable self-signed certificate verification behavior.

| Setting | Value |
|:--------|:------|
| Server | Your server IP or domain |
| Port | `5061` |
| Transport | **TLS** |
| Username | Extension number (e.g. `1001`) |
| Password | Corresponding password |
| Domain/Realm | Same as `host` in config |

> ⚠️ When using self-signed certificates, you must either **disable TLS certificate verification** in your client or import `certs/server.crt` as a trusted certificate.

## Architecture

```
┌──────────┐     SIP/TLS     ┌───────────────────────┐     SIP/TLS     ┌──────────┐
│          │◄───────────────►│                       │◄───────────────►│          │
│  Ext     │    TCP:5061     │   MingHe SIP Server    │    TCP:5061     │  Ext     │
│  1001    │                 │                       │                 │  1002    │
│          │     SRTP        │  ┌─────────────────┐  │      SRTP       │          │
│          │◄───────────────►│  │  Media Relay    │  │◄───────────────►│          │
└──────────┘  UDP:20000+     │  │  RTP Relay      │  │   UDP:20000+    └──────────┘
                             │  └─────────────────┘  │
                             │                       │
                             │  ┌─────────────────┐  │
                             │  │  Registrar      │  │
                             │  │  Auth + Digest  │  │
                             │  └─────────────────┘  │
                             │                       │
                             │  ┌─────────────────┐  │
                             │  │  Router         │  │
                             │  │  Call Routing   │  │
                             │  └─────────────────┘  │
                             └───────────────────────┘
```

## Supported SIP Methods

| Method | Description |
|:-------|:------------|
| `REGISTER` | Extension registration/unregistration with Digest auth |
| `INVITE` | Initiate voice call, SDP negotiation, SRTP key allocation |
| `ACK` | Confirm call establishment |
| `BYE` | End call, release media resources |
| `CANCEL` | Cancel unanswered call |
| `OPTIONS` | Keepalive / capability query |
| `MESSAGE` | Extension-to-extension instant messaging; queued while offline and auto-delivered on registration |

## IP Blacklist

To prevent password brute-force and port scanning, the server automatically blocks malicious source IPs:

- After **3** registration/auth failures from the same IP within **10 minutes** (600s), the IP is **permanently blocked** (resets when the server restarts);
- A blocked IP cannot register or place calls;
- Normal use is unaffected: failure count auto-resets after the counting window, and is cleared immediately upon a successful login.

- The block is configurable via the `[ip_block]` section of `config.toml`. 
## Project Structure

```
minghe/
├── Cargo.toml                # Project manifest
├── config.toml               # Default configuration
├── config.template.toml      # Config template (with detailed comments)
├── Dockerfile                # Multi-stage build
├── docker-compose.yml        # Container orchestration
├── build-and-push.sh         # Multi-arch image build script
├── .env                      # Docker Compose environment variables
└── src/
    ├── main.rs               # Entry point, CLI, graceful shutdown
    ├── config.rs             # Config loading and validation
    ├── tls.rs                # TLS management, auto-renewal, hot-reload
    ├── sip/
    │   ├── mod.rs
    │   ├── server.rs         # TLS listener, connection management, routing
    │   ├── parser.rs         # SIP message parsing and building
    │   ├── registrar.rs      # Digest authentication, registration management, IP blacklist
    │   ├── router.rs         # INVITE/ACK/BYE/CANCEL call routing
    │   └── transaction.rs    # Transaction tracking and timeout cleanup
    └── media/
        ├── mod.rs
        ├── srtp.rs           # RFC 3711 / RFC 7714 SRTP implementation (AES-CM / AES-GCM)
        └── relay.rs          # UDP media relay
```

## Docker

### Using Pre-built Image

```bash
docker pull facilisvelox/minghe:latest

# If you bind-mount a host certificate directory, make it writable by the in-container minghe user first.
mkdir -p config certs
sudo chown -R 10001:10001 certs

docker run -d \
  --name minghe-sip \
  -p 5061:5061/tcp \
  -p 20000-20020:20000-20020/udp \
  -v $(pwd)/config:/app/config:ro \
  -v $(pwd)/certs:/app/certs \
  facilisvelox/minghe:latest
```

### Build from Source

```bash
docker build -t minghe .
```

### Multi-Arch Build & Push

```bash
# Requires depot CLI
# Build and push latest
./build-and-push.sh

# Build specific version
TAG=v0.1.0 ./build-and-push.sh

# Build only (no push)
PUSH=0 ./build-and-push.sh
```

## Development

```bash
# Build
cargo build

# Test
cargo test

# Debug mode (verbose logging)
RUST_LOG=debug cargo run

# Release build
cargo build --release
```

## Environment Variables

| Variable | Default | Description |
|:---------|:--------|:------------|
| `RUST_LOG` | `info` | Log level: `error` / `warn` / `info` / `debug` / `trace` |
| `SIP_PORT` | `5061` | SIP TLS port mapping |
| `RTP_PORT_START` | `20000` | RTP port range start |
| `RTP_PORT_END` | `20020` | RTP port range end, supports about 10 concurrent calls by default |
| `CPU_LIMIT` | `1.0` | Docker Compose CPU limit; works on 1-core VPS by default, can be increased on larger hosts |
| `MEM_LIMIT` | `512M` | Docker Compose memory limit |
| `TZ` | `Asia/Shanghai` | Container timezone |

## License

This project is licensed under the [Apache License 2.0](LICENSE).

Copyright 2026 MingHe Contributors
