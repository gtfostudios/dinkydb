//! # `gtfo-net` — Zero-Dep `#![forbid(unsafe_code)]` Networking, CIDR, SSRF & Rate-Limit Primitives
//!
//! **Posture:** `#![forbid(unsafe_code)]`; default features (`cidr`, `ssrf`, `proxy`, `ratelimit`,
//! `wol`) carry **zero external dependencies**.
//!
//! **Capabilities:**
//! - `cidr`: IPv4-mapped IPv6 unmapping (`normalize_ip`), `IpCidr`, `CidrSet` (`17 ns`)
//! - `ssrf`: Full RFC bogon classifier (`is_private_or_reserved`), internal hostname blocklist
//!   (`is_blocked_internal_host`), and connect-time DNS-rebinding TOCTOU guard (`validate_connect_addrs`)
//! - `proxy`: Right-to-left trusted-proxy walker (`mod_remoteip`) + HAProxy PROXY Protocol v1/v2
//! - `ratelimit`: Bounded `SlidingWindowLimiter`, `GcraLimiter` (`check_detailed` -> `GcraInfo`), `EvasiveShield`
//! - `idna` / `dns-cache` / `happy-eyeballs`: RFC 3492 IDNA2008 Punycode (`idna_to_ascii`),
//!   16-shard lock-striped `ShardedDnsCache`, and RFC 8305 Happy Eyeballs v2 (`interleave_happy_eyeballs_addrs`
//!   + optional `tokio` feature `connect_happy_eyeballs`)
//! - `wol` / `stun` / `tune` / `mtls`: Wake-on-LAN, RFC 5389 STUN, kernel TCP buffer tuning, pinned TLS 1.3 mTLS
//!
//! **Anti-Patterns Avoided:**
//! - **NEVER** validate a hostname string then let an HTTP client re-resolve DNS (TOCTOU DNS rebinding);
//!   resolve once, pass through [`validate_connect_addrs`], and connect to the pinned `SocketAddr`.

#![forbid(unsafe_code)]

#[cfg(feature = "cidr")]
pub mod cidr;
#[cfg(feature = "dns-cache")]
pub mod dns_cache;
#[cfg(feature = "happy-eyeballs")]
pub mod happy_eyeballs;
#[cfg(feature = "idna")]
pub mod idna;
#[cfg(feature = "mtls")]
pub mod mtls;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "proxy")]
pub mod proxy_proto;
#[cfg(feature = "ratelimit")]
pub mod ratelimit;
#[cfg(feature = "ssrf")]
pub mod ssrf;
#[cfg(feature = "stun")]
pub mod stun;
#[cfg(feature = "tune")]
pub mod tune;
#[cfg(feature = "wol")]
pub mod wol;

#[cfg(feature = "cidr")]
pub use cidr::{escalation_subnet, normalize_ip, parse_ip, CidrSet, IpCidr};
#[cfg(feature = "dns-cache")]
pub use dns_cache::ShardedDnsCache;
#[cfg(all(feature = "happy-eyeballs", feature = "tokio"))]
pub use happy_eyeballs::connect_happy_eyeballs;
#[cfg(feature = "happy-eyeballs")]
pub use happy_eyeballs::{interleave_happy_eyeballs_addrs, HAPPY_EYEBALLS_DEFAULT_DELAY};
#[cfg(feature = "idna")]
pub use idna::{idna_to_ascii, IdnaError};
#[cfg(feature = "mtls")]
pub use mtls::{
    build_pinned_client_config, build_pinned_server_config, EphemeralIdentity, MtlsError,
};
#[cfg(feature = "proxy")]
pub use proxy::{resolve_remote_ip, RemoteIpResult};
#[cfg(feature = "proxy")]
pub use proxy_proto::{parse_proxy_protocol_header, ProxyProtoParse, PROXY_V2_SIG};
#[cfg(feature = "ratelimit")]
pub use ratelimit::{
    EvasiveConfig, EvasiveShield, GcraInfo, GcraLimiter, RateLimitDecision, SlidingWindowLimiter,
};
#[cfg(feature = "ssrf")]
pub use ssrf::{
    is_blocked_internal_host, is_loopback_ip, is_private_ip, is_private_or_loopback_str,
    is_private_or_reserved, validate_connect_addrs,
};
#[cfg(feature = "stun")]
pub use stun::{
    build_binding_response, handle_stun_packet, parse_binding_request, STUN_DEFAULT_PORT,
    STUN_MAGIC_COOKIE,
};
#[cfg(feature = "tune")]
pub use tune::{
    bind_tuned_listener, bind_tuned_udp_socket, configure_bulk_tcp_socket,
    configure_bulk_udp_socket, connect_tuned_tcp, probe_kernel_socket_limits, KernelBufferLimits,
    SocketRole,
};
#[cfg(feature = "wol")]
pub use wol::{build_magic_packet, parse_mac, send_wol, WolError};
