# NetPassport check mapping

| Module | Check identifiers | What they measure |
| --- | --- | --- |
| M1 | `udp_quality`, `upload_throughput` | UDP round-trip latency, jitter and loss across 50 packets, plus a small HTTP upload to the probe. |
| M2 | `gateway_reachability`, `captive_portal`, `wifi` | The default gateway, the probe's expected HTTP 204 and marker, and Windows Wi-Fi band, channel and signal. |
| M3 | `ipv4_reachability`, `ipv6_reachability`, `path_mtu`, `traceroute`, `asn` | Address-family reachability, IPv4 path MTU using DF ping, hop timings from traceroute, and the probe's prefix-level ASN result. |
| M4 | `tcp_22`, `tcp_25`, `tcp_465`, `tcp_587`, `tcp_80`, `tcp_443`, `tcp_993`, `udp_53`, `udp_443`, `udp_3478`, `udp_5000` | TCP handshakes and basic UDP echo on ports used by common applications. |
| M5 | `quic`, `stun`, `dns`, `dns_system`, `tls_interception` | QUIC Version Negotiation, STUN Binding, probe DNS and system resolver answers, and the probe certificate fingerprint. |

`dns_system` requires a DNS test zone you own. NAT type remains a TODO.
Application verdicts combine these signals using the rules described in
[scoring](SCORING.md).
